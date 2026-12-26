use crate::{
    Paths, VERSION,
    policy::{Class, Decision, Outcome, UTC_FORMAT, private_dir, timestamp},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

const PROTOCOL: &str = "file-snitch-agent";
const LIMIT: usize = 999999;

#[derive(Clone, Copy, clap::ValueEnum, PartialEq)]
enum Frontend {
    TerminalPinentry,
    MacosUi,
    LinuxUi,
}

#[derive(clap::Args)]
pub struct Options {
    #[arg(long, env = "FILE_SNITCH_AGENT_SOCKET")]
    socket: Option<PathBuf>,
    #[arg(long, default_value = "terminal-pinentry")]
    frontend: Frontend,
    #[arg(long, env = "FILE_SNITCH_AGENT_TTY")]
    tty: Option<PathBuf>,
}

fn timeout(key: &str, default: u32) -> Result<Duration> {
    let ms = match env::var(key) {
        Ok(s) => s.parse::<u32>().with_context(|| format!("invalid {key}"))?,
        Err(_) => default,
    };
    Ok(Duration::from_millis(ms.into()))
}

pub fn protocol_timeout() -> Result<Duration> {
    timeout("FILE_SNITCH_PROTOCOL_TIMEOUT_MS", 1000)
}

fn id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    bytes[..6].copy_from_slice(&Utc::now().timestamp_millis().to_be_bytes()[2..]);
    let mut bits = u128::from_be_bytes(bytes);
    let mut ulid = [0; 26];
    for c in ulid.iter_mut().rev() {
        *c = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[(bits & 31) as usize];
        bits >>= 5;
    }
    Ok(String::from_utf8(ulid.to_vec())?)
}

pub(crate) fn send(
    mut stream: &UnixStream,
    kind: &str,
    id: &str,
    mut payload: Value,
) -> Result<()> {
    payload["protocol"] = json!(PROTOCOL);
    payload["version"] = json!("1.0");
    payload["type"] = json!(kind);
    payload["request_id"] = json!(id);
    let data = payload.to_string();
    ensure!(data.len() <= LIMIT, "agent frame too large");
    writeln!(stream, "{}:{data}", data.len())?;
    Ok(())
}

pub(crate) fn frame(mut read: impl Read) -> Result<Value> {
    let mut digits = String::new();
    loop {
        let mut b = [0];
        read.read_exact(&mut b)?;
        if b[0] == b':' {
            break;
        }
        ensure!(
            digits.len() < 6 && b[0].is_ascii_digit() && digits != "0",
            "invalid frame length"
        );
        digits.push(b[0] as char);
    }
    let n: usize = digits.parse()?;
    let mut buf = vec![0; n + 1];
    read.read_exact(&mut buf)?;
    ensure!(buf.pop() == Some(b'\n'), "missing frame delimiter");
    let value: Value = serde_json::from_slice(&buf)?;
    ensure!(
        value["protocol"] == PROTOCOL
            && value["version"] == "1.0"
            && value["request_id"].is_string()
            && value["type"].is_string(),
        "invalid agent frame"
    );
    Ok(value)
}

fn receive(stream: &UnixStream, wait: Duration) -> Result<Value> {
    struct Timed<'a>(&'a UnixStream, Instant);
    impl Read for Timed<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let remaining = self.1.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let mut p = libc::pollfd {
                    fd: self.0.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ms = remaining.as_millis().min(i32::MAX as u128) as i32;
                let ready = unsafe { libc::poll(&mut p, 1, ms) };
                if ready < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if ready == 0 {
                    if Instant::now() >= self.1 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    continue;
                }
                return self.0.read(buf);
            }
        }
    }
    frame(Timed(stream, Instant::now() + wait))
}

fn check_peer(stream: &UnixStream) -> Result<()> {
    let fd = stream.as_raw_fd();
    // Both calls fill stack-owned credentials for the connected Unix socket.
    #[cfg(target_os = "linux")]
    let uid = unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut size = size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut size,
        ) != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        cred.uid
    };
    #[cfg(target_os = "macos")]
    let uid = unsafe {
        let (mut uid, mut gid) = (0, 0);
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        uid
    };
    ensure!(uid == unsafe { libc::getuid() }, "unauthorized socket peer");
    Ok(())
}

fn connect(path: &Path, wait: Duration) -> Result<UnixStream> {
    let stream = UnixStream::connect(path)?;
    check_peer(&stream)?;
    stream.set_write_timeout(Some(wait))?;
    let hello = receive(&stream, wait)?;
    ensure!(hello["type"] == "hello", "expected hello");
    send(
        &stream,
        "welcome",
        hello["request_id"].as_str().unwrap(),
        json!({
            "role":"requester","requester_name":"file-snitch-run","requester_version":VERSION,
            "capabilities":["decide","query","remember-temporary","remember-durable"]
        }),
    )?;
    Ok(stream)
}

pub fn probe(path: &Path) -> Result<()> {
    let wait = protocol_timeout()?;
    let stream = connect(path, wait)?;
    let id = id()?;
    send(&stream, "query", &id, json!({}))?;
    let reply = receive(&stream, wait)?;
    ensure!(
        reply["type"] == "query_result" && reply["request_id"] == id,
        "agent query failed"
    );
    Ok(())
}

pub struct Request<'a> {
    pub path: &'a Path,
    pub class: Class,
    pub operation: &'a str,
    pub label: &'a str,
    pub pid: u32,
    pub exe: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[repr(i32)]
pub enum Answer {
    Allow = 1,
    Deny = 2,
    Timeout = 3,
    Unavailable = 4,
}

#[derive(Deserialize)]
struct Reply {
    outcome: Answer,
    #[serde(rename = "reason")]
    _reason: String,
    remember: Option<Remember>,
}

#[derive(Deserialize)]
struct Remember {
    kind: String,
    expires_at: Option<String>,
}

pub fn ask(paths: &Paths, r: Request) -> Result<Answer> {
    let wait = protocol_timeout()?;
    let stream = connect(&paths.socket, wait)?;
    let id = id()?;
    let mode = if r.class == Class::ReadLike {
        "read"
    } else if r.operation == "metadata" {
        "metadata"
    } else {
        "write"
    };
    send(
        &stream,
        "decide",
        &id,
        json!({
            "subject":{"pid":r.pid,"executable_path":r.exe},
            "request":{"enrolled_path":r.path,"approval_class":r.class,"operation":r.operation,"mode":mode},
            "policy_context":{"can_remember":r.exe.is_some() && r.path.starts_with(&paths.home)},
            "forwarding":{"origin_host":"local","origin_transport":"local","forwarded":false},
            "details":{"display_path":r.label}
        }),
    )?;
    let mut deadline = Instant::now() + wait;
    let reply = loop {
        let reply = receive(&stream, deadline.saturating_duration_since(Instant::now()))?;
        ensure!(reply["request_id"] == id, "mismatched request ID");
        match reply["type"].as_str() {
            Some("decision") => break reply,
            Some("event") => {
                if reply["event"] == "user-interaction-started" {
                    let end = timestamp(
                        reply["user_interaction"]["deadline"]
                            .as_str()
                            .context("missing deadline")?,
                    )?;
                    deadline =
                        Instant::now() + (end - Utc::now()).to_std().unwrap_or_default() + wait;
                }
            }
            _ => bail!("unexpected agent reply"),
        }
    };
    let Reply {
        outcome: result,
        remember,
        ..
    } = serde_json::from_value(reply)?;
    let outcome = match result {
        Answer::Allow => Outcome::Allow,
        Answer::Deny => Outcome::Deny,
        _ => return Ok(result),
    };
    if let Some(remember) = remember {
        let expires_at = remember.expires_at.as_deref().map(timestamp).transpose()?;
        match remember.kind.as_str() {
            "none" | "once" => return Ok(result),
            "temporary" => ensure!(expires_at.is_some(), "missing temporary expiry"),
            "durable" => {}
            _ => bail!("invalid remember kind"),
        }
        let _lock = paths.lock()?;
        let mut p = paths.load()?;
        if p.enrollments.iter().any(|e| e.path == r.path) {
            p.upsert(Decision {
                executable_path: r.exe.context("missing executable")?.into(),
                path: r.path.into(),
                approval_class: r.class,
                outcome,
                expires_at,
            });
            paths.save(&p)?;
        }
    }
    Ok(result)
}

struct Agent {
    options: Options,
    interaction: Duration,
    protocol: Duration,
    prompt: Mutex<()>,
}

impl Agent {
    fn handle(&self, stream: UnixStream) -> Result<()> {
        check_peer(&stream)?;
        stream.set_write_timeout(Some(self.protocol))?;
        let hello = id()?;
        send(
            &stream,
            "hello",
            &hello,
            json!({"role":"agent","agent_name":PROTOCOL,"agent_version":VERSION,"capabilities":["decide","query"]}),
        )?;
        let welcome = receive(&stream, self.protocol)?;
        ensure!(
            welcome["type"] == "welcome"
                && welcome["role"] == "requester"
                && welcome["request_id"] == hello,
            "invalid welcome"
        );
        loop {
            let message = receive(&stream, self.protocol)?;
            let id = message["request_id"].as_str().unwrap();
            match message["type"].as_str() {
                Some("query") => send(
                    &stream,
                    "query_result",
                    id,
                    json!({"capabilities":["decide","query"]}),
                )?,
                Some("decide") => self.decide(&stream, id, &message)?,
                _ => send(
                    &stream,
                    "error",
                    id,
                    json!({"code":"unsupported-message-type","message":"message type not supported"}),
                )?,
            }
        }
    }

    fn decide(&self, stream: &UnixStream, id: &str, msg: &Value) -> Result<()> {
        let pid = msg["subject"]["pid"].as_u64().context("missing PID")?;
        let exe = msg["subject"]["executable_path"].as_str();
        let remember = msg["policy_context"]["can_remember"]
            .as_bool()
            .context("missing policy context")?
            && exe.is_some();
        let request = &msg["request"];
        let class: Class = serde_json::from_value(request["approval_class"].clone())?;
        ensure!(
            request["operation"].is_string() && request["mode"].is_string(),
            "missing request details"
        );
        let path = request["enrolled_path"]
            .as_str()
            .context("missing enrolled path")?;
        let label = msg["details"]["display_path"].as_str().unwrap_or(path);
        let text = format!(
            "{}\n\nProcess: {}\nPID: {pid}",
            label.escape_debug(),
            exe.unwrap_or("unknown executable").escape_debug()
        );
        let end = Utc::now() + self.interaction + Duration::from_millis(999);
        send(
            stream,
            "event",
            id,
            json!({"event":"user-interaction-started","user_interaction":{"deadline":end.format(UTC_FORMAT).to_string()}}),
        )?;
        let deadline = Instant::now() + self.interaction;
        let serial = self.prompt.lock().unwrap();
        let mut tty = None;
        let mut audit = json!({"action":"prompt","path":label,"request_path":path,"access_class":class,
            "can_remember":remember,"pid":pid,"executable_path":exe,"result":null,
            "remember_kind":null,"expires_at_unix_seconds":null});
        let answer = if Instant::now() >= deadline {
            Ok("timeout".into())
        } else if self.options.frontend == Frontend::TerminalPinentry {
            tty = self
                .options
                .tty
                .as_ref()
                .map(|p| OpenOptions::new().read(true).write(true).open(p))
                .transpose()?;
            terminal(tty.as_mut(), &audit, &text, remember, deadline)
        } else {
            dialog(self.options.frontend, &text, remember, deadline)
        };
        let (outcome, kind) = match answer.as_deref() {
            Ok("allow" | "Allow once") => (Answer::Allow, "once"),
            Ok("deny" | "Deny once") => (Answer::Deny, "once"),
            Ok("allow-5m" | "Allow 5 min") if remember => (Answer::Allow, "temporary"),
            Ok("always-allow" | "Always allow") if remember => (Answer::Allow, "durable"),
            Ok("always-deny" | "Always deny") if remember => (Answer::Deny, "durable"),
            Ok("timeout") => (Answer::Timeout, "none"),
            _ => (Answer::Unavailable, "none"),
        };
        let expires_at = (kind == "temporary").then(|| Utc::now() + Duration::from_secs(300));
        let expiry = expires_at.map(|t| t.format(UTC_FORMAT).to_string());
        let reason = match outcome {
            Answer::Allow => "user-approved",
            Answer::Deny => "user-denied",
            Answer::Timeout => "agent-timeout",
            _ => "agent-unavailable",
        };
        if self.options.frontend == Frontend::TerminalPinentry {
            audit["result"] = json!(outcome as i32);
            audit["remember_kind"] = json!(kind);
            audit["expires_at_unix_seconds"] = json!(expires_at.map(|t| t.timestamp()));
            let mut stderr = io::stderr();
            let output: &mut dyn Write = match &mut tty {
                Some(f) => f,
                None => &mut stderr,
            };
            writeln!(output, "\nDecision: {outcome:?} ({kind})\n{audit}")?;
        }
        drop(serial);
        send(
            stream,
            "decision",
            id,
            json!({"outcome":outcome,"reason":reason,"remember":{"kind":kind,"expires_at":expiry}}),
        )
    }
}

fn terminal(
    file: Option<&mut fs::File>,
    audit: &Value,
    text: &str,
    remember: bool,
    deadline: Instant,
) -> Result<String> {
    let choices = if remember {
        "[Y] once / [5] 5m / [a] always / [n] deny once / [d] always deny"
    } else {
        "[Y/n]"
    };
    let prompt = format!("{audit}\nAuthorize: {text}\nallow? {choices} ");
    let fd = if let Some(f) = file {
        f.write_all(prompt.as_bytes())?;
        f.as_raw_fd()
    } else {
        io::stderr().write_all(prompt.as_bytes())?;
        libc::STDIN_FILENO
    };
    let mut answer = Vec::new();
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        // Read a byte at a time so a queued reply stays available for the next prompt.
        let ready = unsafe { libc::poll(&mut p, 1, wait) };
        if ready == 0 {
            return Ok("timeout".into());
        }
        if ready < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut byte = 0u8;
        let n = unsafe { libc::read(fd, (&raw mut byte).cast(), 1) };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if n == 0 || byte == b'\n' {
            break;
        }
        ensure!(answer.len() < 128, "invalid reply");
        answer.push(byte);
    }
    Ok(match String::from_utf8(answer)?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "yes" | "y" => "allow",
        "a" | "always" if remember => "always-allow",
        "5" if remember => "allow-5m",
        "d" | "never" if remember => "always-deny",
        _ => "deny",
    }
    .into())
}

fn dialog(frontend: Frontend, text: &str, remember: bool, deadline: Instant) -> Result<String> {
    let mut choices = vec!["Allow once", "Deny once"];
    if remember {
        choices.extend(["Allow 5 min", "Always allow", "Always deny"])
    }
    let mut cmd = if frontend == Frontend::MacosUi {
        let mut cmd = Command::new(
            crate::env_path("FILE_SNITCH_OSASCRIPT_BIN").unwrap_or_else(|| "osascript".into()),
        );
        cmd.args(["-e",r#"on run argv
set selected to choose from list (items 2 thru -1 of argv) with title "File Snitch" with prompt (item 1 of argv) default items {"Allow once"} cancel button name "Deny once"
if selected is false then return "deny"
return item 1 of selected
end run"#,"--",text]).args(choices);
        cmd
    } else {
        let mut cmd = Command::new(
            crate::env_path("FILE_SNITCH_ZENITY_BIN").unwrap_or_else(|| "zenity".into()),
        );
        cmd.args([
            "--list",
            "--radiolist",
            "--no-markup",
            "--title=File Snitch",
            "--text",
            text,
            "--column=Pick",
            "--column=Decision",
            "--width=520",
        ]);
        for (i, c) in choices.iter().enumerate() {
            cmd.args([if i == 0 { "TRUE" } else { "FALSE" }, c]);
        }
        cmd
    };
    let mut child = cmd
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return match status.code() {
                Some(0) => {
                    let mut answer = String::new();
                    child
                        .stdout
                        .take()
                        .unwrap()
                        .take(128)
                        .read_to_string(&mut answer)?;
                    Ok(answer.trim().into())
                }
                Some(1) if frontend == Frontend::LinuxUi => Ok("deny".into()),
                Some(5) if frontend == Frontend::LinuxUi => Ok("timeout".into()),
                _ => bail!("prompt helper failed"),
            };
        }
        if Instant::now() >= deadline {
            // The helper leads a private process group, including any shell children.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            child.wait()?;
            return Ok("timeout".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub fn serve(mut options: Options) -> Result<()> {
    ensure!(
        options.tty.is_none() || options.frontend == Frontend::TerminalPinentry,
        "--tty requires terminal-pinentry"
    );
    let socket = match options.socket.take() {
        Some(path) => std::path::absolute(path)?,
        None => Paths::new(None)?.socket,
    };
    let parent = socket.parent().context("missing socket directory")?;
    private_dir(parent)?;
    let uid = unsafe { libc::getuid() };
    ensure!(
        parent.metadata()?.uid() == uid,
        "socket directory must be user-owned"
    );
    if parent.file_name().is_some_and(|s| s == "file-snitch") {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    ensure!(
        parent.metadata()?.mode() & 0o777 == 0o700,
        "socket directory must be private (0700)"
    );
    match socket.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_socket() && meta.uid() == uid,
                "unsafe socket path"
            );
            match UnixStream::connect(&socket) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(&socket)?,
                _ => bail!("socket path in use"),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let stop = crate::stopping()?;
    let agent = Arc::new(Agent {
        options,
        protocol: protocol_timeout()?,
        interaction: timeout("FILE_SNITCH_PROMPT_TIMEOUT_MS", 30000)?,
        prompt: Mutex::new(()),
    });
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let agent = agent.clone();
                thread::spawn(move || {
                    if let Err(e) = agent.handle(stream)
                        && e.downcast_ref::<io::Error>()
                            .is_none_or(|e| e.kind() != io::ErrorKind::UnexpectedEof)
                    {
                        eprintln!("warn: agent connection: {e}")
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15))
            }
            Err(e) => return Err(e.into()),
        }
    }
    fs::remove_file(socket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framed_messages_are_bounded_and_canonical() {
        let message = json!({"protocol":PROTOCOL,"version":"1.0","type":"query","request_id":"界"})
            .to_string();
        let encoded = format!("{}:{message}\n", message.len());
        let double = encoded.repeat(2);
        let mut input = double.as_bytes();
        for _ in 0..2 {
            assert_eq!(frame(&mut input).unwrap()["request_id"], "界")
        }
        assert!(input.is_empty());
        for malformed in [
            "000:", "-1:", "1x:", "1000000:", "2:[]\n", "2:{}!", "2:{", "0:\n",
        ] {
            assert!(frame(malformed.as_bytes()).is_err())
        }
        assert!(frame(format!("0{encoded}").as_bytes()).is_err());
    }
    #[test]
    fn unique_sortable_ids() {
        let first = id().unwrap();
        assert_eq!(first.len(), 26);
        assert_ne!(first, id().unwrap());
        assert!(first.as_bytes()[0] <= b'7');
    }
}
