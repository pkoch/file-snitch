use crate::{
    Paths, VERSION, agent, fuse,
    policy::{Policy, atomic_write},
    services, store,
};
use anyhow::{Result, ensure};
use std::{
    env, fs, io,
    path::Path,
    process::{Command, Stdio},
};

fn target(path: &Path, expected: &Path) -> io::Result<String> {
    let p = path.display();
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Ok(format!("ok: target path currently absent: {p}"))
        }
        Err(e) => Err(e),
        Ok(m) if m.is_symlink() => {
            let actual = fs::read_link(path)?;
            if actual != expected {
                Ok(format!(
                    "error: target path points at an unexpected symlink target: {p} -> {} (expected {})",
                    actual.display(),
                    expected.display()
                ))
            } else if !actual.try_exists()? {
                Ok(format!(
                    "error: target path is a dangling enrolled-target symlink: {p} -> {}\nhint: start file-snitch run",
                    expected.display()
                ))
            } else if !actual.metadata()?.is_file() {
                Ok(format!("error: target is not a regular file: {p}"))
            } else {
                Ok(format!("ok: target path is projected: {p}"))
            }
        }
        Ok(m) if m.is_file() => Ok(format!("warn: target path currently exists: {p}")),
        Ok(_) => Ok(format!("error: target path has unsupported type: {p}")),
    }
}

fn tool_version(command: &Path) -> String {
    Command::new(command)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(String::from)
        })
        .unwrap_or_else(|| "unavailable".into())
}

fn dossier(paths: &Paths, p: &Policy, report: &str, path: &Path) -> Result<()> {
    let mut body = format!(
        "# File Snitch Debug Dossier\n\n- generated_at_unix: {}\n- executable: `{}`\n- file_snitch: `{VERSION}`\n- os: `{}`\n- arch: `{}`\n- policy: `{}`\n- agent_socket: `{}`\n- pass_command: `{}`\n\n",
        chrono::Utc::now().timestamp(),
        env::current_exe()?.display(),
        env::consts::OS,
        env::consts::ARCH,
        paths.policy.display(),
        paths.socket.display(),
        store::command().display()
    );
    body += &format!(
        "## Tool Versions\n\n- pass: {}\n- gpg: {}\n\n## Policy Summary\n\n- enrollments: {}\n- decisions: {}\n- store_backend: `pass`\n\n",
        tool_version(&store::command()),
        tool_version(Path::new("gpg")),
        p.enrollments.len(),
        p.decisions.len()
    );
    if !p.enrollments.is_empty() {
        body += "### Enrollments\n\n"
    }
    for e in &p.enrollments {
        body += &format!(
            "- path: `{}` object_id: `{}` store_ref: `pass:file-snitch/{}`\n",
            e.path.display(),
            e.object_id,
            e.object_id
        );
    }
    if !p.decisions.is_empty() {
        body += "\n### Durable Decisions\n\n"
    }
    for d in &p.decisions {
        body += &format!(
            "- executable_path: `{}` path: `{}` approval_class: `{}` outcome: `{}` expires_at: `{}`\n",
            d.executable_path,
            d.path.display(),
            d.approval_class.name(),
            d.outcome.name(),
            d.expiry()
        );
    }
    body += &format!("\n## Doctor Output\n\n```text\n{report}\n```\n");
    atomic_write(
        &std::path::absolute(path)?,
        body.replace(&*paths.home.to_string_lossy(), "~").as_bytes(),
    )
}

pub fn check(paths: &Paths, export: Option<&Path>) -> Result<()> {
    let p = paths.load()?;
    let projection = if p.enrollments.is_empty() {
        "absent".into()
    } else {
        paths.projection.display().to_string()
    };
    let mut lines = vec![
        format!("policy: ok ({})", paths.policy.display()),
        format!(
            "projection: {projection} for {} enrollments",
            p.enrollments.len()
        ),
        "store_limit: pass JSON/base64 payload <= 1 MiB".into(),
    ];
    lines.push(match fuse::version() {
        Ok(v) => format!("ok: FUSE runtime is available: {v}"),
        Err(e) => format!("error: FUSE runtime is unavailable: {e}"),
    });
    let pass = store::command();
    if Command::new(&pass)
        .arg("ls")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        lines.push(format!("ok: pass backend is usable: {}", pass.display()));
    } else {
        lines.push(format!("error: pass backend is not usable: {}\nhint: run `pass ls` and check GPG and GNUPGHOME",pass.display()));
    }
    let socket = paths.socket.display();
    lines.push(match paths.socket.try_exists(){
        Ok(false)=>format!("warn: agent socket path is absent: {socket}\nhint: start `file-snitch agent` or install the per-user agent service"),
        Ok(true)=>match agent::probe(&paths.socket){
            Ok(())=>format!("ok: agent socket is reachable: {socket}"),
            Err(e)=>format!("error: agent socket is unreachable: {socket}: {e}")
        },
        Err(e)=>format!("error: cannot inspect agent socket: {socket}: {e}")
    });
    let (ui, key, helper) = if cfg!(target_os = "macos") {
        ("macos-ui", "FILE_SNITCH_OSASCRIPT_BIN", "osascript")
    } else {
        ("linux-ui", "FILE_SNITCH_ZENITY_BIN", "zenity")
    };
    let helper = crate::env_path(key).unwrap_or_else(|| helper.into());
    lines.push(if services::resolve(&helper).is_ok(){format!("ok: {ui} helper is available: {}",helper.display())}
        else{format!("warn: {ui} helper is not available: {}\nhint: install the helper or use --frontend terminal-pinentry",helper.display())});
    match services::diagnostics(&paths.home) {
        Ok(report) => lines.extend(report),
        Err(e) => lines.push(format!("error: service checks failed: {e}")),
    }
    if lines
        .iter()
        .any(|line| line.contains("service") && line.starts_with("error:"))
    {
        lines.push("hint: reinstall with `file-snitch services install`".into());
    }
    for e in &p.enrollments {
        let parent = e.path.parent().unwrap();
        if !parent.is_dir() {
            lines.push(format!(
                "error: parent directory missing: {}",
                parent.display()
            ))
        }
        let reference = format!("pass:file-snitch/{}", e.object_id);
        lines.push(match store::load(&e.object_id){
            Ok(_)=>format!("ok: guarded object exists in store: {reference}"),
            Err(err)=>format!("error: cannot load {reference}: {err}\nhint: check pass and GPG. Use unenroll for oversized objects.")
        });
        lines.push(
            target(&e.path, &paths.projection.join(&e.object_id)).unwrap_or_else(|err| {
                format!(
                    "error: target path could not be inspected: {}: {err}",
                    e.path.display()
                )
            }),
        );
    }
    for d in &p.decisions {
        if !p.enrollments.iter().any(|e| e.path == d.path) {
            lines.push(format!(
                "error: decision path is not enrolled: executable_path={} path={}",
                d.executable_path,
                d.path.display()
            ));
        }
    }
    let report = lines.join("\n");
    println!("{report}");
    if let Some(path) = export {
        dossier(paths, &p, &report, path)?
    }
    ensure!(
        !lines.iter().any(|s| s.starts_with("error:")),
        "doctor found actionable problems"
    );
    Ok(())
}
