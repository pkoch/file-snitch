use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD, read::DecoderReader};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, FileTimes, Permissions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

pub const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    version: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime_nsec: i128,
    pub mtime_nsec: i128,
    #[serde(rename = "content_base64", with = "content")]
    pub data: Vec<u8>,
}

mod content {
    use super::*;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(serde::de::Error::custom)
    }
}

pub fn now() -> i128 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap().into()
}

impl Object {
    pub fn empty(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            version: 1,
            mode: mode & 0o777,
            uid,
            gid,
            atime_nsec: now(),
            mtime_nsec: now(),
            data: vec![],
        }
    }

    pub fn read(file: &File) -> Result<Self> {
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.uid() == unsafe { libc::getuid() },
            "expected a user-owned regular file"
        );
        let mut object = Self::empty(m.mode(), m.uid(), m.gid());
        object.atime_nsec = i128::from(m.atime()) * 1_000_000_000 + i128::from(m.atime_nsec());
        object.mtime_nsec = i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec());
        file.take(LIMIT as u64 + 1).read_to_end(&mut object.data)?;
        ensure!(object.data.len() <= LIMIT, "guarded file exceeds 1 MiB");
        Ok(object)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        // Parser diagnostics may contain fragments of a secret.
        let obj: Self =
            serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid pass payload"))?;
        ensure!(obj.version == 1, "unsupported pass object version");
        Ok(obj)
    }

    fn restore_metadata(&self, file: &File) -> Result<()> {
        fn time(ns: i128) -> Result<std::time::SystemTime> {
            let delta = Duration::from_nanos(ns.unsigned_abs().try_into()?);
            if ns < 0 {
                UNIX_EPOCH.checked_sub(delta)
            } else {
                UNIX_EPOCH.checked_add(delta)
            }
            .context("invalid timestamp")
        }
        // The temporary file is still private and its descriptor is borrowed only here.
        if unsafe { libc::fchown(file.as_raw_fd(), self.uid, self.gid) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        file.set_permissions(Permissions::from_mode(self.mode & 0o777))?;
        file.set_times(
            FileTimes::new()
                .set_accessed(time(self.atime_nsec)?)
                .set_modified(time(self.mtime_nsec)?),
        )?;
        file.sync_all()?;
        Ok(())
    }
}

pub fn command() -> PathBuf {
    crate::env_path("FILE_SNITCH_PASS_BIN").unwrap_or_else(|| "pass".into())
}

fn pass(args: &[&str], id: &str) -> Command {
    let mut cmd = Command::new(command());
    cmd.args(args)
        .arg(format!("file-snitch/{id}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn show<T>(
    id: &str,
    read: impl FnOnce(BufReader<std::process::ChildStdout>) -> Result<T>,
) -> Result<T> {
    let mut child = pass(&["show"], id)
        .stdout(Stdio::piped())
        .spawn()
        .context("starting pass show")?;
    let result = read(BufReader::new(child.stdout.take().unwrap()));
    let status = child.wait()?;
    ensure!(
        status.success() || result.is_err(),
        "pass show failed for file-snitch/{id}"
    );
    result
}

pub fn load(id: &str) -> Result<Object> {
    show(id, |reader| {
        let mut bytes = Vec::new();
        reader.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= LIMIT,
            "guarded object exceeds pass payload limit (1 MiB)"
        );
        Object::decode(&bytes)
    })
}

pub fn allocate_id() -> Result<String> {
    loop {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
        let id = format!("{:032x}", u128::from_be_bytes(bytes));
        match pass(&["show"], &id).status()?.code() {
            Some(1) => return Ok(id),
            Some(0) => continue,
            _ => bail!("pass show failed checking object ID"),
        }
    }
}

pub fn put(id: &str, object: &Object) -> Result<()> {
    let bytes = serde_json::to_vec(object)?;
    ensure!(
        bytes.len() <= LIMIT,
        "guarded object exceeds pass payload limit (1 MiB including JSON/base64)"
    );
    let mut child = pass(&["insert", "--multiline", "--force"], id)
        .stdin(Stdio::piped())
        .spawn()?;
    let result = child.stdin.take().unwrap().write_all(&bytes);
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "pass insert failed");
    Ok(())
}

pub fn remove(id: &str) -> Result<()> {
    ensure!(
        pass(&["rm", "--force"], id).status()?.success(),
        "pass rm failed"
    );
    Ok(())
}

pub fn restore(id: &str, target: &Path) -> Result<NamedTempFile> {
    let mut tmp = NamedTempFile::new_in(target.parent().context("invalid target")?)?;
    let object = show(id, |mut reader| {
        let mut bytes = Vec::new();
        reader
            .by_ref()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            // Replay the prefix without asking pass to decrypt the object twice.
            return decode_to(bytes.as_slice().chain(reader), &mut tmp);
        }
        let obj = Object::decode(&bytes)?;
        tmp.write_all(&obj.data)?;
        Ok(obj)
    })?;
    object.restore_metadata(tmp.as_file())?;
    Ok(tmp)
}

// Recovery can exceed the normal payload cap. Stream the unescaped base64
// emitted by both writers and validate the remaining JSON as an empty object.
fn decode_to(mut input: impl BufRead, out: &mut impl Write) -> Result<Object> {
    let mut json = Vec::new();
    loop {
        ensure!(json.len() < LIMIT, "oversized object metadata");
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        json.push(byte[0]);
        if byte[0] != b'"' {
            continue;
        }
        let mut end = json.len() - 1;
        while end > 0 && json[end - 1].is_ascii_whitespace() {
            end -= 1
        }
        if end == 0 || json[end - 1] != b':' {
            continue;
        }
        end -= 1;
        while end > 0 && json[end - 1].is_ascii_whitespace() {
            end -= 1
        }
        if json[..end].ends_with(br#""content_base64""#) {
            break;
        }
    }
    let mut encoded = Vec::with_capacity(8192);
    loop {
        let chunk = input.fill_buf()?;
        ensure!(!chunk.is_empty(), "incomplete pass payload");
        let n = chunk.iter().position(|&b| b == b'"').unwrap_or(chunk.len());
        let done = n < chunk.len();
        let take = n.min(8192);
        let done = done && take == n;
        encoded.extend_from_slice(&chunk[..take]);
        input.consume(take);
        let len = if done {
            encoded.len()
        } else {
            encoded.len().saturating_sub(4) / 4 * 4
        };
        if !done {
            ensure!(!encoded[..len].contains(&b'='), "invalid base64 padding")
        }
        io::copy(&mut DecoderReader::new(&encoded[..len], &STANDARD), out)?;
        encoded.drain(..len);
        if done {
            break;
        }
    }
    input.take(LIMIT as u64 + 1).read_to_end(&mut json)?;
    ensure!(json.len() <= LIMIT, "oversized object metadata");
    Object::decode(&json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_v1_binary_payload() {
        let payload=br#"{"version":1,"mode":384,"uid":10,"gid":11,"atime_nsec":-123,"mtime_nsec":1234,"content_base64":"AP8K"}"#;
        let object = Object::decode(payload).unwrap();
        assert_eq!(object.data, [0, 255, 10]);
        assert_eq!(serde_json::to_vec(&object).unwrap(), payload);
        for size in 1..16 {
            let mut out = vec![];
            let metadata =
                decode_to(BufReader::with_capacity(size, &payload[..]), &mut out).unwrap();
            assert_eq!(object.data, out);
            assert_eq!(metadata.atime_nsec, -123);
        }
    }
    #[test]
    fn recovery_streams_oversized_objects() {
        let mut obj = Object::empty(0o600, 1, 1);
        obj.data = vec![42; LIMIT + 1];
        let payload = serde_json::to_vec(&obj).unwrap();
        let mut out = vec![];
        decode_to(BufReader::with_capacity(257, payload.as_slice()), &mut out).unwrap();
        assert_eq!(out, obj.data);
    }
    #[test]
    fn invalid_recovery_objects_are_rejected() {
        let mut obj = Object::empty(0o600, 1, 1);
        obj.data = vec![42];
        let payload = serde_json::to_string(&obj).unwrap();
        for bad in [
            payload.replace("Kg==", "not!"),
            payload.replace("Kg==", "Kg==AAAA"),
            payload.replace("version\":1", "version\":2"),
            payload[..payload.len() - 1].to_owned(),
        ] {
            assert!(decode_to(bad.as_bytes(), &mut vec![]).is_err());
        }
    }
}
