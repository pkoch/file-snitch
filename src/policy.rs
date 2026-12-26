use crate::Paths;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allow,
    Deny,
    Prompt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    ReadLike,
    WriteCapable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Enrollment {
    pub path: PathBuf,
    pub object_id: String,
}

pub const UTC_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

pub fn timestamp(raw: &str) -> Result<DateTime<Utc>> {
    let date = NaiveDateTime::parse_from_str(raw, UTC_FORMAT)?;
    ensure!(
        date.format(UTC_FORMAT).to_string() == raw && !raw.ends_with(":60Z"),
        "expected UTC timestamp"
    );
    Ok(date.and_utc())
}

fn expiration<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    // Ask for the scalar spelling so YAML's other null aliases aren't accepted.
    let s = String::deserialize(d)?;
    if s == "null" {
        return Ok(None);
    }
    timestamp(&s).map(Some).map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Decision {
    pub executable_path: String,
    pub path: PathBuf,
    pub approval_class: Class,
    pub outcome: Outcome,
    #[serde(default, deserialize_with = "expiration")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl Decision {
    fn matches(&self, path: &Path, exe: &str, class: Class) -> bool {
        self.path == path && self.executable_path == exe && self.approval_class == class
    }
    pub fn expiry(&self) -> String {
        self.expires_at
            .map(|t| t.format(UTC_FORMAT).to_string())
            .unwrap_or_else(|| "null".into())
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Policy {
    version: u32,
    pub enrollments: Vec<Enrollment>,
    pub decisions: Vec<Decision>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            enrollments: vec![],
            decisions: vec![],
        }
    }
}

fn expand(home: &Path, path: &mut PathBuf) -> Result<()> {
    if let Ok(tail) = path.strip_prefix("~") {
        *path = home.join(tail)
    }
    ensure!(
        path.starts_with(home)
            && path != home
            && !path.components().any(|c| c == Component::ParentDir),
        "target must be under HOME: {}",
        path.display()
    );
    validate_text(path.to_str().context("invalid path")?)
}

fn validate_text(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && !s
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "invalid policy value"
    );
    Ok(())
}

pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    private_dir(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

impl Policy {
    pub fn parse(source: &str, home: &Path) -> Result<Self> {
        if source.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut policy: Self = serde_yaml_ng::from_str(source)?;
        ensure!(policy.version == 1, "unsupported policy version");
        let (mut targets, mut ids) = (HashSet::new(), HashSet::new());
        for e in &mut policy.enrollments {
            expand(home, &mut e.path)?;
            let id = &e.object_id;
            ensure!(
                !id.is_empty()
                    && !id.starts_with('.')
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                "invalid object ID"
            );
            ensure!(
                targets.insert(&e.path) && ids.insert(id),
                "duplicate enrollment path or object ID"
            );
        }
        for d in &mut policy.decisions {
            expand(home, &mut d.path)?;
            validate_text(&d.executable_path)?;
        }
        Ok(policy)
    }

    pub fn evaluate(
        &self,
        mode: Outcome,
        path: &Path,
        exe: Option<&str>,
        class: Class,
        now: DateTime<Utc>,
    ) -> Outcome {
        if let Some(exe) = exe {
            for decision in self.decisions.iter().rev() {
                if decision.matches(path, exe, class)
                    && decision.expires_at.is_none_or(|end| now < end)
                {
                    return decision.outcome;
                }
            }
        }
        if class == Class::ReadLike && mode != Outcome::Prompt {
            Outcome::Allow
        } else {
            mode
        }
    }

    pub fn upsert(&mut self, decision: Decision) {
        self.decisions.retain(|d| {
            !d.matches(
                &decision.path,
                &decision.executable_path,
                decision.approval_class,
            )
        });
        self.decisions.push(decision);
    }

    pub fn prune(&mut self, now: DateTime<Utc>) -> bool {
        let count = self.decisions.len();
        self.decisions
            .retain(|d| d.expires_at.is_none_or(|end| now < end));
        count != self.decisions.len()
    }

    // Preserve the v1 single-quoted format, including home-relative paths.
    fn yaml(&self, paths: &Paths) -> String {
        let mut s = String::from("version: 1\nenrollments:");
        if self.enrollments.is_empty() {
            s.push_str(" []")
        }
        for e in &self.enrollments {
            s += &format!(
                "\n  - path: {}\n    object_id: {}",
                quote(&paths.relative(&e.path)),
                quote(&e.object_id)
            );
        }
        s += "\ndecisions:";
        if self.decisions.is_empty() {
            s.push_str(" []")
        }
        for d in &self.decisions {
            let expiry = if d.expires_at.is_some() {
                quote(&d.expiry())
            } else {
                d.expiry()
            };
            s += &format!(
                "\n  - executable_path: {}\n    path: {}\n    approval_class: '{}'\n    outcome: '{}'\n    expires_at: {}",
                quote(&d.executable_path),
                quote(&paths.relative(&d.path)),
                d.approval_class.name(),
                d.outcome.name(),
                expiry
            );
        }
        s + "\n"
    }
}

impl Paths {
    pub fn source(&self) -> Result<String> {
        match fs::read_to_string(&self.policy) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
            result => result.with_context(|| format!("reading {}", self.policy.display())),
        }
    }

    pub fn load(&self) -> Result<Policy> {
        Policy::parse(&self.source()?, &self.home)
            .with_context(|| format!("invalid policy {}", self.policy.display()))
    }

    pub fn lock(&self) -> Result<File> {
        private_dir(self.policy.parent().context("missing policy directory")?)?;
        let mut path = self.policy.as_os_str().to_owned();
        path.push(".lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.lock()?;
        Ok(file)
    }

    pub fn save(&self, policy: &Policy) -> Result<()> {
        let yaml = policy.yaml(self);
        Policy::parse(&yaml, &self.home)?;
        atomic_write(&self.policy, yaml.as_bytes())
    }

    pub fn status(&self) -> Result<()> {
        let p = self.load()?;
        println!(
            "policy: {}\nenrollments: {}\ndecisions: {}",
            self.policy.display(),
            p.enrollments.len(),
            p.decisions.len()
        );
        println!(
            "projection: {}",
            if p.enrollments.is_empty() {
                "absent".into()
            } else {
                self.projection.display().to_string()
            }
        );
        for e in p.enrollments {
            println!(
                "enrollment: path={} object_id={} store_ref=pass:file-snitch/{}",
                e.path.display(),
                e.object_id,
                e.object_id
            );
        }
        for d in p.decisions {
            println!(
                "decision: executable_path={} path={} approval_class={} outcome={} expires_at={}",
                d.executable_path,
                d.path.display(),
                d.approval_class.name(),
                d.outcome.name(),
                d.expiry()
            );
        }
        Ok(())
    }
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Prompt => "prompt",
        }
    }
}
impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::ReadLike => "read_like",
            Self::WriteCapable => "write_capable",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Class::*;
    use Outcome::*;
    const DECISION: &str = "decisions:\n  - executable_path: /bin/cat\n    path: ~/secret\n    approval_class: read_like\n    outcome: deny\n    expires_at: ";
    fn parse(source: &str) -> Result<Policy> {
        Policy::parse(source, Path::new("/home/test"))
    }

    #[test]
    fn rejects_invalid_entries() {
        for id in ["", ".hidden", "a/b", "a b", "a:", "..", "日本"] {
            assert!(
                parse(&format!(
                    "enrollments: [{{path: ~/file, object_id: '{id}'}}]"
                ))
                .is_err()
            );
        }
        for path in [
            "relative",
            "../escape",
            "~/../escape",
            "/home/test2/file",
            "/home/test",
            "/etc/passwd",
        ] {
            assert!(parse(&format!("enrollments: [{{path: '{path}', object_id: id}}]")).is_err());
        }
        for second in [
            "path: ~/two, object_id: a",
            "path: /home/test/one, object_id: b",
        ] {
            assert!(
                parse(&format!(
                    "enrollments: [{{path: ~/one, object_id: a}}, {{{second}}}]"
                ))
                .is_err()
            );
        }
        assert!(parse("version: 2").is_err());
        assert!(parse("").unwrap().enrollments.is_empty());
    }
    #[test]
    fn strict_expiration() {
        for invalid in [
            "NULL",
            "Null",
            "~",
            "0",
            "1234567890",
            "2030-02-29T00:00:00Z",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00.5Z",
            "2024-01-01T00:00:60Z",
        ] {
            assert!(parse(&format!("{DECISION}{invalid}")).is_err(), "{invalid}");
        }
        for valid in ["null", "2024-02-29T01:02:03Z", "'2024-01-01T00:00:00Z'"] {
            parse(&format!("{DECISION}{valid}")).unwrap();
        }
    }
    #[test]
    fn decision_scope_expiry_and_upsert() {
        let mut p = parse(&format!("{DECISION}2030-01-01T00:00:00Z")).unwrap();
        let end = p.decisions[0].expires_at.unwrap();
        let path = Path::new("/home/test/secret");
        let before = end - Duration::from_secs(1);
        let cat = Some("/bin/cat");
        assert_eq!(p.evaluate(Allow, path, cat, ReadLike, before), Deny);
        assert_eq!(p.evaluate(Prompt, path, cat, WriteCapable, before), Prompt);
        assert_eq!(p.evaluate(Prompt, path, None, ReadLike, before), Prompt);
        assert_eq!(
            p.evaluate(Deny, path, Some("/other"), ReadLike, before),
            Allow
        );
        assert_eq!(p.evaluate(Deny, path, cat, WriteCapable, before), Deny);
        assert_eq!(
            p.evaluate(Allow, &path.join("child"), cat, ReadLike, before),
            Allow
        );
        assert_eq!(p.evaluate(Allow, path, cat, ReadLike, end), Allow);
        p.upsert(Decision {
            outcome: Allow,
            ..p.decisions[0].clone()
        });
        assert_eq!(p.decisions.len(), 1);
        assert_eq!(p.evaluate(Prompt, path, cat, ReadLike, before), Allow);
        assert!(!p.prune(before));
        assert!(p.prune(end));
        assert!(p.decisions.is_empty());
    }
    use std::time::Duration;
    #[test]
    fn lock_and_roundtrip() {
        let home = tempfile::tempdir().unwrap();
        let paths = crate::test_paths(home.path());
        let lock = paths.lock().unwrap();
        let second = File::open(home.path().join("policy.yml.lock")).unwrap();
        assert!(second.try_lock().is_err());
        let mut p = Policy::parse(&format!("{DECISION}null"), home.path()).unwrap();
        p.enrollments.push(Enrollment {
            path: home.path().join("a'b: c"),
            object_id: "123".into(),
        });
        paths.save(&p).unwrap();
        drop(lock);
        second.try_lock().unwrap();
        assert!(paths.source().unwrap().contains("'~/a''b: c'"));
        let saved = paths.load().unwrap();
        assert_eq!(saved.enrollments, p.enrollments);
        assert_eq!(saved.decisions[0].path, home.path().join("secret"));
    }
}
