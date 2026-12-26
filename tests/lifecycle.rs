use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};
use tempfile::{TempDir, tempdir};

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let home = tempdir().unwrap();
        let pass = home.path().join("pass");
        fs::write(
            &pass,
            r#"#!/bin/sh
set -eu
cd "$HOME"
case "$1" in
 show) test -f object && cat object ;;
 insert) test ! -f fail_insert && cat >object ;;
 rm) test ! -f fail_remove && rm object ;;
 *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(pass, fs::Permissions::from_mode(0o700)).unwrap();
        Self(home)
    }
    fn home(&self) -> &Path {
        self.0.path()
    }
    fn run(&self, args: &[&str], success: bool) -> Output {
        let result = Command::new(env!("CARGO_BIN_EXE_file-snitch"))
            .args(args)
            .current_dir(self.home())
            .env("HOME", self.home())
            .env("FILE_SNITCH_POLICY_PATH", self.home().join("policy.yml"))
            .env("FILE_SNITCH_PASS_BIN", self.home().join("pass"))
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{args:?} {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result
    }
    fn status(&self) -> String {
        String::from_utf8(self.run(&["status"], true).stdout).unwrap()
    }
}

#[test]
fn binary_round_trip_preserves_permissions_and_time() {
    let f = Fixture::new();
    let target = f.home().join("secret");
    let bytes: Vec<_> = (0..=255).cycle().take(240_000).collect();
    fs::write(&target, &bytes).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    let time = target.metadata().unwrap().modified().unwrap();
    f.run(&["enroll", "secret"], true);
    assert!(!target.exists());
    assert!(f.status().contains("enrollments: 1"));
    f.run(&["unenroll", "secret"], true);
    assert_eq!(fs::read(&target).unwrap(), bytes);
    assert_eq!(
        target.metadata().unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(target.metadata().unwrap().modified().unwrap(), time);
    assert!(!f.home().join("object").exists());
}

#[test]
fn enrollment_is_recoverable_across_failed_store_operations() {
    let f = Fixture::new();
    let target = f.home().join("secret");
    fs::write(&target, "seed").unwrap();
    fs::write(f.home().join("fail_insert"), "").unwrap();
    f.run(&["enroll", "secret"], false);
    assert_eq!(fs::read(&target).unwrap(), b"seed");
    assert!(f.status().contains("enrollments: 0"));
    fs::remove_file(f.home().join("fail_insert")).unwrap();
    f.run(&["enroll", "secret"], true);
    fs::write(f.home().join("fail_remove"), "").unwrap();
    f.run(&["unenroll", "secret"], false);
    assert!(f.status().contains("enrollments: 1"));
    assert!(!target.exists());
    fs::remove_file(f.home().join("fail_remove")).unwrap();
    f.run(&["unenroll", "secret"], true);
    assert_eq!(fs::read(&target).unwrap(), b"seed");
}

#[test]
fn conflicting_target_is_never_overwritten() {
    let f = Fixture::new();
    let target = f.home().join("secret");
    fs::write(&target, "seed").unwrap();
    f.run(&["enroll", "secret"], true);
    fs::write(&target, "new").unwrap();
    f.run(&["unenroll", "secret"], false);
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert!(f.status().contains("enrollments: 1"));
    assert!(f.home().join("object").exists());
}

#[test]
fn size_limit_includes_encoding() {
    let f = Fixture::new();
    let target = f.home().join("secret");
    fs::write(&target, vec![0; 800_000]).unwrap();
    f.run(&["enroll", "secret"], false);
    assert!(target.exists());
    assert!(!f.home().join("object").exists());
    assert!(f.status().contains("enrollments: 0"));
}

#[test]
fn invalid_policy_does_not_touch_store_or_target() {
    let f = Fixture::new();
    fs::write(f.home().join("policy.yml"), "version: 3").unwrap();
    fs::write(f.home().join("secret"), "seed").unwrap();
    f.run(&["enroll", "secret"], false);
    assert!(!f.home().join("object").exists());
    assert_eq!(fs::read(f.home().join("secret")).unwrap(), b"seed");
}

#[test]
fn oversized_legacy_payload_is_recovered_without_truncation() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let f = Fixture::new();
    let target = f.home().join("secret");
    fs::write(&target, "seed").unwrap();
    f.run(&["enroll", "secret"], true);
    let path = f.home().join("object");
    let mut payload: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let large: Vec<_> = (0..=255).cycle().take(1_100_000).collect();
    payload["content_base64"] = serde_json::Value::String(STANDARD.encode(&large));
    fs::write(&path, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();
    f.run(&["unenroll", "secret"], true);
    assert_eq!(fs::read(target).unwrap(), large);
    assert!(!path.exists());
}
