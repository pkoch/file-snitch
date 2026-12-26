use crate::{
    Paths,
    policy::{Enrollment, atomic_write},
    store,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub fn enroll(paths: &Paths, path: &Path) -> Result<()> {
    let path = path.canonicalize()?;
    ensure!(
        path.starts_with(&paths.home) && !path.starts_with(&paths.projection),
        "expected a file under HOME outside the projection"
    );
    ensure!(
        path.to_str().is_some() && path != paths.policy,
        "invalid enrollment target"
    );
    let _lock = paths.lock()?;
    let mut policy = paths.load()?;
    ensure!(
        !policy.enrollments.iter().any(|e| e.path == path),
        "already enrolled: {}",
        path.display()
    );
    #[cfg(target_os = "macos")]
    crate::services::check_launchd_pass(&paths.home)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let before = file.metadata()?;
    let object = store::Object::read(&file)?;
    let id = store::allocate_id()?;
    policy.enrollments.push(Enrollment {
        path: path.clone(),
        object_id: id.clone(),
    });
    store::put(&id, &object)?;
    if let Err(e) = paths.save(&policy) {
        store::remove(&id).with_context(|| {
            format!("policy save failed ({e}), could not remove pass:file-snitch/{id}")
        })?;
        return Err(e);
    }

    let evacuate = || -> Result<()> {
        let after = path.symlink_metadata()?;
        ensure!(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len()
                && before.modified()? == after.modified()?,
            "file changed during enrollment"
        );
        fs::remove_file(&path)?;
        Ok(())
    };
    if let Err(e) = evacuate() {
        policy.enrollments.pop();
        paths.save(&policy).with_context(|| {
            format!("failed to roll back enrollment after {e}, retained pass:file-snitch/{id}")
        })?;
        store::remove(&id)
            .with_context(|| format!("could not remove pass:file-snitch/{id} after {e}"))?;
        return Err(e);
    }
    eprintln!(
        "file-snitch: enrolled {} as {id} in {}",
        path.display(),
        paths.policy.display()
    );
    Ok(())
}

pub fn expected_link(target: &Path, destination: &Path) -> Result<bool> {
    match fs::read_link(target) {
        Ok(actual) if actual == destination => Ok(true),
        Ok(_) => bail!("unexpected symlink at {}", target.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("cannot replace {}", target.display())),
    }
}

fn begin(paths: &Paths, requested: &Path) -> Result<(Enrollment, PathBuf)> {
    let _lock = paths.lock()?;
    let mut p = paths.load()?;
    let absolute = std::path::absolute(requested)?;
    let parent = absolute
        .parent()
        .context("missing parent")?
        .canonicalize()?;
    let path = parent.join(absolute.file_name().context("missing filename")?);
    let index = p
        .enrollments
        .iter()
        .position(|e| e.path == path || e.path == absolute)
        .or_else(|| {
            let canonical = requested.canonicalize().ok()?;
            p.enrollments.iter().position(|e| e.path == canonical)
        })
        .with_context(|| format!("not enrolled: {}", requested.display()))?;
    let entry = p.enrollments.remove(index);
    let dest = paths.projection.join(&entry.object_id);
    if expected_link(&entry.path, &dest)? && dest.try_exists()? {
        eprintln!(
            "file-snitch: waiting for active projection to stop: {}",
            entry.path.display()
        );
    }
    let mut pending = paths.policy.as_os_str().to_owned();
    pending.push(format!(".pending-unenroll.{}", entry.object_id));
    let pending = PathBuf::from(pending);
    let record = serde_json::json!({"version":1,"path":entry.path,"object_id":entry.object_id});
    atomic_write(&pending, &serde_json::to_vec(&record)?)?;
    if let Err(e) = paths.save(&p) {
        fs::remove_file(&pending)?;
        return Err(e);
    }
    Ok((entry, pending))
}

fn restore(paths: &Paths, entry: &Enrollment) -> Result<()> {
    let dest = paths.projection.join(&entry.object_id);
    // A disconnect during unmount can briefly report ENOTCONN. Only a
    // definite absence allows us to restore the file.
    let start = Instant::now();
    loop {
        match dest.try_exists() {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {}
            Err(e) => return Err(e.into()),
        }
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "projection still active, stop it and retry"
        );
        thread::sleep(Duration::from_millis(100));
    }

    let _lock = paths.lock()?;
    let mut p = paths.load()?;
    ensure!(
        !p.enrollments
            .iter()
            .any(|e| e.path == entry.path || e.object_id == entry.object_id),
        "enrollment changed during restore"
    );
    let tmp = store::restore(&entry.object_id, &entry.path)?;
    if expected_link(&entry.path, &dest)? {
        fs::remove_file(&entry.path)?
    }
    tmp.persist_noclobber(&entry.path)?;
    if let Err(e) = store::remove(&entry.object_id) {
        fs::remove_file(&entry.path).context("could not roll back restored file")?;
        return Err(e);
    }
    // Restoration is committed. A cleanup failure must never re-enroll a deleted object.
    p.decisions.retain(|d| d.path != entry.path);
    if let Err(e) = paths.save(&p) {
        eprintln!("warn: failed to remove remembered decisions: {e}")
    }
    Ok(())
}

pub fn unenroll(paths: &Paths, requested: &Path) -> Result<()> {
    let (entry, pending) = begin(paths, requested)?;
    let result = restore(paths, &entry);
    if let Err(error) = &result {
        let _lock = paths.lock()?;
        let mut p = paths.load()?;
        ensure!(
            !p.enrollments
                .iter()
                .any(|e| e.path == entry.path || e.object_id == entry.object_id),
            "conflicting enrollment after {error}, see {}",
            pending.display()
        );
        p.enrollments.push(entry.clone());
        paths
            .save(&p)
            .with_context(|| format!("rollback failed after {error}, see {}", pending.display()))?;
    }
    if let Err(e) = fs::remove_file(&pending) {
        eprintln!("warn: could not remove {}: {e}", pending.display())
    }
    result?;
    eprintln!(
        "file-snitch: unenrolled {} from {}",
        entry.path.display(),
        paths.policy.display()
    );
    Ok(())
}
