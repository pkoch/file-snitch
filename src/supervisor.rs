use crate::{
    Paths,
    enrollment::expected_link,
    filesystem::Model,
    fuse,
    policy::{Enrollment, Outcome, private_dir},
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use notify::{EventKind, RecursiveMode, Watcher};
use std::{
    env, fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{atomic::Ordering, mpsc},
    thread,
    time::Duration,
};

const CHILD: &str = "FILE_SNITCH_INTERNAL_PROJECTION_CHILD";

fn unmount(root: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    let status = Command::new("fusermount3").arg("-u").arg(root).status()?;
    #[cfg(target_os = "macos")]
    let status = Command::new("umount").arg(root).status()?;
    ensure!(
        status.success(),
        "unmount of {} failed: {status}",
        root.display()
    );
    Ok(())
}

fn project(paths: Paths, mode: Outcome) -> Result<()> {
    let lock = paths.lock()?;
    let model = Model::load(paths.clone(), mode)?;
    if model.nodes.is_empty() {
        return Ok(());
    }
    if let Err(e) = fs::metadata(&paths.projection)
        && matches!(e.raw_os_error(), Some(libc::ENOTCONN | libc::ENODEV))
    {
        eprintln!(
            "warn: recovering stale mount at {}",
            paths.projection.display()
        );
        unmount(&paths.projection)?;
    }
    private_dir(&paths.projection)?;
    ensure!(
        fs::read_dir(&paths.projection)?.next().is_none(),
        "projection directory is not empty"
    );
    let mut created = Vec::new();
    let result = (|| {
        for node in model.nodes.values() {
            let e = node.entry.as_ref().unwrap();
            let dest = paths.projection.join(&e.object_id);
            if !expected_link(&e.path, &dest)? {
                symlink(&dest, &e.path)?;
                created.push((e.path.clone(), dest));
            }
        }
        drop(lock);
        fuse::mount(&paths.projection, model)
    })();
    if result.is_err() {
        for (link, dest) in created {
            if matches!(expected_link(&link, &dest), Ok(true))
                && let Err(e) = fs::remove_file(&link)
            {
                eprintln!("warn: failed to remove {}: {e}", link.display())
            }
        }
    }
    result
}

struct Worker {
    child: Child,
    root: PathBuf,
    entries: Vec<Enrollment>,
}

impl Worker {
    fn start(paths: &Paths, mode: Outcome, entries: Vec<Enrollment>) -> Result<Self> {
        let child = Command::new(env::current_exe()?)
            .args(["run", mode.name(), "--policy"])
            .arg(&paths.policy)
            .env(CHILD, "1")
            .spawn()?;
        Ok(Self {
            child,
            root: paths.projection.clone(),
            entries,
        })
    }

    fn wait(&mut self) -> bool {
        for _ in 0..20 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        // As long as Child hasn't been reaped this PID cannot be reused.
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGINT);
        }
        if self.wait() {
            return;
        }
        if let Err(e) = unmount(&self.root) {
            eprintln!("warn: projection unmount failed: {e}");
        }
        if !self.wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn watch(path: &Path, tx: mpsc::SyncSender<()>) -> Result<notify::RecommendedWatcher> {
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if !matches!(
            event,
            Ok(notify::Event {
                kind: EventKind::Access(_),
                ..
            })
        ) {
            let _ = tx.try_send(());
        }
    })?;
    watcher.watch(path, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}

fn reconcile(
    paths: &Paths,
    mode: Outcome,
    worker: &mut Option<Worker>,
) -> Result<Option<chrono::DateTime<Utc>>> {
    let lock = paths.lock()?;
    let mut policy = paths.load()?;
    if policy.prune(Utc::now()) {
        paths.save(&policy)?
    }
    drop(lock);
    let expiry = policy.decisions.iter().filter_map(|d| d.expires_at).min();
    if worker
        .as_ref()
        .is_some_and(|w| w.entries == policy.enrollments)
    {
        return Ok(expiry);
    }
    *worker = None;
    if !policy.enrollments.is_empty() {
        *worker = Some(Worker::start(paths, mode, policy.enrollments)?);
    }
    Ok(expiry)
}

pub fn run(paths: Paths, mode: Outcome) -> Result<()> {
    if env::var(CHILD).as_deref() == Ok("1") {
        return project(paths, mode);
    }
    let stop = crate::stopping()?;
    let parent = paths.policy.parent().context("missing policy directory")?;
    private_dir(parent)?;
    let (tx, rx) = mpsc::sync_channel(1);
    let _watch = watch(parent, tx.clone());
    let mut worker: Option<Worker> = None;
    let mut previous = None;
    let mut expiry = None;
    while !stop.load(Ordering::Relaxed) {
        if let Some(w) = &mut worker
            && let Some(status) = w.child.try_wait()?
        {
            eprintln!("warn: projection exited ({status}), retrying");
            worker = None;
            previous = None;
            thread::sleep(Duration::from_millis(500));
        }
        // Compare the entire source as a fallback for missing events, including
        // changes that preserve both file size and modification time.
        let update = (|| -> Result<()> {
            let source = paths.source()?;
            if previous.as_ref() != Some(&source) || expiry.is_some_and(|end| Utc::now() >= end) {
                expiry = reconcile(&paths, mode, &mut worker)?;
                previous = Some(source);
            }
            Ok(())
        })();
        if let Err(e) = update {
            eprintln!("warn: policy reconciliation failed: {e:#}")
        }
        let _ = rx.recv_timeout(Duration::from_millis(200));
    }
    Ok(())
}
