//! Projection state. The Rust FUSE bridge serializes callbacks to this model. Handles
//! are opaque IDs, never pointers into the map or the policy snapshot.
use crate::{
    Paths, agent,
    policy::{Class, Enrollment, Outcome, Policy, private_dir},
    store::{self, Object},
};
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

pub type State = Mutex<Model>;
pub type FsResult<T = i32> = Result<T, i32>;

pub struct Caller<'a> {
    pub path: &'a str,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exe: Option<String>,
}

impl Caller<'_> {
    pub fn audit(&self, action: &str, path: &str, result: i32, detail: Value) {
        #[derive(Serialize)]
        struct Event<'a> {
            action: &'a str,
            path: &'a str,
            result: i32,
            timestamp: Value,
            pid: u32,
            uid: u32,
            gid: u32,
            executable_path: Option<&'a str>,
            #[serde(flatten)]
            detail: Value,
        }
        let now = Utc::now();
        let event = Event {
            action,
            path,
            result,
            timestamp: json!({"sec":now.timestamp(),"nsec":now.timestamp_subsec_nanos()}),
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
            executable_path: self.exe.as_deref(),
            detail,
        };
        let mut output = io::stdout().lock();
        if let Err(e) = serde_json::to_writer(&mut output, &event)
            .and_then(|_| output.write_all(b"\n").map_err(serde_json::Error::io))
        {
            eprintln!("warn: audit write failed: {e}")
        }
    }
}

pub struct Node {
    pub object: Object,
    pub entry: Option<Enrollment>,
    pub inode: u64,
    pub changed: i128,
}

struct Grant {
    anchor: Option<File>,
    pid: u32,
    inode: u64,
    access: i32,
}

struct Evaluation {
    outcome: Outcome,
    path: PathBuf,
    audit_path: String,
    display: String,
    can_ask: bool,
}

pub struct Model {
    pub nodes: BTreeMap<String, Node>,
    next_inode: u64,
    next_handle: u64,
    grants: HashMap<u64, Grant>,
    paths: Paths,
    mode: Outcome,
    source: String,
    policy: Policy,
}

fn transient(path: &str) -> bool {
    path.starts_with("/._") && path.len() > 3 && !path[1..].contains('/')
}

fn label(operation: &str, flags: i32) -> String {
    let mut s = format!(
        "{operation} {}",
        match flags & libc::O_ACCMODE {
            libc::O_RDWR => "O_RDWR",
            libc::O_WRONLY => "O_WRONLY",
            _ => "O_RDONLY",
        }
    );
    for (bit, name) in [
        (libc::O_APPEND, "|O_APPEND"),
        (libc::O_CREAT, "|O_CREAT"),
        (libc::O_EXCL, "|O_EXCL"),
        (libc::O_TRUNC, "|O_TRUNC"),
    ] {
        if flags & bit != 0 {
            s += name
        }
    }
    s
}

fn io_error(e: anyhow::Error) -> i32 {
    eprintln!("warn: projection: {e:#}");
    e.downcast_ref::<io::Error>()
        .and_then(io::Error::raw_os_error)
        .unwrap_or(libc::EIO)
}

impl Model {
    #[cfg(test)]
    pub fn set_mode(&mut self, mode: Outcome) {
        self.mode = mode;
    }
    pub fn load(paths: Paths, mode: Outcome) -> anyhow::Result<Self> {
        let source = paths.source()?;
        let policy = Policy::parse(&source, &paths.home)?;
        let mut nodes = BTreeMap::new();
        for (index, e) in policy.enrollments.iter().enumerate() {
            let object = store::load(&e.object_id)?;
            nodes.insert(
                format!("/{}", e.object_id),
                Node {
                    inode: index as u64 + 2,
                    changed: object.mtime_nsec,
                    object,
                    entry: Some(e.clone()),
                },
            );
        }
        Ok(Self {
            next_handle: 1,
            next_inode: nodes.len() as u64 + 2,
            nodes,
            paths,
            mode,
            policy,
            source,
            grants: HashMap::new(),
        })
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        let source = self.paths.source()?;
        if self.source != source {
            self.policy = Policy::parse(&source, &self.paths.home)?;
            self.source = source;
        }
        Ok(())
    }

    fn evaluate(&mut self, c: &Caller, class: Class, label: &str) -> Evaluation {
        if let Err(e) = self.refresh() {
            eprintln!("warn: retaining previous policy: {e}")
        }
        let path = self
            .nodes
            .get(c.path)
            .and_then(|n| n.entry.as_ref())
            .map(|e| e.path.as_path())
            .unwrap_or(Path::new(c.path));
        Evaluation {
            outcome: self
                .policy
                .evaluate(self.mode, path, c.exe.as_deref(), class, Utc::now()),
            path: path.to_path_buf(),
            audit_path: format!("{label} {}", path.display()),
            display: format!("{label} {}", self.paths.relative(path)),
            can_ask: self.mode == Outcome::Prompt,
        }
    }

    pub fn open(state: &State, c: &Caller, flags: i32) -> FsResult<u64> {
        let mut model = state.lock().unwrap();
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        let class = if flags & (libc::O_ACCMODE | libc::O_TRUNC) == 0 {
            Class::ReadLike
        } else {
            Class::WriteCapable
        };
        model = authorize(state, model, c, class, "open", &label("open", flags))?;
        // A prompt releases the model lock, so revalidate the node before use.
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        let anchor = model.nodes[c.path]
            .entry
            .as_ref()
            .map(|_| model.anchor(c.path))
            .transpose()?;
        if flags & libc::O_TRUNC != 0 && flags & libc::O_ACCMODE != libc::O_RDONLY {
            model.modify(c.path, true, |o| o.data.clear())?;
        }
        Ok(model.grant(c, flags, anchor))
    }

    fn grant(&mut self, c: &Caller, flags: i32, anchor: Option<File>) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.grants.insert(
            handle,
            Grant {
                pid: c.pid,
                inode: self.nodes[c.path].inode,
                access: flags & libc::O_ACCMODE,
                anchor,
            },
        );
        handle
    }

    pub fn lock_file(&self, handle: u64) -> FsResult<&File> {
        self.grants
            .get(&handle)
            .and_then(|g| g.anchor.as_ref())
            .ok_or(libc::EBADF)
    }

    pub fn release(&mut self, handle: u64) {
        self.grants.remove(&handle);
    }

    fn check<'a>(
        state: &'a State,
        model: MutexGuard<'a, Model>,
        c: &Caller,
        handle: u64,
        write: bool,
        truncate: bool,
    ) -> FsResult<MutexGuard<'a, Model>> {
        let inode = model.nodes.get(c.path).ok_or(libc::ENOENT)?.inode;
        let matches = |g: &Grant| g.pid == c.pid && g.inode == inode;
        if let Some(g) = model.grants.get(&handle).filter(|g| matches(g)) {
            let required = if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            };
            return if g.access == libc::O_RDWR || g.access == required {
                Ok(model)
            } else {
                Err(libc::EBADF)
            };
        }
        // macFUSE can omit the handle on truncate.
        if truncate
            && handle == 0
            && model
                .grants
                .values()
                .any(|g| matches(g) && g.access != libc::O_RDONLY)
        {
            return Ok(model);
        }
        let (class, label) = if write {
            (Class::WriteCapable, "write")
        } else {
            (Class::ReadLike, "read")
        };
        authorize(state, model, c, class, "open", label)
    }

    pub fn read(
        state: &State,
        c: &Caller,
        handle: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> FsResult<usize> {
        let model = state.lock().unwrap();
        let mut model = Self::check(state, model, c, handle, false, false)?;
        let object = &mut model.nodes.get_mut(c.path).ok_or(libc::ENOENT)?.object;
        object.atime_nsec = store::now();
        let bytes = object.data.get(offset as usize..).unwrap_or_default();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    // Publish a replacement only after pass accepts it. Errors leave the live
    // contents and timestamps untouched.
    fn modify(&mut self, path: &str, content: bool, change: impl FnOnce(&mut Object)) -> FsResult {
        let node = self.nodes.get_mut(path).ok_or(libc::ENOENT)?;
        let mut candidate = node.object.clone();
        change(&mut candidate);
        let now = store::now();
        if content {
            candidate.mtime_nsec = now
        }
        if let Some(entry) = &node.entry {
            store::put(&entry.object_id, &candidate).map_err(io_error)?
        }
        node.object = candidate;
        node.changed = now;
        Ok(0)
    }

    pub fn write(state: &State, c: &Caller, handle: u64, offset: u64, bytes: &[u8]) -> FsResult {
        let model = state.lock().unwrap();
        let mut model = Self::check(state, model, c, handle, true, false)?;
        let start = usize::try_from(offset).map_err(|_| libc::EFBIG)?;
        let end = start
            .checked_add(bytes.len())
            .filter(|&n| n <= store::LIMIT)
            .ok_or(libc::EFBIG)?;
        model.modify(c.path, true, |o| {
            if end > o.data.len() {
                o.data.resize(end, 0)
            }
            o.data[start..end].copy_from_slice(bytes);
        })?;
        Ok(bytes.len() as i32)
    }

    pub fn truncate(state: &State, c: &Caller, handle: u64, size: u64) -> FsResult {
        let model = state.lock().unwrap();
        let mut model = Self::check(state, model, c, handle, true, true)?;
        if size > store::LIMIT as u64 {
            return Err(libc::EFBIG);
        }
        model.modify(c.path, true, |o| o.data.resize(size as usize, 0))
    }

    pub fn metadata(state: &State, c: &Caller, change: impl FnOnce(&mut Object)) -> FsResult {
        let model = state.lock().unwrap();
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        let mut model = authorize(state, model, c, Class::WriteCapable, "metadata", "metadata")?;
        model.modify(c.path, false, change)
    }

    pub fn anchor(&self, path: &str) -> FsResult<File> {
        let e = self
            .nodes
            .get(path)
            .and_then(|n| n.entry.as_ref())
            .ok_or(libc::ENOENT)?;
        let dir = self.paths.runtime.join("lock-anchors");
        private_dir(&dir).map_err(io_error)?;
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(format!("{}.lock", e.object_id)))
            .map_err(|e| io_error(e.into()))
    }

    pub fn xattr(state: &State, c: &Caller) -> FsResult<File> {
        let model = state.lock().unwrap();
        let model = authorize(state, model, c, Class::WriteCapable, "metadata", "xattr")?;
        model.anchor(c.path)
    }

    pub fn create(state: &State, c: &Caller, mode: u32, flags: i32) -> FsResult<u64> {
        let mut model = state.lock().unwrap();
        if model.nodes.contains_key(c.path) {
            return Err(libc::EEXIST);
        }
        if !transient(c.path) {
            return Err(libc::EOPNOTSUPP);
        }
        model = authorize(
            state,
            model,
            c,
            Class::WriteCapable,
            "create",
            &label("create", flags),
        )?;
        // Revalidate in case another callback created this path during a prompt.
        if model.nodes.contains_key(c.path) {
            return Err(libc::EEXIST);
        }
        let inode = model.next_inode;
        model.next_inode += 1;
        model.nodes.insert(
            c.path.into(),
            Node {
                inode,
                object: Object::empty(mode, c.uid, c.gid),
                changed: store::now(),
                entry: None,
            },
        );
        Ok(model.grant(c, flags, None))
    }

    pub fn rename(state: &State, c: &Caller, to: &str) -> FsResult {
        if c.path == to {
            return Ok(0);
        }
        let model = state.lock().unwrap();
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        if !transient(c.path) || !transient(to) {
            return Err(libc::EINVAL);
        }
        let model = authorize(state, model, c, Class::WriteCapable, "rename", "rename")?;
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        if !transient(c.path) || !transient(to) {
            return Err(libc::EINVAL);
        }
        let target = Caller {
            path: to,
            exe: c.exe.clone(),
            ..*c
        };
        let mut model = authorize(
            state,
            model,
            &target,
            Class::WriteCapable,
            "rename",
            "rename",
        )?;
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        if !transient(c.path) || !transient(to) {
            return Err(libc::EINVAL);
        }
        let mut node = model.nodes.remove(c.path).ok_or(libc::ENOENT)?;
        node.changed = store::now();
        model.nodes.insert(to.into(), node);
        Ok(0)
    }

    pub fn unlink(state: &State, c: &Caller) -> FsResult {
        let model = state.lock().unwrap();
        if !model.nodes.contains_key(c.path) {
            return Err(libc::ENOENT);
        }
        let mut model = authorize(state, model, c, Class::WriteCapable, "unlink", "delete")?;
        if let Some(entry) = model.nodes.get(c.path).and_then(|n| n.entry.as_ref()) {
            store::remove(&entry.object_id).map_err(io_error)?
        }
        model.nodes.remove(c.path).ok_or(libc::ENOENT)?;
        Ok(0)
    }

    pub fn sync(state: &State, path: &str) -> FsResult {
        let model = state.lock().unwrap();
        let node = model.nodes.get(path).ok_or(libc::ENOENT)?;
        if let Some(e) = &node.entry {
            store::put(&e.object_id, &node.object).map_err(io_error)?
        }
        Ok(0)
    }
}

/// Check access with the model lock held except while awaiting an agent
/// decision. Returns the reacquired guard so the caller can act on the
/// revalidated state; callers must still recheck their own preconditions.
fn authorize<'a>(
    state: &'a State,
    mut model: MutexGuard<'a, Model>,
    c: &Caller,
    class: Class,
    operation: &str,
    label: &str,
) -> FsResult<MutexGuard<'a, Model>> {
    let evaluation = model.evaluate(c, class, label);
    match evaluation.outcome {
        Outcome::Allow => return Ok(model),
        Outcome::Deny => {
            c.audit("policy", &evaluation.audit_path, 2, json!({}));
            return Err(libc::EACCES);
        }
        Outcome::Prompt => {}
    }
    // Other callbacks must be able to use the model (including existing
    // grants) while the user is answering the prompt.
    let paths = model.paths.clone();
    let exe = c.exe.clone();
    drop(model);
    let answer = if evaluation.can_ask {
        agent::ask(
            &paths,
            agent::Request {
                path: &evaluation.path,
                class,
                operation,
                label: &evaluation.display,
                pid: c.pid,
                exe: exe.as_deref(),
            },
        )
        .unwrap_or_else(|e| {
            eprintln!("warn: agent unavailable: {e}");
            agent::Answer::Unavailable
        })
    } else {
        agent::Answer::Unavailable
    };
    c.audit("prompt", &evaluation.audit_path, answer as i32, json!({}));
    let mut model = state.lock().unwrap();
    if answer != agent::Answer::Allow {
        return Err(libc::EACCES);
    }
    // A policy reload or remembered decision may have arrived during the
    // prompt, so re-evaluate before permitting the operation.
    let evaluation = model.evaluate(c, class, label);
    match evaluation.outcome {
        Outcome::Allow => Ok(model),
        Outcome::Deny => {
            c.audit("policy", &evaluation.audit_path, 2, json!({}));
            Err(libc::EACCES)
        }
        Outcome::Prompt => Ok(model),
    }
}
