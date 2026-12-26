//! ABI shared with c/libfuse_shim.c. The foreground session joins all worker
//! threads before returning. C borrows the state for that interval and all
//! request pointers and buffers are valid only during the callback.
use crate::filesystem::{Caller, FsResult, Model, State};
use anyhow::{Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

#[repr(C)]
struct Config {
    path: *const c_char,
    state: *const c_void,
    foreground: u8,
    reserved: [u8; 7],
}
#[repr(C)]
#[derive(Default)]
struct Environment {
    major: u32,
    minor: u32,
    size: usize,
    shim: u8,
    reserved: [u8; 7],
}

unsafe extern "C" {
    fn fsn_fuse_probe(out: *mut Environment) -> i32;
    fn fsn_fuse_session_create(config: *const Config, session: *mut *mut c_void) -> i32;
    fn fsn_fuse_session_run(session: *mut c_void) -> i32;
    fn fsn_fuse_session_destroy(session: *mut c_void);
}

pub fn version() -> Result<String> {
    let mut env = Environment::default();
    ensure!(
        unsafe { fsn_fuse_probe(&mut env) } == 0,
        "FUSE probe failed"
    );
    Ok(format!(
        "libfuse high-level API {}.{}",
        env.major, env.minor
    ))
}

pub fn mount(path: &Path, model: Model) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let state = State::new(model);
    let config = Config {
        path: path.as_ptr(),
        state: (&raw const state).cast(),
        foreground: 1,
        reserved: [0; 7],
    };
    let mut session = std::ptr::null_mut();
    // Both the path and state outlive the session and all callbacks.
    unsafe {
        ensure!(
            fsn_fuse_session_create(&config, &mut session) == 0,
            "FUSE setup failed"
        );
        let status = fsn_fuse_session_run(session);
        fsn_fuse_session_destroy(session);
        ensure!(status == 0, "FUSE session failed ({status})");
    }
    Ok(())
}

#[repr(C)]
struct Request {
    path: *const c_char,
    pid: u32,
    uid: u32,
    gid: u32,
    umask: u32,
    reserved: [u8; 4],
}

#[repr(C)]
#[derive(Serialize, Default)]
struct Info {
    flags: i32,
    fh_old: u64,
    writepage: i32,
    direct_io: u8,
    keep_cache: u8,
    flush: u8,
    nonseekable: u8,
    flock_release: u8,
    padding_bits: u32,
    purge_attr: u8,
    purge_ubc: u8,
    #[serde(skip)]
    reserved: [u8; 2],
    fh: u64,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Serialize)]
struct Lock {
    cmd: i32,
    lock_type: i16,
    whence: i16,
    pid: i32,
    start: i64,
    len: i64,
}

#[repr(C)]
#[derive(Default)]
struct Lookup {
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    block_size: u32,
    size: u64,
    block_count: u64,
    inode: u64,
    atime_sec: i64,
    atime_nsec: u32,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
    open_kind: u8,
    guarded: u8,
    reserved: [u8; 2],
}

#[cfg(target_os = "linux")]
fn executable(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

#[cfg(target_os = "macos")]
fn executable(pid: u32) -> Option<String> {
    let mut buf = [0u8; 4096];
    let len = unsafe { libc::proc_pidpath(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    CStr::from_bytes_until_nul(&buf)
        .ok()?
        .to_str()
        .ok()
        .map(String::from)
}

fn errno(result: FsResult) -> i32 {
    result.unwrap_or_else(|e| -e)
}

fn call(
    state: &State,
    r: &Request,
    action: &str,
    detail: Value,
    op: impl FnOnce(&State, &Caller) -> FsResult,
) -> i32 {
    let Ok(path) = unsafe { CStr::from_ptr(r.path) }.to_str() else {
        return -libc::EINVAL;
    };
    let c = Caller {
        path,
        pid: r.pid,
        uid: r.uid,
        gid: r.gid,
        exe: executable(r.pid),
    };
    let result = errno(op(state, &c));
    if !action.is_empty() {
        c.audit(action, path, result, detail)
    }
    result
}

#[unsafe(no_mangle)]
#[allow(clippy::unnecessary_cast)] // mode_t is u16 on macOS and u32 on Linux.
extern "C" fn fsn_daemon_lookup_path(state: &State, path: *const c_char, out: *mut Lookup) -> i32 {
    let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str() else {
        return -libc::ENOENT;
    };
    let model = state.lock().unwrap();
    let mut lookup = Lookup {
        block_size: 4096,
        ..Lookup::default()
    };
    if path == "/" {
        lookup.mode = libc::S_IFDIR as u32 | 0o755;
        lookup.nlink = 2;
        lookup.inode = 1;
        lookup.uid = unsafe { libc::getuid() };
        lookup.gid = unsafe { libc::getgid() };
        lookup.open_kind = 1;
    } else if let Some(node) = model.nodes.get(path) {
        let o = &node.object;
        lookup.mode = libc::S_IFREG as u32 | (o.mode & 0o777);
        lookup.nlink = 1;
        lookup.uid = o.uid;
        lookup.gid = o.gid;
        lookup.size = o.data.len() as u64;
        lookup.block_count = lookup.size.div_ceil(512);
        lookup.inode = node.inode;
        let split = |ns: i128| {
            (
                ns.div_euclid(1_000_000_000) as i64,
                ns.rem_euclid(1_000_000_000) as u32,
            )
        };
        (lookup.atime_sec, lookup.atime_nsec) = split(o.atime_nsec);
        (lookup.mtime_sec, lookup.mtime_nsec) = split(o.mtime_nsec);
        (lookup.ctime_sec, lookup.ctime_nsec) = split(node.changed);
        lookup.open_kind = 3;
        lookup.guarded = node.entry.is_some() as u8;
    }
    unsafe { out.write(lookup) }
    0
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_for_each_directory_entry(
    state: &State,
    path: *const c_char,
    context: *mut c_void,
    emit: unsafe extern "C" fn(*mut c_void, *const c_char) -> i32,
) -> i32 {
    if unsafe { CStr::from_ptr(path) }.to_bytes() != b"/" {
        return -libc::ENOTDIR;
    }
    // emit calls lookup again, so release the model lock before invoking it.
    let names: Vec<_> = state.lock().unwrap().nodes.keys().cloned().collect();
    for path in names {
        let name = CString::new(&path[1..]).unwrap();
        let code = unsafe { emit(context, name.as_ptr()) };
        if code != 0 {
            return code;
        }
    }
    0
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_lock_fd(s: &State, handle: u64) -> i32 {
    // FUSE keeps the grant alive through lock/flock. Never block on an OS
    // lock with the model mutex held.
    errno(s.lock().unwrap().lock_file(handle).map(AsRawFd::as_raw_fd))
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_open(s: &State, r: &Request, i: &mut Info) -> i32 {
    call(s, r, "", Value::Null, |s, c| {
        i.fh = Model::open(s, c, i.flags)?;
        c.audit("open", c.path, 0, json!({"file_info":i}));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_record_release(s: &State, r: &Request, i: &Info, result: i32) -> i32 {
    call(s, r, "release", json!({"file_info":i}), |s, _| {
        s.lock().unwrap().release(i.fh);
        Ok(result)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_read(
    s: &State,
    r: &Request,
    i: &Info,
    offset: u64,
    size: usize,
    buf: *mut u8,
) -> i32 {
    call(s, r, "read", json!({}), |s, c| {
        // FUSE supplies writable storage, which may be uninitialized.
        let buf = unsafe { std::slice::from_raw_parts_mut(buf, size) };
        Ok(Model::read(s, c, i.fh, offset, buf)? as i32)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_write(
    s: &State,
    r: &Request,
    i: &Info,
    offset: u64,
    size: usize,
    buf: *const u8,
) -> i32 {
    call(s, r, "write", json!({}), |s, c| {
        Model::write(s, c, i.fh, offset, unsafe {
            std::slice::from_raw_parts(buf, size)
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_truncate(s: &State, r: &Request, i: Option<&Info>, size: u64) -> i32 {
    call(s, r, "truncate", json!({}), |s, c| {
        Model::truncate(s, c, i.map_or(0, |i| i.fh), size)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_create(s: &State, r: &Request, mode: u32, i: &mut Info) -> i32 {
    call(s, r, "create", json!({}), |s, c| {
        i.fh = Model::create(s, c, mode, i.flags)?;
        c.audit("open", c.path, 0, json!({"file_info":i}));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_mkdir(_: &State, _: &Request, _: u32) -> i32 {
    -libc::EOPNOTSUPP
}
#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_rmdir(_: &State, _: &Request) -> i32 {
    -libc::EOPNOTSUPP
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_unlink(s: &State, r: &Request) -> i32 {
    call(s, r, "unlink", json!({}), Model::unlink)
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_rename(s: &State, r: &Request, to: *const c_char) -> i32 {
    let Ok(to) = unsafe { CStr::from_ptr(to) }.to_str() else {
        return -libc::EINVAL;
    };
    let from = unsafe { CStr::from_ptr(r.path) }.to_string_lossy();
    call(
        s,
        r,
        "rename",
        json!({"rename":{"from":from,"to":to}}),
        |s, c| Model::rename(s, c, to),
    )
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_chmod(s: &State, r: &Request, mode: u32) -> i32 {
    call(s, r, "chmod", json!({}), |s, c| {
        Model::metadata(s, c, |o| o.mode = mode & 0o777)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_chown(s: &State, r: &Request, uid: u32, gid: u32) -> i32 {
    call(s, r, "chown", json!({}), |s, c| {
        Model::metadata(s, c, |o| {
            if uid != u32::MAX {
                o.uid = uid
            }
            if gid != u32::MAX {
                o.gid = gid
            }
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_flush(s: &State, r: &Request, i: &Info) -> i32 {
    call(s, r, "flush", json!({"file_info":i}), |s, c| {
        Model::sync(s, c.path)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_fsync(s: &State, r: &Request, i: &Info, data: u8) -> i32 {
    call(
        s,
        r,
        "fsync",
        json!({"file_info":i,"fsync":{"datasync":data!=0}}),
        |s, c| Model::sync(s, c.path),
    )
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_record_lock(s: &State, r: &Request, lock: &Lock, result: i32) -> i32 {
    call(s, r, "lock", json!({"lock":lock}), |_, _| Ok(result))
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_record_flock(s: &State, r: &Request, operation: i32, result: i32) -> i32 {
    call(
        s,
        r,
        "flock",
        json!({"flock":{"operation":operation}}),
        |_, _| Ok(result),
    )
}

fn xattr(
    s: &State,
    r: &Request,
    action: &str,
    details: Value,
    op: impl FnOnce(i32) -> isize,
) -> i32 {
    call(s, r, action, json!({"xattr":details}), |s, c| {
        let anchor = Model::xattr(s, c)?;
        let result = op(anchor.as_raw_fd());
        if result < 0 {
            Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO))
        } else {
            Ok(result as i32)
        }
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_setxattr(
    s: &State,
    r: &Request,
    name: *const c_char,
    value: *const c_void,
    size: usize,
    flags: i32,
    position: u32,
) -> i32 {
    let details = json!({"name":unsafe{CStr::from_ptr(name)}.to_string_lossy(),"size":size,"flags":flags,"position":position});
    xattr(s, r, "setxattr", details, |fd| unsafe {
        #[cfg(target_os = "linux")]
        let res = libc::fsetxattr(fd, name, value, size, flags);
        #[cfg(target_os = "macos")]
        let res = libc::fsetxattr(fd, name, value, size, position, flags);
        res as isize
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_getxattr(
    s: &State,
    r: &Request,
    name: *const c_char,
    value: *mut c_void,
    size: usize,
    position: u32,
) -> i32 {
    let details = json!({"name":unsafe{CStr::from_ptr(name)}.to_string_lossy(),"size":size,"position":position});
    xattr(s, r, "getxattr", details, |fd| unsafe {
        #[cfg(target_os = "linux")]
        return libc::fgetxattr(fd, name, value, size);
        #[cfg(target_os = "macos")]
        return libc::fgetxattr(fd, name, value, size, position, 0);
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_listxattr(s: &State, r: &Request, list: *mut c_char, size: usize) -> i32 {
    xattr(s, r, "listxattr", json!({"size":size}), |fd| unsafe {
        #[cfg(target_os = "linux")]
        return libc::flistxattr(fd, list, size);
        #[cfg(target_os = "macos")]
        return libc::flistxattr(fd, list, size, 0);
    })
}

#[unsafe(no_mangle)]
extern "C" fn fsn_daemon_removexattr(s: &State, r: &Request, name: *const c_char) -> i32 {
    xattr(
        s,
        r,
        "removexattr",
        json!({"name":unsafe{CStr::from_ptr(name)}.to_string_lossy()}),
        |fd| unsafe {
            #[cfg(target_os = "linux")]
            let res = libc::fremovexattr(fd, name);
            #[cfg(target_os = "macos")]
            let res = libc::fremovexattr(fd, name, 0);
            res as isize
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        filesystem::Node,
        policy::{Class, Decision, Outcome, Policy},
        store::Object,
    };
    use std::{os::unix::net::UnixListener, sync::mpsc, thread, time::Duration};

    fn request(path: &CStr) -> Request {
        Request {
            path: path.as_ptr(),
            pid: std::process::id(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            umask: 0,
            reserved: [0; 4],
        }
    }

    fn state(home: &Path, mode: Outcome) -> State {
        let mut m = Model::load(crate::test_paths(home), mode).unwrap();
        for (i, key) in ["/one", "/two"].iter().enumerate() {
            let mut object = Object::empty(0o600, 1, 1);
            object.data = b"secret".to_vec();
            m.nodes.insert(
                key.to_string(),
                Node {
                    object,
                    entry: None,
                    inode: 10 + i as u64,
                    changed: 0,
                },
            );
        }
        State::new(m)
    }

    #[test]
    fn read_grant_cannot_be_widened_or_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state(tmp.path(), Outcome::Allow);
        let req = request(c"/one");
        let mut info = Info {
            flags: libc::O_RDONLY,
            ..Info::default()
        };
        assert_eq!(fsn_daemon_open(&state, &req, &mut info), 0);
        info.flags = libc::O_RDWR;
        assert_eq!(
            fsn_daemon_write(&state, &req, &info, 0, 1, b"x".as_ptr()),
            -libc::EBADF
        );
        assert_eq!(
            fsn_daemon_truncate(&state, &req, Some(&info), 0),
            -libc::EBADF
        );
        let mut data = [0; 10];
        assert_eq!(
            fsn_daemon_read(&state, &req, &info, 1, 10, data.as_mut_ptr()),
            5
        );
        assert_eq!(&data[..5], b"ecret");
        fsn_daemon_record_release(&state, &req, &info, 0);
        assert_eq!(fsn_daemon_truncate(&state, &req, Some(&info), 2), 0);
    }

    #[test]
    fn write_grant_scoped_to_handle_process_and_file() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state(tmp.path(), Outcome::Allow);
        let mut req = request(c"/one");
        let mut info = Info {
            flags: libc::O_WRONLY,
            ..Info::default()
        };
        assert_eq!(fsn_daemon_open(&state, &req, &mut info), 0);
        state.lock().unwrap().set_mode(Outcome::Deny);
        assert_eq!(fsn_daemon_truncate(&state, &req, None, 3), 0);
        assert_eq!(
            fsn_daemon_truncate(&state, &request(c"/two"), Some(&info), 3),
            -libc::EACCES
        );
        req.pid += 1;
        assert_eq!(
            fsn_daemon_truncate(&state, &req, Some(&info), 0),
            -libc::EACCES
        );
        req.pid -= 1;
        fsn_daemon_record_release(&state, &req, &info, 0);
        assert_eq!(fsn_daemon_truncate(&state, &req, None, 0), -libc::EACCES);
        assert_eq!(state.lock().unwrap().nodes["/one"].object.data, b"sec");
    }

    #[test]
    fn guarded_mutations_authorize_before_side_effects() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state(tmp.path(), Outcome::Deny);
        let req = request(c"/one");
        let mut info = Info {
            flags: libc::O_WRONLY | libc::O_TRUNC,
            ..Info::default()
        };
        assert_eq!(fsn_daemon_open(&state, &req, &mut info), -libc::EACCES);
        assert_eq!(fsn_daemon_chmod(&state, &req, 0o777), -libc::EACCES);
        assert_eq!(fsn_daemon_chown(&state, &req, 123, 123), -libc::EACCES);
        assert_eq!(fsn_daemon_unlink(&state, &req), -libc::EACCES);
        assert_eq!(
            fsn_daemon_listxattr(&state, &req, std::ptr::null_mut(), 0),
            -libc::EACCES
        );
        assert_eq!(state.lock().unwrap().nodes["/one"].object.data, b"secret");
    }

    #[test]
    fn sidecars_cannot_replace_projection_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state(tmp.path(), Outcome::Allow);
        let req = request(c"/._sidecar");
        assert_eq!(
            fsn_daemon_create(&state, &req, 0o600, &mut Info::default()),
            0
        );
        assert_eq!(
            fsn_daemon_rename(&state, &req, c"/one".as_ptr()),
            -libc::EINVAL
        );
        assert_eq!(fsn_daemon_rename(&state, &req, c"/._other".as_ptr()), 0);
        assert_eq!(fsn_daemon_mkdir(&state, &req, 0o755), -libc::EOPNOTSUPP);
        assert_eq!(fsn_daemon_rmdir(&state, &req), -libc::EOPNOTSUPP);
        assert_eq!(fsn_daemon_unlink(&state, &request(c"/._other")), 0);
    }

    #[test]
    fn reload_replaces_owned_decisions_without_remount() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = crate::test_paths(tmp.path());
        let state = state(tmp.path(), Outcome::Allow);
        let req = request(c"/one");
        let target = paths.home.join("secret");
        state.lock().unwrap().nodes.get_mut("/one").unwrap().entry =
            Some(crate::policy::Enrollment {
                path: target.clone(),
                object_id: "one".into(),
            });
        let mut p = Policy::default();
        p.upsert(Decision {
            executable_path: executable(req.pid).unwrap(),
            path: target,
            approval_class: Class::ReadLike,
            outcome: Outcome::Deny,
            expires_at: None,
        });
        let open = || fsn_daemon_open(&state, &req, &mut Info::default());
        assert_eq!(open(), 0);
        paths.save(&p).unwrap();
        drop(p);
        assert_eq!(open(), -libc::EACCES);
        std::fs::write(&paths.policy, "version: 2").unwrap();
        assert_eq!(open(), -libc::EACCES);
        paths.save(&Policy::default()).unwrap();
        assert_eq!(open(), 0);
    }

    fn prompt_agent(
        socket: &Path,
    ) -> (
        thread::JoinHandle<()>,
        mpsc::Receiver<()>,
        mpsc::Sender<&'static str>,
    ) {
        let listener = UnixListener::bind(socket).unwrap();
        let (prompt_tx, prompted) = mpsc::channel();
        let (answer, answer_rx) = mpsc::channel();
        let agent = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            crate::agent::send(&stream, "hello", "agent", json!({})).unwrap();
            let welcome = crate::agent::frame(&stream).unwrap();
            assert_eq!(welcome["type"], "welcome");
            let decide = crate::agent::frame(&stream).unwrap();
            assert_eq!(decide["type"], "decide");
            prompt_tx.send(()).unwrap();
            let outcome = answer_rx.recv().unwrap();
            crate::agent::send(
                &stream,
                "decision",
                decide["request_id"].as_str().unwrap(),
                json!({"outcome":outcome,"reason":"test","remember":{"kind":"none"}}),
            )
            .unwrap();
        });
        (agent, prompted, answer)
    }

    #[test]
    fn prompt_releases_model_mutex_for_other_callbacks() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = crate::test_paths(tmp.path());
        let state = state(tmp.path(), Outcome::Allow);
        let req = request(c"/one");
        let mut info = Info {
            flags: libc::O_RDONLY,
            ..Info::default()
        };
        assert_eq!(fsn_daemon_open(&state, &req, &mut info), 0);
        state.lock().unwrap().set_mode(Outcome::Prompt);
        let (agent, prompted, answer) = prompt_agent(&paths.socket);

        let (open_tx, open_rx) = mpsc::channel();
        let (probe_tx, probe_rx) = mpsc::channel();
        let shared = &state;
        thread::scope(|scope| {
            let opener = scope.spawn(move || {
                let code = fsn_daemon_open(shared, &request(c"/two"), &mut Info::default());
                open_tx.send(code).unwrap();
            });
            prompted.recv_timeout(Duration::from_secs(2)).unwrap();

            let handle = info.fh;
            let probe = scope.spawn(move || {
                let mut lookup = Lookup::default();
                let code = fsn_daemon_lookup_path(shared, c"/one".as_ptr(), &mut lookup);
                let req = request(c"/one");
                let info = Info {
                    fh: handle,
                    ..Info::default()
                };
                let mut data = [0; 10];
                let read = fsn_daemon_read(shared, &req, &info, 0, 10, data.as_mut_ptr());
                probe_tx.send((code, read, data[..6].to_vec())).unwrap();
            });
            let (code, read, data) = probe_rx
                .recv_timeout(Duration::from_millis(500))
                .expect("prompt must not hold the model mutex");
            assert_eq!(code, 0);
            assert_eq!(read, 6);
            assert_eq!(data, b"secret");
            probe.join().unwrap();

            answer.send("allow").unwrap();
            assert_eq!(open_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
            opener.join().unwrap();
        });
        agent.join().unwrap();
    }

    #[test]
    fn prompt_revalidates_policy_after_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = crate::test_paths(tmp.path());
        let state = state(tmp.path(), Outcome::Prompt);
        let req = request(c"/one");
        let target = paths.home.join("secret");
        state.lock().unwrap().nodes.get_mut("/one").unwrap().entry =
            Some(crate::policy::Enrollment {
                path: target.clone(),
                object_id: "one".into(),
            });
        let (agent, prompted, answer) = prompt_agent(&paths.socket);

        let (open_tx, open_rx) = mpsc::channel();
        let shared = &state;
        thread::scope(|scope| {
            let opener = scope.spawn(move || {
                let code = fsn_daemon_open(shared, &request(c"/one"), &mut Info::default());
                open_tx.send(code).unwrap();
            });
            prompted.recv_timeout(Duration::from_secs(2)).unwrap();

            let mut p = Policy::default();
            p.upsert(Decision {
                executable_path: executable(req.pid).unwrap(),
                path: target,
                approval_class: Class::ReadLike,
                outcome: Outcome::Deny,
                expires_at: None,
            });
            paths.save(&p).unwrap();
            answer.send("allow").unwrap();

            assert_eq!(
                open_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                -libc::EACCES
            );
            opener.join().unwrap();
        });
        agent.join().unwrap();
    }
}
