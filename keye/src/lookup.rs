//! Looks up paths that other processes chose, without being led astray or
//! held up by them.
//!
//! A path can go through `/proc/self/exe` or `/dev/fd/3`, which here would
//! mean kEye's own files. It is another one in a container. And it can be on
//! a network or FUSE mount that never answers, where a plain lookup would
//! stop the whole program.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// `struct open_how` of openat2(2).
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;
/// Fails with EAGAIN rather than ask a filesystem (Linux 5.12).
const RESOLVE_CACHED: u64 = 0x20;

/// How long [`exists`] waits for a filesystem.
const WAIT: Duration = Duration::from_millis(100);
/// Lookups that may hang at once. Past these none is started.
const MAX_HUNG: usize = 4;
static RUNNING: AtomicUsize = AtomicUsize::new(0);

/// Opens `path`, as seen from the folder `root`, by what the kernel has in
/// its cache alone: a program that has just been started is.
fn cached(root: &File, path: &str) -> io::Result<OwnedFd> {
    let path = std::ffi::CString::new(path)?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT | RESOLVE_CACHED,
    };
    let mut tries = 0;
    loop {
        // SAFETY: `path` and `how` live through the call, which only reads
        // them, and `how` is the size given.
        let fd = unsafe {
            libc::syscall(libc::SYS_openat2, root.as_raw_fd(), path.as_ptr(), &raw const how, size_of::<OpenHow>())
        };
        if fd >= 0 {
            // SAFETY: a new descriptor that nothing else has.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        }
        let e = io::Error::last_os_error();
        tries += 1;
        // Also when a file was renamed meanwhile, anywhere.
        if e.raw_os_error() != Some(libc::EAGAIN) || tries == 3 {
            return Err(e);
        }
    }
}

fn folder(path: &str) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    File::options().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(path)
}

/// Where the absolute `path` leads for the first of `pids` that still runs,
/// or else here. `None` when that is not known at once, or goes through a
/// link that means something else to each process.
pub fn leads_to(path: &str, pids: &[u32]) -> Option<String> {
    let of = |pid: &u32| (*pid != 0).then(|| folder(&format!("/proc/{pid}/root")).ok())?;
    let root = pids.iter().find_map(of).or_else(|| folder("/").ok())?;
    let file = cached(&root, path).ok()?;
    let real = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
    Some(String::from_utf8_lossy(real.as_os_str().as_bytes()).into_owned())
}

/// Whether `path` is there, if the kernel knows without asking.
pub fn known(path: &str) -> Option<bool> {
    match cached(&folder("/").ok()?, path) {
        Ok(_) => Some(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Some(false),
        Err(_) => None,
    }
}

/// Whether `path` is there. `None` when its filesystem does not answer.
pub fn exists(path: &str) -> Option<bool> {
    let path = path.to_string();
    known(&path).or_else(|| in_time(move || std::path::Path::new(&path).exists()))
}

/// What `f` finds, on a thread of its own, unless it takes too long.
fn in_time(f: impl FnOnce() -> bool + Send + 'static) -> Option<bool> {
    if RUNNING.fetch_add(1, Ordering::Relaxed) >= MAX_HUNG {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let started = std::thread::Builder::new().name("keye-lookup".into()).spawn(move || {
        let found = f();
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        let _ = tx.send(found);
    });
    if started.is_err() {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    rx.recv_timeout(WAIT).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_links_but_not_into_this_process() {
        let dir = std::env::temp_dir().join(format!("keye-lookup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let at = |n: &str| dir.join(n).display().to_string();
        let file = File::create(at("file")).unwrap();
        let fd = format!("/dev/fd/{}", file.as_raw_fd());
        for (to, name) in [(at("file").as_str(), "one"), ("one", "two"), ("/proc/self/exe", "exe"), (&fd, "fd")] {
            std::os::unix::fs::symlink(to, at(name)).unwrap();
        }
        let me = [std::process::id()];
        for pids in [&me[..], &[], &[0, u32::MAX - 1]] {
            for n in ["file", "one", "two"] {
                assert_eq!(leads_to(&at(n), pids), Some(at("file")), "{n}");
            }
            for p in [&at("exe"), &at("fd"), &fd, "/proc/self/exe", "/proc/thread-self/exe", "/proc/self/cwd"] {
                assert_eq!(leads_to(p, pids), None, "{p}");
            }
        }
        assert_eq!((exists(&at("one")), exists(&at("none"))), (Some(true), Some(false)));
        // Gone, and the kernel need not remember that it was there.
        std::fs::remove_file(at("file")).unwrap();
        assert_eq!((exists(&at("file")), exists(&at("one"))), (Some(false), Some(false)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lookup_that_hangs_holds_nothing_up() {
        let (go, wait) = mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let hung = in_time(move || wait.recv().is_ok());
        assert_eq!(hung, None);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(in_time(|| true), Some(true), "others go on");
        go.send(()).unwrap();
    }
}
