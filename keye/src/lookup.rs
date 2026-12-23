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
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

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

/// The tests wait longer: a busy machine is not what they are about.
const SLACK: u64 = if cfg!(test) { 10 } else { 1 };
/// How long one lookup waits for a filesystem.
const WAIT: Duration = Duration::from_millis(100 * SLACK);
/// How long all of them together may, in each [`PERIOD`]: a mount can also be
/// slow on purpose, once for each of a thousand programs.
const WAIT_ALL: Duration = Duration::from_millis(300 * SLACK);
const PERIOD: Duration = Duration::from_secs(2 * SLACK);
/// Lookups that may hang at once. Past these none is started.
const MAX_HUNG: usize = 4;
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static WAITED: Mutex<Waited> = Mutex::new(Waited { began: None, spent: Duration::ZERO });

/// When the period began, and how long it was waited in it.
struct Waited {
    began: Option<Instant>,
    spent: Duration,
}

impl Waited {
    /// How long the next lookup may wait.
    fn left(&mut self, now: Instant) -> Duration {
        if self.began.is_none_or(|b| now.duration_since(b) >= PERIOD) {
            *self = Self { began: Some(now), spent: Duration::ZERO };
        }
        WAIT_ALL.saturating_sub(self.spent).min(WAIT)
    }
}

/// Opens `path`, as seen from the folder `root`. With [`RESOLVE_CACHED`] in
/// `how`, by what the kernel has in its cache alone.
fn open(root: &File, path: &str, how: u64) -> io::Result<OwnedFd> {
    let path = std::ffi::CString::new(path)?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT | how,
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
/// or else here. `None` when its filesystem does not answer, or it goes
/// through a link that means something else to each process.
pub fn leads_to(path: &str, pids: &[u32]) -> Option<String> {
    let of = |pid: &u32| (*pid != 0).then(|| folder(&format!("/proc/{pid}/root")).ok())?;
    let root = pids.iter().find_map(of).or_else(|| folder("/").ok())?;
    let file = match open(&root, path, RESOLVE_CACHED) {
        // Not just what is not in the cache: also a link whose access time is
        // to be updated, which one dated in the future always is.
        Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {
            let path = path.to_string();
            in_time(move || open(&root, &path, 0).ok()).now()??
        }
        file => file.ok()?,
    };
    let real = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
    Some(String::from_utf8_lossy(real.as_os_str().as_bytes()).into_owned())
}

/// What came of asking a filesystem.
pub enum Asked<T> {
    Known(T),
    /// It has not answered yet. If it does, the answer comes here.
    Waiting(mpsc::Receiver<T>),
    /// Too much was waited already, or too many lookups hang.
    Not,
}

impl<T> Asked<T> {
    /// The answer, if there is one now.
    pub fn now(self) -> Option<T> {
        match self {
            Asked::Known(t) => Some(t),
            Asked::Waiting(_) | Asked::Not => None,
        }
    }
}

/// Whether `path` is there.
pub fn exists(path: &str) -> Asked<bool> {
    #[cfg(test)]
    if let Some(a) = tests::ANSWERS.with_borrow_mut(std::collections::VecDeque::pop_front) {
        return a;
    }
    let Ok(root) = folder("/") else { return Asked::Not };
    match open(&root, path, RESOLVE_CACHED) {
        Ok(_) => Asked::Known(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Asked::Known(false),
        Err(_) => {
            let path = path.to_string();
            in_time(move || std::path::Path::new(&path).exists())
        }
    }
}

/// Whether a file is there, for one who asks again and again: while the
/// filesystem has not answered, it is not asked anew, which would take one
/// more of the few lookups that may hang.
#[derive(Debug, Default)]
pub struct Lookup(Option<(String, mpsc::Receiver<bool>)>);

impl Lookup {
    /// `None` when that is not known yet.
    pub fn exists(&mut self, path: &str) -> Option<bool> {
        if let Some((_, answer)) = self.0.take_if(|(of, _)| of == path) {
            match answer.try_recv() {
                Ok(there) => return Some(there),
                Err(mpsc::TryRecvError::Empty) => {
                    self.0 = Some((path.to_string(), answer));
                    return None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }
        self.0 = None;
        match exists(path) {
            Asked::Known(there) => Some(there),
            Asked::Waiting(answer) => {
                self.0 = Some((path.to_string(), answer));
                None
            }
            Asked::Not => None,
        }
    }
}

/// What `f` finds, on a thread of its own, waiting for it only briefly.
fn in_time<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Asked<T> {
    let start = Instant::now();
    let waited = || WAITED.lock().unwrap_or_else(|e| e.into_inner());
    let left = waited().left(start);
    if left.is_zero() {
        return Asked::Not;
    }
    if RUNNING.fetch_add(1, Ordering::Relaxed) >= MAX_HUNG {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        return Asked::Not;
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let started = std::thread::Builder::new().name("keye-lookup".into()).spawn(move || {
        let found = f();
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        let _ = tx.send(found);
    });
    if started.is_err() {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
        return Asked::Not;
    }
    let found = rx.recv_timeout(left);
    waited().spent += start.elapsed();
    match found {
        Ok(t) => Asked::Known(t),
        Err(_) => Asked::Waiting(rx),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    thread_local! {
        /// What [`exists`] says next on this thread, in place of looking.
        pub static ANSWERS: std::cell::RefCell<std::collections::VecDeque<Asked<bool>>> = const {
            std::cell::RefCell::new(std::collections::VecDeque::new())
        };
    }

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
        // The first to follow a link updates its access time, but for one
        // made just now: past the clock's tick.
        std::thread::sleep(Duration::from_millis(20));
        let me = [std::process::id()];
        for pids in [&me[..], &[], &[0, u32::MAX - 1]] {
            for n in ["file", "one", "two"] {
                assert_eq!(leads_to(&at(n), pids), Some(at("file")), "{n}");
            }
            for p in [&at("exe"), &at("fd"), &fd, "/proc/self/exe", "/proc/thread-self/exe", "/proc/self/cwd"] {
                assert_eq!(leads_to(p, pids), None, "{p}");
            }
        }
        let there = |n: &str| exists(&at(n)).now();
        assert_eq!((there("one"), there("none")), (Some(true), Some(false)));
        // Gone, and the kernel need not remember that it was there.
        std::fs::remove_file(at("file")).unwrap();
        assert_eq!((there("file"), there("one")), (Some(false), Some(false)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn many_slow_lookups_wait_no_longer_than_a_few() {
        let start = Instant::now();
        let mut w = Waited { began: None, spent: Duration::ZERO };
        let mut total = Duration::ZERO;
        for _ in 0..1000 {
            let left = w.left(start);
            w.spent += left;
            total += left;
        }
        assert_eq!(total, WAIT_ALL);
        assert_eq!(w.left(start + PERIOD), WAIT, "again after a while");
    }

    #[test]
    fn a_lookup_that_hangs_holds_nothing_up() {
        let (go, wait) = mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let hung = in_time(move || wait.recv().is_ok());
        let Asked::Waiting(answer) = hung else { panic!("it can't know yet") };
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(in_time(|| true).now(), Some(true), "others go on");
        go.send(()).unwrap();
        assert_eq!(answer.recv(), Ok(true), "late, but not lost");
    }
}
