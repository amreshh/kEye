//! What kEye can do to a process, always after a confirm: send a signal,
//! or change its nice value.
//!
//! The target is pinned when the confirm opens: a pidfd where the kernel
//! has them, else the process's start time, so that a PID reused while
//! the dialog was open is never hit.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A process, pinned.
#[derive(Debug)]
pub struct Target {
    pub pid: u32,
    pidfd: Option<OwnedFd>,
    start: Option<u64>,
}

/// Clock ticks after boot when `pid` started.
fn start_ticks(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    crate::sys::parse_stat(&text).map(|s| s.start)
}

fn os_result(r: i64) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

impl Target {
    /// The process `pid` that started at `start` (clock ticks after boot),
    /// as the screen shows it. An error when the pid is another's by now,
    /// or nobody's: the list is up to a refresh old, or older when paused.
    pub fn shown(pid: u32, start: u64) -> io::Result<Self> {
        // Opened first: once it names the right process, it always does.
        let t = Self::open(pid);
        if t.start == Some(start) { Ok(t) } else { Err(Self::gone()) }
    }

    /// A process of a demo or a recording: only its number. Nothing can be
    /// sent to it, as the pid may be a real process's here.
    pub fn unreal(pid: u32) -> Self {
        Target { pid, pidfd: None, start: None }
    }

    /// Whether this is the process that started at `start`.
    pub fn started_at(&self, start: u64) -> bool {
        self.start == Some(start)
    }

    fn open(pid: u32) -> Self {
        // SAFETY: pidfd_open takes a pid and flags and returns a new fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0) };
        // SAFETY: a non-negative result is an fd that we now own.
        let pidfd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) });
        Target { pid, pidfd, start: start_ticks(pid) }
    }

    /// Whether the PID still names the process the confirm was about.
    fn same(&self) -> bool {
        self.start.is_some() && start_ticks(self.pid) == self.start
    }

    fn gone() -> io::Error {
        io::Error::from_raw_os_error(libc::ESRCH)
    }

    pub fn signal(&self, sig: i32) -> io::Result<()> {
        if let Some(fd) = &self.pidfd {
            // SAFETY: pidfd_send_signal on our pidfd, with no siginfo.
            let r = unsafe {
                libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0)
            };
            return os_result(r);
        }
        if !self.same() {
            return Err(Self::gone());
        }
        // SAFETY: kill(2) has no memory preconditions.
        os_result(unsafe { libc::kill(self.pid as i32, sig) } as i64)
    }

    /// Sets the nice value of every thread (Linux keeps it per thread);
    /// returns how many were changed.
    pub fn renice(&self, nice: i32) -> io::Result<usize> {
        if !self.same() {
            return Err(Self::gone());
        }
        let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{}/task", self.pid))
            .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
            .unwrap_or_default();
        if tids.is_empty() {
            tids.push(self.pid);
        }
        let (mut done, mut err) = (0, None);
        for tid in tids {
            // SAFETY: setpriority(2) has no memory preconditions.
            match os_result(unsafe { libc::setpriority(libc::PRIO_PROCESS, tid, nice) } as i64) {
                Ok(()) => done += 1,
                Err(e) => err = Some(e),
            }
        }
        match (done, err) {
            (0, Some(e)) => Err(e),
            (0, None) => Err(Self::gone()),
            (n, _) => Ok(n),
        }
    }
}

/// `Operation not permitted` and friends, short.
pub fn reason(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => "not permitted: another user's process, or needs root".into(),
        Some(libc::ESRCH) => "it has exited".into(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_and_renices_a_child() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let t = Target::shown(child.id(), start_ticks(child.id()).unwrap()).unwrap();
        assert!(t.same());
        assert_eq!(t.renice(5).unwrap(), 1);
        let st = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        let nice: i64 = st.rsplit(')').next().unwrap().split_whitespace().nth(16).unwrap().parse().unwrap();
        assert_eq!(nice, 5);
        t.signal(libc::SIGTERM).unwrap();
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGTERM));
        // The process is gone: no second signal reaches anyone.
        assert!(t.signal(libc::SIGTERM).is_err());
        assert!(t.renice(0).is_err());
    }

    #[test]
    fn only_the_process_that_was_shown() {
        let me = std::process::id();
        let start = start_ticks(me).unwrap();
        assert!(Target::shown(me, start).is_ok_and(|t| t.started_at(start)));
        // The same pid, but a process that started at another time.
        assert!(Target::shown(me, start - 1).is_err());
        assert!(Target::shown(5_000_000, start).is_err(), "above any pid");
        // A demo's process may have a real one's number.
        assert!(Target::unreal(me).signal(0).is_err());
        assert!(Target::unreal(me).renice(0).is_err());
    }
}
