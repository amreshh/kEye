//! `keye --check`'s self-test: makes activity whose numbers are known and
//! checks that the attached programs report exactly that, through the same
//! parsing the panels use. It proves the kernel offsets, the hooks and the
//! decoding on the running kernel, which loading alone does not.
//!
//! It starts `sh` and `sleep`, runs a copy of `true` in a temp folder by a
//! relative path and through a link, `systemctl --version`, and `true` with
//! long arguments, forks
//! a process whose main thread ends first, moves data over loopback TCP and UDP, sends
//! one DNS question to a loopback address where nothing answers, and
//! writes, syncs and deletes a 1 MiB file in /var/tmp. For the detection
//! hooks it writes in a temp folder it watches, also faster than anything
//! reads the events, attaches to its own
//! `sleep` with ptrace, and runs `true` as nobody with root kept as the
//! saved user, switching back to it before the exec.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use keye_common::{ARGS_LEN, ARGS_LONG_LEN, EventKind, NetBytes};

use super::live::Live;
use super::{LatencyWindow, ShortTracker, boot_ns, disk_names, queue};
use crate::detect::SecEvent;
use crate::flows::FlowTracker;
use crate::fmt;
use crate::state::{ExitStatus, ShortLived, Snapshot};
use crate::sys::sockdiag;

const TCP_BYTES: usize = 1 << 20;
const UDP_DATAGRAMS: usize = 16;
const UDP_SIZE: usize = 4096;
const FILE_BYTES: usize = 1 << 20;

struct Report<'a> {
    out: &'a mut String,
    ok: bool,
}

impl Report<'_> {
    /// `pass`: `None` when the check could not run here.
    fn line(&mut self, pass: Option<bool>, what: &str, detail: impl std::fmt::Display) {
        let mark = match pass {
            Some(true) => "✓",
            Some(false) => {
                self.ok = false;
                "✗"
            }
            None => "–",
        };
        let _ = writeln!(self.out, "  {mark} {what:<10} {detail}");
    }
}

/// Runs every check; false when one failed.
pub fn run(live: &mut Live, out: &mut String) -> bool {
    let _ = writeln!(out, "self-test  starts sh and sleep, sends data over loopback, writes 1 MiB to /var/tmp,");
    let _ = writeln!(out, "           writes in a temp folder, ptraces its own child, runs true as nobody");
    let mut r = Report { out, ok: true };
    processes(live, &mut r);
    relative(live, &mut r);
    trusted(live, &mut r);
    long_args(live, &mut r);
    last_thread(live, &mut r);
    tcp(live, &mut r);
    udp(live, &mut r, false);
    udp(live, &mut r, true);
    sockets(live, &mut r);
    dns(live, &mut r);
    block(live, &mut r);
    files(live, &mut r);
    overflow(live, &mut r);
    ptrace(live, &mut r);
    creds(live, &mut r);
    r.ok
}

// ── detection hooks ─────────────────────────────────────────────────────

/// The detection events in the ring now, decoded as the engine gets them.
fn sec_events(live: &mut Live) -> Vec<SecEvent> {
    let mut short = ShortTracker::default();
    let mut sec = Vec::new();
    let (now_boot, now_wall) = (boot_ns(), fmt::now_epoch());
    live.drain(|bytes| short.handle(bytes, &|_| false, now_boot, now_wall, &mut sec));
    sec
}

/// A new file, a rename and a symlink in a folder watched by inode.
fn files(live: &mut Live, r: &mut Report) {
    use keye_common::{file_op, watch};
    use std::os::unix::fs::MetadataExt;
    let Some(open) = live.file_open() else {
        return r.line(None, "files", "no file_open program is attached");
    };
    let dir = std::env::temp_dir().join(format!("keye-check-{}", me()));
    let _ = std::fs::remove_dir_all(&dir);
    let ino = match std::fs::create_dir(&dir).and_then(|()| std::fs::metadata(&dir)) {
        Ok(m) => m.ino(),
        Err(e) => return r.line(None, "files", format!("could not make {}: {e}", dir.display())),
    };
    live.set_inodes(&HashMap::from([(ino, watch::PERSIST)]));
    live.drain(|_| {});
    let made = (|| -> std::io::Result<()> {
        std::fs::write(dir.join("created"), b"x")?;
        std::fs::write(dir.join("renamed.tmp"), b"x")?;
        std::fs::rename(dir.join("renamed.tmp"), dir.join("renamed"))?;
        std::os::unix::fs::symlink("created", dir.join("link"))?;
        Ok(())
    })();
    let events = sec_events(live);
    live.set_inodes(&HashMap::new());
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = made {
        return r.line(None, "files", format!("could not write in {}: {e}", dir.display()));
    }
    let folder = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let checks = [
        (open, "create", file_op::CREATE, "created"),
        ("inode_rename", "rename", file_op::RENAME, "renamed"),
        ("inode_symlink", "symlink", file_op::SYMLINK, "link"),
    ];
    for (prog, what, op, name) in checks {
        if !live.has(prog) {
            r.line(None, what, format!("{prog} is not attached"));
            continue;
        }
        let found = events.iter().find_map(|e| match e {
            SecEvent::File { pid, op: o, level, inos, names, .. }
                if *pid == me() && *o == op && names.first().is_some_and(|n| n == name) =>
            {
                Some((*level, inos.clone(), names.clone()))
            }
            _ => None,
        });
        // The fentry program sees nothing where the kernel inlined its
        // function into the caller.
        let hint = if prog == "file_open" {
            "; this kernel may inline security_file_open, and booting it with the BPF LSM (lsm=...,bpf) gives kEye a hook that works"
        } else {
            ""
        };
        match found {
            None => r.line(Some(false), what, format!("no event for {name} in the watched {}{hint}", dir.display())),
            Some((1, inos, names)) if inos.get(1) == Some(&ino) && names.get(1) == Some(&folder) => {
                r.line(Some(true), what, format!("{folder}/{name}: its folder matched by inode, names read"))
            }
            Some((level, inos, names)) => r.line(
                Some(false),
                what,
                format!("{name}: level {level}, inodes {inos:?}, names {names:?}; expected 1, {ino} and {folder}"),
            ),
        }
    }
}

/// A program run as `./name` that is gone, with its `/proc` entry, before
/// its event is read: the folder can only come from the kernel.
fn relative(live: &mut Live, r: &mut Report) {
    if !live.has("sched_process_exec") {
        return r.line(None, "relative", "sched_process_exec is not attached");
    }
    // Two folders down, so there are names to walk.
    let top = std::env::temp_dir().join(format!("keye-check-run-{}", me()));
    let _ = std::fs::remove_dir_all(&top);
    let made = std::fs::create_dir_all(top.join("a/b"))
        .and_then(|()| std::fs::copy("/bin/true", top.join("a/b/run")))
        .and_then(|_| std::os::unix::fs::symlink("run", top.join("a/b/link")))
        .and_then(|_| top.join("a/b").canonicalize());
    let dir = match made {
        Ok(d) => d,
        Err(e) => return r.line(None, "relative", format!("could not copy true to {}: {e}", top.display())),
    };
    live.drain(|_| {});
    let start = |cmd: &mut Command| {
        cmd.spawn().and_then(|mut c| {
            let pid = c.id();
            c.wait().map(|_| pid)
        })
    };
    let child = start(Command::new("./run").current_dir(&dir));
    let linked = start(&mut Command::new(dir.join("link")));
    let events = sec_events(live);
    let _ = std::fs::remove_dir_all(&top);
    let pid = match child {
        Ok(p) => p,
        // A noexec /tmp, say.
        Err(e) => return r.line(None, "relative", format!("could not run {}/run: {e}", dir.display())),
    };
    let want = dir.join("run").display().to_string();
    let seen = events.iter().find_map(|e| match e {
        SecEvent::Exec { pid: p, file, .. } if *p == pid => Some(file.clone()),
        _ => None,
    });
    match seen {
        Some(f) if f == want => r.line(Some(true), "relative", format!("./run seen as {f}")),
        Some(f) => r.line(Some(false), "relative", format!("./run seen as {f}, expected {want}")),
        None => r.line(Some(false), "relative", format!("no exec event for {want}")),
    }
    // The program behind the link, its owner, and where it is: a folder
    // above it is one that anyone can write in.
    use std::os::unix::fs::MetadataExt as _;
    let shared = dir.ancestors().skip(1).any(|d| std::fs::metadata(d).is_ok_and(|m| m.mode() & 0o002 != 0));
    let Ok(pid) = linked else { return r.line(None, "link", "could not run the link") };
    let program = events.into_iter().find_map(|e| match e {
        SecEvent::Exec { pid: p, program, .. } if p == pid => Some(program),
        _ => None,
    });
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    match program {
        None => r.line(Some(false), "link", format!("no exec event for {}/link", dir.display())),
        Some(p) => {
            let good = p.owner == Some(uid) && p.name == "run" && p.path == shared.then(|| want.clone());
            let at = p.path.as_deref().unwrap_or("not in a shared folder");
            let owner = p.owner.map_or("unknown".into(), |u| u.to_string());
            r.line(Some(good), "link", format!("link seen to run {} of uid {owner}: {at}", p.name));
        }
    }
}

/// A program of the system's whose name excuses something: the kernel says
/// where it is, and of others it doesn't.
fn trusted(live: &mut Live, r: &mut Report) {
    if !live.has("sched_process_exec") {
        return r.line(None, "names", "sched_process_exec is not attached");
    }
    let known = ["/usr/bin/systemctl", "/usr/bin/udevadm", "/usr/bin/passwd"];
    let Some(file) = known.iter().find_map(|f| std::fs::canonicalize(f).ok()) else {
        return r.line(None, "names", "no program with a trusted name to run");
    };
    live.drain(|_| {});
    let run = |cmd: &mut Command| {
        cmd.arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).spawn().and_then(|mut c| {
            let pid = c.id();
            c.wait().map(|_| pid)
        })
    };
    let (Ok(pid), Ok(other)) = (run(&mut Command::new(&file)), run(&mut Command::new("/bin/true"))) else {
        return r.line(None, "names", format!("could not run {}", file.display()));
    };
    let events = sec_events(live);
    let program = |pid: u32| {
        events.iter().find_map(|e| match e {
            SecEvent::Exec { pid: p, program, .. } if *p == pid => Some(program.clone()),
            _ => None,
        })
    };
    let want = file.display().to_string();
    match (program(pid), program(other)) {
        (Some(p), Some(o)) => {
            let good = p.owner == Some(0) && p.path.as_ref() == Some(&want) && o.path.is_none();
            let path = p.path.as_deref().unwrap_or("no path");
            r.line(Some(good), "names", format!("{want} seen as {path}, and no path for /bin/true"));
        }
        _ => r.line(Some(false), "names", format!("no exec event for {want} or /bin/true")),
    }
}

/// Arguments longer than the short record, and longer than the long one.
/// `true` is gone when the event is read, so all of it is the kernel's.
fn long_args(live: &mut Live, r: &mut Report) {
    if !live.has("sched_process_exec") {
        return r.line(None, "arguments", "sched_process_exec is not attached");
    }
    let mut seen = Vec::new();
    for len in [3000usize, 40_000] {
        live.drain(|_| {});
        let arg = "x".repeat(len);
        let child = Command::new("/bin/true").arg(&arg).spawn().and_then(|mut c| {
            let pid = c.id();
            c.wait().map(|_| pid)
        });
        let pid = match child {
            Ok(p) => p,
            Err(e) => return r.line(None, "arguments", format!("could not run true: {e}")),
        };
        let mut got = 0;
        live.drain(|bytes| {
            if queue::header(bytes)
                .is_some_and(|h| h.tgid == pid && EventKind::from_u32(h.kind) == Some(EventKind::Exec))
                && let Some((_, args)) = queue::exec(bytes)
            {
                got = args.len();
            }
        });
        let all = "/bin/true".len() + 1 + len + 1;
        seen.push((got, all, got == all.min(ARGS_LONG_LEN)));
    }
    let detail = seen.iter().map(|(got, all, _)| format!("{got} of {all} B")).collect::<Vec<_>>().join(", ");
    let good = seen.iter().all(|s| s.2);
    r.line(
        Some(good),
        "arguments",
        format!("{detail} read from the kernel, which sends {ARGS_LONG_LEN} at most ({ARGS_LEN} in the short record)"),
    );
}

/// A process whose main thread ends first: it lives until its last thread
/// does, and that one's status is the process's.
fn last_thread(live: &mut Live, r: &mut Report) {
    const CODE: libc::c_int = 9;
    if !live.has("sched_process_exit") {
        return r.line(None, "threads", "sched_process_exit is not attached");
    }
    live.drain(|_| {});
    // SAFETY: the child only starts a thread, sleeps and exits, by system
    // calls; glibc keeps its allocator usable after a fork.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let other = std::thread::Builder::new().spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: ends the process at once.
            unsafe { libc::_exit(CODE) }
        });
        // SAFETY: ends this thread alone, or the process without the other.
        unsafe {
            if other.is_err() {
                libc::_exit(1);
            }
            libc::syscall(libc::SYS_exit, 0);
        }
        unreachable!("this thread has ended");
    }
    let mut status = 0;
    // SAFETY: waits for the child just forked.
    if pid < 0 || unsafe { libc::waitpid(pid, &mut status, 0) } != pid || status != CODE << 8 {
        return r.line(None, "threads", "could not run a process with two threads");
    }
    let ends: Vec<u32> = sec_events(live)
        .into_iter()
        .filter_map(|e| match e {
            SecEvent::Exit { pid: p, code, .. } if p == pid as u32 => Some(code),
            _ => None,
        })
        .collect();
    let shown = ends.iter().map(|&c| ExitStatus::from_raw(c).to_string()).collect::<Vec<_>>().join(", ");
    let detail = format!("process {pid}, whose main thread ended first: ended {} time(s), {shown}", ends.len());
    r.line(Some(ends == [status as u32]), "threads", detail);
}

/// More events than the ring holds, with nothing reading them: what was not
/// received has to be counted as lost.
fn overflow(live: &mut Live, r: &mut Report) {
    use keye_common::watch;
    use std::os::unix::fs::MetadataExt as _;
    // A ring holds about 4500 of them.
    const OPENS: u64 = 6000;
    const NAME: &str = "again";
    if live.file_open().is_none() {
        return r.line(None, "overflow", "no file_open program is attached");
    }
    let dir = std::env::temp_dir().join(format!("keye-check-lost-{}", me()));
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join(NAME);
    let made =
        std::fs::create_dir(&dir).and_then(|()| std::fs::write(&file, b"x")).and_then(|()| std::fs::metadata(&dir));
    let ino = match made {
        Ok(m) => m.ino(),
        Err(e) => return r.line(None, "overflow", format!("could not write in {}: {e}", dir.display())),
    };
    live.set_inodes(&HashMap::from([(ino, watch::PERSIST)]));
    live.drain(|_| {});
    let before = live.lost().security;
    let opened = (0..OPENS).filter(|_| std::fs::OpenOptions::new().write(true).open(&file).is_ok()).count() as u64;
    let lost = live.lost().security - before;
    let got = sec_events(live)
        .iter()
        .filter(|e| matches!(e, SecEvent::File { pid, names, .. } if *pid == me() && names.first().is_some_and(|n| n == NAME)))
        .count() as u64;
    live.set_inodes(&HashMap::new());
    let _ = std::fs::remove_dir_all(&dir);
    // Something else on the machine can lose an event in this moment too.
    let good = lost > 0 && got > 0 && got <= opened && (opened..opened + 50).contains(&(got + lost));
    r.line(Some(good), "overflow", format!("{opened} writes at once: {got} received and {lost} counted as lost"));
}

/// Attaching to our own child, which ptrace_scope 1 allows.
fn ptrace(live: &mut Live, r: &mut Report) {
    if !live.has("ptrace_attach") {
        return r.line(None, "ptrace", "ptrace_attach is not attached");
    }
    let mut child = match Command::new("sleep").arg("30").spawn() {
        Ok(c) => c,
        Err(e) => return r.line(None, "ptrace", format!("could not start sleep: {e}")),
    };
    let pid = child.id();
    wait_for_exec(pid, &["sleep", "30"]);
    live.drain(|_| {});
    // SAFETY: ptrace on our own child; PTRACE_SEIZE does not stop it.
    let rc = unsafe {
        libc::ptrace(libc::PTRACE_SEIZE, pid as libc::pid_t, std::ptr::null_mut::<libc::c_void>(), 0 as libc::c_long)
    };
    let err = std::io::Error::last_os_error();
    let events = sec_events(live);
    // SAFETY: kill(2) on our own child.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    let _ = child.wait();
    if rc != 0 {
        return r.line(None, "ptrace", format!("could not attach to sleep ({pid}): {err}"));
    }
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let seen = events.iter().find_map(|e| match e {
        SecEvent::Ptrace { pid: p, target, uid, comm, .. } if *p == me() && *target == pid => {
            Some((*uid, comm.clone()))
        }
        _ => None,
    });
    match seen {
        Some((u, comm)) if u == uid => {
            r.line(Some(true), "ptrace", format!("{comm} ({}) attaching to sleep ({pid}), as uid {u}", me()))
        }
        Some((u, _)) => r.line(Some(false), "ptrace", format!("attach seen as uid {u}, expected {uid}")),
        None => r.line(Some(false), "ptrace", format!("no event for attaching to sleep ({pid})")),
    }
}

/// A child that drops to nobody, keeping root as its saved user, and
/// takes root back: the hook reports becoming root.
fn creds(live: &mut Live, r: &mut Report) {
    use std::os::unix::process::CommandExt;
    if !live.has("commit_creds") {
        return r.line(None, "creds", "commit_creds is not attached");
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return r.line(None, "creds", "needs root to switch users (run the check with sudo)");
    }
    const NOBODY: libc::c_long = 65534;
    const KEEP: libc::c_long = -1;
    live.drain(|_| {});
    let mut cmd = Command::new("/bin/true");
    // SAFETY: only raw system calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::syscall(libc::SYS_setresuid, NOBODY, NOBODY, 0 as libc::c_long) != 0
                || libc::syscall(libc::SYS_setresuid, KEEP, 0 as libc::c_long, KEEP) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().and_then(|mut c| {
        let pid = c.id();
        c.wait().map(|_| pid)
    });
    let pid = match child {
        Ok(pid) => pid,
        Err(e) => return r.line(None, "creds", format!("could not switch a child to nobody: {e}")),
    };
    let seen = sec_events(live).into_iter().find_map(|e| match e {
        SecEvent::Cred { pid: p, old_uid, old_euid, old_suid, new_euid, .. } if p == pid => {
            Some((old_uid, old_euid, old_suid, new_euid))
        }
        _ => None,
    });
    match seen {
        Some((65534, 65534, 0, 0)) => {
            r.line(Some(true), "creds", format!("child {pid}: nobody → root, with root as the saved user"))
        }
        Some((u, e, s, n)) => r.line(
            Some(false),
            "creds",
            format!("child {pid}: uid {u} euid {e} suid {s} → euid {n}; expected 65534 65534 0 → 0"),
        ),
        None => r.line(Some(false), "creds", format!("no event for child {pid} becoming root")),
    }
}

fn me() -> u32 {
    std::process::id()
}

// ── exec and exit ───────────────────────────────────────────────────────

/// Waits, up to 2 s, until `pid` has finished exec'ing `argv`. Its comm
/// changes early in the exec, and a signal sent then can end the exec
/// before the exec event fires (a cold page cache leaves time for that);
/// its command line is in place only once nothing can stop the exec.
fn wait_for_exec(pid: u32, argv: &[&str]) {
    let want: Vec<u8> = argv.iter().flat_map(|a| a.bytes().chain([0])).collect();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c == want) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn processes(live: &mut Live, r: &mut Report) {
    live.drain(|_| {});
    let started = (|| -> std::io::Result<(u32, u32)> {
        let mut sh = Command::new("/bin/sh").args(["-c", "exit 7"]).spawn()?;
        let sh_pid = sh.id();
        sh.wait()?;
        let mut sleep = Command::new("sleep").arg("30").spawn()?;
        let sleep_pid = sleep.id();
        wait_for_exec(sleep_pid, &["sleep", "30"]);
        // SAFETY: kill(2) on our own child.
        unsafe { libc::kill(sleep_pid as i32, libc::SIGTERM) };
        sleep.wait()?;
        Ok((sh_pid, sleep_pid))
    })();
    let (sh_pid, sleep_pid) = match started {
        Ok(p) => p,
        Err(e) => return r.line(None, "exec/exit", format!("could not start the test processes: {e}")),
    };

    // Every record through the panel's own parsing, and the exec record's
    // parent and user, which the panel does not show.
    let mut short = ShortTracker::default();
    let mut exec_of_sh = None;
    let (now_boot, now_wall) = (boot_ns(), fmt::now_epoch());
    live.drain(|bytes| {
        if queue::header(bytes)
            .is_some_and(|h| EventKind::from_u32(h.kind) == Some(EventKind::Exec) && h.tgid == sh_pid)
            && let Some((e, _)) = queue::exec(bytes)
        {
            exec_of_sh = Some((e.ppid, e.uid));
        }
        short.handle(bytes, &|_| false, now_boot, now_wall, &mut Vec::new());
    });
    let mut list = ShortLived::default();
    short.fill(&mut list, boot_ns());
    let find = |pid| list.events.iter().find(|e| e.pid == pid);

    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    match (exec_of_sh, find(sh_pid)) {
        (None, _) => r.line(Some(false), "exec", format!("no exec record for sh -c 'exit 7' (pid {sh_pid})")),
        (Some((ppid, euid)), _) if ppid != me() || euid != uid => r.line(
            Some(false),
            "exec",
            format!("sh (pid {sh_pid}): parent {ppid} and uid {euid}, expected {} and {uid}", me()),
        ),
        (Some(_), None) => r.line(Some(false), "exit", format!("no exit record for sh (pid {sh_pid})")),
        (Some(_), Some(e)) => {
            let good = e.cmd == "sh -c exit 7" && e.exit == ExitStatus::Code(7) && e.life_ms < 5_000;
            let detail = format!(
                "`{}` (pid {sh_pid}, parent {} = this process): {} after {}",
                e.cmd,
                me(),
                e.exit,
                fmt::lifetime_ms(e.life_ms)
            );
            r.line(Some(good), "exec/exit", detail);
        }
    }
    match find(sleep_pid) {
        None => r.line(Some(false), "signal", format!("no exit record for sleep (pid {sleep_pid})")),
        Some(e) => {
            let good = e.exit == ExitStatus::Signal(libc::SIGTERM) && e.cmd == "sleep 30";
            r.line(Some(good), "signal", format!("`{}` (pid {sleep_pid}): {}, as sent", e.cmd, e.exit));
        }
    }
}

// ── TCP and UDP bytes ───────────────────────────────────────────────────

fn ours(live: &Live) -> NetBytes {
    live.net_counters().get(&me()).copied().unwrap_or_default()
}

fn tcp(live: &Live, r: &mut Report) {
    let before = ours(live);
    let moved = (|| -> std::io::Result<usize> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let reader = std::thread::spawn(move || -> std::io::Result<usize> {
            let (mut s, _) = listener.accept()?;
            let mut buf = vec![0u8; 64 << 10];
            let mut total = 0;
            loop {
                match s.read(&mut buf)? {
                    0 => return Ok(total),
                    n => total += n,
                }
            }
        });
        let mut c = TcpStream::connect(addr)?;
        c.write_all(&vec![0x5a; TCP_BYTES])?;
        c.shutdown(Shutdown::Write)?;
        reader.join().map_err(|_| std::io::Error::other("the reader thread panicked"))?
    })();
    let after = ours(live);
    let got = match moved {
        Ok(n) => n,
        Err(e) => return r.line(None, "tcp", format!("could not use loopback TCP: {e}")),
    };
    let (tx, rx) = (after.tcp_tx - before.tcp_tx, after.tcp_rx - before.tcp_rx);
    let good = tx == TCP_BYTES as u64 && rx == got as u64;
    // The fexit and fentry programs see nothing where the kernel inlined
    // their functions into the callers.
    let hint = if !good && live.has("tcp_sendmsg") {
        "; this kernel may inline tcp_sendmsg and tcp_cleanup_rbuf (Linux 6.3's socket tracepoints avoid that)"
    } else {
        ""
    };
    r.line(
        Some(good),
        "tcp",
        format!("{TCP_BYTES} B each way over 127.0.0.1: counted {tx} B sent, {rx} B received{hint}"),
    );
}

fn udp(live: &Live, r: &mut Report, v6: bool) {
    let (name, any) = if v6 { ("udp6", "[::1]:0") } else { ("udp", "127.0.0.1:0") };
    let before = ours(live);
    let moved = (|| -> std::io::Result<usize> {
        let (a, b) = (UdpSocket::bind(any)?, UdpSocket::bind(any)?);
        b.set_read_timeout(Some(Duration::from_secs(1)))?;
        let to = b.local_addr()?;
        for _ in 0..UDP_DATAGRAMS {
            a.send_to(&[0x5a; UDP_SIZE], to)?;
        }
        let mut buf = [0u8; UDP_SIZE];
        let mut got = 0;
        for _ in 0..UDP_DATAGRAMS {
            match b.recv_from(&mut buf) {
                Ok((n, _)) => got += n,
                Err(_) => break,
            }
        }
        Ok(got)
    })();
    let after = ours(live);
    let got = match moved {
        Ok(n) => n,
        Err(e) => return r.line(None, name, format!("could not use loopback UDP here: {e}")),
    };
    let (tx, rx) = (after.udp_tx - before.udp_tx, after.udp_rx - before.udp_rx);
    let sent = (UDP_DATAGRAMS * UDP_SIZE) as u64;
    let addr = if v6 { "::1" } else { "127.0.0.1" };
    let good = tx == sent && rx == got as u64;
    r.line(Some(good), name, format!("{sent} B sent and {got} B received over {addr}: counted {tx} B and {rx} B"));
}

// ── per-socket counters and first-bytes samples ─────────────────────────

const CLIENT_BANNER: &[u8] = b"SSH-2.0-keye_check\r\n";
const SERVER_BANNER: &[u8] = b"SSH-2.0-keye_server\r\n";

/// The kernel's id for a socket, the key the eBPF maps use.
fn cookie(s: &impl AsRawFd) -> Option<u64> {
    let mut c = 0u64;
    let mut len = size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes to `c`.
    let r =
        unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_COOKIE, (&raw mut c).cast(), &mut len) };
    (r == 0 && c != 0).then_some(c)
}

fn read_n(s: &mut TcpStream, n: usize) -> std::io::Result<()> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf)
}

/// What the flow tracker makes of what the rings and maps hold now.
fn tracked(live: &mut Live) -> Snapshot {
    let mut t = FlowTracker::default();
    let now = Instant::now();
    t.counters(&live.sock_counters(), now);
    let (now_boot, now_wall) = (boot_ns(), fmt::now_epoch());
    live.drain_flows(|rec| t.sample(rec, now, now_boot, now_wall));
    let mut snap = Snapshot::default();
    t.fill(&mut snap, now);
    snap
}

/// An SSH-like exchange over loopback: the socket's owner and bytes, and
/// what its first bytes tell.
fn sockets(live: &mut Live, r: &mut Report) {
    if !live.has_socks() {
        return r.line(None, "sockets", "the per-socket counters are off, as the TCP hooks are");
    }
    live.drain_flows(|_| {});
    let talked = (|| -> std::io::Result<(u64, SocketAddr)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut s, _) = listener.accept()?;
            read_n(&mut s, CLIENT_BANNER.len())?;
            s.write_all(SERVER_BANNER)
        });
        let mut c = TcpStream::connect(addr)?;
        let id = cookie(&c).ok_or_else(|| std::io::Error::other("the kernel gave no socket cookie"))?;
        c.write_all(CLIENT_BANNER)?;
        read_n(&mut c, SERVER_BANNER.len())?;
        server.join().map_err(|_| std::io::Error::other("the server thread panicked"))??;
        Ok((id, addr))
    })();
    let (id, addr) = match talked {
        Ok(x) => x,
        Err(e) => return r.line(None, "sockets", format!("could not use loopback TCP: {e}")),
    };
    let (sent, got) = (CLIENT_BANNER.len() as u64, SERVER_BANNER.len() as u64);
    match live.sock_counters().into_iter().find(|(c, _)| *c == id) {
        None => r.line(Some(false), "sockets", format!("no counters for the test connection (cookie {id})")),
        Some((_, s)) => {
            let good = s.tgid == me() && s.tx == sent && s.rx == got;
            let detail = format!(
                "test connection to {addr}: owner {} (this process is {}), {} B sent and {} B received, {sent} B and {got} B expected",
                s.tgid,
                me(),
                s.tx,
                s.rx
            );
            r.line(Some(good), "sockets", detail);
        }
    }
    if !live.has_flows() {
        return r.line(None, "samples", "the packet-sampling programs did not attach");
    }
    let snap = tracked(live);
    let want = addr.to_string();
    let conn = snap.net.conns.iter().flatten().find(|c| c.remote == want && c.pid == me());
    match conn {
        None => r.line(Some(false), "samples", format!("no first bytes sampled from the test connection to {want}")),
        Some(c) => {
            let good = c.proto == "ssh" && c.info.as_deref() == Some("keye_server");
            let detail = format!(
                "test connection to {want}: protocol {} and server software {} read from its first bytes",
                c.proto,
                c.info.as_deref().unwrap_or("-")
            );
            r.line(Some(good), "samples", detail);
        }
    }
}

/// A DNS question for `name`, type A.
fn dns_question(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    // Recursion desired, one question.
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

/// One DNS question to a loopback address nothing listens on, so it
/// leaves no trace beyond this machine.
fn dns(live: &mut Live, r: &mut Report) {
    const NAME: &str = "keye-check.invalid";
    if !live.has_flows() {
        return r.line(None, "dns", "the packet-sampling programs did not attach");
    }
    let to: SocketAddr = ([127, 45, 67, 89], 53).into();
    // A resolver on every address would get the question, and might ask
    // upstream.
    let wildcard = sockdiag::dump()
        .is_ok_and(|l| l.iter().any(|d| !d.tcp && d.local.port() == 53 && d.local.ip().is_unspecified()));
    if wildcard {
        return r.line(None, "dns", "a resolver listens on port 53 on all addresses, so no test question is sent");
    }
    live.drain_flows(|_| {});
    let sent = UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(&dns_question(0x6b65, NAME), to));
    if let Err(e) = sent {
        return r.line(None, "dns", format!("could not send a UDP question to {to}: {e}"));
    }
    let snap = tracked(live);
    let row = snap.security.dns.iter().flat_map(|l| &l.entries).find(|e| e.query == NAME);
    match row {
        None => r.line(Some(false), "dns", format!("the question for {NAME} sent to {to} was not seen")),
        Some(e) => {
            let good = e.pid == Some(me()) && e.qtype == "A";
            let who = e.pid.map_or("an unknown process".into(), |p| format!("pid {p}"));
            r.line(Some(good), "dns", format!("question for {NAME} ({}) sent to {to}, seen from {who}", e.qtype));
        }
    }
}

// ── block I/O ───────────────────────────────────────────────────────────

/// Whether `dir` is on a disk rather than in memory (tmpfs, ramfs).
fn on_disk(dir: &Path) -> bool {
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: statfs fills `st`; `c` is a valid C string.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return false;
    }
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const RAMFS_MAGIC: i64 = 0x8584_58f6;
    !matches!(st.f_type as i64, TMPFS_MAGIC | RAMFS_MAGIC)
}

fn block(live: &Live, r: &mut Report) {
    let dir = Path::new("/var/tmp");
    if !on_disk(dir) {
        return r.line(None, "block I/O", "/var/tmp is in memory here, so writing to it reaches no disk");
    }
    let mut w = LatencyWindow::default();
    w.baseline(live.latency_counts());
    let path = dir.join(format!("keye-check-{}", me()));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        // Varied bytes, so filesystems that compress still write about 1 MiB.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let data: Vec<u8> = (0..FILE_BYTES)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        f.write_all(&data)?;
        f.sync_all()
    })();
    let _ = std::fs::remove_file(&path);
    if let Err(e) = written {
        return r.line(None, "block I/O", format!("could not write {}: {e}", path.display()));
    }
    w.push(live.latency_counts());
    let names: HashMap<u32, String> = disk_names();
    match w.latency(&names) {
        Some(l) if l.buckets.iter().any(|b| b.count > 0) => {
            let n: u64 = l.buckets.iter().map(|b| b.count).sum();
            let detail = format!(
                "{n} requests completed on {} while writing and syncing 1 MiB: p50 {}, p99 {}",
                l.device,
                fmt::micros(l.p50_us),
                fmt::micros(l.p99_us)
            );
            r.line(Some(true), "block I/O", detail);
        }
        _ => r.line(Some(false), "block I/O", "no completed disk requests seen while writing and syncing 1 MiB"),
    }
}
