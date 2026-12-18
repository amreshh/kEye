//! The process table from `/proc/<pid>/{stat,cmdline,io}`.
//!
//! To stay cheap on a machine with hundreds of processes, each tick reads
//! only `stat` for every process. `cmdline` is read when a process is new
//! or has exec'd (its name changed), and otherwise every ten ticks; `io`
//! is read when the process used CPU, and otherwise every five ticks.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

use super::procfile::{Dir, ascii, field_u64, read_all_at};
use crate::fmt;
use crate::state::Proc;
use crate::users::Users;

const PF_KTHREAD: u64 = 0x0020_0000;
const CMDLINE_MAX: usize = 4096;

/// The fields of `/proc/<pid>/stat` that kEye uses.
#[derive(Debug, PartialEq)]
pub struct Stat<'a> {
    pub pid: u32,
    pub comm: &'a str,
    pub state: char,
    pub ppid: u32,
    pub flags: u64,
    pub minflt: u64,
    pub majflt: u64,
    pub utime: u64,
    pub stime: u64,
    pub nice: i64,
    pub threads: u32,
    /// Clock ticks after boot.
    pub start: u64,
    pub vsize: u64,
    pub rss_pages: u64,
}

/// Parses `/proc/<pid>/stat`. The name may contain spaces and parentheses,
/// so the fields are counted from the last `)`.
pub fn parse_stat(text: &str) -> Option<Stat<'_>> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let pid = text[..open].trim().parse().ok()?;
    let comm = text.get(open + 1..close)?;
    let mut it = text[close + 1..].split_ascii_whitespace();
    let state = it.next()?.chars().next()?;
    // Field n of proc(5) is rest[n - 4].
    let rest: Vec<&str> = it.take(21).collect();
    let num = |n: usize| rest.get(n - 4)?.parse::<u64>().ok();
    Some(Stat {
        pid,
        comm,
        state,
        ppid: num(4)? as u32,
        flags: num(9)?,
        minflt: num(10)?,
        majflt: num(12)?,
        utime: num(14)?,
        stime: num(15)?,
        nice: rest.get(19 - 4)?.parse().ok()?,
        threads: num(20)? as u32,
        start: num(22)?,
        vsize: num(23)?,
        rss_pages: num(24)?,
    })
}

/// `argv[0]` shortened to its file name, then the arguments.
pub fn format_cmdline(raw: &[u8], comm: &str) -> String {
    let end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let raw = &raw[..end];
    if raw.is_empty() {
        return format!("[{comm}]");
    }
    let mut parts = raw.split(|&b| b == 0);
    let argv0 = String::from_utf8_lossy(parts.next().unwrap_or_default());
    let name = program_name(&argv0);
    let mut out = if name.is_empty() { comm.to_string() } else { name.to_string() };
    for p in parts {
        out.push(' ');
        out.push_str(&String::from_utf8_lossy(p));
    }
    fmt::sanitize(&out)
}

/// `/usr/bin/python3` → `python3`. A rewritten title such as
/// `sshd: alice@pts/0` is kept whole: only a `/` before the first space
/// counts as a path.
fn program_name(argv0: &str) -> &str {
    let head = argv0.find(' ').unwrap_or(argv0.len());
    match argv0[..head].rfind('/') {
        Some(i) => &argv0[i + 1..],
        None => argv0,
    }
}

enum Io {
    Unknown,
    /// `/proc/<pid>/io` needs ptrace access: root, or the same user.
    Denied,
    Read {
        read: u64,
        write: u64,
        at: Instant,
    },
}

/// Samples of CPU% kept per process for [`Proc::cpu_avg`]: 10 s at the
/// default refresh.
const AVG_SAMPLES: usize = 10;

struct Prev {
    start: u64,
    cpu_ticks: u64,
    /// The last [`AVG_SAMPLES`] CPU% readings, newest at `recent_at`.
    recent: [f32; AVG_SAMPLES],
    recent_n: u8,
    recent_at: u8,
    comm: String,
    cmd: String,
    uid: u32,
    user: String,
    io: Io,
    seen: u64,
}

/// Processes and the task counts for the header.
pub struct Scan {
    pub list: Vec<Proc>,
    pub tasks: u32,
    pub running: u32,
}

pub struct ProcScanner {
    proc: Option<Dir>,
    users: Users,
    page: u64,
    hz: f64,
    prev: HashMap<u32, Prev>,
    /// Kernel threads: pid → (tick last verified, tick last seen). They
    /// are counted, never listed, so their `stat` is re-read only every
    /// ten ticks (staggered) to notice a reused PID.
    kthreads: HashMap<u32, (u64, u64)>,
    last: Option<Instant>,
    tick: u64,
    buf: Vec<u8>,
    cmd_buf: Vec<u8>,
    path: String,
}

impl ProcScanner {
    pub fn new() -> Self {
        // SAFETY: sysconf has no preconditions.
        let (page, hz) = unsafe { (libc::sysconf(libc::_SC_PAGESIZE), libc::sysconf(libc::_SC_CLK_TCK)) };
        ProcScanner {
            proc: Dir::open(c"/proc").ok(),
            users: Users::load(),
            page: if page > 0 { page as u64 } else { 4096 },
            hz: if hz > 0 { hz as f64 } else { 100.0 },
            prev: HashMap::new(),
            kthreads: HashMap::new(),
            last: None,
            tick: 0,
            buf: Vec::with_capacity(1024),
            cmd_buf: vec![0; CMDLINE_MAX],
            path: String::with_capacity(32),
        }
    }

    /// Reads every process. `uptime` (seconds, fractional) lets processes
    /// started since the last scan get a CPU figure on their first sighting.
    pub fn scan(&mut self, mem_total: u64, uptime: f64) -> Scan {
        let now = Instant::now();
        let elapsed = self.last.map(|l| now.duration_since(l).as_secs_f64());
        self.last = Some(now);
        self.tick += 1;
        let mut out = Scan { list: Vec::with_capacity(self.prev.len().max(256)), tasks: 0, running: 0 };
        let Some(entries) = std::fs::read_dir("/proc").ok() else { return out };
        let tick = self.tick;
        for e in entries.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            if let Some((verified, seen)) = self.kthreads.get_mut(&pid)
                && tick - *verified < 10
                && !(tick + pid as u64).is_multiple_of(10)
            {
                *seen = tick;
                out.tasks += 1;
                continue;
            }
            if let Some(p) = self.read_one(pid, now, elapsed, mem_total, uptime, &mut out) {
                self.kthreads.remove(&pid);
                out.list.push(p);
            }
        }
        self.prev.retain(|_, p| p.seen == tick);
        self.kthreads.retain(|_, (_, seen)| *seen == tick);
        out
    }

    fn read_one(
        &mut self,
        pid: u32,
        now: Instant,
        elapsed: Option<f64>,
        mem_total: u64,
        uptime: f64,
        out: &mut Scan,
    ) -> Option<Proc> {
        let dir = self.proc.as_mut()?;
        self.path.clear();
        let _ = write!(self.path, "{pid}/stat");
        let file = dir.open_file(&self.path).ok()?;
        let uid = file.metadata().map(|m| m.uid()).unwrap_or(0);
        read_all_at(&file, &mut self.buf).ok()?;
        drop(file);
        let text = ascii(&self.buf);
        let st = parse_stat(text)?;
        out.tasks += 1;
        if st.state == 'R' {
            out.running += 1;
        }
        if st.flags & PF_KTHREAD != 0 {
            self.kthreads.insert(pid, (self.tick, self.tick));
            return None;
        }
        let cpu_ticks = st.utime + st.stime;
        let tick = self.tick;

        let known = self.prev.get(&pid).is_some_and(|p| p.start == st.start);
        let cpu = match (known, elapsed) {
            (true, Some(dt)) if dt > 0.0 => {
                let prev = self.prev[&pid].cpu_ticks;
                cpu_ticks.saturating_sub(prev) as f64 / self.hz / dt * 100.0
            }
            // Started since the last scan: average over its lifetime.
            (false, Some(dt)) => {
                let age = uptime - st.start as f64 / self.hz;
                if age > 0.0 && age <= dt + 1.0 { cpu_ticks as f64 / self.hz / age.max(0.01) * 100.0 } else { 0.0 }
            }
            _ => 0.0,
        };
        let ran = !known || self.prev[&pid].cpu_ticks != cpu_ticks;
        let comm = st.comm.to_string();
        let (state, ppid, threads, start) = (st.state, st.ppid, st.threads, st.start);
        let rss = st.rss_pages * self.page;

        // Command line: on first sight, after exec, and every ten ticks.
        let stagger = (tick + pid as u64).is_multiple_of(10);
        let need_cmd = !known || self.prev[&pid].comm != comm || stagger;
        let cmd = if need_cmd {
            self.path.clear();
            let _ = write!(self.path, "{pid}/cmdline");
            let dir = self.proc.as_mut()?;
            match dir.read_prefix(&self.path, &mut self.cmd_buf) {
                Ok(n) => format_cmdline(&self.cmd_buf[..n], &comm),
                Err(_) => format!("[{comm}]"),
            }
        } else {
            self.prev[&pid].cmd.clone()
        };

        // Disk I/O.
        let io_due = ran || (tick + pid as u64).is_multiple_of(5);
        let prev_io =
            if known { std::mem::replace(&mut self.prev.get_mut(&pid)?.io, Io::Unknown) } else { Io::Unknown };
        let (io, read_bps, write_bps) = match prev_io {
            Io::Denied => (Io::Denied, None, None),
            prev if io_due => match self.read_io(pid) {
                Ok((r, w)) => {
                    let rates = match prev {
                        Io::Read { read, write, at } => {
                            let dt = now.duration_since(at).as_secs_f64().max(0.001);
                            (r.saturating_sub(read) as f64 / dt, w.saturating_sub(write) as f64 / dt)
                        }
                        _ => (0.0, 0.0),
                    };
                    (Io::Read { read: r, write: w, at: now }, Some(rates.0), Some(rates.1))
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => (Io::Denied, None, None),
                Err(_) => (Io::Unknown, None, None),
            },
            // Not due: it did not run, so it did no I/O.
            prev @ Io::Read { .. } => (prev, Some(0.0), Some(0.0)),
            Io::Unknown => (Io::Unknown, None, None),
        };

        let (read_total, write_total) = match io {
            Io::Read { read, write, .. } => (Some(read), Some(write)),
            _ => (None, None),
        };
        let user = match self.prev.get(&pid) {
            Some(p) if known && p.uid == uid => p.user.clone(),
            _ => self.users.name(uid),
        };
        let (mut recent, mut recent_n, mut recent_at) = match self.prev.get(&pid) {
            Some(p) if known => (p.recent, p.recent_n, p.recent_at),
            _ => ([0.0; AVG_SAMPLES], 0, 0),
        };
        if elapsed.is_some() {
            recent_at = (recent_at + 1) % AVG_SAMPLES as u8;
            recent[recent_at as usize] = cpu as f32;
            recent_n = (recent_n + 1).min(AVG_SAMPLES as u8);
        }
        let cpu_avg = if recent_n == 0 { cpu as f32 } else { recent.iter().sum::<f32>() / recent_n as f32 };
        self.prev.insert(
            pid,
            Prev {
                start,
                cpu_ticks,
                recent,
                recent_n,
                recent_at,
                comm: comm.clone(),
                cmd: cmd.clone(),
                uid,
                user: user.clone(),
                io,
                seen: tick,
            },
        );
        Some(Proc {
            pid,
            ppid,
            uid,
            start,
            user,
            cpu: cpu as f32,
            cpu_avg,
            mem: if mem_total > 0 { (rss as f64 / mem_total as f64 * 100.0) as f32 } else { 0.0 },
            rss,
            read_bps,
            write_bps,
            read_total,
            write_total,
            rx_bps: None,
            tx_bps: None,
            gpu: None,
            ctr: None,
            cmd,
            comm,
            state,
            threads,
            flagged: false,
        })
    }

    fn read_io(&mut self, pid: u32) -> io::Result<(u64, u64)> {
        self.path.clear();
        let _ = write!(self.path, "{pid}/io");
        let dir = self.proc.as_mut().ok_or(io::ErrorKind::NotFound)?;
        dir.read(&self.path, &mut self.buf)?;
        let t = ascii(&self.buf);
        Ok((field_u64(t, "read_bytes").unwrap_or(0), field_u64(t, "write_bytes").unwrap_or(0)))
    }

    pub fn hz(&self) -> f64 {
        self.hz
    }

    pub fn page_size(&self) -> u64 {
        self.page
    }

    /// The start time (clock ticks after boot) of a process seen in the
    /// last scan.
    pub fn start_of(&self, pid: u32) -> Option<u64> {
        self.prev.get(&pid).map(|p| p.start)
    }

    /// How long the process has run, at `uptime` seconds after boot.
    pub fn age_secs(&self, pid: u32, uptime: f64) -> Option<u64> {
        let start = self.start_of(pid)? as f64 / self.hz;
        Some((uptime - start).max(0.0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_awkward_name() {
        let t = "4242 (my (odd) proc) S 1 4242 4242 0 -1 4194304 100 0 7 0 250 50 0 0 25 -5 3 0 12345 1000000 512 18446744073709551615";
        let s = parse_stat(t).unwrap();
        assert_eq!(s.pid, 4242);
        assert_eq!(s.comm, "my (odd) proc");
        assert_eq!(s.state, 'S');
        assert_eq!(s.ppid, 1);
        assert_eq!(s.flags, 4194304);
        assert_eq!((s.utime, s.stime), (250, 50));
        assert_eq!(s.threads, 3);
        assert_eq!(s.start, 12345);
        assert_eq!(s.rss_pages, 512);
        assert_eq!((s.minflt, s.majflt, s.nice, s.vsize), (100, 7, -5, 1_000_000));
    }

    #[test]
    fn stat_truncated_is_none() {
        assert!(parse_stat("12 (x) S 1 2 3").is_none());
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn cmdlines() {
        assert_eq!(
            format_cmdline(b"/usr/bin/python3\0train.py\0--epochs\x0040\0", "python3"),
            "python3 train.py --epochs 40"
        );
        assert_eq!(format_cmdline(b"", "kworker/0:1"), "[kworker/0:1]");
        assert_eq!(format_cmdline(b"sshd: alice@pts/0\0\0\0", "sshd"), "sshd: alice@pts/0");
        assert_eq!(format_cmdline(b"/\0x\0", "weird"), "weird x");
        assert_eq!(format_cmdline(b"bash\0-c\0echo\ta\nb\0", "bash"), "bash -c echo a b");
    }

    #[test]
    fn scans_this_system() {
        let mut s = ProcScanner::new();
        let first = s.scan(1 << 30, 1000.0);
        assert!(first.tasks as usize >= first.list.len());
        let me = std::process::id();
        let p = first.list.iter().find(|p| p.pid == me).expect("own process listed");
        assert!(p.rss > 0);
        assert!(!p.cmd.is_empty());
        // Our own io file is readable.
        let second = s.scan(1 << 30, 1001.0);
        let p = second.list.iter().find(|p| p.pid == me).unwrap();
        assert!(p.read_bps.is_some());
    }
}
