//! Listening ports: TCP sockets in LISTEN and UDP sockets bound to a fixed
//! port, from `sock_diag`, with the process that owns each.
//!
//! The owner comes from the eBPF side when it saw the `listen()` (the
//! socket's cookie), or else from the socket's inode in some process's
//! `/proc/<pid>/fd`. That scan reads every process's fd table, so it runs
//! only for sockets not yet placed and at most every ten seconds. Without
//! root it finds only the user's own processes.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::sockdiag::{DiagSock, TCP_CLOSE, TCP_LISTEN};
use crate::state::{Listener, Proc};
use crate::users::Users;

const SCAN_EVERY: Duration = Duration::from_secs(10);

/// Programs for which listening where others can reach them is the classic
/// bind shell or relay.
const RELAYS: [&str; 10] = ["nc", "ncat", "netcat", "socat", "sh", "bash", "dash", "zsh", "busybox", "telnetd"];

pub struct ListenTracker {
    /// When each listener was first seen, by (tcp, address, port).
    first_seen: HashMap<(bool, IpAddr, u16), Instant>,
    /// inode → pid, from fd scans.
    by_inode: HashMap<u32, u32>,
    /// Inodes a scan looked for and did not find.
    unplaced: HashSet<u32>,
    scanned: Option<Instant>,
    /// The first update: what is there then is not new.
    started: Option<Instant>,
    ephemeral: (u16, u16),
    users: Users,
}

fn ephemeral_range() -> (u16, u16) {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace().map(|n| n.parse::<u16>().ok());
            Some((it.next()??, it.next()??))
        })
        .unwrap_or((32768, 60999))
}

/// `socket:[12345]` → 12345.
pub fn socket_inode(link: &std::path::Path) -> Option<u32> {
    let s = link.to_str()?;
    s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Finds which processes hold the sockets in `want`: inode → pid.
pub fn scan_fds(want: &HashSet<u32>) -> HashMap<u32, u32> {
    let mut found = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return found };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path())
                && let Some(ino) = socket_inode(&link)
                && want.contains(&ino)
            {
                found.insert(ino, pid);
            }
        }
        if found.len() == want.len() {
            break;
        }
    }
    found
}

impl ListenTracker {
    pub fn new() -> Self {
        ListenTracker {
            first_seen: HashMap::new(),
            by_inode: HashMap::new(),
            unplaced: HashSet::new(),
            scanned: None,
            started: None,
            ephemeral: ephemeral_range(),
            users: Users::load(),
        }
    }

    fn listening(&self, d: &DiagSock) -> bool {
        if d.tcp {
            return d.state == TCP_LISTEN;
        }
        // Unconnected UDP on a chosen port; clients' ephemeral ports are
        // not services. Kernel sockets (WireGuard, VXLAN) have no inode.
        let port = d.local.port();
        let (lo, hi) = self.ephemeral;
        d.state == TCP_CLOSE && port != 0 && (!(lo..=hi).contains(&port) || d.inode == 0)
    }

    /// The listeners in `diag`, newest first. `owners`: socket cookie →
    /// pid from the eBPF side. `age`: how long a process has run.
    pub fn update(
        &mut self,
        diag: &[DiagSock],
        owners: &HashMap<u64, (u32, String)>,
        procs: &[Proc],
        age: impl Fn(u32) -> Option<u64>,
        now: Instant,
    ) -> Vec<Listener> {
        let first = *self.started.get_or_insert(now);
        let socks: Vec<&DiagSock> = diag.iter().filter(|d| self.listening(d)).collect();
        // Place the sockets nobody owns yet, now and then.
        let want: HashSet<u32> = socks
            .iter()
            .filter(|d| d.inode != 0 && !owners.contains_key(&d.cookie) && !self.by_inode.contains_key(&d.inode))
            .map(|d| d.inode)
            .collect();
        let fresh = !want.is_subset(&self.unplaced);
        if !want.is_empty()
            && (fresh || self.scanned.is_none_or(|t| now.duration_since(t) >= SCAN_EVERY * 6))
            && self.scanned.is_none_or(|t| now.duration_since(t) >= SCAN_EVERY)
        {
            let found = scan_fds(&want);
            self.unplaced = want.iter().filter(|i| !found.contains_key(i)).copied().collect();
            self.by_inode.extend(found);
            self.scanned = Some(now);
        }
        let by_pid: HashMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
        let live: HashSet<u32> = socks.iter().map(|d| d.inode).collect();
        self.by_inode.retain(|ino, _| live.contains(ino));
        let mut seen_keys = HashSet::new();
        let mut out = Vec::new();
        for d in socks {
            let key = (d.tcp, d.local.ip(), d.local.port());
            // A port bound by several sockets (SO_REUSEPORT workers) once.
            if !seen_keys.insert(key) {
                continue;
            }
            let since = *self.first_seen.entry(key).or_insert(now);
            let pid = owners.get(&d.cookie).map(|o| o.0).or_else(|| self.by_inode.get(&d.inode).copied());
            let p = pid.and_then(|pid| by_pid.get(&pid));
            let new = since > first + Duration::from_secs(2);
            let seen_for = now.duration_since(since).as_secs();
            let comm = p.map(|p| p.comm.clone()).or_else(|| owners.get(&d.cookie).map(|o| o.1.clone()));
            let exposed = !d.local.ip().is_loopback();
            out.push(Listener {
                tcp: d.tcp,
                addr: d.local.ip().to_string(),
                port: d.local.port(),
                pid,
                process: p.filter(|p| !p.cmd.is_empty()).map(|p| p.cmd.clone()).or_else(|| comm.clone()),
                user: self.users.name(d.uid),
                ctr: p.and_then(|p| p.ctr.clone()),
                age_secs: if new { Some(seen_for) } else { pid.and_then(&age) },
                new,
                exposed,
                flagged: exposed && comm.as_deref().is_some_and(|c| RELAYS.contains(&c)),
            });
        }
        self.first_seen.retain(|k, _| seen_keys.contains(k));
        // Known ones by protocol and port; then the new ones, oldest first.
        out.sort_by(|a, b| {
            a.new
                .cmp(&b.new)
                .then_with(|| if a.new { b.age_secs.cmp(&a.age_secs) } else { std::cmp::Ordering::Equal })
                .then(b.tcp.cmp(&a.tcp))
                .then(a.port.cmp(&b.port))
                .then(a.addr.cmp(&b.addr))
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(tcp: bool, state: u8, local: &str, cookie: u64, inode: u32) -> DiagSock {
        DiagSock {
            tcp,
            state,
            local: local.parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            cookie,
            uid: 0,
            inode,
        }
    }

    #[test]
    fn finds_listeners_and_their_owners() {
        let mut t = ListenTracker::new();
        t.ephemeral = (32768, 60999);
        t.users = Users::parse("root:x:0:0::/root:/bin/sh\n");
        let t0 = Instant::now();
        let diag = vec![
            sock(true, TCP_LISTEN, "0.0.0.0:22", 1, 0),
            sock(true, TCP_LISTEN, "0.0.0.0:22", 2, 0),
            sock(false, TCP_CLOSE, "127.0.0.53:53", 3, 0),
            sock(false, TCP_CLOSE, "0.0.0.0:45000", 4, 77),
            sock(true, 1, "10.0.0.2:51000", 5, 0),
        ];
        let owners = HashMap::from([(1, (1890, "sshd".to_string()))]);
        let procs = vec![
            Proc { pid: 1890, comm: "sshd".into(), cmd: "sshd: /usr/bin/sshd -D".into(), ..Default::default() },
            Proc { pid: 9161, comm: "nc".into(), cmd: "nc -lvp 4444".into(), ..Default::default() },
        ];
        let out = t.update(&diag, &owners, &procs, |_| Some(3600), t0);
        assert_eq!(out.len(), 2, "{out:?}");
        let ssh = out.iter().find(|l| l.port == 22).unwrap();
        assert_eq!(
            (ssh.pid, ssh.process.as_deref(), ssh.age_secs),
            (Some(1890), Some("sshd: /usr/bin/sshd -D"), Some(3600))
        );
        assert!(ssh.exposed && !ssh.new && !ssh.flagged);
        let dns = out.iter().find(|l| l.port == 53).unwrap();
        assert!(!dns.tcp && !dns.exposed && dns.pid.is_none());
        assert_eq!(dns.user, "root");

        // A port that opens later is new, and sorts last; nc listening is
        // flagged.
        let mut later = diag.clone();
        later.push(sock(true, TCP_LISTEN, "0.0.0.0:4444", 9, 0));
        let owners = HashMap::from([(9, (9161, "nc".to_string()))]);
        let out = t.update(&later, &owners, &procs, |_| None, t0 + Duration::from_secs(60));
        let last = out.last().unwrap();
        assert_eq!((last.port, last.new, last.process.as_deref()), (4444, true, Some("nc -lvp 4444")));
        assert_eq!((last.age_secs, last.flagged), (Some(0), true));
        assert_eq!(out[0].port, 22);
    }

    #[test]
    fn inode_links() {
        assert_eq!(socket_inode(std::path::Path::new("socket:[12345]")), Some(12345));
        assert_eq!(socket_inode(std::path::Path::new("/dev/null")), None);
    }
}
