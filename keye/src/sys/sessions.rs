//! Who is logged in: systemd-logind's sessions, or utmp without systemd.
//!
//! logind keeps a small key=value file per session in
//! `/run/systemd/sessions`, which sd-login itself reads; any user may read
//! them. utmp is the older record that login and sshd write.

use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub user: String,
    /// Logged in over the network: ssh.
    pub remote: bool,
    /// The address it came from, when remote.
    pub host: String,
    /// `pts/1`, `tty1`, or empty for a graphical session.
    pub tty: String,
    /// The session's first process: sshd's for ssh.
    pub leader: u32,
    /// `sshd`, `login`, `gdm-password`, `greetd`.
    pub service: String,
    /// When it started, seconds since the epoch.
    pub start: i64,
}

/// The sessions open now; `None` when there is neither logind nor utmp.
pub fn read() -> Option<Vec<Session>> {
    let logind = Path::new("/run/systemd/sessions");
    if logind.is_dir() {
        return Some(read_logind(logind));
    }
    std::fs::read("/run/utmp").ok().map(|b| parse_utmp(&b, |pid| Path::new(&format!("/proc/{pid}")).exists()))
}

fn read_logind(dir: &Path) -> Vec<Session> {
    let mut out: Vec<Session> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter(|e| !e.file_name().to_string_lossy().contains('.'))
                .filter_map(|e| {
                    let text = std::fs::read_to_string(e.path()).ok()?;
                    parse_logind(&e.file_name().to_string_lossy(), &text)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|s| s.start);
    out
}

/// A session file; `None` for sessions that aren't someone logging in
/// (the user manager, greeters, background jobs) or that are closing.
pub fn parse_logind(id: &str, text: &str) -> Option<Session> {
    let mut s = Session { id: id.to_string(), ..Default::default() };
    let mut class = "";
    let mut state = "";
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "USER" => s.user = v.to_string(),
            "REMOTE" => s.remote = v == "1",
            "REMOTE_HOST" => s.host = v.to_string(),
            "TTY" => s.tty = v.to_string(),
            "LEADER" => s.leader = v.parse().unwrap_or(0),
            "SERVICE" => s.service = v.to_string(),
            "REALTIME" => s.start = v.parse::<i64>().map(|us| us / 1_000_000).unwrap_or(0),
            "CLASS" => class = v,
            "STATE" => state = v,
            _ => {}
        }
    }
    (class.starts_with("user") && state != "closing" && !s.user.is_empty()).then_some(s)
}

const UTMP_SIZE: usize = 384;
const USER_PROCESS: i16 = 7;

/// glibc's `struct utmp` records: the logins whose process lives.
pub fn parse_utmp(b: &[u8], alive: impl Fn(u32) -> bool) -> Vec<Session> {
    let text = |r: &[u8]| {
        let end = r.iter().position(|&c| c == 0).unwrap_or(r.len());
        String::from_utf8_lossy(&r[..end]).into_owned()
    };
    b.as_chunks::<UTMP_SIZE>()
        .0
        .iter()
        .filter_map(|r| {
            let kind = i16::from_le_bytes([r[0], r[1]]);
            let pid = u32::from_le_bytes([r[4], r[5], r[6], r[7]]);
            if kind != USER_PROCESS || !alive(pid) {
                return None;
            }
            let host = text(&r[76..332]);
            // `:0` is a local X display, not a remote host.
            let remote = !host.is_empty() && !host.starts_with(':');
            Some(Session {
                id: text(&r[40..44]),
                user: text(&r[44..76]),
                remote,
                host: if remote { host } else { String::new() },
                tty: text(&r[8..40]),
                leader: pid,
                service: if remote { "sshd".into() } else { "login".into() },
                start: i64::from(i32::from_le_bytes([r[340], r[341], r[342], r[343]])),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logind_sessions() {
        let ssh = "# This is private data. Do not parse.\nUID=1000\nUSER=dev\nACTIVE=1\nSTATE=active\nREMOTE=1\nTYPE=tty\nCLASS=user\nTTY=pts/1\nSERVICE=sshd\nREMOTE_HOST=10.0.0.12\nLEADER=2290\nREALTIME=1797598408814864\n";
        let s = parse_logind("7", ssh).unwrap();
        assert_eq!(
            (s.user.as_str(), s.remote, s.host.as_str(), s.tty.as_str(), s.leader, s.start),
            ("dev", true, "10.0.0.12", "pts/1", 2290, 1_797_598_408)
        );
        let manager = "UID=1001\nUSER=svc\nSTATE=active\nREMOTE=0\nCLASS=manager\nSERVICE=systemd-user\n";
        assert!(parse_logind("1", manager).is_none());
        let closing = ssh.replace("STATE=active", "STATE=closing");
        assert!(parse_logind("7", &closing).is_none());
        let desktop =
            "USER=dev\nSTATE=active\nREMOTE=0\nTYPE=wayland\nCLASS=user\nTTY=tty1\nSERVICE=greetd\nLEADER=1408\n";
        assert!(!parse_logind("4", desktop).unwrap().remote);
    }

    fn record(kind: i16, pid: u32, line: &str, user: &str, host: &str, sec: i32) -> Vec<u8> {
        let mut r = vec![0u8; UTMP_SIZE];
        r[0..2].copy_from_slice(&kind.to_le_bytes());
        r[4..8].copy_from_slice(&pid.to_le_bytes());
        r[8..8 + line.len()].copy_from_slice(line.as_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[340..344].copy_from_slice(&sec.to_le_bytes());
        r
    }

    #[test]
    fn utmp_records() {
        let mut b = record(2, 0, "~", "reboot", "7.3.9", 100);
        b.extend(record(USER_PROCESS, 10, "pts/1", "dev", "203.0.113.5", 200));
        b.extend(record(USER_PROCESS, 11, "tty1", "dev", "", 300));
        b.extend(record(USER_PROCESS, 12, "pts/2", "gone", "10.0.0.1", 400));
        b.extend(record(8, 13, "pts/3", "dev", "", 500));
        let s = parse_utmp(&b, |pid| pid != 12);
        assert_eq!(s.len(), 2);
        assert!(s[0].remote && s[0].host == "203.0.113.5" && s[0].tty == "pts/1" && s[0].start == 200);
        assert!(!s[1].remote && s[1].user == "dev");
    }
}
