//! Isolation: what left a sandbox, and containers that can reach the host.
//!
//! The grouping (`sys::sandbox`) finds a process back in the host's
//! network or mounts (setns()); here those become alerts, with traffic from
//! a sandbox that has no network, containers with every capability, and
//! container runtime sockets mounted into a container.

use std::collections::HashSet;
use std::net::SocketAddr;

use super::Engine;
use crate::state::{AlertSource, Group, GroupKind, Severity, Snapshot};

/// The rules of the isolation family: the containers screen lists them.
pub const RULES: [&str; 5] =
    ["sandbox-escape", "sandbox-traffic", "container-privileged", "docker-socket", "flatpak-override"];

/// `started with --unshare-net, but `: what the sandbox was asked for.
fn asked_for(g: &Group, ns: &str) -> String {
    match (g.kind, ns) {
        (GroupKind::Bwrap | GroupKind::Flatpak | GroupKind::Firejail, "net")
            if g.cmd.contains("--unshare-net") || g.cmd.contains("--unshare-all") =>
        {
            "started with --unshare-net, but ".into()
        }
        (GroupKind::Firejail, "net") if g.cmd.contains("--net=none") => "started with --net=none, but ".into(),
        _ => format!("has its own {ns} namespace, but "),
    }
}

fn is_remote(remote: &str) -> bool {
    remote.parse::<SocketAddr>().is_ok_and(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
}

impl Engine {
    pub(super) fn check_isolation(&mut self, snap: &mut Snapshot, now: i64, active: bool) {
        let mut groups = std::mem::take(&mut snap.containers.groups);
        for g in groups.iter_mut().filter(|g| g.kind != GroupKind::Host) {
            // Traffic with the network isolated: a sandbox's own network
            // namespace has only loopback.
            let net_isolated = g.isolated.is_some_and(|iso| iso[crate::sys::sandbox::NET]);
            if net_isolated && !g.kind.container() {
                let pids: HashSet<u32> = g.members.iter().map(|m| m.pid).collect();
                let mut seen: Vec<(u32, String)> = Vec::new();
                match &snap.net.conns {
                    Some(conns) => {
                        for c in conns.iter().filter(|c| pids.contains(&c.pid) && is_remote(&c.remote)) {
                            seen.push((c.pid, c.remote.clone()));
                        }
                    }
                    // Without eBPF, only what is in the host's socket
                    // table: an escaped process's.
                    None => {
                        for e in g.escapes.iter().filter(|e| e.ns == "net") {
                            for fd in std::fs::read_dir(format!("/proc/{}/fd", e.pid)).into_iter().flatten().flatten() {
                                let Ok(link) = std::fs::read_link(fd.path()) else { continue };
                                let Some(inode) = crate::sys::listen::socket_inode(&link) else { continue };
                                if let Some((_, remote)) = self.sockets.get(&inode) {
                                    seen.push((e.pid, remote.to_string()));
                                }
                            }
                        }
                    }
                }
                for (pid, remote) in seen {
                    if !g.traffic.contains(&remote) {
                        g.traffic.push(remote.clone());
                    }
                    if active {
                        let exe = self.exe_of(pid);
                        let cc = remote
                            .parse::<SocketAddr>()
                            .ok()
                            .and_then(|a| {
                                self.intel.geoip.get_mut().map(|db| db.country(a.ip()).unwrap_or_else(|| "??".into()))
                            })
                            .map(|c| format!(" {c}"))
                            .unwrap_or_default();
                        self.raise(
                            now,
                            pid,
                            &g.label,
                            exe.as_deref(),
                            "sandbox-traffic",
                            &remote,
                            Severity::High,
                            None,
                            AlertSource::Local,
                            format!("pid {pid} connected to {remote}{cc} from a sandbox without a network"),
                        );
                    }
                }
            }
            if active {
                for e in g.escapes.iter().filter(|e| !e.inherited) {
                    let how = if e.moved {
                        format!("called setns() into the host {} namespace", e.ns)
                    } else {
                        format!("runs in the host {} namespace, under a parent inside it", e.ns)
                    };
                    let exe = self.exe_of(e.pid);
                    let reason = format!("{}pid {} {how}", asked_for(g, e.ns), e.pid);
                    self.raise(
                        now,
                        e.pid,
                        &g.label,
                        exe.as_deref(),
                        "sandbox-escape",
                        &format!("{}:{}", e.ns, e.start),
                        Severity::High,
                        None,
                        AlertSource::Local,
                        reason,
                    );
                }
                if g.privileged {
                    self.raise(
                        now,
                        g.root,
                        &g.label,
                        None,
                        "container-privileged",
                        &g.key,
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("{} runs with every capability (--privileged): root in it is root on the host", g.name),
                    );
                }
                if let Some(sock) = &g.sock {
                    self.raise(
                        now,
                        g.root,
                        &g.label,
                        None,
                        "docker-socket",
                        &g.key,
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("{sock} is mounted in {}: through it, it can start a privileged container", g.name),
                    );
                }
            }
            g.alert = if let Some(e) = g.escapes.first() {
                Some(format!("⚠ {} escaped via setns()", e.ns))
            } else if !g.traffic.is_empty() {
                Some("⚠ traffic without a network".into())
            } else if g.privileged {
                Some("⚠ privileged: every capability".into())
            } else {
                g.sock.as_ref().map(|s| format!("⚠ {} mounted", s.rsplit('/').next().unwrap_or(s)))
            };
        }
        snap.containers.groups = groups;
    }

    /// Flatpak apps: what they may do and did, and overrides that widen
    /// a sandbox.
    pub(super) fn check_flatpak(&mut self, snap: &mut Snapshot, now: i64, active: bool) {
        self.flatpak.update(snap, &self.sockets, self.intel.geoip.get_mut(), now);
        for w in std::mem::take(&mut self.flatpak.widened) {
            if !active {
                continue;
            }
            let (name, pid) = match &w.app {
                Some(app) => {
                    let pid = snap.flatpak.apps.iter().find(|a| &a.id == app).and_then(|a| a.pid).unwrap_or(0);
                    (format!("fp:{app}"), pid)
                }
                None => ("flatpak (all apps)".to_string(), 0),
            };
            let severity = if w.level == crate::sys::flatpak::Level::Host { Severity::High } else { Severity::Med };
            self.raise(
                now,
                pid,
                &name,
                None,
                "flatpak-override",
                &format!("{name}:{}", w.option),
                severity,
                None,
                AlertSource::Local,
                format!("permission widened: {} added to {}", w.option, w.place),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_sandbox_asked_for() {
        let g = Group { kind: GroupKind::Bwrap, cmd: "bwrap --unshare-all -- zathura".into(), ..Default::default() };
        assert_eq!(asked_for(&g, "net"), "started with --unshare-net, but ");
        assert_eq!(asked_for(&g, "mnt"), "has its own mnt namespace, but ");
        assert!(is_remote("198.51.100.20:443"));
        assert!(!is_remote("127.0.0.1:8080"));
        assert!(!is_remote("[::1]:53"));
    }
}
