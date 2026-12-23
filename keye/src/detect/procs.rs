//! What the process list and /proc tell about the processes running.

use super::*;

impl Engine {
    pub(super) fn check_procs(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let boot = inp.now_epoch as f64 - inp.uptime;
        let sweep_exe = self.tick.is_multiple_of(10);
        let sweep_socks = self.tick.is_multiple_of(5);
        for i in 0..snap.procs.list.len() {
            let p = &snap.procs.list[i];
            let (pid, start, comm, cmd, state, cpu) = (p.pid, p.start, p.comm.clone(), p.cmd.clone(), p.state, p.cpu);
            if pid == std::process::id() {
                continue;
            }
            let tick = self.tick;
            let t = self.meet(pid, Some(start));
            let first = !t.checked;
            let (from_tmp, unanswered) = (t.from_tmp, t.unanswered);
            t.checked = true;
            if first || (sweep_exe && t.exe_tick + 10 <= tick) {
                t.exe =
                    Some(std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned()));
                t.exe_tick = tick;
            }
            if first {
                t.argv0 = read_argv0(pid);
            }
            let exe = t.exe.clone().flatten();
            let argv0 = t.argv0.clone().unwrap_or_default();
            let epoch = (boot + start as f64 / inp.hz) as i64;
            let epoch = if first { epoch.max(inp.now_epoch - 5) } else { inp.now_epoch };
            if state == 'Z' {
                continue;
            }
            if first && (rules::kthread_like(&comm) || (rules::bracketed(&argv0) && rules::kthread_like(&argv0))) {
                let runs = match &exe {
                    Some(e) => format!("it runs {e}"),
                    None => format!("it is a user process ({})", snap.procs.list[i].user),
                };
                let shown = if rules::bracketed(&argv0) { argv0.clone() } else { comm.clone() };
                self.raise(
                    epoch,
                    pid,
                    &shown,
                    exe.as_deref(),
                    "fake-kthread",
                    "",
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("name looks like a kernel thread, but {runs}"),
                );
            }
            if let Some(e) = &exe {
                let (path, deleted) = match e.strip_suffix(" (deleted)") {
                    Some(p) => (p, true),
                    None => (e.as_str(), false),
                };
                if first && !from_tmp && rules::in_tmp(path) {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(path),
                        "exec-from-tmp",
                        &tmp_key(path),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("runs {path} from a world-writable folder"),
                    );
                }
                if path.starts_with("/memfd:") {
                    if !rules::memfd_expected(path) {
                        self.raise(
                            epoch,
                            pid,
                            &comm,
                            Some(path),
                            "memfd-exec",
                            path,
                            Severity::High,
                            None,
                            AlertSource::Local,
                            format!("runs from memory ({path}), with no file on disk"),
                        );
                    }
                } else if deleted && !unanswered && !rules::in_system(path) {
                    // Replaced files exist again (an upgrade or a rebuild).
                    let there = crate::lookup::exists(path);
                    if there.is_none() {
                        // Once is enough to wait for its filesystem.
                        self.meet(pid, Some(start)).unanswered = true;
                    }
                    if there == Some(false) {
                        self.raise(
                            inp.now_epoch,
                            pid,
                            &comm,
                            Some(path),
                            "deleted-exe",
                            path,
                            Severity::High,
                            None,
                            AlertSource::Local,
                            format!("its binary {path} was deleted after it started"),
                        );
                    }
                }
            }
            if first && rules::is_shell(&comm) {
                self.shell_parent(pid, &comm, &cmd, exe.as_deref(), epoch, snap, idx);
            }
            if sweep_socks && rules::is_shell(&comm) {
                self.shell_socket(pid, &comm, exe.as_deref(), inp.now_epoch);
            }
            self.hot(pid, &comm, exe.as_deref(), cpu, inp.now_epoch, snap);
        }
    }

    /// A shell whose input or output is a network connection: a reverse
    /// or bind shell.
    pub(super) fn shell_socket(&mut self, pid: u32, comm: &str, exe: Option<&str>, now_epoch: i64) {
        if self.sockets.is_empty() {
            return;
        }
        for fd in 0..=1 {
            let Ok(link) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else { continue };
            let link = link.to_string_lossy();
            let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) else { continue };
            let Ok(inode) = inode.parse::<u32>() else { continue };
            if let Some((tcp, remote)) = self.sockets.get(&inode).copied() {
                let proto = if tcp { "tcp" } else { "udp" };
                self.raise(
                    now_epoch,
                    pid,
                    comm,
                    exe,
                    "shell-with-socket",
                    "",
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("{comm}'s input and output are a {proto} connection to {remote}"),
                );
                return;
            }
        }
    }

    /// Sustained high CPU from a binary no package installed.
    pub(super) fn hot(&mut self, pid: u32, comm: &str, exe: Option<&str>, cpu: f32, now_epoch: i64, snap: &Snapshot) {
        let Some(t) = self.procs.get_mut(&pid) else { return };
        if cpu < 60.0 {
            t.hot_since = None;
            return;
        }
        if cpu < 80.0 && t.hot_since.is_none() {
            return;
        }
        let since = *t.hot_since.get_or_insert(now_epoch);
        let start = t.start.unwrap_or(0);
        if now_epoch - since < HOT_FOR || self.has_alert(pid, "miner-pattern") {
            return;
        }
        let Some(exe) = exe else { return };
        let path = exe.strip_suffix(" (deleted)").unwrap_or(exe);
        if rules::busy_by_design(path) || sandboxed(pid) {
            return;
        }
        let key = format!("{pid}:{start}");
        let unknown = match self.inspect.get(&key, path, std::path::Path::new(&format!("/proc/{pid}/exe"))) {
            None => return,
            Some(f) => match &f.owner {
                Owner::Package(_) => false,
                Owner::NotOwned => true,
                Owner::NoDb => !rules::in_system(path),
            },
        };
        if !unknown {
            return;
        }
        let ports: Vec<u16> = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter(|c| c.pid == pid)
            .filter_map(|c| c.remote.rsplit(':').next()?.parse().ok())
            .filter(|p| rules::mining_port(*p))
            .collect();
        let mins = (now_epoch - since) / 60;
        let mut reason = format!("unknown binary at {cpu:.0}% CPU for {mins} min");
        let severity = if let Some(p) = ports.first() {
            reason.push_str(&format!(", port {p} out"));
            Severity::High
        } else {
            Severity::Med
        };
        self.raise(now_epoch, pid, comm, Some(path), "miner-pattern", "", severity, None, AlertSource::Local, reason);
    }
}

/// The first argument of a process's command line.
fn read_argv0(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = raw.split(|&b| b == 0).next()?;
    Some(fmt::sanitize(&String::from_utf8_lossy(first)))
}

/// Whether a process runs in a container or app sandbox, from its cgroup.
fn sandboxed(pid: u32) -> bool {
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    ["app-flatpak-", "docker", "containerd", "libpod", "lxc", "snap."].iter().any(|k| cg.contains(k))
}
