//! The checks on what other panels collect: connections, DNS answers,
//! listening ports and the kernel's settings, against the built-in rules,
//! Falco's, the feeds and the baseline.

use super::*;

impl Engine {
    pub(super) fn falco_wants(&self, kind: falco::Kind) -> bool {
        self.intel.falco.get().is_some_and(|set| set.rules.iter().any(|r| r.applies_to(kind)))
    }

    /// What kEye knows of a running or recently started process.
    pub(super) fn facts(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> intel::ProcFacts {
        let p = idx.get(&pid).map(|&i| &snap.procs.list[i]);
        let exec = self.execs.get(&pid);
        let name = p.map(|p| p.comm.clone()).or_else(|| exec.map(|e| e.comm.clone())).unwrap_or_default();
        let cmd = p.map(|p| p.cmd.clone()).or_else(|| exec.map(|e| e.cmd.clone())).unwrap_or_default();
        intel::ProcFacts {
            pid,
            name,
            exepath: self.exe_of(pid),
            argv: cmd.split_whitespace().map(str::to_string).collect(),
            uid: p.map(|p| p.uid),
            user: p.map(|p| p.user.clone()),
            container: p.and_then(|p| p.ctr.clone()),
            ..Default::default()
        }
    }

    /// Its parent, grandparent and so on, up to eight.
    pub(super) fn ancestor_facts(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Vec<intel::ProcFacts> {
        let mut out: Vec<intel::ProcFacts> = Vec::new();
        let mut cur = self.parent_of(pid, snap, idx);
        while let Some(p) = cur {
            if p == 0 || out.len() >= 8 || out.iter().any(|a| a.pid == p) || p == pid {
                break;
            }
            out.push(self.facts(p, snap, idx));
            if p == 1 {
                break;
            }
            cur = self.parent_of(p, snap, idx);
        }
        out
    }

    /// Runs the Falco rules for `kind` and raises what matches.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn falco(
        &mut self,
        kind: falco::Kind,
        me: intel::ProcFacts,
        fd: Option<intel::FdFacts>,
        epoch: i64,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
    ) {
        let ancestors = self.ancestor_facts(me.pid, snap, idx);
        let hits: Vec<(String, Severity, Option<String>, String)> = {
            let Some(set) = self.intel.falco.get() else { return };
            let ev = intel::FalcoEv { kind, proc_: &me, ancestors: &ancestors, fd: fd.as_ref() };
            set.rules
                .iter()
                .filter(|r| r.matches(&ev))
                .map(|r| (r.name.clone(), r.severity, r.technique.clone(), falco::render(&r.output, &ev)))
                .collect()
        };
        let key = fd.as_ref().and_then(|f| f.path.clone().or_else(|| f.remote.map(|r| r.ip().to_string())));
        for (rule, severity, technique, output) in hits {
            let reason = if output.is_empty() { rule.clone() } else { output };
            self.raise(
                epoch,
                me.pid,
                &me.name,
                me.exepath.as_deref(),
                &rule,
                key.as_deref().unwrap_or(""),
                severity,
                technique.as_deref(),
                AlertSource::Falco,
                reason,
            );
        }
    }

    /// The feed and Falco on new connections and DNS answers; the hash
    /// lists on binaries; Falco on new processes when there are no exec
    /// events.
    pub(super) fn check_intel(&mut self, snap: &mut Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let now = inp.now_epoch;
        let feed_name = match &self.intel.feed {
            intel::Slot::Loaded { path, .. } => std::path::Path::new(path)
                .file_name()
                .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned()),
            _ => String::new(),
        };
        // Connections.
        let conns: Vec<(usize, u32, String, String, String)> = snap
            .net
            .conns
            .iter()
            .flatten()
            .enumerate()
            .filter(|(_, c)| !self.seen.addresses.contains(&(c.pid, c.remote.clone())))
            .map(|(i, c)| (i, c.pid, c.comm.clone(), c.remote.clone(), c.proto.clone()))
            .collect();
        for (i, pid, comm, remote, proto) in conns {
            self.seen.addresses.insert((pid, remote.clone()));
            let Ok(addr) = remote.parse::<SocketAddr>() else { continue };
            if let Some(hit) = self.intel.feed.get().and_then(|f| f.ip(addr.ip())) {
                if let Some(c) = snap.net.conns.as_mut().and_then(|c| c.get_mut(i)) {
                    c.flagged = true;
                }
                let family = hit.family.map(|f| format!(" ({f})")).unwrap_or_default();
                let exe = self.exe_of(pid);
                self.raise(
                    now,
                    pid,
                    &comm,
                    exe.as_deref(),
                    "bad-ip",
                    &hit.what,
                    Severity::High,
                    None,
                    AlertSource::IpFeed,
                    format!("talks to {}, found in {feed_name}{family}", hit.what),
                );
                self.trail(now, "intel", pid, format!("{} matched {feed_name}", hit.what), Some("ip-feed".into()));
            }
            if self.falco_wants(falco::Kind::Connect) {
                let mut me = self.facts(pid, snap, idx);
                if me.name.is_empty() {
                    me.name = comm.clone();
                }
                let udp = matches!(proto.as_str(), "dns" | "quic" | "ntp" | "mdns" | "ssdp" | "stun" | "wireguard");
                let fd = intel::FdFacts { remote: Some(addr), udp, ..Default::default() };
                self.falco(falco::Kind::Connect, me, Some(fd), now, snap, idx);
            }
        }
        // Without eBPF there is no per-process list: the kernel's socket
        // list, and the owner looked up only for an address that is listed.
        if snap.net.conns.is_none()
            && let Some(feed) = self.intel.feed.get().filter(|f| f.len() > 0)
        {
            let mut hits = Vec::new();
            for (&inode, &(_, remote)) in &self.sockets {
                let key = (0, format!("sock:{inode}:{remote}"));
                if self.seen.addresses.contains(&key) {
                    continue;
                }
                self.seen.addresses.insert(key);
                if let Some(h) = feed.ip(remote.ip()) {
                    hits.push((inode, remote, h));
                }
            }
            if !hits.is_empty() {
                let want: HashSet<u32> = hits.iter().map(|h| h.0).collect();
                let owners = crate::sys::listen::scan_fds(&want);
                for (inode, remote, h) in hits {
                    let pid = owners.get(&inode).copied().unwrap_or(0);
                    let name = self.name_of(pid, snap, idx).unwrap_or_else(|| "?".into());
                    let family = h.family.map(|f| format!(" ({f})")).unwrap_or_default();
                    let exe = self.exe_of(pid);
                    self.raise(
                        now,
                        pid,
                        &name,
                        exe.as_deref(),
                        "bad-ip",
                        &h.what,
                        Severity::High,
                        None,
                        AlertSource::IpFeed,
                        format!("talks to {remote}, found in {feed_name}{family}"),
                    );
                    self.trail(now, "intel", pid, format!("{} matched {feed_name}", h.what), Some("ip-feed".into()));
                }
            }
        }
        // DNS: the names asked and the addresses given.
        if let Some(feed) = self.intel.feed.get().filter(|f| f.len() > 0) {
            let mut hits = Vec::new();
            for e in snap.security.dns.iter_mut().flat_map(|d| d.entries.iter_mut()) {
                let name_hit = feed.domain(&e.query);
                let ip_hit = e.answer.parse::<IpAddr>().ok().and_then(|ip| feed.ip(ip));
                if let Some(h) = name_hit.or(ip_hit) {
                    e.flagged = true;
                    e.note = Some("feed".into());
                    if let Some(pid) = e.pid {
                        hits.push((pid, e.process.clone(), e.query.clone(), h));
                    }
                }
            }
            for (pid, process, query, h) in hits {
                if !self.seen.addresses.insert((pid, format!("dns:{query}"))) {
                    continue;
                }
                let family = h.family.map(|f| format!(" ({f})")).unwrap_or_default();
                let exe = self.exe_of(pid);
                let ip = h.what.parse::<IpAddr>().is_ok();
                let (rule, reason) = if ip {
                    ("bad-ip", format!("looked up {query}, which gave {}, found in {feed_name}{family}", h.what))
                } else {
                    ("bad-domain", format!("looked up {query}, found in {feed_name}{family}"))
                };
                self.raise(
                    now,
                    pid,
                    &process,
                    exe.as_deref(),
                    rule,
                    &h.what,
                    Severity::High,
                    None,
                    AlertSource::IpFeed,
                    reason,
                );
            }
        }
        // Hashes of the binaries running, once each.
        if self.intel.has_hashes() {
            let todo: Vec<(u32, String, String)> = snap
                .procs
                .list
                .iter()
                .filter_map(|p| {
                    let exe = self.exe_of(p.pid)?;
                    (!self.seen.hashes.contains(&exe)).then(|| (p.pid, p.comm.clone(), exe))
                })
                .take(64)
                .collect();
            for (pid, comm, exe) in todo {
                let path = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
                let read = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
                let Some(facts) = self.inspect.get(&exe, &path, &read) else { continue };
                self.seen.hashes.insert(exe.clone());
                let Ok(sha) = facts.sha256 else { continue };
                if let Some(list) = self.intel.hash_hit(&sha) {
                    self.raise(
                        now,
                        pid,
                        &comm,
                        Some(&path),
                        "bad-hash",
                        &path,
                        Severity::High,
                        None,
                        AlertSource::Hash,
                        format!("its binary {path} matches a hash in {list}"),
                    );
                }
            }
        }
        // New processes, for Falco, when no exec events come.
        if !inp.hooks.exec && self.falco_wants(falco::Kind::Exec) {
            let boot = inp.now_epoch as f64 - inp.uptime;
            let fresh: Vec<u32> = snap
                .procs
                .list
                .iter()
                .filter(|p| {
                    let started = (boot + p.start as f64 / inp.hz) as i64;
                    started > self.started && !self.seen.falco.contains(&(p.pid, p.start))
                })
                .map(|p| p.pid)
                .collect();
            for pid in fresh {
                let Some(&i) = idx.get(&pid) else { continue };
                self.seen.falco.insert((pid, snap.procs.list[i].start));
                let mut me = self.facts(pid, snap, idx);
                me.exepath = me.exepath.or_else(|| {
                    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
                });
                intel::read_live(pid, &mut me);
                me.loginname = me.loginuid.filter(|&u| u != u32::MAX).map(|u| self.users.name(u));
                self.falco(falco::Kind::Exec, me, None, now, snap, idx);
            }
            if self.seen.falco.len() > 50_000 {
                self.seen.falco.clear();
            }
        }
        if self.seen.addresses.len() > 50_000 {
            self.seen.addresses.clear();
        }
    }

    /// Learns binaries, listening ports and countries; once learning is
    /// over, the first sight of a new one raises an alert.
    pub(super) fn check_baseline(&mut self, snap: &mut Snapshot, now: i64, active: bool) {
        if !self.baseline.on() {
            snap.security.baseline = None;
            return;
        }
        for p in &snap.procs.list {
            if self.seen.baseline.contains(&(p.pid, p.start)) {
                continue;
            }
            // Read with the other checks; until then, next time.
            let Some(t) = self.procs.get(&p.pid).filter(|t| t.start == Some(p.start) && t.exe.is_some()) else {
                continue;
            };
            let exe = t.exe.clone().flatten();
            self.seen.baseline.insert((p.pid, p.start));
            let Some(exe) = exe else { continue };
            let path = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
            if self.baseline.binary(&path, now) == baseline::Seen::New && active {
                self.raise(
                    now,
                    p.pid,
                    &p.comm,
                    Some(&path),
                    "new-binary",
                    &path,
                    Severity::Low,
                    None,
                    AlertSource::Local,
                    format!("runs {path}, which this machine had not run before"),
                );
            }
        }
        if self.seen.baseline.len() > 50_000 {
            self.seen.baseline.clear();
        }
        let learning = self.baseline.learning(now);
        for i in 0..snap.security.listening.len() {
            let l = &snap.security.listening[i];
            if !l.exposed {
                continue;
            }
            let (tcp, port, pid) = (l.tcp, l.port, l.pid);
            if self.baseline.port(tcp, port, now) == baseline::Seen::New {
                self.seen.new_ports.insert((tcp, port));
                let l = &snap.security.listening[i];
                let proto = if tcp { "tcp" } else { "udp" };
                let name = l.process.clone().unwrap_or_else(|| "?".into());
                let what =
                    format!("listens on {proto} {}:{port}, a port that was closed while the baseline learnt", l.addr);
                if active {
                    let exe = pid.and_then(|p| self.exe_of(p));
                    self.raise(
                        now,
                        pid.unwrap_or(0),
                        &name,
                        exe.as_deref(),
                        "new-port",
                        &format!("{proto}/{port}"),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        what,
                    );
                }
            }
            // After learning, NEW means new since the baseline.
            if !learning {
                snap.security.listening[i].new = self.seen.new_ports.contains(&(tcp, port));
            }
        }
        let conns: Vec<(u32, String, String, String)> = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter_map(|c| Some((c.pid, c.comm.clone(), c.remote.clone(), c.cc.clone()?)))
            .collect();
        for (pid, comm, remote, cc) in conns {
            if self.baseline.country(&cc, now) == baseline::Seen::New && active {
                let exe = self.exe_of(pid);
                self.raise(
                    now,
                    pid,
                    &comm,
                    exe.as_deref(),
                    "new-country",
                    &cc,
                    Severity::Low,
                    None,
                    AlertSource::Local,
                    format!("talks to {remote} in {cc}, the first connection to that country"),
                );
            }
        }
        snap.security.baseline = self.baseline.info(now);
        self.baseline.save_if_due(Instant::now());
    }

    /// Forgets the baseline and learns again.
    pub fn reset_baseline(&mut self) {
        let now = if self.now_epoch > 0 { self.now_epoch } else { fmt::now_epoch() };
        self.baseline.reset(now);
        self.seen.baseline.clear();
        self.seen.new_ports.clear();
    }

    /// Country codes for addresses on the network screens.
    pub(super) fn geoip(&mut self, snap: &mut Snapshot) {
        let Some(g) = self.intel.geoip.get_mut() else { return };
        for c in snap.net.conns.iter_mut().flatten() {
            if c.cc.is_none()
                && let Ok(a) = c.remote.parse::<SocketAddr>()
            {
                c.cc = Some(g.country(a.ip()).unwrap_or_else(|| "??".into()));
            }
        }
        for e in snap.security.dns.iter_mut().flat_map(|d| d.entries.iter_mut()) {
            if e.cc.is_none()
                && let Ok(ip) = e.answer.parse::<IpAddr>()
            {
                e.cc = Some(if crate::flows::is_local(ip) {
                    "LAN".into()
                } else {
                    g.country(ip).unwrap_or_else(|| "??".into())
                });
            }
        }
    }

    pub(super) fn check_net(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, now_epoch: i64) {
        for c in snap.net.conns.iter().flatten() {
            if self.seen.connected.insert((c.pid, c.remote.clone())) {
                let proto = if c.proto.is_empty() { String::new() } else { format!(" proto={}", c.proto) };
                let info = c.info.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
                self.trail(now_epoch, "connect", c.pid, format!("{} → {}{proto}{info}", c.comm, c.remote), None);
            }
            if c.proto == "stratum" {
                let what = c.info.as_deref().unwrap_or("mining");
                let exe = None;
                self.raise(
                    now_epoch,
                    c.pid,
                    &c.comm,
                    exe,
                    "miner-pattern",
                    &c.remote,
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("speaks the stratum mining protocol ({what}) to {}", c.remote),
                );
            }
        }
        if self.seen.connected.len() > 20_000 {
            self.seen.connected.clear();
        }
        for l in &snap.security.listening {
            let Some(pid) = l.pid else { continue };
            if l.flagged {
                let process = l.process.clone().unwrap_or_else(|| "?".into());
                let name = self.name_of(pid, snap, idx).unwrap_or_else(|| process.clone());
                self.raise(
                    now_epoch,
                    pid,
                    &name,
                    None,
                    "bind-shell",
                    &l.port.to_string(),
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("{process} listens on {}:{} for anyone", l.addr, l.port),
                );
            }
        }
    }

    pub(super) fn check_kernel(&mut self, now: Instant, now_epoch: i64) {
        for change in self.kernel.poll(now) {
            let time = fmt::clock(now_epoch);
            match change {
                kernel::Change::Module { name, how, odd } => {
                    self.rows.kernel.push_front(KernelRow {
                        time,
                        who: String::new(),
                        what: format!("module {name}"),
                        detail: if odd { format!("{how} ⚠") } else { how.clone() },
                        mark: if odd { Mark::Bad } else { Mark::Normal },
                    });
                    if odd {
                        self.raise(
                            now_epoch,
                            0,
                            "kernel",
                            None,
                            "kernel-module",
                            &name,
                            Severity::Med,
                            None,
                            AlertSource::Local,
                            format!("{how} kernel module {name} was loaded"),
                        );
                    }
                }
                kernel::Change::Program { id, name, kind, uid, tracing } => {
                    if !tracing {
                        continue;
                    }
                    let who = uid.map(|u| self.users.name(u)).unwrap_or_default();
                    let allowed = self.allow.allows("bpf-program", None, &name);
                    self.rows.kernel.push_front(KernelRow {
                        time,
                        who: who.clone(),
                        what: format!("eBPF {kind} {name}"),
                        detail: if allowed { "✓ allowlisted".into() } else { format!("id {id}") },
                        mark: if allowed { Mark::Good } else { Mark::Odd },
                    });
                    self.raise(
                        now_epoch,
                        0,
                        &name,
                        None,
                        "bpf-program",
                        &id.to_string(),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!(
                            "eBPF {kind} program {name} loaded{}",
                            if who.is_empty() { String::new() } else { format!(" by {who}") }
                        ),
                    );
                }
                kernel::Change::Sysctl { name, from, to, weakened } => {
                    self.rows.kernel.push_front(KernelRow {
                        time,
                        who: "sysctl".into(),
                        what: name.clone(),
                        detail: format!("{from}→{to}{}", if weakened { " ⚠" } else { "" }),
                        mark: if weakened { Mark::Bad } else { Mark::Normal },
                    });
                    if weakened {
                        let severity = if name.ends_with("core_pattern") { Severity::High } else { Severity::Med };
                        self.raise(
                            now_epoch,
                            0,
                            "sysctl",
                            None,
                            "sysctl-weakened",
                            &format!("{name}={to}"),
                            severity,
                            None,
                            AlertSource::Local,
                            format!("{name} changed from {from} to {to}, a weaker setting"),
                        );
                    }
                }
            }
            trim_front(&mut self.rows.kernel);
        }
    }
}
