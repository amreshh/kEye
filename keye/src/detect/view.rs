//! What the engine shows: the alerts and the security screen's panels, the
//! detection sources, and the flagged process's detail.

use super::*;

impl Engine {
    pub(super) fn fill(&mut self, snap: &mut Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let boot = inp.now_epoch as f64 - inp.uptime;
        snap.alerts.list = self.alerts.raised.iter().rev().take(MAX_ROWS).map(|r| r.alert.clone()).collect();
        snap.alerts.rules = if self.enabled && self.builtin { builtin_rules(inp.hooks) } else { 0 };
        snap.alerts.raised = self.alerts.count;
        snap.alerts.sources = self.sources(inp.hooks);
        let open: HashMap<u32, i64> = self
            .alerts
            .raised
            .iter()
            .filter(|r| !r.alert.allowlisted && r.alert.pid != 0)
            .map(|r| (r.alert.pid, r.alert.epoch))
            .collect();
        for p in &mut snap.procs.list {
            let started = (boot + p.start as f64 / inp.hz) as i64;
            p.flagged = open.get(&p.pid).is_some_and(|&at| at + 2 >= started);
        }
        let s = &mut snap.security;
        s.files = inp.hooks.files.then(|| self.rows.files.iter().cloned().collect());
        s.watching = files::summary();
        s.privilege = (inp.hooks.creds || inp.hooks.ptrace).then(|| self.rows.privilege.iter().cloned().collect());
        s.setuid_today =
            if self.creds.setuid_today.0 == inp.now_epoch.div_euclid(86_400) { self.creds.setuid_today.1 } else { 0 };
        s.unexpected_uid = self.creds.unexpected;
        s.kernel = self.rows.kernel.iter().cloned().collect();
        s.sees_programs = self.kernel.sees_programs();
        s.sandboxes = snap.containers.summary();
        snap.containers.alerts = snap
            .alerts
            .list
            .iter()
            .filter(|a| !a.allowlisted && isolation::RULES.contains(&a.rule.as_str()))
            .cloned()
            .collect();
        s.isolation_alerts = snap.containers.alerts.len();
        s.export = self.export.info();
        s.logins = self.logins.info(inp.hooks.exec);
        if let Some(g) = self.intel.geoip.get_mut() {
            for r in s.logins.rows.iter_mut().filter(|r| r.cc.is_none()) {
                if let Ok(ip) = r.from.parse::<IpAddr>() {
                    r.cc = Some(if crate::flows::is_local(ip) {
                        "LAN".into()
                    } else {
                        g.country(ip).unwrap_or_else(|| "??".into())
                    });
                }
            }
        }
        snap.flagged = match inp.watch {
            Some(pid) if inp.flagged_open || open.contains_key(&pid) => Some(self.flagged(pid, snap, idx)),
            _ => None,
        };
    }

    /// The SOURCES rows: what detection runs on.
    pub(super) fn sources(&self, hooks: Hooks) -> Sources {
        let c = &self.cfg;
        let local = if !self.enabled {
            SourceRow {
                name: "local",
                health: Health::Off,
                detail: "detection off in keye.toml".into(),
                ..Default::default()
            }
        } else if !self.builtin {
            SourceRow {
                name: "local",
                health: Health::Off,
                detail: "built-in heuristics: off in keye.toml".into(),
                ..Default::default()
            }
        } else {
            SourceRow {
                name: "local",
                health: Health::Ok,
                detail: "built-in heuristics".into(),
                count: format!("{} rules", builtin_rules(hooks)),
                ..Default::default()
            }
        };
        let mut rows = vec![local];
        if self.enabled {
            let mut more = self.intel.rows(c, self.loading.is_some(), fmt::now_epoch());
            // The order the panel has always shown: falco, ip-feed, hash, geoip.
            rows.append(&mut more);
        } else {
            for name in ["falco", "ip-feed", "hash", "geoip"] {
                rows.push(SourceRow {
                    name,
                    health: Health::Off,
                    detail: "detection off".into(),
                    ..Default::default()
                });
            }
        }
        let (config, config_note, config_health, hint) = match &self.config_status {
            Status::Missing => (
                "no keye.toml".to_string(),
                "built-in only".to_string(),
                Health::Off,
                Some(format!("add paths in {}, then R", self.config_path)),
            ),
            Status::Loaded { at } => {
                let secs = at.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                (self.config_path.clone(), format!("loaded {}", fmt::hhmm(secs)), Health::Ok, None)
            }
            Status::Error(e) => (self.config_path.clone(), format!("error: {e}"), Health::Error, None),
        };
        let falco_rules = if self.enabled { self.intel.falco_list.clone() } else { Default::default() };
        Sources { config, config_note, config_health, rows, hint, falco_rules }
    }

    /// The flagged process detail for `pid`.
    pub(super) fn flagged(&mut self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Flagged {
        let proc_ = idx.get(&pid).map(|&i| &snap.procs.list[i]);
        // Ancestors, nearest first.
        let chain = self.ancestors(pid, snap, idx, 17);
        let mut findings: Vec<Alert> = Vec::new();
        for r in self.alerts.raised.iter().rev() {
            let a = &r.alert;
            if a.pid == pid {
                findings.push(a.clone());
            } else if a.pid != 0 && chain.contains(&a.pid) && !a.allowlisted {
                let mut a = a.clone();
                a.reason = format!("parent {} ({}): {}", a.pid, a.name, a.reason);
                findings.push(a);
            }
        }
        findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.epoch.cmp(&a.epoch)));
        let unknown = Track::default();
        let track = self.procs.get(&pid).unwrap_or(&unknown);
        let exe_raw = track.exe.clone().flatten();
        let (exe, deleted) = match &exe_raw {
            Some(e) => match e.strip_suffix(" (deleted)") {
                Some(p) => (Some(p.to_string()), true),
                None => (Some(e.clone()), false),
            },
            None => (None, false),
        };
        let comm =
            proc_.map(|p| p.comm.clone()).or_else(|| self.execs.get(&pid).map(|e| e.comm.clone())).unwrap_or_default();
        let argv0 = track.argv0.clone().filter(|a| {
            let base = a.rsplit('/').next().unwrap_or(a);
            !a.is_empty() && !base.starts_with(comm.as_str()) && !comm.starts_with(base)
        });
        let (sha256, sha_note, package, package_known) = match &exe {
            None => (None, Some("unreadable: needs root".to_string()), "unknown".to_string(), None),
            Some(path) => {
                let key = if deleted { format!("{pid}:{}", track.start.unwrap_or(0)) } else { path.clone() };
                match self.inspect.get(&key, path, std::path::Path::new(&format!("/proc/{pid}/exe"))) {
                    None => (None, Some("hashing…".to_string()), "checking package db…".to_string(), None),
                    Some(f) => {
                        let (sha, note) = match &f.sha256 {
                            Ok(h) => (Some(sha256::hex(h)), None),
                            Err(e) => (None, Some(e.clone())),
                        };
                        let (pkg, known) = match &f.owner {
                            Owner::Package(p) => (p.clone(), Some(true)),
                            Owner::NotOwned => ("not in package db".to_string(), Some(false)),
                            Owner::NoDb => ("no package db to check".to_string(), None),
                        };
                        (sha, note, pkg, known)
                    }
                }
            }
        };
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string());
        let uid = field("Uid:").and_then(|v| v.split_whitespace().nth(1)?.parse().ok()).or(proc_.map(|p| p.uid));
        let caps = field("CapEff:")
            .and_then(|v| u64::from_str_radix(&v, 16).ok())
            .map(rules::caps_text)
            .unwrap_or_else(|| "?".into());
        let setuid = exe.as_ref().filter(|_| !deleted).and_then(|e| std::fs::metadata(e).ok()).is_some_and(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o4000 != 0
        });
        let hash_db = match &self.cfg.detection.hash.path {
            None => "not configured · add [detection.hash] path to keye.toml".to_string(),
            Some(p) => format!("{p} (not loaded yet)"),
        };
        // Ancestry, root first.
        let mut ancestry: Vec<Ancestor> = chain
            .iter()
            .rev()
            .map(|&a| {
                let (cmd, exited) = match idx.get(&a) {
                    Some(&i) => (snap.procs.list[i].cmd.clone(), false),
                    None => (self.execs.get(&a).map_or_else(|| "?".to_string(), |e| e.cmd.clone()), true),
                };
                let note = self
                    .alerts
                    .raised
                    .iter()
                    .rev()
                    .find(|r| r.alert.pid == a && !r.alert.allowlisted)
                    .map(|r| format!("⚠ {}", rule_phrase(&r.alert.rule)));
                Ancestor { pid: a, cmd, exited, note, this: false }
            })
            .collect();
        ancestry.push(Ancestor {
            pid,
            cmd: proc_
                .map(|p| p.cmd.clone())
                .or_else(|| self.execs.get(&pid).map(|e| e.cmd.clone()))
                .unwrap_or_default(),
            exited: proc_.is_none(),
            note: Some("⚠ this".into()),
            this: true,
        });
        let mut members: Vec<u32> = chain.clone();
        members.push(pid);
        let conns = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter(|c| members.contains(&c.pid))
            .map(|c| FlaggedConn {
                pid: c.pid,
                proto: if c.proto.is_empty() { "?".into() } else { c.proto.clone() },
                remote: c.remote.clone(),
                cc: c.cc.clone(),
                rx_bps: c.rx_bps,
                tx_bps: c.tx_bps,
                note: if c.proto == "stratum" {
                    Some("⚠ mining".into())
                } else if c.proto.is_empty() || c.proto == "?" {
                    Some("⚠ unknown".into())
                } else {
                    c.flagged.then(|| "⚠".to_string())
                },
            })
            .collect();
        let events = {
            let mut v: Vec<TrailRow> = self
                .trail
                .iter()
                .filter(|t| members.contains(&t.pid))
                .map(|t| TrailRow {
                    time: fmt::clock(t.epoch),
                    kind: t.kind,
                    pid: t.pid,
                    detail: t.detail.clone(),
                    flag: t.flag.clone(),
                })
                .collect();
            let n = v.len();
            if n > 200 {
                v.drain(..n - 200);
            }
            v
        };
        Flagged {
            pid,
            alive: proc_.is_some(),
            comm,
            user: proc_.map(|p| p.user.clone()).unwrap_or_default(),
            uid,
            findings,
            argv0,
            exe,
            exe_deleted: deleted,
            sha256,
            sha_note,
            package,
            package_known,
            hash_db,
            hash_mark: Mark::Normal,
            caps,
            setuid,
            ancestry,
            conns,
            events,
        }
    }
}

/// How the ancestry calls a rule.
fn rule_phrase(rule: &str) -> &str {
    match rule {
        "shell-with-socket" => "shell with socket",
        "shell-from-service" => "shell from a service",
        "fake-kthread" => "fake kernel thread",
        "exec-from-tmp" => "runs from /tmp",
        "miner-pattern" => "mining",
        "bad-ip" | "bad-domain" => "in feed",
        other => other,
    }
}
