//! What the kernel's events tell: programs starting, files written,
//! ptrace attaches and credential changes.

use super::*;

impl Engine {
    pub(super) fn event(
        &mut self,
        ev: SecEvent,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        inp: &Inputs<'_>,
        active: bool,
    ) {
        let (now_epoch, now_boot) = (inp.now_epoch, inp.now_boot);
        // As /proc gives it: whole clock ticks.
        let ticks = |ns: u64| (ns > 0).then(|| ns / (1e9 / inp.hz) as u64);
        match ev {
            SecEvent::Exec { ts, pid, ppid, uid, comm, file, argv, start_ns, program } => {
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                let track = self.meet(pid, ticks(start_ns));
                // What /proc said of it was the program before this one.
                (track.exe, track.argv0, track.checked) = (None, None, false);
                let cmd = fmt::sanitize(cut(&argv.join(" "), MAX_CMD));
                let cmd = if cmd.is_empty() { comm.clone() } else { cmd };
                let parent = self.name_of(ppid, snap, idx).unwrap_or_else(|| ppid.to_string());
                let info = ExecInfo {
                    ppid,
                    comm: comm.clone(),
                    cmd: cmd.clone(),
                    epoch,
                    exited: false,
                    typed: short_name(&file),
                    owner: program.owner,
                    trusted: trusted_name(&file, uid, &program),
                };
                self.execs.insert(pid, info);
                self.trim_execs();
                // The kernel's word that this is the real sudo, not a program
                // called that. An exec without it ends what the process was.
                let raised =
                    self.creds.pending.iter().any(|c| {
                        c.pid == pid && ts.abs_diff(c.ts) < 2_000_000_000 && c.new_euid == 0 && c.old_euid != 0
                    });
                if raised {
                    self.logins.became_root(pid, &file, epoch);
                } else {
                    self.logins.no_longer_root(pid, epoch);
                }
                // A setuid program's exec follows its credential change.
                if let Some(i) =
                    self.creds.pending.iter().position(|c| c.pid == pid && ts.abs_diff(c.ts) < 2_000_000_000)
                {
                    let c = self.creds.pending.remove(i);
                    self.cred(c, Some((&file, &comm)), epoch);
                }
                // A command that sudo or su ran: the elevation worked. sudo
                // may run it from a child of its own; pkexec in itself.
                let gp = self.parent_of(ppid, snap, idx).or_else(|| live_ppid(ppid)).unwrap_or(0);
                if !rules::is_elevator(&comm) {
                    self.logins.elevated(&[ppid, gp, pid], &self.users.name(uid), &comm, pid);
                }
                // run0 is no setuid program: it asks systemd.
                if rules::is_elevator(&comm) && (raised || uid == 0 || comm == "run0" || !self.creds.sees_root) {
                    self.logins.elevation(epoch, pid, self.users.name(uid), tty_of(pid), &comm);
                }
                // The first program of an SSH session, under sshd.
                let pname = self.name_of(ppid, snap, idx);
                if matches!(pname.as_deref(), Some("sshd" | "sshd-session")) && !comm.starts_with("sshd") {
                    let pids = [ppid, gp];
                    let from = snap
                        .net
                        .conns
                        .iter()
                        .flatten()
                        .find(|c| pids.contains(&c.pid))
                        .and_then(|c| c.remote.parse::<SocketAddr>().ok())
                        .map(|a| a.ip().to_string())
                        .or_else(|| self.logins.session_host(&pids));
                    self.logins.ssh_session(epoch, &pids, self.users.name(uid), &tty_of(pid), &comm, pid, from);
                }
                self.trail(epoch, "exec", pid, format!("{parent} → {}", fmt::fit(&cmd, 70).trim_end()), None);
                if self.enabled && self.falco_wants(falco::Kind::Exec) {
                    let mut me = intel::ProcFacts {
                        pid,
                        name: comm.clone(),
                        exepath: Some(file.clone()),
                        argv: argv.clone(),
                        uid: Some(uid),
                        user: Some(self.users.name(uid)),
                        container: idx.get(&pid).and_then(|&i| snap.procs.list[i].ctr.clone()),
                        ..Default::default()
                    };
                    intel::read_live(pid, &mut me);
                    me.loginname = me.loginuid.filter(|&u| u != u32::MAX).map(|u| self.users.name(u));
                    self.falco(falco::Kind::Exec, me, None, epoch, snap, idx);
                }
                if !active {
                    return;
                }
                // A name that could not be made a path (`./x`) is no program.
                if file.starts_with('/') && self.baseline.binary(&file, epoch) == baseline::Seen::New {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&file),
                        "new-binary",
                        &file,
                        Severity::Low,
                        None,
                        AlertSource::Local,
                        format!("runs {file}, which this machine had not run before"),
                    );
                }
                let argv0 = argv.first().cloned().unwrap_or_default();
                if rules::bracketed(&argv0) && rules::kthread_like(&argv0) {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&file),
                        "fake-kthread",
                        "",
                        Severity::High,
                        None,
                        AlertSource::Local,
                        format!("started as {argv0}, a kernel thread's name, but it runs {file}"),
                    );
                }
                // The file's own path first: the one typed can be a link. To
                // a script, too, whose file the kernel says is its
                // interpreter; that link is followed here, if it still is.
                let typed = Some(file.clone()).filter(|f| f.starts_with('/'));
                let leads_to = typed
                    .as_ref()
                    .and_then(|f| std::fs::canonicalize(f).ok())
                    .map(|p| p.to_string_lossy().into_owned());
                let from_tmp = [program.path, leads_to, typed].into_iter().flatten().find(|p| rules::in_tmp(p));
                if let Some(t) = self.procs.get_mut(&pid) {
                    t.from_tmp = from_tmp.is_some();
                }
                if let Some(path) = from_tmp {
                    let link = if path == file { String::new() } else { format!(", started as {file},") };
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&path),
                        "exec-from-tmp",
                        &tmp_key(&path),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("runs {path}{link} from a world-writable folder"),
                    );
                }
                if rules::is_shell(&comm) {
                    self.shell_parent(pid, &comm, &cmd, Some(&file), epoch, snap, idx);
                    // A terminal outside any login: a service handed out a shell.
                    let tty = tty_of(pid);
                    if tty.starts_with("pts/")
                        && read_loginuid(pid) == Some(u32::MAX)
                        && !matches!(pname.as_deref(), Some("sshd" | "sshd-session"))
                    {
                        let under = self
                            .launcher(pid, snap, idx)
                            .map(|(_, name, _)| name)
                            .or_else(|| pname.clone())
                            .unwrap_or_else(|| "?".into());
                        let bad = self.alerts.raised.iter().any(|r| r.alert.pid == pid && !r.alert.allowlisted);
                        let shown = fmt::fit(&cmd, 24).trim_end().to_string();
                        self.logins.pty_spawn(epoch, self.users.name(uid), &shown, pid, &under, bad);
                    }
                }
                if self.agent_member(ppid) || self.agent_member(pid) {
                    self.agent_exec(epoch, pid, ppid, &comm, &argv, active);
                }
            }
            SecEvent::Exit { ts, pid, start_ns, code } => {
                self.meet(pid, ticks(start_ns)).exited = true;
                if let Some(e) = self.execs.get_mut(&pid) {
                    e.exited = true;
                }
                if self.agent_member(pid) {
                    let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                    self.agent_exit(pid, code, epoch);
                }
                // The end of a process the trail already follows.
                if self.trail.iter().any(|t| t.pid == pid) {
                    let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                    let name = self.execs.get(&pid).map_or_else(String::new, |e| e.comm.clone());
                    self.trail(epoch, "exit", pid, name, None);
                }
                self.logins.elevation_exit(pid);
                self.logins.no_longer_root(pid, Self::epoch_of(ts, now_boot, now_epoch));
            }
            SecEvent::File { ts, pid, ppid, uid, comm, op, kind, level, inos, names, flags } => {
                self.meet(pid, None);
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                let file = FileOpen { op, kind, level: level as usize, inos: &inos, names: &names, flags };
                self.file_event(epoch, pid, ppid, uid, &comm, file, snap, idx, active);
            }
            SecEvent::Ptrace { ts, pid, uid, comm, target } => {
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                self.meet(pid, None);
                self.ptrace(epoch, pid, uid, &comm, target, snap, idx, active);
            }
            SecEvent::Cred { ts, pid, comm, old_uid, old_euid, old_suid, new_euid, caps } => {
                self.meet(pid, None);
                // The hook works, so from here on a process that becomes root
                // unseen did not.
                if new_euid == 0 && old_euid != 0 && !self.creds.sees_root {
                    self.creds.sees_root = true;
                    self.root_already(snap, now_epoch);
                    self.logins.sees_root(now_epoch);
                }
                self.creds.pending.push(PendingCred { ts, pid, comm, old_uid, old_euid, old_suid, new_euid, caps });
            }
        }
    }

    /// Forgets the oldest programs started, those that ended first, when
    /// there are many: some at a time, as finding them takes a look at all.
    fn trim_execs(&mut self) {
        if self.execs.len() <= MAX_EXECS {
            return;
        }
        let mut old: Vec<(bool, i64, u32)> = self.execs.iter().map(|(&p, e)| (!e.exited, e.epoch, p)).collect();
        old.select_nth_unstable(EXECS_DROPPED);
        for (_, _, pid) in &old[..EXECS_DROPPED] {
            self.execs.remove(pid);
        }
    }

    /// Elevations that began before kEye could see them: a sudo waiting for
    /// its password logs later.
    pub(super) fn root_already(&mut self, snap: &Snapshot, now_epoch: i64) {
        for p in snap.procs.list.iter().filter(|p| rules::is_elevator(&p.comm)) {
            // Real, effective, saved and filesystem uid. Root in a user
            // namespace is not 0 here.
            let status = std::fs::read_to_string(format!("/proc/{}/status", p.pid)).unwrap_or_default();
            let uids = status.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap_or_default();
            if uids.split_whitespace().nth(1) == Some("0")
                && let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", p.pid))
            {
                self.logins.became_root(p.pid, &exe.to_string_lossy(), now_epoch);
            }
        }
    }

    /// A shell whose launcher is a web server, database or document viewer.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn shell_parent(
        &mut self,
        pid: u32,
        comm: &str,
        cmd: &str,
        exe: Option<&str>,
        epoch: i64,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
    ) {
        let Some((lpid, lcomm, chain)) = self.launcher(pid, snap, idx) else { return };
        let Some(kind) = rules::service(&lcomm) else { return };
        let mut path: Vec<String> = vec![format!("{lcomm} ({lpid})")];
        path.extend(chain.into_iter().rev().map(|c| fmt::fit(&c, 28).trim_end().to_string()));
        path.push(fmt::fit(cmd, 28).trim_end().to_string());
        let (severity, technique, what) = match kind {
            rules::Service::Web => (Severity::High, "T1505.003", "a web server"),
            rules::Service::Database => (Severity::Med, "T1059.004", "a database"),
            rules::Service::Viewer => (Severity::High, "T1059.004", "a document viewer"),
        };
        self.raise(
            epoch,
            pid,
            comm,
            exe,
            "shell-from-service",
            "",
            severity,
            Some(technique),
            AlertSource::Local,
            format!("shell started by {what}: {}", path.join(" → ")),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn file_event(
        &mut self,
        epoch: i64,
        pid: u32,
        ppid: u32,
        uid: u32,
        comm: &str,
        file: FileOpen<'_>,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        active: bool,
    ) {
        let FileOpen { op, kind, level, inos, names, flags } = file;
        // The event names the thread that opened the file ("Bun Pool 15");
        // alerts and timelines name the process.
        let process = self.name_of(pid, snap, idx);
        let comm = process.as_deref().unwrap_or(comm);
        let r = files::resolve(&self.watch.places, &self.watch.inodes, &self.watch.anchors, inos, names, level);
        if self.agent_member(pid) {
            // The kernel matches inode numbers alone, and they repeat across
            // file systems: every btrfs subvolume numbers from 256, so a
            // home folder can share its number with /root/.ssh. Only a place
            // whose names agree counts; `.env` the kernel checks by name.
            let checked = r.place.map_or(0, |i| self.watch.places[i].kind) | (kind & keye_common::watch::DOTENV);
            self.agent_file(epoch, pid, comm, op, checked, inos, names, &r.path, active);
        }
        let Some(place_i) = r.place else { return };
        let kind = match op {
            file_op::RENAME => falco::Kind::Rename,
            file_op::SYMLINK => falco::Kind::Symlink,
            _ => falco::Kind::Open,
        };
        if self.enabled && self.falco_wants(kind) {
            let me = self.facts(pid, snap, idx);
            let me =
                intel::ProcFacts { name: comm.to_string(), uid: Some(uid), user: Some(self.users.name(uid)), ..me };
            let fd = intel::FdFacts { path: Some(r.path.clone()), write: op != file_op::READ, ..Default::default() };
            self.falco(kind, me, Some(fd), epoch, snap, idx);
        }
        let place = self.watch.places[place_i].clone();
        if place.kind & keye_common::watch::PERSIST == 0 || op == file_op::READ {
            return;
        }
        // A replaced file has a new inode: look again soon.
        if level == 0 || op == file_op::RENAME {
            self.watch.scanned_at = None;
        }
        let op_name = match op {
            file_op::CREATE => "create",
            file_op::RENAME => "rename",
            file_op::SYMLINK => "link",
            _ if flags & libc::O_APPEND as u32 != 0 => "append",
            _ => "write",
        };
        // What the program is, not what the process calls itself.
        let program = self.identity(pid, ppid, uid, comm);
        let pkg = program.is(rules::is_package_manager);
        let tool = program.is(rules::is_admin_tool);
        let owner = place.home_uid == Some(uid);
        let mut row = FileRow {
            time: fmt::clock(epoch),
            pid,
            process: comm.to_string(),
            op: op_name,
            path: r.path.clone(),
            note: None,
            mark: Mark::Normal,
        };
        let profile = place.technique == "T1546.004";
        let keys = r.path.contains("authorized_keys");
        if pkg {
            row.note = Some("pkg".into());
            row.mark = Mark::Good;
        } else if tool {
            row.note = Some(format!("({comm})"));
        } else if owner && (profile || place.technique == "T1547.013" || place.technique == "T1543.002") {
            row.note = Some("(owner)".into());
        } else if active {
            let service_user = uid != 0 && uid < 1000;
            let severity = if r.path == "/etc/ld.so.preload"
                || service_user
                || (keys && !owner)
                || self.alerts.raised.iter().any(|a| a.alert.pid == pid && !a.alert.allowlisted)
            {
                Severity::High
            } else {
                Severity::Med
            };
            let who = self.users.name(uid);
            let claim = if rules::is_package_manager(comm) || rules::is_admin_tool(comm) {
                format!(", by a program that calls itself {comm} and is not the system's")
            } else {
                String::new()
            };
            let exe = self.exe_of(pid);
            self.raise(
                epoch,
                pid,
                comm,
                exe.as_deref(),
                "persistence-write",
                &r.path,
                severity,
                Some(place.technique),
                AlertSource::Local,
                format!("{op_name} {} as {who}{claim}", r.path),
            );
            row.note = Some("persistence-write".into());
            row.mark = Mark::Bad;
        }
        self.trail(epoch, op_name, pid, r.path, row.note.clone().filter(|_| row.mark == Mark::Bad));
        self.rows.files.push_front(row);
        trim_front(&mut self.rows.files);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn ptrace(
        &mut self,
        epoch: i64,
        pid: u32,
        uid: u32,
        comm: &str,
        target: u32,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        active: bool,
    ) {
        let tname = self.name_of(target, snap, idx).unwrap_or_else(|| "?".into());
        let tuid = idx.get(&target).map(|&i| snap.procs.list[i].uid);
        let ppid = self.parent_of(pid, snap, idx).unwrap_or(0);
        let debugger = self.identity(pid, ppid, uid, comm).is(rules::is_debugger);
        // A debugger of the user's own (~/.cargo/bin/py-spy) can't be told
        // from a program that took its name: fine, except on what holds
        // secrets.
        let own = !debugger && rules::is_debugger(comm) && !rules::is_sensitive(&tname);
        let other_user = tuid.is_some_and(|t| t != uid);
        let mut row = PrivRow {
            time: fmt::clock(epoch),
            pid,
            process: comm.to_string(),
            change: format!("ptrace {tname} ({target})"),
            via: if debugger || own { "debugger".into() } else { "attach".into() },
            mark: Mark::Normal,
        };
        if active && (!(debugger || own) || other_user) {
            let severity = if other_user || rules::is_sensitive(&tname) { Severity::High } else { Severity::Med };
            let who = if other_user { " another user's process" } else { "" };
            self.raise(
                epoch,
                pid,
                comm,
                None,
                "ptrace-attach",
                &target.to_string(),
                severity,
                None,
                AlertSource::Local,
                format!("attached to{who} {tname} ({target}) with ptrace"),
            );
            row.mark = Mark::Bad;
            row.via.push_str(" ⚠");
        }
        self.trail(epoch, "ptrace", pid, format!("→ {tname} ({target})"), None);
        self.rows.privilege.push_front(row);
        trim_front(&mut self.rows.privilege);
    }

    /// Credential changes whose exec never came are settled after a
    /// second (`all`: now).
    pub(super) fn settle_creds(&mut self, now_boot: u64, now_epoch: i64, all: bool) {
        let mut i = 0;
        while i < self.creds.pending.len() {
            if all || now_boot.saturating_sub(self.creds.pending[i].ts) > 1_000_000_000 {
                let c = self.creds.pending.remove(i);
                let epoch = Self::epoch_of(c.ts, now_boot, now_epoch);
                self.cred(c, None, epoch);
            } else {
                i += 1;
            }
        }
    }

    /// A process became root or gained capabilities. `exec`: the program
    /// whose exec did it (setuid or file capabilities).
    pub(super) fn cred(&mut self, c: PendingCred, exec: Option<(&str, &str)>, epoch: i64) {
        let active = self.enabled && self.builtin;
        let from = self.users.name(c.old_uid);
        let to_root = c.new_euid == 0 && c.old_euid != 0;
        let day = epoch.div_euclid(86_400);
        if self.creds.setuid_today.0 != day {
            self.creds.setuid_today = (day, 0);
        }
        let comm = exec.map_or(c.comm.clone(), |(_, comm)| comm.to_string());
        let mut row = PrivRow {
            time: fmt::clock(epoch),
            pid: c.pid,
            process: comm.clone(),
            change: if to_root { format!("{from} → root") } else { format!("+{}", rules::caps_text(c.caps)) },
            via: String::new(),
            mark: Mark::Normal,
        };
        match exec {
            Some((file, _)) if to_root => {
                self.creds.setuid_today.1 += 1;
                let service = c.old_uid != 0 && c.old_uid < 1000;
                row.via = if rules::is_elevator(&comm) { comm.clone() } else { "setuid exec".into() };
                if service {
                    row.via = format!("{} from {from} ⚠", row.via);
                    row.mark = Mark::Bad;
                    if active {
                        self.raise(
                            epoch,
                            c.pid,
                            &comm,
                            Some(file),
                            "setuid-from-service",
                            file,
                            Severity::Med,
                            None,
                            AlertSource::Local,
                            format!("service account {from} ran setuid-root {file}"),
                        );
                    }
                } else if !rules::is_elevator(&comm) {
                    row.mark = Mark::Odd;
                }
            }
            Some(_) => row.via = "file caps (normal)".into(),
            None if to_root => {
                // seteuid back to a saved root uid is how daemons work.
                if c.old_uid == 0 || c.old_suid == 0 {
                    return;
                }
                self.creds.unexpected += 1;
                row.via = "no exec ⚠".into();
                row.mark = Mark::Bad;
                if active {
                    self.raise(
                        epoch,
                        c.pid,
                        &comm,
                        None,
                        "priv-escalation",
                        "",
                        Severity::High,
                        None,
                        AlertSource::Local,
                        format!("{from} became root without running a setuid program: a kernel exploit?"),
                    );
                }
            }
            None => {
                row.via = "capset".into();
                row.mark = Mark::Odd;
            }
        }
        self.trail(epoch, "uid", c.pid, format!("{} via {}", row.change, row.via), None);
        self.rows.privilege.push_front(row);
        trim_front(&mut self.rows.privilege);
    }
}

/// The terminal a process runs on, `pts/1`, or `-`.
fn tty_of(pid: u32) -> String {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return "-".into() };
    let Some(rest) = stat.rfind(')').map(|i| &stat[i + 2..]) else { return "-".into() };
    // Fields after the name: state ppid pgrp session tty_nr.
    let tty: u32 = rest.split(' ').nth(4).and_then(|t| t.parse().ok()).unwrap_or(0);
    let (major, minor) = ((tty >> 8) & 0xfff, (tty & 0xff) | ((tty >> 12) & 0xfff00));
    match major {
        0 => "-".into(),
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        4 => format!("tty{minor}"),
        _ => format!("tty {major}:{minor}"),
    }
}

/// A process's parent, read now: for a fork kEye saw no exec of.
fn live_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rfind(')').map(|i| &stat[i + 2..])?.split(' ').nth(1)?.parse().ok()
}

/// The login session's user id; `u32::MAX` for none, as services have.
fn read_loginuid(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok()?.trim().parse().ok()
}
