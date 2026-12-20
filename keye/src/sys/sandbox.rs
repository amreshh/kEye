//! Containers and sandboxes: which processes share which namespaces, and
//! what put them there.
//!
//! A process's cgroup names its container (Docker, Podman, containerd,
//! systemd-nspawn, LXC), its Flatpak app or its snap; a `bwrap` or
//! `firejail` ancestor makes a sandbox; a process in a pid or user
//! namespace of its own belongs to the program that made it (browsers
//! sandbox their renderers this way). The rest is the host.
//!
//! Namespace ids come from `/proc/<pid>/ns`, which needs root for other
//! users' processes; cgroups are readable by anyone. A sandboxed process's
//! namespaces are read every second, to see one move back into the host's
//! network or mounts with setns(); a host process's every 30 seconds.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::state::{Containers, Escape, Group, GroupKind, Member, Proc};

/// The namespaces kEye compares, in the order of [`Group::ns`].
pub const NS: [&str; 7] = ["pid", "net", "mnt", "user", "ipc", "uts", "cgroup"];
pub const PID: usize = 0;
pub const NET: usize = 1;
pub const MNT: usize = 2;
pub const USER: usize = 3;
/// Samples a group keeps for its graphs: five minutes at the default
/// interval, so they can span a wide panel.
pub const GROUP_HISTORY: usize = 300;
/// Seconds between reads of a host process's namespaces.
const HOST_EVERY: u64 = 30;
/// How many of the host's processes its group lists.
const HOST_MEMBERS: usize = 30;

/// Programs that start a sandbox from outside it.
pub fn is_launcher(comm: &str) -> bool {
    matches!(comm, "bwrap" | "firejail" | "conmon" | "flatpak" | "runc" | "crun" | "systemd-nspawn")
        || comm.starts_with("containerd-shim")
}

struct Seen {
    start: u64,
    cgroup: Option<(GroupKind, String)>,
    ns: Option<[u64; 7]>,
}

/// What is known about a container from its first process.
struct Checked {
    root: u32,
    privileged: bool,
    sock: Option<String>,
}

#[derive(Default)]
pub struct Sandboxes {
    /// `[containers]`: which kinds to recognize.
    pub opts: crate::config::Containers,
    seen: HashMap<u32, Seen>,
    host: Option<[u64; 7]>,
    /// Processes back in a host namespace: pid → (start, escapes).
    escaped: HashMap<u32, (u64, Vec<Escape>)>,
    /// Container id → the name its runtime gave it.
    names: HashMap<String, Option<String>>,
    flatpak_of: HashMap<(u32, u64), Option<String>>,
    checked: HashMap<String, Checked>,
    hist: HashMap<String, VecDeque<(f32, u64, f64)>>,
    full_caps: Option<u64>,
    tick: u64,
}

/// `pid:[4026531836]` → 4026531836.
fn ns_id(link: &str) -> Option<u64> {
    link.split_once(":[")?.1.strip_suffix(']')?.parse().ok()
}

/// A process's namespace ids; `None` when they can't be read.
pub fn read_ns(pid: &str) -> Option<[u64; 7]> {
    let mut out = [0u64; 7];
    for (i, n) in NS.iter().enumerate() {
        let l = std::fs::read_link(format!("/proc/{pid}/ns/{n}")).ok()?;
        out[i] = ns_id(&l.to_string_lossy())?;
    }
    Some(out)
}

fn is_hex_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What a process's cgroup says it belongs to: a kind and an id.
pub fn classify_cgroup(text: &str) -> Option<(GroupKind, String)> {
    for line in text.lines() {
        let path = line.splitn(3, ':').nth(2).unwrap_or(line);
        let parts: Vec<&str> = path.split('/').collect();
        for (i, part) in parts.iter().enumerate().rev() {
            let scope = part.strip_suffix(".scope").unwrap_or(part);
            if let Some(id) = scope.strip_prefix("docker-").filter(|id| is_hex_id(id)) {
                return Some((GroupKind::Docker, id.to_string()));
            }
            if let Some(id) = scope.strip_prefix("libpod-").filter(|id| is_hex_id(id)) {
                return Some((GroupKind::Podman, id.to_string()));
            }
            for p in ["cri-containerd-", "crio-", "containerd-"] {
                if let Some(id) = scope.strip_prefix(p).filter(|id| is_hex_id(id)) {
                    return Some((GroupKind::Kube, id.to_string()));
                }
            }
            if is_hex_id(part) && i > 0 {
                let kind = if parts[i - 1] == "docker" {
                    GroupKind::Docker
                } else if path.contains("kubepods") {
                    GroupKind::Kube
                } else if path.contains("libpod") {
                    GroupKind::Podman
                } else {
                    continue;
                };
                return Some((kind, part.to_string()));
            }
            if let Some(rest) = part.strip_prefix("app-flatpak-").and_then(|r| r.strip_suffix(".scope")) {
                let app = rest.rsplit_once('-').map_or(rest, |(a, _)| a);
                return Some((GroupKind::Flatpak, app.to_string()));
            }
            if let Some(rest) = part.strip_prefix("snap.") {
                let name = rest.split('.').next().unwrap_or(rest);
                return Some((GroupKind::Snap, name.to_string()));
            }
            if let Some(name) = part.strip_prefix("systemd-nspawn@").and_then(|r| r.strip_suffix(".service")) {
                return Some((GroupKind::Nspawn, unescape(name)));
            }
            if let Some(name) = part.strip_prefix("machine-").and_then(|r| r.strip_suffix(".scope"))
                && path.contains("machine.slice")
            {
                return Some((GroupKind::Nspawn, unescape(name)));
            }
            if let Some(name) = part.strip_prefix("lxc.payload.") {
                return Some((GroupKind::Lxc, name.to_string()));
            }
        }
    }
    None
}

/// systemd's `\x2d` escapes, as unit names carry them.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("\\x") {
        out.push_str(&rest[..i]);
        match rest.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) => {
                out.push(b as char);
                rest = &rest[i + 4..];
            }
            None => {
                out.push_str("\\x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The name a container runtime gave a container, from its files.
fn container_name(kind: GroupKind, id: &str) -> Option<String> {
    let home = crate::users::home_dir();
    let mut paths = Vec::new();
    match kind {
        GroupKind::Docker => {
            paths.push(format!("/var/lib/docker/containers/{id}/config.v2.json"));
            if let Some(h) = &home {
                paths.push(format!("{}/.local/share/docker/containers/{id}/config.v2.json", h.display()));
            }
            paths.iter().find_map(|p| {
                let text = std::fs::read_to_string(p).ok()?;
                let start = text.find("\"Name\":\"/")? + 9;
                Some(text[start..start + text[start..].find('"')?].to_string())
            })
        }
        GroupKind::Podman => {
            paths.push("/var/lib/containers/storage/overlay-containers/containers.json".into());
            if let Some(h) = &home {
                paths.push(format!(
                    "{}/.local/share/containers/storage/overlay-containers/containers.json",
                    h.display()
                ));
            }
            paths.iter().find_map(|p| {
                let text = std::fs::read_to_string(p).ok()?;
                podman_name(&text, id)
            })
        }
        _ => None,
    }
}

/// A container's first name in Podman's `containers.json`.
fn podman_name(text: &str, id: &str) -> Option<String> {
    let rest = &text[text.find(&format!("\"id\":\"{id}\""))?..];
    let end = rest.find('}').unwrap_or(rest.len());
    let rest = &rest[..end];
    let start = rest.find("\"names\":[\"")? + 10;
    Some(rest[start..start + rest[start..].find('"')?].to_string())
}

/// The app a bwrap sandbox runs, when it is a Flatpak's.
fn flatpak_info(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/root/.flatpak-info")).ok()?;
    let mut in_app = false;
    for line in text.lines() {
        if line.starts_with('[') {
            in_app = line == "[Application]";
        } else if in_app && let Some(n) = line.strip_prefix("name=") {
            return Some(n.trim().to_string());
        }
    }
    None
}

/// What bwrap or firejail was asked to run: `--hostname`, else the program.
/// A process's name in full: the kernel keeps 15 bytes of it
/// (`power-profiles-`), so a name that long is taken from the command
/// line's program when that starts with it (`power-profiles-daemon`).
pub fn full_comm(comm: &str, cmd: &str) -> String {
    if comm.len() < 15 {
        return comm.to_string();
    }
    let prog = cmd.split_whitespace().next().unwrap_or("");
    let base = prog.rsplit('/').next().unwrap_or(prog).trim_end_matches(':');
    if base.len() > comm.len() && base.starts_with(comm) { base.to_string() } else { comm.to_string() }
}

fn sandbox_name(cmd: &str) -> String {
    let args: Vec<&str> = cmd.split_whitespace().collect();
    if let Some(i) = args.iter().position(|a| *a == "--hostname")
        && let Some(h) = args.get(i + 1)
    {
        return h.to_string();
    }
    let prog = match args.iter().position(|a| *a == "--") {
        Some(i) => args.get(i + 1),
        None => args.iter().skip(1).rev().find(|a| !a.starts_with('-')),
    };
    prog.map(|p| p.rsplit('/').next().unwrap_or(p).to_string()).unwrap_or_else(|| "?".into())
}

/// Every capability the kernel has: `--privileged`.
fn full_caps() -> u64 {
    let last = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(40)
        .min(63);
    (1u64 << (last + 1)) - 1
}

fn cap_eff(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let v = text.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(v.trim(), 16).ok()
}

/// Where a container runtime's socket is mounted in a process's view.
pub fn runtime_socket(mountinfo: &str) -> Option<String> {
    mountinfo.lines().find_map(|l| {
        let point = l.split(' ').nth(4)?;
        let name = point.rsplit('/').next()?;
        matches!(name, "docker.sock" | "podman.sock" | "containerd.sock" | "crio.sock").then(|| point.to_string())
    })
}

/// A container's name from its `conmon`'s arguments (`-n web`): Podman's
/// files can belong to another user.
fn conmon_name(procs: &[Proc], id: &str) -> Option<String> {
    let p = procs.iter().find(|p| p.comm == "conmon" && p.cmd.contains(id))?;
    let args: Vec<&str> = p.cmd.split_whitespace().collect();
    args.iter().enumerate().find_map(|(i, a)| match *a {
        "-n" | "--name" => args.get(i + 1).map(|n| n.to_string()),
        _ => a.strip_prefix("--name=").map(str::to_string),
    })
}

/// Where cgroups and namespaces are read from: `/proc`, or a test's.
pub trait Source {
    fn host(&self) -> Option<[u64; 7]>;
    fn cgroup(&self, pid: u32) -> Option<(GroupKind, String)>;
    fn ns(&self, pid: u32) -> Option<[u64; 7]>;
}

pub struct ProcFs;

impl Source for ProcFs {
    fn host(&self) -> Option<[u64; 7]> {
        read_ns("1").or_else(|| read_ns("self"))
    }

    fn cgroup(&self, pid: u32) -> Option<(GroupKind, String)> {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| classify_cgroup(&t))
    }

    fn ns(&self, pid: u32) -> Option<[u64; 7]> {
        read_ns(&pid.to_string())
    }
}

impl Sandboxes {
    /// Groups `procs`, sets their CTR/SBX labels, and finds what left its
    /// sandbox.
    pub fn update(&mut self, procs: &mut [Proc], uptime: f64, hz: f64) -> Containers {
        self.update_from(&ProcFs, procs, uptime, hz)
    }

    pub fn update_from(&mut self, src: &dyn Source, procs: &mut [Proc], uptime: f64, hz: f64) -> Containers {
        self.tick += 1;
        if self.host.is_none() || self.tick.is_multiple_of(60) {
            self.host = src.host();
        }
        let host = self.host;
        let by_pid: HashMap<u32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
        self.seen.retain(|pid, s| by_pid.get(pid).is_some_and(|&i| procs[i].start == s.start));
        self.escaped.retain(|pid, (start, _)| by_pid.get(pid).is_some_and(|&i| procs[i].start == *start));
        self.flatpak_of.retain(|(pid, start), _| by_pid.get(pid).is_some_and(|&i| procs[i].start == *start));

        // Cgroups once; namespaces often inside a sandbox, now and then
        // outside one.
        let mut fresh = Vec::new();
        for p in procs.iter() {
            let Some(s) = self.seen.get_mut(&p.pid) else {
                self.seen.insert(p.pid, Seen { start: p.start, cgroup: src.cgroup(p.pid), ns: src.ns(p.pid) });
                fresh.push(p.pid);
                continue;
            };
            let inside = s.cgroup.is_some() || s.ns.zip(host).is_some_and(|(n, h)| n != h);
            if !inside && !(self.tick + u64::from(p.pid)).is_multiple_of(HOST_EVERY) {
                continue;
            }
            let before = s.ns;
            s.ns = src.ns(p.pid).or(before);
            // setns() into the host's network or mounts.
            if let (Some(b), Some(n), Some(h)) = (before, s.ns, host) {
                for k in [NET, MNT] {
                    if b[k] != h[k] && n[k] == h[k] {
                        let e = Escape { pid: p.pid, start: p.start, ns: NS[k], moved: true, inherited: false };
                        self.escaped.entry(p.pid).or_insert((p.start, Vec::new())).1.push(e);
                    }
                }
            }
        }
        // A new process in a host namespace its parent is not in: it, or
        // its parent, used setns(). Parents first, for inherited escapes.
        fresh.sort_by_key(|pid| procs[by_pid[pid]].start);
        for pid in fresh {
            let p = &procs[by_pid[&pid]];
            let (Some(n), Some(h)) = (self.seen.get(&pid).and_then(|s| s.ns), host) else { continue };
            let parent = self.seen.get(&p.ppid).and_then(|s| s.ns);
            for k in [NET, MNT] {
                if n[k] != h[k] {
                    continue;
                }
                let parent_inside = parent.is_some_and(|ns| ns[k] != h[k]);
                let parent_escaped = self.escaped.get(&p.ppid).is_some_and(|(_, es)| es.iter().any(|e| e.ns == NS[k]));
                if parent_inside || parent_escaped {
                    let e = Escape {
                        pid,
                        start: p.start,
                        ns: NS[k],
                        moved: false,
                        inherited: parent_escaped && !parent_inside,
                    };
                    self.escaped.entry(pid).or_insert((p.start, Vec::new())).1.push(e);
                }
            }
        }

        let ns_of = |pid: u32| self.seen.get(&pid).and_then(|s| s.ns);
        // A pid or user namespace that isn't the host's.
        let own = |pid: u32| ns_of(pid).zip(host).is_some_and(|(n, h)| n[PID] != h[PID] || n[USER] != h[USER]);
        let parent_of = |p: &Proc| by_pid.get(&p.ppid).map(|&i| &procs[i]).filter(|up| up.pid != p.pid);

        // Each process's group.
        let mut keys: Vec<(GroupKind, String)> = Vec::with_capacity(procs.len());
        let mut creators: HashMap<String, String> = HashMap::new();
        let opts = &self.opts;
        let wanted = |kind: GroupKind| match kind {
            GroupKind::Docker | GroupKind::Podman | GroupKind::Kube => opts.docker,
            GroupKind::Flatpak => opts.flatpak_ids,
            _ => true,
        };
        for p in procs.iter() {
            if let Some((kind, id)) = self.seen.get(&p.pid).and_then(|s| s.cgroup.clone())
                && wanted(kind)
            {
                keys.push((kind, format!("{}:{id}", kind.label())));
                continue;
            }
            // The outermost bwrap or firejail above it.
            let mut launcher = None;
            let mut cur = opts.bubblewrap.then_some(p);
            for _ in 0..48 {
                let Some(c) = cur else { break };
                if c.comm == "bwrap" || c.comm == "firejail" {
                    launcher = Some(c);
                }
                cur = parent_of(c);
            }
            if let Some(l) = launcher {
                let kind = if l.comm == "firejail" { GroupKind::Firejail } else { GroupKind::Bwrap };
                keys.push((kind, format!("{}:{}", kind.label(), l.pid)));
                continue;
            }
            // Up to the program that made the namespaces.
            if own(p.pid) {
                let mut creator = p;
                for _ in 0..48 {
                    match parent_of(creator) {
                        Some(up) => {
                            creator = up;
                            if !own(up.pid) {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                let key = format!("sandbox:{}", creator.pid);
                creators.entry(key.clone()).or_insert_with(|| full_comm(&creator.comm, &creator.cmd));
                keys.push((GroupKind::Sandbox, key));
                continue;
            }
            keys.push((GroupKind::Host, "host".into()));
        }

        let mut order: Vec<String> = Vec::new();
        let mut members: HashMap<String, (GroupKind, Vec<usize>)> = HashMap::new();
        for (i, (kind, key)) in keys.into_iter().enumerate() {
            members
                .entry(key.clone())
                .or_insert_with(|| {
                    order.push(key);
                    (kind, Vec::new())
                })
                .1
                .push(i);
        }

        let mut groups = Vec::new();
        for key in order {
            let Some((mut kind, idx)) = members.remove(&key) else { continue };
            let pids: HashSet<u32> = idx.iter().map(|&i| procs[i].pid).collect();
            // Its top: the oldest whose parent isn't in it.
            let root_i = idx
                .iter()
                .copied()
                .filter(|&i| !pids.contains(&procs[i].ppid))
                .min_by_key(|&i| procs[i].start)
                .unwrap_or(idx[0]);
            let main_i = idx
                .iter()
                .copied()
                .filter(|&i| !is_launcher(&procs[i].comm))
                .min_by_key(|&i| procs[i].start)
                .unwrap_or(root_i);
            let (root, main) = (&procs[root_i], &procs[main_i]);
            let id = key.split_once(':').map_or("", |(_, id)| id).to_string();
            let mut name = match kind {
                GroupKind::Docker | GroupKind::Podman | GroupKind::Kube => self
                    .names
                    .entry(id.clone())
                    .or_insert_with(|| container_name(kind, &id).or_else(|| conmon_name(procs, &id)))
                    .clone()
                    .unwrap_or_else(|| id.chars().take(12).collect()),
                GroupKind::Bwrap | GroupKind::Firejail => sandbox_name(&root.cmd),
                GroupKind::Sandbox => creators.get(&key).cloned().unwrap_or_else(|| full_comm(&root.comm, &root.cmd)),
                GroupKind::Host => "(not sandboxed)".into(),
                _ => id.clone(),
            };
            // A bwrap sandbox that is a Flatpak app's.
            if kind == GroupKind::Bwrap
                && self.opts.flatpak_ids
                && let Some(app) =
                    self.flatpak_of.entry((main.pid, main.start)).or_insert_with(|| flatpak_info(main.pid)).clone()
            {
                kind = GroupKind::Flatpak;
                name = app;
            }
            let label = match kind {
                GroupKind::Host => String::new(),
                GroupKind::Docker | GroupKind::Podman | GroupKind::Kube => name.clone(),
                GroupKind::Flatpak => format!("fp:{name}"),
                k => format!("{}{name}", k.prefix()),
            };
            // Its namespaces: those most of its processes are in, leaving
            // out the launchers outside.
            let inside: Vec<[u64; 7]> =
                idx.iter().filter(|&&i| !is_launcher(&procs[i].comm)).filter_map(|&i| ns_of(procs[i].pid)).collect();
            let inside =
                if inside.is_empty() { idx.iter().filter_map(|&i| ns_of(procs[i].pid)).collect() } else { inside };
            let ns = (!inside.is_empty()).then(|| {
                std::array::from_fn(|k| {
                    let mut count: HashMap<u64, usize> = HashMap::new();
                    for n in &inside {
                        *count.entry(n[k]).or_default() += 1;
                    }
                    count.into_iter().max_by_key(|&(v, c)| (c, v)).map_or(0, |(v, _)| v)
                })
            });
            let isolated = ns.zip(host).map(|(n, h)| std::array::from_fn(|k| n[k] != h[k]));
            let escapes = if kind == GroupKind::Host {
                Vec::new()
            } else {
                idx.iter().filter_map(|&i| self.escaped.get(&procs[i].pid)).flat_map(|(_, es)| es.clone()).collect()
            };
            // A container with every capability, or a runtime's socket.
            let (mut privileged, mut sock) = (false, None);
            if kind.container() {
                let full = *self.full_caps.get_or_insert_with(full_caps);
                let c = self.checked.entry(key.clone()).or_insert(Checked { root: 0, privileged: false, sock: None });
                if c.root != root.pid {
                    c.root = root.pid;
                    c.privileged = cap_eff(root.pid).is_some_and(|e| e & full == full);
                    c.sock = std::fs::read_to_string(format!("/proc/{}/mountinfo", root.pid))
                        .ok()
                        .and_then(|m| runtime_socket(&m));
                }
                (privileged, sock) = (c.privileged, c.sock.clone());
            }

            let sum = |f: fn(&Proc) -> Option<f64>| {
                let v: Vec<f64> = idx.iter().filter_map(|&i| f(&procs[i])).collect();
                (!v.is_empty()).then(|| v.iter().sum())
            };
            let cpu: f32 = idx.iter().map(|&i| procs[i].cpu).sum();
            let rss: u64 = idx.iter().map(|&i| procs[i].rss).sum();
            let (read_bps, write_bps) = (sum(|p| p.read_bps), sum(|p| p.write_bps));
            let h = self.hist.entry(key.clone()).or_default();
            h.push_back((cpu, rss, read_bps.unwrap_or(0.0) + write_bps.unwrap_or(0.0)));
            while h.len() > GROUP_HISTORY {
                h.pop_front();
            }
            let mut list: Vec<usize> = idx.clone();
            if kind == GroupKind::Host {
                list.sort_by(|&a, &b| procs[b].cpu.total_cmp(&procs[a].cpu));
                list.truncate(HOST_MEMBERS);
            }
            let up_secs = (hz > 0.0).then(|| (uptime - root.start as f64 / hz).max(0.0) as u64);
            groups.push(Group {
                key: key.clone(),
                kind,
                name,
                main: full_comm(&main.comm, &main.cmd),
                label,
                root: root.pid,
                main_pid: main.pid,
                cmd: root.cmd.clone(),
                procs: idx.len(),
                members: list
                    .iter()
                    .map(|&i| Member {
                        pid: procs[i].pid,
                        ppid: procs[i].ppid,
                        cmd: procs[i].cmd.clone(),
                        cpu: procs[i].cpu,
                    })
                    .collect(),
                cpu,
                rss,
                read_bps,
                write_bps,
                rx_bps: sum(|p| p.rx_bps),
                tx_bps: sum(|p| p.tx_bps),
                ns,
                isolated,
                up_secs,
                history: h.iter().copied().collect(),
                escapes,
                privileged,
                sock,
                traffic: Vec::new(),
                alert: None,
            });
            for &i in &idx {
                procs[i].ctr =
                    (kind != GroupKind::Host).then(|| groups.last().map(|g: &Group| g.label.clone())).flatten();
            }
        }
        let live: HashSet<&String> = groups.iter().map(|g| &g.key).collect();
        self.hist.retain(|k, _| live.contains(k));
        self.checked.retain(|k, _| live.contains(k));
        groups.sort_by(|a, b| {
            (a.kind == GroupKind::Host).cmp(&(b.kind == GroupKind::Host)).then(b.cpu.total_cmp(&a.cpu))
        });
        let all_read = procs.iter().all(|p| ns_of(p.pid).is_some());
        Containers { groups, all_read, alerts: Vec::new() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_names_are_made_whole_from_the_command() {
        assert_eq!(full_comm("power-profiles-", "/usr/lib/power-profiles-daemon"), "power-profiles-daemon");
        assert_eq!(full_comm("uosserver-servi", "uosserver-service --x"), "uosserver-service");
        // Shorter names, and a command that is another program, stay.
        assert_eq!(full_comm("nginx", "nginx: worker process"), "nginx");
        assert_eq!(full_comm("Bun Pool 15abcd", "claude --resume"), "Bun Pool 15abcd");
    }

    #[test]
    fn cgroups_name_their_containers() {
        let id = "a".repeat(64);
        let c = classify_cgroup;
        assert_eq!(c(&format!("0::/system.slice/docker-{id}.scope")), Some((GroupKind::Docker, id.clone())));
        assert_eq!(c(&format!("12:pids:/docker/{id}\n0::/docker/{id}")), Some((GroupKind::Docker, id.clone())));
        assert_eq!(
            c(&format!("0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope/container")),
            Some((GroupKind::Podman, id.clone()))
        );
        assert_eq!(
            c(&format!("0::/kubepods.slice/kubepods-burstable.slice/x/cri-containerd-{id}.scope")),
            Some((GroupKind::Kube, id.clone()))
        );
        assert_eq!(
            c("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.spotify.Client-3315.scope"),
            Some((GroupKind::Flatpak, "com.spotify.Client".into()))
        );
        assert_eq!(
            c("0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-1a2b.scope"),
            Some((GroupKind::Snap, "firefox".into()))
        );
        assert_eq!(
            c("0::/machine.slice/systemd-nspawn@deb\\x2dtest.service/payload"),
            Some((GroupKind::Nspawn, "deb-test".into()))
        );
        assert_eq!(c("0::/lxc.payload.web1/init.scope"), Some((GroupKind::Lxc, "web1".into())));
        assert_eq!(c("0::/user.slice/user-1000.slice/session-4.scope"), None);
        assert_eq!(c("0::/system.slice/docker.service"), None);
    }

    #[test]
    fn names() {
        assert_eq!(sandbox_name("bwrap --unshare-all --ro-bind /usr /usr -- cargo build --release"), "cargo");
        assert_eq!(sandbox_name("bwrap --hostname build --unshare-net -- /bin/sh"), "build");
        assert_eq!(ns_id("net:[4026531840]"), Some(4026531840));
        assert_eq!(unescape("a\\x2db"), "a-b");
        let id = "b".repeat(64);
        let json = format!(
            r#"[{{"id":"{}","names":["other"]}},{{"id":"{id}","names":["toolbox-40"],"image":"x"}}]"#,
            "c".repeat(64)
        );
        assert_eq!(podman_name(&json, &id).as_deref(), Some("toolbox-40"));
        assert_eq!(podman_name(&json, &"d".repeat(64)), None);
    }

    /// Namespaces and cgroups from a table.
    struct Fake {
        host: [u64; 7],
        ns: std::cell::RefCell<HashMap<u32, [u64; 7]>>,
        cgroups: HashMap<u32, (GroupKind, String)>,
    }

    impl Source for Fake {
        fn host(&self) -> Option<[u64; 7]> {
            Some(self.host)
        }
        fn cgroup(&self, pid: u32) -> Option<(GroupKind, String)> {
            self.cgroups.get(&pid).cloned()
        }
        fn ns(&self, pid: u32) -> Option<[u64; 7]> {
            self.ns.borrow().get(&pid).copied()
        }
    }

    #[test]
    fn setns_out_of_a_sandbox() {
        const HOST: [u64; 7] = [1, 2, 3, 4, 5, 6, 7];
        const INSIDE: [u64; 7] = [11, 12, 13, 14, 15, 16, 7];
        let b = 5_000_000;
        let mut procs = vec![
            proc_(b + 1, 1, "fish", "fish"),
            proc_(b + 2, b + 1, "bwrap", "bwrap --unshare-all -- zathura doc.pdf"),
            proc_(b + 3, b + 2, "bwrap", "bwrap --unshare-all -- zathura doc.pdf"),
            proc_(b + 4, b + 3, "zathura", "zathura doc.pdf"),
        ];
        let ns = HashMap::from([(b + 1, HOST), (b + 2, HOST), (b + 3, INSIDE), (b + 4, INSIDE)]);
        let fake = Fake { host: HOST, ns: std::cell::RefCell::new(ns), cgroups: HashMap::new() };
        let mut s = Sandboxes::default();
        let c = s.update_from(&fake, &mut procs, 100.0, 100.0);
        let g = &c.groups[0];
        assert_eq!((g.kind, g.label.as_str(), g.procs), (GroupKind::Bwrap, "bw:zathura", 3));
        assert_eq!(g.isolated, Some([true, true, true, true, true, true, false]), "the launcher left out");
        assert!(g.escapes.is_empty() && c.all_read);
        assert_eq!(g.display(), "zathura");

        // zathura moves into the host's network, then starts a child there.
        let mut back = INSIDE;
        back[NET] = HOST[NET];
        fake.ns.borrow_mut().insert(b + 4, back);
        let c = s.update_from(&fake, &mut procs, 101.0, 100.0);
        assert_eq!(
            c.groups[0].escapes,
            vec![Escape { pid: b + 4, start: u64::from(b + 4), ns: "net", moved: true, inherited: false }]
        );
        procs.push(proc_(b + 5, b + 4, "curl", "curl https://example.org"));
        fake.ns.borrow_mut().insert(b + 5, back);
        let c = s.update_from(&fake, &mut procs, 102.0, 100.0);
        let e: Vec<(u32, bool, bool)> = c.groups[0].escapes.iter().map(|e| (e.pid, e.moved, e.inherited)).collect();
        assert_eq!(e, vec![(b + 4, true, false), (b + 5, false, true)]);

        // Found at the start: a process in the host's network under a
        // parent that isn't.
        let mut s = Sandboxes::default();
        let c = s.update_from(&fake, &mut procs, 103.0, 100.0);
        let e: Vec<(u32, bool, bool)> = c.groups[0].escapes.iter().map(|e| (e.pid, e.moved, e.inherited)).collect();
        assert_eq!(e, vec![(b + 4, false, false), (b + 5, false, true)]);

        // A host process never escapes: the launcher is outside by design.
        assert!(c.groups.iter().filter(|g| g.kind == GroupKind::Host).all(|g| g.escapes.is_empty()));
    }

    #[test]
    fn browsers_sandbox_their_renderers() {
        const HOST: [u64; 7] = [1, 2, 3, 4, 5, 6, 7];
        const SB: [u64; 7] = [21, 22, 3, 24, 5, 6, 7];
        let b = 5_000_000;
        let mut procs = vec![
            proc_(b + 1, 1, "helium", "helium"),
            proc_(b + 2, b + 1, "helium", "helium --type=zygote"),
            proc_(b + 3, b + 2, "helium", "helium --type=renderer"),
            proc_(b + 4, b + 2, "helium", "helium --type=renderer"),
            proc_(b + 5, b + 1, "helium", "helium --type=gpu-process"),
        ];
        let ns = HashMap::from([(b + 1, HOST), (b + 2, SB), (b + 3, SB), (b + 4, SB), (b + 5, HOST)]);
        let fake = Fake { host: HOST, ns: std::cell::RefCell::new(ns), cgroups: HashMap::new() };
        let c = Sandboxes::default().update_from(&fake, &mut procs, 100.0, 100.0);
        let g = c.groups.iter().find(|g| g.kind == GroupKind::Sandbox).expect("a sandbox");
        assert_eq!((g.name.as_str(), g.label.as_str(), g.procs, g.root), ("helium", "sb:helium", 3, b + 2));
        assert_eq!(g.isolated, Some([true, true, false, true, false, false, false]));
        assert_eq!(procs[4].ctr, None, "the GPU process runs on the host");
    }

    #[test]
    fn containers_by_cgroup_and_conmon() {
        let id = "f".repeat(64);
        let b = 5_000_000;
        let mut procs = vec![
            proc_(
                b + 1,
                1,
                "conmon",
                &format!("/usr/bin/conmon --api-version 1 -c {id} -u {id} -n web -r /usr/bin/crun"),
            ),
            proc_(b + 2, b + 1, "nginx", "nginx: master process"),
            proc_(b + 3, b + 2, "nginx", "nginx: worker process"),
        ];
        let cg = (GroupKind::Podman, id.clone());
        let fake = Fake {
            host: [1; 7],
            ns: std::cell::RefCell::new(HashMap::new()),
            cgroups: HashMap::from([(b + 2, cg.clone()), (b + 3, cg)]),
        };
        let c = Sandboxes::default().update_from(&fake, &mut procs, 100.0, 100.0);
        let g = &c.groups[0];
        assert_eq!(
            (g.kind, g.name.as_str(), g.main.as_str(), g.label.as_str()),
            (GroupKind::Podman, "web", "nginx", "web")
        );
        assert_eq!(g.display(), "web (nginx)");
        assert_eq!(procs[2].ctr.as_deref(), Some("web"));
        assert_eq!(c.summary(), vec!["podman 1".to_string()]);
    }

    #[test]
    fn settings_turn_kinds_off() {
        let id = "e".repeat(64);
        let b = 5_000_000;
        let procs = || {
            vec![
                proc_(b + 1, 1, "containerd-shim", "containerd-shim -id x"),
                proc_(b + 2, b + 1, "redis-server", "redis-server *:6379"),
                proc_(b + 3, 1, "bwrap", "bwrap --unshare-all -- zathura doc.pdf"),
                proc_(b + 4, b + 3, "zathura", "zathura doc.pdf"),
            ]
        };
        let fake = Fake {
            host: [1; 7],
            ns: std::cell::RefCell::new(HashMap::new()),
            cgroups: HashMap::from([(b + 2, (GroupKind::Docker, id.clone()))]),
        };
        let kinds = |opts: crate::config::Containers| {
            let mut s = Sandboxes { opts, ..Default::default() };
            let mut ps = procs();
            let c = s.update_from(&fake, &mut ps, 100.0, 100.0);
            let mut k: Vec<GroupKind> = c.groups.iter().map(|g| g.kind).collect();
            k.sort_by_key(|k| k.label());
            k
        };
        let all = crate::config::Containers::default();
        assert_eq!(kinds(all.clone()), vec![GroupKind::Bwrap, GroupKind::Docker, GroupKind::Host]);
        let no_docker = crate::config::Containers { docker: false, ..all.clone() };
        assert_eq!(kinds(no_docker), vec![GroupKind::Bwrap, GroupKind::Host]);
        let no_bwrap = crate::config::Containers { bubblewrap: false, ..all };
        assert_eq!(kinds(no_bwrap), vec![GroupKind::Docker, GroupKind::Host]);
    }

    #[test]
    fn sockets_and_capabilities() {
        let mi = "36 35 98:0 / /mnt1 rw - ext3 /dev/root rw\n\
                  612 600 0:25 /docker.sock /var/run/docker.sock rw,nosuid - tmpfs tmpfs rw";
        assert_eq!(runtime_socket(mi).as_deref(), Some("/var/run/docker.sock"));
        assert_eq!(runtime_socket("36 35 98:0 / / rw - ext4 /dev/sda rw"), None);
        assert_eq!(full_caps() & 1, 1);
    }

    fn proc_(pid: u32, ppid: u32, comm: &str, cmd: &str) -> Proc {
        Proc {
            pid,
            ppid,
            start: u64::from(pid),
            comm: comm.into(),
            cmd: cmd.into(),
            cpu: 1.0,
            rss: 1 << 20,
            ..Default::default()
        }
    }

    #[test]
    fn groups_bwrap_and_host() {
        // PIDs above the kernel's limit: nothing to read in /proc.
        let b = 5_000_000;
        let mut procs = vec![
            proc_(1, 0, "systemd", "systemd"),
            proc_(b + 1, 1, "fish", "fish"),
            proc_(b + 2, b + 1, "bwrap", "bwrap --unshare-all -- cargo build"),
            proc_(b + 3, b + 2, "bwrap", "bwrap --unshare-all -- cargo build"),
            proc_(b + 4, b + 3, "cargo", "cargo build"),
            proc_(b + 5, b + 4, "rustc", "rustc --crate-name x"),
        ];
        let mut s = Sandboxes::default();
        let c = s.update(&mut procs, 100.0, 100.0);
        let bw = c.groups.iter().find(|g| g.kind == GroupKind::Bwrap).expect("a bwrap group");
        assert_eq!((bw.name.as_str(), bw.main.as_str(), bw.label.as_str()), ("cargo", "cargo", "bw:cargo"));
        assert_eq!((bw.root, bw.procs, bw.members.len()), (b + 2, 4, 4));
        assert_eq!(bw.display(), "cargo");
        assert_eq!(c.groups.last().map(|g| g.kind), Some(GroupKind::Host), "the host last");
        assert_eq!(procs[5].ctr.as_deref(), Some("bw:cargo"));
        assert_eq!(procs[1].ctr, None);
        assert!(!c.all_read);
        assert_eq!(c.summary(), vec!["bwrap 1".to_string()]);
        // History builds up; a process that exits leaves.
        procs.truncate(2);
        let c = s.update(&mut procs, 101.0, 100.0);
        assert_eq!(c.groups.len(), 1);
        assert!(s.hist.len() == 1 && s.seen.len() == 2);
    }
}

#[cfg(test)]
mod cost {
    /// `cargo test --release -- --ignored cost_here --nocapture`
    #[test]
    #[ignore = "reads this machine's /proc"]
    fn cost_here() {
        let mut scanner = crate::sys::procs::ProcScanner::new();
        let mut s = super::Sandboxes::default();
        let mut list = scanner.scan(16 << 30, 1000.0).list;
        let t = std::time::Instant::now();
        let c = s.update(&mut list, 1000.0, 100.0);
        let first = t.elapsed();
        let t = std::time::Instant::now();
        for _ in 0..30 {
            s.update(&mut list, 1000.0, 100.0);
        }
        let each = t.elapsed() / 30;
        eprintln!("{} processes, {} groups: first {first:?}, then {each:?} a tick", list.len(), c.groups.len());
        for g in &c.groups {
            eprintln!("  {:8} {:30} {:4} {:?}", g.kind.label(), g.display(), g.procs, g.isolated);
        }
    }
}
