//! Kernel-level changes, by polling: modules loaded after kEye started,
//! eBPF programs that can watch or change the system, and sysctls set to
//! weaker values. None of it needs kEye's own eBPF programs.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use super::rules;

const EVERY: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Module {
        name: String,
        /// `signed`, `unsigned`, `out-of-tree`, `in-tree`.
        how: String,
        /// Unsigned or out-of-tree.
        odd: bool,
    },
    Program {
        id: u32,
        name: String,
        kind: &'static str,
        uid: Option<u32>,
        /// Whether its kind can observe or change other processes
        /// (kprobes, tracing, LSM, XDP, tc), unlike the cgroup and socket
        /// programs systemd and container runtimes load all the time.
        tracing: bool,
    },
    Sysctl {
        name: String,
        from: String,
        to: String,
        weakened: bool,
    },
}

pub struct KernelWatch {
    at: Option<Instant>,
    modules: Option<HashSet<String>>,
    sysctls: HashMap<&'static str, Option<String>>,
    programs: Option<HashSet<u32>>,
    /// Program listing needs CAP_SYS_ADMIN; stop asking once refused.
    programs_denied: bool,
}

impl Default for KernelWatch {
    fn default() -> Self {
        KernelWatch {
            at: None,
            modules: None,
            sysctls: rules::SYSCTLS.iter().map(|(n, _)| (*n, None)).collect(),
            programs: None,
            programs_denied: false,
        }
    }
}

impl KernelWatch {
    /// Changes since the last poll. The first poll learns what is there.
    pub fn poll(&mut self, now: Instant) -> Vec<Change> {
        if self.at.is_some_and(|t| now.duration_since(t) < EVERY) {
            return Vec::new();
        }
        self.at = Some(now);
        let mut out = Vec::new();
        self.modules(&mut out);
        self.sysctls(&mut out);
        self.programs(&mut out);
        out
    }

    fn modules(&mut self, out: &mut Vec<Change>) {
        let Ok(text) = std::fs::read_to_string("/proc/modules") else { return };
        let now: HashSet<String> =
            text.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
        if let Some(before) = &self.modules {
            let signing = std::path::Path::new("/sys/module/module/parameters/sig_enforce").exists();
            for name in now.difference(before) {
                let taint = std::fs::read_to_string(format!("/sys/module/{name}/taint")).unwrap_or_default();
                let (how, odd) = module_how(taint.trim(), signing);
                out.push(Change::Module { name: name.clone(), how: how.into(), odd });
            }
        }
        self.modules = Some(now);
    }

    fn sysctls(&mut self, out: &mut Vec<Change>) {
        for (name, how) in rules::SYSCTLS {
            let Ok(v) = std::fs::read_to_string(format!("/proc/sys/{name}")) else { continue };
            let v = v.trim().to_string();
            let Some(slot) = self.sysctls.get_mut(name) else { continue };
            if let Some(prev) = slot.as_ref()
                && *prev != v
            {
                out.push(Change::Sysctl {
                    name: name.replace('/', "."),
                    from: prev.clone(),
                    to: v.clone(),
                    weakened: rules::weakened(*how, prev, &v),
                });
            }
            *slot = Some(v);
        }
    }

    fn programs(&mut self, out: &mut Vec<Change>) {
        if self.programs_denied {
            return;
        }
        let mut ids = HashSet::new();
        let mut infos = Vec::new();
        for info in aya::programs::loaded_programs() {
            match info {
                Ok(i) => {
                    ids.insert(i.id());
                    infos.push(i);
                }
                Err(_) => {
                    // EPERM on the first call: no CAP_SYS_ADMIN.
                    if ids.is_empty() && self.programs.is_none() {
                        self.programs_denied = true;
                        return;
                    }
                }
            }
        }
        if let Some(before) = &self.programs {
            for i in infos.iter().filter(|i| !before.contains(&i.id())) {
                let (kind, tracing) = program_kind(i.program_type() as u32);
                out.push(Change::Program {
                    id: i.id(),
                    name: i.name_as_str().unwrap_or("?").to_string(),
                    kind,
                    uid: i.created_by_uid(),
                    tracing,
                });
            }
        }
        self.programs = Some(ids);
    }

    /// Whether eBPF programs are being watched (it needs root).
    pub fn sees_programs(&self) -> bool {
        !self.programs_denied
    }
}

/// How a module was built, from `/sys/module/<name>/taint`.
pub fn module_how(taint: &str, signing: bool) -> (&'static str, bool) {
    if taint.contains('E') {
        ("unsigned", true)
    } else if taint.contains('O') {
        ("out-of-tree", true)
    } else if signing {
        ("signed", false)
    } else {
        ("in-tree", false)
    }
}

/// `BPF_PROG_TYPE_*` → a name, and whether it reaches into the system.
pub fn program_kind(t: u32) -> (&'static str, bool) {
    match t {
        1 => ("socket filter", false),
        2 => ("kprobe", true),
        3 => ("tc", true),
        4 => ("tc action", true),
        5 => ("tracepoint", true),
        6 => ("xdp", true),
        7 => ("perf event", true),
        8 => ("cgroup skb", false),
        9 => ("cgroup sock", false),
        13 => ("sock ops", false),
        14 => ("sk skb", true),
        15 => ("cgroup device", false),
        16 => ("sk msg", true),
        17 => ("raw tracepoint", true),
        18 => ("cgroup sock addr", false),
        23 => ("cgroup sysctl", false),
        24 => ("raw tracepoint", true),
        25 => ("cgroup sockopt", false),
        26 => ("tracing", true),
        27 => ("struct ops", true),
        28 => ("extension", true),
        29 => ("lsm", true),
        30 => ("sk lookup", true),
        31 => ("syscall", true),
        32 => ("netfilter", true),
        _ => ("other", false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_kinds() {
        assert_eq!(module_how("", true), ("signed", false));
        assert_eq!(module_how("", false), ("in-tree", false));
        assert_eq!(module_how("OE", true), ("unsigned", true));
        assert_eq!(module_how("PO", true), ("out-of-tree", true));
    }

    #[test]
    fn first_poll_learns_then_changes_show() {
        let mut k = KernelWatch::default();
        let t = Instant::now();
        assert!(k.poll(t).is_empty(), "the first poll only learns");
        assert!(k.poll(t + Duration::from_secs(1)).is_empty(), "not due yet");
        // Pretend a sysctl was different and a module was missing.
        k.sysctls.insert("kernel/kptr_restrict", Some("99".into()));
        if let Some(m) = k.modules.as_mut()
            && let Some(first) = m.iter().next().cloned()
        {
            m.remove(&first);
        }
        let changes = k.poll(t + Duration::from_secs(6));
        if std::path::Path::new("/proc/sys/kernel/kptr_restrict").exists() {
            assert!(changes.iter().any(|c| matches!(c,
                Change::Sysctl { name, from, weakened: true, .. } if name == "kernel.kptr_restrict" && from == "99")));
        }
    }
}
