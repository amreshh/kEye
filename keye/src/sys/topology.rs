//! Which logical CPUs belong together: those sharing an L3 cache (AMD's
//! CCDs, or the sockets of a big machine), or Intel's P- and E-cores. The
//! CPU panel groups its bars by this; nothing assumes cpu 0–15 is one CCD.

use std::path::Path;

use crate::state::{CpuGroup, Topology};

/// `0-7,16-23` as `[0, 1, …, 7, 16, …, 23]`.
pub fn parse_list(s: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>())
                    && a <= b
                    && b - a < 65_536
                {
                    out.extend(a..=b);
                }
            }
            None => out.extend(part.trim().parse::<usize>().ok()),
        }
    }
    out
}

/// What sysfs says about `n` logical CPUs.
#[derive(Debug, Default)]
pub struct Facts {
    /// Each CPU's L3 sharing list, if it has one.
    pub l3: Vec<Option<Vec<usize>>>,
    /// Intel hybrid: the P-cores and the E-cores.
    pub hybrid: Option<(Vec<usize>, Vec<usize>)>,
    /// Each CPU's SMT siblings, itself included.
    pub siblings: Vec<Option<Vec<usize>>>,
    pub amd: bool,
}

/// The groups and physical cores for `n` CPUs.
pub fn from_facts(n: usize, f: &Facts) -> Topology {
    let all: Vec<usize> = (0..n).collect();
    let mut groups: Vec<CpuGroup> = Vec::new();
    if let Some((p, e)) = &f.hybrid {
        let p: Vec<usize> = p.iter().copied().filter(|&c| c < n).collect();
        let e: Vec<usize> = e.iter().copied().filter(|&c| c < n).collect();
        if !p.is_empty() && !e.is_empty() {
            groups.push(CpuGroup { label: "P-cores".into(), cpus: p });
            groups.push(CpuGroup { label: "E-cores".into(), cpus: e });
        }
    }
    if groups.is_empty() && f.l3.len() >= n && f.l3.iter().take(n).all(Option::is_some) {
        // Groups in the order of their lowest CPU.
        let mut lists: Vec<Vec<usize>> = Vec::new();
        for list in f.l3.iter().take(n).flatten() {
            let mut l: Vec<usize> = list.iter().copied().filter(|&c| c < n).collect();
            l.sort_unstable();
            if !l.is_empty() && !lists.contains(&l) {
                lists.push(l);
            }
        }
        lists.sort_by_key(|l| l[0]);
        // Every CPU in exactly one group, or the lists are not to be trusted.
        let covered: usize = lists.iter().map(Vec::len).sum();
        let mut seen: Vec<usize> = lists.iter().flatten().copied().collect();
        seen.sort_unstable();
        seen.dedup();
        if lists.len() > 1 && covered == n && seen == all {
            let name = if f.amd { "CCD" } else { "L3 " };
            groups =
                lists.into_iter().enumerate().map(|(i, cpus)| CpuGroup { label: format!("{name}{i}"), cpus }).collect();
        }
    }
    if groups.is_empty() {
        groups.push(CpuGroup { label: String::new(), cpus: all });
    }
    // Physical cores, by their first thread, within each group's order.
    let mut cores: Vec<Vec<usize>> = Vec::new();
    for g in &groups {
        for &c in &g.cpus {
            if cores.iter().any(|core| core.contains(&c)) {
                continue;
            }
            let mut sib: Vec<usize> = match f.siblings.get(c) {
                Some(Some(s)) => s.iter().copied().filter(|&x| x < n && g.cpus.contains(&x)).collect(),
                _ => vec![c],
            };
            if !sib.contains(&c) {
                sib.push(c);
            }
            sib.sort_unstable();
            cores.push(sib);
        }
    }
    Topology { groups, cores }
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// The L3 sharing list of `cpu`: the cache index whose level is 3.
fn l3_list(cpu_dir: &Path) -> Option<Vec<usize>> {
    (0..8).find_map(|i| {
        let dir = cpu_dir.join(format!("cache/index{i}"));
        (read(&dir.join("level"))?.trim() == "3").then(|| read(&dir.join("shared_cpu_list")).map(|s| parse_list(&s)))?
    })
}

/// Reads sysfs for `n` logical CPUs, once at start.
pub fn detect(n: usize) -> Topology {
    let base = Path::new("/sys/devices/system/cpu");
    let cpu = |i: usize| base.join(format!("cpu{i}"));
    let facts = Facts {
        l3: (0..n).map(|i| l3_list(&cpu(i))).collect(),
        hybrid: match (read(Path::new("/sys/devices/cpu_core/cpus")), read(Path::new("/sys/devices/cpu_atom/cpus"))) {
            (Some(p), Some(e)) => Some((parse_list(&p), parse_list(&e))),
            _ => None,
        },
        siblings: (0..n).map(|i| read(&cpu(i).join("topology/thread_siblings_list")).map(|s| parse_list(&s))).collect(),
        amd: read(Path::new("/proc/cpuinfo")).is_some_and(|c| c.contains("AuthenticAMD")),
    };
    from_facts(n, &facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        assert_eq!(parse_list("0-3,8,10-11\n"), [0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(parse_list(""), Vec::<usize>::new());
        assert_eq!(parse_list("5-2"), Vec::<usize>::new());
    }

    fn smt(n: usize) -> Vec<Option<Vec<usize>>> {
        // Linux numbers the second threads after all first threads.
        (0..n).map(|i| Some(vec![i % (n / 2), i % (n / 2) + n / 2])).collect()
    }

    #[test]
    fn two_ccds_interleaved_with_smt() {
        // A 16-core Zen part: CCD0 is cores 0–7 and their siblings 16–23.
        let ccd = |i: usize| if i % 16 < 8 { "0-7,16-23" } else { "8-15,24-31" };
        let f = Facts {
            l3: (0..32).map(|i| Some(parse_list(ccd(i)))).collect(),
            siblings: smt(32),
            amd: true,
            ..Default::default()
        };
        let t = from_facts(32, &f);
        assert_eq!(t.groups.len(), 2);
        assert_eq!(t.groups[0].label, "CCD0");
        assert_eq!(t.groups[0].cpus, parse_list("0-7,16-23"));
        assert_eq!(t.groups[1].cpus, parse_list("8-15,24-31"));
        assert_eq!(t.cores.len(), 16);
        assert_eq!(t.cores[0], [0, 16]);
        assert_eq!(t.cores[8], [8, 24]);
    }

    #[test]
    fn one_l3_is_one_group_without_a_label() {
        let f = Facts { l3: (0..8).map(|_| Some(parse_list("0-7"))).collect(), ..Default::default() };
        let t = from_facts(8, &f);
        assert_eq!(t.groups.len(), 1);
        assert_eq!((t.groups[0].label.as_str(), t.groups[0].cpus.len()), ("", 8));
        assert_eq!(t.cores.len(), 8);
    }

    #[test]
    fn intel_hybrid_splits_p_and_e_cores() {
        let f = Facts {
            l3: (0..20).map(|_| Some(parse_list("0-19"))).collect(),
            hybrid: Some((parse_list("0-11"), parse_list("12-19"))),
            ..Default::default()
        };
        let t = from_facts(20, &f);
        assert_eq!(t.groups.iter().map(|g| g.label.as_str()).collect::<Vec<_>>(), ["P-cores", "E-cores"]);
        assert_eq!(t.groups[1].cpus, parse_list("12-19"));
    }

    #[test]
    fn missing_or_odd_lists_mean_one_group() {
        let mut l3: Vec<Option<Vec<usize>>> = (0..4).map(|_| Some(vec![0, 1])).collect();
        l3[3] = None;
        let t = from_facts(4, &Facts { l3, ..Default::default() });
        assert_eq!(t.groups.len(), 1);
        // Overlapping lists cover a CPU twice: not trusted.
        let l3 = vec![Some(vec![0, 1, 2]), Some(vec![0, 1, 2]), Some(vec![2, 3]), Some(vec![2, 3])];
        assert_eq!(from_facts(4, &Facts { l3, ..Default::default() }).groups.len(), 1);
    }

    #[test]
    fn this_machine() {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        let t = detect(n);
        assert_eq!(t.groups.iter().map(|g| g.cpus.len()).sum::<usize>(), n);
        assert_eq!(t.cores.iter().map(Vec::len).sum::<usize>(), n);
    }
}
