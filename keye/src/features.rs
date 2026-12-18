//! What eBPF adds to /proc, and which capability each part needs: one
//! table, from which the main screen's banner, the panels' one-line hints
//! and the doctor screen are all made, so they never disagree.

use crate::caps;

/// A feature that only eBPF provides.
pub struct Feature {
    /// As the banner lists it: `per-process network`.
    pub name: &'static str,
    /// What it shows, for the doctor screen.
    pub detail: &'static str,
    /// The capabilities it needs, by name ([`caps::NEEDED`]).
    pub needs: &'static [&'static str],
    /// Whether the main screen's banner names it: the parts of the main
    /// screen that are missing without it.
    pub banner: bool,
}

pub const FEATURES: &[Feature] = &[
    Feature {
        name: "per-process network",
        detail: "network traffic per process, and its connections",
        needs: &["CAP_BPF", "CAP_PERFMON"],
        banner: true,
    },
    Feature {
        name: "short-lived processes",
        detail: "processes that start and exit between two refreshes",
        needs: &["CAP_BPF", "CAP_PERFMON"],
        banner: true,
    },
    Feature {
        name: "disk latency",
        detail: "how long disk requests take, as a histogram",
        needs: &["CAP_BPF", "CAP_PERFMON"],
        banner: true,
    },
    Feature {
        name: "protocols",
        detail: "each connection's protocol and encryption, from its first bytes",
        needs: &["CAP_BPF", "CAP_PERFMON", "CAP_NET_ADMIN"],
        banner: false,
    },
    Feature {
        name: "security events",
        detail: "writes to sensitive files, privilege changes, DNS questions",
        needs: &["CAP_BPF", "CAP_PERFMON"],
        banner: false,
    },
];

/// The hint a panel shows where a feature is missing: one dim line.
pub const OFF: &str = "off — needs eBPF (D)";

/// `a`, `a and b`, `a, b and c`.
fn listed(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => (*last).to_string(),
        None => String::new(),
    }
}

/// The banner's sentence: `per-process network, short-lived processes and
/// disk latency are off.`
pub fn banner() -> String {
    let names: Vec<&str> = FEATURES.iter().filter(|f| f.banner).map(|f| f.name).collect();
    format!("{} are off.", listed(&names))
}

/// The features `cap` unlocks, as the doctor screen lists them.
pub fn unlocked_by(cap: &str) -> Vec<&'static Feature> {
    FEATURES.iter().filter(|f| f.needs.contains(&cap)).collect()
}

/// The command that gives the binary every capability the table names.
pub fn setcap_command() -> String {
    format!("sudo setcap {} $(which keye)", caps::setcap_arg())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_list_of_capabilities() {
        // Every capability a feature needs is one kEye asks for, and every
        // one it asks for unlocks something.
        let asked: Vec<&str> = caps::NEEDED.iter().map(|c| c.name).collect();
        for f in FEATURES {
            assert!(f.needs.iter().all(|n| asked.contains(n)), "{}", f.name);
        }
        for c in caps::NEEDED.iter() {
            assert!(!unlocked_by(c.name).is_empty(), "{}", c.name);
        }
        assert_eq!(setcap_command(), "sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep $(which keye)");
    }

    #[test]
    fn the_banner_names_the_main_screens_gaps() {
        assert_eq!(banner(), "per-process network, short-lived processes and disk latency are off.");
        assert_eq!(listed(&["a"]), "a");
    }
}
