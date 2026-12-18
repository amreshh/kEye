//! The capabilities kEye's eBPF side needs ([`keye_common::caps`]), in the
//! forms its messages use, and which of them this process holds.

pub use keye_common::caps::NEEDED;

/// `CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN`.
pub fn listed() -> String {
    let names: Vec<&str> = NEEDED.iter().map(|c| c.name).collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => (*last).to_string(),
        None => String::new(),
    }
}

/// `cap_bpf,cap_perfmon,cap_net_admin+ep`, as setcap takes it.
pub fn setcap_arg() -> String {
    let names: Vec<String> = NEEDED.iter().map(|c| c.name.to_lowercase()).collect();
    format!("{}+ep", names.join(","))
}

/// This process's effective capability set.
pub fn effective() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string())))
        .and_then(|v| u64::from_str_radix(&v, 16).ok())
        .unwrap_or(0)
}

pub fn has(set: u64, bit: u32) -> bool {
    bit < 64 && set & (1u64 << bit) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_names_the_same_capabilities() {
        assert_eq!(listed(), "CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN");
        assert_eq!(setcap_arg(), "cap_bpf,cap_perfmon,cap_net_admin+ep");
        assert!(has(1 << 39, 39) && !has(1 << 39, 38) && !has(u64::MAX, 64));
    }
}
