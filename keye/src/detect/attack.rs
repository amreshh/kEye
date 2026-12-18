//! The bundled MITRE ATT&CK map: technique IDs and their names, for kEye's
//! own rules and the tags Falco rules carry.

/// Techniques kEye's rules use, and those common in Falco's rule files.
const TECHNIQUES: &[(&str, &str)] = &[
    ("T1003", "OS Credential Dumping"),
    ("T1003.007", "Proc Filesystem"),
    ("T1003.008", "/etc/passwd and /etc/shadow"),
    ("T1014", "Rootkit"),
    ("T1021", "Remote Services"),
    ("T1021.004", "SSH"),
    ("T1027", "Obfuscated Files or Information"),
    ("T1033", "System Owner/User Discovery"),
    ("T1036", "Masquerading"),
    ("T1036.004", "Masquerade Task or Service"),
    ("T1036.005", "Match Legitimate Name or Location"),
    ("T1037", "Boot or Logon Initialization Scripts"),
    ("T1037.004", "RC Scripts"),
    ("T1041", "Exfiltration Over C2 Channel"),
    ("T1046", "Network Service Discovery"),
    ("T1048", "Exfiltration Over Alternative Protocol"),
    ("T1053", "Scheduled Task/Job"),
    ("T1053.003", "Cron"),
    ("T1053.006", "Systemd Timers"),
    ("T1055", "Process Injection"),
    ("T1055.008", "Ptrace System Calls"),
    ("T1059", "Command and Scripting Interpreter"),
    ("T1059.004", "Unix Shell"),
    ("T1059.006", "Python"),
    ("T1068", "Exploitation for Privilege Escalation"),
    ("T1070", "Indicator Removal"),
    ("T1070.002", "Clear Linux or Mac System Logs"),
    ("T1070.003", "Clear Command History"),
    ("T1070.004", "File Deletion"),
    ("T1071", "Application Layer Protocol"),
    ("T1071.004", "DNS"),
    ("T1078", "Valid Accounts"),
    ("T1083", "File and Directory Discovery"),
    ("T1087", "Account Discovery"),
    ("T1090", "Proxy"),
    ("T1095", "Non-Application Layer Protocol"),
    ("T1098", "Account Manipulation"),
    ("T1098.004", "SSH Authorized Keys"),
    ("T1105", "Ingress Tool Transfer"),
    ("T1110", "Brute Force"),
    ("T1110.001", "Password Guessing"),
    ("T1133", "External Remote Services"),
    ("T1136", "Create Account"),
    ("T1136.001", "Local Account"),
    ("T1190", "Exploit Public-Facing Application"),
    ("T1204", "User Execution"),
    ("T1204.002", "Malicious File"),
    ("T1222", "File and Directory Permissions Modification"),
    ("T1222.002", "Linux and Mac File and Directory Permissions Modification"),
    ("T1485", "Data Destruction"),
    ("T1496", "Resource Hijacking"),
    ("T1505", "Server Software Component"),
    ("T1505.003", "Web Shell"),
    ("T1543", "Create or Modify System Process"),
    ("T1543.002", "Systemd Service"),
    ("T1546", "Event Triggered Execution"),
    ("T1546.004", "Unix Shell Configuration Modification"),
    ("T1546.017", "Udev Rules"),
    ("T1547", "Boot or Logon Autostart Execution"),
    ("T1547.006", "Kernel Modules and Extensions"),
    ("T1547.013", "XDG Autostart Entries"),
    ("T1548", "Abuse Elevation Control Mechanism"),
    ("T1548.001", "Setuid and Setgid"),
    ("T1548.003", "Sudo and Sudo Caching"),
    ("T1552", "Unsecured Credentials"),
    ("T1552.001", "Credentials In Files"),
    ("T1552.004", "Private Keys"),
    ("T1556", "Modify Authentication Process"),
    ("T1556.003", "Pluggable Authentication Modules"),
    ("T1562", "Impair Defenses"),
    ("T1562.001", "Disable or Modify Tools"),
    ("T1562.006", "Indicator Blocking"),
    ("T1564", "Hide Artifacts"),
    ("T1564.001", "Hidden Files and Directories"),
    ("T1567", "Exfiltration Over Web Service"),
    ("T1568", "Dynamic Resolution"),
    ("T1568.002", "Domain Generation Algorithms"),
    ("T1571", "Non-Standard Port"),
    ("T1572", "Protocol Tunneling"),
    ("T1574", "Hijack Execution Flow"),
    ("T1574.006", "Dynamic Linker Hijacking"),
    ("T1609", "Container Administration Command"),
    ("T1610", "Deploy Container"),
    ("T1611", "Escape to Host"),
    ("T1613", "Container and Resource Discovery"),
    ("T1620", "Reflective Code Loading"),
];

/// The technique's name, for IDs in the bundled map.
pub fn name(id: &str) -> Option<&'static str> {
    TECHNIQUES.iter().find(|(t, _)| t.eq_ignore_ascii_case(id)).map(|(_, n)| *n)
}

/// The usual technique of each built-in rule. Some rules pick a more
/// precise one from what they saw (a web server's shell is a web shell).
pub fn of_rule(rule: &str) -> Option<&'static str> {
    Some(match rule {
        "fake-kthread" => "T1036.004",
        "exec-from-tmp" => "T1204.002",
        "deleted-exe" => "T1070.004",
        "memfd-exec" => "T1620",
        "shell-from-service" => "T1059.004",
        "shell-with-socket" => "T1059.004",
        "pty-from-service" => "T1059.004",
        "bind-shell" => "T1059.004",
        "miner-pattern" => "T1496",
        "ptrace-attach" => "T1055.008",
        "kernel-module" | "bpf-program" => "T1547.006",
        "sysctl-weakened" => "T1562.001",
        "priv-escalation" => "T1068",
        "setuid-from-service" => "T1548.001",
        "bad-ip" => "T1071",
        "bad-domain" => "T1071.004",
        "bad-hash" => "T1204.002",
        "ssh-bruteforce" => "T1110.001",
        "secret-read" => "T1552.004",
        "curl-pipe-sh" => "T1105",
        "agent-sudo" => "T1548.003",
        "rm-rf" => "T1485",
        "upload-unknown-host" => "T1567",
        "sandbox-escape" | "container-privileged" | "docker-socket" => "T1611",
        _ => return None,
    })
}

/// The technique IDs among a Falco rule's tags (`T1059.004`), upper-cased.
pub fn from_tags<'a>(tags: impl IntoIterator<Item = &'a str>) -> Option<String> {
    tags.into_iter()
        .map(str::trim)
        .find(|t| {
            let b = t.as_bytes();
            b.len() >= 5 && (b[0] == b'T' || b[0] == b't') && b[1..5].iter().all(u8::is_ascii_digit)
        })
        .map(str::to_ascii_uppercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_map_to_named_techniques() {
        for rule in ["fake-kthread", "exec-from-tmp", "deleted-exe", "miner-pattern", "ptrace-attach", "bad-ip"] {
            let id = of_rule(rule).unwrap();
            assert!(name(id).is_some(), "{rule} → {id} has no name");
        }
        assert_eq!(name("T1036.004"), Some("Masquerade Task or Service"));
        assert_eq!(name("t1496"), Some("Resource Hijacking"));
        assert_eq!(of_rule("no-such-rule"), None);
    }

    #[test]
    fn falco_tags() {
        assert_eq!(
            from_tags(["maturity_stable", "host", "mitre_execution", "T1059.004"]).as_deref(),
            Some("T1059.004")
        );
        assert_eq!(from_tags(["TA0003", "mitre_persistence"]), None);
        assert_eq!(from_tags(["t1611"]).as_deref(), Some("T1611"));
    }
}
