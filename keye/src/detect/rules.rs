//! The built-in heuristics' knowledge: which names are shells, services,
//! package managers and debuggers, what a kernel thread's name looks like,
//! and where binaries should not run from. Pure functions, tested here;
//! the engine applies them.

/// Shells, and the wrappers that start one without being one
/// (`env`, `nohup`, `timeout`): walking up from a shell skips both.
pub const SHELLS: &[&str] =
    &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "tcsh", "csh", "yash", "busybox", "rbash"];
const WRAPPERS: &[&str] = &["env", "nohup", "timeout", "setsid", "nice", "ionice", "stdbuf", "script", "xargs"];

pub fn is_shell(comm: &str) -> bool {
    SHELLS.contains(&comm)
}

pub fn is_wrapper(comm: &str) -> bool {
    WRAPPERS.contains(&comm)
}

/// What kind of service a process name is, when it is one whose shells
/// are suspicious.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Web,
    Database,
    Viewer,
}

pub fn service(comm: &str) -> Option<Service> {
    const WEB: &[&str] = &[
        "nginx", "apache2", "httpd", "lighttpd", "caddy", "php-fpm", "php-cgi", "uwsgi", "gunicorn", "unicorn", "puma",
        "tomcat", "jetty", "traefik", "haproxy", "h2o", "openresty",
    ];
    const DB: &[&str] = &["postgres", "postmaster", "mysqld", "mariadbd", "redis-server", "mongod", "memcached"];
    const VIEWERS: &[&str] = &[
        "evince", "okular", "zathura", "atril", "xreader", "mupdf", "xpdf", "qpdfview", "soffice.bin", "oosplash",
        "libreoffice", "papers",
    ];
    // php-fpm's name carries its version: php-fpm8.2.
    let base = comm.split(':').next().unwrap_or(comm).trim();
    let starts = |list: &[&str]| list.iter().any(|s| base == *s || (s.starts_with("php") && base.starts_with(s)));
    if starts(WEB) {
        Some(Service::Web)
    } else if starts(DB) {
        Some(Service::Database)
    } else if starts(VIEWERS) {
        Some(Service::Viewer)
    } else {
        None
    }
}

// The names below are as the kernel keeps them: 15 bytes at most.

const PKG: &[&str] = &[
    "pacman",
    "apt",
    "apt-get",
    "aptitude",
    "dpkg",
    "rpm",
    "dnf",
    "dnf5",
    "yum",
    "zypper",
    "packagekitd",
    "unattended-upgr",
    "snapd",
    "pamac-daemon",
    "rpm-ostree",
    "ostree",
    "apk",
    "xbps-install",
    "emerge",
    "nix",
    "nix-daemon",
    "flatpak",
    "flatpak-system-",
    "systemd-sysext",
    "dpkg-deb",
    "dpkg-divert",
    "dpkg-query",
    "dpkg-split",
    "dpkg-trigger",
    "dpkg-statoverri",
    "dpkg-reconfigur",
    "dpkg-preconfigu",
    "dpkg-maintscrip",
    "dpkg-realpath",
    "dpkg-db-backup",
    "dpkg-fsys-usrun",
    "pacman-key",
    "pacman-conf",
    "pacman-db-upgra",
];

const TOOLS: &[&str] = &[
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "gpasswd",
    "passwd",
    "chpasswd",
    "chsh",
    "chfn",
    "vipw",
    "vigr",
    "newusers",
    "pwconv",
    "grpconv",
    "crontab",
    "visudo",
    "systemctl",
    "systemd",
    "systemd-sysuser",
    "systemd-tmpfile",
    "localectl",
    "hostnamectl",
    "accounts-daemon",
    "sshd",
    "ssh-keygen",
    "authselect",
    "pam-auth-update",
    "update-alternat",
    "ldconfig",
    "depmod",
    "udevadm",
];

const DEBUGGERS: &[&str] = &[
    "gdb",
    "lldb",
    "lldb-server",
    "strace",
    "ltrace",
    "rr",
    "perf",
    "valgrind",
    "py-spy",
    "rbspy",
    "gcore",
    "dlv",
    "bpftrace",
    "criu",
    "heaptrack",
    "memcheck-amd64-",
    "dotnet-dump",
    "dotnet-trace",
    "pstack",
    "eu-stack",
    "coredumpctl",
    "systemd-coredum",
    "gdbserver",
    "uftrace",
    "frida-server",
];

/// Every name that excuses something: the kernel says of these programs
/// where they are.
#[cfg_attr(not(keye_ebpf), allow(dead_code))]
pub fn excusing_names() -> impl Iterator<Item = &'static str> {
    [PKG, TOOLS, DEBUGGERS].into_iter().flatten().copied()
}

/// Programs that install and remove packages: their writes to system
/// paths are expected.
pub fn is_package_manager(comm: &str) -> bool {
    PKG.contains(&comm)
}

/// Tools whose job is to change accounts, cron, sudoers or units.
pub fn is_admin_tool(comm: &str) -> bool {
    TOOLS.contains(&comm)
}

/// Debuggers and profilers: attaching is their job.
pub fn is_debugger(comm: &str) -> bool {
    DEBUGGERS.contains(&comm)
}

/// Processes whose memory holds secrets or sessions.
pub fn is_sensitive(comm: &str) -> bool {
    const SENSITIVE: &[&str] = &[
        "sshd",
        "ssh-agent",
        "sudo",
        "su",
        "login",
        "gpg-agent",
        "gnome-keyring-d",
        "kwalletd5",
        "kwalletd6",
        "keepassxc",
        "1password",
        "bitwarden",
        "firefox",
        "chrome",
        "chromium",
        "Web Content",
        "systemd",
        "polkitd",
        "passwd",
    ];
    SENSITIVE.contains(&comm)
}

/// Programs that raise privileges by design.
pub fn is_elevator(comm: &str) -> bool {
    matches!(comm, "sudo" | "su" | "pkexec" | "doas" | "run0" | "sudo-rs" | "su-rs" | "newgrp" | "sg")
}

/// A name a kernel thread would have. The scanner never lists real kernel
/// threads (they carry `PF_KTHREAD`), so a listed process with one of
/// these names is pretending.
pub fn kthread_like(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "kworker/", "ksoftirqd/", "kthreadd", "migration/", "rcu_", "rcuo", "kswapd", "watchdogd", "irq/",
        "khugepaged", "kcompactd", "jbd2/", "writeback", "kblockd", "kdevtmpfs", "kauditd", "oom_reaper", "cpuhp/",
        "ksmd", "kintegrityd", "kthrotld", "scsi_eh_", "scsi_tmf_", "xfsaild", "btrfs-", "khungtaskd", "kstrp",
        "ipv6_addrconf", "mm_percpu_wq", "netns", "kswapd0", "idle_inject/",
    ];
    let inner = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(name);
    PREFIXES.iter().any(|p| inner.starts_with(p))
}

/// `[kworker/0:1]`: how ps prints a kernel thread, set as a process's own
/// argv[0].
pub fn bracketed(argv0: &str) -> bool {
    argv0.len() > 2 && argv0.starts_with('[') && argv0.ends_with(']')
}

/// World-writable temporary folders. AppImages (mounted under
/// `/tmp/.mount_*`) and `go run` builds are left out.
pub fn in_tmp(path: &str) -> bool {
    const TMP: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];
    const FINE: &[&str] = &["/tmp/.mount_", "/tmp/go-build", "/tmp/nix-build-", "/tmp/bazel", "/tmp/makeself"];
    TMP.iter().any(|t| path.starts_with(t)) && !FINE.iter().any(|f| path.starts_with(f))
}

/// Folders where only the system's packages put programs. Less than
/// [`in_system`]: /usr/local and /opt are for what an administrator adds by
/// hand, and Flatpaks run in a sandbox.
pub fn in_packages(path: &str) -> bool {
    const PACKAGES: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/nix/store/",
        "/gnu/store/",
        "/snap/",
        "/run/current-system/",
    ];
    PACKAGES.iter().any(|s| path.starts_with(s)) && !path.starts_with("/usr/local/")
}

/// Folders packages install to: a binary there that was deleted while
/// running was most likely upgraded.
pub fn in_system(path: &str) -> bool {
    const SYS: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/opt/",
        "/nix/store/",
        "/gnu/store/",
        "/snap/",
        "/var/lib/flatpak/",
        "/app/",
        "/run/current-system/",
    ];
    SYS.iter().any(|s| path.starts_with(s))
}

/// Where toolchains and game launchers keep binaries that legitimately
/// run hot for minutes: the CPU heuristic leaves them alone.
pub fn busy_by_design(path: &str) -> bool {
    const DEV: &[&str] = &[
        "/.rustup/",
        "/.cargo/",
        "/.nvm/",
        "/.pyenv/",
        "/.sdkman/",
        "/go/pkg/",
        "/node_modules/",
        "/target/debug/",
        "/target/release/",
        "/.local/share/Steam/",
        "/.steam/",
        "/.var/app/",
        "/.cache/bazel/",
        "/.gradle/",
        "/.m2/",
        "/.conda/",
        "/miniconda",
        "/anaconda",
        "/.julia/",
        "/.ghcup/",
        "/.elan/",
        "/.opam/",
    ];
    DEV.iter().any(|d| path.contains(d))
}

/// A `/memfd:` executable that container runtimes use for themselves.
pub fn memfd_expected(name: &str) -> bool {
    let n = name.trim_start_matches("/memfd:");
    n.starts_with("runc_cloned") || n.starts_with("crun") || n.starts_with("container")
}

/// Ports mining pools listen on.
pub fn mining_port(port: u16) -> bool {
    matches!(port, 3333 | 3334 | 4444 | 5555 | 7777 | 8888 | 9999 | 14433 | 14444 | 45560 | 45700 | 20535 | 20580)
}

/// Sysctls whose change weakens the system, and which direction is weaker.
pub const SYSCTLS: &[(&str, Weaker)] = &[
    ("kernel/kptr_restrict", Weaker::Lower),
    ("kernel/dmesg_restrict", Weaker::Lower),
    ("kernel/yama/ptrace_scope", Weaker::Lower),
    ("kernel/unprivileged_bpf_disabled", Weaker::Lower),
    ("kernel/perf_event_paranoid", Weaker::Lower),
    ("kernel/randomize_va_space", Weaker::Lower),
    ("kernel/kexec_load_disabled", Weaker::Lower),
    ("kernel/modules_disabled", Weaker::Lower),
    ("kernel/core_pattern", Weaker::Pipe),
    ("fs/protected_symlinks", Weaker::Lower),
    ("fs/protected_hardlinks", Weaker::Lower),
    ("fs/protected_fifos", Weaker::Lower),
    ("fs/protected_regular", Weaker::Lower),
    ("fs/suid_dumpable", Weaker::Higher),
    ("net/core/bpf_jit_harden", Weaker::Lower),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weaker {
    Lower,
    Higher,
    /// `core_pattern` piping cores to a program that is not a known
    /// crash handler.
    Pipe,
}

/// Whether going from `from` to `to` weakens the setting.
pub fn weakened(how: Weaker, from: &str, to: &str) -> bool {
    match how {
        Weaker::Pipe => {
            const HANDLERS: &[&str] = &["systemd-coredump", "apport", "abrt", "wsl-capture-crash", "kdump"];
            to.starts_with('|') && from != to && !HANDLERS.iter().any(|h| to.contains(h))
        }
        Weaker::Lower | Weaker::Higher => match (from.trim().parse::<i64>(), to.trim().parse::<i64>()) {
            (Ok(f), Ok(t)) => (how == Weaker::Lower && t < f) || (how == Weaker::Higher && t > f),
            _ => false,
        },
    }
}

/// Capability names by bit (`linux/capability.h`).
pub const CAP_NAMES: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

/// `cap_net_raw,cap_net_admin`, `full` for all of them, `none`.
pub fn caps_text(mask: u64) -> String {
    if mask == 0 {
        return "none".into();
    }
    let all = (1u64 << CAP_NAMES.len()) - 1;
    if mask & all == all {
        return "full".into();
    }
    let names: Vec<String> =
        (0..64).filter(|b| mask & (1 << b) != 0).map(|b| format!("cap_{}", CAP_NAMES.get(b).unwrap_or(&"?"))).collect();
    if names.len() > 4 { format!("{} capabilities", names.len()) } else { names.join(",") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_thread_names() {
        assert!(kthread_like("[kworker/u8:2]"));
        assert!(kthread_like("kworker/0:1H"));
        assert!(kthread_like("[ksoftirqd/3]"));
        assert!(!kthread_like("watchdog"), "the userspace watchdog daemon");
        assert!(!kthread_like("irqbalance"));
        assert!(!kthread_like("[firefox]"));
        assert!(bracketed("[kworker/u8:2]") && !bracketed("[]") && !bracketed("kworker"));
    }

    #[test]
    fn places() {
        assert!(in_tmp("/tmp/.x/kw") && in_tmp("/dev/shm/a") && in_tmp("/var/tmp/b"));
        assert!(!in_tmp("/tmp/.mount_Obsidi/obsidian") && !in_tmp("/tmp/go-build123/b001/exe/main"));
        assert!(!in_tmp("/usr/bin/tmp"));
        assert!(in_system("/usr/lib/firefox/firefox") && !in_system("/home/dev/x"));
        assert!(busy_by_design("/home/dev/.rustup/toolchains/stable/bin/rustc"));
        assert!(busy_by_design("/home/dev/src/app/target/release/app"));
        assert!(!busy_by_design("/home/dev/.local/bin/xmr"));
        assert!(memfd_expected("/memfd:runc_cloned:/proc/self/exe") && !memfd_expected("/memfd:payload"));
    }

    #[test]
    fn names() {
        assert_eq!(service("nginx"), Some(Service::Web));
        assert_eq!(service("php-fpm8.2"), Some(Service::Web));
        assert_eq!(service("postgres"), Some(Service::Database));
        assert_eq!(service("evince"), Some(Service::Viewer));
        assert_eq!(service("bash"), None);
        assert_eq!(service("phpstorm"), None);
        assert!(is_shell("dash") && !is_shell("python3"));
        assert!(is_package_manager("pacman") && is_package_manager("dpkg-deb") && !is_package_manager("vim"));
        assert!(is_debugger("gdb") && !is_debugger("nc"));
        // Longer ones would never match a process's name, nor fit the map.
        for n in excusing_names() {
            assert!(n.len() < keye_common::TASK_COMM_LEN, "{n}");
        }
        assert!(excusing_names().count() < keye_common::NAMES_MAX as usize);
        assert!(in_packages("/usr/bin/apt") && in_packages("/nix/store/x-gdb/bin/gdb"));
        for p in ["/root/apt", "/usr/local/bin/apt", "/opt/x/apt", "/home/dev/usr/bin/apt", "/usrx/apt"] {
            assert!(!in_packages(p), "{p}");
        }
    }

    #[test]
    fn sysctl_directions() {
        assert!(weakened(Weaker::Lower, "1", "0"));
        assert!(!weakened(Weaker::Lower, "0", "1"));
        assert!(weakened(Weaker::Higher, "0", "2"));
        assert!(weakened(Weaker::Pipe, "core", "|/tmp/.x/h %p"));
        assert!(!weakened(Weaker::Pipe, "core", "|/usr/lib/systemd/systemd-coredump %P %u"));
        assert!(!weakened(Weaker::Lower, "abc", "0"));
    }

    #[test]
    fn capabilities() {
        assert_eq!(caps_text(0), "none");
        assert_eq!(caps_text(1 << 13), "cap_net_raw");
        assert_eq!(caps_text((1 << 41) - 1), "full");
        assert_eq!(caps_text((1 << 12) | (1 << 13)), "cap_net_admin,cap_net_raw");
    }
}
