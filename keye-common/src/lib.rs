//! Types shared by kEye's eBPF programs and its userspace.
//!
//! Every struct here is `#[repr(C)]` and contains only plain integers and
//! byte arrays, so the kernel side can write it into a map or ring buffer
//! and the userspace side can read it back.
//!
//! Counters (bytes per process and per socket, the block-latency histogram)
//! are aggregated in hash maps that userspace reads about once a second.
//! Only *rare* events go through ring buffers: exec and exit through
//! `EVENTS`, and files, ptrace and credentials through `SEC_EVENTS`, each
//! starting with an [`EventHeader`] whose `kind` says which struct follows;
//! and the first payload bytes of each socket's traffic through `FLOWS`, as
//! a [`FlowHeader`] and the bytes. What a full ring has no room for is
//! counted in `LOST`.

#![no_std]

/// The Linux capabilities kEye's eBPF side needs. Everything that names
/// them (the /proc-only banner, the doctor screen, `keye --check`,
/// `keye --help` and `cargo xtask setcap`) is built from this list, so they
/// never disagree.
pub mod caps {
    pub struct Cap {
        /// `CAP_BPF`
        pub name: &'static str,
        /// The capability's bit in `/proc/<pid>/status` (`linux/capability.h`).
        pub bit: u32,
        /// What kEye uses it for.
        pub why: &'static str,
    }

    pub const NEEDED: [Cap; 3] = [
        Cap { name: "CAP_BPF", bit: 39, why: "load the eBPF programs and create their maps" },
        Cap { name: "CAP_PERFMON", bit: 38, why: "attach them to kernel tracepoints and functions" },
        Cap {
            name: "CAP_NET_ADMIN",
            bit: 12,
            why: "attach the cgroup socket hooks that sample connections' first bytes",
        },
    ];
}

/// Length of `task_struct.comm`, including the trailing NUL.
pub const TASK_COMM_LEN: usize = 16;

/// Bytes of the executed file name kept in an [`ExecEvent`].
pub const FILENAME_LEN: usize = 128;

/// Bytes of the argument list kept in an [`ExecEvent`], and in the
/// [`ExecLongEvent`] sent instead when they don't fit.
pub const ARGS_LEN: usize = 256;
pub const ARGS_LONG_LEN: usize = 4096;

/// Name of the ring buffer map that exec and exit events go into.
pub const EVENTS_MAP: &str = "EVENTS";

/// Size of the events ring buffer in bytes (a power of two, multiple of the
/// page size): about 2000 processes between two reads.
pub const EVENTS_RING_BYTES: u32 = 1024 * 1024;

/// The ring buffer of the file, ptrace and credential events: one of its
/// own, so that starting many processes cannot crowd them out.
pub const SEC_EVENTS_MAP: &str = "SEC_EVENTS";
pub const SEC_EVENTS_RING_BYTES: u32 = 1024 * 1024;

/// Per CPU, how many events each ring had no room for; [`lost`] says which
/// entry is whose.
pub const LOST_MAP: &str = "LOST";

/// The program names that excuse something, for which the kernel sends where
/// the program's file really is: names as in `task_struct.comm`, padded with
/// NULs. Userspace fills it.
pub const NAMES_MAP: &str = "NAMES";
pub const NAMES_MAX: u32 = 256;

/// Index of each ring's count in [`LOST_MAP`].
pub mod lost {
    pub const EVENTS: u32 = 0;
    pub const SEC_EVENTS: u32 = 1;
    pub const FLOWS: u32 = 2;
    pub const COUNT: u32 = 3;
}

/// Per-process network byte counters: `tgid → NetBytes`.
pub const NET_BYTES_MAP: &str = "NET_BYTES";
pub const NET_MAX_ENTRIES: u32 = 8192;

/// Per-socket byte counters and owner: socket cookie → [`SockStats`].
pub const SOCKS_MAP: &str = "SOCKS";
pub const SOCKS_MAX_ENTRIES: u32 = 16384;

/// Ring buffer of flow samples: a [`FlowHeader`] and up to [`SAMPLE_LEN`]
/// payload bytes each.
pub const FLOWS_MAP: &str = "FLOWS";
pub const FLOWS_RING_BYTES: u32 = 1024 * 1024;
/// Payload bytes kept from a sampled packet: a TLS ClientHello with a
/// post-quantum key share, or both SSH KEXINITs, fit.
pub const SAMPLE_LEN: usize = 2048;
/// Payload packets sampled per socket and direction. DNS is sampled always.
pub const SAMPLES_PER_DIR: u8 = 3;
/// Sockets whose samples are being counted: cookie → `[sent, received]`.
pub const SAMPLED_MAX_ENTRIES: u32 = 16384;

/// Block-latency histogram: `LatKey → count`.
pub const BIO_LAT_MAP: &str = "BIO_LAT";
/// log2 microsecond slots: slot `s` holds latencies in `[2^s, 2^(s+1))` µs,
/// slot 0 also holds 0 µs; the last slot holds everything slower.
pub const LAT_SLOTS: u32 = 24;
pub const LAT_MAX_ENTRIES: u32 = 64 * LAT_SLOTS;
/// `BIO_LAT` cells with this `dev` count, again, the requests that the
/// watched process issued (see [`WATCH_MAP`]).
pub const PROC_DEV: u32 = u32::MAX;
/// One `u32`: the process the process detail shows, or 0. Its block
/// requests are counted under [`PROC_DEV`] too.
pub const WATCH_MAP: &str = "WATCH";

/// Discriminates the events sent through the ring buffer.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Exec = 1,
    Exit = 2,
    File = 3,
    Ptrace = 4,
    Cred = 5,
    Cwd = 6,
    Exe = 7,
}

impl EventKind {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Exec),
            2 => Some(Self::Exit),
            3 => Some(Self::File),
            4 => Some(Self::Ptrace),
            5 => Some(Self::Cred),
            6 => Some(Self::Cwd),
            7 => Some(Self::Exe),
            _ => None,
        }
    }
}

/// Inodes whose writes are reported: inode number → a [`watch`] kind.
/// Userspace fills it with the persistence files and folders (cron,
/// systemd units, shell profiles, `authorized_keys`, ...) and refreshes it
/// when a file is replaced. Keyed by inode number alone: the device a
/// kernel inode reports is not always the one `stat` shows (btrfs), so
/// userspace checks the names an event carries before it believes a hit.
pub const WATCH_INODES_MAP: &str = "WATCH_INODES";
pub const WATCH_INODES_MAX: u32 = 1024;

/// Processes whose every write, and reads of secret files, are reported:
/// tgid → a [`tracked`] value. Userspace keeps the AI agent sessions'
/// processes in it; a process a tracked one starts is tracked at exec.
pub const TRACKED_MAP: &str = "TRACKED";
pub const TRACKED_MAX: u32 = 4096;

/// One entry: how many processes `TRACKED` holds, so the file hook skips
/// the lookup while there are none.
pub const TRACK_ON_MAP: &str = "TRACK_ON";

/// What a [`TRACKED_MAP`] entry is.
pub mod tracked {
    /// A process an agent started: writes and secret reads are reported.
    pub const CHILD: u8 = 1;
    /// The agent itself: its reads are reported too.
    pub const AGENT: u8 = 2;
}

/// Files the tracked processes opened: tgid → `[reads, writes]`.
pub const FILE_COUNTS_MAP: &str = "FILE_COUNTS";

/// What a [`WATCH_INODES_MAP`] entry is.
pub mod watch {
    /// A file or folder whose writes are persistence (any process).
    pub const PERSIST: u8 = 1;
    /// A secret: its reads are reported for tracked processes.
    pub const SECRET: u8 = 2;
    /// Not a watched place: a `.env` file a tracked process read.
    pub const DOTENV: u8 = 4;
}

/// What a [`FileEvent`] reports.
pub mod file_op {
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    /// Opened with `O_CREAT` and the file did not exist.
    pub const CREATE: u8 = 3;
    /// Renamed over (or into) a watched place.
    pub const RENAME: u8 = 4;
    pub const SYMLINK: u8 = 5;
}

/// Path levels a [`FileEvent`] carries, from the file up.
pub const FILE_DEPTH: usize = 8;
/// Bytes of each level's name.
pub const FILE_NAME_LEN: usize = 32;

/// A process wrote to a watched place, or a tracked process opened a file.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileEvent {
    pub header: EventHeader,
    pub uid: u32,
    /// `file.f_flags` (`O_*`) of an open; 0 otherwise.
    pub flags: u32,
    /// A [`file_op`] value.
    pub op: u8,
    /// The [`watch`] kind that matched, or 0 (a tracked process).
    pub kind: u8,
    /// Which level matched: 0 the file, 1 its folder, 2 the one above.
    pub level: u8,
    /// Levels filled in `names` and `inos`.
    pub depth: u8,
    /// Parent's tgid, or 0: whose program a process runs that was forked
    /// and never ran one itself.
    pub ppid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// Inode numbers: the file, its folder, and up.
    pub inos: [u64; FILE_DEPTH],
    /// Names of the first levels, NUL-terminated (truncated).
    pub names: [[u8; FILE_NAME_LEN]; 4],
}

/// `ptrace(PTRACE_ATTACH or PTRACE_SEIZE)` was called.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PtraceEvent {
    pub header: EventHeader,
    pub uid: u32,
    /// The traced process (tgid).
    pub target: u32,
    pub request: u64,
    pub comm: [u8; TASK_COMM_LEN],
}

/// A process's credentials changed: it became root, or gained
/// capabilities. Also sent during an exec of a setuid or file-capability
/// binary; userspace pairs it with the exec event that follows.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CredEvent {
    pub header: EventHeader,
    pub old_uid: u32,
    pub old_euid: u32,
    pub old_suid: u32,
    pub new_uid: u32,
    pub new_euid: u32,
    pub _pad: u32,
    /// Capabilities the effective set gained.
    pub caps_gained: u64,
    pub comm: [u8; TASK_COMM_LEN],
}

/// Common prefix of every ring buffer event.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EventHeader {
    /// An [`EventKind`] value.
    pub kind: u32,
    /// Thread group id (the userspace "pid").
    pub tgid: u32,
    /// `bpf_ktime_get_boot_ns()` when the event happened.
    pub ts_ns: u64,
}

/// Bytes of the program file's own name kept in an [`ExecHead`].
pub const EXE_NAME_LEN: usize = 32;

/// A process image was replaced (`execve`): an [`ExecEvent`] or, with long
/// arguments, an [`ExecLongEvent`] starts with this, and the arguments
/// follow.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecHead {
    pub header: EventHeader,
    /// Parent's tgid, or 0 if the kernel offset was not available.
    pub ppid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// NUL-terminated path passed to exec (may be truncated).
    pub filename: [u8; FILENAME_LEN],
    /// Boot-time ns when the process started, or 0 if unknown.
    pub start_ns: u64,
    /// Who owns the program's file, or `u32::MAX` if unknown. Unlike the
    /// path, nobody can make this up in a mount namespace.
    pub exe_uid: u32,
    /// How many bytes of the arguments are valid.
    pub args_len: u32,
    /// The program file's own name, whatever links led to it. For a script
    /// it is its interpreter's.
    pub exe_name: [u8; EXE_NAME_LEN],
}

/// An exec with up to `N` bytes of arguments.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecRecord<const N: usize> {
    pub head: ExecHead,
    /// The new program's argv, NUL-separated (may be truncated).
    pub args: [u8; N],
}

pub type ExecEvent = ExecRecord<ARGS_LEN>;
pub type ExecLongEvent = ExecRecord<ARGS_LONG_LEN>;

/// Levels a [`CwdEvent`] carries, and bytes of each one's name.
pub const CWD_DEPTH: usize = 12;
pub const CWD_NAME_LEN: usize = 64;

/// The folder a process is in, sent just before its [`ExecEvent`] when the
/// path in that is relative (`./x`): by the time userspace reads the
/// event, the process may be gone and its `/proc/<pid>/cwd` with it.
///
/// The names lead to the root of the folder's filesystem, not across
/// mounts: `dev` says which filesystem, and userspace knows where it is
/// mounted.
///
/// With the kind [`EventKind::Exe`], the program's file itself: its name
/// and then its folders'. Sent before the exec event of a program in a
/// world-writable folder, and of root's programs with a name in
/// [`NAMES_MAP`]. The path in the exec event may not show where they are: it
/// can lead there through a link, or through a mount only the process sees.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CwdEvent {
    pub header: EventHeader,
    /// `super_block.s_dev`: `major << 20 | minor`.
    pub dev: u32,
    /// Names filled in.
    pub depth: u8,
    /// 1 when the names reach the filesystem's root.
    pub whole: u8,
    pub _pad: u16,
    /// Folder names from the innermost up, NUL-terminated (truncated).
    pub names: [[u8; CWD_NAME_LEN]; CWD_DEPTH],
}

/// A process ended: its last thread exited.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExitEvent {
    pub header: EventHeader,
    pub ppid: u32,
    /// Raw `task_struct.exit_code`: `(status << 8) | signal`, or `u32::MAX`
    /// if the kernel offset was not available.
    pub exit_code: u32,
    /// Boot-time ns when the process started, or 0 if unknown.
    pub start_ns: u64,
    pub comm: [u8; TASK_COMM_LEN],
}

/// Bytes moved by one process since its entry was created.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetBytes {
    pub tcp_tx: u64,
    pub tcp_rx: u64,
    pub udp_tx: u64,
    pub udp_rx: u64,
}

/// Bytes moved through one socket, and who moved them last.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockStats {
    pub tx: u64,
    pub rx: u64,
    /// The process that last sent or received on it, or that connected or
    /// started listening.
    pub tgid: u32,
    /// `IPPROTO_TCP` (6) or `IPPROTO_UDP` (17).
    pub proto: u8,
    /// 1 once the TCP state went to CLOSE: userspace reads the last bytes,
    /// then deletes the entry.
    pub closed: u8,
    /// 1 when the socket was seen listening.
    pub listen: u8,
    pub _pad: u8,
    pub comm: [u8; TASK_COMM_LEN],
}

/// Direction of a flow sample, from the socket's point of view.
pub mod dir {
    pub const SENT: u8 = 0;
    pub const RECEIVED: u8 = 1;
}

/// What precedes the payload bytes of a flow sample. Addresses and ports
/// are the packet's: for a received packet the source is the peer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowHeader {
    /// The socket cookie, as in `SOCKS` and in `sock_diag`.
    pub cookie: u64,
    /// `bpf_ktime_get_boot_ns()`.
    pub ts_ns: u64,
    /// IPv4 addresses use the first 4 bytes.
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    /// Payload bytes in the packet; the record holds at most [`SAMPLE_LEN`].
    pub len: u32,
    /// The socket owner's uid.
    pub uid: u32,
    pub sport: u16,
    pub dport: u16,
    /// 4 or 6.
    pub family: u8,
    /// 6 or 17.
    pub proto: u8,
    /// A [`dir`] value.
    pub dir: u8,
    pub _pad: u8,
}

/// A whole flow sample, as the kernel side assembles it before copying
/// `size_of::<FlowHeader>() + captured` bytes into the ring.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FlowSample {
    pub h: FlowHeader,
    pub data: [u8; SAMPLE_LEN],
}

/// Index of each counter in [`NetBytes`], viewed as `[u64; 4]`.
pub mod net {
    pub const TCP_TX: usize = 0;
    pub const TCP_RX: usize = 1;
    pub const UDP_TX: usize = 2;
    pub const UDP_RX: usize = 3;
}

/// One histogram cell: a disk and a latency slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LatKey {
    /// The disk as `major << 20 | minor` (the kernel's `dev_t`), or 0 when
    /// the request's disk could not be read.
    pub dev: u32,
    pub slot: u32,
}

/// Kernel struct member offsets, resolved from BTF in userspace at load
/// time and written into the programs' globals. An offset of
/// [`offsets::UNKNOWN`] means the member was not found, and the program
/// leaves that field out.
pub mod offsets {
    pub const UNKNOWN: u32 = u32::MAX;

    /// `(global name, function, parameter)`: where a function that a
    /// program attaches to takes an argument, counted from 0. Linux 7.4
    /// put one more before `security_inode_symlink`'s.
    pub const ARGS: &[(&str, &str, &str)] = &[("ARG_SYMLINK_DENTRY", "security_inode_symlink", "dentry")];

    /// `(global name, struct, member path)`; the path goes through
    /// anonymous structs and unions on its own.
    pub const ALL: &[(&str, &str, &str)] = &[
        ("OFF_TASK_TGID", "task_struct", "tgid"),
        ("OFF_TASK_REAL_PARENT", "task_struct", "real_parent"),
        ("OFF_TASK_EXIT_CODE", "task_struct", "exit_code"),
        ("OFF_TASK_START_BOOTTIME", "task_struct", "start_boottime"),
        ("OFF_TASK_COMM", "task_struct", "comm"),
        ("OFF_TASK_LEADER", "task_struct", "group_leader"),
        ("OFF_TASK_SIGNAL", "task_struct", "signal"),
        ("OFF_SIGNAL_LIVE", "signal_struct", "live"),
        ("OFF_SIGNAL_FLAGS", "signal_struct", "flags"),
        ("OFF_TASK_MM", "task_struct", "mm"),
        ("OFF_MM_EXE_FILE", "mm_struct", "exe_file"),
        ("OFF_MM_ARG_START", "mm_struct", "arg_start"),
        ("OFF_MM_ARG_END", "mm_struct", "arg_end"),
        ("OFF_BPRM_FILENAME", "linux_binprm", "filename"),
        ("OFF_RQ_Q", "request", "q"),
        ("OFF_Q_DISK", "request_queue", "disk"),
        ("OFF_DISK_MAJOR", "gendisk", "major"),
        ("OFF_DISK_FIRST_MINOR", "gendisk", "first_minor"),
        ("OFF_FILE_DENTRY", "file", "f_path.dentry"),
        ("OFF_FILE_MODE", "file", "f_mode"),
        ("OFF_FILE_FLAGS", "file", "f_flags"),
        ("OFF_DENTRY_PARENT", "dentry", "d_parent"),
        ("OFF_DENTRY_NAME", "dentry", "d_name.name"),
        ("OFF_DENTRY_SB", "dentry", "d_sb"),
        ("OFF_SB_DEV", "super_block", "s_dev"),
        ("OFF_TASK_FS", "task_struct", "fs"),
        ("OFF_FS_PWD_DENTRY", "fs_struct", "pwd.dentry"),
        ("OFF_DENTRY_INODE", "dentry", "d_inode"),
        ("OFF_INODE_INO", "inode", "i_ino"),
        ("OFF_INODE_MODE", "inode", "i_mode"),
        ("OFF_INODE_UID", "inode", "i_uid"),
        ("OFF_TASK_REAL_CRED", "task_struct", "real_cred"),
        ("OFF_CRED_UID", "cred", "uid"),
        ("OFF_CRED_SUID", "cred", "suid"),
        ("OFF_CRED_EUID", "cred", "euid"),
        ("OFF_CRED_CAP_EFFECTIVE", "cred", "cap_effective"),
        ("OFF_CRED_USER_NS", "cred", "user_ns"),
        ("OFF_USERNS_LEVEL", "user_namespace", "level"),
        ("OFF_SOCK_FAMILY", "sock", "__sk_common.skc_family"),
        ("OFF_SOCK_TYPE", "sock", "sk_type"),
        ("OFF_SOCK_PROTOCOL", "sock", "sk_protocol"),
    ];
}

#[cfg(feature = "user")]
mod user {
    // SAFETY: all of these are #[repr(C)] and made of integers and byte
    // arrays only, so every bit pattern is a valid value.
    unsafe impl aya::Pod for super::EventHeader {}
    unsafe impl aya::Pod for super::ExecHead {}
    unsafe impl<const N: usize> aya::Pod for super::ExecRecord<N> {}
    unsafe impl aya::Pod for super::ExitEvent {}
    unsafe impl aya::Pod for super::CwdEvent {}
    unsafe impl aya::Pod for super::NetBytes {}
    unsafe impl aya::Pod for super::LatKey {}
    unsafe impl aya::Pod for super::SockStats {}
    unsafe impl aya::Pod for super::FlowHeader {}
    unsafe impl aya::Pod for super::FileEvent {}
    unsafe impl aya::Pod for super::PtraceEvent {}
    unsafe impl aya::Pod for super::CredEvent {}
}

/// The bytes before the first NUL.
pub fn cstr_bytes(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn layouts_have_no_hidden_padding() {
        assert_eq!(size_of::<EventHeader>(), 16);
        let head = 16 + 4 + 4 + TASK_COMM_LEN + FILENAME_LEN + 8 + 4 + 4 + EXE_NAME_LEN;
        assert_eq!(size_of::<ExecHead>(), head);
        assert_eq!(size_of::<ExecEvent>(), head + ARGS_LEN);
        assert_eq!(size_of::<ExecLongEvent>(), head + ARGS_LONG_LEN);
        assert_eq!(size_of::<ExitEvent>(), 16 + 4 + 4 + 8 + TASK_COMM_LEN);
        assert_eq!(size_of::<CwdEvent>(), 16 + 8 + CWD_DEPTH * CWD_NAME_LEN);
        assert_eq!(size_of::<NetBytes>(), 32);
        assert_eq!(size_of::<LatKey>(), 8);
        assert_eq!(size_of::<SockStats>(), 8 + 8 + 4 + 4 + TASK_COMM_LEN);
        assert_eq!(size_of::<FlowHeader>(), 64);
        assert_eq!(size_of::<FlowSample>(), 64 + SAMPLE_LEN);
        assert_eq!(size_of::<FileEvent>(), 16 + 16 + TASK_COMM_LEN + 8 * FILE_DEPTH + 4 * FILE_NAME_LEN);
        assert_eq!(size_of::<PtraceEvent>(), 16 + 8 + 8 + TASK_COMM_LEN);
        assert_eq!(size_of::<CredEvent>(), 16 + 24 + 8 + TASK_COMM_LEN);
    }

    #[test]
    fn cstr() {
        assert_eq!(cstr_bytes(b"sh\0\0junk"), b"sh");
        assert_eq!(cstr_bytes(b"full"), b"full");
    }
}
