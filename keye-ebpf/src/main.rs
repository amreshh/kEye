//! kEye's eBPF programs.
//!
//! - exec and exit of processes, sent through the `EVENTS` ring buffer, and
//!   the folder an exec by a relative path happened in, or the program's own
//!   when anyone can write there;
//! - TCP and UDP bytes per process, counted in `NET_BYTES`, and per socket,
//!   with the socket's owner, in `SOCKS`: from the socket layer's
//!   tracepoints, or where a kernel has none, from `tcp_sendmsg` and the
//!   other protocol functions;
//! - the first payload bytes each socket sends and receives, and every DNS
//!   question and answer, sampled by two cgroup-skb programs into `FLOWS`;
//! - block request latency per disk, counted in `BIO_LAT`;
//! - writes to persistence files (cron, systemd units, shell profiles,
//!   ...), `ptrace` attaches and privilege gains, sent through a ring of
//!   their own, `SEC_EVENTS`.
//!
//! What finds its ring full is counted in `LOST`, so that userspace can say
//! that it did not see everything.
//!
//! Kernel struct offsets are not compiled in: userspace reads them from the
//! running kernel's BTF and writes them into the `OFF_*` globals before
//! loading, so one build works across kernel versions. A member that was
//! not found is `offsets::UNKNOWN`, and the field it feeds is left out.

#![no_std]
#![no_main]
// BPF inline asm for the atomic add and `inode_symlink` below; the build already needs
// RUSTC_BOOTSTRAP for build-std.
#![feature(asm_experimental_arch)]
// aya's program macros wrap each program in a public extern fn that takes
// the kernel's raw context pointer, which this lint flags.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::arch::asm;
use core::ffi::c_void;

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::BPF_NOEXIST;
use aya_ebpf::helpers::generated::{
    bpf_get_current_comm, bpf_get_current_task, bpf_get_socket_cookie, bpf_get_socket_uid, bpf_ktime_get_boot_ns,
    bpf_ktime_get_ns, bpf_probe_read_user, bpf_skb_load_bytes,
};
use aya_ebpf::helpers::{
    bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
};
use aya_ebpf::macros::{btf_tracepoint, cgroup_skb, fentry, fexit, lsm, map};
use aya_ebpf::maps::ring_buf::RingBufEntry;
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{BtfTracePointContext, FEntryContext, FExitContext, LsmContext, SkBuffContext};
use keye_common::{
    ARGS_LEN, ARGS_LONG_LEN, CWD_DEPTH, CredEvent, CwdEvent, EVENTS_RING_BYTES, EventHeader, EventKind, ExecRecord,
    ExitEvent, FILE_DEPTH, FLOWS_RING_BYTES, FileEvent, FlowHeader, FlowSample, LAT_MAX_ENTRIES, LAT_SLOTS, LatKey,
    NAMES_MAX, NET_MAX_ENTRIES, NetBytes, PROC_DEV, PtraceEvent, SAMPLE_LEN, SAMPLED_MAX_ENTRIES, SAMPLES_PER_DIR,
    SEC_EVENTS_RING_BYTES, SOCKS_MAX_ENTRIES, SockStats, TASK_COMM_LEN, TRACKED_MAX, WATCH_INODES_MAX, dir, file_op,
    lost, net, offsets, tracked, watch,
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_RING_BYTES, 0);

#[map]
static SEC_EVENTS: RingBuf = RingBuf::with_byte_size(SEC_EVENTS_RING_BYTES, 0);

/// Events that found their ring full, by [`lost`] index.
#[map]
static LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(lost::COUNT, 0);

#[map]
static NET_BYTES: HashMap<u32, NetBytes> = HashMap::with_max_entries(NET_MAX_ENTRIES, 0);

/// Bytes and owner per socket cookie. LRU, so sockets userspace has not
/// cleaned up yet cannot fill it up.
#[map]
static SOCKS: LruHashMap<u64, SockStats> = LruHashMap::with_max_entries(SOCKS_MAX_ENTRIES, 0);

#[map]
static FLOWS: RingBuf = RingBuf::with_byte_size(FLOWS_RING_BYTES, 0);

/// Payload packets sampled so far per socket cookie: `[sent, received]`.
#[map]
static SAMPLED: LruHashMap<u64, [u8; 2]> = LruHashMap::with_max_entries(SAMPLED_MAX_ENTRIES, 0);

/// Where a sample is put together: too big for the 512-byte stack.
#[map]
static SCRATCH: PerCpuArray<FlowSample> = PerCpuArray::with_max_entries(1, 0);

/// Issue time of in-flight block requests, by request address. LRU so that
/// requests whose completion was never seen cannot fill it up.
#[map]
static BIO_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(16384, 0);

#[map]
static BIO_LAT: HashMap<LatKey, u64> = HashMap::with_max_entries(LAT_MAX_ENTRIES, 0);

/// The process the process detail shows; userspace writes it.
#[map]
static WATCH: Array<u32> = Array::with_max_entries(1, 0);

/// Inode number → a `watch` kind: the persistence files and folders, and
/// secrets. Userspace fills it.
#[map]
static WATCH_INODES: HashMap<u64, u8> = HashMap::with_max_entries(WATCH_INODES_MAX, 0);

/// The names that excuse something: where such a program is, is sent.
#[map]
static NAMES: HashMap<[u8; TASK_COMM_LEN], u8> = HashMap::with_max_entries(NAMES_MAX, 0);

/// Processes whose writes, and reads of secrets, are all reported.
#[map]
static TRACKED: HashMap<u32, u8> = HashMap::with_max_entries(TRACKED_MAX, 0);

/// Files the tracked processes opened: `[reads, writes]`.
#[map]
static FILE_COUNTS: HashMap<u32, [u64; 2]> = HashMap::with_max_entries(TRACKED_MAX, 0);

/// How many processes `TRACKED` holds: 0 skips its lookup.
#[map]
static TRACK_ON: Array<u32> = Array::with_max_entries(1, 0);

/// Set in a `BIO_START` time when the watched process issued the request.
/// Boot-relative nanoseconds never reach it.
const WATCHED_BIT: u64 = 1 << 63;

macro_rules! offset_globals {
    ($($name:ident),* $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            static $name: u32 = offsets::UNKNOWN;
        )*
    };
}

// The names must match keye_common::offsets::ALL and ARGS.
offset_globals!(
    ARG_SYMLINK_DENTRY,
    OFF_TASK_TGID,
    OFF_TASK_REAL_PARENT,
    OFF_TASK_EXIT_CODE,
    OFF_TASK_START_BOOTTIME,
    OFF_TASK_COMM,
    OFF_TASK_LEADER,
    OFF_TASK_SIGNAL,
    OFF_SIGNAL_LIVE,
    OFF_SIGNAL_FLAGS,
    OFF_TASK_MM,
    OFF_MM_EXE_FILE,
    OFF_MM_ARG_START,
    OFF_MM_ARG_END,
    OFF_BPRM_FILENAME,
    OFF_RQ_Q,
    OFF_Q_DISK,
    OFF_DISK_MAJOR,
    OFF_DISK_FIRST_MINOR,
    OFF_FILE_DENTRY,
    OFF_FILE_MODE,
    OFF_FILE_FLAGS,
    OFF_DENTRY_PARENT,
    OFF_DENTRY_NAME,
    OFF_DENTRY_SB,
    OFF_SB_DEV,
    OFF_TASK_FS,
    OFF_FS_PWD_DENTRY,
    OFF_DENTRY_INODE,
    OFF_INODE_INO,
    OFF_INODE_MODE,
    OFF_INODE_UID,
    OFF_TASK_REAL_CRED,
    OFF_CRED_UID,
    OFF_CRED_SUID,
    OFF_CRED_EUID,
    OFF_CRED_CAP_EFFECTIVE,
    OFF_CRED_USER_NS,
    OFF_USERNS_LEVEL,
    OFF_SOCK_FAMILY,
    OFF_SOCK_TYPE,
    OFF_SOCK_PROTOCOL,
);

/// `*cell += v` as one BPF atomic instruction. Rust's BPF target has no
/// compare-and-swap, so `AtomicU64::fetch_add` is not available.
#[inline(always)]
unsafe fn atomic_add(cell: *mut u64, v: u64) {
    unsafe {
        core::arch::asm!(
            "lock *(u64 *)({0} + 0) += {1}",
            in(reg) cell,
            in(reg) v,
            options(nostack, preserves_flags),
        );
    }
}

/// Counts an event that found its ring full.
#[cold]
#[inline(always)]
fn count_lost(ring: u32) {
    if let Some(n) = LOST.get_ptr_mut(ring) {
        unsafe { atomic_add(n, 1) }
    }
}

/// Room for a `T` in `EVENTS`, or one more lost.
#[inline(always)]
fn event_slot<T: 'static>() -> Option<RingBufEntry<T>> {
    let slot = EVENTS.reserve::<T>(0);
    if slot.is_none() {
        count_lost(lost::EVENTS);
    }
    slot
}

/// Room for a `T` in `SEC_EVENTS`, or one more lost.
#[inline(always)]
fn sec_slot<T: 'static>() -> Option<RingBufEntry<T>> {
    let slot = SEC_EVENTS.reserve::<T>(0);
    if slot.is_none() {
        count_lost(lost::SEC_EVENTS);
    }
    slot
}

/// Reads a global that userspace set before loading. The volatile read
/// keeps the compiler from folding in the default value.
#[inline(always)]
fn off(g: &'static u32) -> u32 {
    unsafe { core::ptr::read_volatile(g) }
}

/// Reads a `T` at `base + offset` in kernel memory.
#[inline(always)]
unsafe fn read_at<T>(base: *const u8, offset: u32) -> Option<T> {
    if base.is_null() || offset == offsets::UNKNOWN {
        return None;
    }
    unsafe { bpf_probe_read_kernel(base.add(offset as usize) as *const T).ok() }
}

#[inline(always)]
unsafe fn parent_tgid(task: *const u8) -> u32 {
    unsafe {
        match read_at::<*const u8>(task, off(&OFF_TASK_REAL_PARENT)) {
            Some(parent) => read_at::<u32>(parent, off(&OFF_TASK_TGID)).unwrap_or(0),
            None => 0,
        }
    }
}

/// Writes the current task's name straight into `dst` (an event slot),
/// with no stack copy.
#[inline(always)]
unsafe fn current_comm(dst: *mut [u8; TASK_COMM_LEN]) {
    unsafe {
        if bpf_get_current_comm(dst.cast(), TASK_COMM_LEN as u32) != 0 {
            (*dst)[0] = 0;
        }
    }
}

/// The value a new `NET_BYTES` entry starts from. A static rather than a
/// stack value, so no memset is emitted.
static NET_ZERO: NetBytes = NetBytes { tcp_tx: 0, tcp_rx: 0, udp_tx: 0, udp_rx: 0 };

// ── exec / exit ─────────────────────────────────────────────────────────

/// Sends the names from `dentry` up to the root of its filesystem, as a
/// `CwdEvent` of this kind.
#[inline(always)]
unsafe fn send_path(kind: EventKind, dentry: *const u8) {
    unsafe {
        let Some(sb) = read_at::<*const u8>(dentry, off(&OFF_DENTRY_SB)) else { return };
        let Some(dev) = read_at::<u32>(sb, off(&OFF_SB_DEV)) else { return };
        let Some(mut entry) = event_slot::<CwdEvent>() else { return };
        let ev = entry.as_mut_ptr();
        (*ev).header = EventHeader { kind: kind as u32, tgid: current_tgid(), ts_ns: bpf_ktime_get_boot_ns() };
        (*ev).dev = dev;
        (*ev)._pad = 0;
        let mut d = dentry;
        let mut depth = 0u8;
        let mut whole = 0u8;
        for i in 0..CWD_DEPTH {
            let p = dentry_parent(d);
            if p.is_null() {
                break;
            }
            // The root is its own parent, and has no name of use.
            if p == d {
                whole = 1;
                break;
            }
            let name = &raw mut (*ev).names[i];
            core::ptr::write_volatile(&raw mut (*name)[0], 0);
            if let Some(s) = read_at::<*const u8>(d, off(&OFF_DENTRY_NAME)) {
                let _ = bpf_probe_read_kernel_str_bytes(s, &mut *name);
            }
            depth = i as u8 + 1;
            d = p;
        }
        (*ev).depth = depth;
        (*ev).whole = whole;
        entry.submit(0);
    }
}

/// The folder `task` is in.
#[inline(always)]
unsafe fn cwd_dentry(task: *const u8) -> Option<*const u8> {
    unsafe {
        let fs = read_at::<*const u8>(task, off(&OFF_TASK_FS))?;
        read_at::<*const u8>(fs, off(&OFF_FS_PWD_DENTRY))
    }
}

/// Set in a folder's mode when anyone may write in it: /tmp, /var/tmp,
/// /dev/shm.
const S_IWOTH: u16 = 0o002;

/// Whether a folder above `dentry`, on its filesystem, is one that anyone
/// may write in.
#[inline(always)]
unsafe fn under_shared_folder(dentry: *const u8) -> bool {
    unsafe {
        let mut d = dentry;
        for _ in 0..CWD_DEPTH {
            let p = dentry_parent(d);
            if p.is_null() || p == d {
                return false;
            }
            let Some(inode) = read_at::<*const u8>(p, off(&OFF_DENTRY_INODE)) else { return false };
            let Some(mode) = read_at::<u16>(inode, off(&OFF_INODE_MODE)) else { return false };
            if mode & S_IWOTH != 0 {
                return true;
            }
            d = p;
        }
        false
    }
}

/// Whether the current process goes by a name in `NAMES` and root owns the
/// program: its place then says whether it is the system's. An exec has set
/// the name to the last part of the path it was given.
#[inline(always)]
unsafe fn has_trusted_name(exe: *const u8) -> bool {
    unsafe {
        let Some(inode) = read_at::<*const u8>(exe, off(&OFF_DENTRY_INODE)) else { return false };
        if read_at::<u32>(inode, off(&OFF_INODE_UID)) != Some(0) {
            return false;
        }
        // Not zeroed first, which would emit a memset: the helper writes all
        // of it, NULs after the name.
        let mut comm = core::mem::MaybeUninit::<[u8; TASK_COMM_LEN]>::uninit();
        current_comm(comm.as_mut_ptr());
        NAMES.get(comm.assume_init_ref()).is_some()
    }
}

/// Sends the exec event of the current process, with room for `N` bytes of
/// its arguments, which are the `args_len` bytes at `args`. False: the ring
/// is full.
#[inline(always)]
unsafe fn send_exec<const N: usize>(
    task: *const u8,
    bprm: *const u8,
    exe: *const u8,
    ppid: u32,
    args: u64,
    args_len: u64,
) -> bool {
    unsafe {
        let Some(mut entry) = EVENTS.reserve::<ExecRecord<N>>(0) else { return false };
        let ev = entry.as_mut_ptr();
        let head = &raw mut (*ev).head;
        (*head).header =
            EventHeader { kind: EventKind::Exec as u32, tgid: current_tgid(), ts_ns: bpf_ktime_get_boot_ns() };
        (*head).uid = bpf_get_current_uid_gid() as u32;
        (*head).ppid = ppid;
        current_comm(&raw mut (*head).comm);
        (*head).filename[0] = 0;
        if let Some(name) = read_at::<*const u8>(bprm, off(&OFF_BPRM_FILENAME)) {
            let _ = bpf_probe_read_kernel_str_bytes(name, &mut (*head).filename);
        }
        (*head).start_ns = read_at::<u64>(task, off(&OFF_TASK_START_BOOTTIME)).unwrap_or(0);
        (*head).exe_uid = u32::MAX;
        (*head).exe_name[0] = 0;
        if !exe.is_null() {
            if let Some(inode) = read_at::<*const u8>(exe, off(&OFF_DENTRY_INODE)) {
                (*head).exe_uid = read_at::<u32>(inode, off(&OFF_INODE_UID)).unwrap_or(u32::MAX);
            }
            if let Some(name) = read_at::<*const u8>(exe, off(&OFF_DENTRY_NAME)) {
                let _ = bpf_probe_read_kernel_str_bytes(name, &mut (*head).exe_name);
            }
        }
        (*head).args_len = 0;
        if args_len > 0 {
            let mut len = args_len;
            if len > N as u64 {
                len = N as u64;
            }
            if bpf_probe_read_user((*ev).args.as_mut_ptr().cast(), len as u32, args as *const _) == 0 {
                (*head).args_len = len as u32;
            }
        }
        entry.submit(0);
        true
    }
}

/// `sched_process_exec(struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)`
#[btf_tracepoint(function = "sched_process_exec")]
pub fn sched_process_exec(ctx: BtfTracePointContext) -> i32 {
    let task: *const u8 = ctx.arg(0);
    let bprm: *const u8 = ctx.arg(2);
    unsafe {
        let ppid = parent_tgid(task);
        // What a tracked process starts is tracked from its first open,
        // whether or not the ring has room for the event.
        let tgid = current_tgid();
        if tracked_kind(ppid) != 0 && tracked_kind(tgid) == 0 {
            let _ = TRACKED.insert(&tgid, &tracked::CHILD, 0);
        }
        let mm = read_at::<*const u8>(task, off(&OFF_TASK_MM)).unwrap_or(core::ptr::null());
        // The file that runs, whatever path or link led to it.
        let exe = read_at::<*const u8>(mm, off(&OFF_MM_EXE_FILE))
            .and_then(|f| read_at::<*const u8>(f, off(&OFF_FILE_DENTRY)))
            .unwrap_or(core::ptr::null());
        // The paths first, so that userspace has them when it reads the exec.
        if !exe.is_null() && (under_shared_folder(exe) || has_trusted_name(exe)) {
            send_path(EventKind::Exe, exe);
        }
        if let Some(name) = read_at::<*const u8>(bprm, off(&OFF_BPRM_FILENAME))
            && let Some(first) = read_at::<u8>(name, 0)
            && first != b'/'
            && let Some(cwd) = cwd_dentry(task)
        {
            send_path(EventKind::Cwd, cwd);
        }
        // argv sits between mm->arg_start and mm->arg_end of the new image.
        let args = read_at::<u64>(mm, off(&OFF_MM_ARG_START)).unwrap_or(0);
        let end = read_at::<u64>(mm, off(&OFF_MM_ARG_END)).unwrap_or(0);
        let len = end.saturating_sub(args);
        // The longer record where it is needed and there is room for it.
        if len > ARGS_LEN as u64 && send_exec::<ARGS_LONG_LEN>(task, bprm, exe, ppid, args, len) {
            return 0;
        }
        if !send_exec::<ARGS_LEN>(task, bprm, exe, ppid, args, len) {
            count_lost(lost::EVENTS);
        }
    }
    0
}

/// In `signal_struct.flags` once the process as a whole is ending.
const SIGNAL_GROUP_EXIT: u32 = 0x4;

/// `sched_process_exit(struct task_struct *p, ...)`, once per exiting
/// thread; the last one's is the process's end. The main thread's need not
/// be: the others can run on without it.
#[btf_tracepoint(function = "sched_process_exit")]
pub fn sched_process_exit(ctx: BtfTracePointContext) -> i32 {
    let task: *const u8 = ctx.arg(0);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    unsafe {
        let signal = read_at::<*const u8>(task, off(&OFF_TASK_SIGNAL)).unwrap_or(core::ptr::null());
        // The threads that have not begun to exit; the kernel took this one
        // off before the tracepoint. Two that end at once can both see 0:
        // userspace drops the second event.
        match read_at::<i32>(signal, off(&OFF_SIGNAL_LIVE)) {
            Some(0) => {}
            Some(_) => return 0,
            None if pid_tgid as u32 != tgid => return 0,
            None => {}
        }
        let leader = match read_at::<*const u8>(task, off(&OFF_TASK_LEADER)) {
            Some(l) if !l.is_null() => l,
            _ => task,
        };
        // Its status is the one every thread exits with, or where each
        // ended by itself (before Linux 5.18), the main thread's.
        let whole = read_at::<u32>(signal, off(&OFF_SIGNAL_FLAGS)).unwrap_or(SIGNAL_GROUP_EXIT) & SIGNAL_GROUP_EXIT;
        let status = if whole != 0 { task } else { leader };
        let Some(mut entry) = event_slot::<ExitEvent>() else { return 0 };
        let ev = entry.as_mut_ptr();
        (*ev).header = EventHeader { kind: EventKind::Exit as u32, tgid, ts_ns: bpf_ktime_get_boot_ns() };
        (*ev).ppid = parent_tgid(leader);
        (*ev).exit_code = read_at::<u32>(status, off(&OFF_TASK_EXIT_CODE)).unwrap_or(u32::MAX);
        (*ev).start_ns = read_at::<u64>(leader, off(&OFF_TASK_START_BOOTTIME)).unwrap_or(0);
        // The process's name, not that of the thread that ended last.
        (*ev).comm[0] = 0;
        let comm = off(&OFF_TASK_COMM);
        if comm != offsets::UNKNOWN {
            let _ = bpf_probe_read_kernel_str_bytes(leader.add(comm as usize), &mut (*ev).comm);
        } else {
            current_comm(&raw mut (*ev).comm);
        }
        entry.submit(0);
    }
    0
}

// ── files: persistence writes, and what tracked processes open ─────────

const FMODE_WRITE: u32 = 0x2;
/// Set by the open that created the file (`FMODE_CREATED`).
const FMODE_CREATED: u32 = 0x10_0000;
const S_IFMT: u16 = 0o170_000;
const S_IFREG: u16 = 0o100_000;

/// The file counter a new `FILE_COUNTS` entry starts from.
static COUNTS_ZERO: [u64; 2] = [0, 0];

#[inline(always)]
unsafe fn dentry_ino(d: *const u8) -> u64 {
    unsafe {
        match read_at::<*const u8>(d, off(&OFF_DENTRY_INODE)) {
            Some(inode) => read_at::<u64>(inode, off(&OFF_INODE_INO)).unwrap_or(0),
            None => 0,
        }
    }
}

/// The folder a dentry is in; the root is its own parent.
#[inline(always)]
unsafe fn dentry_parent(d: *const u8) -> *const u8 {
    unsafe { read_at::<*const u8>(d, off(&OFF_DENTRY_PARENT)).unwrap_or(core::ptr::null()) }
}

#[inline(always)]
fn watch_kind(ino: u64) -> u8 {
    if ino == 0 {
        return 0;
    }
    unsafe { WATCH_INODES.get(&ino).copied().unwrap_or(0) }
}

/// The watch kind of the dentry, its folder or the one above, and the
/// level that matched.
#[inline(always)]
unsafe fn watched_levels(d: *const u8, own: u64) -> (u8, u8) {
    unsafe {
        let k = watch_kind(own);
        if k != 0 {
            return (k, 0);
        }
        let p1 = dentry_parent(d);
        if p1.is_null() || p1 == d {
            return (0, 0);
        }
        let k = watch_kind(dentry_ino(p1));
        if k != 0 {
            return (k, 1);
        }
        let p2 = dentry_parent(p1);
        if p2.is_null() || p2 == p1 {
            return (0, 0);
        }
        (watch_kind(dentry_ino(p2)), 2)
    }
}

/// The [`tracked`] value of a process, or 0. One array read while nothing
/// is tracked.
#[inline(always)]
fn tracked_kind(tgid: u32) -> u8 {
    match TRACK_ON.get(0) {
        Some(&n) if n != 0 => unsafe { TRACKED.get(&tgid).copied().unwrap_or(0) },
        _ => 0,
    }
}

#[inline(always)]
fn is_tracked(tgid: u32) -> bool {
    tracked_kind(tgid) != 0
}

/// Whether the dentry's name is `.env` or `.env.<something>`.
#[inline(always)]
unsafe fn is_dotenv(dentry: *const u8) -> bool {
    unsafe {
        let Some(name) = read_at::<*const u8>(dentry, off(&OFF_DENTRY_NAME)) else { return false };
        let Some(v) = read_at::<u64>(name, 0) else { return false };
        // ".env" little-endian, then the end or a dot.
        let next = (v >> 32) as u8;
        v & 0xffff_ffff == 0x766e_652e && (next == 0 || next == b'.')
    }
}

/// Counts an open by a tracked process: `field` 0 reads, 1 writes.
#[inline(always)]
fn count_file(tgid: u32, field: usize) {
    let ptr = match FILE_COUNTS.get_ptr_mut(&tgid) {
        Some(p) => p,
        None => {
            let _ = FILE_COUNTS.insert(&tgid, &COUNTS_ZERO, BPF_NOEXIST as u64);
            match FILE_COUNTS.get_ptr_mut(&tgid) {
                Some(p) => p,
                None => return,
            }
        }
    };
    unsafe { atomic_add((ptr as *mut u64).add(field), 1) }
}

/// Sends a `FileEvent` for `dentry`: the inode numbers of it and its
/// folders, and the names of the first four levels.
#[inline(always)]
unsafe fn send_file(dentry: *const u8, op: u8, kind: u8, level: u8, flags: u32) {
    let Some(mut entry) = sec_slot::<FileEvent>() else { return };
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).header =
            EventHeader { kind: EventKind::File as u32, tgid: current_tgid(), ts_ns: bpf_ktime_get_boot_ns() };
        (*ev).uid = bpf_get_current_uid_gid() as u32;
        (*ev).flags = flags;
        (*ev).op = op;
        (*ev).kind = kind;
        (*ev).level = level;
        (*ev).ppid = parent_tgid(bpf_get_current_task() as *const u8);
        current_comm(&raw mut (*ev).comm);
        let mut d = dentry;
        let mut depth = 0u8;
        for i in 0..FILE_DEPTH {
            if d.is_null() {
                break;
            }
            core::ptr::write_volatile(&raw mut (*ev).inos[i], dentry_ino(d));
            if i < 4 {
                let name = &raw mut (*ev).names[i];
                core::ptr::write_volatile(&raw mut (*name)[0], 0);
                if let Some(s) = read_at::<*const u8>(d, off(&OFF_DENTRY_NAME)) {
                    let _ = bpf_probe_read_kernel_str_bytes(s, &mut *name);
                }
            }
            depth = i as u8 + 1;
            let p = dentry_parent(d);
            d = if p == d { core::ptr::null() } else { p };
        }
        (*ev).depth = depth;
    }
    entry.submit(0);
}

/// The BPF LSM's `file_open` hook, where the kernel runs the BPF LSM: the
/// LSM calls it from wherever `security_file_open` was inlined, as Clang
/// LTO kernels do into `vfs_open`. It always returns 0: kEye watches
/// opens, it never refuses one.
#[lsm(hook = "file_open")]
pub fn lsm_file_open(ctx: LsmContext) -> i32 {
    on_file_open(ctx.arg(0));
    0
}

/// `security_file_open(struct file *file)`, where the BPF LSM does not
/// run. It sees nothing on kernels that inline it into its caller.
#[fentry(function = "security_file_open")]
pub fn file_open(ctx: FEntryContext) -> i32 {
    on_file_open(ctx.arg(0));
    0
}

/// Every open. Cheap for the common case: a read by a process nobody
/// tracks returns after one map lookup and one read.
#[inline(always)]
fn on_file_open(file: *const u8) {
    let tgid = current_tgid();
    let track = tracked_kind(tgid);
    let tracked = track != 0;
    unsafe {
        let Some(mode) = read_at::<u32>(file, off(&OFF_FILE_MODE)) else { return };
        let write = mode & FMODE_WRITE != 0;
        if !write && !tracked {
            return;
        }
        let Some(dentry) = read_at::<*const u8>(file, off(&OFF_FILE_DENTRY)) else { return };
        let Some(inode) = read_at::<*const u8>(dentry, off(&OFF_DENTRY_INODE)) else { return };
        // Regular files: not /dev/null, pipes or sockets.
        let Some(imode) = read_at::<u16>(inode, off(&OFF_INODE_MODE)) else { return };
        if imode & S_IFMT != S_IFREG {
            return;
        }
        if tracked {
            count_file(tgid, if write { 1 } else { 0 });
        }
        let ino = read_at::<u64>(inode, off(&OFF_INODE_INO)).unwrap_or(0);
        let (mut kind, level) = watched_levels(dentry, ino);
        // A kind is a bitmask: ~/.ssh is both.
        let persist = kind & watch::PERSIST != 0;
        let secret = kind & watch::SECRET != 0;
        if tracked && !write && !secret && is_dotenv(dentry) {
            kind |= watch::DOTENV;
        }
        let report = (persist && write)
            || (secret && tracked)
            || (tracked && write)
            || kind & watch::DOTENV != 0
            || track == tracked::AGENT;
        if !report {
            return;
        }
        let op = if mode & FMODE_CREATED != 0 {
            file_op::CREATE
        } else if write {
            file_op::WRITE
        } else {
            file_op::READ
        };
        let flags = read_at::<u32>(file, off(&OFF_FILE_FLAGS)).unwrap_or(0);
        send_file(dentry, op, kind, level, flags);
    }
}

/// `security_inode_rename(old_dir, old_dentry, new_dir, new_dentry, flags)`:
/// a file renamed over a watched one, or into a watched folder, as editors
/// and `useradd` save.
#[fentry(function = "security_inode_rename")]
pub fn inode_rename(ctx: FEntryContext) -> i32 {
    let new_dentry: *const u8 = ctx.arg(3);
    unsafe {
        let (kind, level) = watched_levels(new_dentry, dentry_ino(new_dentry));
        if kind & watch::PERSIST != 0 || is_tracked(current_tgid()) {
            send_file(new_dentry, file_op::RENAME, kind, level, 0);
        }
    }
    0
}

/// `security_inode_symlink(dir, dentry, old_name)`, and since Linux 7.4
/// `(idmap, dir, dentry, old_name)`: `systemctl enable` links units into a
/// `.wants` folder.
#[fentry(function = "security_inode_symlink")]
pub fn inode_symlink(ctx: FEntryContext) -> i32 {
    // A read for each place, in assembly: the compiler would make it one read
    // at a computed place, which the verifier refuses.
    let args = ctx.as_ptr();
    let dentry: *const u8;
    unsafe {
        if off(&ARG_SYMLINK_DENTRY) == 2 {
            asm!("{to} = *(u64 *)({args} + 16)", args = in(reg) args, to = out(reg) dentry);
        } else {
            asm!("{to} = *(u64 *)({args} + 8)", args = in(reg) args, to = out(reg) dentry);
        }
    }
    unsafe {
        // A new name has no inode yet: start from its folder.
        let (kind, level) = watched_levels(dentry, 0);
        if kind & watch::PERSIST != 0 || is_tracked(current_tgid()) {
            send_file(dentry, file_op::SYMLINK, kind, level, 0);
        }
    }
    0
}

// ── ptrace and credentials ──────────────────────────────────────────────

/// `ptrace_attach(struct task_struct *task, long request, ...)`: only
/// `PTRACE_ATTACH` and `PTRACE_SEIZE` get here.
#[fentry(function = "ptrace_attach")]
pub fn ptrace_attach(ctx: FEntryContext) -> i32 {
    let task: *const u8 = ctx.arg(0);
    let request: u64 = ctx.arg(1);
    let Some(mut entry) = sec_slot::<PtraceEvent>() else { return 0 };
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).header =
            EventHeader { kind: EventKind::Ptrace as u32, tgid: current_tgid(), ts_ns: bpf_ktime_get_boot_ns() };
        (*ev).uid = bpf_get_current_uid_gid() as u32;
        (*ev).target = read_at::<u32>(task, off(&OFF_TASK_TGID)).unwrap_or(0);
        (*ev).request = request;
        current_comm(&raw mut (*ev).comm);
    }
    entry.submit(0);
    0
}

/// `commit_creds(struct cred *new)`: reports a process becoming root, or
/// gaining capabilities in the initial user namespace. Capabilities in a
/// sandbox's own user namespace (Flatpak, browsers) are not privileges.
#[fentry(function = "commit_creds")]
pub fn commit_creds(ctx: FEntryContext) -> i32 {
    let new: *const u8 = ctx.arg(0);
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        let Some(old) = read_at::<*const u8>(task, off(&OFF_TASK_REAL_CRED)) else { return 0 };
        let Some(new_euid) = read_at::<u32>(new, off(&OFF_CRED_EUID)) else { return 0 };
        let Some(old_euid) = read_at::<u32>(old, off(&OFF_CRED_EUID)) else { return 0 };
        let to_root = new_euid == 0 && old_euid != 0;
        let mut gained = 0u64;
        if !to_root {
            if new_euid == 0 {
                return 0;
            }
            let new_caps = read_at::<u64>(new, off(&OFF_CRED_CAP_EFFECTIVE)).unwrap_or(0);
            let old_caps = read_at::<u64>(old, off(&OFF_CRED_CAP_EFFECTIVE)).unwrap_or(0);
            gained = new_caps & !old_caps;
            if gained == 0 {
                return 0;
            }
            // Only the initial user namespace (level 0) grants real ones.
            let Some(ns) = read_at::<*const u8>(new, off(&OFF_CRED_USER_NS)) else { return 0 };
            if read_at::<u32>(ns, off(&OFF_USERNS_LEVEL)).unwrap_or(1) != 0 {
                return 0;
            }
        }
        let Some(mut entry) = sec_slot::<CredEvent>() else { return 0 };
        let ev = entry.as_mut_ptr();
        (*ev).header =
            EventHeader { kind: EventKind::Cred as u32, tgid: current_tgid(), ts_ns: bpf_ktime_get_boot_ns() };
        (*ev).old_uid = read_at::<u32>(old, off(&OFF_CRED_UID)).unwrap_or(u32::MAX);
        (*ev).old_euid = old_euid;
        (*ev).old_suid = read_at::<u32>(old, off(&OFF_CRED_SUID)).unwrap_or(u32::MAX);
        (*ev).new_uid = read_at::<u32>(new, off(&OFF_CRED_UID)).unwrap_or(u32::MAX);
        (*ev).new_euid = new_euid;
        (*ev)._pad = 0;
        (*ev).caps_gained = gained;
        current_comm(&raw mut (*ev).comm);
        entry.submit(0);
    }
    0
}

// ── TCP / UDP bytes per process ─────────────────────────────────────────

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[inline(always)]
fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

/// Counts `bytes` for the current process, and for the socket `sk` (a
/// `struct sock *` argument of the hooked function).
#[inline(always)]
fn count_net(sk: *mut c_void, bytes: i64, field: usize, proto: u8) {
    if bytes <= 0 {
        return;
    }
    let tgid = current_tgid();
    if tgid == 0 {
        return;
    }
    let ptr = match NET_BYTES.get_ptr_mut(&tgid) {
        Some(p) => p,
        None => {
            let _ = NET_BYTES.insert(&tgid, &NET_ZERO, BPF_NOEXIST as u64);
            match NET_BYTES.get_ptr_mut(&tgid) {
                Some(p) => p,
                None => return,
            }
        }
    };
    unsafe { atomic_add((ptr as *mut u64).add(field), bytes as u64) }
    let rx = field == net::TCP_RX || field == net::UDP_RX;
    count_sock(sk, bytes as u64, rx, tgid, proto);
}

/// What a new `SOCKS` entry starts from; its fields are then set in the
/// map. A static rather than a stack value, so no memset is emitted.
static SOCK_ZERO: SockStats =
    SockStats { tx: 0, rx: 0, tgid: 0, proto: 0, closed: 0, listen: 0, _pad: 0, comm: [0; TASK_COMM_LEN] };

/// The socket's `SOCKS` entry, created if needed.
#[inline(always)]
fn sock_entry(cookie: u64) -> Option<*mut SockStats> {
    if let Some(p) = SOCKS.get_ptr_mut(&cookie) {
        return Some(p);
    }
    // Fails when another CPU created it first, which is as good.
    let _ = SOCKS.insert(&cookie, &SOCK_ZERO, BPF_NOEXIST as u64);
    SOCKS.get_ptr_mut(&cookie)
}

/// Adds `bytes` to the socket's counters and makes `tgid` its owner.
#[inline(always)]
fn count_sock(sk: *mut c_void, bytes: u64, rx: bool, tgid: u32, proto: u8) {
    if sk.is_null() {
        return;
    }
    let cookie = unsafe { bpf_get_socket_cookie(sk) };
    if cookie == 0 {
        return;
    }
    let Some(p) = sock_entry(cookie) else { return };
    unsafe {
        if rx {
            atomic_add(&raw mut (*p).rx, bytes);
        } else {
            atomic_add(&raw mut (*p).tx, bytes);
        }
        // New, or handed to another process (fd passing, fork): it belongs
        // to whoever uses it now.
        if (*p).tgid != tgid {
            (*p).tgid = tgid;
            (*p).proto = proto;
            current_comm(&raw mut (*p).comm);
        }
    }
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const MSG_PEEK: i32 = 2;

/// `sock_send_length(struct sock *sk, int ret, int flags)`: what a
/// sendmsg on any socket returned, so failed and partial sends count what
/// was taken. A tracepoint (Linux 6.3) fires where the kernel's compiler
/// inlined `tcp_sendmsg` into its caller, as Clang LTO kernels do, and the
/// fexit hooks below see nothing; userspace attaches those only where
/// this one is missing.
#[btf_tracepoint(function = "sock_send_length")]
pub fn sock_send_length(ctx: BtfTracePointContext) -> i32 {
    sock_length(ctx.arg(0), ctx.arg(1), false);
    0
}

/// `sock_recv_length(struct sock *sk, int ret, int flags)`. A peek leaves
/// the bytes to be read again, so it does not count.
#[btf_tracepoint(function = "sock_recv_length")]
pub fn sock_recv_length(ctx: BtfTracePointContext) -> i32 {
    let flags: i32 = ctx.arg(2);
    if flags & MSG_PEEK == 0 {
        sock_length(ctx.arg(0), ctx.arg(1), true);
    }
    0
}

/// Counts `ret` bytes on a TCP or UDP socket over IPv4 or IPv6. Every
/// other socket (Unix, netlink, raw) returns after reading its family.
#[inline(always)]
fn sock_length(sk: *mut c_void, ret: i32, rx: bool) {
    if ret <= 0 {
        return;
    }
    let s = sk as *const u8;
    unsafe {
        let Some(family) = read_at::<u16>(s, off(&OFF_SOCK_FAMILY)) else { return };
        if family != AF_INET && family != AF_INET6 {
            return;
        }
        let Some(ty) = read_at::<u16>(s, off(&OFF_SOCK_TYPE)) else { return };
        let Some(proto) = read_at::<u16>(s, off(&OFF_SOCK_PROTOCOL)) else { return };
        if ty == SOCK_STREAM && proto == IPPROTO_TCP as u16 {
            count_net(sk, ret as i64, if rx { net::TCP_RX } else { net::TCP_TX }, IPPROTO_TCP);
        } else if ty == SOCK_DGRAM && proto == IPPROTO_UDP as u16 {
            count_net(sk, ret as i64, if rx { net::UDP_RX } else { net::UDP_TX }, IPPROTO_UDP);
        }
    }
}

/// Bytes queued by `sendmsg`: its return value, so failed and partial sends
/// count what was actually taken. This and the five below count where the
/// kernel has no `sock_send_length` and `sock_recv_length` tracepoints.
#[fexit(function = "tcp_sendmsg")]
pub fn tcp_sendmsg(ctx: FExitContext) -> i32 {
    if let Ok(ret) = ctx.ret::<i32>() {
        count_net(ctx.arg(0), ret as i64, net::TCP_TX, IPPROTO_TCP);
    }
    0
}

/// `tcp_cleanup_rbuf(struct sock *sk, int copied)`: called after data was
/// copied to the reader.
#[fentry(function = "tcp_cleanup_rbuf")]
pub fn tcp_cleanup_rbuf(ctx: FEntryContext) -> i32 {
    let copied: i32 = ctx.arg(1);
    count_net(ctx.arg(0), copied as i64, net::TCP_RX, IPPROTO_TCP);
    0
}

#[fexit(function = "udp_sendmsg")]
pub fn udp_sendmsg(ctx: FExitContext) -> i32 {
    if let Ok(ret) = ctx.ret::<i32>() {
        count_net(ctx.arg(0), ret as i64, net::UDP_TX, IPPROTO_UDP);
    }
    0
}

#[fexit(function = "udp_recvmsg")]
pub fn udp_recvmsg(ctx: FExitContext) -> i32 {
    if let Ok(ret) = ctx.ret::<i32>() {
        count_net(ctx.arg(0), ret as i64, net::UDP_RX, IPPROTO_UDP);
    }
    0
}

#[fexit(function = "udpv6_sendmsg")]
pub fn udpv6_sendmsg(ctx: FExitContext) -> i32 {
    if let Ok(ret) = ctx.ret::<i32>() {
        count_net(ctx.arg(0), ret as i64, net::UDP_TX, IPPROTO_UDP);
    }
    0
}

#[fexit(function = "udpv6_recvmsg")]
pub fn udpv6_recvmsg(ctx: FExitContext) -> i32 {
    if let Ok(ret) = ctx.ret::<i32>() {
        count_net(ctx.arg(0), ret as i64, net::UDP_RX, IPPROTO_UDP);
    }
    0
}

// ── TCP states: who connects and listens, and closes ────────────────────

const TCP_SYN_SENT: i32 = 2;
const TCP_CLOSE: i32 = 7;
const TCP_LISTEN: i32 = 10;

/// `inet_sock_set_state(const struct sock *sk, int oldstate, int newstate)`.
/// connect() and listen() run in the process that owns the socket, so the
/// owner is known before the first byte; a socket that closes is marked so
/// that userspace reads its last bytes and deletes it.
#[btf_tracepoint(function = "inet_sock_set_state")]
pub fn inet_sock_set_state(ctx: BtfTracePointContext) -> i32 {
    let sk: *mut c_void = ctx.arg(0);
    let new: i32 = ctx.arg(2);
    if sk.is_null() {
        return 0;
    }
    if new == TCP_CLOSE {
        let cookie = unsafe { bpf_get_socket_cookie(sk) };
        if let Some(p) = SOCKS.get_ptr_mut(&cookie) {
            unsafe { (*p).closed = 1 };
        }
        return 0;
    }
    if new != TCP_SYN_SENT && new != TCP_LISTEN {
        return 0;
    }
    let tgid = current_tgid();
    if tgid == 0 {
        return 0;
    }
    let cookie = unsafe { bpf_get_socket_cookie(sk) };
    let Some(p) = sock_entry(cookie) else { return 0 };
    unsafe {
        (*p).tgid = tgid;
        (*p).proto = IPPROTO_TCP;
        (*p).listen = (new == TCP_LISTEN) as u8;
        current_comm(&raw mut (*p).comm);
    }
    0
}

// ── flow samples ────────────────────────────────────────────────────────

/// Sent packets of every socket in the cgroup tree (attached to the root).
#[cgroup_skb(egress)]
pub fn flow_egress(ctx: SkBuffContext) -> i32 {
    let _ = sample(&ctx, dir::SENT);
    // Always let the packet through: kEye only watches.
    1
}

/// Received packets, after the kernel found their socket.
#[cgroup_skb(ingress)]
pub fn flow_ingress(ctx: SkBuffContext) -> i32 {
    let _ = sample(&ctx, dir::RECEIVED);
    1
}

const _: () = assert!(SAMPLE_LEN == 2048, "capture_len masks with 2047");

/// `min(n, SAMPLE_LEN)` for `n ≥ 1`, in a form the verifier can bound.
/// The mask is in asm, where LLVM cannot remove it, so the result is
/// provably within 1 ..= SAMPLE_LEN whatever the compiler does with the
/// comparisons before it.
#[inline(always)]
fn capture_len(n: u32) -> usize {
    let n = if n > SAMPLE_LEN as u32 { SAMPLE_LEN as u32 } else { n };
    let mut m = (n as u64).wrapping_sub(1);
    unsafe { core::arch::asm!("{0} &= 2047", inout(reg) m, options(pure, nomem, nostack)) };
    m as usize + 1
}

/// Whether this is one of the first `SAMPLES_PER_DIR` payload packets the
/// socket sent (or received); counts it if so.
#[inline(always)]
fn first_packets(cookie: u64, sent: bool) -> bool {
    match SAMPLED.get_ptr_mut(&cookie) {
        Some(p) => unsafe {
            let n = if sent { &raw mut (*p)[0] } else { &raw mut (*p)[1] };
            if *n >= SAMPLES_PER_DIR {
                return false;
            }
            *n += 1;
            true
        },
        None => {
            let v: [u8; 2] = if sent { [1, 0] } else { [0, 1] };
            SAMPLED.insert(&cookie, &v, 0).is_ok()
        }
    }
}

/// Copies the packet's addresses, ports and first payload bytes into
/// `FLOWS` when it is one of the socket's first payload packets in its
/// direction, or a DNS question sent or answer received.
///
/// In a cgroup-skb program the packet starts at the IP header.
#[inline(always)]
fn sample(ctx: &SkBuffContext, way: u8) -> Option<()> {
    // Every IP header is at least 20 bytes: one load decides the family,
    // and for IPv4 holds the addresses too.
    let ip: [u8; 20] = ctx.load(0).ok()?;
    let (family, l4, proto) = match ip[0] >> 4 {
        4 => {
            // Only a datagram's first fragment holds the ports and payload start.
            if (ip[6] & 0x1f) != 0 || ip[7] != 0 {
                return None;
            }
            (4u8, ((ip[0] & 0x0f) as u32) * 4, ip[9])
        }
        6 => (6u8, 40u32, ip[6]),
        _ => return None,
    };
    let (ports, payload) = match proto {
        IPPROTO_TCP => {
            let th: [u8; 14] = ctx.load(l4 as usize).ok()?;
            ([th[0], th[1], th[2], th[3]], l4 + ((th[12] >> 4) as u32) * 4)
        }
        IPPROTO_UDP => {
            let uh: [u8; 4] = ctx.load(l4 as usize).ok()?;
            (uh, l4 + 8)
        }
        _ => return None,
    };
    let len = ctx.len();
    if len <= payload {
        return None;
    }
    let sport = u16::from_be_bytes([ports[0], ports[1]]);
    let dport = u16::from_be_bytes([ports[2], ports[3]]);
    let sent = way == dir::SENT;
    let skb = ctx.as_ptr();
    let cookie = unsafe { bpf_get_socket_cookie(skb) };
    // Questions this socket asks and the answers it gets; not the other
    // side of a DNS server running here.
    let dns = (sent && dport == 53) || (!sent && sport == 53);
    if !dns && !first_packets(cookie, sent) {
        return None;
    }
    let s = SCRATCH.get_ptr_mut(0)?;
    unsafe {
        let h = &raw mut (*s).h;
        (*h).cookie = cookie;
        (*h).ts_ns = bpf_ktime_get_boot_ns();
        (*h).len = len - payload;
        (*h).uid = bpf_get_socket_uid(skb.cast());
        (*h).sport = sport;
        (*h).dport = dport;
        (*h).family = family;
        (*h).proto = proto;
        (*h).dir = way;
        (*h)._pad = 0;
        if family == 4 {
            // Word stores, volatile so that LLVM does not turn the zeros
            // into a memset call. Both arrays are 4-byte aligned.
            let sa = (&raw mut (*h).saddr).cast::<u32>();
            let da = (&raw mut (*h).daddr).cast::<u32>();
            core::ptr::write_volatile(sa, u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]));
            core::ptr::write_volatile(da, u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]));
            for i in 1..4 {
                core::ptr::write_volatile(sa.add(i), 0);
                core::ptr::write_volatile(da.add(i), 0);
            }
        } else {
            let sa = (&raw mut (*h).saddr).cast();
            let da = (&raw mut (*h).daddr).cast();
            if bpf_skb_load_bytes(skb, 8, sa, 16) != 0 || bpf_skb_load_bytes(skb, 24, da, 16) != 0 {
                return None;
            }
        }
        let n = capture_len(len - payload);
        if bpf_skb_load_bytes(skb, payload, (&raw mut (*s).data).cast(), n as u32) != 0 {
            return None;
        }
        let record = core::slice::from_raw_parts(s as *const u8, size_of::<FlowHeader>() + n);
        if FLOWS.output(record, 0).is_err() {
            count_lost(lost::FLOWS);
        }
        Some(())
    }
}

// ── block request latency ───────────────────────────────────────────────

/// `floor(log2(v))`, 0 for 0. Written out because the BPF backend has no
/// count-leading-zeros instruction.
#[inline(always)]
fn log2(mut v: u64) -> u32 {
    let mut r = 0;
    if v >= 1 << 32 {
        v >>= 32;
        r += 32;
    }
    if v >= 1 << 16 {
        v >>= 16;
        r += 16;
    }
    if v >= 1 << 8 {
        v >>= 8;
        r += 8;
    }
    if v >= 1 << 4 {
        v >>= 4;
        r += 4;
    }
    if v >= 1 << 2 {
        v >>= 2;
        r += 2;
    }
    if v >= 1 << 1 {
        r += 1;
    }
    r
}

/// The request's disk as `major << 20 | minor`, or 0.
#[inline(always)]
unsafe fn request_dev(rq: *const u8) -> u32 {
    unsafe {
        let Some(q) = read_at::<*const u8>(rq, off(&OFF_RQ_Q)) else { return 0 };
        let Some(disk) = read_at::<*const u8>(q, off(&OFF_Q_DISK)) else { return 0 };
        let major = read_at::<u32>(disk, off(&OFF_DISK_MAJOR)).unwrap_or(0);
        let minor = read_at::<u32>(disk, off(&OFF_DISK_FIRST_MINOR)).unwrap_or(0);
        (major << 20) | (minor & 0xfffff)
    }
}

/// `block_rq_issue(struct request *rq)`. Runs in the context of whoever
/// issues the request: the process for reads and synced writes, a kernel
/// worker for background writeback.
#[btf_tracepoint(function = "block_rq_issue")]
pub fn block_rq_issue(ctx: BtfTracePointContext) -> i32 {
    let rq: u64 = ctx.arg(0);
    let mut ts = unsafe { bpf_ktime_get_ns() };
    if let Some(&w) = WATCH.get(0)
        && w != 0
        && (bpf_get_current_pid_tgid() >> 32) as u32 == w
    {
        ts |= WATCHED_BIT;
    }
    let _ = BIO_START.insert(&rq, &ts, 0);
    0
}

#[inline(always)]
fn count_latency(key: &LatKey) {
    match BIO_LAT.get_ptr_mut(key) {
        Some(p) => unsafe { atomic_add(p, 1) },
        // Two CPUs racing to create the cell lose one count at most.
        None => {
            let _ = BIO_LAT.insert(key, &1, BPF_NOEXIST as u64);
        }
    }
}

/// `block_rq_complete(struct request *rq, blk_status_t error, unsigned int nr_bytes)`
#[btf_tracepoint(function = "block_rq_complete")]
pub fn block_rq_complete(ctx: BtfTracePointContext) -> i32 {
    let rq: u64 = ctx.arg(0);
    let Some(start) = (unsafe { BIO_START.get(&rq) }).copied() else { return 0 };
    let _ = BIO_START.remove(&rq);
    let now = unsafe { bpf_ktime_get_ns() };
    let mut slot = log2(now.saturating_sub(start & !WATCHED_BIT) / 1000);
    if slot >= LAT_SLOTS {
        slot = LAT_SLOTS - 1;
    }
    count_latency(&LatKey { dev: unsafe { request_dev(rq as *const u8) }, slot });
    if start & WATCHED_BIT != 0 {
        count_latency(&LatKey { dev: PROC_DEV, slot });
    }
    0
}

/// The kernel lets only GPL-compatible programs use helpers such as
/// `bpf_probe_read_kernel`. "GPL" is its name for GPL v2 or later, the
/// license of all of kEye (LICENSE).
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
