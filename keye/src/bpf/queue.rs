//! Records read from a ring buffer, kept until the next sample.
//!
//! The rings are small and kEye samples once a second, or every ten: a
//! thread moves the records here as they come ([`super::live`]). What a
//! queue has no room for is counted, as the kernel counts what a ring has
//! no room for.

use std::ops::Range;

use keye_common::{ARGS_LEN, ARGS_LONG_LEN, EventHeader, EventKind, ExecEvent, ExecHead};

/// The longest command line read from /proc for an exec event that could
/// not hold all of it: what Linux allows for one argument.
const MAX_CMDLINE: u64 = 128 << 10;

/// Records back to back, with each one's time and place.
#[derive(Debug, Default)]
pub struct Queue {
    bytes: Vec<u8>,
    records: Vec<(u64, Range<usize>)>,
    /// The most `bytes` may hold.
    limit: usize,
    /// Records there was no room for.
    pub lost: u64,
}

impl Queue {
    pub fn new(limit: usize) -> Self {
        Queue { limit, ..Default::default() }
    }

    /// Adds a record that happened at `ts`.
    pub fn push(&mut self, ts: u64, record: &[u8]) {
        let at = self.bytes.len();
        if at + record.len() > self.limit {
            self.lost += 1;
            return;
        }
        self.bytes.extend_from_slice(record);
        self.records.push((ts, at..self.bytes.len()));
    }

    /// Whether there is room to spare for records with whole command lines.
    /// Those can be 30 times the size: kept to a quarter, a few hundred of
    /// them don't cost the thousands of processes that come after.
    pub fn takes_long(&self) -> bool {
        self.bytes.len() < self.limit / 4
    }

    /// Takes the records up to `until`; the later ones stay.
    fn take(&mut self, until: u64) -> Queue {
        let all = std::mem::replace(self, Queue { limit: self.limit, lost: self.lost, ..Default::default() });
        for (ts, at) in all.records.iter().filter(|r| r.0 > until) {
            self.push(*ts, &all.bytes[at.clone()]);
        }
        all
    }
}

/// Hands `f` the records of both queues up to `until`, in the order they
/// happened. Records of the same time keep their queue's order.
///
/// Two rings are read one after the other, so the second can hold what
/// happened after the first was read. That waits for the next call, which
/// has the first ring's records of that time too.
pub fn in_order(a: &mut Queue, b: &mut Queue, until: u64) -> Merged {
    let (a, b) = (a.take(until), b.take(until));
    let mut order: Vec<(u64, bool, Range<usize>)> = Vec::with_capacity(a.records.len() + b.records.len());
    order.extend(a.records.iter().filter(|r| r.0 <= until).map(|(ts, at)| (*ts, false, at.clone())));
    order.extend(b.records.iter().filter(|r| r.0 <= until).map(|(ts, at)| (*ts, true, at.clone())));
    order.sort_by_key(|r| r.0);
    Merged { a: a.bytes, b: b.bytes, order }
}

/// The records of two queues by time.
pub struct Merged {
    a: Vec<u8>,
    b: Vec<u8>,
    order: Vec<(u64, bool, Range<usize>)>,
}

impl Merged {
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.order.iter().map(|(_, second, at)| if *second { &self.b[at.clone()] } else { &self.a[at.clone()] })
    }
}

/// The header an event starts with.
pub fn header(record: &[u8]) -> Option<EventHeader> {
    // SAFETY: the length is checked; the struct is plain integers.
    (record.len() >= size_of::<EventHeader>()).then(|| unsafe { std::ptr::read_unaligned(record.as_ptr().cast()) })
}

/// An exec event's fixed part and its arguments.
pub fn exec(record: &[u8]) -> Option<(ExecHead, &[u8])> {
    if record.len() < size_of::<ExecHead>() {
        return None;
    }
    // SAFETY: the length is checked; the struct is plain integers and bytes.
    let head: ExecHead = unsafe { std::ptr::read_unaligned(record.as_ptr().cast()) };
    let args = &record[size_of::<ExecHead>()..];
    Some((head, &args[..(head.args_len as usize).min(args.len())]))
}

/// The record with the whole command line, for an exec event whose
/// arguments filled it: read from /proc now, before the process ends.
/// `None`: nothing was cut, or the process is gone or another by now.
pub fn completed(record: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    if header(record).and_then(|h| EventKind::from_u32(h.kind)) != Some(EventKind::Exec) {
        return None;
    }
    let (head, args) = exec(record)?;
    // The short record stands in for the long one when the ring is nearly
    // full.
    let room = if record.len() <= size_of::<ExecEvent>() { ARGS_LEN } else { ARGS_LONG_LEN };
    if args.len() < room {
        return None;
    }
    let file = std::fs::File::open(format!("/proc/{}/cmdline", head.header.tgid)).ok()?;
    let mut all = Vec::new();
    file.take(MAX_CMDLINE).read_to_end(&mut all).ok()?;
    with_args(head, args, &all)
}

/// An exec record with `all` in place of `args`, which it has to start with.
fn with_args(mut head: ExecHead, args: &[u8], all: &[u8]) -> Option<Vec<u8>> {
    if all.len() <= args.len() || !all.starts_with(args) {
        return None;
    }
    head.args_len = all.len() as u32;
    // SAFETY: the struct has no padding (keye-common's tests check it).
    let fixed = unsafe { std::slice::from_raw_parts((&raw const head).cast::<u8>(), size_of::<ExecHead>()) };
    Some([fixed, all].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_rings_come_out_in_order() {
        let (mut a, mut b) = (Queue::new(1000), Queue::new(1000));
        for (ts, r) in [(10, "exec 1"), (30, "exec 3"), (50, "exec 5")] {
            a.push(ts, r.as_bytes());
        }
        for (ts, r) in [(20, "cred 2"), (30, "cred 3"), (60, "file 6")] {
            b.push(ts, r.as_bytes());
        }
        let text = |m: Merged| m.iter().map(|r| String::from_utf8_lossy(r).into_owned()).collect::<Vec<_>>();
        assert_eq!(text(in_order(&mut a, &mut b, 40)), ["exec 1", "cred 2", "exec 3", "cred 3"]);
        // What came later is there next time, and only once.
        assert_eq!(text(in_order(&mut a, &mut b, 100)), ["exec 5", "file 6"]);
        assert!(text(in_order(&mut a, &mut b, 100)).is_empty());
    }

    #[test]
    fn a_full_queue_counts_what_it_drops() {
        let mut q = Queue::new(10);
        for i in 0..5 {
            q.push(i, b"1234");
        }
        assert_eq!((q.records.len(), q.lost), (2, 3));
        // Emptied, it has room again; the count stays.
        assert_eq!(q.take(9).records.len(), 2);
        q.push(9, b"1234");
        assert_eq!((q.records.len(), q.lost), (1, 3));
    }

    #[test]
    fn long_commands_leave_room_for_other_events() {
        // As the reader does, with the sizes it sees.
        let (short, whole) = (vec![0; 4312], vec![0; 120_234]);
        let mut q = Queue::new(32 << 20);
        for _ in 0..5000 {
            q.push(1, if q.takes_long() { &whole } else { &short });
        }
        assert_eq!((q.records.len(), q.lost), (5000, 0));
        assert!(!q.takes_long());
        q.take(1);
        assert!(q.takes_long(), "again once they were used");
    }

    fn head(pid: u32, args_len: usize) -> ExecHead {
        ExecHead {
            header: EventHeader { kind: EventKind::Exec as u32, tgid: pid, ts_ns: 1 },
            ppid: 1,
            uid: 0,
            comm: [0; keye_common::TASK_COMM_LEN],
            filename: [0; keye_common::FILENAME_LEN],
            start_ns: 0,
            exe_uid: 0,
            args_len: args_len as u32,
            exe_name: [0; keye_common::EXE_NAME_LEN],
        }
    }

    #[test]
    fn cut_arguments_are_completed_from_proc() {
        // This test's own process, as if its arguments had been cut.
        let mine = std::fs::read("/proc/self/cmdline").unwrap();
        let cut = &mine[..mine.len() - 1];
        let whole = with_args(head(std::process::id(), cut.len()), cut, &mine).unwrap();
        assert_eq!(exec(&whole).unwrap().1, mine);
        // Another process by now, or nothing more to add.
        assert!(with_args(head(1, 3), b"abc", b"xyz and more").is_none());
        assert!(with_args(head(1, 3), b"abc", b"abc").is_none());
        // One that is gone keeps what the kernel sent.
        let mut record = with_args(head(5_000_000, 1), b"", &[b'a'; ARGS_LEN]).unwrap();
        assert!(completed(&record).is_none());
        // One that was not cut is left alone.
        record.truncate(size_of::<ExecHead>() + 8);
        assert!(completed(&record).is_none());
    }
}
