//! Reads systemd's journal files directly, for the log lines of a few
//! programs (sshd, sudo, su, pkexec) as they are written.
//!
//! The format is documented at <https://systemd.io/JOURNAL_FILE_FORMAT/>.
//! kEye finds the data object `SYSLOG_IDENTIFIER=<name>` through the file's
//! hash table and walks the list of entries that carry it, so it reads only
//! those entries. It needs no library and starts no `journalctl`. Fields
//! that journald compressed (only long ones) are skipped.

use std::fs::File;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

/// One log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Wall-clock time, microseconds since the epoch.
    pub usec: u64,
    pub ident: String,
    pub pid: Option<u32>,
    /// Whether the kernel says root sent it. Otherwise the name of the
    /// program is only as good as its binary's path, which a user can fake
    /// in a mount namespace of their own.
    pub by_root: bool,
    pub message: String,
}

const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
const KEYED_HASH: u32 = 1 << 2;
const COMPACT: u32 = 1 << 4;
/// Every incompatible flag this reader understands: compression only
/// changes long fields, which it skips.
const KNOWN_FLAGS: u32 = 0x1f;
const OBJECT_DATA: u8 = 1;
const OBJECT_ENTRY: u8 = 3;
const OBJECT_ENTRY_ARRAY: u8 = 6;
const COMPRESSED: u8 = 0x07;
/// Entries read per identifier per poll, so catching up is spread out.
const PER_POLL: u64 = 500;
const MAX_OBJECT: u64 = 16 << 20;

pub struct Journal {
    dir: Option<PathBuf>,
    /// The files being followed: the system's and each user's.
    tails: Vec<Tail>,
    idents: Vec<&'static str>,
    /// Files found at the start skip entries before this.
    since_usec: u64,
    scanned: Option<std::time::Instant>,
    pub error: Option<String>,
}

/// One journal file, followed across its rotations.
struct Tail {
    path: PathBuf,
    file: Option<JFile>,
    wants: Vec<Want>,
    since: u64,
    error: Option<String>,
}

struct Want {
    ident: &'static str,
    field: Vec<u8>,
    /// Its data object, once the file has one.
    data: Option<u64>,
    /// Entries of it already read.
    done: u64,
    /// Where the last entry array that was read is, and its first index.
    arr: Option<(u64, u64)>,
    started: bool,
}

impl Want {
    fn new(ident: &'static str) -> Self {
        Want {
            ident,
            field: format!("SYSLOG_IDENTIFIER={ident}").into_bytes(),
            data: None,
            done: 0,
            arr: None,
            started: false,
        }
    }
}

struct JFile {
    f: File,
    id: (u64, u64),
    keyed: bool,
    compact: bool,
    file_id: [u8; 16],
    dht_offset: u64,
    dht_size: u64,
}

/// How often the folder is looked at for new users' files.
const RESCAN: std::time::Duration = std::time::Duration::from_secs(30);

impl Journal {
    /// The system journal: journald keeps a file for the system and one per
    /// user, and sudo's lines go to its user's.
    pub fn system(idents: &[&'static str], since_usec: u64) -> Self {
        Journal::in_dir(find_dir(), idents, since_usec)
    }

    pub fn in_dir(dir: Option<PathBuf>, idents: &[&'static str], since_usec: u64) -> Self {
        let error = if dir.is_none() { Some("no journal files".into()) } else { None };
        Journal { dir, tails: Vec::new(), idents: idents.to_vec(), since_usec, scanned: None, error }
    }

    /// Whether the system's file could be read.
    pub fn readable(&self) -> bool {
        self.tails.iter().any(|t| t.file.is_some() && t.path.ends_with("system.journal"))
    }

    /// New lines since the last poll, oldest first.
    pub fn poll(&mut self) -> Vec<Line> {
        let mut out = Vec::new();
        let Some(dir) = self.dir.clone() else { return out };
        let now = std::time::Instant::now();
        if self.scanned.is_none_or(|t| now.duration_since(t) >= RESCAN) {
            self.scanned = Some(now);
            for path in active_files(&dir) {
                if !self.tails.iter().any(|t| t.path == path) {
                    let wants = self.idents.iter().map(|i| Want::new(i)).collect();
                    self.tails.push(Tail { path, file: None, wants, since: self.since_usec, error: None });
                }
            }
        }
        for t in &mut self.tails {
            t.poll(&mut out);
        }
        // The system's file says why nothing can be read; a user's that
        // isn't readable is someone else's.
        self.error = match self.tails.iter().find(|t| t.path.ends_with("system.journal")) {
            Some(t) => t.error.clone(),
            None => Some(format!("no system.journal in {}", dir.display())),
        };
        out.sort_by_key(|l| l.usec);
        out
    }
}

impl Tail {
    fn poll(&mut self, out: &mut Vec<Line>) {
        let id = std::fs::metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
        if self.file.as_ref().is_some_and(|f| Some(f.id) != id) {
            // Rotated: what the old file still holds, then the new one
            // from its start.
            self.read(out, u64::MAX);
            self.file = None;
            self.since = 0;
            for w in &mut self.wants {
                *w = Want::new(w.ident);
            }
        }
        if self.file.is_none() {
            if id.is_none() {
                return;
            }
            match JFile::open(&self.path) {
                Ok(f) => {
                    self.file = Some(f);
                    self.error = None;
                }
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            }
        }
        self.read(out, PER_POLL);
    }

    fn read(&mut self, out: &mut Vec<Line>, limit: u64) {
        let Some(f) = &self.file else { return };
        for w in &mut self.wants {
            if let Err(e) = f.read_want(w, self.since, limit, out) {
                self.error = Some(e);
            }
        }
    }
}

/// `/var/log/journal/<machine-id>`, or the one in `/run`.
fn find_dir() -> Option<PathBuf> {
    let id = std::fs::read_to_string("/etc/machine-id").ok()?;
    let id = id.trim();
    ["/var/log/journal", "/run/log/journal"]
        .iter()
        .map(|d| Path::new(d).join(id))
        .find(|p| p.join("system.journal").exists())
}

/// The files journald writes to now: `system.journal` and
/// `user-<uid>.journal`; archived ones have an `@` in their name.
fn active_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n == "system.journal" || (n.starts_with("user-") && n.ends_with(".journal") && !n.contains('@'))
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]))
}

impl JFile {
    fn open(path: &Path) -> Result<JFile, String> {
        let f = File::open(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "the journal needs root, or the adm, wheel or systemd-journal group".into()
            }
            _ => format!("{}: {e}", path.display()),
        })?;
        let m = f.metadata().map_err(|e| e.to_string())?;
        let mut h = [0u8; 136];
        f.read_exact_at(&mut h, 0).map_err(|_| "journal file too short".to_string())?;
        if &h[..8] != SIGNATURE {
            return Err("not a journal file".into());
        }
        let flags = le32(&h, 12);
        if flags & !KNOWN_FLAGS != 0 {
            return Err(format!("journal format too new (flags {flags:#x})"));
        }
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&h[24..40]);
        Ok(JFile {
            f,
            id: (m.dev(), m.ino()),
            keyed: flags & KEYED_HASH != 0,
            compact: flags & COMPACT != 0,
            file_id,
            dht_offset: le64(&h, 104),
            dht_size: le64(&h, 112),
        })
    }

    fn read(&self, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut b = vec![0u8; len];
        self.f.read_exact_at(&mut b, at).ok()?;
        Some(b)
    }

    /// An object's type, flags and size.
    fn object(&self, at: u64) -> Option<(u8, u8, u64)> {
        if at == 0 || !at.is_multiple_of(8) {
            return None;
        }
        let h = self.read(at, 16)?;
        let size = le64(&h, 8);
        (16..=MAX_OBJECT).contains(&size).then_some((h[0], h[1], size))
    }

    fn data_payload_at(&self) -> u64 {
        if self.compact { 72 } else { 64 }
    }

    fn hash(&self, data: &[u8]) -> u64 {
        if self.keyed { siphash24(data, &self.file_id) } else { jenkins_hash64(data) }
    }

    /// The data object holding exactly `field`.
    fn find_data(&self, field: &[u8]) -> Option<u64> {
        let buckets = self.dht_size / 16;
        if buckets == 0 {
            return None;
        }
        let hash = self.hash(field);
        let item = self.read(self.dht_offset + (hash % buckets) * 16, 16)?;
        let mut at = le64(&item, 0);
        let mut depth = 0;
        while at != 0 && depth < 10_000 {
            depth += 1;
            let (kind, flags, size) = self.object(at)?;
            if kind != OBJECT_DATA {
                return None;
            }
            let head = self.read(at, 64)?;
            if le64(&head, 16) == hash && flags & COMPRESSED == 0 {
                let off = self.data_payload_at();
                if size - off == field.len() as u64 && self.read(at + off, field.len())? == field {
                    return Some(at);
                }
            }
            at = le64(&head, 24);
        }
        None
    }

    /// Entry `i` of a data object's list, and where that left the walk.
    fn entry_offset(&self, data: &[u8], i: u64, arr: &mut Option<(u64, u64)>) -> Option<u64> {
        if i == 0 {
            return Some(le64(data, 40));
        }
        let item = if self.compact { 4 } else { 8 };
        let (mut at, mut first) = match *arr {
            Some((a, f)) if f <= i => (a, f),
            _ => (le64(data, 48), 1),
        };
        for _ in 0..64 {
            let (kind, _, size) = self.object(at)?;
            if kind != OBJECT_ENTRY_ARRAY {
                return None;
            }
            let n = (size - 24) / item;
            if i < first + n {
                *arr = Some((at, first));
                let b = self.read(at + 24 + (i - first) * item, item as usize)?;
                let off = if self.compact { u64::from(le32(&b, 0)) } else { le64(&b, 0) };
                return (off != 0).then_some(off);
            }
            let next = self.read(at + 16, 8)?;
            at = le64(&next, 0);
            first += n;
            if at == 0 {
                return None;
            }
        }
        None
    }

    /// An entry's time.
    fn realtime(&self, entry: u64) -> Option<u64> {
        let (kind, _, _) = self.object(entry)?;
        (kind == OBJECT_ENTRY).then(|| self.read(entry + 24, 8).map(|b| le64(&b, 0)))?
    }

    fn read_want(&self, w: &mut Want, since: u64, limit: u64, out: &mut Vec<Line>) -> Result<(), String> {
        if w.data.is_none() {
            w.data = self.find_data(&w.field);
        }
        let Some(data_at) = w.data else { return Ok(()) };
        let data = self.read(data_at, 64).ok_or("journal: short read")?;
        let n = le64(&data, 56);
        if !w.started {
            w.started = true;
            // Skip what came before `since`: the list is in time order.
            let (mut lo, mut hi) = (0, n);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let t = self.entry_offset(&data, mid, &mut w.arr).and_then(|e| self.realtime(e)).unwrap_or(0);
                if t < since {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            w.done = lo;
            w.arr = None;
        }
        let end = n.min(w.done.saturating_add(limit));
        while w.done < end {
            let i = w.done;
            w.done += 1;
            let Some(e) = self.entry_offset(&data, i, &mut w.arr) else { continue };
            if let Some(line) = self.line(e, w.ident) {
                out.push(line);
            }
        }
        Ok(())
    }

    /// The entry's MESSAGE and _PID, if `ident` really wrote it.
    fn line(&self, entry: u64, ident: &str) -> Option<Line> {
        let (kind, _, size) = self.object(entry)?;
        if kind != OBJECT_ENTRY || size < 64 {
            return None;
        }
        let e = self.read(entry, size.min(64 + 16 * 512) as usize)?;
        let usec = le64(&e, 24);
        let item = if self.compact { 4 } else { 16 };
        let mut message = None;
        let mut pid = None;
        let mut uid = None;
        let mut exe = None;
        let mut at = 64;
        while at + item <= e.len() {
            let off = if self.compact { u64::from(le32(&e, at)) } else { le64(&e, at) };
            at += item;
            let Some((kind, flags, dsize)) = self.object(off) else { continue };
            let start = self.data_payload_at();
            if kind != OBJECT_DATA || flags & COMPRESSED != 0 || dsize <= start {
                continue;
            }
            let len = (dsize - start).min(8192) as usize;
            let Some(p) = self.read(off + start, len) else { continue };
            if let Some(m) = p.strip_prefix(b"MESSAGE=") {
                message = Some(String::from_utf8_lossy(m).into_owned());
            } else if let Some(v) = p.strip_prefix(b"_PID=") {
                pid = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok());
            } else if let Some(v) = p.strip_prefix(b"_UID=") {
                uid = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok());
            } else if let Some(v) = p.strip_prefix(b"_EXE=") {
                exe = Some(String::from_utf8_lossy(v).into_owned());
            }
            if message.is_some() && pid.is_some() && uid.is_some() && exe.is_some() {
                break;
            }
        }
        if !genuine(ident, uid, exe.as_deref()) {
            return None;
        }
        Some(Line { usec, ident: ident.to_string(), pid, by_root: uid == Some(0), message: message? })
    }
}

/// Whether the program `ident` names wrote an entry. Any user can log under
/// any name (`logger -t sshd`), so this goes by what journald itself adds:
/// the sender's user, which the kernel tells it, and its binary.
///
/// sshd logs logins as root. sudo and pkexec log as the user who runs them,
/// so for those it is the binary. A line whose sender was gone before
/// journald looked has none, and only root's is believed then: a forger can
/// be quick on purpose.
fn genuine(ident: &str, uid: Option<u32>, exe: Option<&str>) -> bool {
    if uid == Some(0) {
        return true;
    }
    exe.is_some_and(|e| is_program(ident, e))
}

/// Whether `exe` is the setuid program that logs as `ident`, where only
/// root installs programs.
pub fn is_program(ident: &str, exe: &str) -> bool {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let name = exe.rsplit('/').next().unwrap_or(exe);
    // sudo-rs next to another sudo is `sudo-rs`, and the other `sudo.ws`.
    let known = match ident {
        "sudo" => matches!(name, "sudo" | "sudo-rs" | "sudo.ws"),
        "su" => matches!(name, "su" | "su-rs"),
        "pkexec" => name == "pkexec",
        _ => false,
    };
    const DIRS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/nix/store/", "/gnu/store/", "/run/wrappers/"];
    known && DIRS.iter().any(|d| exe.starts_with(d))
}

/// SipHash-2-4, as journal files with a keyed hash use it.
pub fn siphash24(data: &[u8], key: &[u8; 16]) -> u64 {
    let k0 = le64(key, 0);
    let k1 = le64(key, 8);
    let mut v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let m = u64::from_le_bytes(*w);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = (data.len() as u64 & 0xff) << 56;
    for (i, b) in rest.iter().enumerate() {
        last |= u64::from(*b) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Bob Jenkins' lookup3 `hashlittle2`: the two 32-bit results.
pub fn hashlittle2(data: &[u8], pc: u32, pb: u32) -> (u32, u32) {
    let mut a = 0xdeadbeef_u32.wrapping_add(data.len() as u32).wrapping_add(pc);
    let mut b = a;
    let mut c = a.wrapping_add(pb);
    let word = |k: &[u8]| u32::from_le_bytes([k[0], k[1], k[2], k[3]]);
    let mut k = data;
    while k.len() > 12 {
        a = a.wrapping_add(word(&k[0..4]));
        b = b.wrapping_add(word(&k[4..8]));
        c = c.wrapping_add(word(&k[8..12]));
        // mix
        a = a.wrapping_sub(c);
        a ^= c.rotate_left(4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= a.rotate_left(6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= b.rotate_left(8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c);
        a ^= c.rotate_left(16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= a.rotate_left(19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= b.rotate_left(4);
        b = b.wrapping_add(a);
        k = &k[12..];
    }
    if k.is_empty() {
        return (c, b);
    }
    let mut tail = [0u8; 12];
    tail[..k.len()].copy_from_slice(k);
    a = a.wrapping_add(word(&tail[0..4]));
    b = b.wrapping_add(word(&tail[4..8]));
    c = c.wrapping_add(word(&tail[8..12]));
    // final
    c ^= b;
    c = c.wrapping_sub(b.rotate_left(14));
    a ^= c;
    a = a.wrapping_sub(c.rotate_left(11));
    b ^= a;
    b = b.wrapping_sub(a.rotate_left(25));
    c ^= b;
    c = c.wrapping_sub(b.rotate_left(16));
    a ^= c;
    a = a.wrapping_sub(c.rotate_left(4));
    b ^= a;
    b = b.wrapping_sub(a.rotate_left(14));
    c ^= b;
    c = c.wrapping_sub(b.rotate_left(24));
    (c, b)
}

/// The hash of journal files made before keyed hashes (systemd < 246).
pub fn jenkins_hash64(data: &[u8]) -> u64 {
    let (c, b) = hashlittle2(data, 0, 0);
    (u64::from(c) << 32) | u64::from(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_reference_vectors() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        assert_eq!(siphash24(&[], &key), 0x726fdb47dd0e0e31);
        let msg: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(&msg, &key), 0xa129ca6149be45e5);
        let msg: Vec<u8> = (0..8).collect();
        assert_eq!(siphash24(&msg, &key), 0x93f5f5799a932462);
    }

    #[test]
    fn lookup3_reference_vectors() {
        assert_eq!(hashlittle2(b"", 0, 0), (0xdeadbeef, 0xdeadbeef));
        assert_eq!(hashlittle2(b"", 0, 0xdeadbeef), (0xbd5b7dde, 0xdeadbeef));
        assert_eq!(hashlittle2(b"", 0xdeadbeef, 0xdeadbeef), (0x9c093ccd, 0xbd5b7dde));
        let s = b"Four score and seven years ago";
        assert_eq!(hashlittle2(s, 0, 0), (0x17770551, 0xce7226e6));
        // lookup3.c's driver: `b=1, c=0` then `b=0, c=1`.
        assert_eq!(hashlittle2(s, 0, 1), (0xe3607cae, 0xbd371de4));
        assert_eq!(hashlittle2(s, 1, 0), (0xcd628161, 0x6cbea4b3));
    }

    /// Builds a small journal file the way journald lays one out.
    struct Builder {
        b: Vec<u8>,
        compact: bool,
        keyed: bool,
        buckets: u64,
        dht: u64,
    }

    impl Builder {
        fn new(compact: bool, keyed: bool) -> Self {
            let mut b = vec![0u8; 272];
            b[..8].copy_from_slice(SIGNATURE);
            let flags = (if compact { COMPACT } else { 0 }) | (if keyed { KEYED_HASH } else { 0 });
            b[12..16].copy_from_slice(&flags.to_le_bytes());
            for (i, x) in b[24..40].iter_mut().enumerate() {
                *x = 0x30 + i as u8;
            }
            let buckets = 7;
            let mut me = Builder { b, compact, keyed, buckets, dht: 0 };
            // The hash table object.
            let at = me.object(4, 16 * buckets as usize);
            me.dht = at + 16;
            me.b[104..112].copy_from_slice(&me.dht.to_le_bytes());
            me.b[112..120].copy_from_slice(&(16 * buckets).to_le_bytes());
            me
        }

        fn object(&mut self, kind: u8, payload: usize) -> u64 {
            while !self.b.len().is_multiple_of(8) {
                self.b.push(0);
            }
            let at = self.b.len() as u64;
            let size = 16 + payload as u64;
            self.b.push(kind);
            self.b.extend_from_slice(&[0; 7]);
            self.b.extend_from_slice(&size.to_le_bytes());
            self.b.resize(self.b.len() + payload, 0);
            at
        }

        fn put64(&mut self, at: u64, v: u64) {
            self.b[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
        }

        fn put32(&mut self, at: u64, v: u32) {
            self.b[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn hash(&self, d: &[u8]) -> u64 {
            let mut key = [0u8; 16];
            key.copy_from_slice(&self.b[24..40]);
            if self.keyed { siphash24(d, &key) } else { jenkins_hash64(d) }
        }

        /// A data object, linked into the hash table.
        fn data(&mut self, field: &[u8]) -> u64 {
            let head = if self.compact { 56 } else { 48 };
            let at = self.object(OBJECT_DATA, head + field.len());
            let h = self.hash(field);
            self.put64(at + 16, h);
            let p = (at + 16 + head as u64) as usize;
            self.b[p..p + field.len()].copy_from_slice(field);
            // Chain it at the bucket's head.
            let bucket = self.dht + (h % self.buckets) * 16;
            let old = le64(&self.b, bucket as usize);
            self.put64(at + 24, old);
            self.put64(bucket, at);
            at
        }

        /// An entry made of `items`, added to each data object's list.
        fn entry(&mut self, usec: u64, items: &[u64]) {
            let item = if self.compact { 4 } else { 16 };
            let at = self.object(OBJECT_ENTRY, 48 + item * items.len());
            self.put64(at + 24, usec);
            for (i, d) in items.iter().enumerate() {
                let p = at + 64 + (i * item) as u64;
                if self.compact {
                    self.put32(p, *d as u32)
                } else {
                    self.put64(p, *d)
                }
                self.link(*d, at);
            }
        }

        /// Adds `entry` to data object `d`'s list: the first in place, the
        /// rest in arrays of growing size.
        fn link(&mut self, d: u64, entry: u64) {
            let n = le64(&self.b, d as usize + 56);
            self.put64(d + 56, n + 1);
            if n == 0 {
                self.put64(d + 40, entry);
                return;
            }
            let item = if self.compact { 4u64 } else { 8 };
            // Find the array with room, making one when none has.
            let mut idx = n - 1;
            let mut prev = d + 48;
            let mut arr = le64(&self.b, (d + 48) as usize);
            let mut cap = 2;
            while arr != 0 {
                let size = le64(&self.b, arr as usize + 8);
                let cap_here = (size - 24) / item;
                if idx < cap_here {
                    let p = arr + 24 + idx * item;
                    if self.compact {
                        self.put32(p, entry as u32)
                    } else {
                        self.put64(p, entry)
                    }
                    return;
                }
                idx -= cap_here;
                cap = cap_here * 2;
                prev = arr + 16;
                arr = le64(&self.b, (arr + 16) as usize);
            }
            let new = self.object(OBJECT_ENTRY_ARRAY, 8 + (cap * item) as usize);
            self.put64(prev, new);
            let p = new + 24;
            if self.compact { self.put32(p, entry as u32) } else { self.put64(p, entry) }
        }
    }

    fn sample(compact: bool, keyed: bool) -> (Vec<u8>, usize) {
        let mut b = Builder::new(compact, keyed);
        let sshd = b.data(b"SYSLOG_IDENTIFIER=sshd");
        let other = b.data(b"SYSLOG_IDENTIFIER=cron");
        let root = b.data(b"_UID=0");
        let mut n = 0;
        for i in 0..9u64 {
            let msg =
                b.data(format!("MESSAGE=Failed password for root from 203.0.113.{i} port 4{i}000 ssh2").as_bytes());
            let pid = b.data(format!("_PID={}", 900 + i).as_bytes());
            b.entry(1_000_000 * (i + 1), &[pid, sshd, msg, root]);
            n += 1;
            let noise = b.data(format!("MESSAGE=cron job {i}").as_bytes());
            b.entry(1_000_000 * (i + 1) + 1, &[other, noise]);
        }
        (b.b, n)
    }

    /// A folder holding `bytes` as its system.journal.
    fn write(name: &str, bytes: &[u8]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("keye-journal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("system.journal"), bytes).unwrap();
        d
    }

    #[test]
    fn reads_the_lines_of_one_program() {
        for (compact, keyed) in [(true, true), (false, true), (false, false), (true, false)] {
            let (bytes, n) = sample(compact, keyed);
            let p = write(&format!("{compact}-{keyed}"), &bytes);
            let mut j = Journal::in_dir(Some(p.clone()), &["sshd", "sudo"], 0);
            let lines = j.poll();
            assert!(j.error.is_none(), "{:?}", j.error);
            assert_eq!(lines.len(), n, "compact {compact} keyed {keyed}");
            assert_eq!(lines[0].message, "Failed password for root from 203.0.113.0 port 40000 ssh2");
            assert_eq!((lines[8].pid, lines[8].ident.as_str(), lines[8].usec), (Some(908), "sshd", 9_000_000));
            assert!(j.poll().is_empty(), "nothing new");
            let _ = std::fs::remove_dir_all(p);
        }
    }

    #[test]
    fn lines_another_program_forged_are_left_out() {
        let mut b = Builder::new(true, true);
        let (user, root) = (b.data(b"_UID=1000"), b.data(b"_UID=0"));
        let exe = |b: &mut Builder, e: &str| b.data(format!("_EXE={e}").as_bytes());
        let (logger, sudo, own) =
            (exe(&mut b, "/usr/bin/logger"), exe(&mut b, "/usr/bin/sudo"), exe(&mut b, "/home/dev/sudo"));
        let (as_sshd, as_sudo) = (b.data(b"SYSLOG_IDENTIFIER=sshd"), b.data(b"SYSLOG_IDENTIFIER=sudo"));
        let entries: [(&str, Vec<u64>); 7] = [
            ("sshd's own", vec![as_sshd, root]),
            ("logger -t sshd", vec![as_sshd, user, logger]),
            ("logger -t sudo", vec![as_sudo, user, logger]),
            ("sudo's own", vec![as_sudo, user, sudo]),
            ("a sudo in a home", vec![as_sudo, user, own]),
            ("gone before journald looked", vec![as_sudo, user]),
            ("no sender", vec![as_sshd]),
        ];
        for (i, (msg, fields)) in entries.iter().enumerate() {
            let m = b.data(format!("MESSAGE={msg}").as_bytes());
            b.entry(1_000_000 * (i as u64 + 1), &[&[m][..], fields].concat());
        }
        let p = write("forged", &b.b);
        let lines = Journal::in_dir(Some(p.clone()), &["sshd", "sudo"], 0).poll();
        assert_eq!(lines.iter().map(|l| l.message.as_str()).collect::<Vec<_>>(), ["sshd's own", "sudo's own"]);
        assert!(genuine("sudo", Some(1000), Some("/usr/bin/sudo (deleted)")), "sudo upgraded while it ran");
        assert!(!genuine("sshd", Some(1000), Some("/usr/bin/sshd")), "sshd logs logins as root");
        let _ = std::fs::remove_dir_all(p);
    }

    #[test]
    fn skips_what_came_before_and_picks_up_new_lines() {
        let (bytes, _) = sample(true, true);
        let p = write("since", &bytes);
        let mut j = Journal::in_dir(Some(p.clone()), &["sshd"], 6_000_000);
        let lines = j.poll();
        assert_eq!(lines.iter().map(|l| l.pid.unwrap()).collect::<Vec<_>>(), vec![905, 906, 907, 908]);
        // A user's file and a rotated one: both followed from their start.
        std::fs::write(p.join("user-1000.journal"), &bytes).unwrap();
        std::fs::write(p.join("user-1000@0001.journal"), &bytes).unwrap();
        j.scanned = None;
        assert_eq!(j.poll().len(), 4, "the user's file, from `since`");
        std::fs::remove_file(p.join("system.journal")).unwrap();
        std::fs::write(p.join("system.journal"), &bytes).unwrap();
        assert_eq!(j.poll().len(), 9, "rotated: the new file from its start");
        let _ = std::fs::remove_dir_all(p);
    }

    #[test]
    fn says_why_it_cannot_read() {
        let p = write("bad", b"not a journal at all, just text....................................................................................................................");
        let mut j = Journal::in_dir(Some(p.clone()), &["sshd"], 0);
        assert!(j.poll().is_empty());
        assert_eq!(j.error.as_deref(), Some("not a journal file"));
        let _ = std::fs::remove_dir_all(p);
        let mut none = Journal::in_dir(None, &["sshd"], 0);
        assert!(none.poll().is_empty() && none.error.is_some());
    }

    /// This machine's journal against journalctl: run with --ignored.
    #[test]
    #[ignore]
    fn matches_journalctl_here() {
        let mut j = Journal::system(&["sudo", "pkexec"], 0);
        let mut lines = Vec::new();
        for _ in 0..1000 {
            let more = j.poll();
            if more.is_empty() {
                break;
            }
            lines.extend(more);
        }
        assert!(j.error.is_none(), "{:?}", j.error);
        for l in lines.iter().rev().take(8).rev() {
            println!(
                "{} {}[{}]: {}",
                crate::fmt::clock((l.usec / 1_000_000) as i64),
                l.ident,
                l.pid.unwrap_or(0),
                l.message
            );
        }
        println!("{} lines", lines.len());
    }
}
