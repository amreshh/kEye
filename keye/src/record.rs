//! Recordings: `--record FILE` keeps every sample, `--replay FILE` shows
//! them again, on every screen, with the time they were taken.
//!
//! The file is a header and then one frame per sample: the sample's time
//! and the whole snapshot, postcard-encoded and deflated. A snapshot's
//! graph histories are only their newest sample; the player grows them
//! back frame by frame ([`walk`]), so a frame stays small. Each frame is
//! one write, so a recording cut short by a crash or a full disk still
//! plays up to its last whole frame.
//!
//! The format is kEye's own snapshot, whose fields the file does not name:
//! read with other fields it would be nonsense. So [`FORMAT`] goes up
//! whenever the snapshot's layout changes (a test sees to it), and a
//! recording plays in every kEye with its format.
//!
//! `--daemon` records for as long as it runs: after a restart it goes on in
//! the same file, and a full file moves to `FILE.1` ([`Recorder::keep`]).

use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

use crate::history::{History, Ring};
use crate::state::Snapshot;
use crate::write;

/// The file's first bytes; [`FORMAT`] follows.
const MAGIC: &[u8; 7] = b"KEYEREC";
/// The layout of the frames, which is the snapshot's.
const FORMAT: u8 = 2;
/// Deflate level: fast, and most of what the higher ones save.
const LEVEL: u8 = 3;
/// The most a frame may inflate to; anything bigger is not kEye's.
const MAX_FRAME: usize = 256 << 20;
/// Frames read back to grow the histories when the player jumps: as many
/// as a history keeps.
fn rebuild_from() -> usize {
    crate::history::HISTORY.max(300) + 1
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Header {
    /// The kEye that wrote it.
    pub version: String,
    pub interval_ms: u64,
    pub host: String,
    /// When recording started, Unix seconds.
    pub started: i64,
}

// ── &'static str fields ─────────────────────────────────────────────────

/// Strings read for `&'static str` fields, kept for good: a few labels
/// (`3D`, `net`, `open`), so the set stays small. Past [`MAX_INTERNED`]
/// distinct ones, a file is making them up and gets `?`.
static INTERNED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
const MAX_INTERNED: usize = 4096;

fn interned(s: &str) -> &'static str {
    let Ok(mut set) = INTERNED.lock() else { return "?" };
    if let Some(&x) = set.iter().find(|x| **x == s) {
        return x;
    }
    if set.len() >= MAX_INTERNED {
        return "?";
    }
    let x: &'static str = Box::leak(s.to_string().into_boxed_str());
    set.push(x);
    x
}

pub fn intern<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    let s = String::deserialize(d)?;
    Ok(interned(&s))
}

#[allow(clippy::type_complexity)]
pub fn intern_engines<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(&'static str, Option<f32>, History)>, D::Error> {
    let v = Vec::<(String, Option<f32>, History)>::deserialize(d)?;
    Ok(v.into_iter().map(|(l, p, h)| (interned(&l), p, h)).collect())
}

// ── histories ───────────────────────────────────────────────────────────

/// What [`walk`] does to each history of the next snapshot, given the
/// same history in the one before.
#[derive(Clone, Copy)]
enum Op {
    /// One frame on: the earlier history, then the new sample.
    Grow,
    /// `n` frames back: the later history without its newest `n`.
    Back(usize),
}

fn history(op: Op, prev: &History, next: &mut History) {
    let newest = next.newest();
    *next = prev.clone();
    match op {
        Op::Grow => {
            if let Some(v) = newest {
                next.push(v);
            }
        }
        Op::Back(n) => next.drop_newest(n),
    }
}

fn ring<T: Clone>(op: Op, prev: &Ring<T>, next: &mut Ring<T>) {
    let newest = next.newest().cloned();
    *next = prev.clone();
    match op {
        Op::Grow => {
            if let Some(v) = newest {
                next.push(v);
            }
        }
        Op::Back(n) => next.drop_newest(n),
    }
}

/// Applies `op` to every history `next` shares with `prev`: by position
/// for CPUs and GPU engines, by name for disks, and the process detail's
/// only when it is the same process.
fn walk(op: Op, prev: &Snapshot, next: &mut Snapshot) {
    let (p, n) = (&prev.cpu, &mut next.cpu);
    history(op, &p.history, &mut n.history);
    history(op, &p.user_hist, &mut n.user_hist);
    history(op, &p.sys_hist, &mut n.sys_hist);
    history(op, &p.iowait_hist, &mut n.iowait_hist);
    if p.core_history.len() == n.core_history.len() {
        for (a, b) in p.core_history.iter().zip(&mut n.core_history) {
            history(op, a, b);
        }
    }
    ring(op, &p.hot, &mut n.hot);
    history(op, &prev.mem.history, &mut next.mem.history);
    history(op, &prev.mem.cache_history, &mut next.mem.cache_history);
    if let (Some(p), Some(n)) = (&prev.gpu, &mut next.gpu)
        && p.engines.len() == n.engines.len()
    {
        for (a, b) in p.engines.iter().zip(&mut n.engines) {
            history(op, &a.history, &mut b.history);
        }
    }
    history(op, &prev.net.rx_hist, &mut next.net.rx_hist);
    history(op, &prev.net.tx_hist, &mut next.net.tx_hist);
    for d in &mut next.disk.devices {
        if let Some(p) = prev.disk.devices.iter().find(|p| p.name == d.name) {
            history(op, &p.read_hist, &mut d.read_hist);
            history(op, &p.write_hist, &mut d.write_hist);
        }
    }
    if let (Some(p), Some(n)) = (&prev.detail, &mut next.detail)
        && p.pid == n.pid
    {
        history(op, &p.cpu_user, &mut n.cpu_user);
        history(op, &p.cpu_sys, &mut n.cpu_sys);
        history(op, &p.rss_hist, &mut n.rss_hist);
        history(op, &p.read_hist, &mut n.read_hist);
        history(op, &p.write_hist, &mut n.write_hist);
        history(op, &p.rx_hist, &mut n.rx_hist);
        history(op, &p.tx_hist, &mut n.tx_hist);
        if let (Some(pg), Some(ng)) = (&p.gpu, &mut n.gpu)
            && pg.engines.len() == ng.engines.len()
        {
            for (a, b) in pg.engines.iter().zip(&mut ng.engines) {
                history(op, &a.2, &mut b.2);
            }
        }
    }
}

// ── writing ─────────────────────────────────────────────────────────────

/// The snapshot as a frame's payload.
fn encode(snap: &Snapshot) -> Result<Vec<u8>, String> {
    let raw = postcard::to_allocvec(snap).map_err(|e| e.to_string())?;
    Ok(miniz_oxide::deflate::compress_to_vec(&raw, LEVEL))
}

fn decode(payload: &[u8]) -> Result<Snapshot, String> {
    let raw = miniz_oxide::inflate::decompress_to_vec_with_limit(payload, MAX_FRAME)
        .map_err(|e| format!("a damaged frame ({e:?})"))?;
    match postcard::take_from_bytes(&raw) {
        Ok((snap, [])) => Ok(snap),
        Ok((_, more)) => Err(format!("a frame kEye cannot read ({} bytes too many)", more.len())),
        Err(e) => Err(format!("a frame kEye cannot read ({e})")),
    }
}

pub struct Recorder {
    file: File,
    path: PathBuf,
    /// Whether the path took root's access (see [`Recorder::access`]).
    root: bool,
    header: Header,
    /// The most a file may hold before the next one is started.
    part: Option<u64>,
    /// The path as shown: `~/keye.rec`.
    pub shown: String,
    pub frames: u64,
    pub bytes: u64,
    /// Why recording stopped; nothing more is written after.
    pub error: Option<String>,
}

/// Files `--daemon` keeps: `FILE`, and the earlier `FILE.1` to `FILE.3`.
const PARTS: u64 = 4;

/// What there is at the path a daemon records to.
enum Existing {
    None,
    /// An empty file: kEye was cut off before the header reached the disk.
    Empty(File),
    /// A recording to go on with, ready to be written to at its end.
    Usable(File, Scan),
    /// A recording of another format, interval or machine.
    Other,
}

impl Recorder {
    /// Starts a new recording at `path`; an existing file is left alone.
    pub fn create(path: &Path, interval: Duration, host: &str) -> Result<Self, String> {
        Self::start(path, Self::header(interval, host), None)
    }

    /// Records to `path` for as long as it runs, and again after a
    /// restart: a recording that is there is continued, or moved to
    /// `path.1` when it can't be. With a `limit` the files together stay
    /// within it, the oldest deleted first.
    pub fn keep(path: &Path, interval: Duration, host: &str, limit: Option<u64>) -> Result<Self, String> {
        let header = Self::header(interval, host);
        let part = limit.map(|l| l / PARTS);
        let (found, root) = write::as_invoker_or_root(|| Self::existing(path, &header))
            .map_err(|e| format!("{}: {e}", crate::config::tilde(path)))?;
        match found? {
            Existing::None => Self::start(path, header, part),
            Existing::Empty(file) => Self::with_header(file, path, root, header, part),
            Existing::Usable(file, scan) => Ok(Recorder {
                file,
                path: path.to_path_buf(),
                root,
                header: scan.header,
                part,
                shown: crate::config::tilde(path),
                frames: scan.frames.len() as u64,
                bytes: scan.end,
                error: None,
            }),
            Existing::Other => {
                Self::access(root, || move_on(path))?;
                Self::start(path, header, part)
            }
        }
    }

    fn header(interval: Duration, host: &str) -> Header {
        Header {
            version: crate::ui::VERSION.to_string(),
            interval_ms: interval.as_millis() as u64,
            host: host.to_string(),
            started: crate::fmt::now_epoch(),
        }
    }

    /// Looks at what is at `path`. The outer error is the file's, the
    /// inner one says why kEye won't record there.
    fn existing(path: &Path, header: &Header) -> io::Result<Result<Existing, String>> {
        let shown = crate::config::tilde(path);
        let opened =
            File::options().read(true).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path);
        let mut file = match opened {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Ok(Existing::None)),
            r => r?,
        };
        if !file.metadata()?.is_file() {
            return Ok(Err(format!("{shown} is not a file")));
        }
        if let Err(e) = lock(&file, &shown) {
            return Ok(Err(e));
        }
        if file.metadata()?.len() == 0 {
            return Ok(Ok(Existing::Empty(file)));
        }
        let scan = match scan(&mut file, &shown) {
            Ok(s) if s.header.interval_ms == header.interval_ms && s.header.host == header.host => s,
            Ok(_) | Err(Unreadable::Recording(_)) => return Ok(Ok(Existing::Other)),
            Err(Unreadable::NotOurs(e)) => return Ok(Err(format!("{e}: kEye does not record over it"))),
        };
        // A frame that a crash cut short would hide the ones after it.
        file.set_len(scan.end)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Ok(Existing::Usable(file, scan)))
    }

    /// Runs `f` as the invoking user, or as root when that is what the
    /// path took: a system folder that the command line names.
    fn access<T: Send>(root: bool, f: impl FnOnce() -> Result<T, String> + Send) -> Result<T, String> {
        if root { f() } else { write::as_invoker(f).map_err(|e| e.to_string())? }
    }

    /// A new file at `path`, with its header.
    fn start(path: &Path, header: Header, part: Option<u64>) -> Result<Self, String> {
        let shown = crate::config::tilde(path);
        let (file, root) = write::as_invoker_or_root(|| {
            // Snapshots hold command lines: only the owner reads them.
            File::options().read(true).write(true).create_new(true).mode(0o600).open(path)
        })
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => format!("{shown} exists: kEye does not record over a file"),
            _ => format!("{shown}: {e}"),
        })?;
        lock(&file, &shown)?;
        Self::with_header(file, path, root, header, part)
    }

    /// A recording in `file`, which is empty and at `path`.
    fn with_header(mut file: File, path: &Path, root: bool, header: Header, part: Option<u64>) -> Result<Self, String> {
        let shown = crate::config::tilde(path);
        let h = postcard::to_allocvec(&header).map_err(|e| e.to_string())?;
        let mut out = MAGIC.to_vec();
        out.push(FORMAT);
        out.extend_from_slice(&(h.len() as u32).to_le_bytes());
        out.extend_from_slice(&h);
        file.write_all(&out).map_err(|e| format!("{shown}: {e}"))?;
        let bytes = out.len() as u64;
        Ok(Recorder { file, path: path.to_path_buf(), root, header, part, shown, frames: 0, bytes, error: None })
    }

    /// Moves the full file to `path.1` and starts the next.
    fn next_part(&mut self) -> Result<(), String> {
        let (path, root) = (self.path.clone(), self.root);
        Self::access(root, || move_on(&path))?;
        let header =
            Header { started: crate::fmt::now_epoch(), version: crate::ui::VERSION.into(), ..self.header.clone() };
        *self = Self::start(&path, header, self.part)?;
        Ok(())
    }

    /// Appends the sample taken at `epoch`.
    pub fn write(&mut self, snap: &Snapshot, epoch: i64) {
        if self.error.is_some() {
            return;
        }
        let payload = match encode(snap) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32 + 8).to_le_bytes());
        frame.extend_from_slice(&epoch.to_le_bytes());
        frame.extend_from_slice(&payload);
        if self.frames > 0
            && self.part.is_some_and(|p| self.bytes + frame.len() as u64 > p)
            && let Err(e) = self.next_part()
        {
            self.error = Some(e);
            return;
        }
        match self.file.write_all(&frame) {
            Ok(()) => {
                self.frames += 1;
                self.bytes += frame.len() as u64;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }
}

// ── playing ─────────────────────────────────────────────────────────────

/// Where each frame is: its offset, payload length and time.
#[derive(Clone, Copy, Debug)]
struct Frame {
    at: u64,
    len: u32,
    epoch: i64,
}

pub struct Player {
    file: File,
    pub header: Header,
    pub shown: String,
    frames: Vec<Frame>,
    /// The frame the snapshot shows.
    pub pos: usize,
}

/// Why a file can't be read as a recording.
enum Unreadable {
    /// It is something else.
    NotOurs(String),
    /// It is a recording, of another format or damaged.
    Recording(String),
}

impl Unreadable {
    fn text(self) -> String {
        match self {
            Unreadable::NotOurs(e) | Unreadable::Recording(e) => e,
        }
    }
}

/// A recording's header, its whole frames, and where the last one ends.
struct Scan {
    header: Header,
    frames: Vec<Frame>,
    end: u64,
}

fn scan(file: &mut File, shown: &str) -> Result<Scan, Unreadable> {
    use Unreadable::{NotOurs, Recording};
    let io = |e: io::Error| Recording(format!("{shown}: {e}"));
    let size = file.metadata().map_err(io)?.len();
    let mut magic = [0u8; 8];
    let ours = file.read_exact(&mut magic).is_ok() && magic[..7] == MAGIC[..];
    if !ours {
        return Err(NotOurs(format!("{shown} is not a kEye recording")));
    }
    let mut len = [0u8; 4];
    file.read_exact(&mut len).map_err(|_| Recording(format!("{shown} is cut short")))?;
    let hlen = u32::from_le_bytes(len) as usize;
    if hlen > 4096 {
        return Err(Recording(format!("{shown} has a damaged header")));
    }
    let mut h = vec![0u8; hlen];
    file.read_exact(&mut h).map_err(|_| Recording(format!("{shown} is cut short")))?;
    let header = postcard::from_bytes::<Header>(&h);
    if magic[7] != FORMAT {
        let by = header.map(|h| format!(" by kEye {}", crate::fmt::sanitize(&h.version))).unwrap_or_default();
        return Err(Recording(format!(
            "{shown} was recorded{by} in format {}; kEye {} reads format {FORMAT}: play it with the version that made it",
            magic[7],
            crate::ui::VERSION
        )));
    }
    let header = header.map_err(|_| Recording(format!("{shown} has a damaged header")))?;
    let mut frames = Vec::new();
    let mut at = 12 + hlen as u64;
    let mut head = [0u8; 12];
    // A frame cut short at the end is left out.
    while at + 12 <= size {
        file.seek(SeekFrom::Start(at)).map_err(io)?;
        file.read_exact(&mut head).map_err(io)?;
        let len = u32::from_le_bytes(head[..4].try_into().unwrap_or_default());
        let epoch = i64::from_le_bytes(head[4..].try_into().unwrap_or_default());
        if len < 8 || at + 4 + len as u64 > size {
            break;
        }
        frames.push(Frame { at: at + 12, len: len - 8, epoch });
        at += 4 + len as u64;
    }
    Ok(Scan { header, frames, end: at })
}

/// Keeps a second kEye from writing to the same file.
fn lock(file: &File, shown: &str) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: flock on a descriptor that is open; it ends with the file.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!("{shown}: another kEye is recording to it"));
    }
    Ok(())
}

/// Renames `path` to `path.1`, `path.1` to `path.2` and so on, up to the
/// first number that is free; when none is, the oldest file is replaced.
fn move_on(path: &Path) -> Result<(), String> {
    let nth = |n: u64| {
        let mut p = path.as_os_str().to_owned();
        if n > 0 {
            p.push(format!(".{n}"));
        }
        PathBuf::from(p)
    };
    let last = PARTS - 1;
    let to = (1..=last).find(|&n| nth(n).symlink_metadata().is_err()).unwrap_or(last);
    // Only ever a recording: `night.3` may be something else of theirs.
    let oldest = nth(to);
    if oldest.symlink_metadata().is_ok() {
        let mut magic = [0u8; 7];
        let ours = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&oldest)
            .and_then(|mut f| f.read_exact(&mut magic));
        if ours.is_err() || magic != *MAGIC {
            return Err(format!("{} is in the way and is not a kEye recording", crate::config::tilde(&oldest)));
        }
    }
    for n in (0..to).rev() {
        std::fs::rename(nth(n), nth(n + 1)).map_err(|e| format!("{}: {e}", crate::config::tilde(&nth(n + 1))))?;
    }
    Ok(())
}

impl Player {
    /// Opens a recording and finds its frames.
    pub fn open(path: &Path) -> Result<Self, String> {
        let shown = crate::config::tilde(path);
        let mut file = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
        let Scan { header, frames, .. } = scan(&mut file, &shown).map_err(Unreadable::text)?;
        if frames.is_empty() {
            return Err(format!("{shown} has no samples"));
        }
        Ok(Player { file, header, shown, frames, pos: 0 })
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// When frame `i` was taken, Unix seconds.
    pub fn epoch(&self, i: usize) -> i64 {
        self.frames.get(i).map_or(0, |f| f.epoch)
    }

    pub fn interval(&self) -> Duration {
        Duration::from_millis(self.header.interval_ms.clamp(100, 60_000))
    }

    fn read(&mut self, i: usize) -> Result<Snapshot, String> {
        let f = self.frames[i];
        let mut buf = vec![0u8; f.len as usize];
        self.file.seek(SeekFrom::Start(f.at)).map_err(|e| e.to_string())?;
        self.file.read_exact(&mut buf).map_err(|e| e.to_string())?;
        decode(&buf)
    }

    /// Shows frame `target` in `snap`, which shows [`Player::pos`] (or
    /// nothing yet, when `fresh`).
    pub fn seek(&mut self, target: usize, snap: &mut Snapshot, fresh: bool) -> Result<(), String> {
        let target = target.min(self.len() - 1);
        let keep = crate::history::HISTORY;
        if !fresh && target == self.pos + 1 {
            let mut next = self.read(target)?;
            walk(Op::Grow, snap, &mut next);
            *snap = next;
        } else if !fresh && target < self.pos && snap.cpu.history.len() >= self.pos - target + keep {
            // Back a little: drop the newest samples instead of reading
            // the frames before again.
            let mut next = self.read(target)?;
            walk(Op::Back(self.pos - target), snap, &mut next);
            *snap = next;
        } else if fresh || target != self.pos {
            let start = target.saturating_sub(rebuild_from());
            let mut cur = self.read(start)?;
            for i in start + 1..=target {
                let mut next = self.read(i)?;
                walk(Op::Grow, &cur, &mut next);
                cur = next;
            }
            *snap = cur;
        }
        self.pos = target;
        Ok(())
    }

    /// The frame `secs` from the one shown, by time, not by count: frames
    /// can be missing where kEye was not running.
    pub fn by_time(&self, secs: i64) -> usize {
        let want = self.epoch(self.pos) + secs;
        let i = self.frames.partition_point(|f| f.epoch < want);
        if secs < 0 {
            // The last frame at or before `want`, but at least one back.
            let j = self.frames.partition_point(|f| f.epoch <= want);
            j.saturating_sub(1).min(self.pos.saturating_sub(1))
        } else {
            i.max(self.pos + 1).min(self.len() - 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tick: u64) -> Snapshot {
        crate::demo::snapshot(tick, format!("14:32:{:02}", tick % 60))
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("keye-rec-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("r.keye")
    }

    #[test]
    fn a_snapshot_survives_the_round_trip() {
        let s = frame(5);
        let back = decode(&encode(&s).unwrap()).unwrap();
        assert_eq!(back.clock, s.clock);
        assert_eq!(back.procs.list.len(), s.procs.list.len());
        assert_eq!(back.procs.list[0].cmd, s.procs.list[0].cmd);
        assert_eq!(back.alerts.list.len(), s.alerts.list.len());
        assert_eq!(back.alerts.list[0].parents, s.alerts.list[0].parents);
        // Histories keep their newest sample only.
        assert_eq!(back.cpu.history.len(), 1);
        assert_eq!(back.cpu.history.newest(), s.cpu.history.newest());
        // &'static str labels come back.
        let g = back.gpu.as_ref().unwrap();
        assert_eq!(g.engines[0].label, s.gpu.as_ref().unwrap().engines[0].label);
    }

    #[test]
    fn records_and_plays_back_with_histories() {
        let path = tmp("play");
        let mut r = Recorder::create(&path, Duration::from_secs(1), "box").unwrap();
        let frames: Vec<Snapshot> = (0..80).map(frame).collect();
        for (i, f) in frames.iter().enumerate() {
            r.write(f, 1_800_000_000 + i as i64);
        }
        assert_eq!(r.frames, 80);
        assert!(Recorder::create(&path, Duration::from_secs(1), "box").err().unwrap().contains("exists"));

        let mut p = Player::open(&path).unwrap();
        assert_eq!((p.len(), p.header.host.as_str(), p.interval()), (80, "box", Duration::from_secs(1)));
        let mut snap = Snapshot::default();
        p.seek(0, &mut snap, true).unwrap();
        for i in 1..80 {
            p.seek(i, &mut snap, false).unwrap();
        }
        assert_eq!(snap.clock, frames[79].clock);
        // 80 frames grew 80 samples, the newest the last frame's.
        assert_eq!(snap.cpu.history.len(), 80);
        assert_eq!(snap.cpu.history.newest(), frames[79].cpu.history.newest());
        assert_eq!(snap.cpu.history.at_age(10), frames[69].cpu.history.newest());

        // Back by dropping samples, and by reading again: the same.
        p.seek(75, &mut snap, false).unwrap();
        assert_eq!(snap.clock, frames[75].clock);
        assert_eq!(snap.cpu.history.newest(), frames[75].cpu.history.newest());
        let mut again = Snapshot::default();
        p.seek(75, &mut again, true).unwrap();
        assert_eq!(again.cpu.history.len(), 76);
        assert_eq!(again.cpu.history.at_age(5), snap.cpu.history.at_age(5));

        // A jump by time.
        p.seek(10, &mut snap, false).unwrap();
        assert_eq!(p.by_time(30), 40);
        assert_eq!(p.by_time(-5), 5);
        assert_eq!(p.by_time(-60), 0);
    }

    #[test]
    fn a_frame_cut_short_is_left_out() {
        let path = tmp("cut");
        let mut r = Recorder::create(&path, Duration::from_secs(1), "box").unwrap();
        for i in 0..3 {
            r.write(&frame(i), i as i64);
        }
        drop(r);
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 10).unwrap();
        assert_eq!(Player::open(&path).unwrap().len(), 2);
    }

    #[test]
    fn other_files_are_refused() {
        let path = tmp("other");
        std::fs::write(&path, b"hello, not a recording").unwrap();
        assert!(Player::open(&path).err().unwrap().contains("not a kEye recording"));
        let mut bad = MAGIC.to_vec();
        bad.extend([FORMAT + 1, 0, 0, 0, 0]);
        std::fs::write(&path, &bad).unwrap();
        assert!(Player::open(&path).err().unwrap().contains("format"));
        // A daemon does not take over a file that is not a recording.
        std::fs::write(&path, b"notes").unwrap();
        assert!(Recorder::keep(&path, SEC, "box", None).err().unwrap().contains("not a kEye recording"));
        assert_eq!(std::fs::read(&path).unwrap(), b"notes");
    }

    const SEC: Duration = Duration::from_secs(1);

    fn epochs(path: &Path) -> Vec<i64> {
        let p = Player::open(path).unwrap();
        (0..p.len()).map(|i| p.epoch(i)).collect()
    }

    /// `path` with `.n` at its end.
    fn part(path: &Path, n: u32) -> PathBuf {
        PathBuf::from(format!("{}.{n}", path.display()))
    }

    #[test]
    fn another_version_with_this_format_plays() {
        let path = tmp("version");
        let mut r =
            Recorder::start(&path, Header { version: "0.0.9".into(), ..Recorder::header(SEC, "box") }, None).unwrap();
        r.write(&frame(1), 7);
        assert_eq!(epochs(&path), [7]);
        assert_eq!(Player::open(&path).unwrap().header.version, "0.0.9");
    }

    #[test]
    fn a_daemon_goes_on_after_a_restart() {
        let path = tmp("restart");
        let mut r = Recorder::keep(&path, SEC, "box", None).unwrap();
        r.write(&frame(1), 1);
        r.write(&frame(2), 2);
        assert!(Recorder::keep(&path, SEC, "box", None).err().unwrap().contains("another kEye"));
        drop(r);
        // Killed in the middle of a frame.
        let len = std::fs::metadata(&path).unwrap().len();
        File::options().write(true).open(&path).unwrap().set_len(len - 10).unwrap();
        let mut r = Recorder::keep(&path, SEC, "box", None).unwrap();
        r.write(&frame(3), 3);
        assert_eq!((r.frames, r.bytes), (2, std::fs::metadata(&path).unwrap().len()));
        drop(r);
        assert_eq!(epochs(&path), [1, 3]);
        let mut snap = Snapshot::default();
        Player::open(&path).unwrap().seek(1, &mut snap, true).unwrap();
        assert_eq!(snap.clock, frame(3).clock);

        // Cut off before anything was written: used as if new.
        let empty = path.with_file_name("empty.keye");
        std::fs::write(&empty, b"").unwrap();
        Recorder::keep(&empty, SEC, "box", None).unwrap().write(&frame(9), 9);
        assert_eq!(epochs(&empty), [9]);

        // Another interval is another recording; the first one is kept.
        let mut r = Recorder::keep(&path, SEC * 5, "box", None).unwrap();
        r.write(&frame(4), 4);
        assert_eq!((epochs(&path), epochs(&part(&path, 1))), (vec![4], vec![1, 3]));
        drop(r);
        // So is one in a format this kEye does not read.
        let mut other = std::fs::read(&path).unwrap();
        other[7] = FORMAT + 1;
        std::fs::write(&path, &other).unwrap();
        let mut r = Recorder::keep(&path, SEC * 5, "box", None).unwrap();
        r.write(&frame(5), 5);
        assert_eq!((epochs(&path), epochs(&part(&path, 2))), (vec![5], vec![1, 3]));
        assert_eq!(std::fs::read(part(&path, 1)).unwrap(), other);
    }

    #[test]
    fn a_daemons_files_stay_within_the_limit() {
        let path = tmp("limit");
        let frame = frame(1);
        let limit = 10 * (encode(&frame).unwrap().len() as u64 + 12) + 400;
        let mut r = Recorder::keep(&path, SEC, "box", Some(limit)).unwrap();
        for i in 0..30 {
            r.write(&frame, i);
        }
        assert_eq!(r.error, None);
        assert_eq!((epochs(&path), epochs(&part(&path, 3))), (vec![28, 29], vec![22, 23]));
        assert!(!part(&path, 4).exists());
        let all: u64 =
            std::fs::read_dir(path.parent().unwrap()).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum();
        assert!(all <= limit, "{all} > {limit}");
        // Something else under the oldest one's name is not deleted.
        std::fs::write(part(&path, 3), "notes").unwrap();
        r.write(&frame, 30);
        assert!(r.error.as_deref().unwrap().contains("in the way"), "{:?}", r.error);
        assert_eq!(std::fs::read(part(&path, 3)).unwrap(), b"notes");
        assert_eq!(epochs(&path), [28, 29]);
    }

    #[test]
    #[ignore = "needs sudo"]
    fn as_root_recordings_are_the_users_or_stay_roots() {
        let s = write::tests::Sudo::new("record");
        let mine = s.user.join("r.keye");
        Recorder::create(&mine, SEC, "box").unwrap();
        assert_eq!(s.owner(&mine), s.ids);
        Recorder::keep(&mine, SEC, "box", None).unwrap();
        Recorder::keep(&mine, SEC * 2, "box", None).unwrap();
        assert_eq!(s.owner(&part(&mine, 1)), s.ids);
        // Planted where kEye records: never followed.
        s.plant("link.keye", &s.root.join("secret"));
        s.plant("new.keye", &s.root.join("new"));
        assert!(Recorder::keep(&s.user.join("link.keye"), SEC, "box", None).is_err());
        assert!(Recorder::keep(&s.user.join("new.keye"), SEC, "box", None).is_err());
        assert!(Recorder::create(&s.user.join("new.keye"), SEC, "box").is_err());
        s.assert_untouched();
        // A folder of root's that the command line names.
        let roots = s.root.join("night.keye");
        Recorder::keep(&roots, SEC, "box", None).unwrap();
        Recorder::keep(&roots, SEC * 2, "box", None).unwrap();
        assert_eq!((s.owner(&roots), s.owner(&part(&roots, 1))), ((0, 0), (0, 0)));
    }

    /// Goes red when the snapshot's layout changes: files recorded before
    /// can't be read any more, and [`FORMAT`] has to say so.
    #[test]
    fn the_format_number_goes_up_with_the_snapshots_layout() {
        use serde_reflection::{Samples, Tracer, TracerConfig};
        let mut tracer = Tracer::new(TracerConfig::default());
        let samples = Samples::new();
        tracer.trace_type::<Snapshot>(&samples).unwrap();
        // Of an enum inside, that reaches the first variant only. `registry`
        // below names the ones missing here.
        macro_rules! enums {
            ($($t:ty),* $(,)?) => { $(tracer.trace_type::<$t>(&samples).unwrap();)* };
        }
        use crate::state::*;
        enums!(
            Scope, TimelineKind, Weight, GroupKind, EncLevel, Mark, Severity, AlertSource, Health, ExitStatus, Probes,
            Result<u64, String>,
        );
        let layout = format!("{:?}", tracer.registry().unwrap());
        // FNV-1a.
        let hash =
            layout.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
        assert_eq!(
            (FORMAT, hash),
            (2, 0x84bf_a955_0c70_09a8),
            "the snapshot changed. If a field was added, removed, moved or changed its type, raise FORMAT; \
             then put the new pair here. (If something was only renamed, the hash alone is enough.)"
        );
    }
}
