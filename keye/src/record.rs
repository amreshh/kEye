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
//! The format is kEye's own snapshot, so a recording plays in the kEye
//! version that made it; another version says so instead of guessing.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

use crate::history::{History, Ring};
use crate::state::Snapshot;

/// The file's first bytes; the last is the format's number.
const MAGIC: &[u8; 8] = b"KEYEREC\x01";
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
    postcard::from_bytes(&raw).map_err(|e| format!("a frame kEye cannot read ({e})"))
}

pub struct Recorder {
    file: File,
    /// The path as shown: `~/keye.rec`.
    pub shown: String,
    pub frames: u64,
    pub bytes: u64,
    /// Why recording stopped; nothing more is written after.
    pub error: Option<String>,
}

impl Recorder {
    /// Starts a new recording at `path`; an existing file is left alone.
    pub fn create(path: &Path, interval: Duration, host: &str) -> Result<Self, String> {
        let shown = crate::config::tilde(path);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            // Snapshots hold command lines: only the owner reads them.
            .mode(0o600)
            .open(path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => format!("{shown} exists: kEye does not record over a file"),
                _ => format!("{shown}: {e}"),
            })?;
        crate::reports::give_to_invoker(path);
        let header = Header {
            version: crate::ui::VERSION.to_string(),
            interval_ms: interval.as_millis() as u64,
            host: host.to_string(),
            started: crate::fmt::now_epoch(),
        };
        let h = postcard::to_allocvec(&header).map_err(|e| e.to_string())?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(h.len() as u32).to_le_bytes());
        out.extend_from_slice(&h);
        file.write_all(&out).map_err(|e| format!("{shown}: {e}"))?;
        Ok(Recorder { file, shown, frames: 0, bytes: out.len() as u64, error: None })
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

impl Player {
    /// Opens a recording and finds its frames.
    pub fn open(path: &Path) -> Result<Self, String> {
        let shown = crate::config::tilde(path);
        let mut file = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic).map_err(|_| format!("{shown} is not a kEye recording"))?;
        if magic[..7] != MAGIC[..7] {
            return Err(format!("{shown} is not a kEye recording"));
        }
        if magic[7] != MAGIC[7] {
            return Err(format!("{shown} is a recording format this kEye does not read"));
        }
        let mut len = [0u8; 4];
        file.read_exact(&mut len).map_err(|_| format!("{shown} is cut short"))?;
        let hlen = u32::from_le_bytes(len) as usize;
        if hlen > 4096 {
            return Err(format!("{shown} has a damaged header"));
        }
        let mut h = vec![0u8; hlen];
        file.read_exact(&mut h).map_err(|_| format!("{shown} is cut short"))?;
        let header: Header = postcard::from_bytes(&h).map_err(|_| format!("{shown} has a damaged header"))?;
        if header.version != crate::ui::VERSION {
            return Err(format!(
                "{shown} was recorded by kEye {}; this is {}: play it with that version",
                header.version,
                crate::ui::VERSION
            ));
        }
        let mut frames = Vec::new();
        let mut at = 12 + hlen as u64;
        let mut head = [0u8; 12];
        // A frame cut short at the end is left out.
        while at + 12 <= size {
            file.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
            file.read_exact(&mut head).map_err(|e| e.to_string())?;
            let len = u32::from_le_bytes(head[..4].try_into().unwrap_or_default());
            let epoch = i64::from_le_bytes(head[4..].try_into().unwrap_or_default());
            if len < 8 || at + 4 + len as u64 > size {
                break;
            }
            frames.push(Frame { at: at + 12, len: len - 8, epoch });
            at += 4 + len as u64;
        }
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
    /// can be missing where kEye was paused.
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
        bad[7] = 9;
        std::fs::write(&path, &bad).unwrap();
        assert!(Player::open(&path).err().unwrap().contains("format"));
    }
}
