//! Reading small kernel files cheaply.
//!
//! System-wide files (`/proc/stat`, `/proc/meminfo`, sysfs counters) stay
//! open and are re-read from offset 0 with `pread`, which regenerates their
//! contents. Per-process files are opened relative to a `/proc` directory
//! descriptor, which skips the path walk from `/`.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;

/// Reads all of `file` from offset 0 into `buf`.
pub fn read_all_at(file: &File, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    let mut off = 0usize;
    loop {
        if buf.capacity() - off < 512 {
            buf.reserve(buf.capacity().max(4096));
        }
        buf.resize(buf.capacity(), 0);
        let n = file.read_at(&mut buf[off..], off as u64)?;
        off += n;
        if n == 0 {
            break;
        }
    }
    buf.truncate(off);
    Ok(())
}

/// A file kept open and re-read in full each time.
pub struct ProcFile {
    file: File,
    buf: Vec<u8>,
}

impl ProcFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(ProcFile { file: File::open(path)?, buf: Vec::with_capacity(4096) })
    }

    /// Opens `path`, or `None` if it cannot be opened.
    pub fn try_open(path: impl AsRef<Path>) -> Option<Self> {
        Self::open(path).ok()
    }

    pub fn read(&mut self) -> io::Result<&str> {
        read_all_at(&self.file, &mut self.buf)?;
        Ok(ascii(&self.buf))
    }

    /// The file's first value as a number (for sysfs counters).
    pub fn read_u64(&mut self) -> Option<u64> {
        self.read().ok()?.trim().parse().ok()
    }
}

/// Kernel text is ASCII; anything else (a process name, say) is shown
/// lossily rather than failing the whole read.
pub fn ascii(buf: &[u8]) -> &str {
    match std::str::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: from_utf8 validated everything up to valid_up_to().
            unsafe { std::str::from_utf8_unchecked(&buf[..e.valid_up_to()]) }
        }
    }
}

/// An open directory used as the base for relative opens.
pub struct Dir {
    fd: OwnedFd,
    path: Vec<u8>,
}

impl Dir {
    pub fn open(path: &CStr) -> io::Result<Self> {
        // SAFETY: path is NUL-terminated; the flags are valid.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by open and is owned by nobody else.
        Ok(Dir { fd: unsafe { OwnedFd::from_raw_fd(fd) }, path: Vec::with_capacity(64) })
    }

    /// Opens `rel` (e.g. `1234/stat`) below this directory.
    pub fn open_file(&mut self, rel: &str) -> io::Result<File> {
        self.path.clear();
        self.path.extend_from_slice(rel.as_bytes());
        self.path.push(0);
        let c = CStr::from_bytes_with_nul(&self.path).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: c is NUL-terminated and self.fd is an open directory.
        let fd = unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by openat.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Reads `rel` in full into `buf`.
    pub fn read(&mut self, rel: &str, buf: &mut Vec<u8>) -> io::Result<()> {
        let f = self.open_file(rel)?;
        read_all_at(&f, buf)
    }

    /// Reads at most `buf.len()` bytes of `rel`; returns the length read.
    pub fn read_prefix(&mut self, rel: &str, buf: &mut [u8]) -> io::Result<usize> {
        let f = self.open_file(rel)?;
        let mut off = 0;
        while off < buf.len() {
            let n = f.read_at(&mut buf[off..], off as u64)?;
            if n == 0 {
                break;
            }
            off += n;
        }
        Ok(off)
    }
}

/// `key:   123 kB` style lookups (meminfo, vmstat, /proc/pid/io).
pub fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?;
        let rest = rest.strip_prefix(':').unwrap_or(rest);
        if rest.starts_with(|c: char| c.is_ascii_whitespace()) || rest.is_empty() { Some(rest.trim()) } else { None }
    })
}

/// The first number in a field's value (`16303284 kB` → 16303284).
pub fn field_u64(text: &str, key: &str) -> Option<u64> {
    field(text, key)?.split_ascii_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_proc_files_repeatedly() {
        let mut f = ProcFile::open("/proc/self/stat").unwrap();
        let a = f.read().unwrap().to_string();
        let b = f.read().unwrap().to_string();
        assert!(a.starts_with(&std::process::id().to_string()));
        assert_eq!(a.split(' ').next(), b.split(' ').next());
    }

    #[test]
    fn large_files_are_read_completely() {
        let mut f = ProcFile::open("/proc/self/maps").unwrap();
        let s = f.read().unwrap().to_string();
        assert!(s.ends_with('\n'));
        assert!(s.lines().count() > 3);
    }

    #[test]
    fn relative_opens() {
        let mut d = Dir::open(c"/proc").unwrap();
        let mut buf = Vec::new();
        d.read(&format!("{}/stat", std::process::id()), &mut buf).unwrap();
        assert!(!buf.is_empty());
        let mut small = [0u8; 4];
        assert_eq!(d.read_prefix("self/stat", &mut small).unwrap(), 4);
    }

    #[test]
    fn fields() {
        let t = "MemTotal:       16303284 kB\nMemFree:  100 kB\nread_bytes: 4096\nMem: 1\n";
        assert_eq!(field_u64(t, "MemTotal"), Some(16303284));
        assert_eq!(field_u64(t, "MemFree"), Some(100));
        assert_eq!(field_u64(t, "read_bytes"), Some(4096));
        assert_eq!(field_u64(t, "Mem"), Some(1));
        assert_eq!(field_u64(t, "Missing"), None);
        // vmstat style: "pswpout 12"
        assert_eq!(field_u64("pswpin 3\npswpout 12\n", "pswpout"), Some(12));
    }

    #[test]
    fn invalid_utf8_is_cut() {
        assert_eq!(ascii(b"ok\xff\xfe"), "ok");
    }
}
