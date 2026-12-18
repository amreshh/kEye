//! Country lookups in a MaxMind DB file (DB-IP Lite or GeoLite2
//! country, `.mmdb`), read through a read-only memory map: only the pages
//! a lookup touches are read. Every read is bounds-checked, so a damaged
//! file gives no answer instead of a crash.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";

struct Mmap {
    ptr: *mut libc::c_void,
    len: usize,
}

// SAFETY: a private read-only mapping; nothing writes through it.
unsafe impl Send for Mmap {}
// SAFETY: as above.
unsafe impl Sync for Mmap {}

impl Mmap {
    fn open(path: &Path) -> std::io::Result<Mmap> {
        use std::os::fd::AsRawFd;
        let f = std::fs::File::open(path)?;
        let len = f.metadata()?.len() as usize;
        if len == 0 {
            return Err(std::io::Error::other("empty file"));
        }
        // SAFETY: a fresh read-only private mapping of an open file.
        let ptr =
            unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_PRIVATE, f.as_raw_fd(), 0) };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Mmap { ptr, len })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is `len` bytes and lives as long as self.
        unsafe { std::slice::from_raw_parts(self.ptr.cast(), self.len) }
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        // SAFETY: unmapping what open() mapped.
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

enum Bytes {
    Map(Mmap),
    #[cfg(test)]
    Vec(Vec<u8>),
}

impl Bytes {
    fn get(&self) -> &[u8] {
        match self {
            Bytes::Map(m) => m.bytes(),
            #[cfg(test)]
            Bytes::Vec(v) => v,
        }
    }
}

pub struct GeoIp {
    bytes: Bytes,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    tree_size: usize,
    /// Where the data section starts.
    data: usize,
    /// The node IPv4 addresses start from in an IPv6 tree.
    v4_start: u32,
    pub db_type: String,
    pub build_epoch: u64,
    cache: HashMap<IpAddr, Option<[u8; 2]>>,
}

/// A decoded value: only what country lookups need.
#[derive(Debug, PartialEq)]
enum Val {
    Str(String),
    Uint(u64),
    Map(usize, usize),
    Other,
}

impl GeoIp {
    pub fn open(path: &Path) -> Result<GeoIp, String> {
        let map = Mmap::open(path).map_err(|e| e.to_string())?;
        GeoIp::new(Bytes::Map(map))
    }

    #[cfg(test)]
    pub(crate) fn from_vec(v: Vec<u8>) -> Result<GeoIp, String> {
        GeoIp::new(Bytes::Vec(v))
    }

    fn new(bytes: Bytes) -> Result<GeoIp, String> {
        let b = bytes.get();
        // The metadata follows the last marker, in the last 128 KiB.
        let from = b.len().saturating_sub(128 * 1024);
        let at = b[from..]
            .windows(MARKER.len())
            .rposition(|w| w == MARKER)
            .map(|i| from + i + MARKER.len())
            .ok_or("not a MaxMind DB file (no metadata)")?;
        let mut g = GeoIp {
            bytes,
            node_count: 0,
            record_size: 0,
            ip_version: 0,
            tree_size: 0,
            data: 0,
            v4_start: 0,
            db_type: String::new(),
            build_epoch: 0,
            cache: HashMap::new(),
        };
        // Metadata offsets are from its own start.
        let meta = |g: &GeoIp, key: &str| -> Option<Val> {
            let (Val::Map(n, mut off), _) = g.decode(at, at)? else { return None };
            for _ in 0..n {
                let (k, next) = g.decode(off, at)?;
                let (v, after) = g.decode(next, at)?;
                if k == Val::Str(key.into()) {
                    return Some(v);
                }
                off = after;
            }
            None
        };
        let uint = |g: &GeoIp, key: &str| match meta(g, key) {
            Some(Val::Uint(n)) => Some(n),
            _ => None,
        };
        g.node_count = uint(&g, "node_count").ok_or("metadata: no node_count")? as u32;
        g.record_size = uint(&g, "record_size").ok_or("metadata: no record_size")? as u16;
        g.ip_version = uint(&g, "ip_version").unwrap_or(6) as u16;
        if uint(&g, "binary_format_major_version") != Some(2) {
            return Err("unsupported MaxMind DB version".into());
        }
        if !matches!(g.record_size, 24 | 28 | 32) {
            return Err(format!("unsupported record size {}", g.record_size));
        }
        g.db_type = match meta(&g, "database_type") {
            Some(Val::Str(s)) => s,
            _ => String::new(),
        };
        g.build_epoch = uint(&g, "build_epoch").unwrap_or(0);
        g.tree_size = g.node_count as usize * g.record_size as usize / 4;
        g.data = g.tree_size + 16;
        if g.data > g.bytes.get().len() {
            return Err("the search tree is longer than the file".into());
        }
        if g.ip_version == 6 {
            let mut node = 0;
            for _ in 0..96 {
                if node >= g.node_count {
                    break;
                }
                node = g.record(node, 0).ok_or("damaged search tree")?;
            }
            g.v4_start = node;
        }
        Ok(g)
    }

    fn record(&self, node: u32, bit: u8) -> Option<u32> {
        let b = self.bytes.get();
        let size = self.record_size as usize;
        let base = node as usize * size / 4;
        let n = b.get(base..base + size / 4)?;
        Some(match (size, bit) {
            (24, 0) => u32::from_be_bytes([0, n[0], n[1], n[2]]),
            (24, _) => u32::from_be_bytes([0, n[3], n[4], n[5]]),
            (28, 0) => u32::from_be_bytes([(n[3] & 0xF0) >> 4, n[0], n[1], n[2]]),
            (28, _) => u32::from_be_bytes([n[3] & 0x0F, n[4], n[5], n[6]]),
            (_, 0) => u32::from_be_bytes([n[0], n[1], n[2], n[3]]),
            _ => u32::from_be_bytes([n[4], n[5], n[6], n[7]]),
        })
    }

    /// The value at `off` and the offset after it; pointers are offsets
    /// from `base` (the data section, or the metadata).
    fn decode(&self, off: usize, base: usize) -> Option<(Val, usize)> {
        self.dec(off, base, 0)
    }

    fn dec(&self, off: usize, base: usize, depth: u8) -> Option<(Val, usize)> {
        // Real records nest a few levels; a damaged file could loop.
        if depth > 16 {
            return None;
        }
        let b = self.bytes.get();
        let ctrl = *b.get(off)?;
        let mut p = off + 1;
        let mut kind = ctrl >> 5;
        if kind == 1 {
            // A pointer: follow it, but continue after the pointer.
            let ss = (ctrl >> 3) & 3;
            let v = (ctrl & 7) as usize;
            let bytes = b.get(p..p + ss as usize + 1)?;
            let target = match ss {
                0 => (v << 8) | bytes[0] as usize,
                1 => ((v << 16) | (bytes[0] as usize) << 8 | bytes[1] as usize) + 2048,
                2 => ((v << 24) | (bytes[0] as usize) << 16 | (bytes[1] as usize) << 8 | bytes[2] as usize) + 526_336,
                _ => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
            };
            let at = base.checked_add(target)?;
            // A pointer to a pointer is not allowed.
            if b.get(at)? >> 5 == 1 {
                return None;
            }
            let (val, _) = self.dec(at, base, depth + 1)?;
            return Some((val, p + ss as usize + 1));
        }
        if kind == 0 {
            kind = 7 + *b.get(p)?;
            p += 1;
        }
        let mut size = (ctrl & 0x1f) as usize;
        match size {
            29 => {
                size = 29 + *b.get(p)? as usize;
                p += 1;
            }
            30 => {
                size = 285 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
                p += 2;
            }
            31 => {
                size = 65_821 + u32::from_be_bytes([0, *b.get(p)?, *b.get(p + 1)?, *b.get(p + 2)?]) as usize;
                p += 3;
            }
            _ => {}
        }
        match kind {
            2 => {
                let s = b.get(p..p + size)?;
                Some((Val::Str(String::from_utf8_lossy(s).into_owned()), p + size))
            }
            5 | 6 | 9 | 10 => {
                let s = b.get(p..p + size)?;
                let n = s.iter().take(8).fold(0u64, |acc, &x| (acc << 8) | x as u64);
                Some((Val::Uint(n), p + size))
            }
            7 => {
                // Skip the pairs to find where the map ends.
                let mut q = p;
                for _ in 0..size * 2 {
                    q = self.dec(q, base, depth + 1)?.1;
                }
                Some((Val::Map(size, p), q))
            }
            11 => {
                let mut q = p;
                for _ in 0..size {
                    q = self.dec(q, base, depth + 1)?.1;
                }
                Some((Val::Other, q))
            }
            3 => Some((Val::Other, p + 8)),
            15 => Some((Val::Other, p + 4)),
            14 => Some((Val::Other, p)),
            4 | 8 => Some((Val::Other, p + size)),
            _ => None,
        }
    }

    /// The value for `key` in the map at `off`.
    fn field(&self, map: (usize, usize), key: &str) -> Option<Val> {
        let (n, mut off) = map;
        for _ in 0..n {
            let (k, next) = self.decode(off, self.data)?;
            let (v, after) = self.decode(next, self.data)?;
            if matches!(&k, Val::Str(s) if s == key) {
                return Some(v);
            }
            off = after;
        }
        None
    }

    fn find(&self, ip: IpAddr) -> Option<usize> {
        let (bits, node0): (u128, u32) = match ip {
            IpAddr::V4(a) => ((u32::from(a) as u128) << 96, if self.ip_version == 6 { self.v4_start } else { 0 }),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => return self.find(IpAddr::V4(v4)),
                None if self.ip_version == 4 => return None,
                None => (u128::from(a), 0),
            },
        };
        let count = if matches!(ip, IpAddr::V4(_)) { 32 } else { 128 };
        let mut node = node0;
        for i in 0..count {
            if node >= self.node_count {
                break;
            }
            let bit = ((bits >> (127 - i)) & 1) as u8;
            node = self.record(node, bit)?;
        }
        if node <= self.node_count {
            return None;
        }
        let off = (node - self.node_count) as usize - 16;
        self.data.checked_add(off)
    }

    /// The two-letter country code, or `None` when the database has none.
    pub fn country(&mut self, ip: IpAddr) -> Option<String> {
        if let Some(cc) = self.cache.get(&ip) {
            return cc.map(|c| String::from_utf8_lossy(&c).into_owned());
        }
        let cc = self.lookup(ip);
        if self.cache.len() >= 4096 {
            self.cache.clear();
        }
        self.cache.insert(ip, cc);
        cc.map(|c| String::from_utf8_lossy(&c).into_owned())
    }

    fn lookup(&self, ip: IpAddr) -> Option<[u8; 2]> {
        let off = self.find(ip)?;
        let (Val::Map(n, p), _) = self.decode(off, self.data)? else { return None };
        for key in ["country", "registered_country"] {
            if let Some(Val::Map(n2, p2)) = self.field((n, p), key)
                && let Some(Val::Str(code)) = self.field((n2, p2), "iso_code")
                && let [a, b] = code.as_bytes()
            {
                return Some([*a, *b]);
            }
        }
        // DB-IP's country-only files keep the code at the top level too.
        match self.field((n, p), "country_code") {
            Some(Val::Str(code)) if code.len() == 2 => code.as_bytes().try_into().ok(),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn s(out: &mut Vec<u8>, text: &str) {
        assert!(text.len() < 29);
        out.push(0x40 | text.len() as u8);
        out.extend_from_slice(text.as_bytes());
    }

    fn uint(out: &mut Vec<u8>, kind: u8, v: u64, width: usize) {
        let bytes = &v.to_be_bytes()[8 - width..];
        if kind <= 7 {
            out.push(kind << 5 | width as u8);
        } else {
            out.push(width as u8);
            out.push(kind - 7);
        }
        out.extend_from_slice(bytes);
    }

    /// A tiny IPv6 database: 203.0.113.0/24 is US, 198.51.100.0/24 NL
    /// (through a pointer to a shared record), 2001:db8::/32 DE.
    pub(crate) fn db(record_size: u16) -> Vec<u8> {
        // The tree: one node per bit along each prefix's path.
        let mut nodes: Vec<[Option<u32>; 2]> = vec![[None, None]];
        let mut leaves: Vec<(usize, u8, usize)> = Vec::new();
        let prefixes: [(u128, u32, usize); 3] =
            [(0xCB00_7100, 96 + 24, 0), (0xC633_6400, 96 + 24, 1), (0x2001_0db8u128 << 96, 32, 2)];
        for (addr, len, data) in prefixes {
            let mut node = 0usize;
            for i in 0..len - 1 {
                let bit = ((addr >> (127 - i)) & 1) as usize;
                node = match nodes[node][bit] {
                    Some(n) => n as usize,
                    None => {
                        nodes.push([None, None]);
                        let n = nodes.len() - 1;
                        nodes[node][bit] = Some(n as u32);
                        n
                    }
                };
            }
            let bit = ((addr >> (127 - (len - 1))) & 1) as u8;
            leaves.push((node, bit, data));
        }
        // Data: three records; the second points at a string in the first.
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for cc in ["US", "NL", "DE"] {
            offsets.push(data.len());
            data.push(0xE1); // map, 1 pair
            s(&mut data, "country");
            data.push(0xE1);
            if cc == "NL" {
                // A pointer to the key "iso_code" in the first record.
                data.push(0x20);
                data.push(10);
            } else {
                s(&mut data, "iso_code");
            }
            s(&mut data, cc);
        }
        let count = nodes.len() as u32;
        let mut out = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            let rec = |bit: u8| -> u32 {
                if let Some(&(_, _, d)) = leaves.iter().find(|l| l.0 == i && l.1 == bit) {
                    return count + 16 + offsets[d] as u32;
                }
                n[bit as usize].unwrap_or(count)
            };
            let (l, r) = (rec(0), rec(1));
            match record_size {
                24 => {
                    out.extend_from_slice(&l.to_be_bytes()[1..]);
                    out.extend_from_slice(&r.to_be_bytes()[1..]);
                }
                28 => {
                    out.extend_from_slice(&l.to_be_bytes()[1..]);
                    out.push(((l >> 24) as u8) << 4 | (r >> 24) as u8);
                    out.extend_from_slice(&r.to_be_bytes()[1..]);
                }
                _ => {
                    out.extend_from_slice(&l.to_be_bytes());
                    out.extend_from_slice(&r.to_be_bytes());
                }
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(MARKER);
        out.push(0xE0 | 6); // map, 6 pairs
        s(&mut out, "node_count");
        uint(&mut out, 6, count as u64, 4);
        s(&mut out, "record_size");
        uint(&mut out, 5, record_size as u64, 2);
        s(&mut out, "ip_version");
        uint(&mut out, 5, 6, 2);
        s(&mut out, "binary_format_major_version");
        uint(&mut out, 5, 2, 2);
        s(&mut out, "database_type");
        s(&mut out, "DBIP-Country-Lite");
        s(&mut out, "build_epoch");
        uint(&mut out, 9, 1_765_000_000, 8);
        out
    }

    #[test]
    fn looks_up_countries() {
        for size in [24, 28, 32] {
            let mut g = GeoIp::from_vec(db(size)).unwrap();
            assert_eq!(g.db_type, "DBIP-Country-Lite");
            assert_eq!(g.build_epoch, 1_765_000_000);
            let cc = |g: &mut GeoIp, ip: &str| g.country(ip.parse().unwrap());
            assert_eq!(cc(&mut g, "203.0.113.42").as_deref(), Some("US"), "record size {size}");
            assert_eq!(cc(&mut g, "198.51.100.7").as_deref(), Some("NL"));
            assert_eq!(cc(&mut g, "::ffff:203.0.113.1").as_deref(), Some("US"));
            assert_eq!(cc(&mut g, "2001:db8::1").as_deref(), Some("DE"));
            assert_eq!(cc(&mut g, "203.0.114.1"), None);
            assert_eq!(cc(&mut g, "8.8.8.8"), None);
        }
    }

    #[test]
    fn survives_loops() {
        // The first record's "country" value becomes a pointer back to
        // the record itself.
        let data = GeoIp::from_vec(db(24)).unwrap().data;
        let mut v = db(24);
        assert_eq!(&v[data..data + 2], &[0xE1, 0x47]);
        v[data + 9] = 0x20;
        v[data + 10] = 0;
        let mut g = GeoIp::from_vec(v).unwrap();
        assert_eq!(g.country("203.0.113.42".parse().unwrap()), None);
        assert_eq!(g.country("2001:db8::1".parse().unwrap()).as_deref(), Some("DE"));
    }

    #[test]
    fn refuses_other_files() {
        assert!(GeoIp::from_vec(b"hello".to_vec()).is_err());
        let mut broken = db(24);
        let cut = broken.len() / 3;
        broken.drain(..cut);
        // Whatever it says, it must not panic.
        if let Ok(mut g) = GeoIp::from_vec(broken) {
            let _ = g.country("203.0.113.42".parse().unwrap());
        }
    }
}
