//! The threat-intel feed: IP addresses, networks and domains to alert
//! on, from a ThreatFox CSV export or a plain list (one IP, CIDR or
//! domain per line). Kept compact: sorted integers for addresses, merged
//! ranges for networks, and a name table for the malware families.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

use crate::config::FeedFormat;

#[derive(Default)]
pub struct Feed {
    v4: Vec<(u32, u16)>,
    v6: Vec<(u128, u16)>,
    /// Inclusive ranges, sorted and merged.
    nets4: Vec<(u32, u32, u16)>,
    nets6: Vec<(u128, u128, u16)>,
    /// Lower case, no trailing dot.
    domains: HashMap<String, u16>,
    /// SHA-256 hashes in the feed, as their first 8 bytes.
    pub hashes: Vec<u64>,
    /// Malware family names; 0 is "".
    names: Vec<String>,
    pub modified: Option<SystemTime>,
    /// Lines that were neither an address nor a domain.
    pub bad_lines: usize,
}

/// What matched, and the family it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub what: String,
    pub family: Option<String>,
}

impl Feed {
    pub fn load(path: &Path, format: FeedFormat) -> Result<Feed, String> {
        let text = std::fs::read(path).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&text);
        let mut feed = match format {
            FeedFormat::ThreatfoxCsv => Feed::threatfox(&text),
            FeedFormat::Plain => Feed::plain(&text),
        };
        feed.modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if feed.len() == 0 && feed.bad_lines > 0 {
            let hint = match format {
                FeedFormat::ThreatfoxCsv => "not a ThreatFox CSV? try format = \"plain\"",
                FeedFormat::Plain => "no IPs or domains; a ThreatFox export needs format = \"threatfox-csv\"",
            };
            return Err(hint.into());
        }
        Ok(feed)
    }

    /// IPs, networks and domains in it.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len() + self.nets4.len() + self.nets6.len() + self.domains.len()
    }

    fn name_id(&mut self, ids: &mut HashMap<String, u16>, name: &str) -> u16 {
        if name.is_empty() || self.names.len() >= u16::MAX as usize {
            return 0;
        }
        if self.names.is_empty() {
            self.names.push(String::new());
        }
        *ids.entry(name.to_string()).or_insert_with(|| {
            self.names.push(name.to_string());
            (self.names.len() - 1) as u16
        })
    }

    /// abuse.ch ThreatFox's CSV: `# comments`, then quoted fields
    /// separated by `, `: first_seen, id, ioc_value, ioc_type, threat_type,
    /// fk_malware, malware_alias, malware_printable, …
    pub fn threatfox(text: &str) -> Feed {
        let mut f = Feed::default();
        let mut ids = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields = csv_fields(line);
            if fields.len() < 4 {
                f.bad_lines += 1;
                continue;
            }
            let (value, kind) = (fields[2].trim(), fields[3].trim());
            let family = fields.get(7).or(fields.get(5)).map(|s| s.trim()).unwrap_or("");
            let id = f.name_id(&mut ids, family);
            match kind {
                "ip:port" => {
                    // `1.2.3.4:443`, `[2001:db8::1]:443`.
                    let host = match value.rsplit_once(':') {
                        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
                        _ => value,
                    };
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    if !f.add_ip(host, id) {
                        f.bad_lines += 1;
                    }
                }
                "domain" => f.add_domain(value, id),
                "url" => match url_host(value) {
                    Some(h) if h.parse::<IpAddr>().is_ok() => {
                        f.add_ip(&h, id);
                    }
                    Some(h) => f.add_domain(&h, id),
                    None => f.bad_lines += 1,
                },
                "sha256_hash" => match prefix(value) {
                    Some(p) => f.hashes.push(p),
                    None => f.bad_lines += 1,
                },
                // md5 and sha1: kEye hashes with SHA-256 only.
                _ => {}
            }
        }
        f.finish();
        f
    }

    /// One IP, CIDR or domain per line; `#` starts a comment.
    pub fn plain(text: &str) -> Feed {
        let mut f = Feed::default();
        for line in text.lines() {
            let item = line.split('#').next().unwrap_or("").trim();
            if item.is_empty() {
                continue;
            }
            // Hosts-file lines: `0.0.0.0 bad.example`.
            let item = match item.split_once(char::is_whitespace) {
                Some(("0.0.0.0" | "127.0.0.1" | "::" | "::1", host)) => host.trim(),
                _ => item,
            };
            if f.add_ip(item, 0) || f.add_net(item, 0) {
                continue;
            }
            if is_domain(item) {
                f.add_domain(item, 0);
            } else {
                f.bad_lines += 1;
            }
        }
        f.finish();
        f
    }

    fn add_ip(&mut self, s: &str, id: u16) -> bool {
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => self.v4.push((u32::from(a), id)),
            Ok(IpAddr::V6(a)) => match a.to_ipv4_mapped() {
                Some(v4) => self.v4.push((u32::from(v4), id)),
                None => self.v6.push((u128::from(a), id)),
            },
            Err(_) => return false,
        }
        true
    }

    fn add_net(&mut self, s: &str, id: u16) -> bool {
        let Some((base, bits)) = s.split_once('/') else { return false };
        let Ok(bits) = bits.parse::<u32>() else { return false };
        match base.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) if bits <= 32 => {
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                let lo = u32::from(a) & mask;
                self.nets4.push((lo, lo | !mask, id));
            }
            Ok(IpAddr::V6(a)) if bits <= 128 => {
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                let lo = u128::from(a) & mask;
                self.nets6.push((lo, lo | !mask, id));
            }
            _ => return false,
        }
        true
    }

    fn add_domain(&mut self, d: &str, id: u16) {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !d.is_empty() {
            self.domains.entry(d).or_insert(id);
        }
    }

    fn finish(&mut self) {
        self.v4.sort_unstable_by_key(|e| e.0);
        self.v4.dedup_by_key(|e| e.0);
        self.v6.sort_unstable_by_key(|e| e.0);
        self.v6.dedup_by_key(|e| e.0);
        merge(&mut self.nets4);
        merge(&mut self.nets6);
        self.hashes.sort_unstable();
        self.hashes.dedup();
        self.v4.shrink_to_fit();
        self.v6.shrink_to_fit();
        self.domains.shrink_to_fit();
    }

    fn family(&self, id: u16) -> Option<String> {
        self.names.get(id as usize).filter(|n| !n.is_empty()).cloned()
    }

    pub fn ip(&self, ip: IpAddr) -> Option<Hit> {
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let id = match ip {
            IpAddr::V4(a) => {
                let n = u32::from(a);
                exact(&self.v4, n).or_else(|| in_ranges(&self.nets4, n))
            }
            IpAddr::V6(a) => {
                let n = u128::from(a);
                exact(&self.v6, n).or_else(|| in_ranges(&self.nets6, n))
            }
        }?;
        Some(Hit { what: ip.to_string(), family: self.family(id) })
    }

    /// The domain or the nearest listed parent (`x.bad.example` matches
    /// `bad.example`).
    pub fn domain(&self, name: &str) -> Option<Hit> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut d = name.as_str();
        loop {
            if let Some(&id) = self.domains.get(d) {
                return Some(Hit { what: d.to_string(), family: self.family(id) });
            }
            // Stop before the top-level domain itself.
            match d.split_once('.') {
                Some((_, rest)) if rest.contains('.') => d = rest,
                _ => return None,
            }
        }
    }

    pub fn hash(&self, sha256: &[u8; 32]) -> bool {
        let p = u64::from_be_bytes(sha256[..8].try_into().unwrap_or_default());
        self.hashes.binary_search(&p).is_ok()
    }

    /// Bytes its tables take, for the Doctor screen.
    pub fn memory(&self) -> usize {
        self.v4.capacity() * 8
            + self.v6.capacity() * 32
            + self.nets4.capacity() * 12
            + self.nets6.capacity() * 48
            + self.domains.keys().map(|k| k.len() + 40).sum::<usize>()
            + self.hashes.capacity() * 8
    }
}

fn exact<T: Ord + Copy>(list: &[(T, u16)], v: T) -> Option<u16> {
    list.binary_search_by(|e| e.0.cmp(&v)).ok().map(|i| list[i].1)
}

fn in_ranges<T: Ord + Copy>(ranges: &[(T, T, u16)], v: T) -> Option<u16> {
    // The last range starting at or before v.
    let i = ranges.partition_point(|r| r.0 <= v);
    let r = ranges.get(i.checked_sub(1)?)?;
    (v <= r.1).then_some(r.2)
}

/// Sorts and merges overlapping ranges, keeping the first family.
fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T, u16)>) {
    ranges.sort_unstable_by_key(|r| r.0);
    let mut out: Vec<(T, T, u16)> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        match out.last_mut() {
            Some(last) if r.0 <= last.1 => {
                if r.1 > last.1 {
                    last.1 = r.1;
                }
            }
            _ => out.push(r),
        }
    }
    out.shrink_to_fit();
    *ranges = out;
}

/// The first 8 bytes of a hex SHA-256.
pub fn prefix(hex: &str) -> Option<u64> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(&hex[..16], 16).ok()
}

/// A CSV line's fields: quoted (`""` is a quote) or bare, separated by
/// commas with optional spaces.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        let mut field = String::new();
        let quoted = chars.peek() == Some(&'"');
        if quoted {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    '"' => break,
                    c => field.push(c),
                }
            }
        }
        // The rest, up to the comma: a bare field, or what follows a quote.
        let mut more = false;
        for c in chars.by_ref() {
            if c == ',' {
                more = true;
                break;
            }
            if !quoted {
                field.push(c);
            }
        }
        out.push(if quoted { field } else { field.trim().to_string() });
        if !more {
            return out;
        }
    }
}

/// `https://bad.example:8443/x` → `bad.example`.
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h)
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_domain(s: &str) -> bool {
    s.contains('.')
        && !s.starts_with('.')
        && s.len() <= 253
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A SHA-256 list: any 64-hex-digit word on a line (MalwareBazaar's
/// `full_sha256.txt`, CSV exports, `sha256sum` output).
pub fn hash_list(text: &str) -> (Vec<u64>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let found = line.split(|c: char| !c.is_ascii_hexdigit()).find_map(prefix);
        match found {
            Some(p) => out.push(p),
            None => bad += 1,
        }
    }
    out.sort_unstable();
    out.dedup();
    out.shrink_to_fit();
    (out, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    const THREATFOX: &str = r#"################################################################
# ThreatFox IOCs: CSV export                                   #
# Last updated: 2026-12-18 09:00:00 UTC                        #
################################################################
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
"2026-12-17 21:00:05", "1404211", "198.51.100.7:4444", "ip:port", "botnet_cc", "elf.mirai", "Katana", "Mirai", "", "75", "", "Mirai", "0", "someone"
"2026-12-17 21:00:06", "1404212", "stage.badhost.example", "domain", "payload_delivery", "unknown", "", "Unknown malware", "", "50", "", "", "0", "x"
"2026-12-17 21:00:07", "1404213", "http://203.0.113.9:8080/x.sh", "url", "payload_delivery", "unknown", "", "Unknown malware", "", "50", "", "", "0", "x"
"2026-12-17 21:00:08", "1404214", "[2001:db8::66]:443", "ip:port", "botnet_cc", "win.cobalt_strike", "", "Cobalt Strike", "", "100", "", "", "0", "x"
"2026-12-17 21:00:09", "1404215", "3f9a0c11e4fe03e177fc85ae836eb7b6627ffccb718203c695cdcf232ad371e2", "sha256_hash", "payload", "unknown", "", "Unknown malware", "", "50", "", "", "0", "x"
"2026-12-17 21:00:10", "1404216", "d41d8cd98f00b204e9800998ecf8427e", "md5_hash", "payload", "unknown", "", "Unknown malware", "", "50", "", "", "0", "x"
"#;

    #[test]
    fn threatfox_csv() {
        let f = Feed::threatfox(THREATFOX);
        assert_eq!(f.bad_lines, 0);
        let hit = f.ip("198.51.100.7".parse().unwrap()).unwrap();
        assert_eq!(hit, Hit { what: "198.51.100.7".into(), family: Some("Mirai".into()) });
        assert_eq!(f.ip("2001:db8::66".parse().unwrap()).unwrap().family.as_deref(), Some("Cobalt Strike"));
        assert!(f.ip("203.0.113.9".parse().unwrap()).is_some(), "a URL's host");
        assert!(f.ip("198.51.100.8".parse().unwrap()).is_none());
        assert_eq!(f.domain("cdn.stage.badhost.example.").unwrap().what, "stage.badhost.example");
        assert!(f.domain("badhost.example").is_none());
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&0x3f9a0c11e4fe03e1u64.to_be_bytes());
        assert!(f.hash(&sha));
        assert_eq!(f.len(), 4);
    }

    #[test]
    fn plain_lists() {
        let f = Feed::plain(
            "# list\n203.0.113.0/24\n10.0.0.0/8 # lan\n10.0.0.0/9\n1.2.3.4\n::ffff:5.6.7.8\nbad.example\n0.0.0.0 ads.example\nnot an ip\n",
        );
        assert_eq!(f.bad_lines, 1);
        assert!(f.ip("203.0.113.200".parse().unwrap()).is_some());
        assert!(f.ip("10.255.0.1".parse().unwrap()).is_some());
        assert!(f.ip("11.0.0.1".parse().unwrap()).is_none());
        assert_eq!(f.nets4.len(), 2, "overlapping networks merge");
        assert!(f.ip("5.6.7.8".parse().unwrap()).is_some(), "IPv4-mapped addresses are IPv4");
        assert!(f.ip("::ffff:1.2.3.4".parse().unwrap()).is_some());
        assert!(f.domain("www.ads.example").is_some());
        assert!(f.domain("example").is_none());
    }

    #[test]
    fn csv_quoting() {
        assert_eq!(csv_fields(r#""a", "b ""q"" c",d , "e""#), ["a", "b \"q\" c", "d", "e"]);
        assert_eq!(csv_fields("x,y"), ["x", "y"]);
        assert_eq!(url_host("https://user@Bad.Example:8443/p?q"), Some("bad.example".into()));
        assert_eq!(url_host("http://[2001:db8::1]:80/"), Some("2001:db8::1".into()));
    }

    #[test]
    fn hash_lists() {
        let text = "# MalwareBazaar\n3F9A0C11E4FE03E177FC85AE836EB7B6627FFCCB718203C695CDCF232AD371E2\n\
                    \"2026-12-01\",\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\",\"x\"\n\
                    0000000000000000000000000000000000000000000000000000000000000001  /usr/bin/x\nzz\n";
        let (h, bad) = hash_list(text);
        assert_eq!((h.len(), bad), (3, 1));
        assert!(h.contains(&0x3f9a0c11e4fe03e1));
    }
}
