//! DNS messages: the question, and the addresses and names an answer
//! gives (RFC 1035), with name compression.

use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    /// 0 no error, 3 NXDOMAIN, …
    pub rcode: u8,
    pub name: String,
    pub qtype: u16,
    /// A and AAAA records, in order.
    pub addrs: Vec<IpAddr>,
    /// CNAME targets.
    pub aliases: Vec<String>,
}

/// Parses a message; over TCP it starts with a two-byte length.
pub fn parse(d: &[u8], tcp: bool) -> Option<Message> {
    let d = if tcp { d.get(2..)? } else { d };
    if d.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([d[0], d[1]]);
    let flags = u16::from_be_bytes([d[2], d[3]]);
    let qd = u16::from_be_bytes([d[4], d[5]]);
    let an = u16::from_be_bytes([d[6], d[7]]);
    // Standard queries with one question; anything else is not DNS here.
    if qd != 1 || (flags >> 11) & 0xf != 0 {
        return None;
    }
    let mut at = 12;
    let name = name(d, &mut at)?;
    let qtype = u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]);
    at += 4;
    let mut m = Message {
        id,
        response: flags & 0x8000 != 0,
        rcode: (flags & 0xf) as u8,
        name,
        qtype,
        addrs: Vec::new(),
        aliases: Vec::new(),
    };
    for _ in 0..an.min(64) {
        // A cut-off answer section keeps the records before the cut.
        let Some(_owner) = self::name(d, &mut at) else { break };
        let Some(h) = d.get(at..at + 10) else { break };
        let (ty, rdlen) = (u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[8], h[9]]) as usize);
        at += 10;
        let Some(rd) = d.get(at..at + rdlen) else { break };
        match (ty, rdlen) {
            (1, 4) => m.addrs.push(IpAddr::from([rd[0], rd[1], rd[2], rd[3]])),
            (28, 16) => m.addrs.push(IpAddr::from(<[u8; 16]>::try_from(rd).ok()?)),
            (5, _) => {
                let mut p = at;
                if let Some(n) = self::name(d, &mut p) {
                    m.aliases.push(n);
                }
            }
            _ => {}
        }
        at += rdlen;
    }
    Some(m)
}

/// Reads a possibly compressed name at `*at`, moving `*at` past it.
fn name(d: &[u8], at: &mut usize) -> Option<String> {
    let mut out = String::new();
    let mut pos = *at;
    let mut jumped = false;
    for _ in 0..128 {
        let len = *d.get(pos)? as usize;
        match len {
            0 => {
                if !jumped {
                    *at = pos + 1;
                }
                if out.is_empty() {
                    out.push('.');
                }
                return Some(out);
            }
            0xc0..=0xff => {
                let target = ((len & 0x3f) << 8) | *d.get(pos + 1)? as usize;
                if !jumped {
                    *at = pos + 2;
                }
                jumped = true;
                // Pointers only go backwards, so a loop cannot form.
                if target >= pos {
                    return None;
                }
                pos = target;
            }
            1..=63 => {
                let label = d.get(pos + 1..pos + 1 + len)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.extend(label.iter().map(|&c| if c.is_ascii_graphic() { c as char } else { '?' }));
                if out.len() > 253 {
                    return None;
                }
                pos += 1 + len;
            }
            _ => return None,
        }
    }
    None
}

/// `A`, `AAAA`, `TXT`, … or the number.
pub fn type_name(t: u16) -> String {
    let n = match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        43 => "DS",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return t.to_string(),
    };
    n.into()
}

/// `NXDOMAIN`, `SERVFAIL`, … for an error code.
pub fn rcode_name(r: u8) -> String {
    match r {
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        _ => format!("RCODE {r}"),
    }
}

/// Whether a queried name looks like data smuggled through DNS: a very
/// long name or label, a label in mixed case among plain ones (base64; a
/// resolver's 0x20 case randomisation mixes every label), or a long run
/// of hex or base32 digits.
pub fn odd(name: &str) -> bool {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    if name.len() > 120 || labels.iter().any(|l| l.len() > 40) {
        return true;
    }
    let mixed = |l: &str| l.bytes().any(|c| c.is_ascii_lowercase()) && l.bytes().any(|c| c.is_ascii_uppercase());
    let n_mixed = labels.iter().filter(|l| mixed(l)).count();
    if n_mixed > 0 && n_mixed < labels.len() && labels.iter().any(|l| mixed(l) && l.len() >= 6) {
        return true;
    }
    labels.iter().any(|l| l.len() >= 24 && l.bytes().filter(u8::is_ascii_digit).count() * 4 >= l.len())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn labels(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend(l.as_bytes());
        }
        v.push(0);
        v
    }

    pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut d = id.to_be_bytes().to_vec();
        d.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        d.extend(labels(name));
        d.extend(qtype.to_be_bytes());
        d.extend([0, 1]);
        d
    }

    /// An answer with a CNAME, then A records, names compressed.
    pub fn answer(id: u16, name: &str, alias: Option<&str>, addrs: &[[u8; 4]], rcode: u8) -> Vec<u8> {
        let mut d = id.to_be_bytes().to_vec();
        let an = addrs.len() as u16 + alias.is_some() as u16;
        d.extend([0x81, 0x80 | rcode, 0, 1]);
        d.extend(an.to_be_bytes());
        d.extend([0, 0, 0, 0]);
        d.extend(labels(name));
        d.extend([0, 1, 0, 1]);
        let mut owner = [0xc0, 12];
        if let Some(a) = alias {
            let at = d.len();
            d.extend(owner);
            d.extend([0, 5, 0, 1, 0, 0, 0, 60]);
            let target = labels(a);
            d.extend((target.len() as u16).to_be_bytes());
            d.extend(target);
            owner = [0xc0, (at + 12) as u8];
        }
        for a in addrs {
            d.extend(owner);
            d.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            d.extend(a);
        }
        d
    }

    #[test]
    fn reads_a_question() {
        let q = parse(&query(0xbeef, "github.com", 1), false).unwrap();
        assert_eq!((q.id, q.response, q.name.as_str(), q.qtype), (0xbeef, false, "github.com", 1));
        let mut tcp = 30u16.to_be_bytes().to_vec();
        tcp.extend(query(7, "a.example", 28));
        assert_eq!(parse(&tcp, true).unwrap().qtype, 28);
    }

    #[test]
    fn reads_answers_through_compression() {
        let a = answer(9, "www.youtube.com", Some("youtube-ui.l.google.com"), &[[142, 250, 74, 46]], 0);
        let m = parse(&a, false).unwrap();
        assert!(m.response);
        assert_eq!(m.aliases, ["youtube-ui.l.google.com"]);
        assert_eq!(m.addrs, [IpAddr::from([142, 250, 74, 46])]);
        let nx = parse(&answer(10, "nope.example", None, &[], 3), false).unwrap();
        assert_eq!(rcode_name(nx.rcode), "NXDOMAIN");
    }

    #[test]
    fn rejects_loops_and_garbage() {
        let mut d = query(1, "x.example", 1);
        // A name that points at itself.
        d.truncate(12);
        d.extend([0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&d, false), None);
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: x\r\n", false), None);
    }

    #[test]
    fn odd_names() {
        assert!(odd("aGVsbG8.dnslog.example"));
        assert!(odd("4f6e65206c6f6e672068657820737472696e67.t.example"));
        assert!(!odd("www.github.com"));
        // 0x20 randomisation mixes every label.
        assert!(!odd("wWw.GiThUb.CoM"));
        assert!(!odd("_dmarc.example.org"));
        assert_eq!(type_name(65), "HTTPS");
    }
}
