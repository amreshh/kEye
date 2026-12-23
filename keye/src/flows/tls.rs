//! TLS handshakes: the ClientHello's server name (SNI) and ALPN, and the
//! ServerHello's version and cipher suite. Both travel in the clear before
//! encryption starts, so the first bytes of a connection tell them.

use super::Reader;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    /// Encrypted Client Hello: the real server name is hidden, and `sni`
    /// is the outer, public one.
    pub ech: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHello {
    /// `0x0301` TLS 1.0 … `0x0304` TLS 1.3, from `supported_versions` when
    /// the server sent it.
    pub version: u16,
    pub cipher: u16,
    /// A HelloRetryRequest: the real ServerHello comes later.
    pub retry: bool,
}

/// The random of a HelloRetryRequest (RFC 8446 4.1.3): SHA-256 of
/// "HelloRetryRequest".
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Whether `d` starts like a TLS record: handshake, alert or application
/// data with a 3.x version.
pub fn looks_like(d: &[u8]) -> bool {
    d.len() >= 5 && matches!(d[0], 0x15..=0x17) && d[1] == 3 && d[2] <= 4
}

/// The first handshake message in the TLS record at the start of `d`:
/// its type and body, the body cut short when the sample is.
fn handshake(d: &[u8]) -> Option<(u8, &[u8])> {
    if d.len() < 9 || d[0] != 22 || d[1] != 3 {
        return None;
    }
    let rec_len = u16::from_be_bytes([d[3], d[4]]) as usize;
    let rec = &d[5..d.len().min(5 + rec_len)];
    // The record can say it is shorter than the message header.
    if rec.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([0, rec[1], rec[2], rec[3]]) as usize;
    Some((rec[0], &rec[4..rec.len().min(4 + len)]))
}

/// Walks the extensions block that `r` is at: `f(type, data)` for each
/// whole extension; a cut-off one ends the walk.
fn extensions(r: &mut Reader, mut f: impl FnMut(u16, &[u8])) {
    let Some(n) = r.u16() else { return };
    let mut e = Reader::new(r.up_to(n as usize));
    while let (Some(t), Some(l)) = (e.u16(), e.u16()) {
        let Some(v) = e.take(l as usize) else { break };
        f(t, v);
    }
}

pub fn client_hello(d: &[u8]) -> Option<ClientHello> {
    let (ty, body) = handshake(d)?;
    if ty != 1 {
        return None;
    }
    let mut r = Reader::new(body);
    r.skip(2 + 32)?;
    let sid = r.u8()?;
    r.skip(sid as usize)?;
    let suites = r.u16()?;
    r.skip(suites as usize)?;
    let comp = r.u8()?;
    r.skip(comp as usize)?;
    let mut out = ClientHello::default();
    extensions(&mut r, |t, v| match t {
        0x0000 => out.sni = server_name(v),
        0x0010 => out.alpn = alpn(v),
        0xfe0d => out.ech = true,
        _ => {}
    });
    Some(out)
}

pub fn server_hello(d: &[u8]) -> Option<ServerHello> {
    let (ty, body) = handshake(d)?;
    if ty != 2 {
        return None;
    }
    let mut r = Reader::new(body);
    let legacy = r.u16()?;
    let retry = r.take(32)? == HRR_RANDOM;
    let sid = r.u8()?;
    r.skip(sid as usize)?;
    let cipher = r.u16()?;
    r.skip(1)?;
    let mut version = legacy;
    extensions(&mut r, |t, v| {
        if t == 0x002b && v.len() == 2 {
            version = u16::from_be_bytes([v[0], v[1]]);
        }
    });
    Some(ServerHello { version, cipher, retry })
}

/// `server_name` extension: the first `host_name` entry.
fn server_name(v: &[u8]) -> Option<String> {
    let mut r = Reader::new(v);
    let n = r.u16()?;
    let mut l = Reader::new(r.up_to(n as usize));
    while let Some(kind) = l.u8() {
        let len = l.u16()?;
        let name = l.take(len as usize)?;
        if kind == 0 {
            return host(name);
        }
    }
    None
}

/// A host name as sent, if it is one: letters, digits, `-`, `.`, `_`.
pub fn host(b: &[u8]) -> Option<String> {
    let ok = !b.is_empty()
        && b.len() <= 253
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'));
    ok.then(|| String::from_utf8_lossy(b).to_ascii_lowercase())
}

fn alpn(v: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut r = Reader::new(v);
    let Some(n) = r.u16() else { return out };
    let mut l = Reader::new(r.up_to(n as usize));
    while let Some(len) = l.u8() {
        let Some(p) = l.take(len as usize) else { break };
        if p.iter().all(|c| c.is_ascii_graphic()) {
            out.push(String::from_utf8_lossy(p).into_owned());
        }
    }
    out
}

/// `TLS1.3`, `SSL3.0`, or the number.
pub fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL3.0".into(),
        0x0301 => "TLS1.0".into(),
        0x0302 => "TLS1.1".into(),
        0x0303 => "TLS1.2".into(),
        0x0304 => "TLS1.3".into(),
        _ => format!("TLS 0x{v:04x}"),
    }
}

/// A short name for a cipher suite, and whether it is weak: RC4, 3DES,
/// NULL or export ciphers, or a SHA-1 MAC.
pub fn cipher_name(c: u16) -> (String, bool) {
    let (name, weak) = match c {
        // TLS 1.3: the key exchange is always ephemeral.
        0x1301 => ("AES128-GCM", false),
        0x1302 => ("AES256-GCM", false),
        0x1303 => ("CHACHA20", false),
        0x1304 => ("AES128-CCM", false),
        0x1305 => ("AES128-CCM8", false),
        0xc02b | 0xc02f => ("ECDHE-AES128-GCM", false),
        0xc02c | 0xc030 => ("ECDHE-AES256-GCM", false),
        0xcca8 | 0xcca9 => ("ECDHE-CHACHA20", false),
        0xccaa => ("DHE-CHACHA20", false),
        0x009e => ("DHE-AES128-GCM", false),
        0x009f => ("DHE-AES256-GCM", false),
        0x009c => ("RSA-AES128-GCM", false),
        0x009d => ("RSA-AES256-GCM", false),
        0xc023 | 0xc027 => ("ECDHE-AES128-CBC", false),
        0xc024 | 0xc028 => ("ECDHE-AES256-CBC", false),
        0x0067 => ("DHE-AES128-CBC", false),
        0x006b => ("DHE-AES256-CBC", false),
        0x003c => ("RSA-AES128-CBC", false),
        0x003d => ("RSA-AES256-CBC", false),
        0xc009 | 0xc013 => ("ECDHE-AES128-SHA", true),
        0xc00a | 0xc014 => ("ECDHE-AES256-SHA", true),
        0x0033 => ("DHE-AES128-SHA", true),
        0x0039 => ("DHE-AES256-SHA", true),
        0x002f => ("RSA-AES128-SHA", true),
        0x0035 => ("RSA-AES256-SHA", true),
        0x000a | 0xc012 | 0x0016 => ("3DES-CBC-SHA", true),
        0x0004 | 0x0005 | 0xc007 | 0xc011 => ("RC4", true),
        0x0000..=0x0003 | 0x0006 | 0x0008 | 0x0009 | 0x0014 | 0x0015 => ("NULL/EXPORT/DES", true),
        _ => return (format!("0x{c:04x}"), false),
    };
    (name.into(), weak)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A ClientHello record as a browser sends it, with the extensions given.
    pub fn client_hello_bytes(sni: &str, alpn: &[&str], extra: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        let mut push = |t: u16, v: &[u8]| {
            ext.extend(t.to_be_bytes());
            ext.extend((v.len() as u16).to_be_bytes());
            ext.extend(v);
        };
        for (t, v) in extra {
            push(*t, v);
        }
        let mut sn = vec![0u8];
        sn.extend((sni.len() as u16).to_be_bytes());
        sn.extend(sni.as_bytes());
        let mut sn_ext = (sn.len() as u16).to_be_bytes().to_vec();
        sn_ext.extend(sn);
        push(0x0000, &sn_ext);
        let mut protos = Vec::new();
        for p in alpn {
            protos.push(p.len() as u8);
            protos.extend(p.as_bytes());
        }
        let mut al = (protos.len() as u16).to_be_bytes().to_vec();
        al.extend(protos);
        push(0x0010, &al);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(32);
        body.extend([9u8; 32]);
        body.extend(4u16.to_be_bytes());
        body.extend([0x13, 0x01, 0x13, 0x02]);
        body.extend([1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        record(1, &body)
    }

    pub fn server_hello_bytes(version: u16, cipher: u16, supported: Option<u16>) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([5u8; 32]);
        body.push(0);
        body.extend(cipher.to_be_bytes());
        body.push(0);
        if let Some(v) = supported {
            let mut ext = 0x002bu16.to_be_bytes().to_vec();
            ext.extend(2u16.to_be_bytes());
            ext.extend(v.to_be_bytes());
            body.extend((ext.len() as u16).to_be_bytes());
            body.extend(ext);
        }
        record(2, &body)
    }

    fn record(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut hs = vec![ty];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn reads_the_server_name_and_alpn() {
        let ch = client_hello_bytes("GitHub.com", &["h2", "http/1.1"], &[(0x000a, &[0, 2, 0, 29])]);
        let got = client_hello(&ch).unwrap();
        assert_eq!(got.sni.as_deref(), Some("github.com"));
        assert_eq!(got.alpn, ["h2", "http/1.1"]);
        assert!(!got.ech);
        assert!(looks_like(&ch));
    }

    #[test]
    fn a_cut_sample_keeps_what_came_before_the_cut() {
        // A big key share first (as with ML-KEM), then the name: cut inside
        // the name, the key share still parses and the name is just absent.
        let ks = vec![0u8; 1300];
        let ch = client_hello_bytes("example.org", &[], &[(0x0033, &ks), (0xfe0d, &[1, 2, 3])]);
        let cut = &ch[..ch.len() - 20];
        let got = client_hello(cut).unwrap();
        assert!(got.ech);
        assert_eq!(got.sni, None);
        assert_eq!(client_hello(&ch).unwrap().sni.as_deref(), Some("example.org"));
    }

    #[test]
    fn reads_the_negotiated_version_and_cipher() {
        let sh = server_hello_bytes(0x0303, 0x1301, Some(0x0304));
        assert_eq!(server_hello(&sh), Some(ServerHello { version: 0x0304, cipher: 0x1301, retry: false }));
        let old = server_hello_bytes(0x0301, 0x000a, None);
        let s = server_hello(&old).unwrap();
        assert_eq!(version_name(s.version), "TLS1.0");
        assert_eq!(cipher_name(s.cipher), ("3DES-CBC-SHA".to_string(), true));
        assert_eq!(cipher_name(0x1303), ("CHACHA20".to_string(), false));
        assert_eq!(cipher_name(0xbeef).0, "0xbeef");
    }

    #[test]
    fn a_record_shorter_than_a_message_header() {
        for len in 0..4u8 {
            let d = [22, 3, 1, 0, len, 0, 0, 0, 0];
            assert!(looks_like(&d));
            assert_eq!(client_hello(&d), None);
            assert_eq!(server_hello(&d), None);
        }
        assert_eq!(handshake(&[22, 3, 1, 0, 4, 1, 0, 0, 0]), Some((1, &[][..])));
    }

    #[test]
    fn not_tls() {
        assert_eq!(client_hello(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(server_hello(&client_hello_bytes("a.b", &[], &[])), None);
        assert!(!looks_like(b"SSH-2.0-OpenSSH_9.6\r\n"));
        assert_eq!(host(b"bad name"), None);
    }
}
