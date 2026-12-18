//! SSH: the version banner and the KEXINIT each side sends in the clear.
//! The negotiated algorithms are the first in the client's lists that the
//! server also offers (RFC 4253 7.1), so both KEXINITs give them.

use super::Reader;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    /// Client to server, server to client.
    pub cipher: [Vec<String>; 2],
    pub mac: [Vec<String>; 2],
}

/// What the two sides agreed on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    pub kex: String,
    pub cipher: String,
    /// `None` for AEAD ciphers, which bring their own integrity.
    pub mac: Option<String>,
}

/// The software in an `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3` banner line at the
/// start of `d`: `OpenSSH_9.6p1`.
pub fn banner(d: &[u8]) -> Option<String> {
    let rest = d.strip_prefix(b"SSH-")?;
    let line = &rest[..rest.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(rest.len())];
    let line = String::from_utf8_lossy(line);
    let (_proto, soft) = line.split_once('-')?;
    let soft = soft.split_whitespace().next()?;
    (!soft.is_empty()).then(|| crate::fmt::sanitize(soft))
}

/// The KEXINIT at the start of `d`, or right after a banner line. Lists
/// past a cut in the sample are left empty.
pub fn kexinit(d: &[u8]) -> Option<KexInit> {
    let start = if d.starts_with(b"SSH-") { d.iter().position(|&c| c == b'\n')? + 1 } else { 0 };
    let p = &d[start..];
    if p.len() < 6 + 16 {
        return None;
    }
    let len = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    // SSH_MSG_KEXINIT is 20; a packet is at most 35000 bytes (RFC 4253 6.1).
    if !(16..=35_000).contains(&len) || p[5] != 20 {
        return None;
    }
    let mut r = Reader::new(&p[6..]);
    r.skip(16)?;
    let mut lists: [Vec<String>; 6] = Default::default();
    for l in &mut lists {
        match name_list(&mut r) {
            Some(v) => *l = v,
            None => break,
        }
    }
    let [kex, host_key, c0, c1, m0, m1] = lists;
    if kex.is_empty() {
        return None;
    }
    Some(KexInit { kex, host_key, cipher: [c0, c1], mac: [m0, m1] })
}

fn name_list(r: &mut Reader) -> Option<Vec<String>> {
    let n = r.u32()?;
    let b = r.take(n as usize)?;
    if !b.iter().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some(String::from_utf8_lossy(b).split(',').filter(|s| !s.is_empty()).map(str::to_string).collect())
}

fn first_common(client: &[String], server: &[String]) -> Option<String> {
    client.iter().find(|a| server.contains(a)).cloned()
}

/// The algorithms both sides end up using, client to server.
pub fn negotiate(client: &KexInit, server: &KexInit) -> Option<Negotiated> {
    let kex = first_common(&client.kex, &server.kex)?;
    let cipher = first_common(&client.cipher[0], &server.cipher[0])?;
    let aead = cipher.contains("gcm") || cipher.contains("poly1305");
    let mac = if aead { None } else { first_common(&client.mac[0], &server.mac[0]) };
    Some(Negotiated { kex, cipher, mac })
}

/// `chacha20`, `aes256-gcm`: without the `@openssh.com` suffix and the
/// MAC that goes without saying.
fn short_cipher(c: &str) -> &str {
    let c = c.split('@').next().unwrap_or(c);
    c.strip_suffix("-poly1305").unwrap_or(c)
}

/// `mlkem768x25519`, `curve25519`, `nistp256`, `dh-group14`.
fn short_kex(k: &str) -> String {
    let k = k.split('@').next().unwrap_or(k);
    if let Some(rest) = k.strip_prefix("diffie-hellman-") {
        return match rest {
            "group-exchange-sha256" => "dh-gex".into(),
            "group-exchange-sha1" => "dh-gex-sha1".into(),
            r => format!("dh-{}", r.strip_suffix("-sha256").or(r.strip_suffix("-sha512")).unwrap_or(r)),
        };
    }
    if let Some(curve) = k.strip_prefix("ecdh-sha2-") {
        return curve.to_string();
    }
    for suffix in ["-sha256", "-sha512"] {
        if let Some(base) = k.strip_suffix(suffix) {
            return base.to_string();
        }
    }
    k.to_string()
}

/// Weak by today's standards: SHA-1 or MD5 MACs and key exchanges, CBC,
/// RC4, 3DES, Blowfish and the original small DH groups.
pub fn weak(n: &Negotiated) -> bool {
    let bad_cipher = ["cbc", "arcfour", "3des", "blowfish", "cast128", "des"].iter().any(|w| n.cipher.contains(w));
    let bad_mac = n.mac.as_deref().is_some_and(|m| m.contains("sha1") || m.contains("md5") || m == "umac-64");
    let bad_kex = n.kex.ends_with("sha1") || n.kex.contains("group1-");
    bad_cipher || bad_mac || bad_kex
}

/// `SSH chacha20 mlkem768x25519`, with the MAC for non-AEAD ciphers.
pub fn describe(n: &Negotiated) -> String {
    let mut s = format!("SSH {} {}", short_cipher(&n.cipher), short_kex(&n.kex));
    if let Some(m) = &n.mac {
        s.push(' ');
        s.push_str(m.split('@').next().unwrap_or(m));
    }
    s
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn kexinit_bytes(lists: [&str; 6]) -> Vec<u8> {
        let mut payload = vec![20u8];
        payload.extend([0x42; 16]);
        for l in lists.iter().chain(["none", "none", "", ""].iter()) {
            payload.extend((l.len() as u32).to_be_bytes());
            payload.extend(l.as_bytes());
        }
        payload.extend([0, 0, 0, 0, 0]);
        let pad = 8 - (payload.len() + 5) % 8 + 4;
        let mut p = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
        p.push(pad as u8);
        p.extend(payload);
        p.extend(vec![0; pad]);
        p
    }

    const CLIENT: [&str; 6] = [
        "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ext-info-c",
        "ssh-ed25519,rsa-sha2-512",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
        "hmac-sha2-256-etm@openssh.com,hmac-sha1",
        "hmac-sha2-256-etm@openssh.com,hmac-sha1",
    ];

    #[test]
    fn reads_banners() {
        assert_eq!(banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n").as_deref(), Some("OpenSSH_9.6p1"));
        assert_eq!(banner(b"SSH-2.0-dropbear_2022.83\r\n").as_deref(), Some("dropbear_2022.83"));
        assert_eq!(banner(b"HTTP/1.1 200 OK"), None);
    }

    #[test]
    fn negotiates_like_openssh() {
        let mut first = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
        first.extend(kexinit_bytes(CLIENT));
        let client = kexinit(&first).unwrap();
        assert_eq!(client.kex.len(), 4);
        // An older server without ML-KEM or ChaCha20.
        let server = kexinit(&kexinit_bytes([
            "sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com",
            "ssh-ed25519",
            "aes128-ctr,aes256-gcm@openssh.com",
            "aes128-ctr,aes256-gcm@openssh.com",
            "hmac-sha1,hmac-sha2-256-etm@openssh.com",
            "hmac-sha1,hmac-sha2-256-etm@openssh.com",
        ]))
        .unwrap();
        let n = negotiate(&client, &server).unwrap();
        assert_eq!(n.kex, "sntrup761x25519-sha512@openssh.com");
        assert_eq!(n.cipher, "aes256-gcm@openssh.com");
        assert_eq!(n.mac, None);
        assert_eq!(describe(&n), "SSH aes256-gcm sntrup761x25519");
        assert!(!weak(&n));
    }

    #[test]
    fn weak_settings() {
        let old = [
            "diffie-hellman-group1-sha1",
            "ssh-rsa",
            "aes128-cbc,3des-cbc",
            "aes128-cbc,3des-cbc",
            "hmac-sha1,hmac-md5",
            "hmac-sha1,hmac-md5",
        ];
        let k = kexinit(&kexinit_bytes(old)).unwrap();
        let n = negotiate(&k, &k).unwrap();
        assert_eq!(describe(&n), "SSH aes128-cbc dh-group1-sha1 hmac-sha1");
        assert!(weak(&n));
    }

    #[test]
    fn a_cut_kexinit_keeps_the_lists_before_the_cut() {
        let full = kexinit_bytes(CLIENT);
        let k = kexinit(&full[..140]).unwrap();
        assert_eq!(k.kex[0], "mlkem768x25519-sha256");
        assert!(k.mac[0].is_empty());
        assert_eq!(kexinit(b"\x00\x00\x00\x0cjunk"), None);
    }
}
