//! Which protocol a connection speaks: a guess from the port, confirmed or
//! corrected by the first bytes each side sends.

use super::{dns, ssh, tls};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Https,
    Tls,
    Quic,
    Http,
    H2c,
    Ssh,
    Dns,
    Pgsql,
    Mysql,
    Redis,
    Mqtt,
    Smtp,
    Imap,
    Pop3,
    Ntp,
    WireGuard,
    BitTorrent,
    Stratum,
    /// Payload that matches nothing known.
    Raw,
    /// Nothing seen yet, and no well-known port.
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Https => "https",
            Proto::Tls => "tls",
            Proto::Quic => "quic",
            Proto::Http => "http",
            Proto::H2c => "h2c",
            Proto::Ssh => "ssh",
            Proto::Dns => "dns",
            Proto::Pgsql => "pgsql",
            Proto::Mysql => "mysql",
            Proto::Redis => "redis",
            Proto::Mqtt => "mqtt",
            Proto::Smtp => "smtp",
            Proto::Imap => "imap",
            Proto::Pop3 => "pop3",
            Proto::Ntp => "ntp",
            Proto::WireGuard => "wireguard",
            Proto::BitTorrent => "bittorrent",
            Proto::Stratum => "stratum",
            Proto::Raw => "raw",
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }

    /// The ports the protocol normally runs on, for the odd-port check.
    /// Empty: any port is normal.
    pub fn ports(self) -> &'static [u16] {
        match self {
            Proto::Https => &[443, 8443],
            Proto::Http => &[80, 8000, 8008, 8080, 8081, 8888, 3000, 5000],
            Proto::Ssh => &[22, 2222],
            Proto::Dns => &[53],
            Proto::Quic => &[443, 8443],
            Proto::Pgsql => &[5432],
            Proto::Mysql => &[3306],
            Proto::Redis => &[6379],
            Proto::Mqtt => &[1883, 8883],
            Proto::Smtp => &[25, 465, 587, 2525],
            Proto::Imap => &[143, 993],
            Proto::Pop3 => &[110, 995],
            Proto::Ntp => &[123],
            _ => &[],
        }
    }
}

/// The protocol a well-known server port suggests.
pub fn by_port(port: u16, tcp: bool) -> Option<Proto> {
    let p = match (port, tcp) {
        (443 | 8443, true) => Proto::Https,
        (443 | 8443, false) => Proto::Quic,
        (80 | 8080, true) => Proto::Http,
        (22, true) => Proto::Ssh,
        (53, _) => Proto::Dns,
        (853 | 993 | 995 | 465 | 636 | 5671 | 6697 | 8883 | 22000, true) => Proto::Tls,
        (5432, true) => Proto::Pgsql,
        (3306, true) => Proto::Mysql,
        (6379, true) => Proto::Redis,
        (1883, true) => Proto::Mqtt,
        (25 | 587, true) => Proto::Smtp,
        (143, true) => Proto::Imap,
        (110, true) => Proto::Pop3,
        (123, false) => Proto::Ntp,
        (51820, false) => Proto::WireGuard,
        _ => return None,
    };
    Some(p)
}

const METHODS: [&[u8]; 9] =
    [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];

/// The first line of an HTTP/1 request, if `d` starts with one.
pub fn http_request_line(d: &[u8]) -> Option<String> {
    if !METHODS.iter().any(|m| d.starts_with(m)) {
        return None;
    }
    let end = d.iter().take(512).position(|&c| c == b'\r' || c == b'\n')?;
    let line = String::from_utf8_lossy(&d[..end]);
    let (rest, version) = line.rsplit_once(' ')?;
    version.starts_with("HTTP/1.").then(|| crate::fmt::sanitize(rest))
}

/// The `Host:` header of an HTTP/1 request.
pub fn http_host(d: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&d[..d.len().min(2048)]);
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("host")
        {
            let host = v.trim();
            let host = host
                .rsplit_once(':')
                .map_or(host, |(h, port)| if port.bytes().all(|c| c.is_ascii_digit()) { h } else { host });
            return tls::host(host.trim_matches(['[', ']']).as_bytes());
        }
    }
    None
}

/// What a stratum (crypto mining) message asks: `mining.subscribe`,
/// `login`.
pub fn stratum_method(d: &[u8]) -> Option<String> {
    if !d.starts_with(b"{") {
        return None;
    }
    let text = String::from_utf8_lossy(&d[..d.len().min(1024)]);
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let method = compact.split("\"method\":\"").nth(1)?.split('"').next()?;
    let mining = method.starts_with("mining.")
        || (method == "login" && (compact.contains("\"agent\"") || compact.contains("\"pass\"")))
        || method == "eth_submitLogin";
    mining.then(|| crate::fmt::sanitize(method))
}

fn u32_be(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// QUIC long-header packets of version 1, 2 or a late draft.
pub fn quic(d: &[u8]) -> bool {
    if d.len() < 7 || d[0] & 0xc0 != 0xc0 {
        return false;
    }
    matches!(u32_be(d, 1), Some(0x0000_0001 | 0x6b33_43cf | 0xff00_001d..=0xff00_0022))
}

/// The protocol the bytes at the start of a stream or datagram show.
/// `port` is the server side's port, for the formats too short to
/// recognise on their own.
pub fn by_bytes(d: &[u8], tcp: bool, port: u16) -> Option<Proto> {
    if d.is_empty() {
        return None;
    }
    if tcp {
        if tls::looks_like(d) {
            return Some(Proto::Tls);
        }
        if d.starts_with(b"SSH-") || ssh::kexinit(d).is_some() {
            return Some(Proto::Ssh);
        }
        if http_request_line(d).is_some() || d.starts_with(b"HTTP/1.") {
            return Some(Proto::Http);
        }
        if d.starts_with(b"PRI * HTTP/2.0") {
            return Some(Proto::H2c);
        }
        if stratum_method(d).is_some() {
            return Some(Proto::Stratum);
        }
        if d.starts_with(b"\x13BitTorrent protocol") {
            return Some(Proto::BitTorrent);
        }
        // PostgreSQL startup (protocol 3.0), SSLRequest or GSSENCRequest.
        if d.len() >= 8 && matches!(u32_be(d, 4), Some(196_608 | 80_877_103 | 80_877_104)) {
            let len = u32_be(d, 0).unwrap_or(0) as usize;
            if (8..=10_000).contains(&len) {
                return Some(Proto::Pgsql);
            }
        }
        // MySQL server greeting: sequence 0, protocol 10, then a version.
        if d.len() > 6 && d[3] == 0 && d[4] == 10 && d[5].is_ascii_digit() {
            return Some(Proto::Mysql);
        }
        // A RESP array of bulk strings: `*2\r\n$3\r\nGET`.
        if d.len() > 4 && d[0] == b'*' && d[1].is_ascii_digit() && d.windows(3).take(8).any(|w| w == b"\r\n$") {
            return Some(Proto::Redis);
        }
        // MQTT CONNECT: the protocol name after the remaining length.
        if d[0] == 0x10 && d.len() > 10 && d[..10].windows(6).any(|w| w == b"\x00\x04MQTT") {
            return Some(Proto::Mqtt);
        }
        if d.starts_with(b"EHLO ") || d.starts_with(b"HELO ") || (d.starts_with(b"220 ") && contains(d, b"SMTP")) {
            return Some(Proto::Smtp);
        }
        if d.starts_with(b"* OK ") {
            return Some(Proto::Imap);
        }
        if d.starts_with(b"+OK") && matches!(port, 110 | 995) {
            return Some(Proto::Pop3);
        }
        return None;
    }
    if quic(d) {
        return Some(Proto::Quic);
    }
    // WireGuard: message type 1–4, three zero bytes, fixed sizes.
    if d.len() >= 32 && (1..=4).contains(&d[0]) && d[1..4] == [0, 0, 0] {
        let fits = matches!((d[0], d.len()), (1, 148) | (2, 92) | (3, 64) | (4, 32..));
        if fits {
            return Some(Proto::WireGuard);
        }
    }
    if port == 53 && dns::parse(d, false).is_some() {
        return Some(Proto::Dns);
    }
    if port == 123 && d.len() == 48 {
        return Some(Proto::Ntp);
    }
    None
}

fn contains(d: &[u8], needle: &[u8]) -> bool {
    d.windows(needle.len()).take(256).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bytes() {
        let tcp = |d: &[u8]| by_bytes(d, true, 0);
        assert_eq!(tcp(&tls::tests::client_hello_bytes("a.example", &[], &[])), Some(Proto::Tls));
        assert_eq!(tcp(b"SSH-2.0-OpenSSH_9.6\r\n"), Some(Proto::Ssh));
        assert_eq!(tcp(b"GET /api/v1 HTTP/1.1\r\nHost: x\r\n\r\n"), Some(Proto::Http));
        assert_eq!(tcp(b"HTTP/1.1 200 OK\r\n"), Some(Proto::Http));
        assert_eq!(tcp(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), Some(Proto::H2c));
        let mut pg = 8u32.to_be_bytes().to_vec();
        pg.extend(80_877_103u32.to_be_bytes());
        assert_eq!(tcp(&pg), Some(Proto::Pgsql));
        assert_eq!(tcp(b"J\0\0\0\x0a8.0.36\0"), Some(Proto::Mysql));
        assert_eq!(tcp(b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"), Some(Proto::Redis));
        let stratum = br#"{"id":1,"method":"mining.subscribe","params":["cpuminer/2.5"]}"#;
        assert_eq!(tcp(stratum), Some(Proto::Stratum));
        let xmrig = br#"{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"x","pass":"x","agent":"XMRig/6"}}"#;
        assert_eq!(stratum_method(xmrig).as_deref(), Some("login"));
        assert_eq!(tcp(br#"{"method":"login","params":{}}"#), None);
        assert_eq!(tcp(b"\x00\x01\x02 binary"), None);
    }

    #[test]
    fn datagrams() {
        let mut q = vec![0xc3, 0, 0, 0, 1, 8];
        q.extend([0u8; 40]);
        assert_eq!(by_bytes(&q, false, 443), Some(Proto::Quic));
        let mut wg = vec![1, 0, 0, 0];
        wg.extend([7u8; 144]);
        assert_eq!(by_bytes(&wg, false, 51820), Some(Proto::WireGuard));
        let dns = dns::tests::query(1, "github.com", 1);
        assert_eq!(by_bytes(&dns, false, 53), Some(Proto::Dns));
        assert_eq!(by_bytes(&dns, false, 5353), None);
    }

    #[test]
    fn http_fields() {
        let req = b"GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.org:8080\r\n\r\n";
        assert_eq!(http_request_line(req).as_deref(), Some("GET /index.html"));
        assert_eq!(http_host(req).as_deref(), Some("example.org"));
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n").as_deref(), None);
    }

    #[test]
    fn ports() {
        assert_eq!(by_port(443, true), Some(Proto::Https));
        assert_eq!(by_port(443, false), Some(Proto::Quic));
        assert_eq!(by_port(22000, true), Some(Proto::Tls));
        assert_eq!(by_port(4444, true), None);
        assert!(Proto::Ssh.ports().contains(&22));
    }
}
