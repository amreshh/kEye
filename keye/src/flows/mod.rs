//! Connections as kEye sees them with eBPF: who owns each socket, how many
//! bytes it moves, and what its first bytes say (protocol, server name,
//! encryption); and the DNS questions processes ask.
//!
//! Three sources meet here, keyed by the socket cookie:
//! - flow samples from the cgroup-skb programs: the first payload bytes a
//!   socket sends and receives, and every DNS question and answer;
//! - the `SOCKS` counters: bytes and owner per socket;
//! - `sock_diag`: addresses of every socket, for those opened before kEye
//!   started, which were never sampled.
//!
//! Nothing here touches the kernel, so it is tested with made-up records.

// A build without the eBPF programs never feeds the tracker.
#![cfg_attr(not(keye_ebpf), allow(dead_code))]

pub mod detect;
pub mod dns;
pub mod ssh;
pub mod tls;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use keye_common::{FlowHeader, SockStats, cstr_bytes, dir};

use crate::fmt;
use crate::state::{Conn, DnsEntry, DnsLog, EncLevel, Encryption, ProtoRate, Snapshot};
use crate::sys::sockdiag::DiagSock;
use detect::Proto;

/// A cursor over bytes, for the parsers. Every read checks the length.
pub struct Reader<'a> {
    d: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Reader { d, at: 0 }
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.d.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    /// The next `n` bytes, or what is left if fewer.
    pub fn up_to(&mut self, n: usize) -> &'a [u8] {
        let end = self.d.len().min(self.at.saturating_add(n));
        let s = &self.d[self.at.min(end)..end];
        self.at = end;
        s
    }

    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// A connection stays in the list this long after its last byte.
const SHOW_FOR: Duration = Duration::from_secs(10);
/// Counters of a socket that moved nothing for this long are dropped from
/// the kernel map; it starts again from zero if it wakes up.
const IDLE_FOR: Duration = Duration::from_secs(120);
/// DNS log rows kept.
const DNS_ROWS: usize = 500;
/// The window the DNS question count covers.
const DNS_WINDOW: Duration = Duration::from_secs(600);
/// Resolvers that ask upstream for their clients: their questions repeat
/// what a process here just asked, and are left out when they do.
const RESOLVERS: [&str; 8] =
    ["systemd-resolve", "systemd-resolved", "dnsmasq", "unbound", "named", "pdns_recursor", "kresd", "coredns"];

#[derive(Debug)]
struct Sock {
    tcp: bool,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    /// 0 until a hook saw the process use it.
    pid: u32,
    comm: String,
    listen: bool,
    /// The protocol the first bytes showed.
    seen: Option<Proto>,
    payload: bool,
    hello: Option<tls::ClientHello>,
    server_hello: Option<tls::ServerHello>,
    kex_sent: Option<ssh::KexInit>,
    kex_recv: Option<ssh::KexInit>,
    /// The other side's SSH software.
    peer_software: Option<String>,
    http_host: Option<String>,
    /// Its first sampled bytes were TLS application data, not a
    /// handshake: it was open before kEye started, so only kEye's own
    /// lookups of the model APIs can name it.
    mid_stream: bool,
    /// A request line or method, for the INFO column.
    info: Option<String>,
    tx: u64,
    rx: u64,
    tx_bps: f64,
    rx_bps: f64,
    /// When bytes last moved or a sample came.
    active: Instant,
    closed: bool,
}

impl Sock {
    fn new(tcp: bool, now: Instant) -> Self {
        Sock {
            tcp,
            local: None,
            remote: None,
            pid: 0,
            comm: String::new(),
            listen: false,
            seen: None,
            payload: false,
            hello: None,
            server_hello: None,
            kex_sent: None,
            kex_recv: None,
            peer_software: None,
            mid_stream: false,
            http_host: None,
            info: None,
            tx: 0,
            rx: 0,
            tx_bps: 0.0,
            rx_bps: 0.0,
            active: now,
            closed: false,
        }
    }
}

struct DnsRow {
    at: Instant,
    wall: i64,
    cookie: u64,
    id: u16,
    pid: u32,
    comm: String,
    name: String,
    qtype: u16,
    answer: Option<String>,
    addr: Option<IpAddr>,
    odd: bool,
}

/// Whether an address is on this machine or a private network.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        // Broadcast and multicast never leave the local network: device
        // discovery (UDP 10001, SSDP, mDNS) is local traffic.
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80
                // Multicast scoped below global (ff02:: link, ff05:: site).
                || ((v.segments()[0] & 0xff00) == 0xff00 && (v.segments()[0] & 0x000f) < 0xe)
                || v.to_ipv4_mapped().is_some_and(|m| is_local(IpAddr::V4(m)))
        }
    }
}

/// The AI agents' model APIs, by name: [`FlowTracker`] looks them up so
/// that a connection made before kEye started still has its host.
pub const API_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "claude.ai",
    "api.openai.com",
    "chatgpt.com",
    "api2.cursor.sh",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.deepseek.com",
    "openrouter.ai",
    "api.groq.com",
    "api.x.ai",
    "api.githubcopilot.com",
];

#[derive(Default)]
pub struct FlowTracker {
    socks: HashMap<u64, Sock>,
    /// `SOCKS` counters at the last read.
    prev: HashMap<u64, (u64, u64)>,
    at: Option<Instant>,
    /// What DNS answers named each address, for peers without a server name.
    names: HashMap<IpAddr, (String, Instant)>,
    /// The model APIs' addresses, from kEye's own lookups: names for
    /// connections made before kEye started, whose handshake and DNS
    /// answer it never saw. Used after `names`.
    api_names: HashMap<IpAddr, String>,
    api_lookup: Option<Receiver<HashMap<IpAddr, String>>>,
    api_at: Option<Instant>,
    dns: VecDeque<DnsRow>,
    questions: VecDeque<Instant>,
    /// Local ports something listens on: sockets using them are servers.
    listening: HashSet<(bool, u16)>,
}

impl FlowTracker {
    fn sock(&mut self, cookie: u64, tcp: bool, now: Instant) -> &mut Sock {
        self.socks.entry(cookie).or_insert_with(|| Sock::new(tcp, now))
    }

    /// Bytes and owners from the `SOCKS` map. Returns the cookies whose
    /// entries should be deleted from it: closed, or idle for long.
    pub fn counters(&mut self, cur: &[(u64, SockStats)], now: Instant) -> Vec<u64> {
        let dt = self.at.map_or(1.0, |t| now.duration_since(t).as_secs_f64().max(0.001));
        self.at = Some(now);
        let mut delete = Vec::new();
        let mut prev = HashMap::with_capacity(cur.len());
        for (cookie, st) in cur {
            let (ptx, prx) = self.prev.get(cookie).copied().unwrap_or((0, 0));
            let (dtx, drx) = (st.tx.saturating_sub(ptx), st.rx.saturating_sub(prx));
            let s = self.sock(*cookie, st.proto != 17, now);
            s.tx += dtx;
            s.rx += drx;
            s.tx_bps = dtx as f64 / dt;
            s.rx_bps = drx as f64 / dt;
            if dtx + drx > 0 {
                s.active = now;
            }
            if st.tgid != 0 && st.tgid != s.pid {
                s.pid = st.tgid;
                s.comm = fmt::sanitize(&String::from_utf8_lossy(cstr_bytes(&st.comm)));
            }
            s.listen |= st.listen != 0;
            s.closed = st.closed != 0;
            if s.closed || now.duration_since(s.active) > IDLE_FOR {
                delete.push(*cookie);
            } else {
                prev.insert(*cookie, (st.tx, st.rx));
            }
        }
        // Sockets the map no longer has (deleted, or evicted) move nothing.
        for (cookie, s) in &mut self.socks {
            if !prev.contains_key(cookie) {
                s.tx_bps = 0.0;
                s.rx_bps = 0.0;
            }
        }
        self.prev = prev;
        delete
    }

    /// One flow sample record: a `FlowHeader` and the captured bytes.
    pub fn sample(&mut self, rec: &[u8], now: Instant, now_boot: u64, now_wall: i64) {
        if rec.len() < size_of::<FlowHeader>() {
            return;
        }
        // SAFETY: length checked; FlowHeader is plain integers and bytes.
        let h: FlowHeader = unsafe { std::ptr::read_unaligned(rec.as_ptr().cast()) };
        let data = &rec[size_of::<FlowHeader>()..];
        let ip = |b: [u8; 16]| {
            if h.family == 4 { IpAddr::from([b[0], b[1], b[2], b[3]]) } else { IpAddr::from(b) }
        };
        let (src, dst) = (SocketAddr::new(ip(h.saddr), h.sport), SocketAddr::new(ip(h.daddr), h.dport));
        let sent = h.dir == dir::SENT;
        let (local, remote) = if sent { (src, dst) } else { (dst, src) };
        let tcp = h.proto == 6;
        let wall = now_wall - (now_boot.saturating_sub(h.ts_ns) / 1_000_000_000) as i64;
        let server = self.listening.contains(&(tcp, local.port()));
        let s = self.sock(h.cookie, tcp, now);
        s.local = Some(local);
        s.remote = Some(remote);
        s.active = now;
        s.payload = true;
        let service = if server { local.port() } else { remote.port() };

        if remote.port() == 53 {
            s.seen = Some(Proto::Dns);
            let (pid, comm) = (s.pid, s.comm.clone());
            if let Some(m) = dns::parse(data, tcp) {
                self.dns_message(h.cookie, m, pid, comm, now, wall);
            }
            return;
        }
        if s.seen.is_none() {
            // A new connection starts with its handshake (0x16).
            s.mid_stream = tcp && tls::looks_like(data) && data[0] == 0x17;
        }
        if s.seen.is_none() || s.seen == Some(Proto::Raw) {
            s.seen = Some(detect::by_bytes(data, tcp, service).unwrap_or(Proto::Raw));
        }
        if tls::looks_like(data) {
            if let Some(ch) = tls::client_hello(data) {
                s.hello = Some(ch);
            } else if let Some(sh) = tls::server_hello(data)
                && !sh.retry
            {
                s.server_hello = Some(sh);
            }
        } else if data.starts_with(b"SSH-") || s.seen == Some(Proto::Ssh) {
            if !sent && let Some(b) = ssh::banner(data) {
                s.peer_software = Some(b);
            }
            if let Some(k) = ssh::kexinit(data) {
                if sent { s.kex_sent = Some(k) } else { s.kex_recv = Some(k) }
            }
        } else if sent && let Some(line) = detect::http_request_line(data) {
            s.http_host = detect::http_host(data);
            s.info = Some(line);
        } else if let Some(m) = detect::stratum_method(data) {
            s.info = Some(m);
        }
    }

    fn dns_message(&mut self, cookie: u64, m: dns::Message, pid: u32, comm: String, now: Instant, wall: i64) {
        if !m.response {
            self.questions.push_back(now);
            self.dns.push_back(DnsRow {
                at: now,
                wall,
                cookie,
                id: m.id,
                pid,
                comm,
                odd: dns::odd(&m.name),
                name: m.name,
                qtype: m.qtype,
                answer: None,
                addr: None,
            });
            while self.dns.len() > DNS_ROWS {
                self.dns.pop_front();
            }
            return;
        }
        for a in &m.addrs {
            self.names.insert(*a, (m.name.clone(), now));
        }
        let row =
            self.dns.iter_mut().rev().take(200).find(|r| r.cookie == cookie && r.id == m.id && r.answer.is_none());
        if let Some(r) = row {
            r.addr = m.addrs.first().copied();
            r.answer = Some(match (m.rcode, m.addrs.first(), m.aliases.first()) {
                (0, Some(a), _) => a.to_string(),
                (0, None, Some(alias)) => alias.clone(),
                (0, None, None) => "-".into(),
                (rc, _, _) => dns::rcode_name(rc),
            });
        }
    }

    /// Addresses for sockets that were never sampled, and the listening
    /// ports, from a `sock_diag` dump.
    pub fn diag(&mut self, list: &[DiagSock]) {
        use crate::sys::sockdiag::{TCP_CLOSE, TCP_LISTEN};
        self.listening = list
            .iter()
            .filter(|d| (d.tcp && d.state == TCP_LISTEN) || (!d.tcp && d.state == TCP_CLOSE && d.local.port() != 0))
            .map(|d| (d.tcp, d.local.port()))
            .collect();
        for d in list {
            if let Some(s) = self.socks.get_mut(&d.cookie) {
                s.local.get_or_insert(d.local);
                if d.remote.port() != 0 {
                    s.remote.get_or_insert(d.remote);
                }
                s.listen |= d.tcp && d.state == TCP_LISTEN;
            }
        }
    }

    /// Whether some sockets lack addresses, so a `sock_diag` dump would help.
    pub fn wants_diag(&self) -> bool {
        self.socks.values().any(|s| s.remote.is_none() && !s.listen && s.tx + s.rx > 0)
    }

    /// The owner of each socket that has one, for the listening ports.
    pub fn owners(&self) -> HashMap<u64, (u32, String)> {
        self.socks.iter().filter(|(_, s)| s.pid != 0).map(|(c, s)| (*c, (s.pid, s.comm.clone()))).collect()
    }

    fn service_port(&self, s: &Sock) -> Option<u16> {
        let local = s.local?.port();
        if s.listen || self.listening.contains(&(s.tcp, local)) {
            return Some(local);
        }
        s.remote.map(|r| r.port())
    }

    fn proto(&self, s: &Sock) -> Proto {
        let port = self.service_port(s);
        let mut p = s
            .seen
            .filter(|p| *p != Proto::Raw || s.payload)
            .or_else(|| port.and_then(|p| detect::by_port(p, s.tcp)))
            .unwrap_or(if s.tcp { Proto::Tcp } else { Proto::Udp });
        let web = s.hello.as_ref().is_some_and(|h| h.alpn.iter().any(|a| a == "h2" || a.starts_with("http/")));
        if p == Proto::Tls && (web || matches!(port, Some(443 | 8443))) {
            p = Proto::Https;
        }
        p
    }

    fn peer(&self, s: &Sock) -> String {
        if let Some(h) = &s.hello
            && let Some(sni) = &h.sni
            && !h.ech
        {
            return sni.clone();
        }
        if let Some(h) = &s.http_host {
            return h.clone();
        }
        match s.remote {
            Some(r) => match self.names.get(&r.ip()) {
                Some((name, _)) => name.clone(),
                // Only for a connection from before kEye started: these
                // hosts share CDN addresses with other sites, and a new
                // connection that hides its name (ECH, no DNS kEye saw)
                // must not pass for a model API.
                None => self
                    .api_names
                    .get(&r.ip())
                    .filter(|_| s.mid_stream && s.hello.is_none())
                    .cloned()
                    .unwrap_or_else(|| r.to_string()),
            },
            None => "-".into(),
        }
    }

    fn encryption(&self, s: &Sock, p: Proto) -> Option<Encryption> {
        let strong = |t: &str| Some(Encryption { text: t.into(), level: EncLevel::Strong });
        if let Some(sh) = s.server_hello {
            let (cipher, weak_cipher) = tls::cipher_name(sh.cipher);
            let weak = weak_cipher || sh.version < 0x0303;
            let text = format!("{} {cipher}", tls::version_name(sh.version));
            return Some(Encryption { text, level: if weak { EncLevel::Weak } else { EncLevel::Strong } });
        }
        let local = s.remote.is_none_or(|r| is_local(r.ip()));
        let loopback = s.remote.is_some_and(|r| r.ip().is_loopback());
        let plain = |what: &str| {
            let text = if loopback { "none (loopback)".to_string() } else { format!("none ({what})") };
            Some(Encryption { text, level: EncLevel::Plain })
        };
        match p {
            Proto::Https | Proto::Tls => strong("TLS"),
            Proto::Quic => strong("TLS1.3 (QUIC)"),
            Proto::WireGuard => strong("WireGuard"),
            Proto::Ssh => {
                let (client, server) = if self.service_port(s) == s.local.map(|l| l.port()) {
                    (&s.kex_recv, &s.kex_sent)
                } else {
                    (&s.kex_sent, &s.kex_recv)
                };
                match (client, server) {
                    (Some(c), Some(sv)) => ssh::negotiate(c, sv).map(|n| Encryption {
                        text: ssh::describe(&n),
                        level: if ssh::weak(&n) { EncLevel::Weak } else { EncLevel::Strong },
                    }),
                    _ => strong("SSH"),
                }
            }
            // Plain HTTP across the internet is readable and changeable on
            // the way.
            Proto::Http | Proto::H2c if !local => {
                Some(Encryption { text: "none (plain HTTP)".into(), level: EncLevel::Weak })
            }
            Proto::Http | Proto::H2c => plain("plain HTTP"),
            Proto::Dns => plain("plain DNS"),
            Proto::Pgsql | Proto::Mysql | Proto::Redis | Proto::Mqtt | Proto::Smtp | Proto::Imap | Proto::Pop3 => {
                plain("plain")
            }
            Proto::Stratum | Proto::Ntp => plain("plain"),
            _ => None,
        }
    }

    /// The ⚠ in the connection list: an unknown protocol, mining, ssh away
    /// from its port, or a protocol on another one's well-known port, with
    /// a peer on the internet.
    fn flagged(&self, s: &Sock, p: Proto) -> bool {
        let Some(remote) = s.remote else { return false };
        if p == Proto::Stratum {
            return true;
        }
        if is_local(remote.ip()) {
            return false;
        }
        let port = self.service_port(s).unwrap_or(0);
        match p {
            Proto::Raw => s.payload && detect::by_port(port, s.tcp).is_none(),
            Proto::Ssh => !p.ports().contains(&port),
            _ if s.seen.is_some() => detect::by_port(port, s.tcp).is_some_and(|q| {
                let same = |a: Proto, b: Proto| {
                    a.label() == b.label() || matches!((a, b), (Proto::Https | Proto::Tls, Proto::Https | Proto::Tls))
                };
                !same(p, q) && !matches!((p, q), (Proto::H2c, Proto::Http) | (Proto::Udp | Proto::Tcp, _))
            }),
            _ => false,
        }
    }

    fn info(&self, s: &Sock) -> Option<String> {
        if let Some(h) = &s.hello {
            if h.ech {
                return Some("ECH: server name hidden".into());
            }
            if let Some(a) = h.alpn.first() {
                return Some(a.clone());
            }
        }
        s.info.clone().or_else(|| s.peer_software.clone())
    }

    fn conn(&self, s: &Sock, comm: String, p: Proto) -> Conn {
        Conn {
            pid: s.pid,
            comm: if comm.is_empty() { "?".into() } else { comm },
            proto: p.label().into(),
            peer: self.peer(s),
            remote: s.remote.map(|r| r.to_string()).unwrap_or_default(),
            cc: s.remote.filter(|r| is_local(r.ip())).map(|_| "LAN".to_string()),
            rx_bps: s.rx_bps,
            tx_bps: s.tx_bps,
            total: s.tx + s.rx,
            enc: self.encryption(s, p),
            info: self.info(s),
            flagged: self.flagged(s, p),
        }
    }

    /// The connection on socket `cookie`, if it is one the tracker knows.
    pub fn conn_for(&self, cookie: u64) -> Option<Conn> {
        let s = self.socks.get(&cookie).filter(|s| s.remote.is_some() && !s.listen)?;
        Some(self.conn(s, s.comm.clone(), self.proto(s)))
    }

    /// `pid`'s open connections, moving data or not.
    pub fn conns_of(&self, pid: u32, now: Instant) -> Vec<Conn> {
        self.socks
            .values()
            .filter(|s| s.pid == pid && !s.listen && s.remote.is_some())
            .filter(|s| !s.closed || now.duration_since(s.active) <= SHOW_FOR)
            .map(|s| self.conn(s, s.comm.clone(), self.proto(s)))
            .collect()
    }

    /// The connections, the per-protocol totals and the DNS log, into the
    /// snapshot. Also forgets what is long gone.
    /// Looks up [`API_HOSTS`] on a thread every 10 minutes while an AI
    /// agent is followed (`agents`), through the system's resolver, and
    /// takes the answers when they arrive. Without one, nothing needs the
    /// names, and the DNS log is not filled with kEye's own questions.
    fn lookup_apis(&mut self, now: Instant, agents: bool) {
        if let Some(rx) = &self.api_lookup
            && let Ok(names) = rx.try_recv()
        {
            self.api_names = names;
            self.api_lookup = None;
        }
        // Tests set `api_names` themselves: they never touch the network.
        if cfg!(test)
            || !agents
            || self.api_lookup.is_some()
            || self.api_at.is_some_and(|t| now.duration_since(t) < Duration::from_secs(600))
        {
            return;
        }
        self.api_at = Some(now);
        let (tx, rx) = mpsc::channel();
        let started = std::thread::Builder::new().name("keye-api-lookup".into()).spawn(move || {
            let mut names = HashMap::new();
            for host in API_HOSTS {
                for a in (*host, 443).to_socket_addrs().into_iter().flatten() {
                    names.entry(a.ip()).or_insert_with(|| host.to_string());
                }
            }
            let _ = tx.send(names);
        });
        if started.is_ok() {
            self.api_lookup = Some(rx);
        }
    }

    pub fn fill(&mut self, snap: &mut Snapshot, now: Instant) {
        // The sessions are last sample's: the snapshot is updated in place.
        self.lookup_apis(now, !snap.agents.sessions.is_empty());
        let procs: HashMap<u32, &str> = snap.procs.list.iter().map(|p| (p.pid, p.comm.as_str())).collect();
        let mut by_proto: HashMap<&'static str, f64> = HashMap::new();
        let mut conns = Vec::new();
        for s in self.socks.values() {
            let p = self.proto(s);
            if s.tx_bps + s.rx_bps > 0.0 {
                *by_proto.entry(p.label()).or_default() += s.tx_bps + s.rx_bps;
            }
            let recent = now.duration_since(s.active) <= SHOW_FOR;
            if s.listen || !recent || s.remote.is_none() || (s.pid == 0 && !s.payload) {
                continue;
            }
            let comm = procs.get(&s.pid).map_or(s.comm.clone(), |c| c.to_string());
            conns.push(self.conn(s, comm, p));
        }
        conns.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps).total_cmp(&(a.rx_bps + a.tx_bps)).then(b.total.cmp(&a.total)).then(a.pid.cmp(&b.pid))
        });
        conns.truncate(500);
        snap.net.conns = Some(conns);
        let mut protos: Vec<ProtoRate> =
            by_proto.into_iter().map(|(n, bps)| ProtoRate { name: n.into(), bps }).collect();
        protos.sort_by(|a, b| b.bps.total_cmp(&a.bps).then(a.name.cmp(&b.name)));
        snap.net.protocols = Some(protos);
        snap.security.dns = Some(self.dns_log(now));
        self.forget(now);
    }

    fn dns_log(&mut self, now: Instant) -> DnsLog {
        while self.questions.front().is_some_and(|t| now.duration_since(*t) > DNS_WINDOW) {
            self.questions.pop_front();
        }
        // Owners that were not known when the question went out.
        for r in self.dns.iter_mut().filter(|r| r.pid == 0) {
            if let Some(s) = self.socks.get(&r.cookie)
                && s.pid != 0
            {
                r.pid = s.pid;
                r.comm = s.comm.clone();
            }
        }
        let resolver = |c: &str| RESOLVERS.contains(&c);
        let mut entries = Vec::new();
        for (i, r) in self.dns.iter().enumerate().rev() {
            // A resolver asking upstream what a process just asked it.
            if resolver(&r.comm)
                && self.dns.iter().take(i).rev().take(50).any(|q| {
                    !resolver(&q.comm)
                        && q.name.eq_ignore_ascii_case(&r.name)
                        && q.qtype == r.qtype
                        && r.at.duration_since(q.at) < Duration::from_secs(3)
                })
            {
                continue;
            }
            let answer = r.answer.clone().unwrap_or_else(|| {
                if now.duration_since(r.at) > Duration::from_secs(5) { "no answer".into() } else { "…".into() }
            });
            entries.push(DnsEntry {
                time: fmt::clock(r.wall),
                pid: (r.pid != 0).then_some(r.pid),
                process: if r.comm.is_empty() { "?".into() } else { r.comm.clone() },
                query: r.name.clone(),
                qtype: dns::type_name(r.qtype),
                answer,
                cc: r.addr.filter(|a| is_local(*a)).map(|_| "LAN".into()),
                flagged: false,
                note: r.odd.then(|| "odd name".to_string()),
            });
            if entries.len() >= 200 {
                break;
            }
        }
        DnsLog { entries, recent: self.questions.len() as u32 }
    }

    fn forget(&mut self, now: Instant) {
        let prev = &self.prev;
        self.socks.retain(|cookie, s| {
            let idle = now.duration_since(s.active);
            if s.closed {
                return idle < SHOW_FOR;
            }
            prev.contains_key(cookie) || idle < IDLE_FOR
        });
        if self.names.len() > 4096 {
            self.names.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(600));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keye_common::TASK_COMM_LEN;

    fn record(cookie: u64, sent: bool, local: SocketAddr, remote: SocketAddr, data: &[u8]) -> Vec<u8> {
        let (src, dst) = if sent { (local, remote) } else { (remote, local) };
        let v4 = |a: SocketAddr| match a.ip() {
            IpAddr::V4(v) => {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&v.octets());
                b
            }
            IpAddr::V6(v) => v.octets(),
        };
        let h = FlowHeader {
            cookie,
            ts_ns: 0,
            saddr: v4(src),
            daddr: v4(dst),
            len: data.len() as u32,
            uid: 1000,
            sport: src.port(),
            dport: dst.port(),
            family: if src.is_ipv4() { 4 } else { 6 },
            proto: 6,
            dir: if sent { dir::SENT } else { dir::RECEIVED },
            _pad: 0,
        };
        // SAFETY: plain data viewed as bytes.
        let mut v =
            unsafe { std::slice::from_raw_parts((&h as *const FlowHeader).cast::<u8>(), size_of::<FlowHeader>()) }
                .to_vec();
        v.extend(data);
        v
    }

    fn udp(mut rec: Vec<u8>) -> Vec<u8> {
        rec[61] = 17;
        rec
    }

    fn stats(tgid: u32, comm: &str, tx: u64, rx: u64) -> SockStats {
        let mut c = [0u8; TASK_COMM_LEN];
        c[..comm.len()].copy_from_slice(comm.as_bytes());
        SockStats { tx, rx, tgid, proto: 6, closed: 0, listen: 0, _pad: 0, comm: c }
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Bytes from the network must never make a parser panic: that would end
    /// kEye. The same inputs every run; `KEYE_FUZZ=<count>` tries more.
    #[test]
    fn no_bytes_make_the_parsers_panic() {
        let mut ssh = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
        ssh.extend(ssh::tests::kexinit_bytes(["a,b", "c", "d", "e", "f", "g"]));
        // A question, and an answer with an A record and a CNAME.
        let mut dns = vec![0, 1, 0x81, 0, 0, 1, 0, 2, 0, 0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 1, 0, 1];
        dns.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 192, 0, 2, 1]);
        dns.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
        let seeds = [
            tls::tests::client_hello_bytes("github.com", &["h2", "http/1.1"], &[(0x2b, &[2, 3, 4]), (0xfe0d, &[1])]),
            tls::tests::server_hello_bytes(0x0303, 0x1301, Some(0x0304)),
            vec![22, 3, 1, 0, 0, 0, 0, 0, 0],
            ssh,
            dns,
            b"GET /x HTTP/1.1\r\nHost: example.org:80\r\n\r\n".to_vec(),
            b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[]}".to_vec(),
        ];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 16) as usize % n
        };
        let count = std::env::var("KEYE_FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(200_000);
        let ports = [22, 53, 80, 443, 3333, 5432, 50_000];
        let now = Instant::now();
        let mut t = FlowTracker::default();
        for i in 0..count {
            if i % 500 == 0 {
                t = FlowTracker::default();
            }
            let mut d = seeds[rnd(seeds.len())].clone();
            for _ in 0..rnd(6) {
                let at = rnd(d.len());
                d[at] = rnd(256) as u8;
            }
            if rnd(3) == 0 {
                d.truncate(rnd(d.len()) + 1);
            }
            let at = |port: usize| SocketAddr::from(([10, 0, 0, 1], ports[port]));
            let mut rec = record(rnd(20) as u64, rnd(2) == 0, at(rnd(7)), at(rnd(7)), &d);
            if rnd(4) == 0 {
                rec = udp(rec);
            }
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                t.sample(&rec, now, 0, 0);
                // Whatever the ports said, every parser gets them.
                let _ = (tls::client_hello(&d), tls::server_hello(&d), ssh::banner(&d), ssh::kexinit(&d));
                let _ = (dns::parse(&d, false), dns::parse(&d, true));
                let _ = (detect::http_host(&d), detect::stratum_method(&d), detect::by_bytes(&d, i % 2 == 0, 443));
            }));
            assert!(ok.is_ok(), "input {i} panics: {d:02x?}");
        }
    }

    #[test]
    fn a_tls_connection_gets_its_name_and_cipher() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        let (l, r) = (a("10.0.0.2:51000"), a("140.82.114.4:443"));
        t.counters(&[(7, stats(3391, "firefox", 0, 0))], t0);
        t.sample(&record(7, true, l, r, &tls::tests::client_hello_bytes("github.com", &["h2"], &[])), t0, 0, 0);
        t.sample(&record(7, false, l, r, &tls::tests::server_hello_bytes(0x0303, 0x1301, Some(0x0304))), t0, 0, 0);
        let t1 = t0 + Duration::from_secs(1);
        t.counters(&[(7, stats(3391, "firefox", 2048, 1 << 20))], t1);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t1);
        let c = &snap.net.conns.as_ref().unwrap()[0];
        assert_eq!(
            (c.pid, c.comm.as_str(), c.proto.as_str(), c.peer.as_str()),
            (3391, "firefox", "https", "github.com")
        );
        assert_eq!(c.remote, "140.82.114.4:443");
        assert_eq!(c.rx_bps, (1 << 20) as f64);
        let enc = c.enc.as_ref().unwrap();
        assert_eq!((enc.text.as_str(), enc.level), ("TLS1.3 AES128-GCM", EncLevel::Strong));
        assert_eq!(c.info.as_deref(), Some("h2"));
        assert!(!c.flagged);
        let p = snap.net.protocols.as_ref().unwrap();
        assert_eq!((p[0].name.as_str(), p[0].bps), ("https", 2048.0 + (1 << 20) as f64));
    }

    #[test]
    fn odd_connections_are_flagged() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        let l = a("10.0.0.2:40000");
        t.counters(&[(1, stats(4410, "tunneld", 10, 10)), (2, stats(9140, "sh", 10, 10))], t0);
        t.sample(&record(1, false, l, a("203.0.113.9:8443"), b"SSH-2.0-OpenSSH_9.6\r\n"), t0, 0, 0);
        t.sample(&record(2, true, a("10.0.0.2:40001"), a("198.51.100.7:4444"), b"\x00\x13id\n\x7f"), t0, 0, 0);
        t.sample(
            &record(3, true, a("10.0.0.2:40002"), a("10.0.0.40:5432"), b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
            t0,
            0,
            0,
        );
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        let conns = snap.net.conns.unwrap();
        let by = |pid| conns.iter().find(|c| c.pid == pid).unwrap();
        assert_eq!((by(4410).proto.as_str(), by(4410).flagged), ("ssh", true));
        assert_eq!(by(4410).info.as_deref(), Some("OpenSSH_9.6"));
        assert_eq!((by(9140).proto.as_str(), by(9140).flagged), ("raw", true));
        // Postgres on its own port, on the LAN: fine, but unencrypted.
        let pg = conns.iter().find(|c| c.proto == "pgsql").unwrap();
        assert!(!pg.flagged);
        assert_eq!(pg.cc.as_deref(), Some("LAN"));
        assert_eq!(pg.enc.as_ref().unwrap().level, EncLevel::Plain);
    }

    #[test]
    fn broadcast_and_multicast_are_local() {
        for ip in
            ["255.255.255.255", "239.255.255.250", "224.0.0.251", "ff02::fb", "ff05::1:3", "::ffff:255.255.255.255"]
        {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2001:db8::1", "ff0e::1"] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
        // Ubiquiti-style discovery: an unknown protocol to the broadcast
        // address is not an odd connection.
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        t.counters(&[(1, stats(1928, "discovery", 10, 10))], t0);
        let probe = udp(record(1, true, a("192.168.1.20:38571"), a("255.255.255.255:10001"), b"\x01\x00\x00\x00"));
        t.sample(&probe, t0, 0, 0);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        let c = &snap.net.conns.unwrap()[0];
        assert_eq!((c.flagged, c.cc.as_deref()), (false, Some("LAN")));
    }

    #[test]
    fn plain_http_to_the_internet_is_weak() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        t.counters(&[(5, stats(42, "curl", 1, 1))], t0);
        let req = b"GET /x HTTP/1.1\r\nHost: example.org\r\n\r\n";
        t.sample(&record(5, true, a("10.0.0.2:40000"), a("93.184.215.14:80"), req), t0, 0, 0);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        let c = &snap.net.conns.unwrap()[0];
        assert_eq!((c.peer.as_str(), c.info.as_deref()), ("example.org", Some("GET /x")));
        assert_eq!(c.enc.as_ref().unwrap().level, EncLevel::Weak);
    }

    #[test]
    fn dns_questions_meet_their_answers_and_name_peers() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        let (l, ns) = (a("127.0.0.1:41000"), a("127.0.0.53:53"));
        t.counters(&[(9, stats(7720, "cargo", 40, 80))], t0);
        t.sample(&udp(record(9, true, l, ns, &dns::tests::query(77, "static.crates.io", 1))), t0, 0, 1_000_000);
        let ans = dns::tests::answer(77, "static.crates.io", None, &[[151, 101, 2, 137]], 0);
        t.sample(&udp(record(9, false, l, ns, &ans)), t0, 0, 1_000_000);
        // The resolver asks upstream for the same name: left out.
        t.counters(&[(9, stats(7720, "cargo", 40, 80)), (10, stats(642, "systemd-resolve", 40, 80))], t0);
        let up = dns::tests::query(5, "static.crates.io", 1);
        t.sample(&udp(record(10, true, a("10.0.0.2:5353"), a("1.1.1.1:53"), &up)), t0, 0, 1_000_000);
        let odd = dns::tests::query(78, "aGVsbG8.dnslog.example", 16);
        t.sample(&udp(record(9, true, l, ns, &odd)), t0, 0, 1_000_000);
        // A connection to the address the answer gave is named by it.
        t.counters(&[(11, stats(7720, "cargo", 500, 0))], t0);
        t.sample(&record(11, true, a("10.0.0.2:40100"), a("151.101.2.137:443"), b"\x17\x03\x03\x00\x10"), t0, 0, 0);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        let log = snap.security.dns.unwrap();
        assert_eq!(log.recent, 3);
        assert_eq!(log.entries.len(), 2, "{:?}", log.entries);
        let (odd_row, row) = (&log.entries[0], &log.entries[1]);
        assert_eq!((row.pid, row.process.as_str(), row.qtype.as_str()), (Some(7720), "cargo", "A"));
        assert_eq!(row.answer, "151.101.2.137");
        assert_eq!(
            (odd_row.note.as_deref(), odd_row.qtype.as_str(), odd_row.answer.as_str()),
            (Some("odd name"), "TXT", "…")
        );
        let c = snap.net.conns.unwrap().into_iter().find(|c| c.remote.starts_with("151.")).unwrap();
        assert_eq!(c.peer, "static.crates.io");
    }

    #[test]
    fn connections_from_before_keye_are_named_by_its_api_lookup() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        t.api_names.insert("160.79.104.10".parse().unwrap(), "api.anthropic.com".into());
        // Mid-stream: no handshake, no DNS answer kEye saw.
        t.counters(&[(12, stats(8136, "claude", 900, 300)), (13, stats(8136, "claude", 10, 10))], t0);
        let tls = b"\x17\x03\x03\x00\x10";
        t.sample(&record(12, true, a("10.0.0.2:40200"), a("160.79.104.10:443"), tls), t0, 0, 0);
        t.sample(&record(13, true, a("10.0.0.2:40201"), a("35.190.46.17:443"), tls), t0, 0, 0);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        let conns = snap.net.conns.unwrap();
        let peer = |ip: &str| conns.iter().find(|c| c.remote.starts_with(ip)).unwrap().peer.clone();
        assert_eq!(peer("160."), "api.anthropic.com");
        assert_eq!(peer("35."), "35.190.46.17:443", "no name: the address");
    }

    #[test]
    fn a_new_connection_hiding_its_name_is_never_a_model_api() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        t.api_names.insert("104.18.32.47".parse().unwrap(), "chatgpt.com".into());
        t.counters(&[(12, stats(9000, "curl", 900, 300))], t0);
        // A handshake with no server name, to an address the API shares.
        let hello = tls::tests::client_hello_bytes("", &[], &[]);
        t.sample(&record(12, true, a("10.0.0.2:40200"), a("104.18.32.47:443"), &hello), t0, 0, 0);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, t0);
        assert_eq!(snap.net.conns.unwrap()[0].peer, "104.18.32.47:443");
    }

    #[test]
    fn closed_and_idle_sockets_go_away() {
        let mut t = FlowTracker::default();
        let t0 = Instant::now();
        let mut closed = stats(1, "a", 5, 5);
        closed.closed = 1;
        let del = t.counters(&[(1, closed), (2, stats(2, "b", 5, 5))], t0);
        assert_eq!(del, [1]);
        let later = t0 + IDLE_FOR + Duration::from_secs(1);
        let del = t.counters(&[(2, stats(2, "b", 5, 5))], later);
        assert_eq!(del, [2]);
        let mut snap = Snapshot::default();
        t.fill(&mut snap, later);
        assert!(t.socks.is_empty());
    }
}
