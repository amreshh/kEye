//! Every TCP and UDP socket of this network namespace, listed through
//! `NETLINK_SOCK_DIAG` as `ss` does: addresses, state, owner uid, inode,
//! and the socket cookie the eBPF side keys its counters by. It needs no
//! privileges.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagSock {
    pub tcp: bool,
    /// A `TCP_*` state; an unconnected UDP socket is `TCP_CLOSE`.
    pub state: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub cookie: u64,
    pub uid: u32,
    pub inode: u32,
}

pub const TCP_CLOSE: u8 = 7;
pub const TCP_LISTEN: u8 = 10;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const HDR: usize = 16;
/// `struct inet_diag_msg`.
const MSG: usize = 72;

/// `struct nlmsghdr` + `struct inet_diag_req_v2` asking for every socket
/// of one family and protocol.
fn request(family: u8, protocol: u8, seq: u32) -> [u8; HDR + 56] {
    let mut r = [0u8; HDR + 56];
    r[0..4].copy_from_slice(&((HDR + 56) as u32).to_ne_bytes());
    r[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    r[6..8].copy_from_slice(&flags.to_ne_bytes());
    r[8..12].copy_from_slice(&seq.to_ne_bytes());
    r[HDR] = family;
    r[HDR + 1] = protocol;
    // All states.
    r[HDR + 4..HDR + 8].copy_from_slice(&u32::MAX.to_ne_bytes());
    r
}

fn addr(family: u8, b: &[u8], port: [u8; 2]) -> SocketAddr {
    let ip = if family == libc::AF_INET as u8 {
        IpAddr::from([b[0], b[1], b[2], b[3]])
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&b[..16]).unwrap_or_default())
    };
    // An IPv4 peer of a dual-stack socket shows as ::ffff:a.b.c.d.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    SocketAddr::new(ip, u16::from_be_bytes(port))
}

/// Reads the sockets in one buffer of replies; `Some(true)` at the end of
/// the dump.
fn parse(buf: &[u8], tcp: bool, out: &mut Vec<DiagSock>) -> io::Result<bool> {
    let mut at = 0;
    while at + HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[at + 4..at + 6].try_into().unwrap());
        if len < HDR || at + len > buf.len() {
            break;
        }
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = buf.get(at + HDR..at + HDR + 4).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()));
                return Err(io::Error::from_raw_os_error(-code));
            }
            SOCK_DIAG_BY_FAMILY if len >= HDR + MSG => {
                let m = &buf[at + HDR..at + HDR + MSG];
                let family = m[0];
                let id = &m[4..52];
                let cookie = u32::from_ne_bytes(id[40..44].try_into().unwrap()) as u64
                    | (u32::from_ne_bytes(id[44..48].try_into().unwrap()) as u64) << 32;
                out.push(DiagSock {
                    tcp,
                    state: m[1],
                    local: addr(family, &id[4..20], [id[0], id[1]]),
                    remote: addr(family, &id[20..36], [id[2], id[3]]),
                    cookie,
                    uid: u32::from_ne_bytes(m[64..68].try_into().unwrap()),
                    inode: u32::from_ne_bytes(m[68..72].try_into().unwrap()),
                });
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(false)
}

/// Every TCP and UDP socket, IPv4 and IPv6.
pub fn dump() -> io::Result<Vec<DiagSock>> {
    // SAFETY: socket(2) with constant arguments; the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a new descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    let kinds = [
        (libc::AF_INET, libc::IPPROTO_TCP),
        (libc::AF_INET6, libc::IPPROTO_TCP),
        (libc::AF_INET, libc::IPPROTO_UDP),
        (libc::AF_INET6, libc::IPPROTO_UDP),
    ];
    for (seq, (family, proto)) in kinds.into_iter().enumerate() {
        let req = request(family as u8, proto as u8, seq as u32 + 1);
        // SAFETY: req is a valid buffer of its length; an unconnected
        // netlink socket sends to the kernel.
        if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            // SAFETY: buf is writable for its length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 || parse(&buf[..n as usize], proto == libc::IPPROTO_TCP, &mut out)? {
                break;
            }
        }
    }
    Ok(out)
}

/// `UNIX_DIAG_NAME` and `UNIX_DIAG_PEER`, the attributes asked for.
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_PEER: u16 = 2;
const UDIAG_SHOW_NAME: u32 = 1;
const UDIAG_SHOW_PEER: u32 = 4;
/// `struct unix_diag_msg`.
const UNIX_MSG: usize = 16;

/// A unix socket's inode, its path (`@` for an abstract name) and the
/// inode of the socket at the other end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSock {
    pub inode: u32,
    pub name: Option<String>,
    pub peer: Option<u32>,
}

/// Reads unix sockets from one buffer of replies; `true` at the end.
fn parse_unix(buf: &[u8], out: &mut Vec<UnixSock>) -> io::Result<bool> {
    let mut at = 0;
    while at + HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[at + 4..at + 6].try_into().unwrap());
        if len < HDR || at + len > buf.len() {
            break;
        }
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = buf.get(at + HDR..at + HDR + 4).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()));
                return Err(io::Error::from_raw_os_error(-code));
            }
            SOCK_DIAG_BY_FAMILY if len >= HDR + UNIX_MSG => {
                let m = &buf[at + HDR..at + len];
                let mut sock =
                    UnixSock { inode: u32::from_ne_bytes(m[4..8].try_into().unwrap()), ..Default::default() };
                // Attributes: a 4-byte header (length, type), then the
                // value, padded to 4.
                let mut a = UNIX_MSG;
                while a + 4 <= m.len() {
                    let alen = u16::from_ne_bytes(m[a..a + 2].try_into().unwrap()) as usize;
                    let aty = u16::from_ne_bytes(m[a + 2..a + 4].try_into().unwrap());
                    if alen < 4 || a + alen > m.len() {
                        break;
                    }
                    let v = &m[a + 4..a + alen];
                    match aty {
                        UNIX_DIAG_NAME if !v.is_empty() => {
                            sock.name = Some(if v[0] == 0 {
                                format!("@{}", String::from_utf8_lossy(&v[1..]))
                            } else {
                                String::from_utf8_lossy(v.split(|&b| b == 0).next().unwrap_or(v)).into_owned()
                            });
                        }
                        UNIX_DIAG_PEER if v.len() >= 4 => {
                            sock.peer = Some(u32::from_ne_bytes(v[..4].try_into().unwrap()))
                        }
                        _ => {}
                    }
                    a += (alen + 3) & !3;
                }
                out.push(sock);
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(false)
}

/// Every unix socket of this network namespace, with names and peers.
pub fn dump_unix() -> io::Result<Vec<UnixSock>> {
    // SAFETY: socket(2) with constant arguments; the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a new descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // `struct nlmsghdr` + `struct unix_diag_req`.
    let mut req = [0u8; HDR + 24];
    req[0..4].copy_from_slice(&((HDR + 24) as u32).to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[HDR] = libc::AF_UNIX as u8;
    req[HDR + 4..HDR + 8].copy_from_slice(&u32::MAX.to_ne_bytes());
    req[HDR + 12..HDR + 16].copy_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_PEER).to_ne_bytes());
    req[HDR + 16..HDR + 24].copy_from_slice(&[0xff; 8]);
    // SAFETY: req is a valid buffer of its length.
    if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    loop {
        // SAFETY: buf is writable for its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 || parse_unix(&buf[..n as usize], &mut out)? {
            return Ok(out);
        }
    }
}

/// A client socket's inode → the path of the server it is connected to:
/// what a sandboxed program reaches through its unix sockets. The client
/// can be in another network namespace; the server's end is here.
pub fn unix_servers(socks: &[UnixSock]) -> std::collections::HashMap<u32, String> {
    let mut out = std::collections::HashMap::new();
    for s in socks {
        if let (Some(name), Some(peer)) = (&s.name, s.peer) {
            out.insert(peer, name.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(family: u8, state: u8, local: ([u8; 4], u16), remote: ([u8; 4], u16), cookie: u64) -> Vec<u8> {
        let mut m = vec![0u8; MSG];
        m[0] = family;
        m[1] = state;
        m[4..6].copy_from_slice(&local.1.to_be_bytes());
        m[6..8].copy_from_slice(&remote.1.to_be_bytes());
        m[8..12].copy_from_slice(&local.0);
        m[24..28].copy_from_slice(&remote.0);
        m[44..48].copy_from_slice(&(cookie as u32).to_ne_bytes());
        m[48..52].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
        m[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        m[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        let mut h = ((HDR + MSG) as u32).to_ne_bytes().to_vec();
        h.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        h.extend([0u8; 10]);
        h.extend(m);
        h
    }

    #[test]
    fn parses_replies() {
        const TCP_ESTABLISHED: u8 = 1;
        let mut buf = reply(2, TCP_ESTABLISHED, ([10, 0, 0, 2], 51000), ([140, 82, 114, 4], 443), 0x1_0000_0007);
        buf.extend(reply(2, TCP_LISTEN, ([0, 0, 0, 0], 22), ([0; 4], 0), 9));
        let mut done = (HDR as u32).to_ne_bytes().to_vec();
        done.extend(NLMSG_DONE.to_ne_bytes());
        done.extend([0u8; 10]);
        buf.extend(done);
        let mut out = Vec::new();
        assert!(parse(&buf, true, &mut out).unwrap());
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].remote, "140.82.114.4:443".parse().unwrap());
        assert_eq!(out[0].cookie, 0x1_0000_0007);
        assert_eq!((out[0].uid, out[0].inode), (1000, 4242));
        assert_eq!(out[1].state, TCP_LISTEN);
        assert_eq!(out[1].local.port(), 22);
    }

    #[test]
    fn lists_our_own_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let Ok(all) = dump() else { return }; // no netlink in some sandboxes
        assert!(all.iter().any(|s| s.tcp && s.state == TCP_LISTEN && s.local.port() == port && s.cookie != 0));
    }

    #[test]
    fn parses_unix_replies() {
        // A message with a name and a peer, then DONE.
        let mut m = Vec::new();
        let mut body = vec![libc::AF_UNIX as u8, 1, 1, 0];
        body.extend(77u32.to_ne_bytes());
        body.extend([0u8; 8]);
        let name = b"/tmp/.X11-unix/X0";
        body.extend(((4 + name.len()) as u16).to_ne_bytes());
        body.extend(UNIX_DIAG_NAME.to_ne_bytes());
        body.extend(name);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend(8u16.to_ne_bytes());
        body.extend(UNIX_DIAG_PEER.to_ne_bytes());
        body.extend(99u32.to_ne_bytes());
        m.extend(((HDR + body.len()) as u32).to_ne_bytes());
        m.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        m.extend([0u8; 10]);
        m.extend(&body);
        m.extend((HDR as u32).to_ne_bytes());
        m.extend(NLMSG_DONE.to_ne_bytes());
        m.extend([0u8; 10]);
        let mut out = Vec::new();
        assert!(parse_unix(&m, &mut out).unwrap());
        assert_eq!(out, vec![UnixSock { inode: 77, name: Some("/tmp/.X11-unix/X0".into()), peer: Some(99) }]);
        assert_eq!(unix_servers(&out).get(&99).map(String::as_str), Some("/tmp/.X11-unix/X0"));
    }

    #[test]
    fn lists_unix_sockets_here() {
        let l = std::os::unix::net::UnixListener::bind(
            std::env::temp_dir().join(format!("keye-diag-{}", std::process::id())),
        );
        let socks = dump_unix().expect("the unix dump works unprivileged");
        assert!(!socks.is_empty());
        if let Ok(l) = l {
            let path = l.local_addr().ok().and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned()));
            assert!(socks.iter().any(|s| s.name == path), "our listener is listed");
            if let Some(p) = path {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}
