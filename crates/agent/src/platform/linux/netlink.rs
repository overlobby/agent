//! The few rtnetlink requests boost routing's adapter needs: an address,
//! routes to single addresses, and a route lookup. Hand written instead of a
//! netlink crate, to keep the dependency set small.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLMSG_HDR: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PREFSRC: u16 = 7;

const AF_INET: u8 = 2;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTPROT_STATIC: u8 = 4;

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(kind: u16, flags: u16, body: &[u8]) -> Self {
        let mut buf = vec![0u8; NLMSG_HDR];
        buf[4..6].copy_from_slice(&kind.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(body);
        Self { buf }
    }

    fn attr(mut self, kind: u16, data: &[u8]) -> Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        self
    }

    fn u32(self, kind: u16, v: u32) -> Self {
        self.attr(kind, &v.to_ne_bytes())
    }

    fn finish(mut self, seq: u32) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.buf
    }
}

fn rtmsg(dst_len: u8, table: u8, protocol: u8, scope: u8, kind: u8) -> [u8; 12] {
    [AF_INET, dst_len, 0, 0, table, protocol, scope, kind, 0, 0, 0, 0]
}

/// Iterates `(type, payload)` over netlink messages, bounds-checked.
fn messages(buf: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        let hdr = buf.get(off..off + NLMSG_HDR)?;
        let len = u32::from_ne_bytes(hdr[0..4].try_into().ok()?) as usize;
        if len < NLMSG_HDR || off + len > buf.len() {
            return None;
        }
        let kind = u16::from_ne_bytes(hdr[4..6].try_into().ok()?);
        let seq = u32::from_ne_bytes(hdr[8..12].try_into().ok()?);
        let payload = &buf[off + NLMSG_HDR..off + len];
        off += (len + 3) & !3;
        Some((kind, seq, payload))
    })
}

fn attrs(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        let h = buf.get(off..off + 4)?;
        let len = u16::from_ne_bytes([h[0], h[1]]) as usize;
        let kind = u16::from_ne_bytes([h[2], h[3]]);
        if len < 4 || off + len > buf.len() {
            return None;
        }
        let data = &buf[off + 4..off + len];
        off += (len + 3) & !3;
        Some((kind, data))
    })
}

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket syscall; the result is checked and wrapped.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed sockaddr_nl is valid; we set the family.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: sa is a valid sockaddr_nl of the given length.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

impl Netlink {
    pub fn open() -> io::Result<Self> {
        let fd = socket()?;
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        // SAFETY: tv is a valid timeval for SO_RCVTIMEO.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        Ok(Self { fd, seq: 1 })
    }

    /// Sends one request and returns the replies to it (up to the ack or
    /// the first data message).
    fn request(&mut self, msg: Msg) -> io::Result<Vec<(u16, Vec<u8>)>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let bytes = msg.finish(seq);
        // SAFETY: bytes is a valid buffer of the given length.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; 32 * 1024];
        let mut out = Vec::new();
        loop {
            // SAFETY: buf is a valid writable buffer of the given length.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut done = false;
            for (kind, mseq, payload) in messages(&buf[..n as usize]) {
                if mseq != seq {
                    continue;
                }
                match kind {
                    NLMSG_ERROR => {
                        let code = payload.get(0..4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        done = true;
                    }
                    NLMSG_DONE => done = true,
                    _ => {
                        out.push((kind, payload.to_vec()));
                        done = true;
                    }
                }
            }
            if done {
                return Ok(out);
            }
        }
    }

    fn ack(&mut self, msg: Msg) -> io::Result<()> {
        self.request(msg).map(|_| ())
    }

    pub fn add_addr(&mut self, index: u32, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let mut body = vec![AF_INET, prefix, 0, RT_SCOPE_UNIVERSE];
        body.extend_from_slice(&index.to_ne_bytes());
        let m = Msg::new(RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &body)
            .attr(IFA_LOCAL, &addr.octets())
            .attr(IFA_ADDRESS, &addr.octets());
        match self.ack(m) {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            r => r,
        }
    }

    /// `ip route add <dst>/32 dev <index>`, or `del`.
    pub fn host_route(&mut self, index: u32, dst: Ipv4Addr, add: bool) -> io::Result<()> {
        let (kind, flags) = if add { (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL) } else { (RTM_DELROUTE, 0) };
        let m = Msg::new(kind, NLM_F_REQUEST | NLM_F_ACK | flags, &rtmsg(32, 0, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST))
            .attr(RTA_DST, &dst.octets())
            .u32(RTA_OIF, index);
        self.ack(m)
    }

    /// The interface traffic to `dst` leaves by (`ip route get <dst>`).
    pub fn route_get(&mut self, dst: Ipv4Addr) -> io::Result<(Option<Ipv4Addr>, Option<u32>)> {
        let m = Msg::new(RTM_GETROUTE, NLM_F_REQUEST, &rtmsg(32, 0, 0, 0, 0))
            .attr(RTA_DST, &dst.octets());
        let replies = self.request(m)?;
        let mut src = None;
        let mut oif = None;
        for (kind, payload) in &replies {
            if *kind != RTM_NEWROUTE || payload.len() < 12 {
                continue;
            }
            for (a, data) in attrs(&payload[12..]) {
                match (a, data.len()) {
                    (RTA_PREFSRC, 4) => src = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                    (RTA_OIF, 4) => oif = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]])),
                    _ => {}
                }
            }
        }
        Ok((src, oif))
    }
}

pub fn if_index(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: c is a valid NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_parsing_is_bounds_checked() {
        let m = Msg::new(RTM_NEWROUTE, 0, &[0; 12]).u32(RTA_OIF, 7).finish(5);
        let v: Vec<_> = messages(&m).collect();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1, 5);
        let a: Vec<_> = attrs(&v[0].2[12..]).collect();
        assert_eq!(a, vec![(RTA_OIF, &7u32.to_ne_bytes()[..])]);
        for cut in 0..m.len() {
            let _ = messages(&m[..cut]).count();
            let _ = attrs(&m[..cut]).count();
        }
        let mut bad = m.clone();
        bad[0] = 0xff;
        assert_eq!(messages(&bad).count(), 0);
    }

    #[test]
    fn route_get_works_unprivileged() {
        // Loopback always resolves; no privileges needed.
        let mut nl = Netlink::open().unwrap();
        let (src, oif) = nl.route_get(Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(src, Some(Ipv4Addr::LOCALHOST));
        assert!(oif.is_some());
    }
}
