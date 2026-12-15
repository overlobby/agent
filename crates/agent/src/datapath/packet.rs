//! Inner IPv4 packets: parsing, incremental rewrites and small builders.
//!
//! Everything here takes untrusted bytes from the network (players' packets,
//! through the PoPs), so it never panics: every access is bounds-checked and
//! malformed input is an error. Version 1 is IPv4 only; [`parse`] dispatches on the version nibble so IPv6 can be added beside it.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    /// IPv6 or another version; counted, not handled in version 1.
    NotIpv4(u8),
    Truncated,
    Malformed,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty packet"),
            Self::NotIpv4(v) => write!(f, "IP version {v} not supported"),
            Self::Truncated => f.write_str("truncated packet"),
            Self::Malformed => f.write_str("malformed packet"),
        }
    }
}

/// What the datapath needs to know about an inner IPv4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub ihl: usize,
    pub total_len: usize,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub id: u16,
    /// Fragment offset in 8-byte units.
    pub frag_offset: u16,
    pub more_fragments: bool,
    /// Source and destination ports: TCP or UDP, first (or only) fragment.
    pub ports: Option<(u16, u16)>,
    /// TCP flags byte, when `ports` is set and the protocol is TCP.
    pub tcp_flags: Option<u8>,
}

impl Packet {
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.frag_offset != 0
    }

    #[cfg(test)]
    pub fn is_first_fragment(&self) -> bool {
        self.frag_offset == 0
    }

    pub fn src_sock(&self) -> Option<SocketAddrV4> {
        self.ports.map(|(s, _)| SocketAddrV4::new(self.src, s))
    }

    pub fn dst_sock(&self) -> Option<SocketAddrV4> {
        self.ports.map(|(_, d)| SocketAddrV4::new(self.dst, d))
    }

    pub fn is_tcp_syn(&self) -> bool {
        self.tcp_flags.is_some_and(|f| f & TCP_SYN != 0)
    }

    /// The transport payload (UDP data), for unfragmented UDP packets.
    pub fn udp_payload<'a>(&self, pkt: &'a [u8]) -> Option<&'a [u8]> {
        if self.proto != PROTO_UDP || self.is_fragment() {
            return None;
        }
        let start = self.ihl.checked_add(8)?;
        pkt.get(start..self.total_len)
    }

    /// The data of a TCP segment (empty for a fragment after the first).
    pub fn tcp_payload<'a>(&self, pkt: &'a [u8]) -> &'a [u8] {
        let data = || {
            self.tcp_flags?;
            let offset = usize::from(pkt.get(self.ihl.checked_add(12)?)? >> 4) * 4;
            pkt.get(self.ihl.checked_add(offset)?..self.total_len)
        };
        data().unwrap_or_default()
    }
}

/// The reset that refuses a player's TCP segment, as a closed port answers
/// it (RFC 9293 3.5.2). `None` for a reset.
pub fn reset_for(pkt: &[u8], info: &Packet) -> Option<Vec<u8>> {
    let (flags, src, dst) = (info.tcp_flags?, info.src_sock()?, info.dst_sock()?);
    if flags & TCP_RST != 0 {
        return None;
    }
    let word = |off: usize| Some(u32::from_be_bytes(pkt.get(info.ihl + off..info.ihl + off + 4)?.try_into().ok()?));
    let (seq, ack) = (word(4)?, word(8)?);
    if flags & TCP_ACK != 0 {
        return Some(build_tcp(dst, src, ack, 0, TCP_RST, None));
    }
    let used = info.tcp_payload(pkt).len() as u32 + u32::from(flags & TCP_SYN != 0) + u32::from(flags & TCP_FIN != 0);
    Some(build_tcp(dst, src, 0, seq.wrapping_add(used), TCP_RST | TCP_ACK, None))
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off.checked_add(1)?)?]))
}

fn addr_at(b: &[u8], off: usize) -> Option<Ipv4Addr> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
}

/// Parses an inner packet. Only the bytes up to the IPv4 total length count;
/// anything after it (padding) is ignored by every user of [`Packet`].
pub fn parse(pkt: &[u8]) -> Result<Packet, ParseError> {
    let v = *pkt.first().ok_or(ParseError::Empty)?;
    match v >> 4 {
        4 => parse_ipv4(pkt),
        other => Err(ParseError::NotIpv4(other)),
    }
}

fn parse_ipv4(pkt: &[u8]) -> Result<Packet, ParseError> {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 {
        return Err(ParseError::Malformed);
    }
    if pkt.len() < ihl {
        return Err(ParseError::Truncated);
    }
    let total_len = usize::from(be16(pkt, 2).ok_or(ParseError::Truncated)?);
    if total_len < ihl {
        return Err(ParseError::Malformed);
    }
    if total_len > pkt.len() {
        return Err(ParseError::Truncated);
    }
    let id = be16(pkt, 4).ok_or(ParseError::Truncated)?;
    let ff = be16(pkt, 6).ok_or(ParseError::Truncated)?;
    let more_fragments = ff & 0x2000 != 0;
    let frag_offset = ff & 0x1fff;
    let proto = *pkt.get(9).ok_or(ParseError::Truncated)?;
    let src = addr_at(pkt, 12).ok_or(ParseError::Truncated)?;
    let dst = addr_at(pkt, 16).ok_or(ParseError::Truncated)?;
    let mut ports = None;
    let mut tcp_flags = None;
    if frag_offset == 0 {
        let l4 = &pkt[ihl..total_len];
        match proto {
            PROTO_UDP => {
                if l4.len() < 8 {
                    return Err(ParseError::Truncated);
                }
                let ulen = usize::from(be16(l4, 4).ok_or(ParseError::Truncated)?);
                if ulen < 8 || (!more_fragments && ulen != l4.len()) {
                    return Err(ParseError::Malformed);
                }
                ports = Some((be16(l4, 0).unwrap_or(0), be16(l4, 2).unwrap_or(0)));
            }
            PROTO_TCP => {
                if l4.len() < 20 {
                    return Err(ParseError::Truncated);
                }
                let doff = usize::from(l4[12] >> 4) * 4;
                if doff < 20 || doff > l4.len() {
                    return Err(ParseError::Malformed);
                }
                ports = Some((be16(l4, 0).unwrap_or(0), be16(l4, 2).unwrap_or(0)));
                tcp_flags = Some(l4[13]);
            }
            _ => {}
        }
    }
    Ok(Packet {
        ihl,
        total_len,
        proto,
        src,
        dst,
        id,
        frag_offset,
        more_fragments,
        ports,
        tcp_flags,
    })
}

/// One's-complement sum of `data` (RFC 1071), not yet folded or inverted.
pub fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes(*c)));
    }
    if let [last] = rest {
        acc = acc.wrapping_add(u32::from(*last) << 8);
    }
    acc
}

pub fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn ipv4_header(out: &mut [u8], total: usize, proto: u8, src: Ipv4Addr, dst: Ipv4Addr, id: u16) {
    out[0] = 0x45;
    out[1] = 0;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[4..6].copy_from_slice(&id.to_be_bytes());
    // Don't fragment: the inner MTU is enforced end to end.
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[8] = 64;
    out[9] = proto;
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&src.octets());
    out[16..20].copy_from_slice(&dst.octets());
    let c = fold(sum16(&out[..20], 0));
    out[10..12].copy_from_slice(&c.to_be_bytes());
}

fn pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u32 {
    let mut acc = sum16(&src.octets(), 0);
    acc = sum16(&dst.octets(), acc);
    acc = acc.wrapping_add(u32::from(proto));
    acc.wrapping_add(len as u32)
}

/// Largest inner packet we ever build or accept.
pub const MAX_INNER: usize = 1500;

/// Builds an IPv4 UDP packet with a full checksum. `None` if it would not
/// fit in [`MAX_INNER`].
pub fn build_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8], id: u16) -> Option<Vec<u8>> {
    let total = 28usize.checked_add(payload.len())?;
    if total > MAX_INNER {
        return None;
    }
    let mut p = vec![0u8; total];
    ipv4_header(&mut p, total, PROTO_UDP, *src.ip(), *dst.ip(), id);
    let ulen = total - 20;
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&(ulen as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let mut c = fold(sum16(&p[20..], pseudo_sum(*src.ip(), *dst.ip(), PROTO_UDP, ulen)));
    if c == 0 {
        c = 0xffff;
    }
    p[26..28].copy_from_slice(&c.to_be_bytes());
    Some(p)
}

/// Builds an IPv4 TCP segment without options or payload, with a full
/// checksum.
pub fn build_tcp(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: Option<u16>,
) -> Vec<u8> {
    let opt = if mss.is_some() { 4 } else { 0 };
    let total = 40 + opt;
    let mut p = vec![0u8; total];
    ipv4_header(&mut p, total, PROTO_TCP, *src.ip(), *dst.ip(), 0);
    let t = &mut p[20..];
    t[0..2].copy_from_slice(&src.port().to_be_bytes());
    t[2..4].copy_from_slice(&dst.port().to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = (((20 + opt) / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    if let Some(m) = mss {
        t[20] = 2;
        t[21] = 4;
        t[22..24].copy_from_slice(&m.to_be_bytes());
    }
    let c = fold(sum16(&p[20..], pseudo_sum(*src.ip(), *dst.ip(), PROTO_TCP, 20 + opt)));
    p[36..38].copy_from_slice(&c.to_be_bytes());
    p
}

/// Builds a bare acknowledgement with the given window field.
pub fn build_ack(src: SocketAddrV4, dst: SocketAddrV4, seq: u32, ack: u32, window: u16) -> Vec<u8> {
    let mut p = build_tcp(src, dst, seq, ack, TCP_ACK, None);
    p[34..36].copy_from_slice(&window.to_be_bytes());
    tcp_checksum(&mut p);
    p
}

/// Recomputes the TCP checksum of a packet with a 20-byte IPv4 header.
fn tcp_checksum(p: &mut [u8]) {
    p[36..38].copy_from_slice(&[0, 0]);
    let addr = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
    let c = fold(sum16(&p[20..], pseudo_sum(addr(12), addr(16), PROTO_TCP, p.len() - 20)));
    p[36..38].copy_from_slice(&c.to_be_bytes());
}

/// Appends TCP `options` (a multiple of 4 bytes) and `data` to a
/// packet from [`build_tcp`].
#[cfg(test)]
pub fn extend_tcp(p: &[u8], options: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = [p, options, data].concat();
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[32] += (options.len() as u8 / 4) << 4;
    p[10..12].copy_from_slice(&[0, 0]);
    let c = fold(sum16(&p[..20], 0));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    tcp_checksum(&mut p);
    p
}

/// Verifies the IPv4 header checksum and, for unfragmented TCP/UDP, the
/// transport checksum.
pub fn checksums_ok(pkt: &[u8]) -> bool {
    let Ok(info) = parse(pkt) else { return false };
    if fold(sum16(&pkt[..info.ihl], 0)) != 0 {
        return false;
    }
    if info.is_fragment() {
        return true;
    }
    let l4 = &pkt[info.ihl..info.total_len];
    match info.proto {
        PROTO_UDP if l4.get(6..8) == Some(&[0, 0]) => true,
        PROTO_UDP | PROTO_TCP => {
            fold(sum16(l4, pseudo_sum(info.src, info.dst, info.proto, l4.len()))) == 0
        }
        _ => true,
    }
}

/// The MSS option of a TCP SYN.
#[cfg(test)]
pub fn tcp_mss(pkt: &[u8]) -> Option<u16> {
    let info = parse(pkt).ok()?;
    if info.proto != PROTO_TCP || !info.is_tcp_syn() {
        return None;
    }
    let t = pkt.get(info.ihl..info.total_len)?;
    let doff = usize::from(t[12] >> 4) * 4;
    let mut i = 20;
    while i < doff {
        match *t.get(i)? {
            0 => return None,
            1 => i += 1,
            2 => return be16(t, i + 2),
            _ => i += usize::from(*t.get(i + 1)?).max(2),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn udp_build_and_parse() {
        let p = build_udp(sa("203.0.113.5:5555"), sa("198.51.100.1:30001"), b"hello", 7).unwrap();
        assert!(checksums_ok(&p));
        let info = parse(&p).unwrap();
        assert_eq!(info.ports, Some((5555, 30001)));
        assert_eq!(info.udp_payload(&p), Some(&b"hello"[..]));
        assert_eq!(info.dst_sock(), Some(sa("198.51.100.1:30001")));
    }

    #[test]
    fn tcp_build_and_parse() {
        let p = build_tcp(sa("203.0.113.5:40000"), sa("198.51.100.1:30002"), 1, 0, TCP_SYN, Some(1460));
        assert!(checksums_ok(&p));
        assert!(parse(&p).unwrap().is_tcp_syn());
        assert_eq!(tcp_mss(&p), Some(1460));
    }

    #[test]
    fn later_fragments_have_no_ports() {
        let mut p = build_udp(sa("1.2.3.4:1"), sa("5.6.7.8:2"), &[0u8; 40], 9).unwrap();
        // Offset 3 (24 bytes), more fragments.
        p[6] = 0x20;
        p[7] = 3;
        let info = parse(&p).unwrap();
        assert!(info.is_fragment() && !info.is_first_fragment());
        assert_eq!(info.ports, None);
    }

    #[test]
    fn parse_rejects_garbage_without_panicking() {
        assert_eq!(parse(&[]), Err(ParseError::Empty));
        assert_eq!(parse(&[0x60; 40]), Err(ParseError::NotIpv4(6)));
        assert_eq!(parse(&[0x44; 40]), Err(ParseError::Malformed));
        assert_eq!(parse(&[0x45, 0, 0, 10]), Err(ParseError::Truncated));
        // Claimed total length past the buffer.
        let mut p = build_udp(sa("1.2.3.4:1"), sa("5.6.7.8:2"), b"abc", 0).unwrap();
        p[3] = 200;
        assert_eq!(parse(&p), Err(ParseError::Truncated));
        // Every prefix and random bytes: no panic.
        let good = build_tcp(sa("1.2.3.4:1"), sa("5.6.7.8:2"), 1, 2, TCP_SYN, Some(1400));
        for n in 0..good.len() {
            let _ = parse(&good[..n]);
            let _ = tcp_mss(&good[..n]);
        }
        let mut x: u32 = 12345;
        for _ in 0..2000 {
            let mut buf = vec![0u8; (x % 80) as usize];
            for b in &mut buf {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                *b = (x >> 16) as u8;
            }
            if let Some(b) = buf.first_mut() {
                *b = 0x45;
            }
            if let Ok(info) = parse(&buf) {
                let _ = info.udp_payload(&buf);
            }
        }
    }

    #[test]
    fn udp_length_must_match() {
        let mut p = build_udp(sa("1.2.3.4:1"), sa("5.6.7.8:2"), b"abcd", 0).unwrap();
        p[25] = 99;
        assert_eq!(parse(&p), Err(ParseError::Malformed));
    }
}
