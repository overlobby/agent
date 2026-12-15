//! Path MTU, inner MTU and TCP MSS clamping.
//!
//! The envelope adds [`OVERHEAD_V4`] = 56 bytes (outer IPv4 20, UDP 8,
//! envelope 28), so on a 1500-byte path the largest inner packet is 1444.
//! Until probing finishes a session uses [`DEFAULT_INNER_MTU`] (1400, which
//! fits a 1456-byte path). The agent probes upward with `MtuProbe` messages
//! padded so the UDP payload is [`probe_size_for_inner_mtu`] bytes, takes the
//! largest size that is acknowledged, reports it in `Keepalive`, and
//! clamps the MSS of every SYN and SYN-ACK it forwards to
//! [`mss_for_inner_mtu_v4`] (inner MTU minus 40). The edge does not clamp.
//!
//! [`clamp_tcp_mss`] and [`clamp_mss_ipv4`] do the clamping in place with an
//! incremental checksum update (RFC 1624), so the agent's datapath does not
//! need to recompute the TCP checksum.

use crate::envelope::Header;

/// IPv4 header without options.
pub const IPV4_HEADER_LEN: usize = 20;
/// IPv6 fixed header.
pub const IPV6_HEADER_LEN: usize = 40;
/// UDP header.
pub const UDP_HEADER_LEN: usize = 8;
/// TCP header without options.
pub const TCP_HEADER_LEN: usize = 20;

/// Per-packet overhead with an IPv4 outer header: 56 bytes.
pub const OVERHEAD_V4: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN + Header::LEN;
/// Per-packet overhead with an IPv6 outer header (not used in version 1;
/// listed so nothing assumes the IPv4 figure is the only one).
pub const OVERHEAD_V6: usize = IPV6_HEADER_LEN + UDP_HEADER_LEN + Header::LEN;

/// Inner MTU used until probing finishes (`mtu_default` in message 2).
pub const DEFAULT_INNER_MTU: u16 = 1400;
/// Largest inner MTU: a 1500-byte outer path minus [`OVERHEAD_V4`].
pub const MAX_INNER_MTU: u16 = 1500 - OVERHEAD_V4 as u16;
/// Smallest inner MTU a session may use. 1280 is the IPv6 minimum, chosen so
/// inner IPv6 can be added later without a new floor.
pub const MIN_INNER_MTU: u16 = 1280;

/// Inner MTUs the agent probes, largest first. It takes the largest that is
/// acknowledged.
pub const PROBE_LADDER: [u16; 7] = [1444, 1432, 1420, 1400, 1380, 1352, 1280];

/// UDP payload size (envelope included) of an `MtuProbe` that tests
/// `inner_mtu`: the outer packet is then exactly `inner_mtu + 56` bytes.
pub const fn probe_size_for_inner_mtu(inner_mtu: u16) -> u16 {
    inner_mtu.saturating_add((OVERHEAD_V4 - IPV4_HEADER_LEN - UDP_HEADER_LEN) as u16)
}

/// Inner MTU proven by an acknowledged probe of UDP payload size `size`.
pub const fn inner_mtu_for_probe_size(size: u16) -> u16 {
    size.saturating_sub((OVERHEAD_V4 - IPV4_HEADER_LEN - UDP_HEADER_LEN) as u16)
}

/// MSS for inner IPv4 TCP: inner MTU minus 40.
pub const fn mss_for_inner_mtu_v4(inner_mtu: u16) -> u16 {
    inner_mtu.saturating_sub((IPV4_HEADER_LEN + TCP_HEADER_LEN) as u16)
}

/// Result of an MSS clamp attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssClamp {
    /// Not a TCP segment with SYN set (includes non-first fragments).
    NotSyn,
    /// A SYN without an MSS option; nothing to clamp (the default MSS of
    /// 536 already fits).
    NoMssOption,
    /// The MSS was already at or below the limit.
    Unchanged(u16),
    /// The MSS was lowered and the checksum updated.
    Clamped {
        /// Previous value.
        from: u16,
        /// New value.
        to: u16,
    },
}

/// The packet could not be parsed far enough to decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssError {
    /// Shorter than its headers claim.
    Truncated,
    /// Header fields are inconsistent (bad IHL, data offset, option length).
    Malformed,
}

impl core::fmt::Display for MssError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "packet truncated",
            Self::Malformed => "malformed header",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MssError {}

#[inline(always)]
fn be16(b: &[u8], off: usize) -> Option<u16> {
    let hi = *b.get(off)?;
    let lo = *b.get(off.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

/// One's-complement incremental update of a 16-bit checksum (RFC 1624,
/// eqn. 3): `HC' = ~(~HC + ~m + m')`.
#[inline(always)]
const fn csum_replace(csum: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!csum as u32) + (!old as u32) + (new as u32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

/// Clamps the MSS option of a TCP segment (TCP header first) to `max_mss`,
/// fixing the checksum incrementally. Works for inner IPv4 and IPv6 alike
/// because the pseudo-header does not change. Bounded: at most 40 option
/// bytes are examined.
pub fn clamp_tcp_mss(tcp: &mut [u8], max_mss: u16) -> Result<MssClamp, MssError> {
    let flags = *tcp.get(13).ok_or(MssError::Truncated)?;
    if flags & 0x02 == 0 {
        return Ok(MssClamp::NotSyn);
    }
    let doff = (*tcp.get(12).ok_or(MssError::Truncated)? >> 4) as usize * 4;
    if doff < TCP_HEADER_LEN {
        return Err(MssError::Malformed);
    }
    if tcp.len() < doff {
        return Err(MssError::Truncated);
    }
    let mut i = TCP_HEADER_LEN;
    // At most 40 option bytes, each step advances at least one byte.
    for _ in 0..40 {
        if i >= doff {
            break;
        }
        let kind = *tcp.get(i).ok_or(MssError::Truncated)?;
        match kind {
            0 => break,
            1 => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let len = *tcp.get(i + 1).ok_or(MssError::Malformed)? as usize;
        if len < 2 || i + len > doff {
            return Err(MssError::Malformed);
        }
        if kind == 2 {
            if len != 4 {
                return Err(MssError::Malformed);
            }
            let at = i + 2;
            let mss = be16(tcp, at).ok_or(MssError::Malformed)?;
            if mss <= max_mss {
                return Ok(MssClamp::Unchanged(mss));
            }
            // Aligned 16-bit words covering bytes at..at+2, before and after.
            let first = at & !1;
            let words = if at.is_multiple_of(2) { 1 } else { 2 };
            let mut old = [0u16; 2];
            for (w, slot) in old.iter_mut().enumerate().take(words) {
                *slot = be16(tcp, first + 2 * w).ok_or(MssError::Truncated)?;
            }
            let [hi, lo] = max_mss.to_be_bytes();
            *tcp.get_mut(at).ok_or(MssError::Truncated)? = hi;
            *tcp.get_mut(at + 1).ok_or(MssError::Truncated)? = lo;
            let mut csum = be16(tcp, 16).ok_or(MssError::Truncated)?;
            for (w, &o) in old.iter().enumerate().take(words) {
                let n = be16(tcp, first + 2 * w).ok_or(MssError::Truncated)?;
                csum = csum_replace(csum, o, n);
            }
            let [c0, c1] = csum.to_be_bytes();
            *tcp.get_mut(16).ok_or(MssError::Truncated)? = c0;
            *tcp.get_mut(17).ok_or(MssError::Truncated)? = c1;
            return Ok(MssClamp::Clamped {
                from: mss,
                to: max_mss,
            });
        }
        i += len;
    }
    Ok(MssClamp::NoMssOption)
}

/// Clamps the MSS of an inner IPv4 packet carrying TCP to
/// [`mss_for_inner_mtu_v4`]`(inner_mtu)`. Anything that is not an unfragmented
/// (or first-fragment) IPv4 TCP SYN or SYN-ACK is left alone.
pub fn clamp_mss_ipv4(packet: &mut [u8], inner_mtu: u16) -> Result<MssClamp, MssError> {
    let vihl = *packet.first().ok_or(MssError::Truncated)?;
    if vihl >> 4 != 4 {
        return Err(MssError::Malformed);
    }
    let ihl = (vihl & 0x0f) as usize * 4;
    if ihl < IPV4_HEADER_LEN {
        return Err(MssError::Malformed);
    }
    let total = be16(packet, 2).ok_or(MssError::Truncated)? as usize;
    if total < ihl || total > packet.len() {
        return Err(MssError::Truncated);
    }
    if *packet.get(9).ok_or(MssError::Truncated)? != 6 {
        return Ok(MssClamp::NotSyn);
    }
    let frag = be16(packet, 6).ok_or(MssError::Truncated)?;
    if frag & 0x1fff != 0 {
        return Ok(MssClamp::NotSyn);
    }
    let tcp = packet.get_mut(ihl..total).ok_or(MssError::Truncated)?;
    clamp_tcp_mss(tcp, mss_for_inner_mtu_v4(inner_mtu))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ones_sum(data: &[u8]) -> u32 {
        let mut s = 0u32;
        for c in data.chunks(2) {
            let w = if c.len() == 2 {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], 0])
            };
            s += w as u32;
        }
        s
    }

    fn fold(mut s: u32) -> u16 {
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    /// Full TCP checksum over the IPv4 pseudo-header.
    fn tcp_csum(ip: &[u8]) -> u16 {
        let ihl = (ip[0] & 0xf) as usize * 4;
        let tcp = &ip[ihl..];
        let mut s = ones_sum(&ip[12..20]) + 6 + tcp.len() as u32;
        let mut t = tcp.to_vec();
        t[16] = 0;
        t[17] = 0;
        s += ones_sum(&t);
        fold(s)
    }

    fn syn(options: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + options.len();
        let total = 20 + tcp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[203, 0, 113, 9]);
        p[16..20].copy_from_slice(&[198, 51, 100, 1]);
        let t = &mut p[20..];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&25565u16.to_be_bytes());
        t[12] = ((tcp_len / 4) as u8) << 4;
        t[13] = 0x02;
        t[20..].copy_from_slice(options);
        let c = tcp_csum(&p);
        p[36..38].copy_from_slice(&c.to_be_bytes());
        p
    }

    #[test]
    fn constants() {
        assert_eq!(OVERHEAD_V4, 56);
        assert_eq!(MAX_INNER_MTU, 1444);
        assert_eq!(probe_size_for_inner_mtu(1444), 1472);
        assert_eq!(inner_mtu_for_probe_size(1472), 1444);
        assert_eq!(mss_for_inner_mtu_v4(1400), 1360);
        assert!(PROBE_LADDER.windows(2).all(|w| w[0] > w[1]));
        assert_eq!(PROBE_LADDER[0], MAX_INNER_MTU);
        assert_eq!(*PROBE_LADDER.last().unwrap(), MIN_INNER_MTU);
    }

    #[test]
    fn clamps_aligned_and_misaligned_mss() {
        // MSS at an even offset, then after a single NOP (odd offset).
        for opts in [
            vec![2, 4, 0x05, 0xb4, 1, 1, 1, 0],
            vec![1, 2, 4, 0x05, 0xb4, 1, 1, 0],
            vec![1, 1, 4, 2, 2, 4, 0x05, 0xb4],
        ] {
            let mut p = syn(&opts);
            let r = clamp_mss_ipv4(&mut p, 1400).unwrap();
            assert_eq!(
                r,
                MssClamp::Clamped {
                    from: 1460,
                    to: 1360
                },
                "{opts:?}"
            );
            let stored = u16::from_be_bytes([p[36], p[37]]);
            assert_eq!(stored, tcp_csum(&p), "{opts:?}");
            assert_eq!(clamp_mss_ipv4(&mut p, 1400), Ok(MssClamp::Unchanged(1360)));
        }
    }

    #[test]
    fn leaves_other_packets() {
        let mut p = syn(&[1, 1, 1, 0]);
        assert_eq!(clamp_mss_ipv4(&mut p, 1400), Ok(MssClamp::NoMssOption));
        let mut p = syn(&[2, 4, 5, 0xb4]);
        p[33] = 0x10; // ACK only
        assert_eq!(clamp_mss_ipv4(&mut p, 1400), Ok(MssClamp::NotSyn));
        let mut p = syn(&[2, 4, 5, 0xb4]);
        p[9] = 17;
        assert_eq!(clamp_mss_ipv4(&mut p, 1400), Ok(MssClamp::NotSyn));
        let mut p = syn(&[2, 3, 5, 0xb4]);
        assert_eq!(clamp_mss_ipv4(&mut p, 1400), Err(MssError::Malformed));
        let mut p = syn(&[2, 0, 5, 0xb4]);
        assert_eq!(clamp_mss_ipv4(&mut p, 1400), Err(MssError::Malformed));
        let mut p = syn(&[2, 4, 5, 0xb4]);
        assert_eq!(clamp_mss_ipv4(&mut p[..30], 1400), Err(MssError::Truncated));
    }

    #[test]
    fn never_panics_on_garbage() {
        let mut x: u32 = 1;
        for len in 0..200 {
            for _ in 0..50 {
                let mut buf = vec![0u8; len];
                for b in &mut buf {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    *b = x as u8;
                }
                if len > 0 {
                    buf[0] = 0x45;
                }
                let _ = clamp_mss_ipv4(&mut buf, 1400);
                let _ = clamp_tcp_mss(&mut buf, 1000);
            }
        }
    }
}
