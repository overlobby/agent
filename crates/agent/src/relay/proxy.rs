//! PROXY protocol headers (HAProxy's "The PROXY protocol"), which tell a
//! layer-4 game server who the player is: the player's address as the source
//! and the tunnel's public endpoint as the destination.
//!
//! - TCP (`proxy_protocol = "v1"` or `"v2"`): the first bytes of each
//!   connection. Version 1 (section 2.1) is one line of text, version 2
//!   (section 2.2) is binary.
//! - UDP (`proxy_protocol_udp = "v2"`): in front of every datagram, so a
//!   lost or reordered one never hides who the player is. Version 1 has no
//!   UDP form.
//!
//! Version 2 layout for IPv4:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 12 | signature `0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A` |
//! | 12 | 1 | version (high nibble, 2) and command (low nibble: 0 LOCAL, 1 PROXY) |
//! | 13 | 1 | family (high nibble: 1 AF_INET, 2 AF_INET6) and transport (low: 1 STREAM, 2 DGRAM) |
//! | 14 | 2 | length of the address block, big-endian (12 for IPv4) |
//! | 16 | 4 | source address |
//! | 20 | 4 | destination address |
//! | 24 | 2 | source port |
//! | 26 | 2 | destination port |

use std::net::SocketAddrV4;

use crate::config::ProxyProtocol;

pub const SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];
const VERSION_2: u8 = 0x20;
const CMD_LOCAL: u8 = 0x00;
const CMD_PROXY: u8 = 0x01;
const AF_INET: u8 = 0x10;
const STREAM: u8 = 0x01;
const DGRAM: u8 = 0x02;

pub const V4_LEN: usize = 16 + 12;

/// What the agent sends first on a player's TCP connection. Empty: nothing.
pub fn connection(version: ProxyProtocol, src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
    match version {
        ProxyProtocol::Off => Vec::new(),
        ProxyProtocol::V1 => format!("PROXY TCP4 {} {} {} {}\r\n", src.ip(), dst.ip(), src.port(), dst.port()).into_bytes(),
        ProxyProtocol::V2 => encode_v4(STREAM, src, dst).to_vec(),
    }
}

/// What the agent sends first on a connection of its own (the health
/// check), which a PROXY-aware server accepts without logging an error.
pub fn own_connection(version: ProxyProtocol) -> &'static [u8] {
    match version {
        ProxyProtocol::Off => b"",
        ProxyProtocol::V1 => b"PROXY UNKNOWN\r\n",
        ProxyProtocol::V2 => &LOCAL_V2,
    }
}

/// What goes in front of each of a player's UDP datagrams.
pub fn datagram(src: SocketAddrV4, dst: SocketAddrV4) -> [u8; V4_LEN] {
    encode_v4(DGRAM, src, dst)
}

fn encode_v4(transport: u8, src: SocketAddrV4, dst: SocketAddrV4) -> [u8; V4_LEN] {
    let mut h = [0u8; V4_LEN];
    h[..12].copy_from_slice(&SIGNATURE);
    h[12] = VERSION_2 | CMD_PROXY;
    h[13] = AF_INET | transport;
    h[14..16].copy_from_slice(&12u16.to_be_bytes());
    h[16..20].copy_from_slice(&src.ip().octets());
    h[20..24].copy_from_slice(&dst.ip().octets());
    h[24..26].copy_from_slice(&src.port().to_be_bytes());
    h[26..28].copy_from_slice(&dst.port().to_be_bytes());
    h
}

/// The destination in a header that [`connection`] made (version 2).
pub fn destination(h: &[u8; V4_LEN]) -> Option<SocketAddrV4> {
    if h[..12] != SIGNATURE || h[12..14] != [VERSION_2 | CMD_PROXY, AF_INET | STREAM] {
        return None;
    }
    let ip = std::net::Ipv4Addr::new(h[20], h[21], h[22], h[23]);
    Some(SocketAddrV4::new(ip, u16::from_be_bytes([h[26], h[27]])))
}

/// The version 2 LOCAL header: no addresses.
const LOCAL_V2: [u8; 16] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, VERSION_2 | CMD_LOCAL, 0, 0, 0,
];

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parsed {
    Absent,
    Incomplete,
    Local { len: usize },
    ProxyV4 { stream: bool, src: SocketAddrV4, dst: SocketAddrV4, len: usize },
    Other { len: usize },
}

/// A decoder, used to check the encoder against the spec.
#[cfg(test)]
fn decode(buf: &[u8]) -> Result<Parsed, &'static str> {
    use std::net::Ipv4Addr;
    let n = buf.len().min(12);
    if buf[..n] != SIGNATURE[..n] {
        return Ok(Parsed::Absent);
    }
    if buf.len() < 16 {
        return Ok(Parsed::Incomplete);
    }
    if buf[12] & 0xf0 != VERSION_2 {
        return Err("unsupported PROXY protocol version");
    }
    let block = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let len = 16 + block;
    if buf.len() < len {
        return Ok(Parsed::Incomplete);
    }
    match buf[12] & 0x0f {
        CMD_LOCAL => return Ok(Parsed::Local { len }),
        CMD_PROXY => {}
        _ => return Err("unknown PROXY command"),
    }
    if buf[13] & 0xf0 != AF_INET {
        return Ok(Parsed::Other { len });
    }
    if block < 12 {
        return Err("IPv4 address block too short");
    }
    let ip = |o: usize| Ipv4Addr::new(buf[o], buf[o + 1], buf[o + 2], buf[o + 3]);
    let port = |o: usize| u16::from_be_bytes([buf[o], buf[o + 1]]);
    Ok(Parsed::ProxyV4 {
        stream: buf[13] & 0x0f == STREAM,
        src: SocketAddrV4::new(ip(16), port(24)),
        dst: SocketAddrV4::new(ip(20), port(26)),
        len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_spec_layout_byte_for_byte() {
        let (src, dst) = ("203.0.113.50:51234".parse().unwrap(), "198.51.100.1:25565".parse().unwrap());
        let h = connection(ProxyProtocol::V2, src, dst);
        let expected: [u8; 28] = [
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, // signature
            0x21, // v2, PROXY
            0x11, // AF_INET, STREAM
            0x00, 0x0c, // 12 address bytes
            203, 0, 113, 50, // src
            198, 51, 100, 1, // dst
            0xc8, 0x22, // 51234
            0x63, 0xdd, // 25565
        ];
        assert_eq!(h, expected);
        let mut udp = expected;
        udp[13] = 0x12; // AF_INET, DGRAM
        assert_eq!(datagram(src, dst), udp);
        // The signature spells "\r\n\r\n\0\r\nQUIT\n".
        assert_eq!(&h[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(own_connection(ProxyProtocol::V2), [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x20, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn version_1_is_one_line_of_text() {
        let (src, dst) = ("203.0.113.50:51234".parse().unwrap(), "198.51.100.1:25565".parse().unwrap());
        assert_eq!(connection(ProxyProtocol::V1, src, dst), b"PROXY TCP4 203.0.113.50 198.51.100.1 51234 25565\r\n");
        assert_eq!(own_connection(ProxyProtocol::V1), b"PROXY UNKNOWN\r\n");
        assert!(connection(ProxyProtocol::Off, src, dst).is_empty());
        assert!(own_connection(ProxyProtocol::Off).is_empty());
    }

    #[test]
    fn decode_roundtrip_and_edges() {
        let src: SocketAddrV4 = "1.2.3.4:5".parse().unwrap();
        let dst: SocketAddrV4 = "6.7.8.9:10".parse().unwrap();
        let h = encode_v4(STREAM, src, dst);
        assert_eq!(decode(&h), Ok(Parsed::ProxyV4 { stream: true, src, dst, len: 28 }));
        for n in 0..28 {
            assert_eq!(decode(&h[..n]), Ok(Parsed::Incomplete), "prefix {n}");
        }
        assert_eq!(decode(b"GET / HTTP/1.1\r\n"), Ok(Parsed::Absent));
        assert_eq!(decode(&LOCAL_V2), Ok(Parsed::Local { len: 16 }));
        let mut ipv6 = h;
        ipv6[13] = 0x21;
        assert_eq!(decode(&ipv6), Ok(Parsed::Other { len: 28 }));
        let mut bad = h;
        bad[12] = 0x11;
        assert!(decode(&bad).is_err());
    }
}
