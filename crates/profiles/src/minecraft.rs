//! Minecraft: Java Edition handshake parser, for the `minecraft-java-handshake`
//! validator and `minecraft-handshake` hostname routing.
//!
//! The parser reads the first bytes a client sends on a new TCP connection,
//! does not allocate, never panics, and tells "need more data" apart from
//! "invalid" so the edge can decide as early as possible.
//!
//! Protocol facts and where they come from. Items marked *protocol docs* were
//! checked against the Minecraft Wiki protocol pages (2026-12-13):
//! <https://minecraft.wiki/w/Java_Edition_protocol/Packets> and
//! <https://minecraft.wiki/w/Java_Edition_protocol/Server_List_Ping>. Items
//! marked *unverified* still need confirming against captures from real
//! clients.
//!
//! - *protocol docs*: an uncompressed packet is `Length` (VarInt, covering
//!   packet id and data; at most 3 bytes), `Packet ID` (VarInt), data. The
//!   handshake is packet id 0 with fields protocol version (VarInt), server
//!   address (String(255)), server port (unsigned short, big-endian), intent
//!   (VarInt: 1 status, 2 login, 3 transfer).
//! - *protocol docs*: VarInt is at most 5 bytes. String(n) is a VarInt byte
//!   length then UTF-8, limited to n UTF-16 code units.
//! - *protocol docs*: a client pinging to discover the version sends protocol
//!   version -1.
//! - *protocol docs*: legacy pings start with `0xFE` and are not length
//!   prefixed: beta 1.8 to 1.3 send only `FE`; 1.4 and 1.5 send `FE 01`; 1.6
//!   sends `FE 01 FA` followed by an `MC|PingHost` plugin message. Modern
//!   clients also fall back to the legacy ping when a server does not answer.
//! - *protocol docs*: when the client follows an SRV record, the handshake
//!   carries the SRV **target** host, not the name the player typed.
//! - *unverified*: Forge/FML clients append a marker after a NUL byte in the
//!   address (for example `\0FML\0`, `\0FML2\0`, `\0FML3\0`). Community
//!   knowledge; not in the protocol docs.
//! - *read in the game's own code* (26.4): properties may follow the host after
//!   a `?`, as in a URL. When an SRV record led to another host or port, `_o`
//!   says what the player typed (`target.example?_o=typed.example%3A25565`), and
//!   for `id@host` the `id` comes as `_id`. The server cuts at the first `?`.
//! - *unverified*: some clients send the address with a trailing dot (an
//!   absolute DNS name, for example an SRV target).
//! - *our choice*: rejecting bytes left over inside the frame after the last
//!   field. The vanilla server is believed to reject these too.

use std::borrow::Cow;
use std::fmt;

/// Maximum length of the server address in UTF-16 code units (String(255)).
pub const MAX_ADDRESS_UNITS: usize = 255;

/// Maximum length of the server address in bytes: each UTF-16 code unit is
/// at most 3 bytes of UTF-8.
pub const MAX_ADDRESS_BYTES: usize = MAX_ADDRESS_UNITS * 3;

/// Largest handshake frame body (packet id and fields) accepted: packet id,
/// protocol version, address length prefix, address, port and intent, with
/// every VarInt at its maximum of 5 bytes.
pub const MAX_FRAME_BODY: usize = 5 + 5 + 5 + MAX_ADDRESS_BYTES + 2 + 5;

/// Smallest possible handshake body: one-byte VarInts, empty address.
pub const MIN_FRAME_BODY: usize = 1 + 1 + 1 + 2 + 1;

/// What the client intends to do after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Intent {
    /// Server list ping (1).
    Status,
    /// Join the game (2).
    Login,
    /// Join after a server-initiated transfer (3).
    Transfer,
}

/// A parsed handshake. Borrowed from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handshake<'a> {
    /// Protocol version the client speaks; -1 when pinging to discover it.
    pub protocol_version: i32,
    /// The server address field exactly as sent (valid UTF-8).
    pub address: &'a str,
    /// The server port field. Do not route on it: with SRV the client may
    /// have connected to a different port.
    pub port: u16,
    /// Next state.
    pub intent: Intent,
    /// Bytes the handshake frame occupies at the start of the input,
    /// including the length prefix. Anything after belongs to the next
    /// packet (clients may send login start in the same segment).
    pub frame_len: usize,
}

impl<'a> Handshake<'a> {
    /// The address up to the first NUL or `?`, with one trailing dot
    /// stripped. Case is preserved; compare
    /// [`Handshake::normalized_hostname`].
    pub fn hostname(&self) -> &'a str {
        let host = match self.address.split_once(['\0', '?']) {
            Some((host, _)) => host,
            None => self.address,
        };
        host.strip_suffix('.').unwrap_or(host)
    }

    /// [`Handshake::hostname`] in ASCII lowercase. Allocates only if the
    /// hostname contains uppercase ASCII.
    pub fn normalized_hostname(&self) -> Cow<'a, str> {
        let host = self.hostname();
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        }
    }

    /// Whether the hostname is an IP literal (`203.0.113.5`, `2001:db8::1`
    /// or `[2001:db8::1]`) rather than a name the edge could route.
    pub fn hostname_is_ip_literal(&self) -> bool {
        let host = self.hostname();
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        host.parse::<std::net::IpAddr>().is_ok()
    }
}

/// Outcome of [`parse_handshake`] when the input is not invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// A complete, well-formed handshake.
    Handshake(Handshake<'a>),
    /// A legacy server-list ping (pre-1.7 format). It carries no hostname
    /// this parser extracts, so it cannot be routed on a shared port.
    LegacyPing,
    /// Everything so far is consistent with a handshake; read more bytes.
    /// The input needed is bounded by `MAX_FRAME_BODY` plus 3.
    Incomplete,
}

/// Why the input is not a handshake. Once returned for some input, the same
/// error is returned for any longer input with that prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakeError {
    /// A VarInt is longer than allowed or overflows 32 bits.
    BadVarInt {
        /// Which field.
        field: &'static str,
    },
    /// Declared frame length is below the smallest possible handshake.
    FrameTooShort {
        /// Declared length.
        len: usize,
    },
    /// Declared frame length is above the largest possible handshake.
    FrameTooLong {
        /// Declared length.
        len: usize,
    },
    /// The first packet is not packet id 0.
    WrongPacketId {
        /// The id sent.
        id: i32,
    },
    /// Protocol version below -1.
    BadProtocolVersion {
        /// The version sent.
        version: i32,
    },
    /// Address length prefix is negative or above `MAX_ADDRESS_BYTES`.
    BadAddressLength {
        /// The length sent.
        len: i32,
    },
    /// Address is not valid UTF-8.
    AddressNotUtf8,
    /// Address is longer than `MAX_ADDRESS_UNITS` UTF-16 code units.
    AddressTooLong,
    /// Intent is not 1, 2 or 3.
    BadIntent {
        /// The value sent.
        intent: i32,
    },
    /// The frame ends in the middle of a field.
    Truncated,
    /// The frame is longer than its fields.
    TrailingBytes,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::BadVarInt { field } => write!(f, "malformed VarInt in {field}"),
            HandshakeError::FrameTooShort { len } => {
                write!(f, "frame length {len} is too short for a handshake")
            }
            HandshakeError::FrameTooLong { len } => {
                write!(f, "frame length {len} is too long for a handshake")
            }
            HandshakeError::WrongPacketId { id } => {
                write!(f, "first packet has id {id}, expected handshake (0)")
            }
            HandshakeError::BadProtocolVersion { version } => {
                write!(f, "protocol version {version} is not valid")
            }
            HandshakeError::BadAddressLength { len } => {
                write!(f, "server address length {len} is out of range")
            }
            HandshakeError::AddressNotUtf8 => f.write_str("server address is not valid UTF-8"),
            HandshakeError::AddressTooLong => {
                write!(
                    f,
                    "server address is longer than {MAX_ADDRESS_UNITS} characters"
                )
            }
            HandshakeError::BadIntent { intent } => {
                write!(
                    f,
                    "intent {intent} is not 1 (status), 2 (login) or 3 (transfer)"
                )
            }
            HandshakeError::Truncated => f.write_str("handshake frame ends inside a field"),
            HandshakeError::TrailingBytes => {
                f.write_str("handshake frame has bytes after its last field")
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

enum Fail {
    /// Ran out of input.
    Short,
    Bad(HandshakeError),
}

impl From<HandshakeError> for Fail {
    fn from(e: HandshakeError) -> Self {
        Fail::Bad(e)
    }
}

/// Reads a VarInt of at most `max_bytes` bytes. Returns the value and the
/// number of bytes used.
fn read_varint(buf: &[u8], max_bytes: usize, field: &'static str) -> Result<(i32, usize), Fail> {
    let mut value: u32 = 0;
    for i in 0..max_bytes {
        let Some(&byte) = buf.get(i) else {
            return Err(Fail::Short);
        };
        // The fifth byte holds only the top 4 bits of a 32-bit value.
        if i == 4 && byte & 0xF0 != 0 {
            return Err(HandshakeError::BadVarInt { field }.into());
        }
        value |= u32::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value as i32, i + 1));
        }
    }
    Err(HandshakeError::BadVarInt { field }.into())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn varint(&mut self, field: &'static str) -> Result<i32, Fail> {
        let rest = self.buf.get(self.pos..).unwrap_or_default();
        let (value, used) = read_varint(rest, 5, field)?;
        self.pos += used;
        Ok(value)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Fail> {
        let end = self.pos.checked_add(n).ok_or(Fail::Short)?;
        let out = self.buf.get(self.pos..end).ok_or(Fail::Short)?;
        self.pos = end;
        Ok(out)
    }
}

/// Whether `buf` could be the start of a legacy ping that has not been told
/// apart from a modern handshake yet (`FE` or `FE 01`). Beta 1.8 to 1.5
/// clients send exactly these bytes and then wait, so an edge that times out
/// on [`Parsed::Incomplete`] can use this to log the connection as a legacy
/// ping.
pub fn is_legacy_ping_prefix(buf: &[u8]) -> bool {
    matches!(buf, [0xFE] | [0xFE, 0x01])
}

/// Parses the first packet of a Minecraft Java connection.
///
/// Call with everything received so far; on [`Parsed::Incomplete`] call
/// again with more. Never panics and never allocates.
pub fn parse_handshake(buf: &[u8]) -> Result<Parsed<'_>, HandshakeError> {
    // A legacy ping starts with 0xFE, but so does a modern frame whose length
    // is 126 + 128k. `FE 01 00` is a modern 254-byte frame (packet id 0);
    // `FE 01` followed by anything else is the 1.6 legacy ping.
    match buf {
        [] | [0xFE] | [0xFE, 0x01] => return Ok(Parsed::Incomplete),
        [0xFE, 0x01, next, ..] if *next != 0x00 => return Ok(Parsed::LegacyPing),
        _ => {}
    }

    let (declared, prefix) = match read_varint(buf, 3, "frame length") {
        Ok(v) => v,
        Err(Fail::Short) => return Ok(Parsed::Incomplete),
        Err(Fail::Bad(e)) => return Err(e),
    };
    let len = usize::try_from(declared).unwrap_or(usize::MAX);
    if declared < 0 || len > MAX_FRAME_BODY {
        return Err(HandshakeError::FrameTooLong { len });
    }
    if len < MIN_FRAME_BODY {
        return Err(HandshakeError::FrameTooShort { len });
    }

    let available = &buf[prefix..];
    let complete = available.len() >= len;
    let body = &available[..available.len().min(len)];

    match parse_body(body, len) {
        Ok(mut handshake) => {
            handshake.frame_len = prefix + len;
            Ok(Parsed::Handshake(handshake))
        }
        Err(Fail::Short) if complete => Err(HandshakeError::Truncated),
        Err(Fail::Short) => Ok(Parsed::Incomplete),
        Err(Fail::Bad(e)) => Err(e),
    }
}

/// Parses the frame body. `body` may be a prefix of the declared `len`
/// bytes; running out of input is reported as `Fail::Short`.
fn parse_body(body: &[u8], len: usize) -> Result<Handshake<'_>, Fail> {
    let mut c = Cursor { buf: body, pos: 0 };

    let id = c.varint("packet id")?;
    if id != 0 {
        return Err(HandshakeError::WrongPacketId { id }.into());
    }

    let protocol_version = c.varint("protocol version")?;
    if protocol_version < -1 {
        return Err(HandshakeError::BadProtocolVersion {
            version: protocol_version,
        }
        .into());
    }

    let address_len = c.varint("address length")?;
    let address_bytes = match usize::try_from(address_len) {
        Ok(n) if n <= MAX_ADDRESS_BYTES => n,
        _ => return Err(HandshakeError::BadAddressLength { len: address_len }.into()),
    };
    let raw = c.bytes(address_bytes)?;
    let address = std::str::from_utf8(raw).map_err(|_| HandshakeError::AddressNotUtf8)?;
    if address.encode_utf16().count() > MAX_ADDRESS_UNITS {
        return Err(HandshakeError::AddressTooLong.into());
    }

    let port_bytes = c.bytes(2)?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);

    let intent = match c.varint("intent")? {
        1 => Intent::Status,
        2 => Intent::Login,
        3 => Intent::Transfer,
        other => return Err(HandshakeError::BadIntent { intent: other }.into()),
    };

    if c.pos != len {
        return Err(HandshakeError::TrailingBytes.into());
    }

    Ok(Handshake {
        protocol_version,
        address,
        port,
        intent,
        frame_len: 0,
    })
}

/// Encodes a handshake frame. For tests and probes; the address is written
/// as given.
pub fn encode_handshake(
    protocol_version: i32,
    address: &str,
    port: u16,
    intent: Intent,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(address.len() + 16);
    write_varint(&mut body, 0);
    write_varint(&mut body, protocol_version);
    write_varint(&mut body, i32::try_from(address.len()).unwrap_or(i32::MAX));
    body.extend_from_slice(address.as_bytes());
    body.extend_from_slice(&port.to_be_bytes());
    write_varint(
        &mut body,
        match intent {
            Intent::Status => 1,
            Intent::Login => 2,
            Intent::Transfer => 3,
        },
    );
    let mut frame = Vec::with_capacity(body.len() + 3);
    write_varint(&mut frame, i32::try_from(body.len()).unwrap_or(i32::MAX));
    frame.extend_from_slice(&body);
    frame
}

/// Appends `value` as a VarInt.
pub fn write_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = value as u32;
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::Rng;

    fn parse_ok(buf: &[u8]) -> Handshake<'_> {
        match parse_handshake(buf) {
            Ok(Parsed::Handshake(h)) => h,
            other => panic!("expected a handshake, got {other:?}"),
        }
    }

    #[test]
    fn parses_a_login_handshake() {
        let frame = encode_handshake(767, "Play.Example.com", 25565, Intent::Login);
        let h = parse_ok(&frame);
        assert_eq!(h.protocol_version, 767);
        assert_eq!(h.address, "Play.Example.com");
        assert_eq!(h.hostname(), "Play.Example.com");
        assert_eq!(h.normalized_hostname(), "play.example.com");
        assert!(matches!(h.normalized_hostname(), Cow::Owned(_)));
        assert_eq!(h.port, 25565);
        assert_eq!(h.intent, Intent::Login);
        assert_eq!(h.frame_len, frame.len());
    }

    #[test]
    fn hand_written_bytes() {
        // len=16, id=0, proto=754 (0xF2 0x05), "localhost", port 25565, intent 1.
        let frame = [
            0x10, 0x00, 0xF2, 0x05, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
            0x63, 0xDD, 0x01,
        ];
        let h = parse_ok(&frame);
        assert_eq!(h.protocol_version, 754);
        assert_eq!(h.address, "localhost");
        assert_eq!(h.port, 25565);
        assert_eq!(h.intent, Intent::Status);
        assert!(matches!(
            h.normalized_hostname(),
            Cow::Borrowed("localhost")
        ));
    }

    #[test]
    fn status_ping_with_version_minus_one() {
        let frame = encode_handshake(-1, "a.example", 1, Intent::Status);
        assert_eq!(frame[2..7], [0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
        assert_eq!(parse_ok(&frame).protocol_version, -1);
    }

    #[test]
    fn transfer_intent() {
        let frame = encode_handshake(770, "a.example", 25565, Intent::Transfer);
        assert_eq!(parse_ok(&frame).intent, Intent::Transfer);
    }

    #[test]
    fn strips_forge_suffix_and_trailing_dot() {
        let frame = encode_handshake(767, "mc.example.com.\0FML3\0", 25565, Intent::Login);
        let h = parse_ok(&frame);
        assert_eq!(h.hostname(), "mc.example.com");

        let frame = encode_handshake(340, "mc.example.com\0FML\0", 25565, Intent::Login);
        assert_eq!(parse_ok(&frame).hostname(), "mc.example.com");

        let frame = encode_handshake(340, "mc.example.com.", 25565, Intent::Login);
        assert_eq!(parse_ok(&frame).hostname(), "mc.example.com");

        // Only one trailing dot is stripped.
        let frame = encode_handshake(340, "mc..", 25565, Intent::Login);
        assert_eq!(parse_ok(&frame).hostname(), "mc.");
    }

    #[test]
    fn strips_properties() {
        for (address, host) in [
            ("target.example?_o=typed.example%3A25565", "target.example"),
            ("target.example.?_o=typed.example%3A25565&_id=me", "target.example"),
            ("mc.example.com?_id=a?b", "mc.example.com"),
            ("mc.example.com?_id=me\0FML3\0", "mc.example.com"),
            ("mc.example.com\0FML3\0?_id=me", "mc.example.com"),
            ("mc.example.com?", "mc.example.com"),
            ("?_id=me", ""),
        ] {
            let frame = encode_handshake(778, address, 25565, Intent::Login);
            assert_eq!(parse_ok(&frame).hostname(), host, "{address:?}");
        }
        let frame = encode_handshake(778, "203.0.113.5?_id=me", 25565, Intent::Status);
        assert!(parse_ok(&frame).hostname_is_ip_literal());
    }

    #[test]
    fn ip_literals() {
        for addr in [
            "203.0.113.5",
            "2001:db8::1",
            "[2001:db8::1]",
            "203.0.113.5.",
        ] {
            let frame = encode_handshake(767, addr, 25565, Intent::Login);
            assert!(parse_ok(&frame).hostname_is_ip_literal(), "{addr}");
        }
        let frame = encode_handshake(767, "mc.example.com", 25565, Intent::Login);
        assert!(!parse_ok(&frame).hostname_is_ip_literal());
    }

    #[test]
    fn empty_address_parses_with_empty_hostname() {
        let frame = encode_handshake(767, "", 25565, Intent::Login);
        assert_eq!(parse_ok(&frame).hostname(), "");
    }

    #[test]
    fn following_bytes_are_not_consumed() {
        let mut buf = encode_handshake(767, "mc.example.com", 25565, Intent::Login);
        let frame_len = buf.len();
        buf.extend_from_slice(&[0x05, 0x00, 0x03, b'b', b'o', b'b']);
        assert_eq!(parse_ok(&buf).frame_len, frame_len);
    }

    #[test]
    fn every_strict_prefix_is_incomplete() {
        let frame = encode_handshake(767, "mc.example.com\0FML2\0", 25565, Intent::Login);
        for end in 0..frame.len() {
            assert_eq!(
                parse_handshake(&frame[..end]),
                Ok(Parsed::Incomplete),
                "prefix {end}"
            );
        }
        assert!(matches!(parse_handshake(&frame), Ok(Parsed::Handshake(_))));
    }

    #[test]
    fn legacy_pings() {
        // 1.6: FE 01 FA then MC|PingHost.
        assert_eq!(
            parse_handshake(&[0xFE, 0x01, 0xFA, 0x00, 0x0B]),
            Ok(Parsed::LegacyPing)
        );
        // Beta 1.8 to 1.5 cannot be told apart from a long modern frame yet.
        assert_eq!(parse_handshake(&[0xFE]), Ok(Parsed::Incomplete));
        assert_eq!(parse_handshake(&[0xFE, 0x01]), Ok(Parsed::Incomplete));
        assert!(is_legacy_ping_prefix(&[0xFE]));
        assert!(is_legacy_ping_prefix(&[0xFE, 0x01]));
        assert!(!is_legacy_ping_prefix(&[0xFE, 0x01, 0xFA]));
    }

    #[test]
    fn modern_frame_starting_with_fe_is_not_legacy() {
        // A body of 254 bytes has the length prefix FE 01.
        let host = "a".repeat(254 - 1 - 2 - 2 - 2 - 1);
        let frame = encode_handshake(767, &host, 25565, Intent::Login);
        assert_eq!(frame[..3], [0xFE, 0x01, 0x00]);
        assert_eq!(parse_ok(&frame).address, host);
    }

    #[test]
    fn longest_address_accepted_and_one_more_rejected() {
        let host = "a".repeat(MAX_ADDRESS_UNITS);
        assert_eq!(
            parse_ok(&encode_handshake(767, &host, 1, Intent::Login)).address,
            host
        );

        // 256 characters but only 256 bytes: rejected on the UTF-16 limit.
        let host = "a".repeat(MAX_ADDRESS_UNITS + 1);
        let frame = encode_handshake(767, &host, 1, Intent::Login);
        assert_eq!(parse_handshake(&frame), Err(HandshakeError::AddressTooLong));

        // 255 three-byte characters: 765 bytes, accepted.
        let host = "\u{20AC}".repeat(MAX_ADDRESS_UNITS);
        assert_eq!(
            parse_ok(&encode_handshake(767, &host, 1, Intent::Login)).address,
            host
        );
    }

    #[test]
    fn rejects_invalid_input_early() {
        use HandshakeError::*;
        let cases: &[(&[u8], HandshakeError)] = &[
            // Frame length VarInt longer than 3 bytes.
            (
                &[0x80, 0x80, 0x80, 0x01],
                BadVarInt {
                    field: "frame length",
                },
            ),
            (&[0x05], FrameTooShort { len: 5 }),
            (&[0x00], FrameTooShort { len: 0 }),
            (&[0xFF, 0x7F], FrameTooLong { len: 16383 }),
            // Wrong packet id, decided from the second byte.
            (&[0x10, 0x01], WrongPacketId { id: 1 }),
            // Protocol version -2.
            (
                &[0x10, 0x00, 0xFE, 0xFF, 0xFF, 0xFF, 0x0F],
                BadProtocolVersion { version: -2 },
            ),
            // Protocol VarInt with overflow bits in byte 5.
            (
                &[0x10, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F],
                BadVarInt {
                    field: "protocol version",
                },
            ),
            // Address length 766.
            (
                &[0x10, 0x00, 0x01, 0xFE, 0x05],
                BadAddressLength { len: 766 },
            ),
            // Negative address length.
            (
                &[0x10, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
                BadAddressLength { len: -1 },
            ),
            // Invalid UTF-8.
            (
                &[0x07, 0x00, 0x01, 0x01, 0xFF, 0x00, 0x01, 0x02],
                AddressNotUtf8,
            ),
            // Intent 4.
            (
                &[0x07, 0x00, 0x01, 0x01, b'a', 0x00, 0x01, 0x04],
                BadIntent { intent: 4 },
            ),
            // Intent 0.
            (
                &[0x07, 0x00, 0x01, 0x01, b'a', 0x00, 0x01, 0x00],
                BadIntent { intent: 0 },
            ),
            // Frame declares 8 bytes but fields use 7: detected before byte 8 arrives.
            (
                &[0x08, 0x00, 0x01, 0x01, b'a', 0x00, 0x01, 0x02],
                TrailingBytes,
            ),
            // Frame declares 6 bytes but the address runs past it.
            (
                &[0x06, 0x00, 0x01, 0x05, b'a', b'b', b'c', b'd', b'e'],
                Truncated,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_handshake(input), Err(*expected), "input {input:02x?}");
        }
    }

    #[test]
    fn other_protocols_are_rejected() {
        // TLS ClientHello, HTTP request, SSH banner, RakNet ping.
        let inputs: &[&[u8]] = &[
            &[
                0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xFC, 0x03, 0x03,
            ],
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"SSH-2.0-OpenSSH_9.6\r\n",
            &[0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0xFF, 0xFF, 0x00],
        ];
        for input in inputs {
            assert!(parse_handshake(input).is_err(), "{input:02x?}");
        }
    }

    /// For random inputs: no panics; and the result on a prefix is consistent
    /// with the result on the whole input (an error or a handshake never
    /// changes as more bytes arrive).
    fn check_prefix_consistency(buf: &[u8]) {
        let full = parse_handshake(buf);
        for end in 0..=buf.len() {
            let part = parse_handshake(&buf[..end]);
            match part {
                Ok(Parsed::Incomplete) => {}
                Ok(Parsed::Handshake(h)) => {
                    assert_eq!(full, Ok(Parsed::Handshake(h)), "{buf:02x?}")
                }
                other => assert_eq!(full, other, "{buf:02x?} prefix {end}"),
            }
        }
        if let Ok(Parsed::Handshake(h)) = full {
            assert!(h.frame_len <= buf.len());
            assert!(h.frame_len <= MAX_FRAME_BODY + 3);
            let _ = (
                h.hostname(),
                h.normalized_hostname(),
                h.hostname_is_ip_literal(),
            );
        }
    }

    #[test]
    fn fuzz_random_bytes() {
        let mut rng = Rng::new(0x5eed_0001);
        for _ in 0..20_000 {
            let len = rng.below(64);
            let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            check_prefix_consistency(&buf);
        }
    }

    #[test]
    fn fuzz_mutated_handshakes() {
        let mut rng = Rng::new(0x5eed_0002);
        let hosts = [
            "mc.example.com",
            "A.B.\0FML3\0",
            "",
            "203.0.113.9",
            "\u{e9}t\u{e9}.example",
        ];
        for i in 0..20_000 {
            let host = hosts[i % hosts.len()];
            let mut buf =
                encode_handshake(rng.next() as i32, host, rng.next() as u16, Intent::Login);
            for _ in 0..=rng.below(4) {
                match rng.below(4) {
                    0 if !buf.is_empty() => {
                        let at = rng.below(buf.len());
                        buf[at] = rng.byte();
                    }
                    1 => {
                        let at = rng.below(buf.len() + 1);
                        buf.insert(at, rng.byte());
                    }
                    2 if !buf.is_empty() => {
                        let at = rng.below(buf.len());
                        buf.remove(at);
                    }
                    _ => buf.truncate(rng.below(buf.len() + 1)),
                }
            }
            check_prefix_consistency(&buf);
        }
    }

    #[test]
    fn fuzz_valid_handshakes_round_trip() {
        let mut rng = Rng::new(0x5eed_0003);
        for _ in 0..5_000 {
            let len = rng.below(MAX_ADDRESS_UNITS + 1);
            let host: String = (0..len)
                .map(|_| char::from(b'a' + (rng.byte() % 26)))
                .collect();
            let version = (rng.next() as i32).max(-1);
            let port = rng.next() as u16;
            let frame = encode_handshake(version, &host, port, Intent::Status);
            let h = parse_ok(&frame);
            assert_eq!(
                (h.protocol_version, h.address, h.port),
                (version, host.as_str(), port)
            );
            check_prefix_consistency(&frame);
        }
    }
}
