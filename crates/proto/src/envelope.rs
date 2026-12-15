//! The 28-byte envelope header that starts every UDP payload on port 7844.
//!
//! | Offset | Size | Field | Meaning |
//! |---|---|---|---|
//! | 0 | 1 | `version` | Envelope version, [`crate::VERSION`]. First byte forever. |
//! | 1 | 1 | `kind` | [`Kind`] |
//! | 2 | 2 | `pop` | Entry PoP id for [`Kind::Mesh`]; zero otherwise |
//! | 4 | 8 | `session` | Session id; zero only on unauthenticated control |
//! | 12 | 8 | `seq` | Lane and counter ([`crate::seq`]); zero iff `session` is zero |
//! | 20 | 8 | `mac` | SipHash-2-4 tag ([`crate::mac`]); zero iff `session` is zero |
//! | 28 | … | payload | Up to the UDP length (never the frame end) |
//!
//! All multi-byte fields are big-endian. [`Header`] is a decoded value, not a
//! memory image of the wire: the XDP program reads fields at the `OFF_*`
//! offsets below.

use crate::{wire::ensure_len, EncodeError, MAC_LEN, MAX_DATAGRAM_LEN, VERSION};
use core::fmt;

/// Offset of `version`.
pub const OFF_VERSION: usize = 0;
/// Offset of `kind`.
pub const OFF_KIND: usize = 1;
/// Offset of `pop` (u16 BE).
pub const OFF_POP: usize = 2;
/// Offset of `session` (u64 BE).
pub const OFF_SESSION: usize = 4;
/// Offset of `seq` (u64 BE).
pub const OFF_SEQ: usize = 12;
/// Offset of `mac` (8 bytes).
pub const OFF_MAC: usize = 20;
/// Offset of the payload.
pub const OFF_PAYLOAD: usize = Header::LEN;

/// What the envelope carries.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// PoP to agent: one inner IP packet from a player. MAC'd by XDP.
    ToAgent = 1,
    /// Agent to PoP: one inner IP packet from the game server.
    FromAgent = 2,
    /// PoP to PoP: one inner IP packet; `pop` holds the entry PoP.
    Mesh = 3,
    /// Control messages ([`crate::control`]); handled in userspace.
    Control = 4,
}

impl Kind {
    /// Parses the `kind` byte.
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ToAgent),
            2 => Some(Self::FromAgent),
            3 => Some(Self::Mesh),
            4 => Some(Self::Control),
            _ => None,
        }
    }

    /// The `kind` byte.
    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Envelope header, decoded. All multi-byte fields are big-endian on the
/// wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Header {
    /// Envelope version.
    pub version: u8,
    /// Raw kind byte; see [`Kind::from_u8`]. Kept raw so a header with an
    /// unknown kind can still be decoded and counted.
    pub kind: u8,
    /// Entry PoP id for `Kind::Mesh`, otherwise zero.
    pub pop: u16,
    /// Session id; zero only on unauthenticated control messages.
    pub session: u64,
    /// Raw sequence number; see [`crate::seq`].
    pub seq: u64,
    /// Keyed MAC. The MAC input is header bytes 0..20, eight zero bytes in
    /// place of this field, then the payload as bounded by the UDP length
    /// (see [`crate::mac`] for the exact coverage).
    pub mac: [u8; MAC_LEN],
}

/// Why an envelope was rejected by [`Envelope::parse`] or
/// [`Header::validate_v1`]. Each variant is a drop reason worth counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Shorter than the 28-byte header.
    Truncated,
    /// Longer than [`crate::MAX_DATAGRAM_LEN`].
    TooLong,
    /// A version this crate does not implement. Not parsed further; a PoP
    /// answers with a version-1 control `Error` (rate-limited).
    UnsupportedVersion(u8),
    /// Unknown `kind` byte.
    UnknownKind(u8),
    /// `pop` is non-zero on a kind other than mesh.
    UnexpectedPop,
    /// `pop` is zero on a mesh packet (0 is never a PoP id).
    MissingPop,
    /// `session` is zero on a kind other than control.
    UnauthenticatedData,
    /// `session` is zero but `seq` or `mac` is not.
    NonZeroUnauthenticatedFields,
    /// `session` is non-zero but the sequence counter is zero.
    ZeroCounter,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("envelope shorter than header"),
            Self::TooLong => f.write_str("envelope longer than the maximum datagram"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported envelope version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown envelope kind {k}"),
            Self::UnexpectedPop => f.write_str("pop set on a non-mesh packet"),
            Self::MissingPop => f.write_str("mesh packet without entry pop"),
            Self::UnauthenticatedData => f.write_str("data packet without session"),
            Self::NonZeroUnauthenticatedFields => {
                f.write_str("seq or mac set on an unauthenticated packet")
            }
            Self::ZeroCounter => f.write_str("sequence counter zero"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EnvelopeError {}

impl Header {
    /// Encoded length.
    pub const LEN: usize = 28;

    /// A version-1 header for an unauthenticated control message: session,
    /// sequence and MAC all zero. Used for handshakes, `Ping`, `Pong` and
    /// `Error`.
    pub const fn unauthenticated_control() -> Self {
        Self {
            version: VERSION,
            kind: Kind::Control as u8,
            pop: 0,
            session: 0,
            seq: 0,
            mac: [0; MAC_LEN],
        }
    }

    /// A version-1 header for an authenticated packet. The MAC is left zero
    /// for [`crate::mac::seal`] to fill in.
    pub const fn authenticated(kind: Kind, pop: u16, session: u64, seq: u64) -> Self {
        Self {
            version: VERSION,
            kind: kind as u8,
            pop,
            session,
            seq,
            mac: [0; MAC_LEN],
        }
    }

    /// Writes the header into a fixed-size array.
    #[inline(always)]
    pub fn encode(&self, out: &mut [u8; Self::LEN]) {
        let [v, k, p0, p1, s0, s1, s2, s3, s4, s5, s6, s7, q0, q1, q2, q3, q4, q5, q6, q7, m0, m1, m2, m3, m4, m5, m6, m7] =
            out;
        *v = self.version;
        *k = self.kind;
        [*p0, *p1] = self.pop.to_be_bytes();
        [*s0, *s1, *s2, *s3, *s4, *s5, *s6, *s7] = self.session.to_be_bytes();
        [*q0, *q1, *q2, *q3, *q4, *q5, *q6, *q7] = self.seq.to_be_bytes();
        [*m0, *m1, *m2, *m3, *m4, *m5, *m6, *m7] = self.mac;
    }

    /// Writes the header to the start of `out`.
    pub fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        ensure_len(out, Self::LEN)?;
        let mut tmp = [0u8; Self::LEN];
        self.encode(&mut tmp);
        if let Some(dst) = out.get_mut(..Self::LEN) {
            dst.copy_from_slice(&tmp);
        }
        Ok(())
    }

    /// Decodes a header from exactly 28 bytes. Infallible: every field
    /// value is representable; use [`Header::validate_v1`] for the rules.
    #[inline(always)]
    pub fn from_array(b: &[u8; Self::LEN]) -> Self {
        let [v, k, p0, p1, s0, s1, s2, s3, s4, s5, s6, s7, q0, q1, q2, q3, q4, q5, q6, q7, m0, m1, m2, m3, m4, m5, m6, m7] =
            *b;
        Self {
            version: v,
            kind: k,
            pop: u16::from_be_bytes([p0, p1]),
            session: u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
            seq: u64::from_be_bytes([q0, q1, q2, q3, q4, q5, q6, q7]),
            mac: [m0, m1, m2, m3, m4, m5, m6, m7],
        }
    }

    /// Decodes the header at the start of `buf` without validating it.
    pub fn decode(buf: &[u8]) -> Result<Self, EnvelopeError> {
        let head: &[u8; Self::LEN] = buf
            .get(..Self::LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(EnvelopeError::Truncated)?;
        Ok(Self::from_array(head))
    }

    /// The version-1 receiver rules, as one check:
    ///
    /// - `version` is 1;
    /// - `kind` is known;
    /// - `pop` is non-zero exactly on mesh packets;
    /// - `session` zero only on control, and then `seq` and `mac` are zero;
    /// - `session` non-zero implies a non-zero counter.
    ///
    /// Lane rules depend on the receiver and are checked by
    /// [`crate::replay`].
    #[inline(always)]
    pub fn validate_v1(&self) -> Result<Kind, EnvelopeError> {
        if self.version != VERSION {
            return Err(EnvelopeError::UnsupportedVersion(self.version));
        }
        let kind = match Kind::from_u8(self.kind) {
            Some(k) => k,
            None => return Err(EnvelopeError::UnknownKind(self.kind)),
        };
        match kind {
            Kind::Mesh if self.pop == 0 => return Err(EnvelopeError::MissingPop),
            Kind::Mesh => {}
            _ if self.pop != 0 => return Err(EnvelopeError::UnexpectedPop),
            _ => {}
        }
        if self.session == 0 {
            if kind != Kind::Control {
                return Err(EnvelopeError::UnauthenticatedData);
            }
            if self.seq != 0 || self.mac != [0; MAC_LEN] {
                return Err(EnvelopeError::NonZeroUnauthenticatedFields);
            }
        } else if crate::seq::counter(self.seq) == 0 {
            return Err(EnvelopeError::ZeroCounter);
        }
        Ok(kind)
    }

    /// Whether this header is an unauthenticated control message
    /// (`session == 0`).
    #[inline(always)]
    pub const fn is_unauthenticated(&self) -> bool {
        self.session == 0
    }
}

/// A parsed and validated version-1 envelope borrowing its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// The header.
    pub header: Header,
    /// The validated kind.
    pub kind: Kind,
    /// Everything after the header, up to the end of the UDP payload.
    pub payload: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Parses a UDP payload. `udp_payload` must already be cut to the UDP
    /// length field, not the frame end (short Ethernet frames are padded).
    ///
    /// Checks length bounds and [`Header::validate_v1`]. Does **not** check
    /// the MAC; call [`crate::mac::verify`] on the same bytes.
    pub fn parse(udp_payload: &'a [u8]) -> Result<Self, EnvelopeError> {
        if udp_payload.len() > MAX_DATAGRAM_LEN {
            return Err(EnvelopeError::TooLong);
        }
        let header = Header::decode(udp_payload)?;
        let kind = header.validate_v1()?;
        let payload = udp_payload.get(Header::LEN..).unwrap_or(&[]);
        Ok(Self {
            header,
            kind,
            payload,
        })
    }

    /// Writes `header` followed by `payload` into `out`; returns the length.
    /// The MAC field is written as given; seal it afterwards with
    /// [`crate::mac::seal`] if the packet is authenticated.
    pub fn write(header: &Header, payload: &[u8], out: &mut [u8]) -> Result<usize, EncodeError> {
        let len = Header::LEN
            .checked_add(payload.len())
            .ok_or(EncodeError::TooLong)?;
        if len > MAX_DATAGRAM_LEN {
            return Err(EncodeError::TooLong);
        }
        ensure_len(out, len)?;
        header.write(out)?;
        if let Some(dst) = out.get_mut(Header::LEN..len) {
            dst.copy_from_slice(payload);
        }
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            version: VERSION,
            kind: Kind::Mesh as u8,
            pop: 7,
            session: 0x0102_0304_0506_0708,
            seq: 42,
            mac: [9; MAC_LEN],
        }
    }

    #[test]
    fn header_round_trips() {
        let h = sample();
        let mut buf = [0u8; Header::LEN];
        h.encode(&mut buf);
        assert_eq!(
            buf,
            [1, 3, 0, 7, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 42, 9, 9, 9, 9, 9, 9, 9, 9]
        );
        assert_eq!(Header::decode(&buf), Ok(h));
        assert_eq!(
            Header::decode(&buf[..Header::LEN - 1]),
            Err(EnvelopeError::Truncated)
        );
        assert_eq!(&buf[OFF_SESSION..OFF_SEQ], &h.session.to_be_bytes());
        assert_eq!(&buf[OFF_SEQ..OFF_MAC], &h.seq.to_be_bytes());
    }

    #[test]
    fn receiver_rules() {
        assert_eq!(sample().validate_v1(), Ok(Kind::Mesh));
        let mut h = sample();
        h.version = 2;
        assert_eq!(h.validate_v1(), Err(EnvelopeError::UnsupportedVersion(2)));
        let mut h = sample();
        h.kind = 9;
        assert_eq!(h.validate_v1(), Err(EnvelopeError::UnknownKind(9)));
        let mut h = sample();
        h.pop = 0;
        assert_eq!(h.validate_v1(), Err(EnvelopeError::MissingPop));
        let mut h = sample();
        h.kind = Kind::FromAgent as u8;
        assert_eq!(h.validate_v1(), Err(EnvelopeError::UnexpectedPop));
        h.pop = 0;
        assert_eq!(h.validate_v1(), Ok(Kind::FromAgent));
        h.session = 0;
        assert_eq!(h.validate_v1(), Err(EnvelopeError::UnauthenticatedData));
        let mut c = Header::unauthenticated_control();
        assert_eq!(c.validate_v1(), Ok(Kind::Control));
        c.seq = 1;
        assert_eq!(
            c.validate_v1(),
            Err(EnvelopeError::NonZeroUnauthenticatedFields)
        );
        let a = Header::authenticated(Kind::Control, 0, 5, crate::seq::pack(1, 0));
        assert_eq!(a.validate_v1(), Err(EnvelopeError::ZeroCounter));
    }

    #[test]
    fn parse_bounds() {
        let mut buf = [0u8; MAX_DATAGRAM_LEN + 1];
        let h = Header::authenticated(Kind::FromAgent, 0, 1, 1);
        let n = Envelope::write(&h, &[0x45; 20], &mut buf).unwrap();
        let e = Envelope::parse(&buf[..n]).unwrap();
        assert_eq!(e.kind, Kind::FromAgent);
        assert_eq!(e.payload, &[0x45; 20]);
        assert_eq!(Envelope::parse(&buf), Err(EnvelopeError::TooLong));
        assert_eq!(Envelope::parse(&buf[..3]), Err(EnvelopeError::Truncated));
        assert_eq!(
            Envelope::write(&h, &[0; MAX_DATAGRAM_LEN], &mut buf),
            Err(EncodeError::TooLong)
        );
    }
}
