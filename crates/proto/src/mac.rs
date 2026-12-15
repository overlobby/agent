//! The per-packet MAC: SipHash-2-4, 128-bit key, 64-bit tag.
//!
//! # Algorithm
//!
//! SipHash-2-4 exactly as in the reference implementation: key bytes 0..8
//! are `k0` and 8..16 are `k1`, each read little-endian; the 64-bit output
//! is written to the envelope's `mac` field little-endian. Verified against
//! the 64 reference vectors and against the `siphasher` crate.
//!
//! # What the MAC covers
//!
//! The MAC input is the envelope with its `mac` field zeroed, cut to the
//! coverage selected by [`MAC_COVERAGE`]:
//!
//! ```text
//! header bytes 0..20    version, kind, pop, session, seq
//! slot   bytes 20..28   zero (WholePacket), or payload length as u32 BE
//!                       followed by four zero bytes (Prefix)
//! payload               UDP payload bytes 28 .. 28 + covered payload length
//! ```
//!
//! With [`MacCoverage::WholePacket`] (the version-1 choice) this is exactly
//! "the header with the MAC field zeroed, then the whole payload".
//! Switching [`MAC_COVERAGE`] to
//! `MacCoverage::Prefix(64)` would give the other option considered
//! (header plus a 64-byte payload prefix with the payload length mixed in).
//! That is the only change needed here; [`input_word`], [`covered_len`] and
//! every function in this module follow the constant. It changes the wire
//! format, so it needs a new envelope version.
//!
//! # Feeding the MAC from XDP
//!
//! Because the zeroed slot sits at its real position, the MAC input lines up
//! with the packet: input word `i` is the little-endian 8-byte word at packet
//! offset `8 * i`, passed through [`input_word`] (which masks words 2 and 3).
//! So the XDP program never assembles misaligned words. The pattern:
//!
//! ```text
//! let plen  = udp_len - 8 - Header::LEN;            // from the UDP length field
//! let clen  = mac::covered_len(plen);                // >= 28
//! let words = clen / 8;                               // full words, >= 3
//! let rem   = clen % 8;
//! let mut st = SipHash24::new(&session.mac_key);
//! for i in 0..mac::MAX_FULL_WORDS {                   // constant bound (184)
//!     if i >= words { break; }
//!     // bounds check: envelope + 8*i + 8 <= data_end, else drop
//!     let w = u64::from_le_bytes(load 8 bytes at envelope + 8*i);
//!     st.compress(mac::input_word(i, w, plen));
//! }
//! // tail: one 8-byte load ending exactly at the end of the covered bytes
//! // (always in bounds, clen >= 28), then shift away what was already hashed
//! let last8 = u64::from_le_bytes(load 8 bytes at envelope + clen - 8);
//! let tail  = mac::input_word(words, mac::tail_from_last8(last8, rem), plen);
//! let tag   = st.finish(tail, clen);
//! if !mac::ct_eq(tag, u64::from_le_bytes(header.mac)) { drop }
//! ```
//!
//! For the copy-then-hash variant, copy `clen` bytes into a per-CPU scratch
//! buffer of at least [`MAX_INPUT_LEN`] + 8 bytes and run the same loop over
//! the buffer; every load then has a constant upper bound. Everything used
//! above is `#[inline(always)]`, loop-free and panic-free.
//!
//! [`compute`] is written with exactly this pattern (slices instead of packet
//! pointers), so the tests that check it also check the pattern.

use crate::{envelope::Header, MAC_KEY_LEN, MAC_LEN, MAX_DATAGRAM_LEN};
use core::fmt;

/// How much of the payload the MAC covers. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacCoverage {
    /// Header and the whole payload.
    WholePacket,
    /// Header, the payload length, and at most this many payload bytes
    /// (considered, not used).
    Prefix(usize),
}

/// The coverage in force. Version 1 is [`MacCoverage::WholePacket`].
/// Changing this one constant switches to the
/// fallback.
pub const MAC_COVERAGE: MacCoverage = MacCoverage::WholePacket;

/// Most payload bytes the MAC covers.
pub const COVERED_PAYLOAD_MAX: usize = match MAC_COVERAGE {
    MacCoverage::WholePacket => MAX_DATAGRAM_LEN - Header::LEN,
    MacCoverage::Prefix(n) => n,
};

/// Whether the payload length is written into the MAC input's slot.
pub const MIXES_PAYLOAD_LEN: bool = matches!(MAC_COVERAGE, MacCoverage::Prefix(_));

/// Longest MAC input in bytes.
pub const MAX_INPUT_LEN: usize = Header::LEN + COVERED_PAYLOAD_MAX;

/// Loop bound for full 8-byte words of MAC input: 184 for whole-packet
/// coverage, 11 for a 64-byte prefix.
pub const MAX_FULL_WORDS: usize = MAX_INPUT_LEN / 8;

const C0: u64 = 0x736f_6d65_7073_6575;
const C1: u64 = 0x646f_7261_6e64_6f6d;
const C2: u64 = 0x6c79_6765_6e65_7261;
const C3: u64 = 0x7465_6462_7974_6573;

/// SipHash-2-4 state, fed one 64-bit word at a time.
///
/// No buffering, no loops, no branches: suitable for the XDP program. The
/// caller is responsible for splitting the message into little-endian words
/// and the final 0..7 byte tail.
#[derive(Clone, Copy)]
pub struct SipHash24 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl fmt::Debug for SipHash24 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The state is key-derived; never print it.
        f.write_str("SipHash24 { .. }")
    }
}

impl SipHash24 {
    /// Starts a hash with a 16-byte key.
    #[inline(always)]
    pub const fn new(key: &[u8; MAC_KEY_LEN]) -> Self {
        let (k0, k1) = key_words(key);
        Self::new_with_keys(k0, k1)
    }

    /// Starts a hash with the key as two words (see [`key_words`]).
    #[inline(always)]
    pub const fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ C0,
            v1: k1 ^ C1,
            v2: k0 ^ C2,
            v3: k1 ^ C3,
        }
    }

    #[inline(always)]
    const fn round(mut self) -> Self {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
        self
    }

    /// Absorbs one full 8-byte message word (little-endian value).
    #[inline(always)]
    pub fn compress(&mut self, m: u64) {
        let mut s = *self;
        s.v3 ^= m;
        s = s.round().round();
        s.v0 ^= m;
        *self = s;
    }

    /// Absorbs one full 8-byte block.
    #[inline(always)]
    pub fn compress_bytes(&mut self, block: &[u8; 8]) {
        self.compress(u64::from_le_bytes(*block));
    }

    /// Finishes the hash. `tail` holds the last `total_len % 8` message
    /// bytes in its low bytes (little-endian) with every other byte zero;
    /// `total_len` is the full message length in bytes.
    #[inline(always)]
    pub fn finish(self, tail: u64, total_len: usize) -> u64 {
        let b = tail | ((total_len as u64) << 56);
        let mut s = self;
        s.v3 ^= b;
        s = s.round().round();
        s.v0 ^= b;
        s.v2 ^= 0xff;
        s = s.round().round().round().round();
        s.v0 ^ s.v1 ^ s.v2 ^ s.v3
    }
}

/// Splits a 16-byte key into SipHash's `(k0, k1)`, each little-endian.
#[inline(always)]
pub const fn key_words(key: &[u8; MAC_KEY_LEN]) -> (u64, u64) {
    let [a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7] = *key;
    (
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    )
}

/// Plain SipHash-2-4 of `data`. Reference implementation for userspace and
/// tests; its loop is bounded only by `data.len()`, so XDP should use the
/// word API instead.
pub fn siphash24(key: &[u8; MAC_KEY_LEN], data: &[u8]) -> u64 {
    let mut st = SipHash24::new(key);
    let (blocks, rest) = data.as_chunks::<8>();
    for block in blocks {
        st.compress_bytes(block);
    }
    let mut t = [0u8; 8];
    if let Some(dst) = t.get_mut(..rest.len()) {
        dst.copy_from_slice(rest);
    }
    st.finish(u64::from_le_bytes(t), data.len())
}

/// Bytes of the envelope the MAC covers, given the payload length (UDP
/// payload length minus 28). Always at least 28.
#[inline(always)]
pub const fn covered_len(payload_len: usize) -> usize {
    let p = if payload_len < COVERED_PAYLOAD_MAX {
        payload_len
    } else {
        COVERED_PAYLOAD_MAX
    };
    Header::LEN + p
}

/// Turns the little-endian word at envelope offset `8 * index` into MAC
/// input word `index`: zeroes the `mac` field (bytes 20..28, which fall in
/// words 2 and 3) and, under prefix coverage, writes the payload length
/// into bytes 20..24. Every other word passes through unchanged.
///
/// Also correct for a partial final word (bytes past the message already
/// zero), which is how the tail is masked when the payload is under 4 bytes.
#[inline(always)]
pub const fn input_word(index: usize, packet_word: u64, payload_len: usize) -> u64 {
    if index == 2 {
        // Keep bytes 16..20 (low half), replace 20..24.
        let slot = if MIXES_PAYLOAD_LEN {
            ((payload_len as u32).swap_bytes() as u64) << 32
        } else {
            0
        };
        (packet_word & 0x0000_0000_ffff_ffff) | slot
    } else if index == 3 {
        // Zero bytes 24..28 (low half), keep payload bytes 0..4.
        packet_word & 0xffff_ffff_0000_0000
    } else {
        packet_word
    }
}

/// Given the little-endian word made of the **last** 8 covered bytes, keeps
/// only the final `rem` bytes (`rem = covered_len % 8`) as a SipHash tail.
/// Lets the XDP program load the tail with one 8-byte, bounds-checked load
/// instead of a branch per byte. `rem` 0 gives 0.
#[inline(always)]
pub const fn tail_from_last8(last8: u64, rem: usize) -> u64 {
    let rem = rem & 7;
    if rem == 0 {
        0
    } else {
        // rem in 1..=7, so the shift is 8..=56.
        last8.wrapping_shr(((8 - rem) * 8) as u32)
    }
}

/// Constant-time equality of two tags (no early exit, no data-dependent
/// branch).
#[inline(always)]
pub const fn ct_eq(a: u64, b: u64) -> bool {
    let d = a ^ b;
    // (d | -d) has its top bit set iff d != 0.
    ((d | d.wrapping_neg()) >> 63) == 0
}

/// Why a MAC could not be computed or did not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacError {
    /// Shorter than the envelope header.
    Truncated,
    /// Longer than [`crate::MAX_DATAGRAM_LEN`].
    TooLong,
    /// The tag does not match.
    Mismatch,
}

impl fmt::Display for MacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "packet shorter than envelope header",
            Self::TooLong => "packet longer than maximum datagram",
            Self::Mismatch => "MAC mismatch",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MacError {}

#[inline(always)]
fn load_le(packet: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    if let Some(src) = off.checked_add(8).and_then(|end| packet.get(off..end)) {
        w.copy_from_slice(src);
    }
    u64::from_le_bytes(w)
}

/// Computes the tag of an envelope (header plus payload, the whole UDP
/// payload). The current `mac` field content is ignored.
pub fn compute_u64(key: &[u8; MAC_KEY_LEN], packet: &[u8]) -> Result<u64, MacError> {
    if packet.len() < Header::LEN {
        return Err(MacError::Truncated);
    }
    if packet.len() > MAX_DATAGRAM_LEN {
        return Err(MacError::TooLong);
    }
    let plen = packet.len() - Header::LEN;
    let clen = covered_len(plen);
    let words = clen / 8;
    let rem = clen % 8;
    let mut st = SipHash24::new(key);
    // Same shape as the XDP loop: constant bound, early break.
    for i in 0..MAX_FULL_WORDS {
        if i >= words {
            break;
        }
        st.compress(input_word(i, load_le(packet, i * 8), plen));
    }
    let last8 = load_le(packet, clen - 8);
    let tail = input_word(words, tail_from_last8(last8, rem), plen);
    Ok(st.finish(tail, clen))
}

/// Computes the 8-byte `mac` field for an envelope.
pub fn compute(key: &[u8; MAC_KEY_LEN], packet: &[u8]) -> Result<[u8; MAC_LEN], MacError> {
    compute_u64(key, packet).map(u64::to_le_bytes)
}

/// Computes the MAC and writes it into the envelope's `mac` field.
pub fn seal(key: &[u8; MAC_KEY_LEN], packet: &mut [u8]) -> Result<(), MacError> {
    let tag = compute(key, packet)?;
    if let Some(dst) = packet.get_mut(crate::envelope::OFF_MAC..Header::LEN) {
        dst.copy_from_slice(&tag);
    }
    Ok(())
}

/// Verifies the `mac` field of an envelope in constant time.
pub fn verify(key: &[u8; MAC_KEY_LEN], packet: &[u8]) -> Result<(), MacError> {
    let tag = compute_u64(key, packet)?;
    let mut got = [0u8; MAC_LEN];
    if let Some(src) = packet.get(crate::envelope::OFF_MAC..Header::LEN) {
        got.copy_from_slice(src);
    }
    if ct_eq(tag, u64::from_le_bytes(got)) {
        Ok(())
    } else {
        Err(MacError::Mismatch)
    }
}

/// A session MAC key. Redacted in `Debug`, compared in constant time, and
/// zeroized on drop when the `std` feature is on.
#[derive(Clone)]
pub struct MacKey([u8; MAC_KEY_LEN]);

impl MacKey {
    /// Wraps raw key bytes.
    pub const fn from_bytes(bytes: [u8; MAC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw key bytes, for writing into the XDP session map.
    pub const fn as_bytes(&self) -> &[u8; MAC_KEY_LEN] {
        &self.0
    }

    /// The two keys of a mesh session granted with this key: `(initiator to
    /// responder, responder to initiator)`. A key per direction means a
    /// packet reflected to its sender fails the MAC there. Each half is
    /// SipHash-2-4 of a distinct label; the granted key itself seals nothing.
    pub fn directions(&self) -> (Self, Self) {
        let derive = |labels: [&[u8]; 2]| {
            let mut key = [0u8; MAC_KEY_LEN];
            for (half, label) in key.as_chunks_mut::<8>().0.iter_mut().zip(labels) {
                *half = siphash24(&self.0, label).to_le_bytes();
            }
            Self(key)
        };
        (
            derive([b"overlobby mesh i2r 0", b"overlobby mesh i2r 1"]),
            derive([b"overlobby mesh r2i 0", b"overlobby mesh r2i 1"]),
        )
    }

    /// Computes an envelope's tag under this key.
    pub fn compute(&self, packet: &[u8]) -> Result<[u8; MAC_LEN], MacError> {
        compute(&self.0, packet)
    }

    /// Seals an envelope under this key.
    pub fn seal(&self, packet: &mut [u8]) -> Result<(), MacError> {
        seal(&self.0, packet)
    }

    /// Verifies an envelope under this key.
    pub fn verify(&self, packet: &[u8]) -> Result<(), MacError> {
        verify(&self.0, packet)
    }
}

impl PartialEq for MacKey {
    fn eq(&self, other: &Self) -> bool {
        let (a0, a1) = key_words(&self.0);
        let (b0, b1) = key_words(&other.0);
        ct_eq((a0 ^ b0) | (a1 ^ b1), 0)
    }
}

impl Eq for MacKey {}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(<redacted>)")
    }
}

#[cfg(feature = "std")]
impl Drop for MacKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire contract between PoPs: both sides derive the same two keys.
    #[test]
    fn mesh_keys_differ_per_direction() {
        let granted = MacKey::from_bytes(ref_key());
        let (i2r, r2i) = granted.directions();
        assert_ne!(i2r, r2i);
        assert_ne!(i2r, granted);
        assert_ne!(r2i, granted);
        let halves: std::vec::Vec<&[u8]> = i2r.as_bytes().chunks(8).chain(r2i.as_bytes().chunks(8)).collect();
        for (i, a) in halves.iter().enumerate() {
            assert!(!halves[i + 1..].contains(a));
        }
        assert_eq!(i2r.as_bytes(), &I2R);
        assert_eq!(r2i.as_bytes(), &R2I);
    }
    /// Computed with a separate SipHash implementation.
    #[rustfmt::skip]
    const I2R: [u8; 16] = [0xfe, 0x3b, 0xf5, 0x2b, 0xd3, 0xb9, 0xdd, 0x9e, 0xb5, 0xc1, 0xfe, 0xc0, 0x7c, 0x1c, 0x8b, 0x3c];
    /// Computed with a separate SipHash implementation.
    #[rustfmt::skip]
    const R2I: [u8; 16] = [0x69, 0x66, 0xe3, 0xae, 0xc8, 0x39, 0xbe, 0xa8, 0xac, 0x90, 0x29, 0xeb, 0xfd, 0x7d, 0x1a, 0x0d];

    /// The 64 SipHash-2-4 64-bit-output vectors from the reference
    /// implementation (`vectors.h`, `vectors_sip64`): key 00..0f, message
    /// i = bytes 00..(i-1). Each is the output written little-endian.
    pub(crate) const VECTORS: [[u8; 8]; 64] = [
        [0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72],
        [0xfd, 0x67, 0xdc, 0x93, 0xc5, 0x39, 0xf8, 0x74],
        [0x5a, 0x4f, 0xa9, 0xd9, 0x09, 0x80, 0x6c, 0x0d],
        [0x2d, 0x7e, 0xfb, 0xd7, 0x96, 0x66, 0x67, 0x85],
        [0xb7, 0x87, 0x71, 0x27, 0xe0, 0x94, 0x27, 0xcf],
        [0x8d, 0xa6, 0x99, 0xcd, 0x64, 0x55, 0x76, 0x18],
        [0xce, 0xe3, 0xfe, 0x58, 0x6e, 0x46, 0xc9, 0xcb],
        [0x37, 0xd1, 0x01, 0x8b, 0xf5, 0x00, 0x02, 0xab],
        [0x62, 0x24, 0x93, 0x9a, 0x79, 0xf5, 0xf5, 0x93],
        [0xb0, 0xe4, 0xa9, 0x0b, 0xdf, 0x82, 0x00, 0x9e],
        [0xf3, 0xb9, 0xdd, 0x94, 0xc5, 0xbb, 0x5d, 0x7a],
        [0xa7, 0xad, 0x6b, 0x22, 0x46, 0x2f, 0xb3, 0xf4],
        [0xfb, 0xe5, 0x0e, 0x86, 0xbc, 0x8f, 0x1e, 0x75],
        [0x90, 0x3d, 0x84, 0xc0, 0x27, 0x56, 0xea, 0x14],
        [0xee, 0xf2, 0x7a, 0x8e, 0x90, 0xca, 0x23, 0xf7],
        [0xe5, 0x45, 0xbe, 0x49, 0x61, 0xca, 0x29, 0xa1],
        [0xdb, 0x9b, 0xc2, 0x57, 0x7f, 0xcc, 0x2a, 0x3f],
        [0x94, 0x47, 0xbe, 0x2c, 0xf5, 0xe9, 0x9a, 0x69],
        [0x9c, 0xd3, 0x8d, 0x96, 0xf0, 0xb3, 0xc1, 0x4b],
        [0xbd, 0x61, 0x79, 0xa7, 0x1d, 0xc9, 0x6d, 0xbb],
        [0x98, 0xee, 0xa2, 0x1a, 0xf2, 0x5c, 0xd6, 0xbe],
        [0xc7, 0x67, 0x3b, 0x2e, 0xb0, 0xcb, 0xf2, 0xd0],
        [0x88, 0x3e, 0xa3, 0xe3, 0x95, 0x67, 0x53, 0x93],
        [0xc8, 0xce, 0x5c, 0xcd, 0x8c, 0x03, 0x0c, 0xa8],
        [0x94, 0xaf, 0x49, 0xf6, 0xc6, 0x50, 0xad, 0xb8],
        [0xea, 0xb8, 0x85, 0x8a, 0xde, 0x92, 0xe1, 0xbc],
        [0xf3, 0x15, 0xbb, 0x5b, 0xb8, 0x35, 0xd8, 0x17],
        [0xad, 0xcf, 0x6b, 0x07, 0x63, 0x61, 0x2e, 0x2f],
        [0xa5, 0xc9, 0x1d, 0xa7, 0xac, 0xaa, 0x4d, 0xde],
        [0x71, 0x65, 0x95, 0x87, 0x66, 0x50, 0xa2, 0xa6],
        [0x28, 0xef, 0x49, 0x5c, 0x53, 0xa3, 0x87, 0xad],
        [0x42, 0xc3, 0x41, 0xd8, 0xfa, 0x92, 0xd8, 0x32],
        [0xce, 0x7c, 0xf2, 0x72, 0x2f, 0x51, 0x27, 0x71],
        [0xe3, 0x78, 0x59, 0xf9, 0x46, 0x23, 0xf3, 0xa7],
        [0x38, 0x12, 0x05, 0xbb, 0x1a, 0xb0, 0xe0, 0x12],
        [0xae, 0x97, 0xa1, 0x0f, 0xd4, 0x34, 0xe0, 0x15],
        [0xb4, 0xa3, 0x15, 0x08, 0xbe, 0xff, 0x4d, 0x31],
        [0x81, 0x39, 0x62, 0x29, 0xf0, 0x90, 0x79, 0x02],
        [0x4d, 0x0c, 0xf4, 0x9e, 0xe5, 0xd4, 0xdc, 0xca],
        [0x5c, 0x73, 0x33, 0x6a, 0x76, 0xd8, 0xbf, 0x9a],
        [0xd0, 0xa7, 0x04, 0x53, 0x6b, 0xa9, 0x3e, 0x0e],
        [0x92, 0x59, 0x58, 0xfc, 0xd6, 0x42, 0x0c, 0xad],
        [0xa9, 0x15, 0xc2, 0x9b, 0xc8, 0x06, 0x73, 0x18],
        [0x95, 0x2b, 0x79, 0xf3, 0xbc, 0x0a, 0xa6, 0xd4],
        [0xf2, 0x1d, 0xf2, 0xe4, 0x1d, 0x45, 0x35, 0xf9],
        [0x87, 0x57, 0x75, 0x19, 0x04, 0x8f, 0x53, 0xa9],
        [0x10, 0xa5, 0x6c, 0xf5, 0xdf, 0xcd, 0x9a, 0xdb],
        [0xeb, 0x75, 0x09, 0x5c, 0xcd, 0x98, 0x6c, 0xd0],
        [0x51, 0xa9, 0xcb, 0x9e, 0xcb, 0xa3, 0x12, 0xe6],
        [0x96, 0xaf, 0xad, 0xfc, 0x2c, 0xe6, 0x66, 0xc7],
        [0x72, 0xfe, 0x52, 0x97, 0x5a, 0x43, 0x64, 0xee],
        [0x5a, 0x16, 0x45, 0xb2, 0x76, 0xd5, 0x92, 0xa1],
        [0xb2, 0x74, 0xcb, 0x8e, 0xbf, 0x87, 0x87, 0x0a],
        [0x6f, 0x9b, 0xb4, 0x20, 0x3d, 0xe7, 0xb3, 0x81],
        [0xea, 0xec, 0xb2, 0xa3, 0x0b, 0x22, 0xa8, 0x7f],
        [0x99, 0x24, 0xa4, 0x3c, 0xc1, 0x31, 0x57, 0x24],
        [0xbd, 0x83, 0x8d, 0x3a, 0xaf, 0xbf, 0x8d, 0xb7],
        [0x0b, 0x1a, 0x2a, 0x32, 0x65, 0xd5, 0x1a, 0xea],
        [0x13, 0x50, 0x79, 0xa3, 0x23, 0x1c, 0xe6, 0x60],
        [0x93, 0x2b, 0x28, 0x46, 0xe4, 0xd7, 0x06, 0x66],
        [0xe1, 0x91, 0x5f, 0x5c, 0xb1, 0xec, 0xa4, 0x6c],
        [0xf3, 0x25, 0x96, 0x5c, 0xa1, 0x6d, 0x62, 0x9f],
        [0x57, 0x5f, 0xf2, 0x8e, 0x60, 0x38, 0x1b, 0xe5],
        [0x72, 0x45, 0x06, 0xeb, 0x4c, 0x32, 0x8a, 0x95],
    ];

    fn ref_key() -> [u8; 16] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn reference_vectors() {
        let key = ref_key();
        let msg: [u8; 64] = core::array::from_fn(|i| i as u8);
        for (len, want) in VECTORS.iter().enumerate() {
            assert_eq!(
                siphash24(&key, &msg[..len]).to_le_bytes(),
                *want,
                "vector {len}"
            );
        }
    }

    #[test]
    fn known_first_vector_as_u64() {
        // The reference's first vector, as the integer most write-ups quote.
        assert_eq!(siphash24(&ref_key(), &[]), 0x726f_db47_dd0e_0e31);
    }

    /// The word API over the packet must equal plain SipHash over an
    /// explicitly built MAC input, for every payload length.
    #[test]
    fn word_pattern_equals_reference_input() {
        let key = ref_key();
        let mut packet = [0u8; MAX_DATAGRAM_LEN];
        for (i, b) in packet.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        for plen in 0..=(MAX_DATAGRAM_LEN - Header::LEN) {
            let pkt = &packet[..Header::LEN + plen];
            let clen = covered_len(plen);
            let mut input = [0u8; MAX_DATAGRAM_LEN];
            input[..clen].copy_from_slice(&pkt[..clen]);
            input[20..28].fill(0);
            if MIXES_PAYLOAD_LEN {
                input[20..24].copy_from_slice(&(plen as u32).to_be_bytes());
            }
            assert_eq!(
                compute_u64(&key, pkt).unwrap(),
                siphash24(&key, &input[..clen]),
                "payload length {plen}"
            );
        }
    }

    #[test]
    fn seal_and_verify() {
        let key = [0x42; 16];
        let mut pkt = [0u8; 60];
        Header::authenticated(crate::Kind::FromAgent, 0, 9, 1)
            .write(&mut pkt)
            .unwrap();
        assert_eq!(verify(&key, &pkt), Err(MacError::Mismatch));
        seal(&key, &mut pkt).unwrap();
        assert_eq!(verify(&key, &pkt), Ok(()));
        // Every single-bit flip anywhere is caught (whole-packet coverage).
        for byte in 0..pkt.len() {
            for bit in 0..8 {
                let mut t = pkt;
                t[byte] ^= 1 << bit;
                assert_eq!(verify(&key, &t), Err(MacError::Mismatch), "{byte}/{bit}");
            }
        }
        assert_eq!(verify(&key, &pkt[..27]), Err(MacError::Truncated));
        assert_eq!(
            verify(&key, &[0u8; MAX_DATAGRAM_LEN + 1]),
            Err(MacError::TooLong)
        );
        let k = MacKey::from_bytes(key);
        assert_eq!(k.verify(&pkt), Ok(()));
        assert_eq!(format!("{k:?}"), "MacKey(<redacted>)");
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(0, 0));
        assert!(ct_eq(u64::MAX, u64::MAX));
        assert!(!ct_eq(0, 1));
        assert!(!ct_eq(1 << 63, 0));
        assert!(MacKey::from_bytes([1; 16]) == MacKey::from_bytes([1; 16]));
        let mut other = [1; 16];
        other[15] = 2;
        assert!(MacKey::from_bytes([1; 16]) != MacKey::from_bytes(other));
        other = [1; 16];
        other[0] = 0;
        assert!(MacKey::from_bytes([1; 16]) != MacKey::from_bytes(other));
    }

    #[test]
    fn tail_helper() {
        let w = u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(tail_from_last8(w, 0), 0);
        assert_eq!(tail_from_last8(w, 1), 8);
        assert_eq!(
            tail_from_last8(w, 3),
            u64::from_le_bytes([6, 7, 8, 0, 0, 0, 0, 0])
        );
        assert_eq!(tail_from_last8(w, 7), w >> 8);
    }
}
