//! The Noise handshake, as sans-IO state machines.
//!
//! Pattern `Noise_IK_25519_ChaChaPoly_BLAKE2s` (the `snow` crate), one round
//! trip. The initiator knows the responder's static key from the signed PoP
//! list; the responder learns the initiator's static key by decrypting
//! message 1 and looks it up in local config.
//!
//! | Use | Prologue |
//! |---|---|
//! | agent to PoP | `"overlobby agent v1"` ‖ PoP id (u16 BE) |
//! | PoP to PoP | `"overlobby mesh v2"` ‖ initiator id (u16 BE) ‖ responder id (u16 BE) |
//!
//! A prologue mismatch makes the handshake fail, so an agent handshake can
//! never be used as a mesh handshake or against a different PoP id.
//!
//! # Framing
//!
//! Both messages travel as unauthenticated `Kind::Control` envelopes
//! (`session`, `seq`, `mac` zero): `HandshakeInit` (0x01) carries
//! `sender_index` u32 and Noise message 1; `HandshakeResp` (0x02) echoes
//! `sender_index` and carries Noise message 2. The Noise payloads are TLV
//! lists (`tag` u8, `len` u16, value; unknown tags ignored, duplicates
//! rejected).
//!
//! Message 1 is padded (inside the encryption) to at least
//! [`HANDSHAKE_INIT_MIN_LEN`] bytes of UDP payload and the responder refuses
//! shorter ones, so message 2 is never larger than message 1 and a PoP
//! cannot be used to amplify traffic toward a spoofed address. The
//! responder also checks this when building message 2.
//!
//! # Flow (agent and PoP)
//!
//! ```text
//! agent                                            PoP daemon
//! AgentInitiator::start(...) -> bytes  ─────────▶  read_agent_init(...) -> IncomingAgent
//!                                                  look up agent_key in config
//!                                                  TimestampGuard::check (drop replays)
//!                                                  accept(AgentWelcome) / refuse(Refusal) -> bytes
//! read_response(bytes) -> Accepted / Refused ◀──── install session as *pending*
//! send keepalive under the new session  ────────▶  first MAC-valid packet confirms it
//!                                                  (session::SessionTakeover)
//! ```
//!
//! Nothing here touches sockets or clocks: timestamps come in as [`Tai64N`]
//! values and randomness through [`SecureRandom`].

use crate::control::{self, tlv, ControlMessage, ControlPacketError, HandshakeFrame, MessageType};
use crate::envelope::Header;
use crate::keys::{PublicKey, StaticSecret, KEY_LEN};
use crate::mac::MacKey;
use crate::mtu::{DEFAULT_INNER_MTU, MAX_INNER_MTU, MIN_INNER_MTU};
use crate::rand::{RandomError, SecureRandom};
use crate::session::{KeepaliveTiming, LinkRole};
use crate::version::VersionSet;
use crate::wire::Reader;
use crate::{DecodeError, MAC_KEY_LEN, MAX_DATAGRAM_LEN};
use core::fmt;
use core::net::{Ipv4Addr, SocketAddrV4};
use snow::params::NoiseParams;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use snow::HandshakeState;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// The Noise protocol name.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Agent prologue prefix; followed by the PoP id.
pub const AGENT_PROLOGUE: &[u8] = b"overlobby agent v1";
/// Mesh prologue prefix; followed by the initiator and responder PoP ids.
pub const MESH_PROLOGUE: &[u8] = b"overlobby mesh v2";
/// Minimum UDP payload length of a `HandshakeInit` datagram.
pub const HANDSHAKE_INIT_MIN_LEN: usize = 256;

/// Fixed Noise overhead of message 1: `e` (32), encrypted `s` (32 + 16),
/// payload tag (16).
const MSG1_OVERHEAD: usize = 32 + 48 + 16;
/// Datagram bytes around the Noise message: header, type, sender index.
const FRAME_OVERHEAD: usize = Header::LEN + 1 + 4;
const MAX_NOISE_LEN: usize = MAX_DATAGRAM_LEN - FRAME_OVERHEAD;

// Message 1 tags.
const T1_TIMESTAMP: u8 = 1;
const T1_VERSIONS: u8 = 2;
const T1_AGENT_VERSION: u8 = 3;
const T1_ROLE: u8 = 4;
const T1_LINK_EPOCH: u8 = 5;
const T1_CAPABILITIES: u8 = 6;
const T1_POP_ID: u8 = 16;
const T1_BOOT_ID: u8 = 17;
/// Padding TLV tag (both messages); its value is ignored.
pub const TAG_PADDING: u8 = 255;

// Message 2 tags.
const T2_RESULT: u8 = 1;
const T2_SESSION_ID: u8 = 2;
const T2_MAC_KEY: u8 = 3;
const T2_VERSION: u8 = 4;
const T2_KEEPALIVE: u8 = 5;
const T2_REFLEXIVE: u8 = 6;
const T2_CONFIG_VERSION: u8 = 7;
const T2_MTU_DEFAULT: u8 = 8;
const T2_POP_VERSIONS: u8 = 9;
const T2_BOOT_ID: u8 = 17;
const T2_DATA_SESSION: u8 = 18;
const T2_CONTROL_SESSION: u8 = 19;

/// A TAI64N timestamp (12 bytes: TAI64 label, nanoseconds), as in
/// WireGuard. Used only for ordering: message 1 is accepted only if its
/// timestamp is strictly greater than the last one accepted from that key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tai64N([u8; 12]);

impl Tai64N {
    /// TAI64 label of the Unix epoch (2^62 + 10, as WireGuard uses).
    const EPOCH_LABEL: u64 = 0x4000_0000_0000_000a;

    /// From Unix seconds and nanoseconds.
    pub fn from_unix(secs: u64, nanos: u32) -> Self {
        let mut b = [0u8; 12];
        b[..8].copy_from_slice(&Self::EPOCH_LABEL.wrapping_add(secs).to_be_bytes());
        b[8..].copy_from_slice(&nanos.min(999_999_999).to_be_bytes());
        Self(b)
    }

    /// From a wall-clock time (the caller reads the clock).
    pub fn from_system_time(t: SystemTime) -> Self {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self::from_unix(d.as_secs(), d.subsec_nanos())
    }

    /// The 12 wire bytes.
    pub const fn to_bytes(self) -> [u8; 12] {
        self.0
    }

    /// From the 12 wire bytes.
    pub const fn from_bytes(b: [u8; 12]) -> Self {
        Self(b)
    }
}

/// Why a handshake step failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeError {
    /// The datagram is not a well-formed control packet.
    Packet(ControlPacketError),
    /// A control packet, but not the handshake message expected here.
    UnexpectedMessage,
    /// `HandshakeInit` shorter than [`HANDSHAKE_INIT_MIN_LEN`].
    TooShort,
    /// The response's `sender_index` does not match ours.
    SenderIndexMismatch,
    /// Noise processing failed: wrong key, wrong prologue, tampering, or a
    /// message for a different handshake. Drop silently.
    Noise,
    /// The decrypted payload is malformed.
    Payload(DecodeError),
    /// The random source failed.
    Random,
    /// The caller passed an invalid value.
    InvalidArgument(&'static str),
    /// Message 2 would be larger than message 1; nothing may be sent.
    ReplyTooLarge,
    /// This state machine already finished.
    Finished,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(e) => write!(f, "handshake packet: {e}"),
            Self::UnexpectedMessage => f.write_str("unexpected handshake message"),
            Self::TooShort => f.write_str("handshake initiation too short"),
            Self::SenderIndexMismatch => f.write_str("sender index mismatch"),
            Self::Noise => f.write_str("noise handshake failed"),
            Self::Payload(e) => write!(f, "handshake payload: {e}"),
            Self::Random => f.write_str("random source failed"),
            Self::InvalidArgument(w) => write!(f, "invalid argument: {w}"),
            Self::ReplyTooLarge => f.write_str("handshake reply larger than request"),
            Self::Finished => f.write_str("handshake already finished"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<RandomError> for HandshakeError {
    fn from(_: RandomError) -> Self {
        Self::Random
    }
}

impl From<DecodeError> for HandshakeError {
    fn from(e: DecodeError) -> Self {
        Self::Payload(e)
    }
}

/// A session id and MAC key, chosen by the responder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionGrant {
    /// Session id: random, non-zero, unique among the PoP's live sessions.
    pub id: u64,
    /// SipHash key for the per-packet MAC. Agent links use it in both
    /// directions; a mesh session uses [`MacKey::directions`] instead.
    pub key: MacKey,
}

impl SessionGrant {
    /// Draws a random non-zero session id for which `is_taken` is false, and
    /// a random key. Gives up (`InvalidArgument`) after 64 collisions.
    pub fn generate(
        rng: &mut dyn SecureRandom,
        mut is_taken: impl FnMut(u64) -> bool,
    ) -> Result<Self, HandshakeError> {
        for _ in 0..64 {
            let id = u64::from_be_bytes(crate::rand::array(rng)?);
            if id != 0 && !is_taken(id) {
                let key = Zeroizing::new(crate::rand::array::<MAC_KEY_LEN>(rng)?);
                return Ok(Self {
                    id,
                    key: MacKey::from_bytes(*key),
                });
            }
        }
        Err(HandshakeError::InvalidArgument(
            "session id space exhausted",
        ))
    }

    fn put(&self, w: &mut Vec<u8>, tag: u8) {
        let mut v = Zeroizing::new([0u8; 24]);
        v[..8].copy_from_slice(&self.id.to_be_bytes());
        v[8..].copy_from_slice(self.key.as_bytes());
        put_tlv(w, tag, &v[..]);
    }

    fn parse(v: &[u8]) -> Result<Self, DecodeError> {
        let b = Zeroizing::new(tlv::fixed::<24>(v)?);
        let mut id = [0u8; 8];
        id.copy_from_slice(&b[..8]);
        let mut key = [0u8; MAC_KEY_LEN];
        key.copy_from_slice(&b[8..]);
        let id = u64::from_be_bytes(id);
        if id == 0 {
            return Err(DecodeError::Invalid("session id zero"));
        }
        Ok(Self {
            id,
            key: MacKey::from_bytes(key),
        })
    }
}

/// Message 1 payload of an agent handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentHello {
    /// Replay protection for message 1; must increase per agent key.
    pub timestamp: Tai64N,
    /// Envelope versions the agent supports.
    pub versions: VersionSet,
    /// Agent software version, for logs.
    pub agent_version: String,
    /// The role the agent intends for this link.
    pub role: LinkRole,
    /// The agent's link epoch.
    pub link_epoch: u64,
    /// Optional-feature bits; none defined yet.
    pub capabilities: u32,
}

/// Message 1 payload of a PoP-to-PoP handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshHello {
    /// Replay protection for message 1.
    pub timestamp: Tai64N,
    /// Envelope versions supported.
    pub versions: VersionSet,
    /// The initiator's PoP id (must match the prologue).
    pub pop_id: u16,
    /// The initiator daemon's boot id.
    pub boot_id: u64,
}

/// Message 2 payload when the PoP accepts an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentWelcome {
    /// The new session.
    pub session: SessionGrant,
    /// Envelope version for the session (one the agent offered).
    pub version: u8,
    /// Keepalive timing.
    pub keepalive: KeepaliveTiming,
    /// The agent's address as the PoP sees it.
    pub reflexive: Option<SocketAddrV4>,
    /// The PoP's config version for this agent's tunnels.
    pub config_version: u64,
    /// Inner MTU until probing finishes.
    pub mtu_default: u16,
}

impl AgentWelcome {
    /// A welcome with default timing and MTU.
    pub fn new(session: SessionGrant, version: u8) -> Self {
        Self {
            session,
            version,
            keepalive: KeepaliveTiming::DEFAULT,
            reflexive: None,
            config_version: 0,
            mtu_default: DEFAULT_INNER_MTU,
        }
    }
}

/// Message 2 payload when a PoP accepts a mesh peer: two sessions, one
/// sent on only by XDP (data) and one only by the daemons (control).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshWelcome {
    /// Envelope version for both sessions.
    pub version: u8,
    /// The responder daemon's boot id.
    pub boot_id: u64,
    /// Data session.
    pub data: SessionGrant,
    /// Control session.
    pub control: SessionGrant,
}

/// An authenticated refusal in message 2. The initiator knows it came from
/// the real responder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The initiator's static key is not in this PoP's config (`unknown_agent`).
    /// Often a key this PoP has not synced yet: try another PoP, retry later.
    /// For mesh handshakes: not an active or draining PoP in the list.
    UnknownAgent,
    /// The agent's account or tunnels are suspended.
    Suspended,
    /// No envelope version in common; `pop_versions` is what the PoP
    /// supports. An old agent shows "update required".
    UnsupportedVersion {
        /// Versions the PoP supports.
        pop_versions: VersionSet,
    },
    /// The PoP is draining and takes no new links.
    Draining,
    /// A refusal code this version does not know.
    Other(u8),
}

impl Refusal {
    fn code(self) -> u8 {
        match self {
            Self::UnknownAgent => 1,
            Self::Suspended => 2,
            Self::UnsupportedVersion { .. } => 3,
            Self::Draining => 4,
            Self::Other(c) => c,
        }
    }
}

/// What the initiator learns from message 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<W> {
    /// Accepted, with the session parameters.
    Accepted(W),
    /// Refused, authenticated.
    Refused(Refusal),
}

/// Result of an agent handshake.
pub type AgentOutcome = Outcome<AgentWelcome>;
/// Result of a mesh handshake.
pub type MeshOutcome = Outcome<MeshWelcome>;

/// Agent prologue for a PoP id.
pub fn agent_prologue(pop_id: u16) -> Vec<u8> {
    let mut p = AGENT_PROLOGUE.to_vec();
    p.extend_from_slice(&pop_id.to_be_bytes());
    p
}

/// Mesh prologue for an initiator and responder PoP id.
pub fn mesh_prologue(initiator: u16, responder: u16) -> Vec<u8> {
    let mut p = MESH_PROLOGUE.to_vec();
    p.extend_from_slice(&initiator.to_be_bytes());
    p.extend_from_slice(&responder.to_be_bytes());
    p
}

/// The version a PoP should pick for an agent: the highest in common with
/// what this crate supports.
pub fn negotiate_version(offered: VersionSet) -> Option<u8> {
    offered.highest_common(VersionSet::SUPPORTED)
}

// ---------------------------------------------------------------------------
// snow plumbing: a resolver whose RNG hands out 32 bytes injected by us.

pub(crate) type Slot = Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>;

struct SlotRandom(Slot);

impl Random for SlotRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        let mut guard = self.0.lock().map_err(|_| snow::Error::Rng)?;
        let bytes = guard.take().ok_or(snow::Error::Rng)?;
        if dest.len() != bytes.len() {
            return Err(snow::Error::Rng);
        }
        dest.copy_from_slice(&bytes[..]);
        Ok(())
    }
}

pub(crate) struct SlotResolver(pub(crate) Slot);

impl CryptoResolver for SlotResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(SlotRandom(self.0.clone())))
    }
    fn resolve_dh(&self, c: &snow::params::DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(c)
    }
    fn resolve_hash(&self, c: &snow::params::HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(c)
    }
    fn resolve_cipher(&self, c: &snow::params::CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(c)
    }
}

pub(crate) fn fill_slot(slot: &Slot, rng: &mut dyn SecureRandom) -> Result<(), HandshakeError> {
    let bytes = Zeroizing::new(crate::rand::array::<32>(rng)?);
    let mut guard = slot.lock().map_err(|_| HandshakeError::Random)?;
    *guard = Some(bytes);
    Ok(())
}

fn build(
    initiator: bool,
    local: &StaticSecret,
    remote: Option<&PublicKey>,
    prologue: &[u8],
) -> Result<(HandshakeState, Slot), HandshakeError> {
    let params: NoiseParams = NOISE_PATTERN.parse().map_err(|_| HandshakeError::Noise)?;
    let slot: Slot = Arc::new(Mutex::new(None));
    let mut b = snow::Builder::with_resolver(params, Box::new(SlotResolver(slot.clone())))
        .local_private_key(local.expose_secret())
        .map_err(|_| HandshakeError::Noise)?
        .prologue(prologue)
        .map_err(|_| HandshakeError::Noise)?;
    if let Some(r) = remote {
        b = b
            .remote_public_key(r.as_bytes())
            .map_err(|_| HandshakeError::Noise)?;
    }
    let hs = if initiator {
        b.build_initiator()
    } else {
        b.build_responder()
    }
    .map_err(|_| HandshakeError::Noise)?;
    Ok((hs, slot))
}

fn put_tlv(w: &mut Vec<u8>, tag: u8, v: &[u8]) {
    // Values here are all far below u16::MAX; strings are capped by callers.
    let len = u16::try_from(v.len()).unwrap_or(u16::MAX);
    w.push(tag);
    w.extend_from_slice(&len.to_be_bytes());
    w.extend_from_slice(v.get(..len as usize).unwrap_or(v));
}

fn frame(ty: MessageType, sender_index: u32, noise: &[u8]) -> Result<Vec<u8>, HandshakeError> {
    let f = HandshakeFrame {
        sender_index,
        noise,
    };
    let msg = match ty {
        MessageType::HandshakeInit => ControlMessage::HandshakeInit(f),
        _ => ControlMessage::HandshakeResp(f),
    };
    let mut out = vec![0u8; Header::LEN + msg.encoded_len()];
    let n = control::encode_unauthenticated(&msg, &mut out)
        .map_err(|_| HandshakeError::InvalidArgument("handshake message too long"))?;
    out.truncate(n);
    Ok(out)
}

fn unframe(udp: &[u8], want: MessageType) -> Result<HandshakeFrame<'_>, HandshakeError> {
    let pkt = control::decode_packet(udp).map_err(HandshakeError::Packet)?;
    match (want, pkt.message) {
        (MessageType::HandshakeInit, ControlMessage::HandshakeInit(f))
        | (MessageType::HandshakeResp, ControlMessage::HandshakeResp(f)) => Ok(f),
        _ => Err(HandshakeError::UnexpectedMessage),
    }
}

/// Writes message 1 with `payload` padded so the datagram reaches the
/// minimum length.
fn write_msg1(
    hs: &mut HandshakeState,
    mut payload: Vec<u8>,
    sender_index: u32,
) -> Result<Vec<u8>, HandshakeError> {
    let min_payload = HANDSHAKE_INIT_MIN_LEN - FRAME_OVERHEAD - MSG1_OVERHEAD;
    if payload.len() < min_payload {
        let pad = (min_payload - payload.len()).saturating_sub(tlv::TLV_OVERHEAD);
        put_tlv(&mut payload, TAG_PADDING, &vec![0u8; pad]);
    }
    let payload = Zeroizing::new(payload);
    let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_LEN]);
    let n = hs
        .write_message(&payload, &mut buf)
        .map_err(|_| HandshakeError::InvalidArgument("handshake payload too long"))?;
    frame(MessageType::HandshakeInit, sender_index, &buf[..n])
}

fn read_msg(hs: &mut HandshakeState, noise: &[u8]) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
    let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_LEN]);
    let n = hs
        .read_message(noise, &mut buf)
        .map_err(|_| HandshakeError::Noise)?;
    buf.truncate(n);
    Ok(buf)
}

fn remote_static(hs: &HandshakeState) -> Result<PublicKey, HandshakeError> {
    let rs = hs.get_remote_static().ok_or(HandshakeError::Noise)?;
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(rs.get(..KEY_LEN).ok_or(HandshakeError::Noise)?);
    Ok(PublicKey::from_bytes(k))
}

// ---------------------------------------------------------------------------
// Payload codecs.

#[derive(Default)]
struct Fields<'a> {
    seen: tlv::SeenTags,
    found: Vec<(u8, &'a [u8])>,
}

impl<'a> Fields<'a> {
    fn parse(payload: &'a [u8]) -> Result<Self, DecodeError> {
        let mut f = Self::default();
        for item in tlv::TlvIter::new(payload) {
            let (tag, v) = item?;
            if tag == TAG_PADDING {
                continue;
            }
            f.seen.see(tag)?;
            f.found.push((tag, v));
        }
        Ok(f)
    }

    fn get(&self, tag: u8) -> Option<&'a [u8]> {
        self.found.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
    }

    fn need(&self, tag: u8) -> Result<&'a [u8], DecodeError> {
        self.get(tag).ok_or(DecodeError::MissingField(tag))
    }
}

/// Longest `agent_version` string sent; longer ones are truncated at a
/// character boundary.
pub const MAX_AGENT_VERSION_LEN: usize = 64;

impl AgentHello {
    fn encode(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(160);
        put_tlv(&mut w, T1_TIMESTAMP, &self.timestamp.to_bytes());
        put_tlv(&mut w, T1_VERSIONS, &self.versions.bits().to_be_bytes());
        let mut v = self.agent_version.as_str();
        while v.len() > MAX_AGENT_VERSION_LEN {
            let mut cut = MAX_AGENT_VERSION_LEN;
            while !v.is_char_boundary(cut) {
                cut -= 1;
            }
            v = &v[..cut];
        }
        put_tlv(&mut w, T1_AGENT_VERSION, v.as_bytes());
        put_tlv(&mut w, T1_ROLE, &[self.role as u8]);
        put_tlv(&mut w, T1_LINK_EPOCH, &self.link_epoch.to_be_bytes());
        put_tlv(&mut w, T1_CAPABILITIES, &self.capabilities.to_be_bytes());
        w
    }

    fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        let f = Fields::parse(payload)?;
        Ok(Self {
            timestamp: Tai64N(tlv::fixed(f.need(T1_TIMESTAMP)?)?),
            versions: VersionSet::from_bits(tlv::u32_of(f.need(T1_VERSIONS)?)?),
            agent_version: f
                .get(T1_AGENT_VERSION)
                .map(tlv::str_of)
                .transpose()?
                .unwrap_or_default()
                .to_owned(),
            role: LinkRole::from_u8(tlv::u8_of(f.need(T1_ROLE)?)?)
                .ok_or(DecodeError::Invalid("role"))?,
            link_epoch: f
                .get(T1_LINK_EPOCH)
                .map(tlv::u64_of)
                .transpose()?
                .unwrap_or(0),
            capabilities: f
                .get(T1_CAPABILITIES)
                .map(tlv::u32_of)
                .transpose()?
                .unwrap_or(0),
        })
    }
}

impl MeshHello {
    fn encode(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(64);
        put_tlv(&mut w, T1_TIMESTAMP, &self.timestamp.to_bytes());
        put_tlv(&mut w, T1_VERSIONS, &self.versions.bits().to_be_bytes());
        put_tlv(&mut w, T1_POP_ID, &self.pop_id.to_be_bytes());
        put_tlv(&mut w, T1_BOOT_ID, &self.boot_id.to_be_bytes());
        w
    }

    fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        let f = Fields::parse(payload)?;
        Ok(Self {
            timestamp: Tai64N(tlv::fixed(f.need(T1_TIMESTAMP)?)?),
            versions: VersionSet::from_bits(tlv::u32_of(f.need(T1_VERSIONS)?)?),
            pop_id: tlv::u16_of(f.need(T1_POP_ID)?)?,
            boot_id: tlv::u64_of(f.need(T1_BOOT_ID)?)?,
        })
    }
}

fn encode_refusal(r: Refusal) -> Vec<u8> {
    let mut w = Vec::with_capacity(16);
    put_tlv(&mut w, T2_RESULT, &[r.code()]);
    if let Refusal::UnsupportedVersion { pop_versions } = r {
        put_tlv(&mut w, T2_POP_VERSIONS, &pop_versions.bits().to_be_bytes());
    }
    w
}

/// Splits message 2 into `Ok(fields)` or a refusal.
fn decode_result(payload: &[u8]) -> Result<Result<Fields<'_>, Refusal>, DecodeError> {
    let f = Fields::parse(payload)?;
    let code = tlv::u8_of(f.need(T2_RESULT)?)?;
    Ok(match code {
        0 => Ok(f),
        1 => Err(Refusal::UnknownAgent),
        2 => Err(Refusal::Suspended),
        3 => Err(Refusal::UnsupportedVersion {
            pop_versions: f
                .get(T2_POP_VERSIONS)
                .map(tlv::u32_of)
                .transpose()?
                .map(VersionSet::from_bits)
                .unwrap_or(VersionSet::EMPTY),
        }),
        4 => Err(Refusal::Draining),
        c => Err(Refusal::Other(c)),
    })
}

impl AgentWelcome {
    fn validate(&self) -> Result<(), HandshakeError> {
        if self.session.id == 0 {
            return Err(HandshakeError::InvalidArgument("session id zero"));
        }
        if !(MIN_INNER_MTU..=MAX_INNER_MTU).contains(&self.mtu_default) {
            return Err(HandshakeError::InvalidArgument("mtu_default out of range"));
        }
        if !self.keepalive.is_sane() {
            return Err(HandshakeError::InvalidArgument("keepalive timing"));
        }
        Ok(())
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Zeroizing::new(Vec::with_capacity(128));
        put_tlv(&mut w, T2_RESULT, &[0]);
        put_tlv(&mut w, T2_SESSION_ID, &self.session.id.to_be_bytes());
        put_tlv(&mut w, T2_MAC_KEY, self.session.key.as_bytes());
        put_tlv(&mut w, T2_VERSION, &[self.version]);
        let k = &self.keepalive;
        let mut ka = Vec::with_capacity(20);
        for v in [
            k.active_interval_ms,
            k.active_dead_after_ms,
            k.standby_interval_ms,
            k.standby_dead_after_ms,
            k.session_timeout_ms,
        ] {
            ka.extend_from_slice(&v.to_be_bytes());
        }
        put_tlv(&mut w, T2_KEEPALIVE, &ka);
        if let Some(r) = self.reflexive {
            let mut v = Vec::with_capacity(6);
            v.extend_from_slice(&u32::from(*r.ip()).to_be_bytes());
            v.extend_from_slice(&r.port().to_be_bytes());
            put_tlv(&mut w, T2_REFLEXIVE, &v);
        }
        put_tlv(
            &mut w,
            T2_CONFIG_VERSION,
            &self.config_version.to_be_bytes(),
        );
        put_tlv(&mut w, T2_MTU_DEFAULT, &self.mtu_default.to_be_bytes());
        w
    }

    fn decode(f: &Fields<'_>) -> Result<Self, DecodeError> {
        let id = tlv::u64_of(f.need(T2_SESSION_ID)?)?;
        if id == 0 {
            return Err(DecodeError::Invalid("session id zero"));
        }
        let key = Zeroizing::new(tlv::fixed::<MAC_KEY_LEN>(f.need(T2_MAC_KEY)?)?);
        let keepalive = match f.get(T2_KEEPALIVE) {
            None => KeepaliveTiming::DEFAULT,
            Some(v) => {
                let mut r = Reader::new(v);
                let k = KeepaliveTiming {
                    active_interval_ms: r.u32()?,
                    active_dead_after_ms: r.u32()?,
                    standby_interval_ms: r.u32()?,
                    standby_dead_after_ms: r.u32()?,
                    session_timeout_ms: r.u32()?,
                };
                if !k.is_sane() {
                    return Err(DecodeError::Invalid("keepalive timing"));
                }
                k
            }
        };
        let reflexive = match f.get(T2_REFLEXIVE) {
            None => None,
            Some(v) => {
                let mut r = Reader::new(v);
                Some(SocketAddrV4::new(Ipv4Addr::from(r.u32()?), r.u16()?))
            }
        };
        let mtu_default = f
            .get(T2_MTU_DEFAULT)
            .map(tlv::u16_of)
            .transpose()?
            .unwrap_or(DEFAULT_INNER_MTU);
        if !(MIN_INNER_MTU..=MAX_INNER_MTU).contains(&mtu_default) {
            return Err(DecodeError::Invalid("mtu_default"));
        }
        Ok(Self {
            session: SessionGrant {
                id,
                key: MacKey::from_bytes(*key),
            },
            version: tlv::u8_of(f.need(T2_VERSION)?)?,
            keepalive,
            reflexive,
            config_version: f
                .get(T2_CONFIG_VERSION)
                .map(tlv::u64_of)
                .transpose()?
                .unwrap_or(0),
            mtu_default,
        })
    }
}

impl MeshWelcome {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Zeroizing::new(Vec::with_capacity(96));
        put_tlv(&mut w, T2_RESULT, &[0]);
        put_tlv(&mut w, T2_VERSION, &[self.version]);
        put_tlv(&mut w, T2_BOOT_ID, &self.boot_id.to_be_bytes());
        self.data.put(&mut w, T2_DATA_SESSION);
        self.control.put(&mut w, T2_CONTROL_SESSION);
        w
    }

    fn decode(f: &Fields<'_>) -> Result<Self, DecodeError> {
        let data = SessionGrant::parse(f.need(T2_DATA_SESSION)?)?;
        let control = SessionGrant::parse(f.need(T2_CONTROL_SESSION)?)?;
        if data.id == control.id {
            return Err(DecodeError::Invalid("data and control session ids equal"));
        }
        Ok(Self {
            version: tlv::u8_of(f.need(T2_VERSION)?)?,
            boot_id: tlv::u64_of(f.need(T2_BOOT_ID)?)?,
            data,
            control,
        })
    }
}

// ---------------------------------------------------------------------------
// Initiators.

struct InitiatorCore {
    hs: Option<HandshakeState>,
    sender_index: u32,
}

impl InitiatorCore {
    fn start(
        local: &StaticSecret,
        remote: &PublicKey,
        prologue: &[u8],
        payload: Vec<u8>,
        rng: &mut dyn SecureRandom,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let (mut hs, slot) = build(true, local, Some(remote), prologue)?;
        fill_slot(&slot, rng)?;
        let sender_index = u32::from_be_bytes(crate::rand::array(rng)?);
        let bytes = write_msg1(&mut hs, payload, sender_index)?;
        Ok((
            Self {
                hs: Some(hs),
                sender_index,
            },
            bytes,
        ))
    }

    /// Reads message 2. Only a response that authenticates ends the
    /// handshake: anything else (wrong framing or index, or a Noise
    /// failure, which is what a forged or corrupted response gives) leaves
    /// the state untouched, so an off-path attacker who sees message 1 and
    /// guesses the index cannot abort a pending handshake. The caller keeps
    /// waiting until its own timeout. (The Noise library restores its state
    /// when decryption fails, so a later genuine response still works.)
    fn read(&mut self, udp: &[u8]) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        let f = unframe(udp, MessageType::HandshakeResp)?;
        if f.sender_index != self.sender_index {
            return Err(HandshakeError::SenderIndexMismatch);
        }
        let hs = self.hs.as_mut().ok_or(HandshakeError::Finished)?;
        let payload = read_msg(hs, f.noise)?;
        // Authenticated: this handshake is over whatever the payload says.
        self.hs = None;
        Ok(payload)
    }
}

/// Agent side of an agent handshake.
pub struct AgentInitiator {
    core: InitiatorCore,
}

impl fmt::Debug for AgentInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentInitiator")
            .field("sender_index", &self.core.sender_index)
            .field("finished", &self.core.hs.is_none())
            .finish()
    }
}

impl AgentInitiator {
    /// Builds message 1 to the PoP `pop_id` whose static key is `pop_key`.
    /// Returns the state machine and the datagram (UDP payload) to send.
    pub fn start(
        identity: &StaticSecret,
        pop_key: &PublicKey,
        pop_id: u16,
        hello: &AgentHello,
        rng: &mut dyn SecureRandom,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        if hello.versions.is_empty() {
            return Err(HandshakeError::InvalidArgument("no versions offered"));
        }
        let (core, bytes) = InitiatorCore::start(
            identity,
            pop_key,
            &agent_prologue(pop_id),
            hello.encode(),
            rng,
        )?;
        Ok((Self { core }, bytes))
    }

    /// The random index carried in message 1.
    pub fn sender_index(&self) -> u32 {
        self.core.sender_index
    }

    /// Processes message 2. On `Accepted`, start sending under the new
    /// session at once (the first packet confirms it at the PoP); keep
    /// accepting packets on the previous session for its grace period.
    pub fn read_response(&mut self, udp_payload: &[u8]) -> Result<AgentOutcome, HandshakeError> {
        let payload = self.core.read(udp_payload)?;
        Ok(match decode_result(&payload)? {
            Ok(f) => Outcome::Accepted(AgentWelcome::decode(&f)?),
            Err(r) => Outcome::Refused(r),
        })
    }
}

/// Initiating side of a PoP-to-PoP handshake (the PoP with the lower id).
pub struct MeshInitiator {
    core: InitiatorCore,
}

impl fmt::Debug for MeshInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshInitiator")
            .field("sender_index", &self.core.sender_index)
            .finish()
    }
}

impl MeshInitiator {
    /// Builds message 1 to `peer_id`. `hello.pop_id` must be our id, which
    /// must be lower than `peer_id` (the lower id initiates).
    pub fn start(
        local: &StaticSecret,
        peer_key: &PublicKey,
        peer_id: u16,
        hello: &MeshHello,
        rng: &mut dyn SecureRandom,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        if hello.pop_id == 0 || hello.pop_id >= peer_id {
            return Err(HandshakeError::InvalidArgument(
                "the PoP with the lower id initiates",
            ));
        }
        let prologue = mesh_prologue(hello.pop_id, peer_id);
        let (core, bytes) = InitiatorCore::start(local, peer_key, &prologue, hello.encode(), rng)?;
        Ok((Self { core }, bytes))
    }

    /// The random index carried in message 1.
    pub fn sender_index(&self) -> u32 {
        self.core.sender_index
    }

    /// Processes message 2.
    pub fn read_response(&mut self, udp_payload: &[u8]) -> Result<MeshOutcome, HandshakeError> {
        let payload = self.core.read(udp_payload)?;
        Ok(match decode_result(&payload)? {
            Ok(f) => Outcome::Accepted(MeshWelcome::decode(&f)?),
            Err(r) => Outcome::Refused(r),
        })
    }
}

// ---------------------------------------------------------------------------
// Responders.

struct ResponderCore {
    hs: HandshakeState,
    slot: Slot,
    sender_index: u32,
    request_len: usize,
    remote: PublicKey,
}

impl ResponderCore {
    fn read(
        local: &StaticSecret,
        prologue: &[u8],
        udp: &[u8],
    ) -> Result<(Self, Zeroizing<Vec<u8>>), HandshakeError> {
        if udp.len() < HANDSHAKE_INIT_MIN_LEN {
            // Cheap check before any public-key work.
            return Err(HandshakeError::TooShort);
        }
        let f = unframe(udp, MessageType::HandshakeInit)?;
        let (mut hs, slot) = build(false, local, None, prologue)?;
        let payload = read_msg(&mut hs, f.noise)?;
        let remote = remote_static(&hs)?;
        Ok((
            Self {
                hs,
                slot,
                sender_index: f.sender_index,
                request_len: udp.len(),
                remote,
            },
            payload,
        ))
    }

    fn reply(
        mut self,
        payload: &[u8],
        rng: &mut dyn SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        fill_slot(&self.slot, rng)?;
        let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_LEN]);
        let n = self
            .hs
            .write_message(payload, &mut buf)
            .map_err(|_| HandshakeError::Noise)?;
        let out = frame(MessageType::HandshakeResp, self.sender_index, &buf[..n])?;
        if !control::reply_fits(self.request_len, out.len()) {
            return Err(HandshakeError::ReplyTooLarge);
        }
        Ok(out)
    }
}

/// Reads an agent's message 1 on the PoP whose id is `pop_id`.
///
/// Fails (drop silently) on anything that is not a valid message 1 for this
/// PoP. On success the agent's static key and hello are available; the
/// daemon then looks the key up, checks the timestamp with a
/// [`TimestampGuard`], and calls [`IncomingAgent::accept`] or
/// [`IncomingAgent::refuse`].
pub fn read_agent_init(
    pop_secret: &StaticSecret,
    pop_id: u16,
    udp_payload: &[u8],
) -> Result<IncomingAgent, HandshakeError> {
    let (core, payload) = ResponderCore::read(pop_secret, &agent_prologue(pop_id), udp_payload)?;
    let hello = AgentHello::decode(&payload)?;
    Ok(IncomingAgent { core, hello })
}

/// A decrypted agent message 1 waiting for the daemon's decision.
pub struct IncomingAgent {
    core: ResponderCore,
    hello: AgentHello,
}

impl fmt::Debug for IncomingAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingAgent")
            .field("agent_key", &self.core.remote)
            .field("hello", &self.hello)
            .field("sender_index", &self.core.sender_index)
            .finish()
    }
}

impl IncomingAgent {
    /// The agent's static public key (look it up in config).
    pub fn agent_key(&self) -> PublicKey {
        self.core.remote
    }

    /// The decrypted message 1 payload.
    pub fn hello(&self) -> &AgentHello {
        &self.hello
    }

    /// The initiator's index, echoed in message 2.
    pub fn sender_index(&self) -> u32 {
        self.core.sender_index
    }

    /// Builds message 2 accepting the agent. Install the session as pending
    /// before sending.
    pub fn accept(
        self,
        welcome: &AgentWelcome,
        rng: &mut dyn SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        welcome.validate()?;
        if !self.hello.versions.contains(welcome.version) {
            return Err(HandshakeError::InvalidArgument(
                "version not offered by agent",
            ));
        }
        self.core.reply(&welcome.encode(), rng)
    }

    /// Builds an authenticated refusal.
    pub fn refuse(
        self,
        refusal: Refusal,
        rng: &mut dyn SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        self.core.reply(&encode_refusal(refusal), rng)
    }
}

/// Reads a mesh message 1 from the PoP `initiator_id` (identified by its
/// listed source address) on the PoP `local_id`.
pub fn read_mesh_init(
    local_secret: &StaticSecret,
    local_id: u16,
    initiator_id: u16,
    udp_payload: &[u8],
) -> Result<IncomingMesh, HandshakeError> {
    if initiator_id == 0 || initiator_id >= local_id {
        return Err(HandshakeError::InvalidArgument(
            "the PoP with the lower id initiates",
        ));
    }
    let prologue = mesh_prologue(initiator_id, local_id);
    let (core, payload) = ResponderCore::read(local_secret, &prologue, udp_payload)?;
    let hello = MeshHello::decode(&payload)?;
    if hello.pop_id != initiator_id {
        return Err(HandshakeError::Payload(DecodeError::Invalid("pop_id")));
    }
    Ok(IncomingMesh { core, hello })
}

/// A decrypted mesh message 1 waiting for the daemon's decision.
pub struct IncomingMesh {
    core: ResponderCore,
    hello: MeshHello,
}

impl fmt::Debug for IncomingMesh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingMesh")
            .field("peer_key", &self.core.remote)
            .field("hello", &self.hello)
            .finish()
    }
}

impl IncomingMesh {
    /// The peer's static key; must belong to `hello().pop_id` in the PoP
    /// list, with state active or draining.
    pub fn peer_key(&self) -> PublicKey {
        self.core.remote
    }

    /// The decrypted message 1 payload.
    pub fn hello(&self) -> &MeshHello {
        &self.hello
    }

    /// Builds message 2 with the two sessions.
    pub fn accept(
        self,
        welcome: &MeshWelcome,
        rng: &mut dyn SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        if welcome.data.id == 0 || welcome.control.id == 0 || welcome.data.id == welcome.control.id
        {
            return Err(HandshakeError::InvalidArgument("mesh session ids"));
        }
        if !self.hello.versions.contains(welcome.version) {
            return Err(HandshakeError::InvalidArgument(
                "version not offered by peer",
            ));
        }
        self.core.reply(&welcome.encode(), rng)
    }

    /// Builds an authenticated refusal.
    pub fn refuse(
        self,
        refusal: Refusal,
        rng: &mut dyn SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        self.core.reply(&encode_refusal(refusal), rng)
    }
}

/// Message 1 was not newer than the last one accepted from this key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayedInit;

impl fmt::Display for ReplayedInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("replayed handshake initiation")
    }
}

impl std::error::Error for ReplayedInit {}

/// Why [`TimestampGuard::check_and_record`] refused a message 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    /// Not newer than the last one accepted from this key: a replay.
    Replayed(ReplayedInit),
    /// The key is new and the table is at its limit. Nothing was recorded;
    /// drop the message (the limit is a safety net: callers record only
    /// configured keys and [`TimestampGuard::retain`] the configured set).
    Full,
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Replayed(r) => r.fmt(f),
            Self::Full => f.write_str("handshake timestamp table full"),
        }
    }
}

impl std::error::Error for GuardError {}

/// The PoP's memory of the last accepted message-1 timestamp per static
/// key (step 4). In memory only; empty after a restart, which is
/// why new sessions wait for confirmation before taking over.
///
/// Record keys only for configured agents (and listed PoPs), and call
/// [`TimestampGuard::retain`] with the configured set when config changes,
/// so random unknown keys cannot grow the table. [`TimestampGuard::with_limit`]
/// bounds it regardless.
#[derive(Clone, Debug)]
pub struct TimestampGuard {
    last: HashMap<PublicKey, Tai64N>,
    limit: usize,
}

impl Default for TimestampGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl TimestampGuard {
    /// An empty table without a size limit.
    pub fn new() -> Self {
        Self::with_limit(usize::MAX)
    }

    /// An empty table holding at most `limit` keys.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            last: HashMap::new(),
            limit,
        }
    }

    /// Accepts `ts` for `key` if it is strictly newer than the last one, and
    /// records it. A new key is refused with [`GuardError::Full`] when the
    /// table is at its limit.
    pub fn check_and_record(&mut self, key: &PublicKey, ts: Tai64N) -> Result<(), GuardError> {
        let full = self.last.len() >= self.limit;
        match self.last.get_mut(key) {
            Some(prev) if ts <= *prev => Err(GuardError::Replayed(ReplayedInit)),
            Some(prev) => {
                *prev = ts;
                Ok(())
            }
            None if full => Err(GuardError::Full),
            None => {
                self.last.insert(*key, ts);
                Ok(())
            }
        }
    }

    /// Forgets a key (for example when it is removed from config).
    pub fn forget(&mut self, key: &PublicKey) {
        self.last.remove(key);
    }

    /// Keeps only the keys for which `keep` returns true (call with the
    /// configured set after a config change).
    pub fn retain(&mut self, mut keep: impl FnMut(&PublicKey) -> bool) {
        self.last.retain(|k, _| keep(k));
    }

    /// The keys tracked, in no particular order.
    pub fn keys(&self) -> impl Iterator<Item = &PublicKey> + '_ {
        self.last.keys()
    }

    /// The last accepted timestamp of `key`.
    pub fn last(&self, key: &PublicKey) -> Option<Tai64N> {
        self.last.get(key).copied()
    }

    /// The size limit.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Number of keys tracked.
    pub fn len(&self) -> usize {
        self.last.len()
    }

    /// Whether no keys are tracked.
    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}

#[allow(dead_code)]
fn _assert_send() {
    fn is_send<T: Send>() {}
    is_send::<AgentInitiator>();
    is_send::<IncomingAgent>();
    is_send::<MeshInitiator>();
    is_send::<IncomingMesh>();
}
