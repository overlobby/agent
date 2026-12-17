//! Control messages, carried in `Kind::Control` envelopes.
//!
//! A control payload is a one-byte message type followed by a body.
//! Integers are big-endian. Decoders are total and allocation-free; they
//! accept trailing bytes after the fields they know (so fields can be
//! appended later) and skip unknown TLV tags.
//!
//! | Type | Name | Direction | Auth | Body |
//! |---|---|---|---|---|
//! | `0x01` | `HandshakeInit` | agent to PoP | Noise | `sender_index` u32, Noise message 1 |
//! | `0x02` | `HandshakeResp` | PoP to agent | Noise | `sender_index` u32 (echoed), Noise message 2 |
//! | `0x03` | `Keepalive` | agent to PoP | MAC | [`Keepalive`] |
//! | `0x04` | `KeepaliveAck` | PoP to agent | MAC | [`KeepaliveAck`] |
//! | `0x05` | `SessionInfoRequest` | agent to PoP | MAC | `page` u16 |
//! | `0x06` | `SessionInfo` | PoP to agent | MAC | [`SessionInfo`] |
//! | `0x07` | `MtuProbe` | agent to PoP | MAC | `probe_id` u32, `size` u16, zero padding to `size` |
//! | `0x08` | `MtuProbeAck` | PoP to agent | MAC | `probe_id` u32, `size` u16 |
//! | `0x09` | `Close` | both | MAC | `reason` u8 |
//! | `0x0A` | `Ping` | agent to PoP | none | `nonce` u64, at least 3 bytes of padding |
//! | `0x0B` | `Pong` | PoP to agent | none | `nonce` u64, `pop_id` u16, `flags` u8 |
//! | `0x0C` | `Error` | PoP to agent | none | `code` u8, detail (permanent format) |
//! | `0x0D` | reserved | | | stateless cookie reply, if ever needed |
//! | `0x0E` | `StatusReport` | agent to PoP | MAC | [`StatusReport`] TLVs |
//! | `0x0F` | `PlayerReport` | PoP to agent | MAC | [`PlayerReport`]: per-player latency |
//! | `0x20`–`0x3F` | mesh | PoP to PoP | MAC | the PoPs' own, passed through as [`MeshFrame`]; parsed by [`mesh::MeshMessage`] |
//!
//! "Noise" and "none" messages travel with `session`, `seq` and `mac` zero;
//! "MAC" messages carry a session, a sequence number and a valid MAC.
//! Every unauthenticated reply is no larger than its request (see
//! [`reply_fits`]), so a PoP cannot amplify traffic toward a spoofed source.

mod list;
pub mod mesh;
pub mod quality;
mod session_info;
mod status;
pub mod tlv;

pub use list::{List, ListIter, Record};
pub use mesh::{GoodbyeReason, LinkRecord, MeshMessage, PlayerPass, PlayerRelay, PlayersHere, Probe, ProbeReply};
pub use quality::{
    MeshLeg, PlayerReport, PlayerSample, ReportParts, SampleMethod, MAX_REPORT_PARTS,
    MAX_SAMPLES_PER_REPORT, MAX_SAMPLES_PER_REPORT_PART, PLAYER_SAMPLE_LEN, REPORT_TRUNCATED,
    SAMPLE_JITTER_KNOWN, SAMPLE_MESH_KNOWN, SAMPLE_RELAYED, SAMPLE_RESENT_KNOWN, SAMPLE_STALE,
};
#[cfg(feature = "std")]
pub use session_info::{
    paginate_session_info, EndpointMatch, SessionInfoPage, TunnelList, TunnelListAssembler,
    MAX_SESSION_INFO_PAGES,
};
pub use session_info::{
    PlayerRecord, EndpointRecord, FixedText, PoolAddress, SessionInfo, SessionInfoRequest, DOMAIN_LEN,
    ENDPOINT_ALLOW_ONLY, ENDPOINT_EXTRA, ENDPOINT_HOSTNAME_ROUTED, ENDPOINT_MESH, ENDPOINT_PROXY_V2, ENDPOINT_RECORD_V1_LEN, ENDPOINT_WEB, LABEL_LEN,
    PROFILE_ID_LEN, SESSION_INFO_FORMAT,
};
pub use status::{
    ExtraPort, LastFailover, Reachability, StatusReport, TunnelHealth,
    TUNNEL_HEALTH_V1_LEN,
};

use crate::envelope::{Envelope, EnvelopeError, Header, Kind};
use crate::version::VersionSet;
use crate::wire::{ensure_len, Reader, Writer};
use crate::{seq::Seq, DecodeError, EncodeError, MAC_KEY_LEN, MAX_DATAGRAM_LEN, VERSION};
use core::fmt;
use core::net::{Ipv4Addr, SocketAddrV4};

/// Control message type byte.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// Noise message 1.
    HandshakeInit = 0x01,
    /// Noise message 2.
    HandshakeResp = 0x02,
    /// Agent keepalive.
    Keepalive = 0x03,
    /// PoP keepalive reply.
    KeepaliveAck = 0x04,
    /// Request for a tunnel list page.
    SessionInfoRequest = 0x05,
    /// Tunnel list page.
    SessionInfo = 0x06,
    /// Path MTU probe.
    MtuProbe = 0x07,
    /// Path MTU probe reply.
    MtuProbeAck = 0x08,
    /// Session close.
    Close = 0x09,
    /// Pre-session latency probe.
    Ping = 0x0a,
    /// Pre-session latency reply.
    Pong = 0x0b,
    /// Unauthenticated error; permanent format.
    Error = 0x0c,
    /// Agent status report.
    StatusReport = 0x0e,
    /// Per-player latency, PoP to agent.
    PlayerReport = 0x0f,
}

/// Reserved for a stateless cookie reply under handshake load.
pub const TYPE_RESERVED_COOKIE: u8 = 0x0d;
/// First type of the mesh control range.
pub const TYPE_MESH_FIRST: u8 = 0x20;
/// Last type of the mesh control range.
pub const TYPE_MESH_LAST: u8 = 0x3f;

/// How a control message is authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Auth {
    /// Not authenticated: session, seq and MAC zero; rate-limited by XDP.
    None,
    /// Authenticated by the Noise handshake itself; session zero.
    Noise,
    /// Session MAC and replay window.
    Mac,
}

impl MessageType {
    /// Parses the type byte (mesh types are not `MessageType`s).
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0x01 => Self::HandshakeInit,
            0x02 => Self::HandshakeResp,
            0x03 => Self::Keepalive,
            0x04 => Self::KeepaliveAck,
            0x05 => Self::SessionInfoRequest,
            0x06 => Self::SessionInfo,
            0x07 => Self::MtuProbe,
            0x08 => Self::MtuProbeAck,
            0x09 => Self::Close,
            0x0a => Self::Ping,
            0x0b => Self::Pong,
            0x0c => Self::Error,
            0x0e => Self::StatusReport,
            0x0f => Self::PlayerReport,
            _ => return None,
        })
    }

    /// The authentication class.
    pub const fn auth(self) -> Auth {
        match self {
            Self::HandshakeInit | Self::HandshakeResp => Auth::Noise,
            Self::Ping | Self::Pong | Self::Error => Auth::None,
            _ => Auth::Mac,
        }
    }
}

/// `HandshakeInit` / `HandshakeResp` framing around a Noise message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeFrame<'a> {
    /// Random index chosen by the initiator; echoed in the response so the
    /// initiator can match it to its pending handshake.
    pub sender_index: u32,
    /// The Noise handshake message.
    pub noise: &'a [u8],
}

/// `Keepalive` flag bit: this link is the agent's active link.
pub const KEEPALIVE_ACTIVE: u8 = 1 << 0;
/// `KeepaliveAck` flag bit: the PoP is draining; move this link.
pub const ACK_DRAINING: u8 = 1 << 0;
/// `KeepaliveAck` flag bit: this session is not confirmed yet.
pub const ACK_UNCONFIRMED: u8 = 1 << 1;
/// `Pong` flag bit: the PoP is draining.
pub const PONG_DRAINING: u8 = 1 << 0;
/// `Keepalive` TLV tag: inner MTU (u16) found by probing.
pub const KEEPALIVE_TLV_INNER_MTU: u8 = 1;
/// `Keepalive` TLV tag: RTT variation (u32, microseconds).
pub const KEEPALIVE_TLV_RTTVAR: u8 = 2;

/// `Keepalive` (agent to PoP, MAC).
///
/// Body: `flags` u8 (bit 0 active), `link_epoch` u64, `agent_time_us` u64,
/// `rtt_us` u32, `loss_permille` u16, then TLVs (tag 1: inner MTU u16;
/// tag 2: RTT variation u32, microseconds). A reader that does not know
/// tag 2 skips it; an older agent's keepalive reads as `rttvar_us: None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Keepalive {
    /// This link is the agent's active link. Together with a new
    /// `link_epoch`, this is how the agent moves its home.
    pub active: bool,
    /// The agent's active-link epoch.
    pub link_epoch: u64,
    /// Agent monotonic clock in microseconds, echoed for RTT.
    pub agent_time_us: u64,
    /// Smoothed RTT on this link, microseconds.
    pub rtt_us: u32,
    /// Recent keepalive loss on this link, per mille.
    pub loss_permille: u16,
    /// Probed inner MTU, sent until a `KeepaliveAck` arrives after it.
    pub inner_mtu: Option<u16>,
    /// RTT variation on this link (RFC 6298 weights, as `rtt_us`),
    /// microseconds. `None` before the first RTT sample, and from agents
    /// older than this field.
    pub rttvar_us: Option<u32>,
}

impl Keepalive {
    const FIXED: usize = 1 + 8 + 8 + 4 + 2;

    fn body_len(&self) -> usize {
        Self::FIXED
            + self.inner_mtu.map_or(0, |_| tlv::TLV_OVERHEAD + 2)
            + self.rttvar_us.map_or(0, |_| tlv::TLV_OVERHEAD + 4)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let flags = r.u8()?;
        let mut k = Self {
            active: flags & KEEPALIVE_ACTIVE != 0,
            link_epoch: r.u64()?,
            agent_time_us: r.u64()?,
            rtt_us: r.u32()?,
            loss_permille: r.u16()?,
            inner_mtu: None,
            rttvar_us: None,
        };
        let mut seen = tlv::SeenTags::default();
        for item in tlv::TlvIter::new(r.rest()) {
            let (tag, v) = item?;
            match tag {
                KEEPALIVE_TLV_INNER_MTU => {
                    seen.see(tag)?;
                    k.inner_mtu = Some(tlv::u16_of(v)?);
                }
                KEEPALIVE_TLV_RTTVAR => {
                    seen.see(tag)?;
                    k.rttvar_us = Some(tlv::u32_of(v)?);
                }
                _ => {}
            }
        }
        Ok(k)
    }

    fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(if self.active { KEEPALIVE_ACTIVE } else { 0 })?;
        w.u64(self.link_epoch)?;
        w.u64(self.agent_time_us)?;
        w.u32(self.rtt_us)?;
        w.u16(self.loss_permille)?;
        if let Some(m) = self.inner_mtu {
            tlv::put(w, KEEPALIVE_TLV_INNER_MTU, &m.to_be_bytes())?;
        }
        if let Some(v) = self.rttvar_us {
            tlv::put(w, KEEPALIVE_TLV_RTTVAR, &v.to_be_bytes())?;
        }
        Ok(())
    }
}

/// `KeepaliveAck` (PoP to agent, MAC).
///
/// Body: `agent_time_us` u64, `flags` u8 (bit 0 draining, bit 1
/// unconfirmed), `reflexive_addr` u32, `reflexive_port` u16,
/// `config_version` u64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeepaliveAck {
    /// Echo of the keepalive's `agent_time_us`.
    pub agent_time_us: u64,
    /// The PoP is draining: the agent should move this link.
    pub draining: bool,
    /// The session is still pending (no packet under it confirmed yet).
    pub unconfirmed: bool,
    /// The agent's public address and port as the PoP sees them.
    pub reflexive: SocketAddrV4,
    /// Version of this agent's tunnel config at this PoP. A change means
    /// "refetch `SessionInfo`".
    pub config_version: u64,
}

impl KeepaliveAck {
    const BODY_LEN: usize = 8 + 1 + 4 + 2 + 8;

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let agent_time_us = r.u64()?;
        let flags = r.u8()?;
        let addr = Ipv4Addr::from(r.u32()?);
        let port = r.u16()?;
        Ok(Self {
            agent_time_us,
            draining: flags & ACK_DRAINING != 0,
            unconfirmed: flags & ACK_UNCONFIRMED != 0,
            reflexive: SocketAddrV4::new(addr, port),
            config_version: r.u64()?,
        })
    }

    fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u64(self.agent_time_us)?;
        let mut flags = 0;
        if self.draining {
            flags |= ACK_DRAINING;
        }
        if self.unconfirmed {
            flags |= ACK_UNCONFIRMED;
        }
        w.u8(flags)?;
        w.u32(u32::from(*self.reflexive.ip()))?;
        w.u16(self.reflexive.port())?;
        w.u64(self.config_version)
    }
}

/// `MtuProbe` (agent to PoP, MAC). `size` is the UDP payload length of the
/// whole probe datagram (envelope header included); the body is padded with
/// zeros to make it so. See [`crate::mtu::probe_size_for_inner_mtu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MtuProbe {
    /// Identifies the probe in the ack.
    pub probe_id: u32,
    /// UDP payload size of the probe datagram.
    pub size: u16,
}

impl MtuProbe {
    /// Smallest valid `size`: header, type, `probe_id`, `size`.
    pub const MIN_SIZE: u16 = (Header::LEN + 1 + 4 + 2) as u16;

    fn valid_size(size: u16) -> bool {
        size >= Self::MIN_SIZE && size as usize <= MAX_DATAGRAM_LEN
    }

    fn body_len(&self) -> usize {
        (self.size as usize).saturating_sub(Header::LEN + 1)
    }
}

/// `MtuProbeAck` (PoP to agent, MAC). Not padded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MtuProbeAck {
    /// From the probe.
    pub probe_id: u32,
    /// From the probe.
    pub size: u16,
}

/// Why a session is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// No reason given.
    Unspecified,
    /// The sender is shutting down.
    Shutdown,
    /// Replaced by a newer session (rekey).
    Replaced,
    /// The agent no longer wants a link to this PoP.
    Deselected,
    /// The PoP is draining.
    Draining,
    /// The agent's account or tunnels were suspended.
    Suspended,
    /// A value this version does not know.
    Other(u8),
}

impl CloseReason {
    /// From the wire byte.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Unspecified,
            1 => Self::Shutdown,
            2 => Self::Replaced,
            3 => Self::Deselected,
            4 => Self::Draining,
            5 => Self::Suspended,
            o => Self::Other(o),
        }
    }

    /// The wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::Shutdown => 1,
            Self::Replaced => 2,
            Self::Deselected => 3,
            Self::Draining => 4,
            Self::Suspended => 5,
            Self::Other(o) => o,
        }
    }
}

/// `Ping` (agent to PoP, unauthenticated): measures a PoP before any
/// session exists. Padded so the request is never smaller than the `Pong`
/// it causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ping {
    /// Echoed in the `Pong`.
    pub nonce: u64,
    /// Zero bytes after the nonce; at least [`Ping::MIN_PADDING`].
    pub padding: u16,
}

impl Ping {
    /// Minimum padding, so `Ping` (1 + 8 + 3) is as large as `Pong`
    /// (1 + 8 + 2 + 1).
    pub const MIN_PADDING: u16 = 3;

    /// A ping with the minimum padding.
    pub const fn new(nonce: u64) -> Self {
        Self {
            nonce,
            padding: Self::MIN_PADDING,
        }
    }
}

/// `Pong` (PoP to agent, unauthenticated).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pong {
    /// From the ping.
    pub nonce: u64,
    /// The answering PoP.
    pub pop_id: u16,
    /// The PoP is draining: do not pick it for new links.
    pub draining: bool,
}

impl Pong {
    const BODY_LEN: usize = 8 + 2 + 1;
}

/// `Error` code: unsupported envelope version.
pub const ERROR_UNSUPPORTED_VERSION: u8 = 1;

/// `Error` (PoP to agent, unauthenticated).
///
/// **Permanent format**: whatever envelope versions exist in future, an
/// `Error` is always a version-1 envelope (`version` 1, `kind` 4, `pop`,
/// `session`, `seq` and `mac` zero) whose payload is `0x0C`, `code` u8, then
/// code-specific detail. Receivers ignore detail bytes they do not
/// understand. [`decode_error_packet`] reads it and will keep working.
///
/// | Code | Meaning | Detail |
/// |---|---|---|
/// | 1 | Unsupported envelope version | supported versions, u32 bitmap ([`VersionSet`]) |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorMsg<'a> {
    /// The PoP does not implement the request's envelope version.
    UnsupportedVersion {
        /// Versions the PoP supports.
        supported: VersionSet,
    },
    /// Another code; detail passed through.
    Other {
        /// Error code.
        code: u8,
        /// Raw detail.
        detail: &'a [u8],
    },
}

impl ErrorMsg<'_> {
    fn body_len(&self) -> usize {
        match self {
            Self::UnsupportedVersion { .. } => 1 + 4,
            Self::Other { detail, .. } => 1 + detail.len(),
        }
    }
}

/// A mesh control message (types `0x20`–`0x3F`), passed through
/// undecoded for the mesh code to parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshFrame<'a> {
    /// Type byte, in the mesh range.
    pub msg_type: u8,
    /// Body after the type byte.
    pub body: &'a [u8],
}

/// Any control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlMessage<'a> {
    /// `0x01`.
    HandshakeInit(HandshakeFrame<'a>),
    /// `0x02`.
    HandshakeResp(HandshakeFrame<'a>),
    /// `0x03`.
    Keepalive(Keepalive),
    /// `0x04`.
    KeepaliveAck(KeepaliveAck),
    /// `0x05`.
    SessionInfoRequest(SessionInfoRequest),
    /// `0x06`.
    SessionInfo(SessionInfo<'a>),
    /// `0x07`.
    MtuProbe(MtuProbe),
    /// `0x08`.
    MtuProbeAck(MtuProbeAck),
    /// `0x09`.
    Close(CloseReason),
    /// `0x0A`.
    Ping(Ping),
    /// `0x0B`.
    Pong(Pong),
    /// `0x0C`.
    Error(ErrorMsg<'a>),
    /// `0x0E`.
    StatusReport(StatusReport<'a>),
    /// `0x0F`.
    PlayerReport(PlayerReport<'a>),
    /// `0x20`–`0x3F`.
    Mesh(MeshFrame<'a>),
}

impl<'a> ControlMessage<'a> {
    /// The type byte.
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::Mesh(m) => m.msg_type,
            other => other.message_type().map_or(0, |t| t as u8),
        }
    }

    /// The message type (`None` for mesh messages).
    pub fn message_type(&self) -> Option<MessageType> {
        Some(match self {
            Self::HandshakeInit(_) => MessageType::HandshakeInit,
            Self::HandshakeResp(_) => MessageType::HandshakeResp,
            Self::Keepalive(_) => MessageType::Keepalive,
            Self::KeepaliveAck(_) => MessageType::KeepaliveAck,
            Self::SessionInfoRequest(_) => MessageType::SessionInfoRequest,
            Self::SessionInfo(_) => MessageType::SessionInfo,
            Self::MtuProbe(_) => MessageType::MtuProbe,
            Self::MtuProbeAck(_) => MessageType::MtuProbeAck,
            Self::Close(_) => MessageType::Close,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::Error(_) => MessageType::Error,
            Self::StatusReport(_) => MessageType::StatusReport,
            Self::PlayerReport(_) => MessageType::PlayerReport,
            Self::Mesh(_) => return None,
        })
    }

    /// The authentication class (mesh messages are MAC'd).
    pub fn auth(&self) -> Auth {
        self.message_type().map_or(Auth::Mac, MessageType::auth)
    }

    /// Encoded length of the control payload, type byte included.
    pub fn encoded_len(&self) -> usize {
        1 + match self {
            Self::HandshakeInit(h) | Self::HandshakeResp(h) => 4 + h.noise.len(),
            Self::Keepalive(k) => k.body_len(),
            Self::KeepaliveAck(_) => KeepaliveAck::BODY_LEN,
            Self::SessionInfoRequest(_) => SessionInfoRequest::BODY_LEN,
            Self::SessionInfo(s) => s.body_len(),
            Self::MtuProbe(p) => p.body_len(),
            Self::MtuProbeAck(_) => 6,
            Self::Close(_) => 1,
            Self::Ping(p) => 8 + p.padding as usize,
            Self::Pong(_) => Pong::BODY_LEN,
            Self::Error(e) => e.body_len(),
            Self::StatusReport(s) => s.body_len(),
            Self::PlayerReport(p) => p.body_len(),
            Self::Mesh(m) => m.body.len(),
        }
    }

    /// Decodes a control payload (type byte first).
    pub fn decode(payload: &'a [u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let t = r.u8()?;
        if (TYPE_MESH_FIRST..=TYPE_MESH_LAST).contains(&t) {
            return Ok(Self::Mesh(MeshFrame {
                msg_type: t,
                body: r.rest(),
            }));
        }
        let ty = MessageType::from_u8(t).ok_or(DecodeError::UnknownType(t))?;
        Ok(match ty {
            MessageType::HandshakeInit | MessageType::HandshakeResp => {
                let f = HandshakeFrame {
                    sender_index: r.u32()?,
                    noise: r.rest(),
                };
                if f.noise.is_empty() {
                    return Err(DecodeError::Truncated);
                }
                if ty == MessageType::HandshakeInit {
                    Self::HandshakeInit(f)
                } else {
                    Self::HandshakeResp(f)
                }
            }
            MessageType::Keepalive => Self::Keepalive(Keepalive::decode_body(&mut r)?),
            MessageType::KeepaliveAck => Self::KeepaliveAck(KeepaliveAck::decode_body(&mut r)?),
            MessageType::SessionInfoRequest => {
                Self::SessionInfoRequest(SessionInfoRequest::decode_body(&mut r)?)
            }
            MessageType::SessionInfo => Self::SessionInfo(SessionInfo::decode_body(&mut r)?),
            MessageType::MtuProbe => {
                let probe_id = r.u32()?;
                let size = r.u16()?;
                let padding = r.rest();
                if !MtuProbe::valid_size(size) || Header::LEN + payload.len() != size as usize {
                    return Err(DecodeError::Invalid("MTU probe size"));
                }
                let _ = padding;
                Self::MtuProbe(MtuProbe { probe_id, size })
            }
            MessageType::MtuProbeAck => Self::MtuProbeAck(MtuProbeAck {
                probe_id: r.u32()?,
                size: r.u16()?,
            }),
            MessageType::Close => Self::Close(CloseReason::from_u8(r.u8()?)),
            MessageType::Ping => {
                let nonce = r.u64()?;
                let padding = r.remaining();
                if padding < Ping::MIN_PADDING as usize {
                    return Err(DecodeError::Invalid("ping padding too short"));
                }
                Self::Ping(Ping {
                    nonce,
                    padding: u16::try_from(padding)
                        .map_err(|_| DecodeError::Invalid("ping too long"))?,
                })
            }
            MessageType::Pong => {
                let nonce = r.u64()?;
                let pop_id = r.u16()?;
                let flags = r.u8()?;
                Self::Pong(Pong {
                    nonce,
                    pop_id,
                    draining: flags & PONG_DRAINING != 0,
                })
            }
            MessageType::Error => {
                let code = r.u8()?;
                let detail = r.rest();
                Self::Error(if code == ERROR_UNSUPPORTED_VERSION {
                    let mut d = Reader::new(detail);
                    ErrorMsg::UnsupportedVersion {
                        supported: VersionSet::from_bits(d.u32()?),
                    }
                } else {
                    ErrorMsg::Other { code, detail }
                })
            }
            MessageType::StatusReport => Self::StatusReport(StatusReport::decode_body(&mut r)?),
            MessageType::PlayerReport => Self::PlayerReport(PlayerReport::decode_body(&mut r)?),
        })
    }

    /// Encodes the control payload (type byte first) into `out`; returns the
    /// length written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let len = self.encoded_len();
        if len > MAX_DATAGRAM_LEN - Header::LEN {
            return Err(EncodeError::TooLong);
        }
        ensure_len(out, len)?;
        let mut w = Writer::new(out);
        match self {
            Self::Mesh(m) => {
                if !(TYPE_MESH_FIRST..=TYPE_MESH_LAST).contains(&m.msg_type) {
                    return Err(EncodeError::Invalid("mesh type out of range"));
                }
                w.u8(m.msg_type)?;
                w.put(m.body)?;
            }
            _ => w.u8(self.type_byte())?,
        }
        match self {
            Self::HandshakeInit(h) | Self::HandshakeResp(h) => {
                if h.noise.is_empty() {
                    return Err(EncodeError::Invalid("empty Noise message"));
                }
                w.u32(h.sender_index)?;
                w.put(h.noise)?;
            }
            Self::Keepalive(k) => k.encode_body(&mut w)?,
            Self::KeepaliveAck(a) => a.encode_body(&mut w)?,
            Self::SessionInfoRequest(s) => s.encode_body(&mut w)?,
            Self::SessionInfo(s) => s.encode_body(&mut w)?,
            Self::MtuProbe(p) => {
                if !MtuProbe::valid_size(p.size) {
                    return Err(EncodeError::Invalid("MTU probe size"));
                }
                w.u32(p.probe_id)?;
                w.u16(p.size)?;
                w.zeros(p.body_len() - 6)?;
            }
            Self::MtuProbeAck(a) => {
                w.u32(a.probe_id)?;
                w.u16(a.size)?;
            }
            Self::Close(r) => w.u8(r.as_u8())?,
            Self::Ping(p) => {
                if p.padding < Ping::MIN_PADDING {
                    return Err(EncodeError::Invalid("ping padding too short"));
                }
                w.u64(p.nonce)?;
                w.zeros(p.padding as usize)?;
            }
            Self::Pong(p) => {
                w.u64(p.nonce)?;
                w.u16(p.pop_id)?;
                w.u8(if p.draining { PONG_DRAINING } else { 0 })?;
            }
            Self::Error(e) => match e {
                ErrorMsg::UnsupportedVersion { supported } => {
                    w.u8(ERROR_UNSUPPORTED_VERSION)?;
                    w.u32(supported.bits())?;
                }
                ErrorMsg::Other { code, detail } => {
                    if *code == ERROR_UNSUPPORTED_VERSION {
                        return Err(EncodeError::Invalid("use ErrorMsg::UnsupportedVersion"));
                    }
                    w.u8(*code)?;
                    w.put(detail)?;
                }
            },
            Self::StatusReport(s) => s.encode_body(&mut w)?,
            Self::PlayerReport(p) => p.encode_body(&mut w)?,
            Self::Mesh(_) => {}
        }
        debug_assert_eq!(w.pos(), len);
        Ok(w.pos())
    }
}

/// A decoded control packet: envelope header plus message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPacket<'a> {
    /// The envelope header. For MAC'd messages, verify the MAC with the
    /// session's key ([`crate::mac::verify`]) and run the replay check before
    /// acting on the message.
    pub header: Header,
    /// The message.
    pub message: ControlMessage<'a>,
}

/// Why a control packet was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlPacketError {
    /// The envelope failed its checks.
    Envelope(EnvelopeError),
    /// Not a control envelope.
    NotControl(Kind),
    /// The body did not decode.
    Decode(DecodeError),
    /// A MAC'd message without a session, or an unauthenticated message with
    /// one.
    AuthMismatch,
}

impl fmt::Display for ControlPacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(e) => write!(f, "envelope: {e}"),
            Self::NotControl(k) => write!(f, "not a control packet: {k:?}"),
            Self::Decode(e) => write!(f, "control body: {e}"),
            Self::AuthMismatch => f.write_str("authentication class does not match session"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ControlPacketError {}

/// Parses a whole control datagram (UDP payload). Checks the envelope
/// rules and that the message's authentication class matches the header:
/// MAC'd messages need a session, the others must have none. Does **not**
/// verify the MAC.
pub fn decode_packet(udp_payload: &[u8]) -> Result<ControlPacket<'_>, ControlPacketError> {
    let env = Envelope::parse(udp_payload).map_err(ControlPacketError::Envelope)?;
    if env.kind != Kind::Control {
        return Err(ControlPacketError::NotControl(env.kind));
    }
    let message = ControlMessage::decode(env.payload).map_err(ControlPacketError::Decode)?;
    let needs = matches!(message.auth(), Auth::Mac);
    if needs == env.header.is_unauthenticated() {
        return Err(ControlPacketError::AuthMismatch);
    }
    Ok(ControlPacket {
        header: env.header,
        message,
    })
}

/// Encodes an unauthenticated control datagram (handshake, `Ping`, `Pong`,
/// `Error`): a version-1 header with zero session, seq and MAC, then the
/// message. Returns the datagram length.
pub fn encode_unauthenticated(
    message: &ControlMessage<'_>,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    if matches!(message.auth(), Auth::Mac) {
        return Err(EncodeError::Invalid("message needs a session"));
    }
    write_packet(&Header::unauthenticated_control(), message, out)
}

/// Encodes an authenticated control datagram and seals its MAC. `pop` is
/// zero for agent sessions.
pub fn encode_authenticated(
    message: &ControlMessage<'_>,
    session: u64,
    seq: Seq,
    key: &[u8; MAC_KEY_LEN],
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    if !matches!(message.auth(), Auth::Mac) {
        return Err(EncodeError::Invalid("message is not MAC-authenticated"));
    }
    if session == 0 {
        return Err(EncodeError::Invalid("session id zero"));
    }
    let header = Header::authenticated(Kind::Control, 0, session, seq.to_wire());
    let n = write_packet(&header, message, out)?;
    let pkt = out
        .get_mut(..n)
        .ok_or(EncodeError::BufferTooSmall { needed: n })?;
    crate::mac::seal(key, pkt).map_err(|_| EncodeError::TooLong)?;
    Ok(n)
}

fn write_packet(
    header: &Header,
    message: &ControlMessage<'_>,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let len = Header::LEN + message.encoded_len();
    if len > MAX_DATAGRAM_LEN {
        return Err(EncodeError::TooLong);
    }
    ensure_len(out, len)?;
    header.write(out)?;
    let body = out
        .get_mut(Header::LEN..)
        .ok_or(EncodeError::BufferTooSmall { needed: len })?;
    let n = message.encode(body)?;
    Ok(Header::LEN + n)
}

/// Whether an unauthenticated reply of `reply_len` bytes may be sent in
/// answer to a request of `request_len` bytes: never larger, so the PoP
/// cannot amplify toward a spoofed source.
#[inline(always)]
pub const fn reply_fits(request_len: usize, reply_len: usize) -> bool {
    reply_len <= request_len
}

/// Length of the version `Error` datagram.
pub const VERSION_ERROR_LEN: usize = Header::LEN + 1 + 1 + 4;

/// Builds the version-1 `Error` a PoP sends for an envelope whose version it
/// does not implement. Returns `Ok(None)` when the request (`request_len`
/// bytes) is smaller than the reply, in which case nothing may be sent.
pub fn encode_version_error(
    supported: VersionSet,
    request_len: usize,
    out: &mut [u8],
) -> Result<Option<usize>, EncodeError> {
    if !reply_fits(request_len, VERSION_ERROR_LEN) {
        return Ok(None);
    }
    encode_unauthenticated(
        &ControlMessage::Error(ErrorMsg::UnsupportedVersion { supported }),
        out,
    )
    .map(Some)
}

/// Reads an `Error` datagram using only the permanent part of the format, so
/// it works whatever envelope versions exist: `version` 1, `kind` control,
/// session zero, type `0x0C`.
pub fn decode_error_packet(udp_payload: &[u8]) -> Result<ErrorMsg<'_>, DecodeError> {
    let header = Header::decode(udp_payload).map_err(|_| DecodeError::Truncated)?;
    if header.version != VERSION || header.kind != Kind::Control as u8 || header.session != 0 {
        return Err(DecodeError::Invalid("not a version-1 error envelope"));
    }
    let payload = udp_payload.get(Header::LEN..).unwrap_or(&[]);
    match ControlMessage::decode(payload)? {
        ControlMessage::Error(e) => Ok(e),
        _ => Err(DecodeError::Invalid("not an error message")),
    }
}

#[cfg(test)]
mod tests;
