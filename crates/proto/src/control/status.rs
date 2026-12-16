//! `StatusReport` (agent to PoP, MAC): the periodic status the agent sends
//! on its active link (section 4.8.5). The PoP treats it as live
//! state and ships it with stats; the agent never posts status to the
//! control plane directly. The PoP does not reply; loss is harmless because
//! the next report replaces it.
//!
//! Body: TLVs only, every field optional, unknown tags ignored.
//!
//! | Tag | Field | Value |
//! |---|---|---|
//! | 1 | `agent_version` | UTF-8 |
//! | 2 | `os` | UTF-8 |
//! | 6 | `tunnels` | record list of [`TunnelHealth`] (see [`super::List`]) |
//! | 7 | `last_failover` | [`LastFailover`]: `from_pop` u16, `to_pop` u16, `gap_ms` u32, `ago_s` u32 |
//! | 8 | `addons_found` | UTF-8: profile ids with a space between them |
//! | 9 | `extras_answered` | record list of [`ExtraPort`] |
//!
//! A [`TunnelHealth`] record is `tunnel_id` u64, `state` u8 (revision 1, 9
//! bytes), then `local_rtt_us` u32 (revision 2; 13
//! bytes). Readers accept a stride of 9 or more: an older agent's records
//! read with `local_rtt_us` 0 (unknown), and an older PoP reads the first 9
//! bytes of a newer agent's records. An older PoP skips tags 7 to 9.

use super::list::{List, Record, Sealed};
use super::tlv::{self, SeenTags, TlvIter};
use crate::wire::{Reader, Writer};
use crate::{DecodeError, EncodeError};

const TAG_AGENT_VERSION: u8 = 1;
const TAG_OS: u8 = 2;
const TAG_TUNNELS: u8 = 6;
const TAG_LAST_FAILOVER: u8 = 7;
const TAG_ADDONS_FOUND: u8 = 8;
const TAG_EXTRAS_ANSWERED: u8 = 9;

/// Bytes of the first revision of [`TunnelHealth`] (`tunnel_id`, `state`).
pub const TUNNEL_HEALTH_V1_LEN: usize = 9;

/// Whether the agent can reach a tunnel's local game server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reachability {
    /// Not checked.
    Unknown,
    /// The profile probe or TCP connect succeeded.
    Reachable,
    /// It failed.
    Unreachable,
    /// A value this version does not know.
    Other(u8),
}

impl Reachability {
    /// From the wire value.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Unknown,
            1 => Self::Reachable,
            2 => Self::Unreachable,
            o => Self::Other(o),
        }
    }
    /// The wire value.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Reachable => 1,
            Self::Unreachable => 2,
            Self::Other(o) => o,
        }
    }
}

/// Per-tunnel health record: `tunnel_id` u64, `state` u8, `local_rtt_us`
/// u32.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TunnelHealth {
    /// Tunnel id.
    pub tunnel_id: u64,
    /// Game server reachability.
    pub state: Reachability,
    /// Duration of the agent's last successful TCP connect to the game
    /// server, microseconds; 0 = unknown (UDP-only
    /// tunnel, probe failed, or an agent older than this field).
    pub local_rtt_us: u32,
}

impl TunnelHealth {
    /// Local RTT, if known.
    pub const fn local_rtt_us(&self) -> Option<u32> {
        if self.local_rtt_us == 0 {
            None
        } else {
            Some(self.local_rtt_us)
        }
    }
}

impl Sealed for TunnelHealth {}
impl Record for TunnelHealth {
    const WIRE_LEN: usize = TUNNEL_HEALTH_V1_LEN + 4;
    const MIN_WIRE_LEN: usize = TUNNEL_HEALTH_V1_LEN;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let tunnel_id = r.u64()?;
        let state = Reachability::from_u8(r.u8()?);
        // Revision 2, present when the stride carries it.
        let local_rtt_us = if r.remaining() >= 4 { r.u32()? } else { 0 };
        Ok(Self {
            tunnel_id,
            state,
            local_rtt_us,
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        let mut w = Writer::new(out);
        w.u64(self.tunnel_id)?;
        w.u8(self.state.as_u8())?;
        w.u32(self.local_rtt_us)
    }
}

/// An extra port of a tunnel (`ENDPOINT_EXTRA`): `tunnel_id` u64, `proto` u8,
/// `public_port` u16.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtraPort {
    /// Tunnel id.
    pub tunnel_id: u64,
    /// IP protocol.
    pub proto: u8,
    /// Its public port.
    pub public_port: u16,
}

impl Sealed for ExtraPort {}
impl Record for ExtraPort {
    const WIRE_LEN: usize = 8 + 1 + 2;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        Ok(Self {
            tunnel_id: r.u64()?,
            proto: r.u8()?,
            public_port: r.u16()?,
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        let mut w = Writer::new(out);
        w.u64(self.tunnel_id)?;
        w.u8(self.proto)?;
        w.u16(self.public_port)
    }
}

/// The agent's last failover (tag 7), sent in the first `StatusReport`
/// after it and in every later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LastFailover {
    /// PoP the active link moved away from.
    pub from_pop: u16,
    /// PoP the active link moved to.
    pub to_pop: u16,
    /// Time with no working active link, milliseconds.
    pub gap_ms: u32,
    /// Seconds between the failover and this report; the PoP turns it into
    /// a wall time with its own clock.
    pub ago_s: u32,
}

impl LastFailover {
    /// Bytes on the wire. Readers ignore bytes after these, so the value
    /// may grow.
    pub const WIRE_LEN: usize = 2 + 2 + 4 + 4;

    fn read(v: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(v);
        let mut f = || -> Result<Self, DecodeError> {
            Ok(Self {
                from_pop: r.u16()?,
                to_pop: r.u16()?,
                gap_ms: r.u32()?,
                ago_s: r.u32()?,
            })
        };
        f().map_err(|_| DecodeError::Invalid("TLV value too short"))
    }

    fn bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        let (a, rest) = out.split_at_mut(2);
        a.copy_from_slice(&self.from_pop.to_be_bytes());
        let (b, rest) = rest.split_at_mut(2);
        b.copy_from_slice(&self.to_pop.to_be_bytes());
        let (c, d) = rest.split_at_mut(4);
        c.copy_from_slice(&self.gap_ms.to_be_bytes());
        d.copy_from_slice(&self.ago_s.to_be_bytes());
        out
    }
}

/// `StatusReport` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusReport<'a> {
    /// Agent software version.
    pub agent_version: Option<&'a str>,
    /// Operating system description.
    pub os: Option<&'a str>,
    /// Per-tunnel reachability.
    pub tunnels: List<'a, TunnelHealth>,
    /// The last failover, if there has been one.
    pub last_failover: Option<LastFailover>,
    /// Mods that run on the agent's computer on their usual port and can be
    /// an extra port of one of its games: profile ids with a space between
    /// them.
    pub addons_found: Option<&'a str>,
    /// Extra ports where a program on the agent's computer has answered
    /// someone.
    pub extras_answered: List<'a, ExtraPort>,
}

impl Default for StatusReport<'_> {
    fn default() -> Self {
        Self {
            agent_version: None,
            os: None,
            tunnels: List::empty(),
            last_failover: None,
            addons_found: None,
            extras_answered: List::empty(),
        }
    }
}

impl<'a> StatusReport<'a> {
    pub(crate) fn body_len(&self) -> usize {
        let s = |v: Option<&str>| v.map_or(0, |s| tlv::TLV_OVERHEAD + s.len());
        s(self.agent_version)
            + s(self.os)
            + if self.tunnels.is_empty() {
                0
            } else {
                tlv::TLV_OVERHEAD + self.tunnels.encoded_len()
            }
            + self
                .last_failover
                .map_or(0, |_| tlv::TLV_OVERHEAD + LastFailover::WIRE_LEN)
            + s(self.addons_found)
            + if self.extras_answered.is_empty() {
                0
            } else {
                tlv::TLV_OVERHEAD + self.extras_answered.encoded_len()
            }
    }

    pub(crate) fn decode_body(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let mut out = Self::default();
        let mut seen = SeenTags::default();
        for item in TlvIter::new(r.rest()) {
            let (tag, v) = item?;
            match tag {
                TAG_AGENT_VERSION => {
                    seen.see(tag)?;
                    out.agent_version = Some(tlv::str_of(v)?);
                }
                TAG_OS => {
                    seen.see(tag)?;
                    out.os = Some(tlv::str_of(v)?);
                }
                TAG_TUNNELS => {
                    seen.see(tag)?;
                    let mut lr = Reader::new(v);
                    out.tunnels = List::decode(&mut lr)?;
                }
                TAG_LAST_FAILOVER => {
                    seen.see(tag)?;
                    out.last_failover = Some(LastFailover::read(v)?);
                }
                TAG_ADDONS_FOUND => {
                    seen.see(tag)?;
                    out.addons_found = Some(tlv::str_of(v)?);
                }
                TAG_EXTRAS_ANSWERED => {
                    seen.see(tag)?;
                    out.extras_answered = List::decode(&mut Reader::new(v))?;
                }
                _ => {}
            }
        }
        Ok(out)
    }

    pub(crate) fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if let Some(s) = self.agent_version {
            tlv::put(w, TAG_AGENT_VERSION, s.as_bytes())?;
        }
        if let Some(s) = self.os {
            tlv::put(w, TAG_OS, s.as_bytes())?;
        }
        if !self.tunnels.is_empty() {
            let len =
                u16::try_from(self.tunnels.encoded_len()).map_err(|_| EncodeError::TooLong)?;
            w.u8(TAG_TUNNELS)?;
            w.u16(len)?;
            self.tunnels.encode(w)?;
        }
        if let Some(f) = self.last_failover {
            tlv::put(w, TAG_LAST_FAILOVER, &f.bytes())?;
        }
        if let Some(s) = self.addons_found {
            tlv::put(w, TAG_ADDONS_FOUND, s.as_bytes())?;
        }
        if !self.extras_answered.is_empty() {
            let len = u16::try_from(self.extras_answered.encoded_len())
                .map_err(|_| EncodeError::TooLong)?;
            w.u8(TAG_EXTRAS_ANSWERED)?;
            w.u16(len)?;
            self.extras_answered.encode(w)?;
        }
        Ok(())
    }
}
