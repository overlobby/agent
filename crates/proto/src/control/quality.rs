//! Player quality: per-player latency samples a PoP sends
//! to the agent whose players they are, so the host app shows each player's
//! ping and where it comes from without the control plane.
//!
//! **`PlayerReport`** (control type `0x0F`, PoP to agent, MAC; the daemon
//! sends it on lane 1 of the PoP's own session with the agent, active or
//! standby):
//!
//! | Field | Type | Meaning |
//! |---|---|---|
//! | `report_id` | u32 | per PoP and agent; increments per report (all parts share it) |
//! | `part` | u8 | this part, from 0 |
//! | `parts` | u8 | `part < parts <= 8` ([`MAX_REPORT_PARTS`]) |
//! | `flags` | u16 | bit 0 truncated: the PoP had more samples than fit |
//! | `samples` | record list of [`PlayerSample`] | at most [`MAX_SAMPLES_PER_REPORT_PART`] (31) per part |
//!
//! No acknowledgement: the next report replaces the last. An agent that does
//! not know `0x0F` fails to decode it ([`crate::DecodeError::UnknownType`])
//! and ignores it. The body may grow at its end (readers ignore trailing
//! bytes) and the record through the list stride ([`super::List`]).
//!
//! **`PlayerSample`** (46 bytes; addresses and ports are IPv4 and host-order
//! numbers on the wire, big-endian like every integer here; IPv6 will be a
//! new record type, not a change to this one):
//!
//! | Offset | Field | Type | Meaning |
//! |---|---|---|---|
//! | 0 | `player_addr` | u32 | player IPv4 |
//! | 4 | `player_port` | u16 | |
//! | 6 | `public_addr` | u32 | address the player used (an entry PoP pool address) |
//! | 10 | `public_port` | u16 | |
//! | 12 | `proto` | u8 | 6 or 17 |
//! | 13 | `method` | u8 | [`SampleMethod`]: 0 none, 1 `tcp_join`, 2 `tcp_live`, 3 `stun_join`; 4 and 5 reserved |
//! | 14 | `entry_pop` | u16 | non-zero |
//! | 16 | `via_pop` | u16 | non-zero; equal to `entry_pop` when there is no mesh leg |
//! | 18 | `flags` | u8 | bit 0 relayed, 1 mesh leg known, 2 player jitter known, 3 player resend share known, 4 player sample stale |
//! | 19 | `_pad` | u8 | zero (ignored on read) |
//! | 20 | `player_rtt_us` | u32 | 0 = unknown |
//! | 24 | `player_rttvar_us` | u32 | valid with flag bit 2 |
//! | 28 | `player_age_s` | u16 | seconds since the sample, saturating |
//! | 30 | `player_resent_permille` | u16 | valid with flag bit 3 |
//! | 32 | `connected_s` | u32 | seconds since the entry PoP first saw the flow |
//! | 36 | `mesh_rtt_us` | u32 | valid with flag bit 1 |
//! | 40 | `mesh_rttvar_us` | u32 | valid with flag bit 1 |
//! | 44 | `mesh_loss_permille` | u16 | 10-second probe loss; valid with flag bit 1 |

use super::list::{List, Record, Sealed};
use crate::envelope::Header;
use crate::wire::{Reader, Writer};
use crate::{DecodeError, EncodeError, MAX_DATAGRAM_LEN};
use core::net::{Ipv4Addr, SocketAddrV4};

/// Bytes of one [`PlayerSample`] on the wire.
pub const PLAYER_SAMPLE_LEN: usize = 46;

/// [`PlayerSample::flags`]: the player is hostname-routed through the
/// PoP's relay.
pub const SAMPLE_RELAYED: u8 = 1 << 0;
/// [`PlayerSample::flags`]: the `mesh_*` fields hold the mesh leg.
pub const SAMPLE_MESH_KNOWN: u8 = 1 << 1;
/// [`PlayerSample::flags`]: `player_rttvar_us` is valid.
pub const SAMPLE_JITTER_KNOWN: u8 = 1 << 2;
/// [`PlayerSample::flags`]: `player_resent_permille` is valid.
pub const SAMPLE_RESENT_KNOWN: u8 = 1 << 3;
/// [`PlayerSample::flags`]: the player sample is stale (no recent data from
/// the player).
pub const SAMPLE_STALE: u8 = 1 << 4;

/// [`PlayerReport::flags`]: the PoP had more samples for this agent than
/// one report carries; the rest were dropped.
pub const REPORT_TRUNCATED: u16 = 1 << 0;

/// Most parts in one report.
pub const MAX_REPORT_PARTS: u8 = 8;

/// `report_id` u32, `part` u8, `parts` u8, `flags` u16.
const REPORT_FIXED: usize = 4 + 1 + 1 + 2;
const LIST_HEADER: usize = 3;

/// Most samples in one `PlayerReport` datagram: (1472 − 28 header − 1 type −
/// 8 fixed − 3 list header) / 46 = 31.
pub const MAX_SAMPLES_PER_REPORT_PART: usize =
    (MAX_DATAGRAM_LEN - Header::LEN - 1 - REPORT_FIXED - LIST_HEADER) / PLAYER_SAMPLE_LEN;

/// Most samples in one report (all parts): 8 × 31 = 248.
pub const MAX_SAMPLES_PER_REPORT: usize = MAX_REPORT_PARTS as usize * MAX_SAMPLES_PER_REPORT_PART;

const _: () = assert!(MAX_SAMPLES_PER_REPORT_PART == 31);
const _: () = assert!(MAX_SAMPLES_PER_REPORT == 248);

/// How a player-leg sample was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SampleMethod {
    /// Not measured (`player_rtt_us` is 0): the game cannot be measured, or
    /// not yet.
    None,
    /// TCP SYN-ACK to ACK at the entry PoP, once per connection.
    TcpJoin,
    /// The kernel's estimate for a relayed TCP connection, live.
    TcpLive,
    /// STUN request from the server to the player's response (WebRTC).
    StunJoin,
    /// A value this version does not know (4 and 5 are reserved for the
    /// PoPs' live XDP methods).
    Other(u8),
}

impl SampleMethod {
    /// From the wire byte.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::None,
            1 => Self::TcpJoin,
            2 => Self::TcpLive,
            3 => Self::StunJoin,
            o => Self::Other(o),
        }
    }

    /// The wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::TcpJoin => 1,
            Self::TcpLive => 2,
            Self::StunJoin => 3,
            Self::Other(o) => o,
        }
    }
}

/// The mesh leg of a [`PlayerSample`], when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MeshLeg {
    /// Smoothed RTT, entry PoP to via PoP, microseconds.
    pub rtt_us: u32,
    /// RTT variation, microseconds.
    pub rttvar_us: u32,
    /// Probe loss over 10 s, per mille.
    pub loss_permille: u16,
}

/// One player's latency as the entry PoP sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlayerSample {
    /// The player's address and port.
    pub player: SocketAddrV4,
    /// The public address and port the player used.
    pub public: SocketAddrV4,
    /// IP protocol: 6 or 17.
    pub proto: u8,
    /// How `player_rtt_us` was taken.
    pub method: SampleMethod,
    /// The PoP whose address the player used.
    pub entry_pop: u16,
    /// The PoP whose link carries the player's traffic to the agent.
    pub via_pop: u16,
    /// `SAMPLE_*` bits; unknown bits are kept.
    pub flags: u8,
    /// Player leg RTT, microseconds; 0 = unknown.
    pub player_rtt_us: u32,
    /// Player leg RTT variation (valid with [`SAMPLE_JITTER_KNOWN`]).
    pub player_rttvar_us: u32,
    /// Seconds since the player sample was taken, saturating.
    pub player_age_s: u16,
    /// Share of segments resent to the player, per mille (valid with
    /// [`SAMPLE_RESENT_KNOWN`]).
    pub player_resent_permille: u16,
    /// Seconds since the entry PoP first saw the flow.
    pub connected_s: u32,
    /// Mesh leg RTT (valid with [`SAMPLE_MESH_KNOWN`]).
    pub mesh_rtt_us: u32,
    /// Mesh leg RTT variation (valid with [`SAMPLE_MESH_KNOWN`]).
    pub mesh_rttvar_us: u32,
    /// Mesh leg probe loss, per mille (valid with [`SAMPLE_MESH_KNOWN`]).
    pub mesh_loss_permille: u16,
}

impl PlayerSample {
    /// A sample with no measurements: method none, everything else zero.
    pub const fn new(
        player: SocketAddrV4,
        public: SocketAddrV4,
        proto: u8,
        entry_pop: u16,
        via_pop: u16,
    ) -> Self {
        Self {
            player,
            public,
            proto,
            method: SampleMethod::None,
            entry_pop,
            via_pop,
            flags: 0,
            player_rtt_us: 0,
            player_rttvar_us: 0,
            player_age_s: 0,
            player_resent_permille: 0,
            connected_s: 0,
            mesh_rtt_us: 0,
            mesh_rttvar_us: 0,
            mesh_loss_permille: 0,
        }
    }

    /// Player leg RTT, if measured.
    pub const fn player_rtt_us(&self) -> Option<u32> {
        if self.player_rtt_us == 0 {
            None
        } else {
            Some(self.player_rtt_us)
        }
    }

    /// Player leg RTT variation, if known.
    pub const fn player_rttvar_us(&self) -> Option<u32> {
        if self.flags & SAMPLE_JITTER_KNOWN != 0 {
            Some(self.player_rttvar_us)
        } else {
            None
        }
    }

    /// Player resend share, per mille, if known.
    pub const fn player_resent_permille(&self) -> Option<u16> {
        if self.flags & SAMPLE_RESENT_KNOWN != 0 {
            Some(self.player_resent_permille)
        } else {
            None
        }
    }

    /// The mesh leg, if known.
    pub const fn mesh(&self) -> Option<MeshLeg> {
        if self.flags & SAMPLE_MESH_KNOWN != 0 {
            Some(MeshLeg {
                rtt_us: self.mesh_rtt_us,
                rttvar_us: self.mesh_rttvar_us,
                loss_permille: self.mesh_loss_permille,
            })
        } else {
            None
        }
    }

    /// Hostname-routed through the relay.
    pub const fn relayed(&self) -> bool {
        self.flags & SAMPLE_RELAYED != 0
    }

    /// The player sample is stale.
    pub const fn stale(&self) -> bool {
        self.flags & SAMPLE_STALE != 0
    }

    fn check(proto: u8, entry_pop: u16, via_pop: u16) -> Result<(), &'static str> {
        if proto != 6 && proto != 17 {
            return Err("player sample protocol not TCP or UDP");
        }
        if entry_pop == 0 || via_pop == 0 {
            return Err("player sample PoP id zero");
        }
        Ok(())
    }
}

impl Sealed for PlayerSample {}
impl Record for PlayerSample {
    const WIRE_LEN: usize = PLAYER_SAMPLE_LEN;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let player_addr = Ipv4Addr::from(r.u32()?);
        let player_port = r.u16()?;
        let public_addr = Ipv4Addr::from(r.u32()?);
        let public_port = r.u16()?;
        let proto = r.u8()?;
        let method = SampleMethod::from_u8(r.u8()?);
        let entry_pop = r.u16()?;
        let via_pop = r.u16()?;
        let flags = r.u8()?;
        let _pad = r.u8()?;
        Self::check(proto, entry_pop, via_pop).map_err(DecodeError::Invalid)?;
        Ok(Self {
            player: SocketAddrV4::new(player_addr, player_port),
            public: SocketAddrV4::new(public_addr, public_port),
            proto,
            method,
            entry_pop,
            via_pop,
            flags,
            player_rtt_us: r.u32()?,
            player_rttvar_us: r.u32()?,
            player_age_s: r.u16()?,
            player_resent_permille: r.u16()?,
            connected_s: r.u32()?,
            mesh_rtt_us: r.u32()?,
            mesh_rttvar_us: r.u32()?,
            mesh_loss_permille: r.u16()?,
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        Self::check(self.proto, self.entry_pop, self.via_pop).map_err(EncodeError::Invalid)?;
        let mut w = Writer::new(out);
        w.u32(u32::from(*self.player.ip()))?;
        w.u16(self.player.port())?;
        w.u32(u32::from(*self.public.ip()))?;
        w.u16(self.public.port())?;
        w.u8(self.proto)?;
        w.u8(self.method.as_u8())?;
        w.u16(self.entry_pop)?;
        w.u16(self.via_pop)?;
        w.u8(self.flags)?;
        w.u8(0)?;
        w.u32(self.player_rtt_us)?;
        w.u32(self.player_rttvar_us)?;
        w.u16(self.player_age_s)?;
        w.u16(self.player_resent_permille)?;
        w.u32(self.connected_s)?;
        w.u32(self.mesh_rtt_us)?;
        w.u32(self.mesh_rttvar_us)?;
        w.u16(self.mesh_loss_permille)
    }
}

/// `PlayerReport` body (PoP to agent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlayerReport<'a> {
    /// Shared by all parts of one report.
    pub report_id: u32,
    /// This part, from 0.
    pub part: u8,
    /// Number of parts, 1 to [`MAX_REPORT_PARTS`].
    pub parts: u8,
    /// `REPORT_*` bits; unknown bits are kept.
    pub flags: u16,
    /// At most [`MAX_SAMPLES_PER_REPORT_PART`] samples.
    pub samples: List<'a, PlayerSample>,
}

impl<'a> PlayerReport<'a> {
    /// The PoP had more samples than fit (some were dropped).
    pub const fn truncated(&self) -> bool {
        self.flags & REPORT_TRUNCATED != 0
    }

    fn check(part: u8, parts: u8, samples: usize) -> Result<(), &'static str> {
        if parts == 0 || parts > MAX_REPORT_PARTS || part >= parts {
            return Err("player report part out of range");
        }
        if samples > MAX_SAMPLES_PER_REPORT_PART {
            return Err("too many player samples in one part");
        }
        Ok(())
    }

    pub(crate) fn body_len(&self) -> usize {
        REPORT_FIXED + self.samples.encoded_len()
    }

    pub(crate) fn decode_body(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let report_id = r.u32()?;
        let part = r.u8()?;
        let parts = r.u8()?;
        let flags = r.u16()?;
        let samples = List::decode(r)?;
        Self::check(part, parts, samples.len()).map_err(DecodeError::Invalid)?;
        Ok(Self {
            report_id,
            part,
            parts,
            flags,
            samples,
        })
    }

    pub(crate) fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        Self::check(self.part, self.parts, self.samples.len()).map_err(EncodeError::Invalid)?;
        w.u32(self.report_id)?;
        w.u8(self.part)?;
        w.u8(self.parts)?;
        w.u16(self.flags)?;
        self.samples.encode(w)
    }

    /// Splits `samples` into the parts of report `report_id`, in order: at
    /// most [`MAX_SAMPLES_PER_REPORT_PART`] per part and
    /// [`MAX_SAMPLES_PER_REPORT`] in all. Samples beyond that are left out
    /// and every part is flagged [`REPORT_TRUNCATED`] (as it is when
    /// `truncated` says the caller already dropped some). No samples give
    /// one empty part.
    pub fn split(report_id: u32, samples: &'a [PlayerSample], truncated: bool) -> ReportParts<'a> {
        let kept = samples.get(..MAX_SAMPLES_PER_REPORT).unwrap_or(samples);
        let truncated = truncated || kept.len() < samples.len();
        let parts = kept.len().div_ceil(MAX_SAMPLES_PER_REPORT_PART).max(1) as u8;
        ReportParts {
            report_id,
            samples: kept,
            flags: if truncated { REPORT_TRUNCATED } else { 0 },
            part: 0,
            parts,
        }
    }
}

/// Iterator of [`PlayerReport::split`].
#[derive(Clone, Debug)]
pub struct ReportParts<'a> {
    report_id: u32,
    samples: &'a [PlayerSample],
    flags: u16,
    part: u8,
    parts: u8,
}

impl<'a> Iterator for ReportParts<'a> {
    type Item = PlayerReport<'a>;

    fn next(&mut self) -> Option<PlayerReport<'a>> {
        if self.part >= self.parts {
            return None;
        }
        let start = self.part as usize * MAX_SAMPLES_PER_REPORT_PART;
        let end = (start + MAX_SAMPLES_PER_REPORT_PART).min(self.samples.len());
        let report = PlayerReport {
            report_id: self.report_id,
            part: self.part,
            parts: self.parts,
            flags: self.flags,
            samples: List::Slice(self.samples.get(start..end).unwrap_or(&[])),
        };
        self.part += 1;
        Some(report)
    }
}
