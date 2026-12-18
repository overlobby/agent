//! PoP-to-PoP control messages (link records and announcements, peer
//! liveness and PoP-to-PoP measurement), carried in `Kind::Control`
//! envelopes on a mesh **control** session (MAC'd, lane 0: the control
//! session has exactly one sender per direction, the daemon).
//!
//! On the wire they are [`super::MeshFrame`]s: a type byte in
//! `0x20`–`0x3F`, then the body. [`MeshMessage::decode`] parses a frame;
//! types in the mesh range this version does not know decode to `None` and
//! are ignored, so version N and N+1 daemons interoperate during a rolling
//! deploy. Every body may grow at its end; readers ignore
//! trailing bytes. Records grow through the list stride ([`super::List`]).
//!
//! | Type | Name | Body |
//! |---|---|---|
//! | `0x20` | `LinkUpdate` | `update_seq` u64, record list of [`LinkRecord`] |
//! | `0x21` | `LinkUpdateAck` | `update_seq` u64 |
//! | `0x22` | `SnapshotRequest` | empty |
//! | `0x23` | `Snapshot` | `snapshot_id` u64, `part` u16, `parts` u16 (`part < parts`), record list of [`LinkRecord`] |
//! | `0x24` | `Probe` | `probe_seq` u64, `sent_us` u64 (sender's monotonic clock) |
//! | `0x25` | `ProbeReply` | `probe_seq` u64, `sent_us` u64 (both echoed), `received_us` u64 (replier's clock) |
//! | `0x26` | `RouteNack` | `agent` [32], `flags` u8 (bit 0: a record follows), then one [`LinkRecord`] if flagged: 73 bytes, or 56 from an older sender |
//! | `0x27` | `Goodbye` | `reason` u8 (0 unspecified, 1 draining, 2 shutting down) |
//! | `0x28` | `PlayerRelay` | `agent` [32], `report_id` u32, `part` u8, `parts` u8 (`part < parts <= 8`), `flags` u16 (bit 0 truncated), record list of [`PlayerSample`] (at most 30) |
//! | `0x29` | `PlayerPass` | `id` [16], `tunnel` u64, `player_addr` u32, `player_port` u16 |
//! | `0x2A` | `PlayersHere` | `tunnel` u64, `players` u16 |
//!
//! `PlayerRelay` goes from the PoP a player entered at to
//! the PoP whose link carries that player's traffic to the agent (the *via*
//! PoP), which checks it and merges the samples into its next
//! `PlayerReport` to the agent. No acknowledgement: the next relay replaces
//! the last. A daemon older than this type ignores it (`Ok(None)`).
//!
//! `PlayerPass` says that a player who entered at the sender is about to
//! arrive at the receiver over a TCP connection of the sender's, which
//! names the same `id`. It is sent more than once, because nothing
//! acknowledges it, and is good for one connection.
//!
//! `PlayersHere` goes to the PoP that new players of a tunnel are passed to
//! now, from one that still has some from before, so that they count there.
//! It is sent every second; one that is a few seconds old says nothing.
//!
//! A [`LinkRecord`] is 73 bytes. Records of the first revision are 56 bytes
//! (the list stride, or what follows a `RouteNack`); they read as hosting no
//! world (`world`, `term` and `world_flags` zero). A reader that knows only
//! the first 56 bytes skips the rest.
//!
//! | Offset | Field | Meaning |
//! |---|---|---|
//! | 0 | `agent` [32] | the agent's static public key (until the snapshot has a stable `agent_id`) |
//! | 32 | `pop` u16 | the holding PoP; must be the sender |
//! | 34 | `role` u8 | 1 active, 2 standby (the agent's latest keepalive on that link) |
//! | 35 | `flags` u8 | bit 0 usable, bit 1 withdrawn (the link is gone; delete the record) |
//! | 36 | `epoch` u64 | the agent's `link_epoch` on that link |
//! | 44 | `mtu` u16 | the link's inner MTU |
//! | 46 | `version` u64 | the holder's counter for this record; receivers keep only the newest |
//! | 54 | `agent_rtt_ms` u16 | the agent's last reported RTT to the holder, ms (0 unknown) |
//! | 56 | `world` u64 | the tunnel id of the shared world the link hosts, 0 for none |
//! | 64 | `term` u64 | that world's term the holder accepted for the link (0 with no world) |
//! | 72 | `world_flags` u8 | bit 0 the world is open; other bits are ignored |

use super::list::{List, Record, Sealed};
use super::quality::{PlayerSample, MAX_REPORT_PARTS, PLAYER_SAMPLE_LEN};
use super::{ControlMessage, MeshFrame, TYPE_MESH_FIRST, TYPE_MESH_LAST};
use crate::envelope::Header;
use crate::session::LinkRole;
use crate::wire::{ensure_len, Reader, Writer};
use crate::{DecodeError, EncodeError, MAX_DATAGRAM_LEN};
use core::net::{Ipv4Addr, SocketAddrV4};

/// `LinkUpdate` type byte.
pub const TYPE_LINK_UPDATE: u8 = 0x20;
/// `LinkUpdateAck` type byte.
pub const TYPE_LINK_UPDATE_ACK: u8 = 0x21;
/// `SnapshotRequest` type byte.
pub const TYPE_SNAPSHOT_REQUEST: u8 = 0x22;
/// `Snapshot` type byte.
pub const TYPE_SNAPSHOT: u8 = 0x23;
/// `Probe` type byte.
pub const TYPE_PROBE: u8 = 0x24;
/// `ProbeReply` type byte.
pub const TYPE_PROBE_REPLY: u8 = 0x25;
/// `RouteNack` type byte.
pub const TYPE_ROUTE_NACK: u8 = 0x26;
/// `Goodbye` type byte.
pub const TYPE_GOODBYE: u8 = 0x27;
/// `PlayerRelay` type byte.
pub const TYPE_PLAYER_RELAY: u8 = 0x28;
/// `PlayerPass` type byte.
pub const TYPE_PLAYER_PASS: u8 = 0x29;
/// `PlayersHere` type byte.
pub const TYPE_PLAYERS_HERE: u8 = 0x2a;

/// [`LinkRecord`] flag: the holder can forward on this link now.
pub const RECORD_USABLE: u8 = 1 << 0;
/// [`LinkRecord`] flag: the link is gone; receivers delete the record.
pub const RECORD_WITHDRAWN: u8 = 1 << 1;
/// [`LinkRecord`] `world_flags` bit: the world is open.
pub const WORLD_OPEN: u8 = 1 << 0;
/// `RouteNack` flag: the replier's current record follows.
pub const NACK_HAS_RECORD: u8 = 1 << 0;

/// Bytes of one [`LinkRecord`] on the wire.
pub const LINK_RECORD_LEN: usize = 73;
/// Bytes of a [`LinkRecord`] of the first revision, without the world
/// fields. Still accepted.
pub const LINK_RECORD_V1_LEN: usize = 56;

const UPDATE_FIXED: usize = 8;
const SNAPSHOT_FIXED: usize = 8 + 2 + 2;
const LIST_HEADER: usize = 3;

/// Most records that fit one `LinkUpdate` datagram.
pub const MAX_RECORDS_PER_UPDATE: usize =
    (MAX_DATAGRAM_LEN - Header::LEN - 1 - UPDATE_FIXED - LIST_HEADER) / LINK_RECORD_LEN;
/// Most records that fit one `Snapshot` part.
pub const MAX_RECORDS_PER_SNAPSHOT_PART: usize =
    (MAX_DATAGRAM_LEN - Header::LEN - 1 - SNAPSHOT_FIXED - LIST_HEADER) / LINK_RECORD_LEN;

/// `agent` [32], `report_id` u32, `part` u8, `parts` u8, `flags` u16.
const RELAY_FIXED: usize = 32 + 4 + 1 + 1 + 2;

/// Most samples in one `PlayerRelay` datagram: (1472 − 28 header − 1 type −
/// 40 fixed − 3 list header) / 46 = 30.
pub const MAX_SAMPLES_PER_RELAY_PART: usize =
    (MAX_DATAGRAM_LEN - Header::LEN - 1 - RELAY_FIXED - LIST_HEADER) / PLAYER_SAMPLE_LEN;

/// Most samples in one relay (all parts): 8 × 30 = 240.
pub const MAX_SAMPLES_PER_RELAY: usize = MAX_REPORT_PARTS as usize * MAX_SAMPLES_PER_RELAY_PART;

const _: () = assert!(MAX_SAMPLES_PER_RELAY_PART == 30);
const _: () = assert!(MAX_SAMPLES_PER_RELAY == 240);

/// [`PlayerRelay::flags`]: the entry PoP had more samples for this agent
/// than one relay carries; the rest were dropped.
pub const RELAY_TRUNCATED: u16 = 1 << 0;

/// What a PoP knows about one agent link it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkRecord {
    /// The agent's static public key.
    pub agent: [u8; 32],
    /// The holding PoP.
    pub pop: u16,
    /// Role from the agent's latest keepalive on the link.
    pub role: LinkRole,
    /// The holder can forward on the link now.
    pub usable: bool,
    /// The link is gone (the holder removed its last session).
    pub withdrawn: bool,
    /// The agent's link epoch on the link.
    pub epoch: u64,
    /// Inner MTU of the link.
    pub mtu: u16,
    /// Holder's per-record version; strictly increasing per holder boot.
    pub version: u64,
    /// The agent's RTT to the holder in ms, 0 when unknown.
    pub agent_rtt_ms: u16,
    /// The tunnel id of the shared world the link hosts, 0 for none.
    pub world: u64,
    /// The world's term the holder accepted for this link.
    pub term: u64,
    /// The world is open (`world_flags` bit 0).
    pub world_open: bool,
}

impl Sealed for LinkRecord {}
impl Record for LinkRecord {
    const WIRE_LEN: usize = LINK_RECORD_LEN;
    const MIN_WIRE_LEN: usize = LINK_RECORD_V1_LEN;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let agent = r.array::<32>()?;
        let pop = r.u16()?;
        let role = LinkRole::from_u8(r.u8()?).ok_or(DecodeError::Invalid("link role"))?;
        let flags = r.u8()?;
        let epoch = r.u64()?;
        let mtu = r.u16()?;
        let version = r.u64()?;
        let agent_rtt_ms = r.u16()?;
        // A first-revision record ends here and hosts no world.
        let (world, term, world_flags) = if r.remaining() >= LINK_RECORD_LEN - LINK_RECORD_V1_LEN {
            (r.u64()?, r.u64()?, r.u8()?)
        } else {
            (0, 0, 0)
        };
        if pop == 0 {
            return Err(DecodeError::Invalid("link record PoP id zero"));
        }
        Ok(Self {
            agent,
            pop,
            role,
            usable: flags & RECORD_USABLE != 0,
            withdrawn: flags & RECORD_WITHDRAWN != 0,
            epoch,
            mtu,
            version,
            agent_rtt_ms,
            world,
            term,
            world_open: world_flags & WORLD_OPEN != 0,
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        if self.pop == 0 {
            return Err(EncodeError::Invalid("link record PoP id zero"));
        }
        let mut w = Writer::new(out);
        w.put(&self.agent)?;
        w.u16(self.pop)?;
        w.u8(self.role as u8)?;
        let mut flags = 0;
        if self.usable {
            flags |= RECORD_USABLE;
        }
        if self.withdrawn {
            flags |= RECORD_WITHDRAWN;
        }
        w.u8(flags)?;
        w.u64(self.epoch)?;
        w.u16(self.mtu)?;
        w.u64(self.version)?;
        w.u16(self.agent_rtt_ms)?;
        w.u64(self.world)?;
        w.u64(self.term)?;
        w.u8(if self.world_open { WORLD_OPEN } else { 0 })
    }
}

/// `Probe` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Probe {
    /// Sender's probe counter.
    pub probe_seq: u64,
    /// Sender's monotonic clock, microseconds.
    pub sent_us: u64,
}

/// `ProbeReply` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProbeReply {
    /// Echoed from the probe.
    pub probe_seq: u64,
    /// Echoed from the probe.
    pub sent_us: u64,
    /// Replier's monotonic clock when the probe arrived, microseconds
    /// (informational; the clocks are not comparable).
    pub received_us: u64,
}

/// Why a peer is going away.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GoodbyeReason {
    /// Not given.
    Unspecified,
    /// The PoP is draining (it keeps the mesh but takes no new links).
    Draining,
    /// The daemon is shutting down: mark it down now.
    ShuttingDown,
    /// A value this version does not know.
    Other(u8),
}

impl GoodbyeReason {
    /// From the wire byte.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Unspecified,
            1 => Self::Draining,
            2 => Self::ShuttingDown,
            o => Self::Other(o),
        }
    }

    /// The wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::Draining => 1,
            Self::ShuttingDown => 2,
            Self::Other(o) => o,
        }
    }
}

/// `PlayerRelay` body: player samples the entry PoP passes to the via PoP
/// for one agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlayerRelay<'a> {
    /// The agent's static public key (as [`LinkRecord::agent`]).
    pub agent: [u8; 32],
    /// Shared by all parts of one relay; changes with every relay.
    pub report_id: u32,
    /// This part, from 0.
    pub part: u8,
    /// Number of parts, 1 to [`MAX_REPORT_PARTS`].
    pub parts: u8,
    /// [`RELAY_TRUNCATED`]; unknown bits are kept.
    pub flags: u16,
    /// At most [`MAX_SAMPLES_PER_RELAY_PART`] samples, each with
    /// `entry_pop` = the sender.
    pub samples: List<'a, PlayerSample>,
}

impl<'a> PlayerRelay<'a> {
    /// The sender had more samples than fit.
    pub const fn truncated(&self) -> bool {
        self.flags & RELAY_TRUNCATED != 0
    }

    fn check(part: u8, parts: u8, samples: usize) -> Result<(), &'static str> {
        if parts == 0 || parts > MAX_REPORT_PARTS || part >= parts {
            return Err("player relay part out of range");
        }
        if samples > MAX_SAMPLES_PER_RELAY_PART {
            return Err("too many player samples in one relay part");
        }
        Ok(())
    }

    /// Splits `samples` into the parts of relay `report_id` for `agent`, in
    /// order: at most [`MAX_SAMPLES_PER_RELAY_PART`] per part and
    /// [`MAX_SAMPLES_PER_RELAY`] in all. Samples beyond that are left out and
    /// every part is flagged [`RELAY_TRUNCATED`] (as it is when `truncated`
    /// says the caller already dropped some). No samples give one empty part.
    pub fn split(
        agent: [u8; 32],
        report_id: u32,
        samples: &'a [PlayerSample],
        truncated: bool,
    ) -> impl Iterator<Item = PlayerRelay<'a>> + 'a {
        let kept = samples.get(..MAX_SAMPLES_PER_RELAY).unwrap_or(samples);
        let flags = if truncated || kept.len() < samples.len() {
            RELAY_TRUNCATED
        } else {
            0
        };
        let parts = kept.len().div_ceil(MAX_SAMPLES_PER_RELAY_PART).max(1) as u8;
        (0..parts).map(move |part| {
            let start = part as usize * MAX_SAMPLES_PER_RELAY_PART;
            let end = (start + MAX_SAMPLES_PER_RELAY_PART).min(kept.len());
            PlayerRelay {
                agent,
                report_id,
                part,
                parts,
                flags,
                samples: List::Slice(kept.get(start..end).unwrap_or(&[])),
            }
        })
    }
}

/// `PlayerPass` body: a player the sender passes on to the receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlayerPass {
    /// Random, good for one connection. The sender's TCP connection starts
    /// with it.
    pub id: [u8; 16],
    /// The tunnel the player joins.
    pub tunnel: u64,
    /// The player, as the sender saw them.
    pub player: SocketAddrV4,
}

const PASS_LEN: usize = 16 + 8 + 4 + 2;

/// `PlayersHere` body: how many players of a tunnel have their connection
/// to the host at the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlayersHere {
    /// The tunnel.
    pub tunnel: u64,
    /// Its players.
    pub players: u16,
}

/// A decoded mesh control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshMessage<'a> {
    /// `0x20`: changed local link records, acknowledged by `LinkUpdateAck`.
    LinkUpdate {
        /// Per sender and peer; echoed in the ack.
        update_seq: u64,
        /// Records (at most [`MAX_RECORDS_PER_UPDATE`] per datagram).
        records: List<'a, LinkRecord>,
    },
    /// `0x21`.
    LinkUpdateAck {
        /// From the update.
        update_seq: u64,
    },
    /// `0x22`: send me your full snapshot now.
    SnapshotRequest,
    /// `0x23`: one part of a full snapshot of the sender's local links.
    Snapshot {
        /// Identifies the snapshot; parts of one snapshot share it.
        snapshot_id: u64,
        /// This part, from 0.
        part: u16,
        /// Number of parts.
        parts: u16,
        /// Records in this part.
        records: List<'a, LinkRecord>,
    },
    /// `0x24`.
    Probe(Probe),
    /// `0x25`.
    ProbeReply(ProbeReply),
    /// `0x26`: a mesh packet for `agent` arrived but this PoP holds no
    /// usable link for it.
    RouteNack {
        /// The agent.
        agent: [u8; 32],
        /// The replier's current record for it, if it has one.
        record: Option<LinkRecord>,
    },
    /// `0x27`.
    Goodbye(GoodbyeReason),
    /// `0x28`: player samples for the via PoP.
    PlayerRelay(PlayerRelay<'a>),
    /// `0x29`: a player about to arrive from the sender.
    PlayerPass(PlayerPass),
    /// `0x2A`: players the receiver must count too.
    PlayersHere(PlayersHere),
}

impl<'a> MeshMessage<'a> {
    /// The type byte.
    pub const fn msg_type(&self) -> u8 {
        match self {
            Self::LinkUpdate { .. } => TYPE_LINK_UPDATE,
            Self::LinkUpdateAck { .. } => TYPE_LINK_UPDATE_ACK,
            Self::SnapshotRequest => TYPE_SNAPSHOT_REQUEST,
            Self::Snapshot { .. } => TYPE_SNAPSHOT,
            Self::Probe(_) => TYPE_PROBE,
            Self::ProbeReply(_) => TYPE_PROBE_REPLY,
            Self::RouteNack { .. } => TYPE_ROUTE_NACK,
            Self::Goodbye(_) => TYPE_GOODBYE,
            Self::PlayerRelay(_) => TYPE_PLAYER_RELAY,
            Self::PlayerPass(_) => TYPE_PLAYER_PASS,
            Self::PlayersHere(_) => TYPE_PLAYERS_HERE,
        }
    }

    /// Encoded body length (without the type byte).
    pub fn body_len(&self) -> usize {
        match self {
            Self::LinkUpdate { records, .. } => UPDATE_FIXED + records.encoded_len(),
            Self::LinkUpdateAck { .. } => 8,
            Self::SnapshotRequest => 0,
            Self::Snapshot { records, .. } => SNAPSHOT_FIXED + records.encoded_len(),
            Self::Probe(_) => 16,
            Self::ProbeReply(_) => 24,
            Self::RouteNack { record, .. } => 32 + 1 + record.map_or(0, |_| LINK_RECORD_LEN),
            Self::Goodbye(_) => 1,
            Self::PlayerRelay(p) => RELAY_FIXED + p.samples.encoded_len(),
            Self::PlayerPass(_) => PASS_LEN,
            Self::PlayersHere(_) => 8 + 2,
        }
    }

    /// Decodes a mesh frame. `Ok(None)` for a type in the mesh range this
    /// version does not know (ignore it).
    pub fn decode(frame: MeshFrame<'a>) -> Result<Option<Self>, DecodeError> {
        if !(TYPE_MESH_FIRST..=TYPE_MESH_LAST).contains(&frame.msg_type) {
            return Err(DecodeError::UnknownType(frame.msg_type));
        }
        let mut r = Reader::new(frame.body);
        Ok(Some(match frame.msg_type {
            TYPE_LINK_UPDATE => Self::LinkUpdate {
                update_seq: r.u64()?,
                records: List::decode(&mut r)?,
            },
            TYPE_LINK_UPDATE_ACK => Self::LinkUpdateAck {
                update_seq: r.u64()?,
            },
            TYPE_SNAPSHOT_REQUEST => Self::SnapshotRequest,
            TYPE_SNAPSHOT => {
                let snapshot_id = r.u64()?;
                let part = r.u16()?;
                let parts = r.u16()?;
                if part >= parts {
                    return Err(DecodeError::Invalid("snapshot part out of range"));
                }
                Self::Snapshot {
                    snapshot_id,
                    part,
                    parts,
                    records: List::decode(&mut r)?,
                }
            }
            TYPE_PROBE => Self::Probe(Probe {
                probe_seq: r.u64()?,
                sent_us: r.u64()?,
            }),
            TYPE_PROBE_REPLY => Self::ProbeReply(ProbeReply {
                probe_seq: r.u64()?,
                sent_us: r.u64()?,
                received_us: r.u64()?,
            }),
            TYPE_ROUTE_NACK => {
                let agent = r.array::<32>()?;
                let flags = r.u8()?;
                let record = if flags & NACK_HAS_RECORD != 0 {
                    // 73 bytes, or exactly 56 from a sender of the first
                    // revision. Anything between is neither.
                    let len = match r.remaining() {
                        n if n >= LINK_RECORD_LEN => LINK_RECORD_LEN,
                        LINK_RECORD_V1_LEN => LINK_RECORD_V1_LEN,
                        _ => return Err(DecodeError::Invalid("route nack record length")),
                    };
                    Some(LinkRecord::read(r.bytes(len)?)?)
                } else {
                    None
                };
                Self::RouteNack { agent, record }
            }
            TYPE_GOODBYE => Self::Goodbye(GoodbyeReason::from_u8(r.u8()?)),
            TYPE_PLAYER_RELAY => {
                let agent = r.array::<32>()?;
                let report_id = r.u32()?;
                let part = r.u8()?;
                let parts = r.u8()?;
                let flags = r.u16()?;
                let samples = List::decode(&mut r)?;
                PlayerRelay::check(part, parts, samples.len()).map_err(DecodeError::Invalid)?;
                Self::PlayerRelay(PlayerRelay {
                    agent,
                    report_id,
                    part,
                    parts,
                    flags,
                    samples,
                })
            }
            TYPE_PLAYER_PASS => Self::PlayerPass(PlayerPass {
                id: r.array()?,
                tunnel: r.u64()?,
                player: SocketAddrV4::new(Ipv4Addr::from(r.u32()?), r.u16()?),
            }),
            TYPE_PLAYERS_HERE => Self::PlayersHere(PlayersHere {
                tunnel: r.u64()?,
                players: r.u16()?,
            }),
            _ => return Ok(None),
        }))
    }

    /// Encodes the body (without the type byte) into `out`; returns its
    /// length.
    pub fn encode_body(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let len = self.body_len();
        if 1 + len > MAX_DATAGRAM_LEN - Header::LEN {
            return Err(EncodeError::TooLong);
        }
        ensure_len(out, len)?;
        let mut w = Writer::new(out);
        match self {
            Self::LinkUpdate {
                update_seq,
                records,
            } => {
                w.u64(*update_seq)?;
                records.encode(&mut w)?;
            }
            Self::LinkUpdateAck { update_seq } => w.u64(*update_seq)?,
            Self::SnapshotRequest => {}
            Self::Snapshot {
                snapshot_id,
                part,
                parts,
                records,
            } => {
                if part >= parts {
                    return Err(EncodeError::Invalid("snapshot part out of range"));
                }
                w.u64(*snapshot_id)?;
                w.u16(*part)?;
                w.u16(*parts)?;
                records.encode(&mut w)?;
            }
            Self::Probe(p) => {
                w.u64(p.probe_seq)?;
                w.u64(p.sent_us)?;
            }
            Self::ProbeReply(p) => {
                w.u64(p.probe_seq)?;
                w.u64(p.sent_us)?;
                w.u64(p.received_us)?;
            }
            Self::RouteNack { agent, record } => {
                w.put(agent)?;
                match record {
                    Some(rec) => {
                        w.u8(NACK_HAS_RECORD)?;
                        let mut b = [0u8; LINK_RECORD_LEN];
                        rec.write(&mut b)?;
                        w.put(&b)?;
                    }
                    None => w.u8(0)?,
                }
            }
            Self::Goodbye(r) => w.u8(r.as_u8())?,
            Self::PlayerRelay(p) => {
                PlayerRelay::check(p.part, p.parts, p.samples.len()).map_err(EncodeError::Invalid)?;
                w.put(&p.agent)?;
                w.u32(p.report_id)?;
                w.u8(p.part)?;
                w.u8(p.parts)?;
                w.u16(p.flags)?;
                p.samples.encode(&mut w)?;
            }
            Self::PlayerPass(p) => {
                w.put(&p.id)?;
                w.u64(p.tunnel)?;
                w.u32(u32::from(*p.player.ip()))?;
                w.u16(p.player.port())?;
            }
            Self::PlayersHere(p) => {
                w.u64(p.tunnel)?;
                w.u16(p.players)?;
            }
        }
        Ok(w.pos())
    }

    /// Encodes the message as an authenticated control datagram on a mesh
    /// control session (`seq` in lane 0) and seals its MAC. `scratch` holds
    /// the body while the datagram is written to `out`; both need
    /// [`MAX_DATAGRAM_LEN`] bytes at most.
    pub fn encode_packet(
        &self,
        session: u64,
        seq: crate::seq::Seq,
        key: &[u8; crate::MAC_KEY_LEN],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let n = self.encode_body(scratch)?;
        let body = scratch
            .get(..n)
            .ok_or(EncodeError::BufferTooSmall { needed: n })?;
        let msg = ControlMessage::Mesh(MeshFrame {
            msg_type: self.msg_type(),
            body,
        });
        super::encode_authenticated(&msg, session, seq, key, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seq::{Seq, LANE_AGENT};

    fn rec(n: u8) -> LinkRecord {
        LinkRecord {
            agent: [n; 32],
            pop: 2,
            role: if n.is_multiple_of(2) {
                LinkRole::Active
            } else {
                LinkRole::Standby
            },
            usable: true,
            withdrawn: n == 3,
            epoch: 1_765_000_000_000 + u64::from(n),
            mtu: 1400,
            version: u64::from(n) * 10,
            agent_rtt_ms: 17,
            world: if n == 4 { 0x0102_0304_0506_0708 } else { 0 },
            term: if n == 4 { 9 } else { 0 },
            world_open: n == 4,
        }
    }

    /// The record as a writer of the first revision encoded it.
    fn v1_bytes(r: &LinkRecord) -> [u8; LINK_RECORD_V1_LEN] {
        let mut b = [0u8; LINK_RECORD_LEN];
        r.write(&mut b).unwrap();
        b[..LINK_RECORD_V1_LEN].try_into().unwrap()
    }

    fn samples(recs: &[LinkRecord]) -> std::vec::Vec<MeshMessage<'_>> {
        vec![
            MeshMessage::LinkUpdate {
                update_seq: 9,
                records: List::Slice(recs),
            },
            MeshMessage::LinkUpdate {
                update_seq: 10,
                records: List::empty(),
            },
            MeshMessage::LinkUpdateAck { update_seq: 9 },
            MeshMessage::SnapshotRequest,
            MeshMessage::Snapshot {
                snapshot_id: 7,
                part: 1,
                parts: 3,
                records: List::Slice(recs),
            },
            MeshMessage::Probe(Probe {
                probe_seq: 1,
                sent_us: 2,
            }),
            MeshMessage::ProbeReply(ProbeReply {
                probe_seq: 1,
                sent_us: 2,
                received_us: 3,
            }),
            MeshMessage::RouteNack {
                agent: [9; 32],
                record: Some(rec(4)),
            },
            MeshMessage::RouteNack {
                agent: [9; 32],
                record: None,
            },
            MeshMessage::Goodbye(GoodbyeReason::ShuttingDown),
            MeshMessage::Goodbye(GoodbyeReason::Other(9)),
            MeshMessage::PlayerRelay(PlayerRelay {
                agent: [7; 32],
                report_id: 11,
                part: 1,
                parts: 2,
                flags: RELAY_TRUNCATED,
                samples: List::Slice(&SAMPLES),
            }),
            MeshMessage::PlayerRelay(PlayerRelay {
                agent: [7; 32],
                report_id: 12,
                part: 0,
                parts: 1,
                flags: 0,
                samples: List::empty(),
            }),
            MeshMessage::PlayerPass(PlayerPass {
                id: [0x5c; 16],
                tunnel: 42,
                player: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 18), 43000),
            }),
            MeshMessage::PlayersHere(PlayersHere { tunnel: 42, players: 7 }),
        ]
    }

    const SAMPLES: [PlayerSample; 2] = [
        PlayerSample {
            player_rtt_us: 31_200,
            ..PlayerSample::new(
                core::net::SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 18), 43000),
                core::net::SocketAddrV4::new(core::net::Ipv4Addr::new(203, 0, 113, 35), 30002),
                6,
                2,
                1,
            )
        },
        PlayerSample::new(
            core::net::SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 34), 5000),
            core::net::SocketAddrV4::new(core::net::Ipv4Addr::new(203, 0, 113, 35), 30001),
            17,
            2,
            1,
        ),
    ];

    #[test]
    fn every_message_round_trips_through_a_frame() {
        let recs = [rec(1), rec(2), rec(3), rec(4)];
        for m in samples(&recs) {
            let mut body = [0u8; MAX_DATAGRAM_LEN];
            let n = m.encode_body(&mut body).unwrap();
            assert_eq!(n, m.body_len(), "{m:?}");
            let frame = MeshFrame {
                msg_type: m.msg_type(),
                body: &body[..n],
            };
            assert_eq!(MeshMessage::decode(frame).unwrap(), Some(m));
            // Prefixes never panic; trailing bytes are ignored.
            for cut in 0..n {
                let _ = MeshMessage::decode(MeshFrame {
                    msg_type: m.msg_type(),
                    body: &body[..cut],
                });
            }
            let mut longer = body[..n].to_vec();
            longer.extend_from_slice(&[0xaa; 5]);
            assert_eq!(
                MeshMessage::decode(MeshFrame {
                    msg_type: m.msg_type(),
                    body: &longer
                })
                .unwrap(),
                Some(m)
            );
            if n > 0 {
                assert_eq!(
                    m.encode_body(&mut body[..n - 1]),
                    Err(EncodeError::BufferTooSmall { needed: n })
                );
            }
        }
    }

    #[test]
    fn unknown_mesh_types_are_ignored_not_errors() {
        // 0x28 to 0x2a were unknown at first, and decoded to `None` like
        // these do now: an older daemon ignores them.
        for t in 0x2b..=0x3f {
            assert_eq!(
                MeshMessage::decode(MeshFrame {
                    msg_type: t,
                    body: &[1, 2, 3]
                }),
                Ok(None)
            );
        }
        assert!(MeshMessage::decode(MeshFrame {
            msg_type: 0x1f,
            body: &[]
        })
        .is_err());
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut b = [0u8; LINK_RECORD_LEN];
        rec(1).write(&mut b).unwrap();
        let mut bad_role = b;
        bad_role[34] = 3;
        assert!(LinkRecord::read(&bad_role).is_err());
        let mut zero_pop = b;
        zero_pop[32] = 0;
        zero_pop[33] = 0;
        assert!(LinkRecord::read(&zero_pop).is_err());
        assert!(LinkRecord { pop: 0, ..rec(1) }.write(&mut b).is_err());
        // part >= parts.
        let body = [0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2, 0, 0, 56];
        assert!(MeshMessage::decode(MeshFrame {
            msg_type: TYPE_SNAPSHOT,
            body: &body
        })
        .is_err());
        let s = MeshMessage::Snapshot {
            snapshot_id: 1,
            part: 2,
            parts: 2,
            records: List::empty(),
        };
        assert!(s.encode_body(&mut [0u8; 64]).is_err());
    }

    #[test]
    fn longer_records_from_a_newer_writer_are_read() {
        // A list with stride 77: four extra bytes per record are skipped.
        let mut body = std::vec::Vec::new();
        body.extend_from_slice(&5u64.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.push(77);
        for n in [1, 4] {
            let mut b = [0u8; LINK_RECORD_LEN];
            rec(n).write(&mut b).unwrap();
            body.extend_from_slice(&b);
            body.extend_from_slice(&[0xee; 4]);
        }
        let m = MeshMessage::decode(MeshFrame {
            msg_type: TYPE_LINK_UPDATE,
            body: &body,
        })
        .unwrap()
        .unwrap();
        let MeshMessage::LinkUpdate { records, .. } = m else {
            panic!("{m:?}")
        };
        assert_eq!(
            records.iter().collect::<std::vec::Vec<_>>(),
            vec![rec(1), rec(4)]
        );
        // A stride shorter than the first revision's is refused.
        body[10] = 55;
        assert!(MeshMessage::decode(MeshFrame {
            msg_type: TYPE_LINK_UPDATE,
            body: &body
        })
        .is_err());
    }

    #[test]
    fn world_fields_are_at_the_end_of_the_record() {
        let r = rec(4);
        let mut b = [0u8; LINK_RECORD_LEN];
        r.write(&mut b).unwrap();
        assert_eq!(&b[56..64], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&b[64..72], &9u64.to_be_bytes());
        assert_eq!(b[72], WORLD_OPEN);
        // Unknown flag bits are ignored.
        b[72] = 0xfe;
        assert!(!LinkRecord::read(&b).unwrap().world_open);
        // The first 56 bytes are what a first-revision writer sends for the
        // same link, and they read as no world.
        let old = LinkRecord::read(&v1_bytes(&r)).unwrap();
        assert_eq!(
            old,
            LinkRecord {
                world: 0,
                term: 0,
                world_open: false,
                ..r
            }
        );
        // Between 56 and 73 bytes: the world fields are not there.
        assert_eq!(LinkRecord::read(&b[..72]).unwrap(), old);
        assert!(LinkRecord::read(&b[..55]).is_err());
    }

    /// A list body as an older writer sends it: `count` u16, `stride` 56.
    fn v1_list(recs: &[LinkRecord]) -> std::vec::Vec<u8> {
        let mut body = std::vec::Vec::new();
        body.extend_from_slice(&(recs.len() as u16).to_be_bytes());
        body.push(LINK_RECORD_V1_LEN as u8);
        for r in recs {
            body.extend_from_slice(&v1_bytes(r));
        }
        body
    }

    #[test]
    fn old_and_new_strides_interoperate() {
        let recs = [rec(1), rec(4)];
        let no_world: std::vec::Vec<_> = recs
            .iter()
            .map(|r| LinkRecord {
                world: 0,
                term: 0,
                world_open: false,
                ..*r
            })
            .collect();
        // Old writer, new reader: LinkUpdate and Snapshot with stride 56.
        let mut update = 5u64.to_be_bytes().to_vec();
        update.extend_from_slice(&v1_list(&recs));
        let mut snapshot = 7u64.to_be_bytes().to_vec();
        snapshot.extend_from_slice(&[0, 0, 0, 1]);
        snapshot.extend_from_slice(&v1_list(&recs));
        for (t, body) in [(TYPE_LINK_UPDATE, &update), (TYPE_SNAPSHOT, &snapshot)] {
            let m = MeshMessage::decode(MeshFrame { msg_type: t, body }).unwrap().unwrap();
            let records = match m {
                MeshMessage::LinkUpdate { records, .. } | MeshMessage::Snapshot { records, .. } => {
                    records
                }
                _ => panic!("{m:?}"),
            };
            assert_eq!(records.iter().collect::<std::vec::Vec<_>>(), no_world);
        }
        // New writer, old reader: stride 73, and the first 56 bytes of each
        // record are the old record.
        let m = MeshMessage::LinkUpdate {
            update_seq: 5,
            records: List::Slice(&recs),
        };
        let mut body = [0u8; 512];
        let n = m.encode_body(&mut body).unwrap();
        assert_eq!(body[10], LINK_RECORD_LEN as u8);
        for (i, r) in recs.iter().enumerate() {
            let at = 11 + i * LINK_RECORD_LEN;
            assert_eq!(body[at..at + LINK_RECORD_V1_LEN], v1_bytes(r));
        }
        assert_eq!(n, 11 + 2 * LINK_RECORD_LEN);

        // RouteNack: an old sender's 56-byte record; a new sender's 73,
        // whose first 56 bytes an old reader takes.
        let mut nack = [9u8; 32].to_vec();
        nack.push(NACK_HAS_RECORD);
        nack.extend_from_slice(&v1_bytes(&recs[1]));
        assert_eq!(
            MeshMessage::decode(MeshFrame {
                msg_type: TYPE_ROUTE_NACK,
                body: &nack
            })
            .unwrap(),
            Some(MeshMessage::RouteNack {
                agent: [9; 32],
                record: Some(no_world[1])
            })
        );
        let new = MeshMessage::RouteNack {
            agent: [9; 32],
            record: Some(recs[1]),
        };
        let n = new.encode_body(&mut body).unwrap();
        assert_eq!(n, 33 + LINK_RECORD_LEN);
        assert_eq!(body[..33 + LINK_RECORD_V1_LEN], nack[..]);
        // A record cut short of 56 bytes is refused.
        assert!(MeshMessage::decode(MeshFrame {
            msg_type: TYPE_ROUTE_NACK,
            body: &nack[..nack.len() - 1]
        })
        .is_err());
        // So is one of 57 to 72 bytes: neither revision's, and not to be read
        // as the first.
        let mut full = [9u8; 32].to_vec();
        full.push(NACK_HAS_RECORD);
        full.extend_from_slice(&body[33..33 + LINK_RECORD_LEN]);
        for len in LINK_RECORD_V1_LEN + 1..LINK_RECORD_LEN {
            assert!(
                MeshMessage::decode(MeshFrame {
                    msg_type: TYPE_ROUTE_NACK,
                    body: &full[..33 + len]
                })
                .is_err(),
                "{len}"
            );
        }
    }

    #[test]
    fn player_relays_split_into_full_parts_that_fit_one_datagram() {
        let many = std::vec![SAMPLES[0]; MAX_SAMPLES_PER_RELAY + 3];
        let parts: std::vec::Vec<_> = PlayerRelay::split([1; 32], 5, &many, false).collect();
        assert_eq!(parts.len(), usize::from(MAX_REPORT_PARTS));
        assert!(parts.iter().all(|p| p.truncated() && p.parts == 8 && p.report_id == 5));
        assert_eq!(parts.iter().map(|p| p.samples.len()).sum::<usize>(), MAX_SAMPLES_PER_RELAY);
        let one: std::vec::Vec<_> = PlayerRelay::split([1; 32], 6, &many[..30], false).collect();
        assert_eq!(one.len(), 1);
        assert!(!one[0].truncated());
        let none: std::vec::Vec<_> = PlayerRelay::split([1; 32], 7, &[], false).collect();
        assert_eq!((none.len(), none[0].samples.len()), (1, 0));
        let key = [3u8; 16];
        let mut scratch = [0u8; MAX_DATAGRAM_LEN];
        let mut out = [0u8; MAX_DATAGRAM_LEN];
        let m = MeshMessage::PlayerRelay(parts[0]);
        let n = m
            .encode_packet(77, Seq::new(LANE_AGENT, 1).unwrap(), &key, &mut scratch, &mut out)
            .unwrap();
        assert!(n <= MAX_DATAGRAM_LEN);
        let ControlMessage::Mesh(f) = super::super::decode_packet(&out[..n]).unwrap().message else {
            panic!()
        };
        assert_eq!(MeshMessage::decode(f).unwrap(), Some(m));
        // 31 in one part does not encode; a decoder refuses bad part numbers.
        let over = MeshMessage::PlayerRelay(PlayerRelay {
            samples: List::Slice(&many[..31]),
            ..parts[0]
        });
        assert!(over.encode_body(&mut scratch).is_err());
        let bad = MeshMessage::PlayerRelay(PlayerRelay { part: 8, ..parts[0] });
        assert!(bad.encode_body(&mut scratch).is_err());
        let mut body = [0u8; 64];
        let n = MeshMessage::PlayerRelay(none[0]).encode_body(&mut body).unwrap();
        body[37] = 0; // parts = 0
        assert!(MeshMessage::decode(MeshFrame {
            msg_type: TYPE_PLAYER_RELAY,
            body: &body[..n]
        })
        .is_err());
    }

    #[test]
    fn full_updates_and_snapshot_parts_fit_one_datagram() {
        assert_eq!(MAX_RECORDS_PER_UPDATE, 19);
        assert_eq!(MAX_RECORDS_PER_SNAPSHOT_PART, 19);
        let recs = std::vec![rec(1); MAX_RECORDS_PER_UPDATE];
        let key = [3u8; 16];
        let mut scratch = [0u8; MAX_DATAGRAM_LEN];
        let mut out = [0u8; MAX_DATAGRAM_LEN];
        for m in [
            MeshMessage::LinkUpdate {
                update_seq: u64::MAX,
                records: List::Slice(&recs),
            },
            MeshMessage::Snapshot {
                snapshot_id: u64::MAX,
                part: 0,
                parts: 1,
                records: List::Slice(&recs),
            },
        ] {
            let n = m
                .encode_packet(
                    77,
                    Seq::new(LANE_AGENT, 1).unwrap(),
                    &key,
                    &mut scratch,
                    &mut out,
                )
                .unwrap();
            assert!(n <= MAX_DATAGRAM_LEN);
            let pkt = super::super::decode_packet(&out[..n]).unwrap();
            crate::mac::verify(&key, &out[..n]).unwrap();
            let ControlMessage::Mesh(f) = pkt.message else {
                panic!()
            };
            assert_eq!(MeshMessage::decode(f).unwrap(), Some(m));
        }
        let too_many = std::vec![rec(1); MAX_RECORDS_PER_UPDATE + 1];
        let m = MeshMessage::LinkUpdate {
            update_seq: 1,
            records: List::Slice(&too_many),
        };
        assert!(m
            .encode_packet(
                77,
                Seq::new(LANE_AGENT, 1).unwrap(),
                &key,
                &mut scratch,
                &mut out
            )
            .is_err());
    }
}
