//! One authenticated UDP link to one PoP.
//!
//! Sans-IO: the runtime feeds datagrams and the current time in and sends
//! whatever [`Link::take_outbox`] returns on the link's own socket. All
//! timing comes from `now` arguments, so the state machine is unit-tested
//! deterministically.
//!
//! ```text
//! Idle ─▶ Discovering (Ping, only when the PoP id is not known yet)
//!      ─▶ Handshaking ─▶ Up ◀─▶ (suspect: acks late) ─▶ Backoff ─▶ Handshaking
//!                     └▶ Refused (unknown key, suspended, version) ─▶ Backoff (long)
//! Up ─▶ Closed (deselected or shutting down)
//! ```

use std::collections::VecDeque;
use std::net::SocketAddrV4;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use overlobby_proto::control::{
    self, ControlMessage, ErrorMsg, Keepalive, MtuProbe, Ping, SessionInfoRequest, TunnelList,
    TunnelListAssembler,
};
use overlobby_proto::envelope::{Envelope, EnvelopeError, Header, Kind};
use overlobby_proto::handshake::{AgentHello, AgentInitiator, HandshakeError, Outcome, Refusal, Tai64N};
use overlobby_proto::keys::{PublicKey, StaticSecret};
use overlobby_proto::rand::SecureRandom;
use overlobby_proto::replay::LaneReplay;
use overlobby_proto::seq::{self, SeqCounter, LANE_AGENT, LANE_DAEMON};
use overlobby_proto::session::{KeepaliveTiming, LinkRole, REKEY_INTERVAL_MS, RETIRE_GRACE_MS};
use overlobby_proto::version::VersionSet;
use overlobby_proto::{mac, mtu, MAX_DATAGRAM_LEN};

use crate::time::Ms;

/// Where a link goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopTarget {
    /// PoP id; `None` for a `--edge` target, learned from its `Pong`.
    pub id: Option<u16>,
    pub addr: SocketAddrV4,
    pub key: PublicKey,
    pub name: String,
}

/// Everything a link needs from the agent that is not its own state.
pub struct Ctx<'a> {
    pub identity: &'a StaticSecret,
    pub rng: &'a mut dyn SecureRandom,
    pub wall: SystemTime,
    pub tai: &'a mut TaiSource,
    pub agent_version: &'a str,
}

/// Hands out strictly increasing TAI64N timestamps even if the wall clock
/// stands still or steps back while running.
#[derive(Debug, Default)]
pub struct TaiSource {
    last: Option<(u64, u32)>,
}

impl TaiSource {
    /// Goes on after the last one of the previous run, as [`Self::text`]
    /// wrote it: PoPs ignore an older one, so a clock that was set back
    /// would keep this computer out. The runtime keeps the text.
    pub fn resume(text: Option<&str>) -> Self {
        let last = text.and_then(|t| {
            let (s, n) = t.trim().split_once('.')?;
            Some((s.parse().ok()?, n.parse().ok().filter(|n| *n < 1_000_000_000)?))
        });
        Self { last }
    }

    /// The last one handed out, to resume from; `None`: none yet.
    pub fn text(&self) -> Option<String> {
        self.last.map(|(s, n)| format!("{s}.{n}\n"))
    }

    pub fn next(&mut self, wall: SystemTime) -> Tai64N {
        let d = wall.duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut cur = (d.as_secs(), d.subsec_nanos());
        if let Some(last) = self.last {
            if cur <= last {
                cur = if last.1 + 1 >= 1_000_000_000 {
                    (last.0 + 1, 0)
                } else {
                    (last.0, last.1 + 1)
                };
            }
        }
        self.last = Some(cur);
        Tai64N::from_unix(cur.0, cur.1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Discovering,
    Handshaking,
    Up,
    Backoff,
    Refused,
    /// Or not started yet.
    Closed,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovering => "discovering",
            Self::Handshaking => "handshaking",
            Self::Up => "up",
            Self::Backoff => "backoff",
            Self::Refused => "refused",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownReason {
    /// No authenticated packet within the role's dead-after time.
    Silent,
    /// Handshake attempts timed out.
    HandshakeTimeout,
    /// The PoP closed the session.
    ClosedByPop(control::CloseReason),
    /// The PoP refused to renew the session of a link that was up.
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Up,
    Down(DownReason),
    Refused(Refusal),
    /// The PoP's envelope versions do not include ours: update required.
    UpdateRequired(VersionSet),
    TunnelList(TunnelList),
    Draining(bool),
    PopId(u16),
    MtuChanged(u16),
    /// One part of a `PlayerReport` from this PoP.
    /// Authenticated like every control message: session MAC, daemon lane,
    /// replay window.
    PlayerReport(crate::quality::Report),
}

/// What a received datagram turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Rx<'a> {
    Nothing,
    /// A player's inner packet (`ToAgent`).
    Data(&'a [u8]),
    Dropped(Drop),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Drop {
    Malformed,
    BadVersion,
    BadMac,
    Replay,
    UnknownSession,
    Unexpected,
}

impl Drop {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadVersion => "bad_version",
            Self::BadMac => "bad_mac",
            Self::Replay => "replay",
            Self::UnknownSession => "unknown_session",
            Self::Unexpected => "unexpected",
        }
    }
}

struct Session {
    id: u64,
    key: [u8; 16],
    tx: SeqCounter,
    rx: LaneReplay<2>,
    established: Ms,
}

impl Session {
    fn new(id: u64, key: [u8; 16], now: Ms) -> Self {
        Self {
            id,
            key,
            tx: SeqCounter::new(LANE_AGENT),
            rx: LaneReplay::new(),
            established: now,
        }
    }
}

struct Pending {
    init: AgentInitiator,
    attempts: u32,
    last_sent: Ms,
    rekey: bool,
}

/// Exponential backoff with jitter and a cap, so a fleet
/// of agents does not stampede a PoP that comes back.
#[derive(Clone, Copy, Debug, Default)]
struct Backoff {
    attempt: u32,
}

impl Backoff {
    fn next_delay(&mut self, base: Ms, cap: Ms, rng: &mut dyn SecureRandom) -> Ms {
        let exp = base.saturating_mul(1u64 << self.attempt.min(16)).min(cap);
        self.attempt = self.attempt.saturating_add(1);
        let mut b = [0u8; 2];
        let r = if rng.fill(&mut b).is_ok() { u16::from_le_bytes(b) } else { 0 };
        // 50% to 150% of the nominal delay: a PoP that shuts down closes all
        // its links at once, and their retries must not arrive together.
        exp * (500 + u64::from(r) % 1001) / 1000
    }

    fn reset(&mut self) {
        self.attempt = 0;
    }
}

const HANDSHAKE_RETRY_MS: Ms = 1_000;
const HANDSHAKE_ATTEMPTS: u32 = 5;
/// Attempts per round once [`FULL_ROUNDS`] rounds in a row have failed: the
/// PoP is down rather than losing packets.
const HANDSHAKE_ATTEMPTS_LATER: u32 = 2;
const FULL_ROUNDS: u32 = 3;
const PING_RETRY_MS: Ms = 1_000;
const INFO_RETRY_MS: Ms = 1_000;
/// `SessionInfoRequest`s kept in flight while pulling a long tunnel list:
/// each page that arrives asks for the next missing one.
const INFO_WINDOW: usize = 8;
const MTU_PROBE_WAIT_MS: Ms = 1_500;
const REKEY_RETRY_MS: Ms = 30_000;
const BACKOFF_BASE_MS: Ms = 1_000;
const BACKOFF_CAP_MS: Ms = 30_000;
const REFUSED_BASE_MS: Ms = 10_000;
const REFUSED_CAP_MS: Ms = 120_000;
/// After a claim the PoPs learn the key within seconds, so for this long a
/// refused link asks again this often.
const CLAIMED_HURRY_MS: Ms = 60_000;
const CLAIMED_RETRY_MS: Ms = 3_000;
/// Keepalive loss is worked out over this many settled keepalives: ones
/// that were answered, or had [`LOSS_WAIT_MS`] to be.
const LOSS_WINDOW: u32 = 32;
/// An unanswered keepalive counts as lost after this long, not before: its
/// answer may still be on the way.
const LOSS_WAIT_MS: Ms = 2_000;
/// Most keepalives waiting for an answer (the oldest counts as lost beyond
/// it). At the default interval about 8 fit in [`LOSS_WAIT_MS`].
const LOSS_MAX_WAITING: usize = 256;

/// Keepalive loss of one connection.
#[derive(Default)]
struct KeepaliveLoss {
    /// Send times, oldest first; they come back in the answers.
    waiting: VecDeque<Ms>,
    answered: u32,
    lost: u32,
    /// Of the last full window.
    permille: u16,
    /// Answered and lost since the link was made.
    total: (u64, u64),
}

impl KeepaliveLoss {
    /// For a new connection: only the totals stay.
    fn restart(&mut self) {
        *self = Self {
            total: self.total,
            ..Self::default()
        };
    }

    fn sent(&mut self, now: Ms) {
        if self.waiting.len() >= LOSS_MAX_WAITING {
            self.waiting.pop_front();
            self.settle(false);
        }
        self.waiting.push_back(now);
    }

    /// The keepalive sent at `sent` was answered. Late and repeated answers
    /// find nothing waiting and change nothing.
    fn answered(&mut self, sent: Ms) {
        if let Some(i) = self.waiting.iter().position(|t| *t == sent) {
            self.waiting.remove(i);
            self.settle(true);
        }
    }

    fn expire(&mut self, now: Ms) {
        while self.waiting.front().is_some_and(|t| now.saturating_sub(*t) >= LOSS_WAIT_MS) {
            self.waiting.pop_front();
            self.settle(false);
        }
    }

    fn settle(&mut self, answered: bool) {
        if answered {
            self.answered += 1;
            self.total.0 += 1;
        } else {
            self.lost += 1;
            self.total.1 += 1;
        }
        let settled = self.answered + self.lost;
        if settled >= LOSS_WINDOW {
            self.permille = (self.lost * 1000 / settled) as u16;
            self.answered = 0;
            self.lost = 0;
        }
    }
}

/// How often both links are asked while the active one is silent.
const CHECK_EVERY_MS: Ms = 125;
/// An answer this much later than usual, at least, is a late one.
const CHECK_LATE_US: u32 = 50_000;

/// Whether the link answers while the active one is silent, see
/// [`Link::start_check`].
struct Check {
    /// Questions and whether they were answered in time, oldest first. The
    /// manager ends a check within seconds, so this stays short.
    asked: Vec<(Ms, bool)>,
    /// Longest round trip that is not late; `None` if none is known.
    in_time_us: Option<u32>,
    /// Any answer, late ones too.
    answered: bool,
}

struct MtuProbing {
    started: Ms,
    first_id: u32,
    best: Option<u16>,
    /// The inner MTU if no probe is answered.
    otherwise: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub keepalives_sent: u64,
    pub handshakes: u64,
    pub drops: std::collections::BTreeMap<Drop, u64>,
}

/// The round trips of the last half minute, to compare two links by. One a
/// second counts, because the active link is asked more often.
#[derive(Clone, Debug, Default)]
pub struct RecentRtt {
    us: VecDeque<u32>,
    last: Ms,
}

impl RecentRtt {
    const KEPT: usize = 30;
    const EVERY_MS: Ms = 1_000;
    /// One very slow answer counts for no more than this over the quickest.
    const SLOWEST_US: u32 = 500_000;

    fn add(&mut self, now: Ms, us: u32) {
        if !self.us.is_empty() && now.saturating_sub(self.last) < Self::EVERY_MS {
            return;
        }
        self.last = now;
        self.us.truncate(Self::KEPT - 1);
        self.us.push_front(us);
    }

    /// The quickest and the average.
    fn measured(&self) -> Option<(u64, u64)> {
        let quickest = *self.us.iter().min()?;
        let most = quickest.saturating_add(Self::SLOWEST_US);
        let sum: u64 = self.us.iter().map(|&us| u64::from(us.min(most))).sum();
        Some((u64::from(quickest), sum / self.us.len() as u64))
    }

    /// Clearly quicker on average, which congestion and loss at a PoP show
    /// in. How much is clear goes by the quickest answer, the distance: an
    /// unsteady line makes both averages high.
    pub fn clearly_better_than(&self, other: &Self) -> bool {
        match (self.measured(), other.measured()) {
            (Some((quickest, average)), Some((_, theirs))) => average + quickest / 4 + 5_000 < theirs,
            _ => false,
        }
    }
}

pub struct Link {
    pub target: PopTarget,
    state: State,
    role: LinkRole,
    epoch: u64,
    session: Option<Session>,
    retiring: Option<(Session, Ms)>,
    pending: Option<Pending>,
    timing: KeepaliveTiming,
    /// When the PoP's silence began to count: its last packet, or later (see
    /// [`Link::set_role`] and [`Link::poll_up`]).
    silent_from: Ms,
    /// The one extra wait per silence for a computer that stalled was used.
    stall_excused: bool,
    check: Option<Check>,
    /// Stay up although the PoP is silent, see [`Link::hold`].
    held: bool,
    last_ka: Ms,
    up_since: Option<Ms>,
    next_try: Ms,
    backoff: Backoff,
    ping: Option<(u64, Ms)>,
    srtt_us: Option<u32>,
    /// RTT variation (RFC 6298), from the same samples as `srtt_us`.
    rttvar_us: Option<u32>,
    recent: RecentRtt,
    loss: KeepaliveLoss,
    inner_mtu: u16,
    mtu_default: u16,
    probing: Option<MtuProbing>,
    probe_ids: u32,
    mtu_report_since_us: Option<u64>,
    assembler: TunnelListAssembler,
    have_config: Option<u64>,
    want_config: Option<u64>,
    info_last_req: Option<Ms>,
    /// Next page index the pull may ask for (see `INFO_WINDOW`).
    info_cursor: u16,
    rekey_hold_until: Ms,
    /// See [`CLAIMED_HURRY_MS`].
    hurry_until: Ms,
    draining: bool,
    reflexive: Option<SocketAddrV4>,
    refused: Option<Refusal>,
    down_since: Option<Ms>,
    outbox: VecDeque<Vec<u8>>,
    events: Vec<Event>,
    pub counters: Counters,
}

impl Link {
    pub fn new(target: PopTarget, role: LinkRole, epoch: u64) -> Self {
        Self {
            target,
            state: State::Closed,
            role,
            epoch,
            session: None,
            retiring: None,
            pending: None,
            timing: KeepaliveTiming::DEFAULT,
            silent_from: 0,
            stall_excused: false,
            check: None,
            held: false,
            last_ka: 0,
            up_since: None,
            next_try: 0,
            backoff: Backoff::default(),
            ping: None,
            srtt_us: None,
            rttvar_us: None,
            recent: RecentRtt::default(),
            loss: KeepaliveLoss::default(),
            inner_mtu: mtu::DEFAULT_INNER_MTU,
            mtu_default: mtu::DEFAULT_INNER_MTU,
            probing: None,
            probe_ids: 0,
            mtu_report_since_us: None,
            assembler: TunnelListAssembler::new(),
            have_config: None,
            want_config: None,
            info_last_req: None,
            info_cursor: 0,
            rekey_hold_until: 0,
            hurry_until: 0,
            draining: false,
            reflexive: None,
            refused: None,
            down_since: None,
            outbox: VecDeque::new(),
            events: Vec::new(),
            counters: Counters::default(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn is_up(&self) -> bool {
        self.state == State::Up
    }

    pub fn pop_id(&self) -> Option<u16> {
        self.target.id
    }

    pub fn srtt_us(&self) -> Option<u32> {
        self.srtt_us
    }

    /// The round trips to compare this link by.
    pub fn recent(&self) -> &RecentRtt {
        &self.recent
    }

    pub fn rttvar_us(&self) -> Option<u32> {
        self.rttvar_us
    }

    pub fn loss_permille(&self) -> u16 {
        self.loss.permille
    }

    /// Keepalives answered and lost since the link was made.
    pub fn keepalive_totals(&self) -> (u64, u64) {
        self.loss.total
    }

    pub fn inner_mtu(&self) -> u16 {
        self.inner_mtu
    }

    pub fn draining(&self) -> bool {
        self.draining
    }

    pub fn reflexive(&self) -> Option<SocketAddrV4> {
        self.reflexive
    }

    pub fn refusal(&self) -> Option<Refusal> {
        self.refused
    }

    pub fn down_since(&self) -> Option<Ms> {
        self.down_since
    }

    #[cfg(test)]
    pub fn session_id(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.id)
    }

    pub fn take_outbox(&mut self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.outbox.drain(..)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn drop_count(&mut self, d: Drop) -> Rx<'static> {
        *self.counters.drops.entry(d).or_default() += 1;
        Rx::Dropped(d)
    }

    /// Starts (or restarts) the link.
    pub fn start(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        self.backoff.reset();
        // Down from now, not from the agent's start: the manager replaces
        // links that have been down for a while.
        self.down_since = Some(now);
        self.begin(now, ctx);
    }

    /// Rounds of handshakes that failed since the link was last up.
    pub fn failed_rounds(&self) -> u32 {
        self.backoff.attempt
    }

    /// Continues the backoff of the link this one replaces. Call after
    /// [`Link::start`].
    pub fn continue_backoff(&mut self, failed_rounds: u32) {
        self.backoff.attempt = failed_rounds;
    }

    fn begin(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        if self.target.id.is_none() {
            self.state = State::Discovering;
            self.send_ping(now, ctx);
        } else {
            self.state = State::Handshaking;
            self.send_handshake(now, ctx, false, 0);
        }
    }

    fn send_ping(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        let mut b = [0u8; 8];
        if ctx.rng.fill(&mut b).is_err() {
            return;
        }
        let nonce = u64::from_le_bytes(b);
        let mut out = [0u8; 64];
        if let Ok(n) = control::encode_unauthenticated(&ControlMessage::Ping(Ping::new(nonce)), &mut out) {
            self.outbox.push_back(out[..n].to_vec());
            self.ping = Some((nonce, now));
        }
    }

    fn send_handshake(&mut self, now: Ms, ctx: &mut Ctx<'_>, rekey: bool, attempts: u32) {
        let Some(pop_id) = self.target.id else { return };
        let hello = AgentHello {
            timestamp: ctx.tai.next(ctx.wall),
            versions: VersionSet::SUPPORTED,
            agent_version: ctx.agent_version.to_string(),
            role: self.role,
            link_epoch: self.epoch,
            capabilities: 0,
        };
        match AgentInitiator::start(ctx.identity, &self.target.key, pop_id, &hello, ctx.rng) {
            Ok((init, msg)) => {
                self.outbox.push_back(msg);
                self.counters.handshakes += 1;
                self.pending = Some(Pending {
                    init,
                    attempts: attempts + 1,
                    last_sent: now,
                    rekey,
                });
            }
            Err(e) => tracing::warn!(pop = pop_id, "could not build handshake: {e}"),
        }
    }

    fn enter_backoff(&mut self, now: Ms, ctx: &mut Ctx<'_>, refused: bool) {
        self.state = if refused { State::Refused } else { State::Backoff };
        self.session = None;
        self.retiring = None;
        self.pending = None;
        self.probing = None;
        self.end_check();
        self.up_since = None;
        self.down_since.get_or_insert(now);
        let delay = if refused && now < self.hurry_until {
            CLAIMED_RETRY_MS
        } else if refused {
            self.backoff.next_delay(REFUSED_BASE_MS, REFUSED_CAP_MS, ctx.rng)
        } else {
            self.backoff.next_delay(BACKOFF_BASE_MS, BACKOFF_CAP_MS, ctx.rng)
        };
        self.next_try = now + delay;
    }

    /// Changes the link's role and epoch and announces it at once with a
    /// keepalive.
    pub fn set_role(&mut self, now: Ms, role: LinkRole, epoch: u64) {
        let changed = self.role != role || self.epoch != epoch;
        if role == LinkRole::Active && self.role != role {
            // A standby hears from its PoP only once a second, so the active
            // link's shorter limit starts now, not at the last answer.
            self.silent_from = self.silent_from.max(now);
        }
        self.role = role;
        self.epoch = epoch;
        if changed && self.state == State::Up {
            self.send_keepalive(now);
        }
    }

    /// The agent was just claimed: a refusal is about to be out of date.
    pub fn claimed(&mut self, now: Ms) {
        self.hurry_until = now + CLAIMED_HURRY_MS;
        if self.state == State::Refused {
            self.backoff.reset();
            self.next_try = now;
        }
    }

    /// The way to the PoP may be another one now, with another MTU.
    pub fn path_changed(&mut self, now: Ms) {
        if self.state == State::Up {
            // Twice: a lost probe would make the MTU smaller than it is.
            self.start_mtu_probe(now, self.inner_mtu, 2);
        }
    }

    /// How long the PoP has been silent, and how long it may be.
    pub fn silence(&self, now: Ms) -> (Ms, Ms) {
        (now.saturating_sub(self.silent_from), Ms::from(self.timing.dead_after_ms(self.role)))
    }

    /// The silence after which the active link is compared with the standby:
    /// early enough to know the answer when the link may be given up.
    pub fn doubt_after(dead_after: Ms) -> Ms {
        dead_after * 2 / 3
    }

    /// Asks the PoP every [`CHECK_EVERY_MS`] until [`Link::end_check`].
    pub fn start_check(&mut self) {
        if self.check.is_none() && self.state == State::Up {
            let late = self.rttvar_us.unwrap_or(0).saturating_mul(4).max(CHECK_LATE_US);
            self.check = Some(Check {
                asked: Vec::new(),
                in_time_us: self.srtt_us.map(|s| s.saturating_add(late)),
                answered: false,
            });
        }
    }

    pub fn end_check(&mut self) {
        self.check = None;
        self.held = false;
    }

    /// Two questions in a row were answered in time.
    pub fn answers_well(&self) -> bool {
        self.check.as_ref().is_some_and(|c| c.asked.windows(2).any(|w| w[0].1 && w[1].1))
    }

    /// Something was answered since the check began, if late or not always.
    pub fn answers(&self) -> bool {
        self.check.as_ref().is_some_and(|c| c.answered)
    }

    /// Whether the link stays up although its PoP is silent, because the
    /// other one is no better. Until the check ends.
    pub fn hold(&mut self, held: bool) {
        self.held = held;
    }

    fn heard(&mut self, now: Ms) {
        self.silent_from = now;
        self.stall_excused = false;
    }

    fn send_control(&mut self, msg: &ControlMessage<'_>) -> bool {
        let Some(s) = self.session.as_mut() else { return false };
        let Ok(seq) = s.tx.next_seq() else { return false };
        let mut out = vec![0u8; MAX_DATAGRAM_LEN];
        match control::encode_authenticated(msg, s.id, seq, &s.key, &mut out) {
            Ok(n) => {
                out.truncate(n);
                self.outbox.push_back(out);
                true
            }
            Err(e) => {
                tracing::debug!("control encode failed: {e}");
                false
            }
        }
    }

    fn send_keepalive(&mut self, now: Ms) {
        if self.send_keepalive_message(now) {
            self.last_ka = now;
            self.counters.keepalives_sent += 1;
            self.loss.sent(now);
        }
    }

    fn send_keepalive_message(&mut self, now: Ms) -> bool {
        let ka = Keepalive {
            active: self.role == LinkRole::Active,
            link_epoch: self.epoch,
            agent_time_us: now.saturating_mul(1000),
            rtt_us: self.srtt_us.unwrap_or(0),
            loss_permille: self.loss.permille,
            inner_mtu: self.mtu_report_since_us.map(|_| self.inner_mtu),
            rttvar_us: self.rttvar_us,
        };
        let sent = self.send_control(&ControlMessage::Keepalive(ka));
        if let Some(c) = self.check.as_mut().filter(|_| sent) {
            c.asked.push((now, false));
        }
        sent
    }

    fn request_info(&mut self, now: Ms) {
        let missing = self.assembler.missing_pages();
        let pages: Vec<u16> = if missing.is_empty() { vec![0] } else { missing.into_iter().take(INFO_WINDOW).collect() };
        self.info_cursor = pages.last().map_or(0, |p| p.saturating_add(1));
        for page in pages {
            self.send_control(&ControlMessage::SessionInfoRequest(SessionInfoRequest { page }));
        }
        self.info_last_req = Some(now);
    }

    /// A page arrived and the list is still incomplete: ask for the next
    /// missing page past the ones already asked for, so a long list arrives
    /// at the round-trip rate with `INFO_WINDOW` requests in flight. Lost
    /// pages are asked for again by the `INFO_RETRY_MS` timer.
    fn request_next_page(&mut self, now: Ms) {
        let cursor = self.info_cursor;
        let Some(page) = self.assembler.missing_pages().into_iter().find(|p| *p >= cursor) else {
            return;
        };
        self.info_cursor = page.saturating_add(1);
        self.send_control(&ControlMessage::SessionInfoRequest(SessionInfoRequest { page }));
        self.info_last_req = Some(now);
    }

    fn start_mtu_probe(&mut self, now: Ms, otherwise: u16, copies: usize) {
        let first_id = self.probe_ids;
        for (i, m) in std::iter::repeat_n(mtu::PROBE_LADDER.iter().enumerate(), copies).flatten() {
            let size = mtu::probe_size_for_inner_mtu(*m);
            let probe = MtuProbe {
                probe_id: first_id + i as u32,
                size,
            };
            self.send_control(&ControlMessage::MtuProbe(probe));
        }
        self.probe_ids = self.probe_ids.wrapping_add(mtu::PROBE_LADDER.len() as u32);
        self.probing = Some(MtuProbing {
            started: now,
            first_id,
            best: None,
            otherwise,
        });
    }

    /// Sends a `Close` and stops. Used when the link is deselected and on
    /// shutdown.
    pub fn close(&mut self, reason: control::CloseReason) {
        if self.session.is_some() {
            self.send_control(&ControlMessage::Close(reason));
        }
        self.session = None;
        self.retiring = None;
        self.pending = None;
        self.state = State::Closed;
        self.up_since = None;
    }

    /// Sends a status report on this link.
    pub fn send_status(&mut self, report: &control::StatusReport<'_>) -> bool {
        self.state == State::Up && self.send_control(&ControlMessage::StatusReport(*report))
    }

    /// Wraps a reply (inner IP packet) as `FromAgent` into `out`; returns
    /// the datagram length, or `None` if the link has no session.
    pub fn seal_data(&mut self, inner: &[u8], out: &mut [u8]) -> Option<usize> {
        if self.state != State::Up {
            return None;
        }
        let s = self.session.as_mut()?;
        let seq = s.tx.next_seq().ok()?;
        let header = Header::authenticated(Kind::FromAgent, 0, s.id, seq.to_wire());
        let n = Envelope::write(&header, inner, out).ok()?;
        mac::seal(&s.key, out.get_mut(..n)?).ok()?;
        self.counters.tx_bytes += inner.len() as u64;
        Some(n)
    }

    /// Timers. Call at least by [`Link::next_wakeup`].
    pub fn poll(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        match self.state {
            State::Closed => {}
            State::Discovering => {
                if self.ping.is_none_or(|(_, t)| now.saturating_sub(t) >= PING_RETRY_MS) {
                    self.send_ping(now, ctx);
                }
            }
            State::Backoff | State::Refused => {
                if now >= self.next_try {
                    self.begin(now, ctx);
                }
            }
            State::Handshaking => self.poll_handshake(now, ctx),
            State::Up => self.poll_up(now, ctx),
        }
    }

    fn poll_handshake(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        let Some(p) = &self.pending else {
            self.send_handshake(now, ctx, false, 0);
            return;
        };
        if now.saturating_sub(p.last_sent) < HANDSHAKE_RETRY_MS {
            return;
        }
        let (attempts, rekey) = (p.attempts, p.rekey);
        let most = if self.backoff.attempt < FULL_ROUNDS { HANDSHAKE_ATTEMPTS } else { HANDSHAKE_ATTEMPTS_LATER };
        if attempts >= most {
            self.pending = None;
            if rekey {
                // Keep the working session; try the rekey again later.
                self.rekey_hold_until = now + REKEY_RETRY_MS;
            } else {
                self.refused = None;
                self.enter_backoff(now, ctx, false);
                self.events.push(Event::Down(DownReason::HandshakeTimeout));
            }
        } else {
            self.send_handshake(now, ctx, rekey, attempts);
        }
    }

    fn poll_up(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        let dead_after = Ms::from(self.timing.dead_after_ms(self.role));
        let interval = Ms::from(self.timing.interval_ms(self.role));
        let silent = now.saturating_sub(self.silent_from);
        // Our own keepalive is overdue, so this computer stalled, not the
        // PoP: its packets may be waiting to be read, and it keeps the link
        // for twice `dead_after`.
        let stalled = now.saturating_sub(self.last_ka) >= 2 * interval;
        if silent > dead_after && stalled && !self.stall_excused && silent <= 2 * dead_after {
            self.stall_excused = true;
            self.silent_from = now;
        } else if silent > dead_after && !self.held {
            tracing::info!(pop = self.target.id, "link silent for {silent} ms: down");
            self.enter_backoff(now, ctx, false);
            self.events.push(Event::Down(DownReason::Silent));
            return;
        }
        self.loss.expire(now);
        if now.saturating_sub(self.last_ka) >= interval {
            self.send_keepalive(now);
        }
        if self.check.as_ref().is_some_and(|c| c.asked.last().is_none_or(|(t, _)| now.saturating_sub(*t) >= CHECK_EVERY_MS)) {
            // Not counted as loss: asking more often just when packets are
            // lost would make the figure too high.
            self.send_keepalive_message(now);
        }
        if let Some((_, until)) = &self.retiring {
            if now >= *until {
                self.retiring = None;
            }
        }
        if let Some(p) = &self.probing {
            if now.saturating_sub(p.started) >= MTU_PROBE_WAIT_MS {
                let (best, otherwise) = (p.best, p.otherwise);
                self.probing = None;
                let new = best.unwrap_or(otherwise).clamp(mtu::MIN_INNER_MTU, mtu::MAX_INNER_MTU);
                if best.is_none() {
                    tracing::warn!(pop = self.target.id, "no MTU probe was answered; using {new}");
                }
                if new != self.inner_mtu {
                    self.inner_mtu = new;
                    self.events.push(Event::MtuChanged(new));
                }
                self.mtu_report_since_us = Some(now.saturating_mul(1000));
                self.send_keepalive(now);
            }
        }
        let want = match (self.want_config, self.have_config) {
            (Some(w), Some(h)) => w != h,
            (_, None) => true,
            _ => false,
        };
        if want && self.info_last_req.is_none_or(|t| now.saturating_sub(t) >= INFO_RETRY_MS) {
            self.request_info(now);
        }
        let rekey_due = self
            .session
            .as_ref()
            .is_some_and(|s| now >= s.established + REKEY_INTERVAL_MS || s.tx.needs_rekey());
        if self.pending.is_none() && rekey_due && now >= self.rekey_hold_until {
            tracing::debug!(pop = self.target.id, "rekeying");
            self.send_handshake(now, ctx, true, 0);
        } else if let Some(p) = &self.pending {
            if p.rekey && now.saturating_sub(p.last_sent) >= HANDSHAKE_RETRY_MS {
                self.poll_handshake(now, ctx);
            }
        }
    }

    /// When [`Link::poll`] next needs to run.
    pub fn next_wakeup(&self, now: Ms) -> Ms {
        let soon = now + 1_000;
        match self.state {
            State::Closed => now + 60_000,
            State::Discovering => self.ping.map_or(now, |(_, t)| t + PING_RETRY_MS),
            State::Backoff | State::Refused => self.next_try,
            State::Handshaking => self.pending.as_ref().map_or(now, |p| p.last_sent + HANDSHAKE_RETRY_MS),
            State::Up => {
                let mut t = self.last_ka + Ms::from(self.timing.interval_ms(self.role));
                let dead_after = Ms::from(self.timing.dead_after_ms(self.role));
                if !self.held {
                    t = t.min(self.silent_from + dead_after + 1);
                }
                if let Some(c) = &self.check {
                    t = t.min(c.asked.last().map_or(now, |(t, _)| t + CHECK_EVERY_MS));
                } else if self.role == LinkRole::Active {
                    t = t.min(self.silent_from + Self::doubt_after(dead_after));
                }
                if let Some(p) = &self.probing {
                    t = t.min(p.started + MTU_PROBE_WAIT_MS);
                }
                if let Some(p) = &self.pending {
                    t = t.min(p.last_sent + HANDSHAKE_RETRY_MS);
                }
                if let Some(r) = self.info_last_req {
                    if self.want_config != self.have_config || self.have_config.is_none() {
                        t = t.min(r + INFO_RETRY_MS);
                    }
                }
                if let Some(s) = &self.session {
                    t = t.min((s.established + REKEY_INTERVAL_MS).max(self.rekey_hold_until));
                }
                t.min(soon.max(now))
            }
        }
    }

    /// Handles one datagram received on this link's socket.
    pub fn on_datagram<'a>(&mut self, now: Ms, ctx: &mut Ctx<'_>, buf: &'a [u8]) -> Rx<'a> {
        let env = match Envelope::parse(buf) {
            Ok(e) => e,
            Err(EnvelopeError::UnsupportedVersion(_)) => return self.drop_count(Drop::BadVersion),
            Err(_) => {
                // A version-1 Error is the one message that must be read
                // whatever else fails.
                if let Ok(ErrorMsg::UnsupportedVersion { supported }) = control::decode_error_packet(buf) {
                    return self.on_version_error(supported);
                }
                return self.drop_count(Drop::Malformed);
            }
        };
        if env.header.is_unauthenticated() {
            return self.on_unauthenticated(now, ctx, buf);
        }
        // Authenticated: find the session, verify the MAC, then replay.
        let sid = env.header.session;
        let sess = match (&mut self.session, &mut self.retiring) {
            (Some(s), _) if s.id == sid => s,
            (_, Some((s, _))) if s.id == sid => s,
            _ => return self.drop_count(Drop::UnknownSession),
        };
        if mac::verify(&sess.key, buf).is_err() {
            return self.drop_count(Drop::BadMac);
        }
        // Both directions share the session key, so our own packets sent back
        // to us pass the MAC. Only what a PoP sends may touch the replay
        // window or count as a sign of life: player packets, which we never
        // send (from XDP, or on the daemon lane when the PoP relays them),
        // and control on the daemon lane (our own all leave on lane 0).
        let from_pop = match env.kind {
            Kind::ToAgent => true,
            Kind::Control => seq::lane(env.header.seq) == LANE_DAEMON,
            _ => false,
        };
        if !from_pop {
            return self.drop_count(Drop::Unexpected);
        }
        if sess.rx.check_and_mark(env.header.seq).is_err() {
            return self.drop_count(Drop::Replay);
        }
        self.heard(now);
        match env.kind {
            Kind::ToAgent => {
                self.counters.rx_bytes += env.payload.len() as u64;
                Rx::Data(env.payload)
            }
            Kind::Control => {
                match ControlMessage::decode(env.payload) {
                    Ok(msg) => self.on_control(now, ctx, msg),
                    Err(_) => return self.drop_count(Drop::Malformed),
                }
                Rx::Nothing
            }
            _ => self.drop_count(Drop::Unexpected),
        }
    }

    fn on_version_error(&mut self, supported: VersionSet) -> Rx<'static> {
        // Unauthenticated: only believed while we are waiting for this PoP
        // to answer a handshake, and it never tears down a session.
        if self.state == State::Handshaking && self.session.is_none() {
            self.events.push(Event::UpdateRequired(supported));
        }
        Rx::Nothing
    }

    fn on_unauthenticated<'a>(&mut self, now: Ms, ctx: &mut Ctx<'_>, buf: &'a [u8]) -> Rx<'a> {
        let pkt = match control::decode_packet(buf) {
            Ok(p) => p,
            Err(_) => return self.drop_count(Drop::Malformed),
        };
        match pkt.message {
            ControlMessage::Pong(p) => {
                if self.state == State::Discovering && self.ping.is_some_and(|(n, _)| n == p.nonce) && p.pop_id != 0 {
                    self.target.id = Some(p.pop_id);
                    self.events.push(Event::PopId(p.pop_id));
                    self.ping = None;
                    self.state = State::Handshaking;
                    self.send_handshake(now, ctx, false, 0);
                }
                Rx::Nothing
            }
            ControlMessage::HandshakeResp(_) => {
                self.on_handshake_resp(now, ctx, buf);
                Rx::Nothing
            }
            ControlMessage::Error(ErrorMsg::UnsupportedVersion { supported }) => self.on_version_error(supported),
            _ => self.drop_count(Drop::Unexpected),
        }
    }

    fn on_handshake_resp(&mut self, now: Ms, ctx: &mut Ctx<'_>, buf: &[u8]) {
        let Some(p) = self.pending.as_mut() else { return };
        let rekey = p.rekey;
        let outcome = match p.init.read_response(buf) {
            Ok(o) => o,
            Err(
                HandshakeError::SenderIndexMismatch
                | HandshakeError::Packet(_)
                | HandshakeError::UnexpectedMessage,
            ) => {
                // Not ours (or spoofed): the handshake stays pending.
                return;
            }
            Err(e) => {
                // A reply that fails to decrypt or authenticate (forged or
                // corrupted) is ignored: the initiator stays usable and the
                // genuine reply can still complete it until the retry timer
                // sends a fresh message 1.
                tracing::debug!(pop = self.target.id, "handshake response rejected: {e}");
                return;
            }
        };
        self.pending = None;
        match outcome {
            Outcome::Accepted(w) => {
                if w.version != overlobby_proto::VERSION {
                    tracing::warn!(pop = self.target.id, "PoP chose envelope version {}", w.version);
                    self.events.push(Event::UpdateRequired(VersionSet::single(w.version)));
                    self.enter_backoff(now, ctx, true);
                    if rekey {
                        self.events.push(Event::Down(DownReason::Refused));
                    }
                    return;
                }
                let new = Session::new(w.session.id, *w.session.key.as_bytes(), now);
                if rekey {
                    if let Some(old) = self.session.take() {
                        self.retiring = Some((old, now + RETIRE_GRACE_MS));
                    }
                    // The PoP starts every session at the default MTU: tell
                    // it ours again, until it acknowledges it.
                    self.mtu_report_since_us = Some(now.saturating_mul(1000));
                }
                self.session = Some(new);
                self.timing = if w.keepalive.is_sane() { w.keepalive } else { KeepaliveTiming::DEFAULT };
                self.mtu_default = w.mtu_default.clamp(mtu::MIN_INNER_MTU, mtu::MAX_INNER_MTU);
                self.reflexive = w.reflexive.or(self.reflexive);
                self.want_config = Some(w.config_version);
                self.heard(now);
                self.refused = None;
                if !rekey {
                    // What the last connection left unanswered says nothing
                    // about this one.
                    self.loss.restart();
                }
                // The first authenticated packet confirms the session at the
                // PoP.
                self.send_keepalive(now);
                if !rekey {
                    self.state = State::Up;
                    self.up_since = Some(now);
                    self.recent = RecentRtt::default();
                    self.down_since = None;
                    self.backoff.reset();
                    self.inner_mtu = self.mtu_default;
                    self.have_config = None;
                    self.assembler = TunnelListAssembler::new();
                    self.request_info(now);
                    self.start_mtu_probe(now, self.mtu_default, 1);
                    self.events.push(Event::Up);
                }
            }
            Outcome::Refused(Refusal::Draining) if rekey => {
                // It refuses every handshake while it drains, but the
                // working session goes on: try the rekey again later.
                tracing::debug!(pop = self.target.id, "rekey refused: the PoP is draining");
                self.rekey_hold_until = now + REKEY_RETRY_MS;
                if !self.draining {
                    self.draining = true;
                    self.events.push(Event::Draining(true));
                }
            }
            Outcome::Refused(r) => {
                tracing::warn!(pop = self.target.id, "PoP refused the agent: {r:?}");
                self.refused = Some(r);
                match r {
                    Refusal::Draining => {
                        self.draining = true;
                        self.events.push(Event::Draining(true));
                        self.enter_backoff(now, ctx, false);
                    }
                    Refusal::UnsupportedVersion { pop_versions } => {
                        self.events.push(Event::UpdateRequired(pop_versions));
                        self.enter_backoff(now, ctx, true);
                    }
                    _ => {
                        self.events.push(Event::Refused(r));
                        if rekey {
                            // Our key was removed while the old session ran.
                            self.session = None;
                        }
                        self.enter_backoff(now, ctx, true);
                    }
                }
                if rekey {
                    self.events.push(Event::Down(DownReason::Refused));
                }
            }
        }
    }

    fn on_control(&mut self, now: Ms, ctx: &mut Ctx<'_>, msg: ControlMessage<'_>) {
        match msg {
            ControlMessage::KeepaliveAck(a) => {
                self.loss.answered(a.agent_time_us / 1000);
                let now_us = now.saturating_mul(1000);
                if a.agent_time_us <= now_us {
                    let sample = (now_us - a.agent_time_us).min(u64::from(u32::MAX)) as u32;
                    if let Some(c) = self.check.as_mut() {
                        if let Some(q) = c.asked.iter_mut().find(|(t, _)| *t == a.agent_time_us / 1000) {
                            q.1 = c.in_time_us.is_none_or(|l| sample <= l);
                            c.answered = true;
                        }
                    }
                    self.recent.add(now, sample);
                    // RFC 6298 2.2 and 2.3: RTTVAR before SRTT, from the
                    // old SRTT.
                    self.rttvar_us = Some(match (self.srtt_us, self.rttvar_us) {
                        (Some(s), Some(v)) => ((u64::from(v) * 3 + u64::from(s.abs_diff(sample))) / 4) as u32,
                        _ => sample / 2,
                    });
                    self.srtt_us = Some(match self.srtt_us {
                        None => sample,
                        Some(s) => ((u64::from(s) * 7 + u64::from(sample)) / 8) as u32,
                    });
                }
                if let Some(since) = self.mtu_report_since_us {
                    if a.agent_time_us >= since {
                        self.mtu_report_since_us = None;
                    }
                }
                if a.draining != self.draining {
                    self.draining = a.draining;
                    self.events.push(Event::Draining(a.draining));
                }
                if let Some(old) = self.reflexive.replace(a.reflexive).filter(|o| *o != a.reflexive) {
                    // The PoP followed us.
                    tracing::info!(pop = self.target.id, "public address changed to {}", a.reflexive);
                    if old.ip() != a.reflexive.ip() {
                        self.path_changed(now);
                    }
                }
                if self.have_config != Some(a.config_version) {
                    self.want_config = Some(a.config_version);
                }
            }
            ControlMessage::SessionInfo(info) => {
                let before = self.assembler.config_version();
                let done = self.assembler.add(&info);
                if self.assembler.config_version() != before {
                    // A new list version: start the pull from its first page.
                    self.info_cursor = 0;
                }
                if let Some(list) = done {
                    let v = list.config_version;
                    if self.have_config.is_none_or(|h| v >= h) {
                        self.have_config = Some(v);
                        self.want_config = Some(self.want_config.map_or(v, |w| w.max(v)));
                        // Taken as had, so it is not pulled again and again.
                        if crate::tunnels::within_limits(&list) {
                            self.events.push(Event::TunnelList(list));
                        } else {
                            tracing::warn!(pop = self.target.id, endpoints = list.endpoints.len(), pools = list.pools.len(), "ignoring a tunnel list that is too long");
                        }
                    }
                } else if self.assembler.config_version() == Some(info.config_version) {
                    self.request_next_page(now);
                }
            }
            ControlMessage::MtuProbeAck(a) => {
                if let Some(p) = self.probing.as_mut() {
                    let n = mtu::PROBE_LADDER.len() as u32;
                    if a.probe_id.wrapping_sub(p.first_id) < n {
                        let m = mtu::inner_mtu_for_probe_size(a.size).min(mtu::MAX_INNER_MTU);
                        p.best = Some(p.best.map_or(m, |b| b.max(m)));
                    }
                }
            }
            ControlMessage::PlayerReport(r) => {
                self.events.push(Event::PlayerReport(crate::quality::Report::from_wire(&r)));
            }
            ControlMessage::Close(reason) => {
                tracing::info!(pop = self.target.id, "PoP closed the session: {reason:?}");
                if reason == control::CloseReason::Suspended {
                    self.refused = Some(Refusal::Suspended);
                    self.events.push(Event::Refused(Refusal::Suspended));
                    self.enter_backoff(now, ctx, true);
                } else {
                    if reason == control::CloseReason::Draining {
                        self.draining = true;
                        self.events.push(Event::Draining(true));
                    }
                    self.enter_backoff(now, ctx, false);
                }
                self.events.push(Event::Down(DownReason::ClosedByPop(reason)));
            }
            _ => {
                *self.counters.drops.entry(Drop::Unexpected).or_default() += 1;
            }
        }
    }

    /// Time the link has been continuously up.
    pub fn up_for(&self, now: Ms) -> Option<Duration> {
        self.up_since.map(|t| Duration::from_millis(now.saturating_sub(t)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use overlobby_proto::control::{EndpointRecord, KeepaliveAck, PoolAddress, StatusReport};
    use overlobby_proto::handshake::{read_agent_init, AgentWelcome, SessionGrant};
    use overlobby_proto::keys::StaticKeypair;
    use overlobby_proto::seq::Seq;

    /// Deterministic randomness for tests only.
    pub struct TestRng(pub u64);
    impl SecureRandom for TestRng {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), overlobby_proto::rand::RandomError> {
            for b in dest {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    /// A minimal in-memory PoP for driving one link.
    pub struct MiniPop {
        pub key: StaticKeypair,
        pub id: u16,
        pub session: Option<(u64, [u8; 16])>,
        tx: SeqCounter,
        data_tx: SeqCounter,
        pub last_keepalive: Option<Keepalive>,
        pub timing: KeepaliveTiming,
        pub config_version: u64,
        pub refuse: Option<Refusal>,
        pub draining: bool,
        pub status_reports: usize,
        pub probes: Vec<u16>,
        pub max_probe: u16,
        pub endpoints: u16,
    }

    impl MiniPop {
        pub fn new(id: u16, rng: &mut TestRng) -> Self {
            Self {
                key: StaticKeypair::generate(rng).unwrap(),
                id,
                session: None,
                tx: SeqCounter::new(LANE_DAEMON),
                data_tx: SeqCounter::new(0),
                last_keepalive: None,
                timing: KeepaliveTiming::DEFAULT,
                config_version: 3,
                refuse: None,
                draining: false,
                status_reports: 0,
                probes: Vec::new(),
                max_probe: 1472,
                endpoints: 1,
            }
        }

        pub fn target(&self) -> PopTarget {
            PopTarget {
                id: Some(self.id),
                addr: "192.0.2.1:7844".parse().unwrap(),
                key: self.key.public(),
                name: format!("pop{}", self.id),
            }
        }

        fn auth(&mut self, msg: &ControlMessage<'_>) -> Vec<u8> {
            let (sid, key) = self.session.unwrap();
            let mut out = vec![0u8; MAX_DATAGRAM_LEN];
            let n = control::encode_authenticated(msg, sid, self.tx.next_seq().unwrap(), &key, &mut out).unwrap();
            out.truncate(n);
            out
        }

        /// One part of a player report, authenticated on the daemon lane.
        pub fn player_report(&mut self, samples: &[control::PlayerSample]) -> Vec<u8> {
            let r = control::PlayerReport {
                report_id: 9,
                part: 0,
                parts: 1,
                flags: 0,
                samples: control::List::Slice(samples),
            };
            self.auth(&ControlMessage::PlayerReport(r))
        }

        pub fn data(&mut self, inner: &[u8]) -> Vec<u8> {
            let seq = self.data_tx.next_seq().unwrap().to_wire();
            self.seal_data(inner, seq)
        }

        /// Player data from the daemon (the Minecraft relay), which shares
        /// the control lane.
        pub fn relayed(&mut self, inner: &[u8]) -> Vec<u8> {
            let seq = self.tx.next_seq().unwrap().to_wire();
            self.seal_data(inner, seq)
        }

        fn seal_data(&self, inner: &[u8], seq: u64) -> Vec<u8> {
            let (sid, key) = self.session.unwrap();
            let h = Header::authenticated(Kind::ToAgent, 0, sid, seq);
            let mut out = vec![0u8; MAX_DATAGRAM_LEN];
            let n = Envelope::write(&h, inner, &mut out).unwrap();
            out.truncate(n);
            mac::seal(&key, &mut out).unwrap();
            out
        }

        /// Answers what the agent sent; returns the PoP's replies.
        pub fn handle(&mut self, rng: &mut TestRng, agent: &PublicKey, pkt: &[u8]) -> Vec<Vec<u8>> {
            let env = Envelope::parse(pkt).unwrap();
            if env.header.is_unauthenticated() {
                let cp = control::decode_packet(pkt).unwrap();
                return match cp.message {
                    ControlMessage::HandshakeInit(_) => {
                        let inc = read_agent_init(self.key.secret(), self.id, pkt).unwrap();
                        assert_eq!(inc.agent_key(), *agent);
                        if let Some(r) = self.refuse {
                            return vec![inc.refuse(r, rng).unwrap()];
                        }
                        let grant = SessionGrant::generate(rng, |_| false).unwrap();
                        self.session = Some((grant.id, *grant.key.as_bytes()));
                        self.tx = SeqCounter::new(LANE_DAEMON);
                        self.data_tx = SeqCounter::new(0);
                        let mut w = AgentWelcome::new(grant, 1);
                        w.keepalive = self.timing;
                        w.config_version = self.config_version;
                        vec![inc.accept(&w, rng).unwrap()]
                    }
                    ControlMessage::Ping(p) => {
                        let mut out = [0u8; 64];
                        let n = control::encode_unauthenticated(
                            &ControlMessage::Pong(control::Pong { nonce: p.nonce, pop_id: self.id, draining: false }),
                            &mut out,
                        )
                        .unwrap();
                        vec![out[..n].to_vec()]
                    }
                    _ => vec![],
                };
            }
            let Some((sid, key)) = self.session else { return vec![] };
            if env.header.session != sid || mac::verify(&key, pkt).is_err() {
                return vec![];
            }
            if env.kind != Kind::Control {
                return vec![];
            }
            match ControlMessage::decode(env.payload).unwrap() {
                ControlMessage::Keepalive(k) => {
                    self.last_keepalive = Some(k);
                    let ack = KeepaliveAck {
                        agent_time_us: k.agent_time_us,
                        draining: self.draining,
                        unconfirmed: false,
                        reflexive: "198.51.100.7:40000".parse().unwrap(),
                        config_version: self.config_version,
                    };
                    vec![self.auth(&ControlMessage::KeepaliveAck(ack))]
                }
                ControlMessage::SessionInfoRequest(r) => {
                    let eps: Vec<EndpointRecord> = (0..self.endpoints)
                        .map(|i| EndpointRecord {
                            tunnel_id: 1 + u64::from(i),
                            pool_id: 1,
                            proto: 17,
                            public_port: 30001 + i,
                            port_count: 1,
                            alias_port: 0,
                            flags: 0,
                            ..EndpointRecord::default()
                        })
                        .collect();
                    let pools = [PoolAddress { pool_id: 1, addr: "198.51.100.1".parse().unwrap() }];
                    let pages = control::paginate_session_info(self.config_version, &eps, &pools, &[], &[], 1400).unwrap();
                    let page = pages.get(usize::from(r.page)).cloned().unwrap();
                    vec![self.auth(&page.as_message())]
                }
                ControlMessage::MtuProbe(p) => {
                    self.probes.push(p.size);
                    if p.size <= self.max_probe {
                        vec![self.auth(&ControlMessage::MtuProbeAck(control::MtuProbeAck { probe_id: p.probe_id, size: p.size }))]
                    } else {
                        vec![]
                    }
                }
                ControlMessage::StatusReport(_) => {
                    self.status_reports += 1;
                    vec![]
                }
                _ => vec![],
            }
        }
    }

    pub struct Harness {
        pub rng: TestRng,
        pub tai: TaiSource,
        pub me: StaticKeypair,
        pub now: Ms,
    }

    impl Harness {
        pub fn new() -> Self {
            let mut rng = TestRng(7);
            let me = StaticKeypair::generate(&mut rng).unwrap();
            Self { rng, tai: TaiSource::default(), me, now: 0 }
        }
        pub fn ctx(&mut self) -> Ctx<'_> {
            Ctx {
                identity: self.me.secret(),
                rng: &mut self.rng,
                wall: UNIX_EPOCH + Duration::from_secs(1_800_000_000) + Duration::from_millis(self.now),
                tai: &mut self.tai,
                agent_version: "test",
            }
        }
    }

    /// Exchanges datagrams between a link and a PoP until quiet.
    pub fn pump(h: &mut Harness, link: &mut Link, pop: &mut MiniPop, deliver: bool) -> Vec<Vec<u8>> {
        let mut data = Vec::new();
        for _ in 0..50 {
            let out: Vec<Vec<u8>> = link.take_outbox().collect();
            if out.is_empty() {
                break;
            }
            for pkt in out {
                if !deliver {
                    continue;
                }
                let agent = h.me.public();
                for reply in pop.handle(&mut h.rng, &agent, &pkt) {
                    let now = h.now;
                    if let Rx::Data(d) = link.on_datagram(now, &mut h.ctx(), &reply) {
                        data.push(d.to_vec());
                    }
                }
            }
        }
        data
    }

    fn up_link(h: &mut Harness, pop: &mut MiniPop) -> Link {
        let mut link = Link::new(pop.target(), LinkRole::Active, 1);
        link.start(h.now, &mut h.ctx());
        pump(h, &mut link, pop, true);
        assert_eq!(link.state(), State::Up);
        link
    }

    #[test]
    fn handshake_tunnel_list_and_keepalives() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(4, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        let ev = link.take_events();
        assert!(ev.contains(&Event::Up));
        let list = ev.iter().find_map(|e| match e {
            Event::TunnelList(l) => Some(l.clone()),
            _ => None,
        });
        assert_eq!(list.unwrap().config_version, 3);
        assert!(pop.last_keepalive.unwrap().active);
        // Keepalives at the active interval; acks keep it up.
        for _ in 0..20 {
            h.now += 250;
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
        }
        assert_eq!(link.state(), State::Up);
        assert!(link.counters.keepalives_sent >= 20);
        assert!(link.srtt_us().is_some());
        assert!(link.next_wakeup(h.now) <= h.now + 250);
    }

    /// Runs an up link for `secs` over a path with this round trip, where
    /// `fate(n)` gives the nth PoP reply's extra delay, or `None` to lose
    /// it. Returns every loss figure the link showed.
    fn loss_over(role: LinkRole, secs: u64, rtt: Ms, fate: impl Fn(u64) -> Option<Ms>) -> Vec<u16> {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        let epoch = link.epoch;
        link.set_role(h.now, role, epoch);
        let end = h.now + secs * 1000;
        let mut wire: Vec<(Ms, Vec<u8>)> = Vec::new();
        let mut shown = vec![link.loss_permille()];
        let mut n = 0;
        while h.now < end {
            h.now += 5;
            let now = h.now;
            let (due, rest): (Vec<_>, Vec<_>) = wire.into_iter().partition(|(at, _)| *at <= now);
            wire = rest;
            for (_, reply) in due {
                link.on_datagram(now, &mut h.ctx(), &reply);
            }
            link.poll(now, &mut h.ctx());
            for pkt in link.take_outbox().collect::<Vec<_>>() {
                let agent = h.me.public();
                for reply in pop.handle(&mut h.rng, &agent, &pkt) {
                    n += 1;
                    if let Some(extra) = fate(n) {
                        wire.push((now + rtt + extra, reply));
                    }
                }
            }
            if shown.last() != Some(&link.loss_permille()) {
                shown.push(link.loss_permille());
            }
        }
        assert_eq!(link.state(), State::Up);
        shown
    }

    #[test]
    fn answers_on_the_way_are_not_loss() {
        for role in [LinkRole::Active, LinkRole::Standby] {
            for rtt in [5, 30, 230, 400] {
                assert_eq!(loss_over(role, 150, rtt, |_| Some(0)), [0], "{role:?} {rtt} ms");
            }
            // Around the keepalive interval, some answers overtake others.
            assert_eq!(loss_over(role, 150, 240, |n| Some(if n % 3 == 0 { 300 } else { 0 })), [0], "{role:?} jitter");
        }
    }

    #[test]
    fn lost_keepalives_are_counted() {
        let shown = loss_over(LinkRole::Active, 120, 30, |n| (n % 8 != 0).then_some(0));
        assert!(shown.len() > 1 && shown[1..].iter().all(|l| (90..=160).contains(l)), "one in eight: {shown:?}");
        // Loss that stops is forgotten after a clean window.
        let shown = loss_over(LinkRole::Active, 120, 30, |n| (n > 40 || n % 8 != 0).then_some(0));
        assert!(shown.iter().any(|l| *l > 0) && shown.last() == Some(&0), "{shown:?}");
    }

    #[test]
    fn keepalive_loss_ignores_late_and_repeated_answers_and_stays_bounded() {
        let mut l = KeepaliveLoss::default();
        l.sent(0);
        l.expire(LOSS_WAIT_MS - 1);
        assert_eq!((l.answered, l.lost), (0, 0));
        l.expire(LOSS_WAIT_MS);
        l.answered(0);
        assert_eq!((l.answered, l.lost), (0, 1), "too late");
        l.sent(5_000);
        l.answered(5_000);
        l.answered(5_000);
        assert_eq!((l.answered, l.lost), (1, 1), "repeated");
        l.restart();
        assert_eq!((l.answered, l.lost, l.total), (0, 0, (1, 1)), "a new connection keeps the totals");
        for t in 0..10_000 {
            l.sent(6_000 + t);
        }
        assert_eq!(l.waiting.len(), LOSS_MAX_WAITING);
        assert_eq!(l.permille, 1000);
    }

    /// A list of many pages arrives without waiting for the retry timer:
    /// each page received asks for the next one.
    #[test]
    fn long_tunnel_list_is_pulled_at_the_round_trip_rate() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(4, &mut h.rng);
        pop.endpoints = 200;
        let mut link = up_link(&mut h, &mut pop);
        let list = link
            .take_events()
            .into_iter()
            .find_map(|e| match e {
                Event::TunnelList(l) => Some(l),
                _ => None,
            })
            .expect("complete list without any time passing");
        assert_eq!(list.endpoints.len(), 200);
        assert_eq!(list.endpoints.last().map(|e| e.public_port), Some(30200));
    }

    /// Forged or corrupted handshake replies are ignored; the genuine reply
    /// that follows still completes the same handshake.
    #[test]
    fn forged_handshake_replies_do_not_end_the_attempt() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(4, &mut h.rng);
        let mut link = Link::new(pop.target(), LinkRole::Active, 1);
        link.start(h.now, &mut h.ctx());
        let init: Vec<Vec<u8>> = link.take_outbox().collect();
        assert_eq!(init.len(), 1);
        let agent = h.me.public();
        let genuine = pop.handle(&mut h.rng, &agent, &init[0]).remove(0);
        // An impostor that knows the agent's public key but not the PoP's
        // secret cannot read message 1, so it forges a reply from scratch:
        // a response frame of the right shape with random content.
        let mut forged = genuine.clone();
        h.rng.fill(&mut forged[40..]).unwrap();
        let mut tampered = genuine.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        for bad in [forged, tampered] {
            let now = h.now;
            link.on_datagram(now, &mut h.ctx(), &bad);
            assert_ne!(link.state(), State::Up);
        }
        let now = h.now;
        link.on_datagram(now, &mut h.ctx(), &genuine);
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(link.state(), State::Up);
    }

    #[test]
    fn mtu_probe_takes_largest_acked_and_reports_it() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        pop.max_probe = mtu::probe_size_for_inner_mtu(1400);
        let mut link = up_link(&mut h, &mut pop);
        assert_eq!(pop.probes.len(), mtu::PROBE_LADDER.len());
        // Step in keepalive intervals so the link stays up while waiting.
        for _ in 0..(MTU_PROBE_WAIT_MS / 250) {
            h.now += 250;
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
        }
        assert_eq!(link.state(), State::Up);
        assert_eq!(link.inner_mtu(), 1400);
        assert_eq!(pop.last_keepalive.unwrap().inner_mtu, Some(1400));
        // Once acked, the TLV is no longer sent.
        h.now += 250;
        let now = h.now;
        link.poll(now, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(pop.last_keepalive.unwrap().inner_mtu, None);
    }

    #[test]
    fn keepalives_carry_rtt_variation() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        assert_eq!(pop.last_keepalive.unwrap().rttvar_us, None, "nothing measured before the first ack");
        for _ in 0..4 {
            h.now += 250;
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
        }
        // Acks arrive at once in this harness: RTT and variation are 0.
        assert_eq!(link.rttvar_us(), Some(0));
        assert_eq!(pop.last_keepalive.unwrap().rttvar_us, Some(0));
    }

    #[test]
    fn player_reports_become_events() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        link.take_events();
        let s = control::PlayerSample::new("203.0.113.18:43000".parse().unwrap(), "198.51.100.1:30001".parse().unwrap(), 17, 1, 1);
        let pkt = pop.player_report(&[s]);
        let now = h.now;
        assert!(matches!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Nothing));
        let ev = link.take_events();
        let Some(Event::PlayerReport(r)) = ev.first() else { panic!("{ev:?}") };
        assert_eq!((r.report_id, r.parts, r.samples.as_slice()), (9, 1, &[s][..]));
        // A replay of the same datagram is not.
        let now = h.now;
        link.on_datagram(now, &mut h.ctx(), &pkt);
        assert!(link.take_events().is_empty());
    }

    #[test]
    fn silence_takes_the_link_down_then_backoff_retries() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        link.take_events();
        let mut t_down = None;
        for i in 1..=10 {
            h.now += 100;
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, false);
            if link.take_events().contains(&Event::Down(DownReason::Silent)) {
                t_down = Some(i * 100);
                break;
            }
        }
        // Active dead-after is 750 ms: down on the first poll after it.
        assert_eq!(t_down, Some(800));
        assert_eq!(link.state(), State::Backoff);
        let retry = link.next_wakeup(h.now);
        assert!(retry >= h.now + 500 && retry <= h.now + 1500, "{retry}");
        h.now = retry;
        let now = h.now;
        link.poll(now, &mut h.ctx());
        assert_eq!(link.state(), State::Handshaking);
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(link.state(), State::Up);
    }

    #[test]
    fn standby_uses_slow_interval_and_role_change_is_announced_at_once() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(2, &mut h.rng);
        let mut link = Link::new(pop.target(), LinkRole::Standby, 5);
        link.start(0, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert!(!pop.last_keepalive.unwrap().active);
        let sent = link.counters.keepalives_sent;
        h.now += 500;
        let now = h.now;
        link.poll(now, &mut h.ctx());
        assert_eq!(link.counters.keepalives_sent, sent, "no keepalive before 1 s on standby");
        link.set_role(now, LinkRole::Active, 9);
        pump(&mut h, &mut link, &mut pop, true);
        let k = pop.last_keepalive.unwrap();
        assert!(k.active);
        assert_eq!(k.link_epoch, 9);
    }

    /// A standby may have last heard from its PoP longer ago than an active
    /// link may be silent.
    #[test]
    fn a_promoted_standby_gets_time_to_answer() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(2, &mut h.rng);
        let mut link = Link::new(pop.target(), LinkRole::Standby, 5);
        link.start(0, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        h.now = 900;
        link.poll(900, &mut h.ctx());
        link.set_role(900, LinkRole::Active, 9);
        assert!(link.next_wakeup(900) > 900);
        h.now = 930;
        link.poll(930, &mut h.ctx());
        assert!(link.is_up());
        pump(&mut h, &mut link, &mut pop, true);
        // It is held to the active link's limit from then on.
        for now in (950..1_750).step_by(50) {
            h.now = now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, false);
        }
        assert!(!link.is_up());
    }

    #[test]
    fn a_computer_that_stalled_reads_before_it_gives_up() {
        for answers in [true, false] {
            let mut h = Harness::new();
            let mut pop = MiniPop::new(1, &mut h.rng);
            let mut link = up_link(&mut h, &mut pop);
            h.now = 900;
            link.poll(900, &mut h.ctx());
            assert!(link.is_up(), "its PoP was not asked anything for 900 ms");
            pump(&mut h, &mut link, &mut pop, answers);
            // Only once: a PoP that is gone is noticed, however slow we are.
            h.now = 1_700;
            link.poll(1_700, &mut h.ctx());
            assert_eq!(link.is_up(), answers);
        }
        // After a long sleep the PoP has dropped the link too.
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        h.now = 60_000;
        link.poll(60_000, &mut h.ctx());
        assert!(!link.is_up());
    }

    #[test]
    fn data_is_authenticated_and_replays_tampering_dropped() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        let pkt = pop.data(b"\x45inner");
        let now = h.now;
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Data(&b"\x45inner"[..]));
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Dropped(Drop::Replay));
        let mut bad = pop.data(b"\x45inner");
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &bad), Rx::Dropped(Drop::BadMac));
        let mut v2 = pop.data(b"x");
        v2[0] = 2;
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &v2), Rx::Dropped(Drop::BadVersion));
        let mut other = pop.data(b"x");
        other[11] ^= 0xff;
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &other), Rx::Dropped(Drop::UnknownSession));
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &[1, 2, 3]), Rx::Dropped(Drop::Malformed));
        // A data packet on a lane other than 0 and 1 is a replay error.
        let (sid, key) = pop.session.unwrap();
        let hdr = Header::authenticated(Kind::ToAgent, 0, sid, Seq::new(5, 1).unwrap().to_wire());
        let mut buf = vec![0u8; 64];
        let n = Envelope::write(&hdr, b"x", &mut buf).unwrap();
        buf.truncate(n);
        mac::seal(&key, &mut buf).unwrap();
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &buf), Rx::Dropped(Drop::Replay));
        assert_eq!(link.counters.drops.values().sum::<u64>(), 6);
        // Garbage never panics.
        let mut x = 1u64;
        for len in 0..200 {
            let mut g = vec![0u8; len];
            for b in &mut g {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (x >> 56) as u8;
            }
            if len > 1 {
                g[0] = 1;
            }
            let _ = link.on_datagram(now, &mut h.ctx(), &g);
        }
        // Replies are sealed under the session.
        let mut out = vec![0u8; 1500];
        let n = link.seal_data(b"\x45reply", &mut out).unwrap();
        mac::verify(&key, &out[..n]).unwrap();
    }

    /// Our own packets sent back to us pass the MAC (one key serves both
    /// directions) but must not move the replay window or keep the link up.
    #[test]
    fn reflected_packets_change_nothing() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        // The agent has sent far more than the PoP, as game servers do.
        let mut out = vec![0u8; 1500];
        let mut n = 0;
        for _ in 0..5_000 {
            n = link.seal_data(b"\x45state", &mut out).unwrap();
        }
        link.set_role(h.now, LinkRole::Active, 99);
        let keepalive = link.take_outbox().last().unwrap();
        h.now += 700;
        let now = h.now;
        for mine in [&out[..n], &keepalive[..]] {
            assert_eq!(link.on_datagram(now, &mut h.ctx(), mine), Rx::Dropped(Drop::Unexpected));
        }
        let pkt = pop.data(b"\x45inner");
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Data(&b"\x45inner"[..]));
        let pkt = pop.relayed(b"\x45relayed");
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Data(&b"\x45relayed"[..]));
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pkt), Rx::Dropped(Drop::Replay));
        // Nothing but reflections for the dead-after time: the link is down.
        for _ in 0..4 {
            h.now += 250;
            let now = h.now;
            link.on_datagram(now, &mut h.ctx(), &out[..n]);
            link.poll(now, &mut h.ctx());
        }
        assert_eq!(link.state(), State::Backoff);
    }

    #[test]
    fn refused_unknown_agent_backs_off_long() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        pop.refuse = Some(Refusal::UnknownAgent);
        let mut link = Link::new(pop.target(), LinkRole::Active, 1);
        link.start(0, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(link.state(), State::Refused);
        assert!(link.take_events().contains(&Event::Refused(Refusal::UnknownAgent)));
        assert!(link.next_wakeup(0) >= REFUSED_BASE_MS / 2);
    }

    #[test]
    fn handshake_retries_then_backs_off() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = Link::new(pop.target(), LinkRole::Active, 1);
        link.start(0, &mut h.ctx());
        for _ in 0..10 {
            pump(&mut h, &mut link, &mut pop, false);
            if link.state() == State::Backoff {
                break;
            }
            h.now += HANDSHAKE_RETRY_MS;
            let now = h.now;
            link.poll(now, &mut h.ctx());
        }
        assert_eq!(link.state(), State::Backoff);
        assert_eq!(link.counters.handshakes, u64::from(HANDSHAKE_ATTEMPTS));
        assert!(link.take_events().contains(&Event::Down(DownReason::HandshakeTimeout)));
    }

    #[test]
    fn discovers_pop_id_with_ping() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(9, &mut h.rng);
        let mut t = pop.target();
        t.id = None;
        let mut link = Link::new(t, LinkRole::Active, 1);
        link.start(0, &mut h.ctx());
        assert_eq!(link.state(), State::Discovering);
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(link.pop_id(), Some(9));
        assert_eq!(link.state(), State::Up);
    }

    #[test]
    fn rekey_switches_session_without_going_down() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        pop.timing.active_dead_after_ms = 10_000_000;
        pop.timing.standby_dead_after_ms = 10_000_000;
        let mut link = up_link(&mut h, &mut pop);
        let first = link.session_id();
        let old_pkt = pop.data(b"\x45a");
        h.now += REKEY_INTERVAL_MS;
        let now = h.now;
        link.poll(now, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert_ne!(link.session_id(), first);
        assert_eq!(link.state(), State::Up);
        // A packet under the old session is still accepted during the grace.
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &old_pkt), Rx::Data(&b"\x45a"[..]));
    }

    #[test]
    fn a_rekey_refused_by_a_draining_pop_keeps_the_session() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        pop.timing.active_dead_after_ms = 10_000_000;
        pop.timing.standby_dead_after_ms = 10_000_000;
        let mut link = up_link(&mut h, &mut pop);
        let first = link.session_id();
        link.take_events();
        pop.refuse = Some(Refusal::Draining);
        pop.draining = true;
        h.now += REKEY_INTERVAL_MS;
        let asked = link.counters.handshakes;
        for tries in 1..=3 {
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
            link.poll(now + REKEY_RETRY_MS - 1, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
            assert_eq!(link.counters.handshakes, asked + tries);
            assert_eq!((link.state(), link.session_id(), link.refusal(), link.draining()), (State::Up, first, None, true));
            h.now += REKEY_RETRY_MS;
        }
        let events = link.take_events();
        assert_eq!(events.iter().filter(|e| **e == Event::Draining(true)).count(), 1);
        assert!(!events.iter().any(|e| matches!(e, Event::Down(_))));
        let now = h.now;
        assert_eq!(link.on_datagram(now, &mut h.ctx(), &pop.data(b"\x45a")), Rx::Data(&b"\x45a"[..]));

        pop.refuse = None;
        pop.draining = false;
        link.poll(now, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert_ne!(link.session_id(), first);
        assert_eq!((link.state(), link.draining()), (State::Up, false));
    }

    #[test]
    fn a_link_that_was_up_and_is_refused_goes_down_once() {
        for close in [false, true] {
            let mut h = Harness::new();
            let mut pop = MiniPop::new(1, &mut h.rng);
            pop.timing.active_dead_after_ms = 10_000_000;
            pop.timing.standby_dead_after_ms = 10_000_000;
            let mut link = up_link(&mut h, &mut pop);
            link.take_events();
            pop.refuse = Some(Refusal::Suspended);
            if close {
                let pkt = pop.auth(&ControlMessage::Close(control::CloseReason::Suspended));
                link.on_datagram(h.now, &mut h.ctx(), &pkt);
            } else {
                h.now += REKEY_INTERVAL_MS;
                let now = h.now;
                link.poll(now, &mut h.ctx());
                pump(&mut h, &mut link, &mut pop, true);
            }
            assert_eq!((link.state(), link.session_id()), (State::Refused, None));
            // Asking again is not another loss.
            h.now = link.next_wakeup(h.now);
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
            let events = link.take_events();
            assert_eq!(events.iter().filter(|e| matches!(e, Event::Down(_))).count(), 1);
            assert_eq!(events.iter().filter(|e| **e == Event::Refused(Refusal::Suspended)).count(), 2);
        }
    }

    /// The PoP installs each new session with the default MTU.
    #[test]
    fn probed_mtu_is_reported_again_after_a_rekey() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        pop.timing.active_dead_after_ms = 10_000_000;
        pop.timing.standby_dead_after_ms = 10_000_000;
        let mut link = up_link(&mut h, &mut pop);
        for dt in [MTU_PROBE_WAIT_MS, 250, 250] {
            h.now += dt;
            let now = h.now;
            link.poll(now, &mut h.ctx());
            pump(&mut h, &mut link, &mut pop, true);
        }
        let probed = link.inner_mtu();
        assert_ne!(probed, mtu::DEFAULT_INNER_MTU);
        assert_eq!(pop.last_keepalive.unwrap().inner_mtu, None);
        let first = link.session_id();
        h.now += REKEY_INTERVAL_MS;
        let now = h.now;
        link.poll(now, &mut h.ctx());
        pump(&mut h, &mut link, &mut pop, true);
        assert_ne!(link.session_id(), first);
        assert_eq!(pop.last_keepalive.unwrap().inner_mtu, Some(probed));
    }

    #[test]
    fn status_report_goes_out_when_up() {
        let mut h = Harness::new();
        let mut pop = MiniPop::new(1, &mut h.rng);
        let mut link = up_link(&mut h, &mut pop);
        assert!(link.send_status(&StatusReport { agent_version: Some("x"), ..StatusReport::default() }));
        pump(&mut h, &mut link, &mut pop, true);
        assert_eq!(pop.status_reports, 1);
    }

    #[test]
    fn tai_source_is_strictly_increasing() {
        let mut t = TaiSource::default();
        let w = UNIX_EPOCH + Duration::from_secs(100);
        let a = t.next(w).to_bytes();
        let b = t.next(w).to_bytes();
        let c = t.next(w - Duration::from_secs(5)).to_bytes();
        assert!(a < b && b < c);
        // The next run goes on after it, whatever the clock says.
        let mut again = TaiSource::resume(t.text().as_deref());
        assert!(again.next(w - Duration::from_secs(50)).to_bytes() > c);
        assert!(TaiSource::resume(Some("1.1000000000")).text().is_none());
    }
}
