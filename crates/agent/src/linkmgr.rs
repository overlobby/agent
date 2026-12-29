//! The agent-level state machine: which PoPs to hold links to, which link is active,
//! failover and rebalancing. Sans-IO and clock-free like [`crate::link`].
//!
//! - Two warm links. Both carry data in both directions; "active" only
//!   tells the PoPs which one to prefer. Replies go on the link their flow
//!   arrived on; the runtime asks [`LinkManager::seal_for`] with the flow's
//!   PoP id.
//! - The two links go to different sites: PoPs in one
//!   location tend to fail together. Two PoPs of one site are used only
//!   while no other site can be reached. A PoP without a site counts as a
//!   location of its own.
//! - Changing the active link: a new epoch (the larger of old + 1 and Unix
//!   milliseconds), announced at once by a keepalive with the
//!   active flag on the new link and a keepalive without it on the old one.
//! - No failback without a reason: a recovered PoP becomes active again only
//!   if it is measurably better for [`SUSTAIN_MS`] and has been up for
//!   [`HOLD_DOWN_MS`]. Both run at
//!   the same time.
//! - At start-up the PoPs linked last time are linked at once, while all of
//!   them are measured. The usual rules then apply: one that does not answer
//!   is replaced when the round ends, one that is clearly worse in time.
//! - The host may choose the two PoPs ([`LinkManager::choose`]). They then
//!   come before all others whatever their ping, and the rules above fill in
//!   while one of them cannot be used: a choice never takes a game offline.
//! - After an outage the PoPs are measured again at once: what came back
//!   first is rarely the closest.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::SocketAddrV4;

use overlobby_proto::control::{CloseReason, StatusReport, TunnelList};
use overlobby_proto::handshake::Refusal;
use overlobby_proto::keys::PublicKey;
use overlobby_proto::session::LinkRole;
use overlobby_proto::version::VersionSet;

use crate::link::{Ctx, DownReason, Event, Link, PopTarget, Rx, State};
use crate::measure::{Round, Score};
use crate::time::{unix_ms, Ms};

pub const WARM_LINKS: usize = 2;
/// A recovered PoP must be up this long before it can become active again.
pub const HOLD_DOWN_MS: Ms = 60_000;
/// How long a link must be clearly better before the agent moves to it.
pub const SUSTAIN_MS: Ms = 60_000;
/// Replace a link that has been down this long with another candidate.
pub const REPLACE_AFTER_MS: Ms = 15_000;
/// Up to this much longer, drawn per link, so that agents which lost a PoP
/// together do not all reach the next one together.
const REPLACE_SPREAD_MS: u16 = 5_000;
/// With nothing up for this long the agent reports itself isolated.
pub const ISOLATED_AFTER_MS: Ms = 30_000;
/// At start-up, wait this long for the preferred PoP after a less preferred
/// one came up, before activating that one.
pub const STARTUP_GRACE_MS: Ms = 3_000;
/// Re-measure candidates this often.
pub const REMEASURE_MS: Ms = 300_000;
/// Sooner while some PoP did not answer: it may be back in a moment, and the
/// agent would stay on a distant one until then. Doubles up to
/// [`REMEASURE_MS`], so a PoP that stays away costs no more than usual.
pub const REMEASURE_UNANSWERED_MS: Ms = 30_000;
pub const STATUS_EVERY_MS: Ms = 30_000;
/// A silent active link is given up after this many times its dead-after time
/// (3 s) for a standby that answers only now and then.
const GIVE_UP_AFTER: Ms = 4;

/// Hysteresis for moving the active link: tracks since when a candidate
/// has been continuously better.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hysteresis {
    since: Option<(SlotId, Ms)>,
}

impl Hysteresis {
    /// Feeds one observation; returns true once `cand` has been better
    /// for [`SUSTAIN_MS`].
    pub fn observe(&mut self, now: Ms, cand: Option<SlotId>) -> bool {
        match (cand, self.since) {
            (None, _) => {
                self.since = None;
                false
            }
            (Some(c), Some((s, t))) if s == c => now.saturating_sub(t) >= SUSTAIN_MS,
            (Some(c), _) => {
                self.since = Some((c, now));
                false
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SlotId(pub u64);

#[derive(Clone, Debug)]
pub struct Candidate {
    pub target: PopTarget,
    /// The PoP's site from the PoP list; empty for none.
    pub site: String,
    pub score: Option<Score>,
}

pub struct Slot {
    pub id: SlotId,
    pub cand: usize,
    pub link: Link,
    /// Replace the link once it has been down this long.
    replace_after: Ms,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MgrEvent {
    /// Open a socket for this slot, connected to `addr`.
    Open(SlotId, SocketAddrV4),
    /// Close the slot's socket (after sending what is in its outbox).
    Close(SlotId),
    /// A complete tunnel list from the PoP with this id.
    TunnelList(Option<u16>, TunnelList),
    ActiveChanged { pop: Option<u16>, epoch: u64 },
    LinkUp(Option<u16>),
    /// `was_up` is false for an attempt that never connected.
    LinkDown { pop: Option<u16>, was_up: bool },
    MtuChanged,
    Refused(Option<u16>, Refusal),
    UpdateRequired(VersionSet),
    /// One part of a player report, from the PoP with this id over its own
    /// link.
    PlayerReport(u16, crate::quality::Report),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// `--edge` pairs: candidates in the given order, no measurement.
    Direct,
    /// From the PoP list: measure, then link to the best two.
    Measured,
}

/// The PoPs the host chose, instead of the two best measured ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub primary: PublicKey,
    /// `None`: the best one that is not `primary`.
    pub backup: Option<PublicKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    Selecting,
    Connecting,
    Serving,
    Isolated,
    Unclaimed,
    Suspended,
    UpdateRequired,
}

impl AgentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Selecting => "selecting",
            Self::Connecting => "connecting",
            Self::Serving => "serving",
            Self::Isolated => "isolated",
            Self::Unclaimed => "unclaimed",
            Self::Suspended => "suspended",
            Self::UpdateRequired => "update_required",
        }
    }
}

pub struct LinkManager {
    selection: Selection,
    pub candidates: Vec<Candidate>,
    slots: Vec<Slot>,
    next_slot: u64,
    epoch: u64,
    active: Option<SlotId>,
    ever_active: bool,
    started: Ms,
    last_up: Option<Ms>,
    hold_down: HashMap<usize, Ms>,
    hysteresis: Hysteresis,
    round: Option<Round>,
    next_round: Ms,
    /// Until the next round if a PoP does not answer this one.
    retry_round: Ms,
    /// Of replaced links whose successor is not open yet: with one spare PoP
    /// the second of two opens on the next poll.
    failed_rounds: Vec<u32>,
    measured_once: bool,
    /// The PoPs linked last time, best first, until the first round ends.
    recalled: Vec<usize>,
    choice: Option<Choice>,
    /// The host just chose: move to their PoP as soon as it is up. Later, one
    /// that comes back has to stay up first, as always.
    choice_pending: bool,
    events: Vec<MgrEvent>,
    outgoing: Vec<(SlotId, Vec<u8>)>,
    measure_out: Vec<(SocketAddrV4, Vec<u8>)>,
    last_status: Option<Ms>,
    update_required: bool,
    failovers: u64,
    shutting_down: bool,
    /// The active link is silent, see [`Self::compare_links`].
    comparing: bool,
}

impl LinkManager {
    pub fn new(selection: Selection, candidates: Vec<Candidate>, now: Ms) -> Self {
        Self {
            selection,
            candidates,
            slots: Vec::new(),
            next_slot: 1,
            epoch: 0,
            active: None,
            ever_active: false,
            started: now,
            last_up: None,
            hold_down: HashMap::new(),
            hysteresis: Hysteresis::default(),
            round: None,
            next_round: now,
            retry_round: REMEASURE_UNANSWERED_MS,
            failed_rounds: Vec::new(),
            measured_once: selection == Selection::Direct,
            recalled: Vec::new(),
            choice: None,
            choice_pending: false,
            events: Vec::new(),
            outgoing: Vec::new(),
            measure_out: Vec::new(),
            last_status: None,
            update_required: false,
            failovers: 0,
            shutting_down: false,
            comparing: false,
        }
    }

    /// Uses the host's PoPs from now on, or the best ones again for `None`.
    /// Call it before [`Self::recall`] at start-up. `--edge` has no choice.
    pub fn choose(&mut self, now: Ms, choice: Option<Choice>) {
        if self.selection != Selection::Measured {
            return;
        }
        self.choice = choice;
        self.choice_pending = choice.is_some();
        self.hysteresis = Hysteresis::default();
        for c in 0..self.candidates.len() {
            if self.rank(c) < Self::NOT_CHOSEN {
                // Try it now, whatever happened to it before.
                self.hold_down.remove(&c);
                if self.candidates[c].score.is_none() {
                    self.next_round = now;
                }
            }
        }
    }

    pub fn choice(&self) -> Option<Choice> {
        self.choice
    }

    /// Whether the host can choose the PoPs: not with `--edge`.
    pub fn can_choose(&self) -> bool {
        self.selection == Selection::Measured
    }

    const NOT_CHOSEN: u8 = 2;

    /// 0 for the host's primary PoP, 1 for their backup, 2 for the others. A
    /// PoP about to stop counts as one of the others.
    fn rank(&self, c: usize) -> u8 {
        let (Some(choice), Some(cand)) = (&self.choice, self.candidates.get(c)) else { return Self::NOT_CHOSEN };
        if cand.score.is_some_and(|s| s.draining) {
            Self::NOT_CHOSEN
        } else if cand.target.key == choice.primary {
            0
        } else if Some(cand.target.key) == choice.backup {
            1
        } else {
            Self::NOT_CHOSEN
        }
    }

    /// Links to these PoPs (from [`Self::linked`] of an earlier run) without
    /// waiting for the first measurement. Those no longer in the PoP list
    /// are ignored: only the list says which PoPs can be trusted.
    pub fn recall(&mut self, last: &[PublicKey]) {
        if self.selection != Selection::Measured || self.measured_once {
            return;
        }
        self.recalled.clear();
        let chosen = self.choice.iter().flat_map(|c| std::iter::once(c.primary).chain(c.backup));
        for key in chosen.chain(last.iter().copied()) {
            let found = self.candidates.iter().position(|c| c.target.key == key);
            if let Some(c) = found.filter(|c| !self.recalled.contains(c)) {
                self.recalled.push(c);
            }
        }
        self.recalled.truncate(WARM_LINKS);
    }

    /// The PoPs to [`Self::recall`] at the next start: the active one, then
    /// the standby. Empty while there is no active link, and for `--edge`.
    pub fn linked(&self) -> Vec<PublicKey> {
        let Some(active) = self.active.filter(|_| self.selection == Selection::Measured) else { return Vec::new() };
        let mut up: Vec<&Slot> = self.slots.iter().filter(|s| self.usable(s)).collect();
        if !up.iter().any(|s| s.id == active) {
            return Vec::new();
        }
        up.sort_by_key(|s| s.id != active);
        up.iter().filter_map(|s| self.candidates.get(s.cand)).map(|c| c.target.key).collect()
    }

    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    pub fn active(&self) -> Option<SlotId> {
        self.active
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn failovers(&self) -> u64 {
        self.failovers
    }

    pub fn take_events(&mut self) -> Vec<MgrEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn take_outgoing(&mut self) -> Vec<(SlotId, Vec<u8>)> {
        std::mem::take(&mut self.outgoing)
    }

    /// What is queued for one slot only, for the socket about to close: the
    /// other slots' packets wait, because their sockets may not be open yet.
    pub fn take_outgoing_for(&mut self, id: SlotId) -> Vec<Vec<u8>> {
        let (mine, rest) = std::mem::take(&mut self.outgoing).into_iter().partition(|(s, _)| *s == id);
        self.outgoing = rest;
        mine.into_iter().map(|(_, d): (SlotId, Vec<u8>)| d).collect()
    }

    /// Pings to send from the measurement socket.
    pub fn take_measure_out(&mut self) -> Vec<(SocketAddrV4, Vec<u8>)> {
        std::mem::take(&mut self.measure_out)
    }

    /// Candidates without a link, best first, with what is measured so far.
    pub fn others(&self, now: Ms) -> Vec<(&PopTarget, Option<Score>)> {
        // Until the first round ends, its pings so far are all there is.
        let live = if self.measured_once {
            None
        } else {
            self.round.as_ref().map(Round::scores)
        };
        self.ranked_candidates(now)
            .into_iter()
            .filter(|i| !self.slots.iter().any(|s| s.cand == *i))
            .filter_map(|i| {
                let c = self.candidates.get(i)?;
                let so_far = live.as_ref().and_then(|l| l.get(i).copied().flatten());
                Some((&c.target, c.score.or(so_far)))
            })
            .collect()
    }

    /// The first measurement has not finished.
    pub fn measuring(&self) -> bool {
        !self.measured_once
    }

    fn slot_mut(&mut self, id: SlotId) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| s.id == id)
    }

    pub fn slot(&self, id: SlotId) -> Option<&Slot> {
        self.slots.iter().find(|s| s.id == id)
    }

    pub fn state(&self, now: Ms) -> AgentState {
        // Before "update required": one PoP that wants a newer version (or a
        // forged answer that says so) does not hide that players can join.
        if self.active.and_then(|a| self.slot(a)).is_some_and(|s| s.link.is_up()) {
            return AgentState::Serving;
        }
        if self.update_required {
            return AgentState::UpdateRequired;
        }
        if !self.measured_once {
            return AgentState::Selecting;
        }
        // By the last answer, not the link's state: a retry does not change it.
        if !self.slots.is_empty() && self.slots.iter().all(|s| s.link.refusal().is_some_and(|r| !matches!(r, Refusal::Draining))) {
            if self.slots.iter().any(|s| s.link.refusal() == Some(Refusal::Suspended)) {
                return AgentState::Suspended;
            }
            return AgentState::Unclaimed;
        }
        let since = self.last_up.unwrap_or(self.started);
        if now.saturating_sub(since) >= ISOLATED_AFTER_MS {
            AgentState::Isolated
        } else {
            AgentState::Connecting
        }
    }

    /// `failed_rounds` is that of the link this one replaces, 0 for none:
    /// trying another PoP must not start the backoff again, or it never
    /// grows while every PoP is down.
    fn open_slot(&mut self, now: Ms, ctx: &mut Ctx<'_>, cand: usize, failed_rounds: u32) {
        let Some(target) = self.candidates.get(cand).map(|c| c.target.clone()) else { return };
        let id = SlotId(self.next_slot);
        self.next_slot += 1;
        tracing::info!(pop = target.id, addr = %target.addr, "opening link to {}", target.name);
        let mut link = Link::new(target.clone(), LinkRole::Standby, self.epoch);
        self.events.push(MgrEvent::Open(id, target.addr));
        link.start(now, ctx);
        link.continue_backoff(failed_rounds);
        let mut b = [0u8; 2];
        let r = if ctx.rng.fill(&mut b).is_ok() { u16::from_le_bytes(b) } else { 0 };
        let replace_after = REPLACE_AFTER_MS + Ms::from(r % REPLACE_SPREAD_MS);
        self.slots.push(Slot { id, cand, link, replace_after });
        self.flush(id);
    }

    fn close_slot(&mut self, id: SlotId, reason: CloseReason) {
        if let Some(pos) = self.slots.iter().position(|s| s.id == id) {
            let mut s = self.slots.remove(pos);
            s.link.close(reason);
            for d in s.link.take_outbox() {
                self.outgoing.push((id, d));
            }
            self.events.push(MgrEvent::Close(id));
            if self.active == Some(id) {
                self.active = None;
            }
        }
    }

    fn flush(&mut self, id: SlotId) {
        if let Some(pos) = self.slots.iter().position(|s| s.id == id) {
            let out: Vec<Vec<u8>> = self.slots[pos].link.take_outbox().collect();
            self.outgoing.extend(out.into_iter().map(|d| (id, d)));
        }
    }

    /// Rank, score, then order: the lowest is the best.
    fn preference(&self, s: &Slot) -> (u8, u32, usize) {
        match self.selection {
            Selection::Direct => (Self::NOT_CHOSEN, 0, s.cand),
            Selection::Measured => (
                self.rank(s.cand),
                self.candidates.get(s.cand).and_then(|c| c.score).map_or(u32::MAX, |sc| sc.value()),
                self.recalled.iter().position(|&c| c == s.cand).unwrap_or(s.cand),
            ),
        }
    }

    /// Handles a datagram received on a slot's socket.
    pub fn on_datagram<'a>(&mut self, now: Ms, ctx: &mut Ctx<'_>, id: SlotId, buf: &'a [u8]) -> (Option<u16>, Rx<'a>) {
        let Some(pos) = self.slots.iter().position(|s| s.id == id) else {
            return (None, Rx::Nothing);
        };
        let rx = self.slots[pos].link.on_datagram(now, ctx, buf);
        let pop = self.slots[pos].link.pop_id();
        if self.comparing {
            self.compare_links(now);
        }
        self.flush(id);
        self.process_link_events(now);
        (pop, rx)
    }

    /// Handles a datagram on the measurement socket.
    pub fn on_measure_datagram(&mut self, now: Ms, buf: &[u8]) {
        if let Some(r) = self.round.as_mut() {
            r.on_datagram(now, buf);
        }
    }

    pub fn next_wakeup(&self, now: Ms) -> Ms {
        let mut t = now + 1_000;
        for s in &self.slots {
            t = t.min(s.link.next_wakeup(now));
        }
        if let Some(r) = &self.round {
            if let Some(w) = r.next_wakeup() {
                t = t.min(w);
            }
        } else if self.selection == Selection::Measured {
            t = t.min(self.next_round);
        }
        t.max(now)
    }

    /// Timers and decisions.
    pub fn poll(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        if self.shutting_down {
            return;
        }
        self.poll_measurement(now, ctx);
        self.compare_links(now);
        let ids: Vec<SlotId> = self.slots.iter().map(|s| s.id).collect();
        for id in ids {
            if let Some(s) = self.slot_mut(id) {
                s.link.poll(now, ctx);
            }
            self.flush(id);
        }
        self.process_link_events(now);
        self.maintain_slots(now, ctx);
        self.choose_active(now, unix_ms(ctx.wall));
    }

    fn poll_measurement(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        if self.selection != Selection::Measured {
            return;
        }
        if self.round.is_none() && now >= self.next_round {
            let ids: Vec<Option<u16>> = self.candidates.iter().map(|c| c.target.id).collect();
            self.round = Some(Round::new(now, &ids));
        }
        let Some(round) = self.round.as_mut() else { return };
        for (c, d) in round.poll(now, ctx.rng) {
            if let Some(cand) = self.candidates.get(c) {
                self.measure_out.push((cand.target.addr, d));
            }
        }
        if round.done(now) {
            let scores = round.scores();
            self.round = None;
            if scores.iter().all(|s| s.is_some()) {
                self.retry_round = REMEASURE_UNANSWERED_MS;
                self.next_round = now + REMEASURE_MS;
            } else {
                self.next_round = now + self.retry_round;
                self.retry_round = (self.retry_round * 2).min(REMEASURE_MS);
            }
            for (c, s) in self.candidates.iter_mut().zip(scores) {
                c.score = s;
            }
            self.measured_once = true;
            self.recalled.clear();
            tracing::debug!("measured {} PoPs", self.candidates.len());
        }
    }

    fn ranked_candidates(&self, now: Ms) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..self.candidates.len()).collect();
        if self.selection == Selection::Measured {
            idx.sort_by_key(|&i| {
                let score = self.candidates[i].score;
                (self.held(i, now), score.is_none(), self.rank(i), score.map_or(u32::MAX, |s| s.value()), i)
            });
        }
        idx
    }

    /// Whether candidate `c` is in the site of a link other than `except`,
    /// and should give way to it. The host's choice does not give way to a
    /// PoP they did not choose.
    fn shares_site(&self, c: usize, except: Option<SlotId>) -> bool {
        let site = |i: usize| self.candidates.get(i).map_or("", |c| c.site.as_str());
        let s = site(c);
        !s.is_empty() && self.slots.iter().any(|x| Some(x.id) != except && site(x.cand) == s && self.rank(x.cand) <= self.rank(c))
    }

    fn held(&self, c: usize, now: Ms) -> bool {
        self.hold_down.get(&c).is_some_and(|&t| now < t)
    }

    /// The candidate to open the next link to: the best one that can be
    /// reached in a site without a link yet, else the best one left.
    fn next_candidate(&self, now: Ms, used: &[usize]) -> Option<usize> {
        let free: Vec<usize> = self.ranked_candidates(now).into_iter().filter(|c| !used.contains(c)).collect();
        free.iter()
            .copied()
            .find(|&c| {
                let reachable = self.selection == Selection::Direct
                    || (!self.held(c, now) && self.candidates.get(c).is_some_and(|x| x.score.is_some()));
                reachable && !self.shares_site(c, None)
            })
            .or_else(|| free.first().copied())
    }

    fn maintain_slots(&mut self, now: Ms, ctx: &mut Ctx<'_>) {
        if !self.measured_once {
            for c in self.recalled.clone() {
                if !self.slots.iter().any(|s| s.cand == c) {
                    self.open_slot(now, ctx, c, 0);
                }
            }
            return;
        }
        let used: Vec<usize> = self.slots.iter().map(|s| s.cand).collect();
        // Replace links that stay down when there is someone else to try. A
        // PoP that answers "unknown" or "suspended" is not down, and the
        // others say the same: once all do, the links keep their backoff.
        let refused_everywhere =
            self.slots.iter().all(|s| matches!(s.link.refusal(), Some(Refusal::UnknownAgent | Refusal::Suspended)));
        if self.candidates.len() > self.slots.len() && !refused_everywhere {
            // With nothing else up, players still need the draining link.
            let keep = if self.slots.iter().any(|s| self.usable(s)) { None } else { self.last_resort() };
            let stale: Vec<SlotId> = self
                .slots
                .iter()
                .filter(|s| {
                    !s.link.is_up()
                        && s.link.down_since().is_some_and(|t| now.saturating_sub(t) >= s.replace_after)
                        || s.link.is_up() && s.link.draining() && self.active != Some(s.id) && keep != Some(s.id)
                })
                .map(|s| s.id)
                .collect();
            for id in stale {
                if let Some(s) = self.slot(id) {
                    let (cand, failed) = (s.cand, s.link.failed_rounds());
                    self.hold_down.insert(cand, now + HOLD_DOWN_MS);
                    self.failed_rounds.push(failed);
                }
                self.close_slot(id, CloseReason::Deselected);
            }
        }
        let want = WARM_LINKS.min(self.candidates.len());
        if self.slots.len() < want {
            let mut used: Vec<usize> = self.slots.iter().map(|s| s.cand).chain(used).collect();
            while self.slots.len() < want {
                let Some(c) = self.next_candidate(now, &used) else { break };
                used.push(c);
                let failed = self.failed_rounds.pop().unwrap_or(0);
                self.open_slot(now, ctx, c, failed);
            }
        }
        // Rebalancing (Measured): bring a clearly better PoP up as standby
        // first; choose_active then decides whether to move to it. It must
        // be outside the other link's site, unless the standby is in that
        // site too because nothing else could be reached; then any PoP that
        // can be reached elsewhere is better. A PoP the host chose is better
        // than one they did not, whatever the scores.
        if self.selection == Selection::Measured && self.slots.len() >= WARM_LINKS && self.candidates.len() > WARM_LINKS {
            let standby = self
                .slots
                .iter()
                .filter(|s| Some(s.id) != self.active)
                .max_by_key(|s| self.preference(s))
                .map(|s| (s.id, self.preference(s)));
            let used: Vec<usize> = self.slots.iter().map(|s| s.cand).collect();
            if let Some((sid, (srank, sscore, _))) = standby {
                let free: Vec<usize> =
                    self.ranked_candidates(now).into_iter().filter(|c| !used.contains(c) && !self.held(*c, now)).collect();
                let elsewhere = free.iter().copied().find(|&c| !self.shares_site(c, Some(sid)));
                let together = self.slot(sid).is_some_and(|s| self.shares_site(s.cand, Some(sid)));
                let score = |c: usize| self.candidates.get(c).and_then(|x| x.score).map_or(u32::MAX, |s| s.value());
                let separates = together && elsewhere.is_some_and(|c| score(c) != u32::MAX);
                let pick = if together && !separates { free.first().copied() } else { elsewhere };
                if let Some(c) = pick {
                    let cscore = score(c);
                    let better = match self.rank(c).cmp(&srank) {
                        Ordering::Less => cscore != u32::MAX,
                        Ordering::Equal => u64::from(cscore) * 5 / 4 + 5 < u64::from(sscore),
                        Ordering::Greater => false,
                    };
                    if separates || better {
                        tracing::info!(separates, chosen = self.rank(c) < srank, "replacing standby with a better PoP ({cscore}, was {sscore})");
                        let failed = self.slot(sid).map_or(0, |s| s.link.failed_rounds());
                        self.close_slot(sid, CloseReason::Deselected);
                        self.open_slot(now, ctx, c, failed);
                    }
                }
            }
        }
    }

    /// While the active link is silent, asks both PoPs. The active one is
    /// given up only for a standby that does better: when this computer's own
    /// connection is full or gone, moving to another PoP cannot help.
    fn compare_links(&mut self, now: Ms) {
        let active = self.active.and_then(|a| self.slot(a)).filter(|s| s.link.is_up());
        let doubt = active.and_then(|s| {
            let (silent, dead_after) = s.link.silence(now);
            (silent >= Link::doubt_after(dead_after)).then_some((s.id, self.usable(s), silent, dead_after))
        });
        let Some((id, usable, silent, dead_after)) = doubt else {
            if std::mem::take(&mut self.comparing) {
                self.slots.iter_mut().for_each(|s| s.link.end_check());
            }
            return;
        };
        self.comparing = true;
        let (mut standby, mut well, mut some) = (false, false, false);
        for s in &mut self.slots {
            s.link.start_check();
            if s.id != id && s.link.is_up() && !s.link.draining() {
                standby = true;
                well |= s.link.answers_well();
                some |= s.link.answers();
            }
        }
        // A standby that answers badly is still better than one that never
        // does, but by then this is no short hiccup.
        let hold = usable && standby && !well && !(some && silent >= GIVE_UP_AFTER * dead_after);
        if let Some(s) = self.slot_mut(id) {
            s.link.hold(hold);
        }
    }

    fn usable(&self, s: &Slot) -> bool {
        s.link.is_up() && !s.link.draining()
    }

    /// Whether the players of the link `cur`, which works, may move to `s`.
    fn may_replace(&self, s: &Slot, cur: SlotId, now: Ms) -> bool {
        let Some(c) = self.slot(cur).filter(|c| c.id != s.id) else { return false };
        let draining = |s: &Slot| self.candidates.get(s.cand).and_then(|c| c.score).is_some_and(|x| x.draining);
        !self.held(s.cand, now)
            && self.rank(s.cand) <= self.rank(c.cand)
            && (!draining(s) || draining(c))
            // PoPs given by hand are in the order they are wanted.
            && (self.selection == Selection::Measured || s.cand < c.cand)
    }

    /// The link to use when all that are up are draining.
    fn last_resort(&self) -> Option<SlotId> {
        self.active
            .filter(|&a| self.slot(a).is_some_and(|s| s.link.is_up()))
            .or_else(|| self.slots.iter().find(|s| s.link.is_up()).map(|s| s.id))
    }

    fn choose_active(&mut self, now: Ms, wall_ms: u64) {
        let cur = self.active.and_then(|a| self.slot(a)).filter(|s| self.usable(s)).map(|s| s.id);
        // One that works is only left for what the links themselves measure:
        // they ping all the time.
        let mut ranked: Vec<&Slot> =
            self.slots.iter().filter(|s| self.usable(s) && cur.is_none_or(|c| self.may_replace(s, c, now))).collect();
        ranked.sort_by_key(|s| (self.held(s.cand, now), self.preference(s)));
        let best = ranked.first().map(|s| s.id).or_else(|| if cur.is_none() { self.last_resort() } else { None });
        match (cur, best) {
            // Draining, and still all there is.
            (None, Some(b)) if self.active == Some(b) => {}
            (None, Some(b)) => {
                let up_for = self.slot(b).and_then(|s| s.link.up_for(now)).map_or(0, |d| d.as_millis() as Ms);
                if !self.ever_active && up_for < STARTUP_GRACE_MS {
                    // The most preferred link may still be handshaking.
                    let preferred_pending = self
                        .slots
                        .iter()
                        .min_by_key(|s| self.preference(s))
                        .is_some_and(|s| s.id != b && !s.link.is_up() && s.link.state() == State::Handshaking);
                    if preferred_pending {
                        return;
                    }
                }
                if self.ever_active {
                    self.failovers += 1;
                }
                self.activate(now, wall_ms, b);
            }
            (Some(c), Some(b)) => {
                let (Some(cs), Some(bs)) = (self.slot(c), self.slot(b)) else { return };
                let better = match self.rank(bs.cand).cmp(&self.rank(cs.cand)) {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => bs.link.recent().clearly_better_than(cs.link.recent()),
                };
                let chosen = self.choice_pending && self.rank(bs.cand) < self.rank(cs.cand);
                let settled = bs.link.up_for(now).is_some_and(|d| d.as_millis() as Ms >= HOLD_DOWN_MS);
                if self.hysteresis.observe(now, better.then_some(b)) && settled || chosen {
                    tracing::info!(chosen, "moving to a better PoP");
                    self.activate(now, wall_ms, b);
                }
            }
            _ => {
                self.hysteresis.observe(now, None);
            }
        }
    }

    fn activate(&mut self, now: Ms, wall_ms: u64, id: SlotId) {
        // The larger of old + 1 and Unix milliseconds, so epochs
        // keep increasing across agent restarts.
        self.epoch = (self.epoch + 1).max(wall_ms);
        let epoch = self.epoch;
        // New active first, so its keepalive leaves before the old one's.
        let order: Vec<SlotId> = std::iter::once(id).chain(self.slots.iter().map(|s| s.id).filter(|&s| s != id)).collect();
        for sid in order {
            if let Some(s) = self.slot_mut(sid) {
                let role = if sid == id { LinkRole::Active } else { LinkRole::Standby };
                s.link.set_role(now, role, epoch);
            }
            self.flush(sid);
        }
        self.active = Some(id);
        self.ever_active = true;
        self.hysteresis = Hysteresis::default();
        if self.slot(id).is_some_and(|s| self.rank(s.cand) == 0) {
            self.choice_pending = false;
        }
        let pop = self.slot(id).and_then(|s| s.link.pop_id());
        tracing::info!(pop, epoch, "active link is now PoP {}", pop.map_or("?".into(), |p| p.to_string()));
        self.events.push(MgrEvent::ActiveChanged { pop, epoch });
    }

    fn process_link_events(&mut self, now: Ms) {
        let mut evs = Vec::new();
        for s in &mut self.slots {
            for e in s.link.take_events() {
                evs.push((s.id, s.cand, s.link.pop_id(), e));
            }
        }
        for (id, cand, pop, e) in evs {
            match e {
                Event::Up => {
                    let alone = self.slots.iter().all(|s| s.id == id || !s.link.is_up());
                    let since = self.last_up.unwrap_or(self.started);
                    if alone && now.saturating_sub(since) >= ISOLATED_AFTER_MS {
                        self.next_round = now;
                        self.retry_round = REMEASURE_UNANSWERED_MS;
                    }
                    self.last_up = Some(now);
                    self.events.push(MgrEvent::LinkUp(pop));
                    self.update_required = false;
                    // A new link joins with the current epoch as standby;
                    // choose_active promotes it if needed.
                    let epoch = self.epoch;
                    let is_active = self.active == Some(id);
                    if let Some(s) = self.slot_mut(id) {
                        let role = if is_active { LinkRole::Active } else { LinkRole::Standby };
                        s.link.set_role(now, role, epoch);
                    }
                    self.flush(id);
                }
                Event::Down(r) => {
                    tracing::warn!(pop, "link down: {r:?}");
                    let was_up = r != DownReason::HandshakeTimeout;
                    self.events.push(MgrEvent::LinkDown { pop, was_up });
                    if self.active == Some(id) {
                        self.hold_down.insert(cand, now + HOLD_DOWN_MS);
                        self.active = None;
                    }
                    // Only a link that was up moves the "last connected"
                    // time; failed handshakes must not keep postponing
                    // the isolated state.
                    if was_up && self.slots.iter().all(|s| !s.link.is_up()) {
                        self.last_up = Some(now);
                    }
                }
                Event::Refused(r) => self.events.push(MgrEvent::Refused(pop, r)),
                Event::UpdateRequired(v) => {
                    // Said once until a link comes up again: every PoP may
                    // send it on every try, and anyone can forge it.
                    if !std::mem::replace(&mut self.update_required, true) {
                        self.events.push(MgrEvent::UpdateRequired(v));
                    }
                }
                Event::TunnelList(l) => self.events.push(MgrEvent::TunnelList(pop, l)),
                // `choose_active` moves away if it can.
                Event::Draining(d) => tracing::info!(pop, "PoP draining: {d}"),
                Event::PopId(p) => {
                    if let Some(c) = self.candidates.get_mut(cand) {
                        c.target.id = Some(p);
                    }
                }
                Event::PlayerReport(r) => {
                    // Only from a link whose PoP is known: the report's
                    // samples are checked against it.
                    if let Some(p) = pop {
                        self.events.push(MgrEvent::PlayerReport(p, r));
                    }
                }
                Event::MtuChanged(_) => self.events.push(MgrEvent::MtuChanged),
            }
        }
    }

    /// Inner MTU of the worst up link.
    pub fn min_inner_mtu(&self) -> u16 {
        self.slots
            .iter()
            .filter(|s| s.link.is_up())
            .map(|s| s.link.inner_mtu())
            .min()
            .unwrap_or(overlobby_proto::mtu::DEFAULT_INNER_MTU)
    }

    /// Seals a reply for the flow that arrived on PoP `pop`: on that link
    /// if it is up, else on the active link, else on any up link.
    pub fn seal_for(&mut self, pop: Option<u16>, inner: &[u8], out: &mut [u8]) -> Option<(SlotId, usize)> {
        let pick = pop
            .and_then(|p| self.slots.iter().find(|s| s.link.pop_id() == Some(p) && s.link.is_up()).map(|s| s.id))
            .or_else(|| self.active.filter(|a| self.slot(*a).is_some_and(|s| s.link.is_up())))
            .or_else(|| self.slots.iter().find(|s| s.link.is_up()).map(|s| s.id))?;
        let s = self.slot_mut(pick)?;
        let n = s.link.seal_data(inner, out)?;
        Some((pick, n))
    }

    pub fn status_due(&self, now: Ms) -> bool {
        self.last_status.is_none_or(|t| now.saturating_sub(t) >= STATUS_EVERY_MS)
            && self.active.and_then(|a| self.slot(a)).is_some_and(|s| s.link.is_up())
    }

    /// Sends a status report on the active link.
    pub fn send_status(&mut self, now: Ms, report: &StatusReport<'_>) {
        let Some(a) = self.active else { return };
        if let Some(s) = self.slot_mut(a) {
            if s.link.send_status(report) {
                self.last_status = Some(now);
            }
        }
        self.flush(a);
    }

    /// The agent was just claimed: refused links try again soon.
    pub fn claimed(&mut self, now: Ms) {
        for s in &mut self.slots {
            s.link.claimed(now);
        }
    }

    /// The socket of link `id` was replaced.
    pub fn path_changed(&mut self, now: Ms, id: SlotId) {
        if let Some(s) = self.slot_mut(id) {
            s.link.path_changed(now);
        }
        self.flush(id);
    }

    /// Forces a status report at the next opportunity.
    pub fn status_changed(&mut self) {
        self.last_status = None;
    }

    /// Replaces the candidates (a newer PoP list). Links to PoPs still in
    /// the list keep running; links to PoPs that left it (or stopped taking
    /// new links) are closed and replaced by the usual selection.
    pub fn set_candidates(&mut self, mut new: Vec<Candidate>) {
        let map: Vec<Option<usize>> = self
            .candidates
            .iter()
            .map(|c| new.iter().position(|n| n.target.key == c.target.key && n.target.addr == c.target.addr))
            .collect();
        for (old, m) in map.iter().enumerate() {
            if let Some(n) = m {
                new[*n].score = self.candidates[old].score;
            }
        }
        let mut gone = Vec::new();
        for s in &mut self.slots {
            match map.get(s.cand).copied().flatten() {
                Some(n) => s.cand = n,
                None => gone.push(s.id),
            }
        }
        self.hold_down = self
            .hold_down
            .iter()
            .filter_map(|(c, t)| map.get(*c).copied().flatten().map(|n| (n, *t)))
            .collect();
        self.recalled = self.recalled.iter().filter_map(|&c| map.get(c).copied().flatten()).collect();
        self.round = None;
        if self.candidates.is_empty() {
            // The first list ever: measure now, and choose only then.
            self.next_round = 0;
            self.measured_once = self.selection == Selection::Direct;
        }
        self.candidates = new;
        for id in gone {
            self.close_slot(id, CloseReason::Deselected);
        }
    }

    /// Sends `Close` on every link (shutdown).
    pub fn shutdown(&mut self) {
        self.shutting_down = true;
        let ids: Vec<SlotId> = self.slots.iter().map(|s| s.id).collect();
        for id in ids {
            if let Some(s) = self.slot_mut(id) {
                s.link.close(CloseReason::Shutdown);
            }
            self.flush(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::tests::{Harness, MiniPop};

    struct World {
        h: Harness,
        pops: Vec<MiniPop>,
        silent: Vec<bool>,
        rtt: Vec<Ms>,
        /// What an unsteady line adds to an answer of PoP n.
        slow: Box<dyn FnMut(usize) -> Ms>,
        mgr: LinkManager,
        addr_of: HashMap<SlotId, usize>,
        opened: usize,
        /// Datagrams the links sent.
        sent: usize,
        /// `was_up` of every link that went down.
        downs: Vec<bool>,
    }

    /// The answer of the PoP `pop_id` to a measurement ping.
    fn pong(ping: &[u8], pop_id: u16) -> Vec<u8> {
        use overlobby_proto::control::{self, ControlMessage, Pong};
        let ControlMessage::Ping(p) = control::decode_packet(ping).unwrap().message else { panic!() };
        let mut buf = [0u8; 64];
        let n = control::encode_unauthenticated(&ControlMessage::Pong(Pong { nonce: p.nonce, pop_id, draining: false }), &mut buf)
            .unwrap();
        buf[..n].to_vec()
    }

    impl World {
        fn new(n: usize) -> Self {
            let mut h = Harness::new();
            let pops: Vec<MiniPop> = (0..n).map(|i| MiniPop::new(i as u16 + 1, &mut h.rng)).collect();
            let cands = pops
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut t = p.target();
                    t.addr = SocketAddrV4::new("192.0.2.1".parse().unwrap(), 7000 + i as u16);
                    Candidate { target: t, site: String::new(), score: None }
                })
                .collect();
            let mgr = LinkManager::new(Selection::Direct, cands, 0);
            Self { h, silent: vec![false; n], rtt: vec![0; n], slow: Box::new(|_| 0), pops, mgr, addr_of: HashMap::new(), opened: 0, sent: 0, downs: Vec::new() }
        }

        fn step(&mut self, dt: Ms) {
            self.h.now += dt;
            let now = self.h.now;
            self.mgr.poll(now, &mut self.h.ctx());
            self.exchange();
        }

        fn exchange(&mut self) {
            for _ in 0..20 {
                for e in self.mgr.take_events() {
                    match e {
                        MgrEvent::Open(id, addr) => {
                            self.addr_of.insert(id, usize::from(addr.port() - 7000));
                            self.opened += 1;
                        }
                        // As the runtime does it: the closing socket sends
                        // its own packets only.
                        MgrEvent::Close(id) => {
                            self.mgr.take_outgoing_for(id);
                            self.addr_of.remove(&id);
                        }
                        MgrEvent::LinkDown { was_up, .. } => self.downs.push(was_up),
                        _ => {}
                    }
                }
                for (addr, ping) in self.mgr.take_measure_out() {
                    let p = usize::from(addr.port() - 7000);
                    if !self.silent[p] {
                        let now = self.h.now + self.rtt[p] + (self.slow)(p);
                        self.mgr.on_measure_datagram(now, &pong(&ping, p as u16 + 1));
                    }
                }
                let out = self.mgr.take_outgoing();
                self.sent += out.len();
                if out.is_empty() {
                    break;
                }
                for (id, pkt) in out {
                    let Some(&p) = self.addr_of.get(&id) else { continue };
                    if self.silent[p] {
                        continue;
                    }
                    let agent = self.h.me.public();
                    let replies = self.pops[p].handle(&mut self.h.rng, &agent, &pkt);
                    for r in replies {
                        let now = self.h.now + self.rtt[p] + (self.slow)(p);
                        let mut ctx = self.h.ctx();
                        self.mgr.on_datagram(now, &mut ctx, id, &r);
                    }
                }
            }
        }

        fn active_pop(&self) -> Option<u16> {
            self.mgr.active().and_then(|a| self.mgr.slot(a)).and_then(|s| s.link.pop_id())
        }
    }

    #[test]
    fn first_edge_becomes_active_and_failover_announces_new_epoch() {
        let mut w = World::new(2);
        w.step(0);
        w.step(10);
        assert_eq!(w.mgr.slots().len(), 2);
        assert_eq!(w.active_pop(), Some(1));
        assert!(w.pops[0].last_keepalive.unwrap().active);
        assert!(!w.pops[1].last_keepalive.unwrap().active);
        let e1 = w.mgr.epoch();
        assert_eq!(w.pops[0].last_keepalive.unwrap().link_epoch, e1);
        // PoP 1 goes silent.
        w.silent[0] = true;
        let mut gap = 0;
        while w.active_pop() != Some(2) {
            w.step(50);
            gap += 50;
            assert!(gap < 2_000, "failover took too long");
        }
        // Active dead-after is 750 ms; the switch happens on that poll.
        assert!((750..=850).contains(&gap), "gap {gap}");
        let k = w.pops[1].last_keepalive.unwrap();
        assert!(k.active);
        assert!(k.link_epoch > e1);
        assert_eq!(w.mgr.failovers(), 1);
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        // PoP 1 recovers: it comes back as standby, no immediate failback.
        w.silent[0] = false;
        for _ in 0..100 {
            w.step(500);
        }
        assert_eq!(w.active_pop(), Some(2));
        assert!(w.mgr.slots().iter().all(|s| s.link.is_up()));
        assert!(!w.pops[0].last_keepalive.unwrap().active);
    }

    /// This computer's connection hiccups: no PoP answers for 3 seconds.
    #[test]
    fn stays_when_the_standby_is_silent_too() {
        let mut w = World::new(2);
        for _ in 0..40 {
            w.step(50);
        }
        let epoch = w.mgr.epoch();
        w.silent = vec![true; 2];
        for _ in 0..60 {
            w.step(50);
            assert!(w.mgr.next_wakeup(w.h.now) > w.h.now, "busy loop");
        }
        assert!(w.sent < 100, "{} packets", w.sent);
        w.silent = vec![false; 2];
        for _ in 0..40 {
            w.step(50);
        }
        assert_eq!((w.active_pop(), w.mgr.epoch(), w.mgr.failovers()), (Some(1), epoch, 0));
        assert!(w.downs.is_empty());
        // The comparison is over, and the next silence is judged afresh.
        assert!(!w.mgr.comparing);
        w.silent[0] = true;
        for _ in 0..17 {
            w.step(50);
        }
        assert_eq!(w.active_pop(), Some(2));
    }

    /// The active PoP is gone, and the standby is far slower than usual or
    /// loses every other packet: it takes over, but not at once.
    #[test]
    fn a_standby_that_does_badly_takes_over_later() {
        for lossy in [false, true] {
            let mut w = World::new(2);
            for _ in 0..40 {
                w.step(50);
            }
            w.silent[0] = true;
            let mut gap = 0;
            while w.active_pop() != Some(2) {
                if lossy {
                    w.silent[1] = gap / 125 % 2 == 0;
                } else {
                    w.rtt[1] = 400;
                }
                w.step(125);
                gap += 125;
                assert!(gap < 5_000, "lossy {lossy}: never moved");
            }
            // The last answer came up to 250 ms before the silence.
            assert!((2_750..=3_250).contains(&gap), "lossy {lossy}: {gap}");
        }
    }

    /// A PoP that wants a newer version (or a forged packet saying so) does
    /// not hide that players can join.
    #[test]
    fn serving_wins_over_update_required() {
        let mut w = World::new(1);
        w.step(0);
        w.step(10);
        w.mgr.update_required = true;
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        w.silent[0] = true;
        for _ in 0..40 {
            w.step(50);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::UpdateRequired);
    }

    #[test]
    fn replies_use_the_arrival_link() {
        let mut w = World::new(2);
        w.step(0);
        w.step(10);
        let mut out = vec![0u8; 1600];
        let (sid, _) = w.mgr.seal_for(Some(2), b"\x45abc", &mut out).unwrap();
        assert_eq!(w.mgr.slot(sid).unwrap().link.pop_id(), Some(2));
        let (sid, _) = w.mgr.seal_for(None, b"\x45abc", &mut out).unwrap();
        assert_eq!(Some(sid), w.mgr.active());
        // The arrival link is down: fall back to the active link.
        w.silent[1] = true;
        for _ in 0..12 {
            w.step(500);
        }
        let (sid, _) = w.mgr.seal_for(Some(2), b"\x45abc", &mut out).unwrap();
        assert_eq!(w.mgr.slot(sid).unwrap().link.pop_id(), Some(1));
    }

    #[test]
    fn hysteresis_does_not_flap_under_oscillation() {
        // A candidate that is better only half the time never wins.
        let mut h = Hysteresis::default();
        let c = Some(SlotId(2));
        let mut switched = false;
        for i in 0..1000u64 {
            let obs = if (i / 20) % 2 == 0 { c } else { None };
            switched |= h.observe(i * 1_000, obs);
        }
        assert!(!switched);
        // Continuously better for SUSTAIN_MS: switch.
        let mut h = Hysteresis::default();
        assert!(!h.observe(0, c));
        assert!(!h.observe(SUSTAIN_MS - 1, c));
        assert!(h.observe(SUSTAIN_MS, c));
    }

    #[test]
    fn everything_silent_is_isolated_then_recovers() {
        let mut w = World::new(2);
        w.silent = vec![true, true];
        for _ in 0..80 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Isolated);
        assert!(!w.downs.is_empty() && w.downs.iter().all(|up| !up), "nothing was connected, so nothing was lost");
        w.silent = vec![false, false];
        for _ in 0..80 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        w.downs.clear();
        w.silent = vec![true, true];
        for _ in 0..80 {
            w.step(500);
        }
        assert_eq!(w.downs.iter().filter(|up| **up).count(), 2, "each link is lost once, however often it is retried");
    }

    /// With a spare PoP to try, links that stay down are replaced. The
    /// replacements must get their own time to connect, however long the
    /// agent has been running.
    #[test]
    fn long_outage_with_three_pops_recovers() {
        let mut w = World::new(3);
        for _ in 0..40 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        w.silent = vec![true; 3];
        for i in 0..240 {
            if i == 120 {
                w.sent = 0;
            }
            w.step(500);
        }
        assert!(w.sent <= 24, "{} handshakes in the second minute: replacing links must not restart the backoff", w.sent);
        assert_eq!(w.mgr.state(w.h.now), AgentState::Isolated);
        assert!(w.opened <= 2 + 2 * 9, "{} links opened in two minutes", w.opened);
        w.silent = vec![false; 3];
        for _ in 0..50 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        assert_eq!(w.mgr.slots().iter().filter(|s| s.link.is_up()).count(), 2);
    }

    #[test]
    fn a_lost_link_is_replaced_by_the_spare_pop() {
        let mut w = World::new(3);
        for _ in 0..40 {
            w.step(500);
        }
        for lost in [1, 0] {
            w.silent = vec![false; 3];
            w.silent[lost] = true;
            for _ in 0..60 {
                w.step(500);
                assert_eq!(w.mgr.slots().len(), 2);
            }
            assert!(w.mgr.slots().iter().all(|s| s.link.is_up()), "no standby 30 s after losing PoP {}", lost + 1);
            assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        }
    }

    /// The distant PoPs are back first after an outage. The agent must not
    /// stay on one for minutes once the close one answers.
    #[test]
    fn returns_to_the_close_pop_soon_after_an_outage() {
        let mut w = World::new(3);
        w.rtt = vec![13, 83, 181];
        w.mgr.selection = Selection::Measured;
        w.mgr.measured_once = false;
        w.silent = vec![true; 3];
        for _ in 0..1200 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Isolated);
        w.silent = vec![true, false, false];
        while w.active_pop().is_none() {
            w.step(500);
        }
        assert_ne!(w.active_pop(), Some(1));
        for _ in 0..20 {
            w.step(500);
        }
        w.silent[0] = false;
        let back = w.h.now;
        while w.active_pop() != Some(1) {
            w.step(500);
            assert!(w.h.now - back < 160_000, "still on PoP {:?}", w.active_pop());
        }
        assert!(w.h.now - back >= SUSTAIN_MS, "moved without waiting to be sure");
    }

    /// Being settled and being better count at the same time, not in turn.
    #[test]
    fn a_better_standby_takes_over_after_one_wait() {
        let mut w = measured(&[("", Some(83)), ("", Some(181)), ("", None)]);
        assert_eq!(w.active_pop(), Some(1));
        w.rtt = vec![83, 181, 13];
        w.mgr.candidates[2].score = Some(Score { rtt_ms: 13, loss_percent: 0, draining: false });
        let start = w.h.now;
        while w.active_pop() != Some(3) {
            w.step(500);
            assert!(w.h.now - start < SUSTAIN_MS + 15_000);
        }
    }

    /// Adds up to 200 ms to two of three answers of the PoPs `at` picks.
    fn unsteady(at: fn(usize) -> bool) -> Box<dyn FnMut(usize) -> Ms> {
        let mut x = 1u64;
        Box::new(move |p| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let r = x >> 40;
            if at(p) && !r.is_multiple_of(3) { r / 3 % 200 } else { 0 }
        })
    }

    #[test]
    fn an_unsteady_line_still_moves_to_the_closer_pop() {
        let mut w = measured(&[("", Some(150)), ("", Some(110))]);
        assert_eq!(w.active_pop(), Some(2));
        w.rtt = vec![60, 110];
        w.slow = unsteady(|_| true);
        run(&mut w, 240);
        assert_eq!(w.active_pop(), Some(1));
        let epoch = w.mgr.epoch();
        run(&mut w, 1_800);
        assert_eq!(w.mgr.epoch(), epoch, "moved once, and it stays");
    }

    /// Two PoPs are congested, and a third, farther one is clean.
    #[test]
    fn congested_pops_are_left_and_returned_to() {
        let mut w = measured(&[("", Some(60)), ("", Some(70)), ("", Some(110))]);
        assert_eq!(w.active_pop(), Some(1));
        w.rtt = vec![60, 70, 110];
        w.slow = Box::new(|p| if p < 2 { 150 } else { 0 });
        w.mgr.next_round = w.h.now;
        run(&mut w, 400);
        assert_eq!(w.active_pop(), Some(3));
        w.slow = Box::new(|_| 0);
        run(&mut w, 500);
        assert_eq!(w.active_pop(), Some(1));
    }

    #[test]
    fn one_very_slow_answer_moves_nothing() {
        let mut w = measured(&[("", Some(40)), ("", Some(50))]);
        w.rtt = vec![40, 50];
        run(&mut w, 100);
        let epoch = w.mgr.epoch();
        let mut left = 2;
        w.slow = Box::new(move |p| if p == 0 && left > 0 { left -= 1; 900 } else { 0 });
        run(&mut w, 200);
        assert_eq!(w.mgr.epoch(), epoch);
    }

    /// However late the first one is up.
    #[test]
    fn start_up_waits_for_the_closest_after_another_is_up() {
        let mut w = World::new(2);
        w.silent = vec![true; 2];
        run(&mut w, 60);
        w.silent[1] = false;
        while !w.mgr.slots().iter().any(|s| s.link.is_up()) {
            w.step(50);
        }
        assert_eq!(w.active_pop(), None);
        run(&mut w, 4);
        assert_eq!(w.active_pop(), Some(2), "but not for long");
    }

    #[test]
    fn rebalancing_brings_the_better_pop_up_as_standby() {
        let mut w = World::new(3);
        for _ in 0..40 {
            w.step(500);
        }
        w.mgr.selection = Selection::Measured;
        w.mgr.next_round = Ms::MAX;
        for (c, rtt_ms) in w.mgr.candidates.iter_mut().zip([10, 90, 20]) {
            c.score = Some(Score { rtt_ms, loss_percent: 0, draining: false });
        }
        w.step(500);
        w.step(500);
        let mut up: Vec<Option<u16>> = w.mgr.slots().iter().filter(|s| s.link.is_up()).map(|s| s.link.pop_id()).collect();
        up.sort_unstable();
        assert_eq!(up, vec![Some(1), Some(3)]);
        assert_eq!(w.opened, 3);
    }

    /// A world past its first measurement: `(site, rtt)` per PoP, `None`
    /// for one that did not answer.
    fn measured(pops: &[(&str, Option<u32>)]) -> World {
        let mut w = World::new(pops.len());
        w.mgr.selection = Selection::Measured;
        w.mgr.measured_once = true;
        w.mgr.next_round = Ms::MAX;
        for (c, (site, rtt)) in w.mgr.candidates.iter_mut().zip(pops) {
            c.site = (*site).into();
            c.score = rtt.map(|rtt_ms| Score { rtt_ms, loss_percent: 0, draining: false });
        }
        for _ in 0..20 {
            w.step(500);
        }
        w
    }

    fn linked(w: &World) -> Vec<u16> {
        let mut v: Vec<u16> = w.mgr.slots().iter().filter(|s| s.link.is_up()).filter_map(|s| s.link.pop_id()).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn the_standby_goes_to_another_site() {
        // PoP 2 is far better than PoP 3, but next door to PoP 1.
        let mut w = measured(&[("lon", Some(10)), ("lon", Some(11)), ("par", Some(60))]);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 3], Some(1)));
        for _ in 0..200 {
            w.step(500);
        }
        assert_eq!(w.opened, 2, "rebalancing must not undo it");
        // PoP 1 dies: the other site takes over at once, then PoP 2 comes
        // up as its standby.
        w.silent[0] = true;
        for _ in 0..60 {
            w.step(500);
        }
        assert_eq!((linked(&w), w.active_pop()), (vec![2, 3], Some(3)));
    }

    #[test]
    fn without_sites_the_two_best_are_linked() {
        let w = measured(&[("", Some(10)), ("", Some(11)), ("", Some(60))]);
        assert_eq!(linked(&w), vec![1, 2]);
    }

    #[test]
    fn one_site_is_used_twice_only_while_no_other_answers() {
        let w = measured(&[("lon", Some(10)), ("lon", Some(11))]);
        assert_eq!(linked(&w), vec![1, 2]);

        let mut w = measured(&[("lon", Some(10)), ("lon", Some(11)), ("par", None)]);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 2], Some(1)));
        assert_eq!(w.opened, 2);
        // Paris answers the next measurement: the standby moves there,
        // although it is slower, and stays.
        w.mgr.candidates[2].score = Some(Score { rtt_ms: 60, loss_percent: 0, draining: false });
        for _ in 0..200 {
            w.step(500);
        }
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 3], Some(1)));
        assert_eq!(w.opened, 3);
    }

    #[test]
    fn a_new_pop_list_with_sites_separates_the_links() {
        let mut w = measured(&[("", Some(10)), ("", Some(11)), ("", Some(60))]);
        assert_eq!(linked(&w), vec![1, 2]);
        let mut new = w.mgr.candidates.clone();
        for (c, site) in new.iter_mut().zip(["lon", "lon", "par"]) {
            c.site = site.into();
            c.score = None;
        }
        w.mgr.set_candidates(new);
        w.mgr.next_round = Ms::MAX;
        for _ in 0..20 {
            w.step(500);
        }
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 3], Some(1)));
    }

    /// A world at start-up that was linked to `last` (PoP ids) before.
    fn restarted(rtt: &[Ms], silent: &[u16], last: &[u16]) -> World {
        let mut w = World::new(rtt.len());
        w.rtt = rtt.to_vec();
        for p in silent {
            w.silent[usize::from(*p) - 1] = true;
        }
        w.mgr.selection = Selection::Measured;
        w.mgr.measured_once = false;
        let keys: Vec<PublicKey> = last.iter().map(|p| w.mgr.candidates[usize::from(*p) - 1].target.key).collect();
        w.mgr.recall(&keys);
        w
    }

    #[test]
    fn a_restart_links_to_the_last_pops_before_measuring() {
        // PoP 3 was the active one: it is preferred although PoP 2 comes
        // first in the list.
        let mut w = restarted(&[80, 20, 10, 90], &[], &[3, 2]);
        w.step(0);
        w.step(10);
        assert!(w.mgr.measuring());
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        assert_eq!((linked(&w), w.active_pop()), (vec![2, 3], Some(3)));
        let keys = [2, 1].map(|c: usize| w.mgr.candidates[c].target.key);
        assert_eq!(w.mgr.linked(), keys, "the active one first");
        for _ in 0..600 {
            w.step(100);
        }
        assert!(!w.mgr.measuring());
        assert_eq!((w.opened, w.active_pop()), (2, Some(3)), "they were still the best");
    }

    #[test]
    fn last_pops_that_do_not_answer_are_replaced_after_the_first_round() {
        for last in [&[3, 4][..], &[3], &[4, 1]] {
            let mut w = restarted(&[10, 20, 30, 40], &[3, 4], last);
            while linked(&w) != [1, 2] {
                w.step(100);
                assert!(w.h.now < 3_000, "{last:?}: linked to {:?}", linked(&w));
            }
            w.step(100);
            assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        }
    }

    /// The computer moved: the last PoPs work but are far away now.
    #[test]
    fn last_pops_that_are_far_now_serve_until_better_ones_take_over() {
        let mut w = restarted(&[10, 20, 180, 190], &[], &[3, 4]);
        w.step(0);
        w.step(200);
        assert_eq!(w.active_pop(), Some(3));
        while linked(&w) != [1, 2] {
            w.step(500);
            if w.h.now > 1_000 {
                assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
            }
            assert!(w.h.now < 2 * SUSTAIN_MS, "linked to {:?}", linked(&w));
        }
        assert_eq!(w.active_pop(), Some(1));
    }

    fn choice(w: &World, primary: usize, backup: Option<usize>) -> Option<Choice> {
        let key = |p: usize| w.mgr.candidates[p - 1].target.key;
        Some(Choice { primary: key(primary), backup: backup.map(key) })
    }

    fn choose(w: &mut World, primary: usize, backup: Option<usize>) {
        let c = choice(w, primary, backup);
        w.mgr.choose(w.h.now, c);
    }

    fn run(w: &mut World, secs: u64) {
        for _ in 0..secs * 2 {
            w.step(500);
        }
    }

    #[test]
    fn the_hosts_choice_is_used_at_once_whatever_the_ping() {
        let mut w = measured(&[("", Some(10)), ("", Some(20)), ("", Some(90)), ("", Some(80))]);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 2], Some(1)));
        choose(&mut w, 3, Some(4));
        for _ in 0..10 {
            w.step(500);
            assert_eq!(w.mgr.state(w.h.now), AgentState::Serving, "no gap while moving");
        }
        assert_eq!((linked(&w), w.active_pop()), (vec![3, 4], Some(3)));
        let opened = w.opened;
        run(&mut w, 200);
        assert_eq!((w.active_pop(), w.opened), (Some(3), opened), "better ones must not undo it");
        // The other way round: only the active link moves.
        choose(&mut w, 4, Some(3));
        w.step(500);
        assert_eq!((w.active_pop(), w.opened), (Some(4), opened));
        // Without a backup it is the best of the others.
        choose(&mut w, 4, None);
        run(&mut w, 5);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 4], Some(4)));
        // Automatic again: back to the best two, without a hurry.
        w.mgr.choose(w.h.now, None);
        run(&mut w, 5);
        assert_eq!(linked(&w), vec![1, 4]);
        assert_eq!(w.active_pop(), Some(4));
    }

    #[test]
    fn others_fill_in_while_the_chosen_pops_are_down() {
        let mut w = measured(&[("", Some(10)), ("", Some(20)), ("", Some(90)), ("", Some(80))]);
        choose(&mut w, 3, Some(4));
        run(&mut w, 5);
        assert_eq!(w.active_pop(), Some(3));
        w.silent[2] = true;
        w.silent[3] = true;
        w.mgr.candidates[2].score = None;
        w.mgr.candidates[3].score = None;
        run(&mut w, 60);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 2], Some(1)));
        // They are back: linked again soon, in use once they stayed up.
        w.silent[2] = false;
        w.silent[3] = false;
        for (c, rtt_ms) in [(2, 90), (3, 80)] {
            w.mgr.candidates[c].score = Some(Score { rtt_ms, loss_percent: 0, draining: false });
        }
        run(&mut w, 20);
        assert_eq!(w.active_pop(), Some(1), "not before it stayed up");
        run(&mut w, 150);
        assert_eq!((linked(&w), w.active_pop()), (vec![3, 4], Some(3)));
    }

    #[test]
    fn a_chosen_pop_next_door_to_the_active_one_takes_over() {
        let mut w = measured(&[("lon", Some(10)), ("lon", Some(11)), ("par", Some(60))]);
        assert_eq!((linked(&w), w.active_pop()), (vec![1, 3], Some(1)));
        choose(&mut w, 2, Some(3));
        run(&mut w, 5);
        assert_eq!((linked(&w), w.active_pop()), (vec![2, 3], Some(2)));
        // Back after an outage, when the one next door fills in: the same.
        w.silent[1] = true;
        run(&mut w, 60);
        assert_eq!(linked(&w), vec![1, 3]);
        w.silent[1] = false;
        run(&mut w, 200);
        assert_eq!((linked(&w), w.active_pop()), (vec![2, 3], Some(2)));
        // Two of one site would fail together, even when chosen.
        choose(&mut w, 2, Some(1));
        run(&mut w, 5);
        assert_eq!((linked(&w), w.active_pop()), (vec![2, 3], Some(2)));
    }

    #[test]
    fn the_only_working_link_is_kept_while_it_drains() {
        // With PoPs to spare, and without.
        for n in [3, 2] {
            let mut w = measured(&[("", Some(10)), ("", Some(20)), ("", Some(30))][..n]);
            assert_eq!(w.active_pop(), Some(1));
            for s in &mut w.silent[1..] {
                *s = true;
            }
            run(&mut w, 5);
            w.pops[0].draining = true;
            run(&mut w, 60);
            assert_eq!((linked(&w), w.active_pop(), w.mgr.failovers()), (vec![1], Some(1), 0));
            w.silent[1] = false;
            run(&mut w, 300);
            assert_eq!((w.active_pop(), w.mgr.failovers()), (Some(2), 1));
        }
    }

    #[test]
    fn both_draining_links_are_replaced() {
        let mut w = measured(&[("", Some(10)), ("", Some(20)), ("", Some(30)), ("", Some(40))]);
        w.pops[0].draining = true;
        w.pops[1].draining = true;
        for _ in 0..60 {
            w.step(500);
            assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
        }
        assert_eq!(linked(&w), vec![3, 4]);
    }

    #[test]
    fn a_refused_agent_is_not_isolated_while_it_asks_again() {
        let mut w = World::new(2);
        for p in &mut w.pops {
            p.refuse = Some(Refusal::UnknownAgent);
        }
        w.step(0);
        w.step(100);
        for _ in 0..1200 {
            // Between the question and its answer too.
            w.h.now += 500;
            let now = w.h.now;
            w.mgr.poll(now, &mut w.h.ctx());
            assert_eq!(w.mgr.state(now), AgentState::Unclaimed);
            w.exchange();
        }
    }

    #[test]
    fn a_draining_choice_is_left_alone() {
        let mut w = measured(&[("", Some(10)), ("", Some(20)), ("", Some(90))]);
        w.mgr.candidates[2].score = Some(Score { rtt_ms: 90, loss_percent: 0, draining: true });
        choose(&mut w, 3, Some(2));
        run(&mut w, 120);
        assert_eq!((linked(&w), w.active_pop(), w.opened), (vec![1, 2], Some(2), 2));
    }

    #[test]
    fn a_restart_links_to_the_chosen_pops() {
        let mut w = restarted(&[10, 20, 90, 80], &[], &[]);
        choose(&mut w, 3, Some(4));
        let last = w.mgr.candidates[0].target.key;
        w.mgr.recall(&[last]);
        w.step(0);
        w.step(100);
        assert!(w.mgr.measuring());
        assert_eq!((linked(&w), w.active_pop()), (vec![3, 4], Some(3)));
        run(&mut w, 200);
        assert_eq!((w.active_pop(), w.opened), (Some(3), 2));
        // A list without them: the others take over, and the choice is kept.
        let kept = w.mgr.choice();
        let new = w.mgr.candidates[..2].to_vec();
        w.mgr.set_candidates(new);
        run(&mut w, 5);
        assert_eq!((linked(&w), w.mgr.choice()), (vec![1, 2], kept));
    }

    #[test]
    fn only_listed_pops_are_recalled() {
        let mut w = restarted(&[10, 20, 30], &[], &[3]);
        let unknown = World::new(1).h.me.public();
        let k = w.mgr.candidates[2].target.key;
        w.mgr.recall(&[unknown, k, k]);
        assert_eq!(w.mgr.recalled, vec![2]);
        // A new list without it, before anything was linked.
        let new = w.mgr.candidates[..2].to_vec();
        w.mgr.set_candidates(new);
        assert!(w.mgr.recalled.is_empty());
        w.step(0);
        assert_eq!((w.opened, w.mgr.linked()), (0, Vec::new()));
        // `--edge` links to what it was given.
        let mut direct = World::new(2);
        let k = direct.mgr.candidates[1].target.key;
        direct.mgr.recall(&[k]);
        direct.step(0);
        direct.step(10);
        assert_eq!((direct.active_pop(), direct.mgr.linked()), (Some(1), Vec::new()));
    }

    #[test]
    fn a_closing_slot_takes_only_its_own_packets() {
        let mut w = World::new(1);
        w.mgr.outgoing = vec![(SlotId(1), vec![1]), (SlotId(2), vec![2]), (SlotId(1), vec![3])];
        assert_eq!(w.mgr.take_outgoing_for(SlotId(1)), vec![vec![1], vec![3]]);
        assert_eq!(w.mgr.take_outgoing(), vec![(SlotId(2), vec![2])]);
    }

    /// Every PoP refusing the key is an answer, not an outage.
    #[test]
    fn refused_links_are_not_replaced() {
        let mut w = World::new(3);
        for p in &mut w.pops {
            p.refuse = Some(Refusal::UnknownAgent);
        }
        w.step(0);
        for _ in 0..120 {
            w.step(500);
        }
        assert_eq!(w.opened, 2);
    }

    #[test]
    fn a_link_opened_late_gets_its_full_time_to_connect() {
        let mut w = World::new(3);
        w.silent = vec![true; 3];
        for _ in 0..120 {
            w.step(500);
        }
        // Two links, each replaced every REPLACE_AFTER_MS at the soonest.
        let opened = w.mgr.next_slot - 1;
        assert!((3..=10).contains(&opened), "{opened} links opened in 60 s");
        w.silent = vec![false; 3];
        for _ in 0..80 {
            w.step(500);
        }
        assert_eq!(w.mgr.state(w.h.now), AgentState::Serving);
    }

    #[test]
    fn unknown_key_everywhere_is_unclaimed() {
        let mut w = World::new(2);
        for p in &mut w.pops {
            p.refuse = Some(Refusal::UnknownAgent);
        }
        w.step(0);
        w.step(10);
        assert_eq!(w.mgr.state(w.h.now), AgentState::Unclaimed);
    }

    #[test]
    fn measured_selection_links_to_the_best_two() {
        use overlobby_proto::control::{self, ControlMessage, Pong};
        let mut h = Harness::new();
        let pops: Vec<MiniPop> = (0..3).map(|i| MiniPop::new(i + 1, &mut h.rng)).collect();
        let cands: Vec<Candidate> = pops
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut t = p.target();
                t.addr = SocketAddrV4::new("192.0.2.1".parse().unwrap(), 7000 + i as u16);
                Candidate { target: t, site: String::new(), score: None }
            })
            .collect();
        let mut mgr = LinkManager::new(Selection::Measured, cands, 0);
        assert_eq!(mgr.state(0), AgentState::Selecting);
        assert!(mgr.measuring() && mgr.others(0).iter().all(|(_, s)| s.is_none()));
        let mut seen_early = false;
        // PoP 3 answers fastest, then PoP 1; PoP 2 never answers.
        let rtts = [Some(30u64), None, Some(10u64)];
        let mut now = 0;
        while mgr.state(now) == AgentState::Selecting {
            mgr.poll(now, &mut h.ctx());
            for (addr, ping) in mgr.take_measure_out() {
                let ci = usize::from(addr.port() - 7000);
                let ControlMessage::Ping(p) = control::decode_packet(&ping).unwrap().message else { panic!() };
                if let Some(rtt) = rtts[ci] {
                    let mut buf = [0u8; 64];
                    let pong = Pong { nonce: p.nonce, pop_id: ci as u16 + 1, draining: false };
                    let n = control::encode_unauthenticated(&ControlMessage::Pong(pong), &mut buf).unwrap();
                    mgr.on_measure_datagram(now + rtt, &buf[..n]);
                }
            }
            now += 10;
            seen_early |= mgr.measuring()
                && mgr
                    .others(now)
                    .iter()
                    .any(|(_, s)| s.is_some_and(|s| s.rtt_ms == 10));
            assert!(now < 10_000);
        }
        let mut ctx = h.ctx();
        mgr.poll(now, &mut ctx);
        let linked: Vec<usize> = mgr.slots().iter().map(|s| s.cand).collect();
        assert_eq!(linked, vec![2, 0]);
        assert_eq!(mgr.candidates[2].score.unwrap().rtt_ms, 10);
        assert!(mgr.candidates[1].score.is_none());
        assert!(seen_early, "pings show while the round runs");
        let others: Vec<_> = mgr
            .others(now)
            .iter()
            .map(|(t, s)| (t.id, s.is_some()))
            .collect();
        assert_eq!(
            others,
            vec![(Some(2), false)],
            "only the PoP without a link"
        );
    }
}
