//! Per-player quality: what each player's path looks
//! like, leg by leg, from numbers the agent measured itself or got from the
//! PoPs over its own links. Nothing here needs the control plane.
//!
//! - **player leg** (player to the location they joined through): from the
//!   `PlayerReport`s the PoPs send (control type 0x0F). A PoP reports only
//!   the players whose traffic it carries to this agent (it is their *via*
//!   PoP), so a sample is accepted only if its `via_pop` is the PoP whose
//!   link it came on, and only for a flow the agent has (a PoP cannot make
//!   the agent show players it never saw). Samples not refreshed within
//!   [`SAMPLE_EXPIRY_MS`] are dropped.
//! - **mesh leg** (between two of our locations): from the same sample.
//! - **link leg** (via location to this computer): the agent's own link to
//!   the via PoP (smoothed RTT, RTT variation, keepalive loss).
//! - **local leg** (this computer to the game server): the duration of the
//!   health check's TCP connect, every 30 s; stale after [`LOCAL_STALE_MS`].
//!
//! The estimate (4.3.9) is the sum of the legs, only when the player leg,
//! the mesh leg (when there is one) and the link leg are all known and none
//! is stale; without the local leg it is still given and says so.
//!
//! Sans-IO: time comes in as [`Ms`], flows as the relay's table. Every
//! table here is bounded.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;

use overlobby_proto::control::{PlayerReport, PlayerSample, SampleMethod, MAX_REPORT_PARTS};
use serde::{Deserialize, Serialize};

use crate::datapath::flows::{FlowKey, FlowTable};
use crate::datapath::packet::{PROTO_TCP, PROTO_UDP};
use crate::time::Ms;

/// A sample not refreshed for this long is dropped (3 report intervals).
pub const SAMPLE_EXPIRY_MS: Ms = 6_000;
/// Most samples kept (all PoPs together). One report carries at most 248.
pub const MAX_SAMPLES: usize = 1024;
/// Most players in one document (sampled first, then the agent's other
/// flows).
pub const MAX_DOC_PLAYERS: usize = 1024;
/// History of the player leg: one point per step, this many points (15 min).
pub const HISTORY_STEP_MS: Ms = 10_000;
pub const HISTORY_POINTS: usize = 90;
/// The local leg is stale after three missed health checks.
pub const LOCAL_STALE_MS: Ms = 90_000;
/// `players.v1.json`.
pub const FORMAT: u32 = 1;

/// One part of a `PlayerReport`, owned (a link event).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub report_id: u32,
    pub part: u8,
    pub parts: u8,
    pub truncated: bool,
    pub samples: Vec<PlayerSample>,
}

impl Report {
    pub fn from_wire(r: &PlayerReport<'_>) -> Self {
        Self {
            report_id: r.report_id,
            part: r.part,
            parts: r.parts,
            truncated: r.truncated(),
            samples: r.samples.iter().collect(),
        }
    }
}

fn key_of(s: &PlayerSample) -> FlowKey {
    FlowKey {
        proto: s.proto,
        player: s.player,
        public: s.public,
    }
}

/// Player-leg values sampled once, when the player joined.
fn join_time(m: SampleMethod) -> bool {
    matches!(m, SampleMethod::TcpJoin | SampleMethod::StunJoin)
}

/// Live methods: the relay's kernel estimate, and the reserved phase-2 XDP
/// methods (4 and 5).
fn live(m: SampleMethod) -> bool {
    matches!(m, SampleMethod::TcpLive | SampleMethod::Other(4 | 5))
}

fn method_name(m: SampleMethod) -> Option<&'static str> {
    match m {
        SampleMethod::None => None,
        SampleMethod::TcpJoin => Some("tcp_join"),
        SampleMethod::TcpLive => Some("tcp_live"),
        SampleMethod::StunJoin => Some("stun_join"),
        SampleMethod::Other(4) => Some("tcp_live_xdp"),
        SampleMethod::Other(5) => Some("stun_live"),
        SampleMethod::Other(_) => Some("other"),
    }
}

/// Microseconds to milliseconds, one decimal.
fn ms(us: u32) -> f64 {
    (f64::from(us) / 100.0).round() / 10.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[derive(Clone, Debug, Default)]
struct History {
    last_step: u64,
    points: VecDeque<Option<f32>>,
}

impl History {
    fn record(&mut self, now: Ms, v: Option<f32>) {
        let step = now / HISTORY_STEP_MS;
        if self.points.is_empty() {
            self.points.push_back(v);
        } else if step <= self.last_step {
            if let (Some(back), Some(v)) = (self.points.back_mut(), v) {
                *back = Some(v);
            }
            return;
        } else {
            let gap = (step - self.last_step - 1).min(HISTORY_POINTS as u64);
            for _ in 0..gap {
                self.points.push_back(None);
            }
            self.points.push_back(v);
        }
        self.last_step = step;
        while self.points.len() > HISTORY_POINTS {
            self.points.pop_front();
        }
    }

    /// Oldest first, ending at the current step; `None` where nothing was
    /// measured.
    fn values(&self, now: Ms) -> Vec<Option<f64>> {
        if self.points.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<f64>> = self.points.iter().map(|p| p.map(|v| round1(f64::from(v)))).collect();
        let behind = (now / HISTORY_STEP_MS).saturating_sub(self.last_step).min(HISTORY_POINTS as u64);
        out.extend(std::iter::repeat_n(None, behind as usize));
        let skip = out.len().saturating_sub(HISTORY_POINTS);
        out.drain(..skip);
        out
    }
}

#[derive(Clone, Debug)]
struct Entry {
    sample: PlayerSample,
    tunnel_id: u64,
    /// The PoP whose report carried it (its `via_pop`).
    pop: u16,
    received: Ms,
    history: History,
}

#[derive(Clone, Debug)]
struct Pending {
    report_id: u32,
    parts: u8,
    seen: u8,
    keys: HashSet<FlowKey>,
    started: Ms,
}

/// The last health check of one tunnel's game server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalProbe {
    /// The tunnel has no TCP port; version 1 cannot time UDP-only games.
    NotMeasurable,
    /// The connect failed.
    Failed { at: Ms },
    /// The connect took `rtt_us`.
    Ok { rtt_us: u32, at: Ms },
}

/// Why samples were refused, for `status --json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub reports: u64,
    pub samples: u64,
    /// For a flow this agent does not have.
    pub unknown_flow: u64,
    /// `via_pop` is not the PoP whose link carried the report.
    pub wrong_via: u64,
    /// The table was full.
    pub full: u64,
}

/// What a link looks like to the document.
#[derive(Clone, Debug, Default)]
pub struct LinkInfo {
    pub pop: Option<u16>,
    pub name: String,
    pub active: bool,
    /// The link's own state word (up, handshaking, ...).
    pub state: String,
    pub rtt_us: Option<u32>,
    pub rttvar_us: Option<u32>,
    pub loss_permille: u16,
}

impl LinkInfo {
    fn up(&self) -> bool {
        self.state == "up"
    }
}

/// A tunnel as the document names it.
#[derive(Clone, Debug, Default)]
pub struct TunnelInfo {
    pub tunnel_id: u64,
    pub label: String,
    pub profile: String,
}

/// Everything the document needs besides the samples.
pub struct Inputs<'a> {
    pub now: Ms,
    pub unix_ms: u64,
    pub links: &'a [LinkInfo],
    pub tunnels: &'a [TunnelInfo],
    pub flows: &'a FlowTable,
    /// PoP id to name, for every PoP the agent knows.
    pub names: &'a HashMap<u16, String>,
    pub last_failover: Option<FailoverDoc>,
}

pub struct Quality {
    entries: HashMap<FlowKey, Entry>,
    pending: HashMap<u16, Pending>,
    /// Per PoP: last report part, and whether its last report was cut.
    last_report: HashMap<u16, (Ms, bool)>,
    local: HashMap<u64, LocalProbe>,
    /// Hashes flow keys into the opaque per-player ids of the local API.
    ids: std::hash::RandomState,
    pub counters: Counters,
}

impl Default for Quality {
    fn default() -> Self {
        Self::new()
    }
}

impl Quality {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            pending: HashMap::new(),
            last_report: HashMap::new(),
            local: HashMap::new(),
            ids: std::hash::RandomState::new(),
            counters: Counters::default(),
        }
    }

    /// One part of a `PlayerReport` from PoP `pop`, which came on the link
    /// to that PoP. `tunnel_of` finds the tunnel of a flow the agent has.
    pub fn on_report(&mut self, now: Ms, pop: u16, r: &Report, tunnel_of: impl Fn(&FlowKey) -> Option<u64>) {
        if r.parts == 0 || r.parts > MAX_REPORT_PARTS || r.part >= r.parts {
            return;
        }
        self.counters.reports += 1;
        self.last_report.insert(pop, (now, r.truncated));
        let fresh = self.pending.get(&pop).is_none_or(|p| p.report_id != r.report_id || p.parts != r.parts);
        if fresh {
            self.pending.insert(
                pop,
                Pending {
                    report_id: r.report_id,
                    parts: r.parts,
                    seen: 0,
                    keys: HashSet::new(),
                    started: now,
                },
            );
        }
        let mut keys = Vec::with_capacity(r.samples.len());
        for s in &r.samples {
            self.counters.samples += 1;
            if s.via_pop != pop {
                self.counters.wrong_via += 1;
                continue;
            }
            let key = key_of(s);
            let Some(tunnel_id) = tunnel_of(&key) else {
                self.counters.unknown_flow += 1;
                continue;
            };
            if !self.entries.contains_key(&key) && self.entries.len() >= MAX_SAMPLES {
                self.counters.full += 1;
                continue;
            }
            let e = self.entries.entry(key).or_insert_with(|| Entry {
                sample: *s,
                tunnel_id,
                pop,
                received: now,
                history: History::default(),
            });
            e.sample = *s;
            e.tunnel_id = tunnel_id;
            e.pop = pop;
            e.received = now;
            if live(s.method) {
                let v = s.player_rtt_us().filter(|_| !s.stale()).map(|us| us as f32 / 1000.0);
                e.history.record(now, v);
            }
            keys.push(key);
        }
        let Some(p) = self.pending.get_mut(&pop) else { return };
        p.seen |= 1 << r.part;
        p.keys.extend(keys);
        if p.seen.count_ones() == u32::from(p.parts) {
            // A whole report replaces the last one from this PoP: players
            // it no longer lists are gone at once, not after the expiry.
            if let Some(done) = self.pending.remove(&pop) {
                self.entries.retain(|k, e| e.pop != pop || done.keys.contains(k));
            }
        }
    }

    /// The health check of `tunnel_id` finished.
    pub fn on_local(&mut self, tunnel_id: u64, probe: LocalProbe) {
        self.local.insert(tunnel_id, probe);
    }

    /// Forgets tunnels that are gone.
    pub fn retain_tunnels(&mut self, keep: impl Fn(u64) -> bool) {
        self.local.retain(|id, _| keep(*id));
        self.entries.retain(|_, e| keep(e.tunnel_id));
    }

    pub fn expire(&mut self, now: Ms) {
        self.entries.retain(|_, e| now.saturating_sub(e.received) <= SAMPLE_EXPIRY_MS);
        self.pending.retain(|_, p| now.saturating_sub(p.started) <= SAMPLE_EXPIRY_MS);
        self.last_report.retain(|_, (t, _)| now.saturating_sub(*t) <= SAMPLE_EXPIRY_MS);
    }

    /// Some PoP is sending player reports: per-player ping is real data.
    pub fn reporting(&self, now: Ms) -> bool {
        self.last_report.values().any(|(t, _)| now.saturating_sub(*t) <= SAMPLE_EXPIRY_MS)
    }

    /// The local RTT to report to the PoP (`TunnelHealth.local_rtt_us`),
    /// 0 when unknown or stale.
    pub fn local_rtt_us(&self, now: Ms, tunnel_id: u64) -> u32 {
        match self.local.get(&tunnel_id) {
            Some(LocalProbe::Ok { rtt_us, at }) if now.saturating_sub(*at) <= LOCAL_STALE_MS => (*rtt_us).max(1),
            _ => 0,
        }
    }

    fn local_leg(&self, now: Ms, tunnel_id: u64) -> LegDoc {
        match self.local.get(&tunnel_id) {
            None => LegDoc::unknown("not_measured_yet"),
            Some(LocalProbe::NotMeasurable) => LegDoc::unknown("not_measurable"),
            Some(LocalProbe::Failed { .. }) => LegDoc::unknown("probe_failed"),
            Some(LocalProbe::Ok { rtt_us, at }) => {
                let age = now.saturating_sub(*at);
                LegDoc {
                    state: if age > LOCAL_STALE_MS { "stale" } else { "ok" }.into(),
                    rtt_ms: Some(ms(*rtt_us)),
                    age_s: Some(age / 1000),
                    ..LegDoc::default()
                }
            }
        }
    }

    /// An opaque id for a player's flow: stable while the agent runs, and
    /// meaningless outside it.
    pub fn player_id(&self, key: &FlowKey) -> String {
        format!("{:016x}", self.ids.hash_one(key))
    }

    /// The `players` document (players.v1.json).
    pub fn document(&self, i: &Inputs<'_>) -> PlayersDoc {
        let now = i.now;
        let link_of = |pop: u16| i.links.iter().find(|l| l.pop == Some(pop));
        let name_of = |pop: u16| {
            i.names
                .get(&pop)
                .cloned()
                .or_else(|| link_of(pop).map(|l| l.name.clone()).filter(|n| !n.is_empty()))
        };
        let mut players = Vec::new();
        let mut truncated = self.last_report.values().any(|(t, cut)| *cut && now.saturating_sub(*t) <= SAMPLE_EXPIRY_MS);
        let mut listed: HashSet<FlowKey> = HashSet::new();
        // Players with a sample whose flow is still there, then every other
        // flow (ping unknown).
        let mut sampled: Vec<(&FlowKey, &Entry)> = self.entries.iter().filter(|(k, _)| i.flows.get(k).is_some()).collect();
        sampled.sort_by_key(|(k, e)| (e.tunnel_id, k.player, k.public, k.proto));
        for (key, e) in sampled {
            if players.len() >= MAX_DOC_PLAYERS {
                truncated = true;
                break;
            }
            listed.insert(*key);
            players.push(self.sampled_player(i, key, e, link_of(e.pop), &name_of));
        }
        let mut rest: Vec<_> = i.flows.iter().filter(|(k, _)| !listed.contains(k)).collect();
        rest.sort_by_key(|(k, f)| (f.tunnel_id, k.player, k.public, k.proto));
        for (key, f) in rest {
            if players.len() >= MAX_DOC_PLAYERS {
                truncated = true;
                break;
            }
            let link = link_of(f.link);
            players.push(PlayerDoc {
                id: self.player_id(key),
                tunnel_id: f.tunnel_id,
                player: key.player.to_string(),
                public: key.public.to_string(),
                proto: proto_name(key.proto).into(),
                entry_pop: None,
                entry_name: None,
                via_pop: (f.link != 0).then_some(f.link),
                via_name: (f.link != 0).then(|| name_of(f.link)).flatten(),
                connected_s: Some(now.saturating_sub(f.created) / 1000),
                reported_ago_s: None,
                relayed: false,
                legs: Legs {
                    player: LegDoc::unknown(if self.reporting(now) {
                        unmeasured_reason(key.proto)
                    } else {
                        "not_measured_yet"
                    }),
                    mesh: LegDoc::unknown("not_measured_yet"),
                    link: link_leg(link),
                    local: self.local_leg(now, f.tunnel_id),
                },
                estimate_ms: None,
                estimate_excludes: Vec::new(),
                estimate_at_join: false,
                history: HistoryDoc {
                    step_s: HISTORY_STEP_MS / 1000,
                    player_rtt_ms: Vec::new(),
                },
            });
        }
        let mut tunnels: BTreeMap<u64, &TunnelInfo> = BTreeMap::new();
        for t in i.tunnels {
            tunnels.entry(t.tunnel_id).or_insert(t);
        }
        PlayersDoc {
            format: FORMAT,
            as_of_ms: i.unix_ms,
            control_plane_needed: false,
            reporting: self.reporting(now),
            links: i
                .links
                .iter()
                .map(|l| LinkDoc {
                    pop: l.pop,
                    name: l.name.clone(),
                    role: if l.active { "active" } else { "standby" }.into(),
                    state: l.state.clone(),
                    rtt_ms: l.rtt_us.map(ms),
                    jitter_ms: l.rttvar_us.map(ms),
                    loss_pct: f64::from(l.loss_permille) / 10.0,
                })
                .collect(),
            last_failover: i.last_failover.clone(),
            tunnels: tunnels
                .values()
                .map(|t| TunnelDoc {
                    tunnel_id: t.tunnel_id,
                    label: t.label.clone(),
                    profile: t.profile.clone(),
                    local: self.local_leg(now, t.tunnel_id),
                })
                .collect(),
            players,
            players_truncated: truncated,
        }
    }

    fn sampled_player(&self, i: &Inputs<'_>, key: &FlowKey, e: &Entry, link: Option<&LinkInfo>, name_of: &dyn Fn(u16) -> Option<String>) -> PlayerDoc {
        let now = i.now;
        let s = &e.sample;
        // Seconds since the PoP took the sample, plus the time since it
        // arrived here.
        let age_s = u64::from(s.player_age_s) + now.saturating_sub(e.received) / 1000;
        let player = match s.player_rtt_us() {
            None => LegDoc::unknown(if s.method == SampleMethod::None { unmeasured_reason(s.proto) } else { "not_measured_yet" }),
            Some(rtt) => LegDoc {
                state: if s.stale() { "stale" } else { "ok" }.into(),
                method: method_name(s.method).map(String::from),
                rtt_ms: Some(ms(rtt)),
                jitter_ms: s.player_rttvar_us().map(ms),
                resent_pct: s.player_resent_permille().map(|p| f64::from(p) / 10.0),
                age_s: Some(age_s),
                ..LegDoc::default()
            },
        };
        let mesh = if s.entry_pop == s.via_pop {
            LegDoc {
                state: "none".into(),
                ..LegDoc::default()
            }
        } else {
            match s.mesh() {
                Some(m) => LegDoc {
                    state: "ok".into(),
                    rtt_ms: Some(ms(m.rtt_us)),
                    jitter_ms: Some(ms(m.rttvar_us)),
                    loss_pct: Some(f64::from(m.loss_permille) / 10.0),
                    ..LegDoc::default()
                },
                None => LegDoc::unknown("not_measured_yet"),
            }
        };
        let link = link_leg(link);
        let local = self.local_leg(now, e.tunnel_id);
        let (estimate_ms, estimate_excludes) = estimate(&player, &mesh, &link, &local);
        PlayerDoc {
            id: self.player_id(key),
            tunnel_id: e.tunnel_id,
            player: key.player.to_string(),
            public: key.public.to_string(),
            proto: proto_name(key.proto).into(),
            entry_pop: Some(s.entry_pop),
            entry_name: name_of(s.entry_pop),
            via_pop: Some(s.via_pop),
            via_name: name_of(s.via_pop),
            connected_s: Some(u64::from(s.connected_s)),
            reported_ago_s: Some(now.saturating_sub(e.received) / 1000),
            relayed: s.relayed(),
            estimate_at_join: estimate_ms.is_some() && join_time(s.method),
            legs: Legs { player, mesh, link, local },
            estimate_ms,
            estimate_excludes,
            history: HistoryDoc {
                step_s: HISTORY_STEP_MS / 1000,
                player_rtt_ms: if live(s.method) { e.history.values(now) } else { Vec::new() },
            },
        }
    }
}

fn proto_name(p: u8) -> &'static str {
    match p {
        PROTO_TCP => "tcp",
        PROTO_UDP => "udp",
        _ => "other",
    }
}

/// Why the PoP has no ping for a player: TCP players are timed when they
/// join (so not yet, or the PoP missed it); other UDP games cannot be.
fn unmeasured_reason(proto: u8) -> &'static str {
    if proto == PROTO_TCP {
        "not_measured_yet"
    } else {
        "not_measurable"
    }
}

fn link_leg(link: Option<&LinkInfo>) -> LegDoc {
    match link {
        Some(l) if l.up() => match l.rtt_us {
            Some(rtt) => LegDoc {
                state: "ok".into(),
                rtt_ms: Some(ms(rtt)),
                jitter_ms: l.rttvar_us.map(ms),
                loss_pct: Some(f64::from(l.loss_permille) / 10.0),
                ..LegDoc::default()
            },
            None => LegDoc::unknown("not_measured_yet"),
        },
        _ => LegDoc::unknown("link_down"),
    }
}

/// The sum of the legs, only when player, mesh (if it
/// applies) and link are known and fresh; the local leg is left out (and
/// named) when it is not.
pub fn estimate(player: &LegDoc, mesh: &LegDoc, link: &LegDoc, local: &LegDoc) -> (Option<f64>, Vec<String>) {
    let ok = LegDoc::known;
    if !ok(player) || !ok(link) || !(mesh.state == "none" || ok(mesh)) {
        return (None, Vec::new());
    }
    let mut sum = player.rtt_ms.unwrap_or(0.0) + link.rtt_ms.unwrap_or(0.0) + mesh.rtt_ms.unwrap_or(0.0);
    let mut excludes = Vec::new();
    if ok(local) {
        sum += local.rtt_ms.unwrap_or(0.0);
    } else {
        excludes.push("local".to_string());
    }
    (Some(round1(sum)), excludes)
}

// -------------------------------------------------------------- document

/// `players.v1.json`. Fields are only ever added. Numbers that are not
/// known are left out, never zero.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PlayersDoc {
    pub format: u32,
    /// Wall clock when the document was made.
    pub as_of_ms: u64,
    /// Always false: every input comes from the PoPs over the agent's links.
    pub control_plane_needed: bool,
    /// A PoP sent a player report in the last 6 seconds.
    pub reporting: bool,
    pub links: Vec<LinkDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failover: Option<FailoverDoc>,
    pub tunnels: Vec<TunnelDoc>,
    pub players: Vec<PlayerDoc>,
    /// Some players are not listed (a PoP or this document hit its cap).
    pub players_truncated: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LinkDoc {
    pub pop: Option<u16>,
    pub name: String,
    /// active or standby.
    pub role: String,
    /// up, handshaking, backoff, ...
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FailoverDoc {
    pub from_pop: Option<u16>,
    pub to_pop: Option<u16>,
    pub gap_ms: u64,
    pub ago_s: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TunnelDoc {
    pub tunnel_id: u64,
    pub label: String,
    pub profile: String,
    /// This computer to the game server.
    pub local: LegDoc,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PlayerDoc {
    /// Opaque, stable while the agent runs.
    pub id: String,
    pub tunnel_id: u64,
    /// The player's address and port (shown only on this computer).
    pub player: String,
    /// The address and port the player used.
    pub public: String,
    /// tcp or udp.
    pub proto: String,
    /// The location the player joined through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_pop: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name: Option<String>,
    /// The location whose link carries the player to this computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_pop: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_s: Option<u64>,
    /// Seconds since the PoP's report about this player arrived; absent
    /// when no PoP reports the player.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_ago_s: Option<u64>,
    /// Hostname-routed through the PoP's relay.
    pub relayed: bool,
    pub legs: Legs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate_ms: Option<f64>,
    /// Legs the estimate leaves out (only "local").
    pub estimate_excludes: Vec<String>,
    /// The player leg was measured when they joined, so the estimate is
    /// from then too.
    pub estimate_at_join: bool,
    pub history: HistoryDoc,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Legs {
    pub player: LegDoc,
    pub mesh: LegDoc,
    pub link: LegDoc,
    pub local: LegDoc,
}

/// One leg. `state`: ok, stale, unknown (with `reason`: not_measurable,
/// not_measured_yet, link_down, probe_failed) or none (a mesh leg that
/// does not apply).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LegDoc {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Player leg: tcp_join, tcp_live, stun_join, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resent_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_s: Option<u64>,
}

impl LegDoc {
    fn unknown(reason: &str) -> Self {
        Self {
            state: "unknown".into(),
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn known(&self) -> bool {
        self.state == "ok" && self.rtt_ms.is_some()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HistoryDoc {
    pub step_s: u64,
    /// The player leg, oldest first, live methods only.
    pub player_rtt_ms: Vec<Option<f64>>,
}

// ------------------------------------------------------------------ text

/// `overlobby players`: one block per tunnel, grouped by the way in.
pub fn render_text(d: &PlayersDoc) -> String {
    let mut o = String::new();
    let name = |pop: Option<u16>, n: &Option<String>| n.clone().unwrap_or_else(|| pop.map_or_else(|| "?".into(), |p| format!("location {p}")));
    let leg_ms = |l: &LegDoc| l.rtt_ms.map(|v| format!("{v} ms"));
    if d.tunnels.is_empty() {
        o.push_str("No servers yet.\n");
    }
    for t in &d.tunnels {
        let title = if t.label.is_empty() { format!("server {}", t.tunnel_id) } else { t.label.clone() };
        let game = overlobby_profiles::builtin().get(&t.profile).map(|p| format!(" ({})", p.name)).unwrap_or_default();
        let local = match (t.local.state.as_str(), leg_ms(&t.local)) {
            ("ok", Some(v)) => v,
            ("stale", Some(v)) => format!("{v} (last measured {} s ago)", t.local.age_s.unwrap_or(0)),
            _ if t.local.reason.as_deref() == Some("not_measurable") => "can't check this game".into(),
            _ if t.local.reason.as_deref() == Some("probe_failed") => "not answering".into(),
            _ => "unknown".into(),
        };
        o.push_str(&format!("{title}{game}   your computer to the game: {local}\n"));
        let mine: Vec<&PlayerDoc> = d.players.iter().filter(|p| p.tunnel_id == t.tunnel_id).collect();
        if mine.is_empty() {
            o.push_str("  nobody's playing right now\n");
            continue;
        }
        let mut groups: BTreeMap<(Option<u16>, Option<u16>), Vec<&PlayerDoc>> = BTreeMap::new();
        for p in mine {
            groups.entry((p.entry_pop, p.via_pop)).or_default().push(p);
        }
        for ((entry, via), ps) in groups {
            let first = ps[0];
            let link = leg_ms(&first.legs.link).unwrap_or_else(|| "unknown".into());
            let via_name = name(via, &first.via_name);
            match entry {
                Some(e) if Some(e) != via => {
                    let mesh = leg_ms(&first.legs.mesh).map(|m| format!(" (between locations {m})")).unwrap_or_default();
                    o.push_str(&format!("  via {} → {via_name}{mesh} → your computer {link}\n", name(entry, &first.entry_name)));
                }
                Some(_) => o.push_str(&format!("  via {via_name} → your computer {link}\n")),
                None => o.push_str(&format!("  arriving on {via_name} (where they joined is not reported) → your computer {link}\n")),
            }
            for p in ps {
                let ping = match (&p.legs.player.state[..], leg_ms(&p.legs.player)) {
                    ("ok", Some(v)) if p.legs.player.method.as_deref().is_some_and(|m| m.ends_with("_join")) => {
                        format!("ping {v} (at join, {} ago)", ago(p.legs.player.age_s.unwrap_or(0)))
                    }
                    ("ok", Some(v)) => format!("ping {v} (live)"),
                    ("stale", Some(v)) => format!("ping {v} (last measured {} ago)", ago(p.legs.player.age_s.unwrap_or(0))),
                    _ if p.legs.player.reason.as_deref() == Some("not_measurable") => "ping unknown (can't measure this game)".into(),
                    _ => "ping unknown (measuring)".into(),
                };
                let est = match p.estimate_ms {
                    Some(e) if p.estimate_excludes.is_empty() => format!("   about {e:.0} ms end to end"),
                    Some(e) => format!("   about {e:.0} ms, not counting your computer to the game"),
                    None => String::new(),
                };
                o.push_str(&format!("    {:<21} {ping}{est}\n", p.player));
            }
        }
    }
    if d.players_truncated {
        o.push_str(&format!("Showing {} players; some are not listed.\n", d.players.len()));
    }
    if !d.reporting && !d.players.is_empty() {
        o.push_str("Our locations aren't sending each player's ping yet.\n");
    }
    o
}

fn ago(s: u64) -> String {
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        _ => format!("{} h", s / 3600),
    }
}

#[cfg(test)]
mod tests;
