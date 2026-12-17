//! The JSON documents of the local API, version 1 (`/local/v1/...`).
//!
//! Rules for changing them: fields are only ever added; a field's meaning
//! never changes; enum-like strings may gain values, so clients must treat
//! an unknown value like the closest known one. Everything here is built
//! from what the agent really measured; a value it does not have is `null`
//! (never a guess).
//!
//! Per-player ping (`servers[].players`)
//! comes from the PoPs' player reports over the agent's own links;
//! null while no PoP reports.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::linkstats::LinkHistory;
use crate::quality::{PlayerDoc, PlayersDoc};
use crate::status::{LinkView, Status};
use crate::tunnels::TunnelView;

pub const API_VERSION: u32 = 1;

/// What the event loop hands the local server for one request.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub status: Status,
    /// A claim record exists on disk.
    pub claimed: bool,
    /// Distinct players per tunnel id, from the live flow table.
    pub tunnel_players: HashMap<u64, usize>,
    /// Last game-server check per tunnel: "reachable", "unreachable",
    /// "unknown" or "bedrock" (a Bedrock server on a tunnel that is not for
    /// one, so it is not served).
    pub health: HashMap<u64, &'static str>,
    /// PoP id to name, for every PoP the agent may link to.
    pub pop_names: HashMap<u16, String>,
    /// PoP id to site, for those that have one.
    pub pop_sites: HashMap<u16, String>,
    /// Who picks the PoPs; `None`: nothing to choose (`--edge`).
    pub choice: Option<ChoiceV1>,
    /// Per-player quality (the `players` document).
    pub players: PlayersDoc,
    /// The last ten minutes of each link, by its address (`LinkView::addr`).
    pub link_history: HashMap<String, LinkHistory>,
}

/// Facts that do not change while the agent runs.
#[derive(Clone, Debug, Default)]
pub struct Static {
    pub device_name: String,
    pub fingerprint: String,
    pub config_file: String,
    pub config_path: std::path::PathBuf,
    /// Where a changed port goes when the agent may not change `config_path`;
    /// `None`: nowhere, and the page shows how to do it by hand.
    pub saved_ports: Option<std::path::PathBuf>,
    pub port: u16,
    /// `$OVERLOBBY_GAME_HOST`.
    pub game_host: Option<String>,
    /// `[local_ui] dashboard_url`: where the account's dashboard is.
    pub dashboard_url: Option<String>,
    /// Where boost routing keeps its files, if this computer has it.
    pub boost: Option<crate::paths::Paths>,
    pub updates: crate::update::Watch,
}

// ------------------------------------------------------------------ status

#[derive(Debug, Serialize)]
pub struct StatusV1 {
    pub api_version: u32,
    /// online, connecting, offline, not_set_up, waiting_for_network, paused,
    /// update_needed, no_locations (no list of our locations yet).
    pub state: &'static str,
    /// The agent's own state word (selecting, connecting, serving, ...),
    /// for support.
    pub agent_state: String,
    pub setup: Setup,
    pub this_pc: ThisPc,
    /// Distinct players on all servers right now.
    pub players_online: usize,
    pub servers: usize,
    pub uptime_s: u64,
    /// The account's dashboard, when the config names it (`[local_ui]
    /// dashboard_url`); null otherwise.
    pub dashboard_url: Option<String>,
    /// Null: this computer does not have it.
    pub boost: Option<BoostV1>,
    pub update: crate::update::View,
}

/// Boost routing: games on this computer take the fastest way to servers
/// hosted with us.
#[derive(Debug, Serialize)]
pub struct BoostV1 {
    /// The user wants it.
    pub on: bool,
    /// off, starting, on, or failed (tried again by itself).
    pub state: &'static str,
    /// Why it failed, for support.
    pub error: Option<String>,
    /// The location the user wants to enter at, one of `places`; null: the
    /// best one for each game.
    pub chosen: Option<u16>,
    /// Where the latest open connection enters; null: none is open.
    pub location: Option<String>,
    /// The ping it saves; null: not known.
    pub saved_ms: Option<u32>,
    /// The way it takes; null: none is open.
    pub way: Option<crate::boost::Way>,
    /// Our locations, as last measured from here.
    pub places: Vec<crate::boost::Place>,
}

pub fn boost(paths: &crate::paths::Paths) -> BoostV1 {
    use crate::boost::{wanted, State, Status};
    let crate::boost::Setting { on, location: chosen } = wanted(paths);
    let s = Status::read(paths).unwrap_or_default();
    let state = match s.state {
        _ if !on => "off",
        State::On => "on",
        State::Failed => "failed",
        State::Off | State::Waiting => "starting",
    };
    let s = if state == "on" || state == "failed" { s } else { Status::default() };
    BoostV1 { on, state, chosen, error: s.error, location: s.location, saved_ms: s.saved_ms, way: s.way, places: s.places }
}

#[derive(Debug, Serialize)]
pub struct Setup {
    /// This PC is linked to an account.
    pub done: bool,
    /// The account's label (as the dashboard shows it), once set up.
    pub account: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ThisPc {
    pub name: String,
    /// Fingerprint of this PC's public key (not secret; the dashboard shows
    /// it when approving).
    pub fingerprint: String,
    pub version: String,
    pub config_file: String,
    pub app_port: u16,
}

fn overall(s: &Snapshot) -> &'static str {
    if !s.claimed {
        return "not_set_up";
    }
    if s.status.no_pops {
        return "no_locations";
    }
    match s.status.state.as_str() {
        "serving" => "online",
        "isolated" => "offline",
        "unclaimed" => "waiting_for_network",
        "suspended" => "paused",
        "update_required" => "update_needed",
        _ => "connecting",
    }
}

pub fn status(s: &Snapshot, st: &Static) -> StatusV1 {
    let servers = group(&s.status.tunnels).len();
    StatusV1 {
        api_version: API_VERSION,
        state: overall(s),
        agent_state: s.status.state.clone(),
        setup: Setup {
            done: s.claimed,
            account: if s.claimed { s.status.account.clone().filter(|a| !a.is_empty()) } else { None },
        },
        this_pc: ThisPc {
            name: st.device_name.clone(),
            fingerprint: st.fingerprint.clone(),
            version: s.status.agent_version.clone(),
            config_file: st.config_file.clone(),
            app_port: st.port,
        },
        players_online: s.status.players,
        servers,
        uptime_s: s.status.uptime_s,
        dashboard_url: st.dashboard_url.clone(),
        boost: st.boost.as_ref().map(boost),
        update: st.updates.view(),
    }
}

// ----------------------------------------------------------------- servers

#[derive(Debug, Serialize)]
pub struct ServersV1 {
    pub servers: Vec<Server>,
}

#[derive(Debug, Serialize)]
pub struct Server {
    /// The tunnel id from the dashboard, as a string.
    pub id: String,
    /// The hostname label (for example cozy-otter), or "" if the PoP did not
    /// send one.
    pub name: String,
    pub game: Option<Game>,
    pub join: Join,
    /// HOST:PORT of the game server on this side, if known.
    pub local_target: Option<String>,
    /// ready, game_server_off, needs_setup, offline.
    pub state: &'static str,
    /// Why a server is not ready: no_local_target, cannot_resolve,
    /// no_public_address, game_server_not_answering, not_connected, not_set_up.
    pub problem: Option<&'static str>,
    /// Whether the game server runs; null when the agent can't tell.
    pub server_running: Option<bool>,
    /// Distinct players connected through this server right now.
    pub players_online: Option<usize>,
    /// Each player's ping and way in, while a PoP reports them; null
    /// otherwise.
    pub players: Option<Vec<PlayerDetail>>,
    /// This computer to the game server (the health check's connect), in
    /// ms; null when not measured, not measurable or older than 90 s.
    pub local_ping_ms: Option<f64>,
    pub ports: Vec<Port>,
    /// The port the game server itself has to run on, for a game that only
    /// works on the number players type; null: any port will do.
    pub needs_port: Option<u16>,
    /// How many ports the game server uses, counted from the one it runs on.
    pub port_span: u16,
    /// Extra ports next to the game's, such as a voice mod's.
    pub extras: Vec<Extra>,
}

#[derive(Debug, Serialize)]
pub struct Extra {
    /// What it is, as in `game.profile`.
    pub profile: String,
    pub name: Option<String>,
    /// "tcp" and "udp", those it uses.
    pub protocols: Vec<String>,
    /// HOST:PORT players reach it at; null: not known, as for a website,
    /// which has an address of its own.
    pub address: Option<String>,
    /// HOST:PORT on this side; null: the port has to be set first.
    pub local_target: Option<String>,
}

fn is_web(profile: &str) -> bool {
    overlobby_profiles::builtin().get(profile).is_some_and(|p| p.web)
}

fn extras(views: &[&TunnelView]) -> Vec<Extra> {
    let mut out: Vec<Extra> = Vec::new();
    for v in views {
        if let Some(e) = out.iter_mut().find(|e| e.profile == v.profile) {
            e.protocols.push(v.proto.clone());
            continue;
        }
        out.push(Extra {
            profile: v.profile.clone(),
            name: profile_name(&v.profile),
            protocols: vec![v.proto.clone()],
            address: match v.public_port().filter(|_| !is_web(&v.profile)) {
                Some(p) if !v.label.is_empty() && !v.domain.is_empty() => Some(format!("{}.{}:{p}", v.label, v.domain)),
                _ => v.public.clone(),
            },
            local_target: v.local.clone(),
        });
    }
    out
}

/// One player (apps/client `PlayerDetail`).
#[derive(Debug, Serialize)]
pub struct PlayerDetail {
    /// Opaque, stable while the agent runs.
    pub id: String,
    /// The player to the location they join through; null: not measured.
    pub ping_ms: Option<f64>,
    /// Location ids from this PC to the player, nearest to this PC first;
    /// the last is where the player joins.
    pub via: Vec<u16>,
    /// `ping_ms` over the last 10 minutes at 10 s steps, oldest first; only
    /// for live measurements (empty otherwise).
    pub history_ms: Vec<Option<f64>>,
    /// The name of the location the player joins through.
    pub entry_name: Option<String>,
    /// Seconds since `ping_ms` was measured.
    pub ping_age_s: Option<u64>,
    /// `ping_ms` was measured when the player joined, not since.
    pub ping_at_join: bool,
    /// `ping_ms` is older than the PoP keeps it fresh.
    pub ping_stale: bool,
    /// The whole way, player to game server, when every leg is known.
    pub estimate_ms: Option<f64>,
    /// Seconds since the player connected.
    pub connected_for_s: Option<u64>,
}

/// History points the app gets (10 minutes).
const APP_HISTORY_POINTS: usize = 60;

fn player_detail(p: &PlayerDoc) -> PlayerDetail {
    let leg = &p.legs.player;
    let ping = leg.rtt_ms.filter(|_| leg.state == "ok" || leg.state == "stale");
    let via = match (p.via_pop, p.entry_pop) {
        (Some(v), Some(e)) if v != e => vec![v, e],
        (Some(v), _) => vec![v],
        (None, Some(e)) => vec![e],
        (None, None) => Vec::new(),
    };
    let h = &p.history.player_rtt_ms;
    PlayerDetail {
        id: p.id.clone(),
        ping_ms: ping,
        via,
        history_ms: h[h.len().saturating_sub(APP_HISTORY_POINTS)..].to_vec(),
        entry_name: p.entry_name.clone().or_else(|| p.via_name.clone().filter(|_| p.entry_pop.is_none())),
        ping_age_s: ping.and(leg.age_s),
        ping_at_join: ping.is_some() && leg.method.as_deref().is_some_and(|m| m.ends_with("_join")),
        ping_stale: leg.state == "stale",
        estimate_ms: p.estimate_ms,
        connected_for_s: p.connected_s,
    }
}

#[derive(Debug, Serialize)]
pub struct Game {
    pub profile: String,
    /// The game's name from the built-in profiles, if this agent knows it.
    pub name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Join {
    /// What players type to join, or null if this PC cannot know it.
    pub address: Option<String>,
    /// hostname, ip_port, or none.
    pub kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Port {
    /// "tcp" or "udp".
    pub protocol: String,
    pub public: Option<String>,
    pub count: u16,
    /// The PROXY protocol header the game server gets here: off, v1, v2.
    pub proxy_protocol: crate::config::ProxyProtocol,
}

fn group(tunnels: &[TunnelView]) -> BTreeMap<u64, Vec<&TunnelView>> {
    let mut m: BTreeMap<u64, Vec<&TunnelView>> = BTreeMap::new();
    for t in tunnels {
        m.entry(t.tunnel_id).or_default().push(t);
    }
    m
}

fn profile_name(id: &str) -> Option<String> {
    if id.is_empty() {
        return None;
    }
    overlobby_profiles::builtin().get(id).map(|p| p.name.clone())
}

fn join_for(views: &[&TunnelView]) -> Join {
    let first = views.iter().find(|v| v.proto == "tcp").or(views.first());
    let Some(v) = first else {
        return Join { address: None, kind: "none" };
    };
    let name = views.iter().find(|v| !v.label.is_empty() && !v.domain.is_empty());
    let hostname_routed = views.iter().any(|v| v.hostname_routed);
    let takes_name = overlobby_profiles::builtin()
        .get(&v.profile)
        .and_then(|p| p.join.as_ref())
        .is_none_or(|j| j.address != overlobby_profiles::JoinAddress::IpPort);
    let port = v.public.as_deref().and_then(|p| p.rsplit_once(':')).map(|(_, p)| p.to_string());
    match name {
        Some(n) if takes_name || v.public.is_none() => {
            let host = format!("{}.{}", n.label, n.domain);
            let address = match (hostname_routed, port) {
                (false, Some(p)) => format!("{host}:{p}"),
                _ => host,
            };
            Join {
                address: Some(address),
                kind: "hostname",
            }
        }
        _ if hostname_routed => Join { address: None, kind: "none" },
        _ => match &v.public {
            Some(p) => Join {
                address: Some(p.clone()),
                kind: "ip_port",
            },
            None => Join { address: None, kind: "none" },
        },
    }
}

pub fn servers(s: &Snapshot) -> ServersV1 {
    let overall = overall(s);
    let online = overall == "online";
    let mut out = Vec::new();
    for (id, all) in group(&s.status.tunnels) {
        let (extra, views): (Vec<_>, Vec<_>) = all.into_iter().partition(|v| v.extra);
        let profile = views.iter().map(|v| v.profile.as_str()).find(|p| !p.is_empty()).unwrap_or("");
        let local_target = views.iter().find_map(|v| v.local.clone());
        // A game host that is not there is a game server that is off (health).
        let note = views.iter().find_map(|v| v.note.as_deref()).filter(|n| !n.starts_with(crate::tunnels::NO_GAME_HOST));
        let (state, problem) = if let Some(n) = note.filter(|_| local_target.is_none()) {
            let p = if n.starts_with("cannot resolve") {
                "cannot_resolve"
            } else if n.starts_with("no local target") {
                "no_local_target"
            } else {
                "no_public_address"
            };
            ("needs_setup", Some(p))
        } else if overall == "not_set_up" {
            ("offline", Some("not_set_up"))
        } else if !online {
            ("offline", Some("not_connected"))
        } else if s.health.get(&id) == Some(&"bedrock") {
            ("needs_setup", Some("bedrock_server"))
        } else if s.health.get(&id) == Some(&"unreachable") {
            ("game_server_off", Some("game_server_not_answering"))
        } else {
            ("ready", None)
        };
        let label = views.iter().map(|v| v.label.as_str()).find(|l| !l.is_empty()).unwrap_or("");
        out.push(Server {
            id: id.to_string(),
            name: label.to_string(),
            game: (!profile.is_empty()).then(|| Game {
                profile: profile.to_string(),
                name: profile_name(profile),
            }),
            join: join_for(&views),
            local_target,
            state,
            problem,
            server_running: match s.health.get(&id) {
                Some(&"reachable") => Some(true),
                Some(&"unreachable") => Some(false),
                _ => None,
            },
            players_online: Some(s.tunnel_players.get(&id).copied().unwrap_or(0)),
            players: s
                .players
                .reporting
                .then(|| s.players.players.iter().filter(|p| p.tunnel_id == id).map(player_detail).collect()),
            local_ping_ms: s
                .players
                .tunnels
                .iter()
                .find(|t| t.tunnel_id == id && t.local.state == "ok")
                .and_then(|t| t.local.rtt_ms),
            needs_port: overlobby_profiles::builtin()
                .get(profile)
                .filter(|p| p.matching_ports)
                .and_then(|_| views.iter().filter_map(|v| v.public_port()).min()),
            port_span: crate::tunnels::port_span(&views),
            extras: extras(&extra),
            ports: views
                .iter()
                .map(|v| Port {
                    protocol: v.proto.clone(),
                    public: v.public.clone(),
                    count: v.port_count,
                    proxy_protocol: v.proxy,
                })
                .collect(),
        });
    }
    ServersV1 { servers: out }
}

// ------------------------------------------------------------- connections

/// Which locations this computer uses: the host's, or ours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ChoiceV1 {
    pub automatic: bool,
    /// Location ids. Null when automatic, or when we no longer have the one
    /// the host chose.
    pub primary: Option<u16>,
    /// Null as well when the host leaves the backup to us.
    pub backup: Option<u16>,
}

#[derive(Debug, Serialize)]
pub struct ConnectionsV1 {
    pub locations: Vec<Location>,
    pub choice: Option<ChoiceV1>,
    /// Times the agent moved to another location since it started.
    pub switches: u64,
    pub last_switch: Option<Switch>,
}

#[derive(Debug, Serialize)]
pub struct Location {
    pub id: Option<u16>,
    pub name: String,
    /// connected, connecting, waiting, refused; without a link: measuring,
    /// not_needed (measured, others are better) or no_answer.
    pub state: &'static str,
    /// The link's own state word (up, handshaking, backoff, ...).
    pub link_state: String,
    /// Players arrive through this one right now.
    pub in_use: bool,
    pub ping_ms: Option<f64>,
    /// RTT variation of the link's keepalives (RFC 6298); null until
    /// measured.
    pub jitter_ms: Option<f64>,
    pub loss_percent: f64,
    pub connected_for_s: Option<u64>,
    /// The location is closing for maintenance; another one takes over.
    pub closing: bool,
    /// Why the location refused this PC (unknown_agent, suspended, ...).
    pub refused: Option<String>,
    /// The last ten minutes; null without a link, or before it was ever up.
    pub history: Option<LinkHistory>,
    /// Two locations with the same site are next door to each other, so one
    /// cannot be the other's backup.
    pub site: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Switch {
    pub from: Option<String>,
    pub to: Option<String>,
    /// How long players had no path, in milliseconds.
    pub gap_ms: u64,
    pub ago_s: u64,
}

fn link_state(l: &LinkView) -> &'static str {
    match l.state.as_str() {
        "up" => "connected",
        "handshaking" | "discovering" | "idle" => "connecting",
        "refused" => "refused",
        _ => "waiting",
    }
}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_alphanumeric() {
            out.push(c);
        }
    }
    out
}

pub fn connections(s: &Snapshot) -> ConnectionsV1 {
    let name = |id: Option<u16>| id.and_then(|i| s.pop_names.get(&i).cloned());
    let site = |id: Option<u16>| id.and_then(|i| s.pop_sites.get(&i).cloned());
    ConnectionsV1 {
        choice: s.choice,
        locations: s
            .status
            .links
            .iter()
            .map(|l| Location {
                id: l.pop,
                name: if l.name.is_empty() { name(l.pop).unwrap_or_default() } else { l.name.clone() },
                state: link_state(l),
                link_state: l.state.clone(),
                in_use: l.role == "active" && l.state == "up",
                ping_ms: l.rtt_ms.map(|r| (r * 10.0).round() / 10.0),
                jitter_ms: l.jitter_ms.map(|r| (r * 10.0).round() / 10.0),
                loss_percent: f64::from(l.loss_permille) / 10.0,
                connected_for_s: l.up_for_s,
                closing: l.draining,
                refused: l.refusal.as_deref().map(snake),
                history: s.link_history.get(&l.addr).cloned(),
                site: site(l.pop),
            })
            .chain(s.status.others.iter().map(|o| {
                let state = match (o.measuring, o.rtt_ms) {
                    (true, _) => "measuring",
                    (false, Some(_)) => "not_needed",
                    (false, None) => "no_answer",
                };
                Location {
                    id: o.pop,
                    name: o.name.clone(),
                    state,
                    link_state: "none".into(),
                    in_use: false,
                    ping_ms: o.rtt_ms.map(f64::from),
                    jitter_ms: None,
                    loss_percent: 0.0,
                    connected_for_s: None,
                    closing: false,
                    refused: None,
                    history: None,
                    site: site(o.pop),
                }
            }))
            .collect(),
        switches: s.status.failovers,
        last_switch: s.status.last_failover.as_ref().map(|f| Switch {
            from: name(f.from_pop),
            to: name(f.to_pop),
            gap_ms: f.gap_ms,
            ago_s: f.ago_s,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::FailoverView;

    fn tv(id: u64, proto: &str, public: &str, label: &str, profile: &str, hostname_routed: bool, local: Option<&str>) -> TunnelView {
        TunnelView {
            tunnel_id: id,
            proto: proto.into(),
            public: Some(public.into()),
            port_count: 1,
            hostname_routed,
            label: label.into(),
            domain: String::new(),
            profile: profile.into(),
            mesh: true,
            proxy_v2_hint: false,
            proxy: Default::default(),
            extra: false,
            local: local.map(String::from),
            note: if local.is_none() { Some("no local target set".into()) } else { None },
        }
    }

    #[test]
    fn an_extra_port_is_shown_with_its_game() {
        let mut s = snap();
        let mut voice = tv(7, "udp", "198.51.100.1:58240", "cozy-otter", "simple-voice-chat", false, Some("127.0.0.1:24454"));
        (voice.extra, voice.domain) = (true, "example.gg".into());
        let mut other = tv(7, "tcp", "198.51.100.1:41877", "", "generic-tcp", false, None);
        other.extra = true;
        let alone = serde_json::to_value(servers(&s)).unwrap();
        // First in the list, so that nothing takes it for the game.
        s.status.tunnels.splice(0..0, [voice, other]);
        let mut got = serde_json::to_value(servers(&s)).unwrap();
        let extras = got["servers"][0]["extras"].take();
        got["servers"][0]["extras"] = serde_json::json!([]);
        assert_eq!(got, alone, "the game itself looks the same");
        assert_eq!(
            extras,
            serde_json::json!([
                { "profile": "simple-voice-chat", "name": "Simple Voice Chat", "protocols": ["udp"], "address": "cozy-otter.example.gg:58240", "local_target": "127.0.0.1:24454" },
                { "profile": "generic-tcp", "name": "Generic TCP", "protocols": ["tcp"], "address": "198.51.100.1:41877", "local_target": null },
            ])
        );
    }

    fn snap() -> Snapshot {
        let mut s = Snapshot {
            claimed: true,
            ..Default::default()
        };
        s.status.state = "serving".into();
        s.status.account = Some("alex@example.com".into());
        s.status.tunnels = vec![
            tv(7, "tcp", "198.51.100.1:40001", "cozy-otter", "minecraft-java", true, Some("127.0.0.1:25565")),
            tv(9, "udp", "198.51.100.1:30001", "", "", false, Some("127.0.0.1:30001")),
            tv(9, "tcp", "198.51.100.1:30001", "", "", false, Some("127.0.0.1:30001")),
            tv(11, "tcp", "198.51.100.1:22", "", "", false, None),
        ];
        s.status.players = 3;
        s.tunnel_players.insert(7, 3);
        s.health.insert(9, "unreachable");
        s.pop_names.insert(1, "fra".into());
        s.pop_names.insert(2, "ams".into());
        s.status.links = vec![
            LinkView {
                pop: Some(1),
                name: "fra".into(),
                role: "active".into(),
                state: "up".into(),
                rtt_ms: Some(23.456),
                loss_permille: 5,
                ..Default::default()
            },
            LinkView {
                pop: Some(2),
                name: "ams".into(),
                role: "standby".into(),
                state: "refused".into(),
                refusal: Some("UnknownAgent".into()),
                ..Default::default()
            },
        ];
        s.status.failovers = 1;
        s.status.last_failover = Some(FailoverView {
            from_pop: Some(2),
            to_pop: Some(1),
            gap_ms: 900,
            ago_s: 60,
        });
        s
    }

    #[test]
    fn overall_states() {
        let mut s = snap();
        assert_eq!(overall(&s), "online");
        for (agent, want) in [
            ("selecting", "connecting"),
            ("connecting", "connecting"),
            ("isolated", "offline"),
            ("unclaimed", "waiting_for_network"),
            ("suspended", "paused"),
            ("update_required", "update_needed"),
        ] {
            s.status.state = agent.into();
            assert_eq!(overall(&s), want);
        }
        s.status.no_pops = true;
        assert_eq!(overall(&s), "no_locations");
        s.claimed = false;
        assert_eq!(overall(&s), "not_set_up");
        let v = status(&s, &Static::default());
        assert!(v.setup.account.is_none(), "no account shown before setup");
    }

    #[test]
    fn status_document() {
        let v = serde_json::to_value(status(&snap(), &Static::default())).unwrap();
        assert_eq!(v["api_version"], 1);
        assert_eq!(v["state"], "online");
        assert_eq!(v["servers"], 3);
        assert_eq!(v["dashboard_url"], serde_json::Value::Null);
    }

    /// The snapshot with PoP 2 (Amsterdam) reporting player 203.0.113.18,
    /// who joins through Amsterdam and reaches this PC through fra.
    fn reporting() -> Snapshot {
        use crate::datapath::flows::{FlowKey, FlowTable, Limits};
        use crate::quality::{Inputs, LinkInfo, LocalProbe, Quality, Report, TunnelInfo};
        use overlobby_proto::control::{PlayerSample, SampleMethod, SAMPLE_MESH_KNOWN};
        let mut s = snap();
        s.status.links[0].jitter_ms = Some(1.25);
        // The switch to fra is old news.
        s.status.last_failover.as_mut().unwrap().ago_s = 4200;
        let key = FlowKey {
            proto: 6,
            player: "203.0.113.18:43000".parse().unwrap(),
            public: "198.51.100.1:40001".parse().unwrap(),
        };
        let other = FlowKey {
            player: "203.0.113.19:43000".parse().unwrap(),
            ..key
        };
        let mut flows = FlowTable::new(Limits::default());
        flows.inbound(key, 7, 1, 0).unwrap();
        flows.inbound(other, 7, 1, 0).unwrap();
        let mut sample = PlayerSample::new(key.player, key.public, 6, 2, 1);
        sample.method = SampleMethod::TcpLive;
        sample.player_rtt_us = 31_200;
        sample.connected_s = 90;
        sample.flags = SAMPLE_MESH_KNOWN;
        sample.mesh_rtt_us = 9_800;
        let mut q = Quality::new();
        q.on_local(7, LocalProbe::Ok { rtt_us: 300, at: 0 });
        let r = Report {
            report_id: 1,
            part: 0,
            parts: 1,
            truncated: false,
            samples: vec![sample],
        };
        q.on_report(0, 1, &r, |k| flows.get(k).map(|f| f.tunnel_id));
        let links = [LinkInfo {
            pop: Some(1),
            name: "fra".into(),
            active: true,
            state: "up".into(),
            rtt_us: Some(23_500),
            rttvar_us: Some(1_250),
            loss_permille: 5,
        }];
        let tunnels = [TunnelInfo {
            tunnel_id: 7,
            label: "cozy-otter".into(),
            profile: "minecraft-java".into(),
        }];
        s.players = q.document(&Inputs {
            now: 1_000,
            unix_ms: 0,
            links: &links,
            tunnels: &tunnels,
            flows: &flows,
            names: &s.pop_names,
            last_failover: None,
        });
        s
    }

    #[test]
    fn dashboard_url_in_status() {
        let st = Static {
            dashboard_url: Some("https://dashboard.example.gg".into()),
            ..Default::default()
        };
        assert_eq!(status(&snap(), &st).dashboard_url.as_deref(), Some("https://dashboard.example.gg"));
    }

    /// A container that is not running has no address: the same to the host
    /// as a server that does not answer.
    #[test]
    fn a_missing_game_host_is_a_game_that_is_off() {
        let mut s = snap();
        s.status.tunnels.truncate(1);
        let id = s.status.tunnels[0].tunnel_id;
        (s.status.tunnels[0].local, s.status.tunnels[0].note) = (None, Some(format!("{} `minecraft`", crate::tunnels::NO_GAME_HOST)));
        s.health.insert(id, "unreachable");
        let v = &servers(&s).servers[0];
        assert_eq!((v.state, v.problem, v.server_running), ("game_server_off", Some("game_server_not_answering"), Some(false)));
    }

    #[test]
    fn servers_list_players_with_their_ping() {
        let s = reporting();
        let v = servers(&s).servers;
        let players = v[0].players.as_ref().unwrap();
        assert_eq!(players.len(), 2);
        let p = players.iter().find(|p| p.ping_ms.is_some()).unwrap();
        assert_eq!(p.ping_ms, Some(31.2));
        assert_eq!(p.via, vec![1, 2], "this PC's location first, where they join last");
        assert_eq!(p.entry_name.as_deref(), Some("ams"));
        assert_eq!(p.history_ms, vec![Some(31.2)]);
        assert_eq!(p.estimate_ms, Some(64.8));
        assert_eq!(p.connected_for_s, Some(90));
        let q = players.iter().find(|p| p.ping_ms.is_none()).unwrap();
        assert_eq!(q.via, vec![1], "an unreported player still shows its way in");
        assert_eq!(v[0].local_ping_ms, Some(0.3));
        // Other servers have no players.
        assert_eq!(v[1].players.as_ref().map(Vec::len), Some(0));
        // Nobody reporting: null, as before.
        let v = servers(&snap()).servers;
        assert!(v[0].players.is_none());
        assert_eq!(v[0].local_ping_ms, None);
    }

    #[test]
    fn connected_location_has_its_jitter() {
        assert_eq!(connections(&reporting()).locations[0].jitter_ms, Some(1.3));
    }

    #[test]
    fn servers_grouped_with_join_addresses() {
        let mut s = snap();
        // Without the domain a hostname-routed server has no address to show.
        let v = servers(&s).servers;
        assert_eq!(v[0].join.address, None);
        assert_eq!(v[0].join.kind, "none");
        for t in &mut s.status.tunnels {
            t.domain = "example.gg".into();
        }
        let v = servers(&s).servers;
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].join.address.as_deref(), Some("cozy-otter.example.gg"));
        assert_eq!(v[0].state, "ready");
        assert_eq!(v[0].players_online, Some(3));
        assert_eq!(v[0].game.as_ref().unwrap().profile, "minecraft-java");
        assert_eq!(v[1].ports.len(), 2);
        assert_eq!(v[1].join.address.as_deref(), Some("198.51.100.1:30001"));
        assert_eq!(v[1].join.kind, "ip_port");
        assert_eq!(v[1].state, "game_server_off");
        assert_eq!(v[2].state, "needs_setup");
        assert_eq!(v[2].problem, Some("no_local_target"));
    }

    #[test]
    fn a_shared_port_is_not_counted_with_the_games_own() {
        let mut s = snap();
        s.status.tunnels = vec![
            tv(5, "tcp", "198.51.100.1:19132", "cozy-otter", "minecraft-bedrock", true, Some("127.0.0.1:19132")),
            tv(5, "udp", "198.51.100.1:46196", "cozy-otter", "minecraft-bedrock", false, Some("127.0.0.1:19132")),
        ];
        assert_eq!(servers(&s).servers[0].port_span, 1);
    }

    #[test]
    fn a_game_that_takes_no_hostname_is_joined_by_ip() {
        let mut s = snap();
        s.status.tunnels = vec![tv(5, "udp", "198.51.100.1:30001", "cozy-otter", "palworld", false, None)];
        s.status.tunnels[0].domain = "example.gg".into();
        let v = servers(&s).servers;
        assert_eq!((v[0].join.address.as_deref(), v[0].join.kind), (Some("198.51.100.1:30001"), "ip_port"));
        assert_eq!(v[0].name, "cozy-otter");
    }

    #[test]
    fn connections_document() {
        let c = connections(&snap());
        assert_eq!(c.locations[0].state, "connected");
        assert!(c.locations[0].in_use);
        assert_eq!(c.locations[0].ping_ms, Some(23.5));
        assert_eq!(c.locations[0].loss_percent, 0.5);
        assert_eq!(c.locations[0].jitter_ms, None);
        assert!(c.locations[0].history.is_none());
        assert_eq!(c.locations[1].refused.as_deref(), Some("unknown_agent"));
        assert!(!c.locations[1].in_use);

        let mut s = snap();
        s.status.links[0].addr = "192.0.2.1:7844".into();
        let h = LinkHistory {
            step_s: 5,
            ping_ms: vec![None, Some(23.5)],
            ..Default::default()
        };
        s.link_history.insert("192.0.2.1:7844".into(), h);
        let v = serde_json::to_value(connections(&s)).unwrap();
        assert_eq!(v["locations"][0]["history"]["ping_ms"], serde_json::json!([null, 23.5]));
        assert_eq!(v["locations"][1]["history"], serde_json::Value::Null);

        let other = |rtt_ms, measuring| crate::status::OtherPop {
            pop: Some(3),
            name: "lon".into(),
            rtt_ms,
            measuring,
        };
        let mut s = snap();
        s.status.others = vec![
            other(None, true),
            other(Some(12), true),
            other(Some(40), false),
            other(None, false),
        ];
        let l = connections(&s).locations;
        let got: Vec<_> = l[2..].iter().map(|l| (l.state, l.ping_ms)).collect();
        assert_eq!(
            got,
            [
                ("measuring", None),
                ("measuring", Some(12.0)),
                ("not_needed", Some(40.0)),
                ("no_answer", None)
            ]
        );
        s.pop_sites.insert(3, "lon".into());
        s.choice = Some(ChoiceV1 { automatic: false, primary: Some(3), backup: None });
        let v = serde_json::to_value(connections(&s)).unwrap();
        assert_eq!((&v["locations"][0]["site"], &v["locations"][2]["site"]), (&serde_json::Value::Null, &"lon".into()));
        assert_eq!(v["choice"], serde_json::json!({ "automatic": false, "primary": 3, "backup": null }));
        let sw = c.last_switch.unwrap();
        assert_eq!((sw.from.as_deref(), sw.to.as_deref()), (Some("ams"), Some("fra")));
    }
}
