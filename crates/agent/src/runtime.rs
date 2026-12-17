//! The agent's event loop: one thread, one tokio runtime. Socket reader
//! tasks feed raw datagrams into a channel; the loop owns all state (the
//! link manager, the relay, the tunnel table) and does all decisions, so
//! nothing here needs locks.

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use overlobby_proto::control::{ExtraPort, LastFailover, List, Reachability, StatusReport, TunnelHealth, TunnelList};
use overlobby_proto::handshake::Refusal;
use overlobby_proto::keys::{PublicKey, StaticKeypair};
use overlobby_proto::poplist::PopListVerifyingKey;
use overlobby_proto::rand::OsRandom;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::relay::{self, Access, Relay};
use crate::config::{Config, LocalTarget, ProxyProtocol, ProxySetting};
use crate::playeraddrs::PlayerAddrs;
use crate::playerlog::{self, HistoryV1, PlayerLog};
use crate::datapath::packet::{PROTO_TCP, PROTO_UDP};
use crate::guard;
use crate::identity::ClaimRecord;
use crate::link::{Ctx, Rx, TaiSource};
use crate::linkmgr::{AgentState, Choice, LinkManager, MgrEvent, SlotId};
use crate::local::events::{kind, EventLog, Level};
use crate::local::server::{ChooseError, ChosenFuture, DoneFuture, HistoryFuture, SnapshotFuture, Source, Wanted};
use crate::local::views::{ChoiceV1, Snapshot};
use crate::paths::Paths;
use crate::linkstats::{LinkStats, Sample, Totals};
use crate::quality::{FailoverDoc, Inputs, LinkInfo, LocalProbe, PlayersDoc, Quality, TunnelInfo};
use crate::platform::udp;
use crate::saver::Saver;
use crate::status::{FailoverView, LinkView, OtherPop, PopListView, Status};
use crate::time::{Clock, Ms};
use crate::tunnels::Table;
use crate::{poplist, tunnels};

const INPUT_QUEUE: usize = 4096;
const HEALTH_EVERY_MS: Ms = 30_000;
/// The status report is one datagram.
const MAX_EXTRAS_REPORTED: usize = 16;
/// A claimed agent that every PoP has refused to know for this long was
/// removed from its account. A new claim reaches them within seconds.
const REMOVED_AFTER_MS: Ms = 120_000;
const CLAIM_LOOK_EVERY_MS: Ms = 5_000;
/// Look the names in `local = "name:port"` up again this often, and sooner
/// while one does not resolve or its server does not answer: a container
/// that is recreated comes back with another address.
const RESOLVE_EVERY_MS: Ms = 30_000;
/// How often the current links are compared with the saved ones. Not done the
/// moment they change: that is a failover, when the event loop has better
/// things to do than write a file.
const LAST_LINKS_EVERY_MS: Ms = 10_000;
const RESOLVE_RETRY_MS: Ms = 5_000;
/// How often we look who is playing, and how often that is saved.
const PLAYERS_EVERY_MS: Ms = 5_000;
const PLAYERS_SAVE_EVERY_MS: Ms = 5 * 60_000;
const POPLIST_FIRST_MS: Ms = 60_000;
const POPLIST_EVERY_MS: Ms = 6 * 3600 * 1000;
const SEAL_BUF: usize = 2048;
/// One `overlobby status` connection: a Unix socket, or a pipe on Windows.
pub trait StatusStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> StatusStream for T {}

pub enum Input {
    Link(SlotId, Vec<u8>),
    Measure(SocketAddr, Vec<u8>),
    /// The stream, and whether its other end may open the app.
    Status(Box<dyn StatusStream>, bool),
    /// A health check finished: tunnel id, result, and how long the TCP
    /// connect took (the local leg of a player's ping; `None` when it failed).
    /// The target it tried comes with it: an answer about an old one is dropped.
    Health(u64, Reachability, Option<u32>, SocketAddrV4),
    /// Mods that run on this computer next to its games, by profile.
    Addons(Vec<&'static str>),
    /// What a local server is ([`crate::guard`]).
    Asked(guard::Server, guard::Verdict),
    /// Local host names looked up again: tunnel id (`None`: the game host)
    /// and address.
    Resolved(Vec<(Option<u64>, Option<std::net::Ipv4Addr>)>),
    PopList(Result<Option<poplist::Loaded>, String>),
    /// The local app asks for the current state.
    Local(tokio::sync::oneshot::Sender<Snapshot>),
    /// The local app changed where a tunnel's players go (already saved).
    SetLocal(u64, LocalTarget, tokio::sync::oneshot::Sender<()>),
    /// The local app changed a tunnel's PROXY protocol (already saved).
    SetProxy(u64, ProxySetting, tokio::sync::oneshot::Sender<()>),
    /// The same for the local port of one of its extra ports, by profile.
    SetExtra(u64, String, u16, tokio::sync::oneshot::Sender<()>),
    /// The local app chose the locations to use, or left them to us: which
    /// keys those are, to be saved off the loop (`AgentSource`).
    Choose(Option<Wanted>, tokio::sync::oneshot::Sender<Result<Option<Choice>, ChooseError>>),
    /// The choice is saved: use it.
    Chosen(Option<Choice>, tokio::sync::oneshot::Sender<()>),
    /// The local app asks who played on a tunnel, at most so many visits.
    History(u64, usize, tokio::sync::oneshot::Sender<HistoryV1>),
    /// The local app finished a claim (already saved to disk).
    Claimed(ClaimRecord),
}

/// The local app's view of the event loop. Its futures run on the app's own
/// thread (`local::start`), so the disk waits there, not in the loop.
struct AgentSource(mpsc::Sender<Input>, Paths);

impl Source for AgentSource {
    fn snapshot(&self) -> SnapshotFuture {
        let tx = self.0.clone();
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::Local(otx)).await.ok()?;
            tokio::time::timeout(std::time::Duration::from_secs(3), orx).await.ok()?.ok()
        })
    }

    fn set_local(&self, id: u64, target: LocalTarget) -> DoneFuture {
        let tx = self.0.clone();
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::SetLocal(id, target, otx)).await.is_ok() && orx.await.is_ok()
        })
    }

    fn set_proxy(&self, id: u64, to: ProxySetting) -> DoneFuture {
        let tx = self.0.clone();
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::SetProxy(id, to, otx)).await.is_ok() && orx.await.is_ok()
        })
    }

    fn set_extra(&self, id: u64, profile: String, port: u16) -> DoneFuture {
        let tx = self.0.clone();
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::SetExtra(id, profile, port, otx)).await.is_ok() && orx.await.is_ok()
        })
    }

    fn history(&self, id: u64, limit: usize) -> HistoryFuture {
        let tx = self.0.clone();
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::History(id, limit, otx)).await.ok()?;
            orx.await.ok()
        })
    }

    fn choose_locations(&self, to: Option<Wanted>) -> ChosenFuture {
        let (tx, paths) = (self.0.clone(), self.1.clone());
        Box::pin(async move {
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::Choose(to, otx)).await.ok()?;
            let choice = match orx.await.ok()? {
                Ok(c) => c,
                Err(e) => return Some(Err(e)),
            };
            let saved = tokio::task::spawn_blocking(move || crate::chosen::store(&paths, choice.as_ref()))
                .await
                .unwrap_or_else(|e| Err(std::io::Error::other(e)));
            if let Err(e) = saved {
                tracing::warn!("the chosen locations were not saved: {e}");
                return Some(Err(ChooseError::NotSaved));
            }
            let (otx, orx) = tokio::sync::oneshot::channel();
            tx.send(Input::Chosen(choice, otx)).await.ok()?;
            orx.await.ok()?;
            Some(Ok(()))
        })
    }
}

pub struct Setup {
    pub cfg: Config,
    pub paths: Paths,
    pub identity: StaticKeypair,
    pub mgr: LinkManager,
    /// What `last-links.toml` holds.
    pub last_links: Vec<PublicKey>,
    pub pop_list: Option<poplist::Loaded>,
    pub trusted: Vec<PopListVerifyingKey>,
    /// The saved claim.
    pub claim: Option<ClaimRecord>,
    #[cfg(unix)]
    pub status_listener: std::os::unix::net::UnixListener,
    /// One more user (a SID) who may ask for the status and open the app:
    /// the one who installed the service.
    #[cfg(windows)]
    pub pipe_user: Option<String>,
    pub warnings: Vec<String>,
    /// Stops the agent when it resolves (or its sender is dropped); signals
    /// stop it as well.
    pub stop: Option<tokio::sync::oneshot::Receiver<()>>,
}

/// The relay to the local game servers, and what it needs from the loop.
/// The keys of every PoP: a browser's connection can come from any, also one
/// that takes no new links.
fn pop_keys(candidates: &[crate::linkmgr::Candidate], list: Option<&poplist::Loaded>) -> HashSet<PublicKey> {
    let listed = list.iter().flat_map(|l| &l.list.pops).map(|p| p.static_key);
    candidates.iter().map(|c| c.target.key).chain(listed).collect()
}

struct RelayState {
    core: Box<Relay>,
    events: mpsc::Receiver<relay::Event>,
    addrs: PlayerAddrs,
}

impl RelayState {
    /// Handles one packet of a player from PoP `pop`. The TCP stack runs
    /// once per batch of input, in `poll`.
    fn inbound(&mut self, now: Ms, pop: u16, inner: &[u8]) {
        if let Err(d) = self.core.inbound(now, pop, inner) {
            tracing::trace!("dropped player packet: {}", d.as_str());
        }
    }

    fn table(&mut self) -> &mut Table {
        &mut self.core.table
    }
}

struct Agent {
    clock: Clock,
    identity: StaticKeypair,
    rng: OsRandom,
    tai: TaiSource,
    mgr: LinkManager,
    /// Per link: a blocking-free std handle for sending (tokio's `try_send`
    /// reports WouldBlock until the reactor has polled a new socket once)
    /// and the reader task.
    socks: HashMap<SlotId, (std::net::UdpSocket, JoinHandle<()>)>,
    measure: std::net::UdpSocket,
    tx: mpsc::Sender<Input>,
    relay: RelayState,
    cfg: Config,
    paths: Paths,
    account: Option<String>,
    pop_list: Option<poplist::Loaded>,
    web_keys: Arc<relay::web::Keys>,
    trusted: Vec<PopListVerifyingKey>,
    poplist_next: Ms,
    poplist_busy: bool,
    poplist_lost: poplist::WhileLost,
    last_links: Vec<PublicKey>,
    last_links_next: Ms,
    last_rx: HashMap<u16, Ms>,
    prev_active: Option<u16>,
    last_failover: Option<(FailoverView, Ms)>,
    health: HashMap<u64, Reachability>,
    addons: Vec<&'static str>,
    health_next: Ms,
    /// Per-player quality from the PoPs' reports.
    quality: Quality,
    player_log: PlayerLog,
    /// When somebody last played.
    played_at: Ms,
    players_next: Ms,
    players_save_next: Ms,
    players_saving: Option<JoinHandle<()>>,
    /// The last ten minutes of each link, for the host app.
    link_stats: LinkStats,
    resolve_next: Ms,
    resolve_busy: bool,
    seal_buf: Vec<u8>,
    warnings: Vec<String>,
    tasks: Vec<JoinHandle<()>>,
    lists: HashMap<Option<u16>, TunnelList>,
    claimed: bool,
    claim: Option<ClaimRecord>,
    /// `claimed`, and not removed from the account since.
    paired: Arc<AtomicBool>,
    /// Since when the PoPs refuse our key.
    unknown_since: Option<Ms>,
    claim_look_next: Ms,
    saver: Saver,
    /// Makes links to the local app, when it is served.
    app: Option<Arc<crate::local::server::Ctx>>,
    events: EventLog,
    last_state: Option<AgentState>,
    /// The receive-buffer warning was logged (once per run, not per link).
    buffer_warned: bool,
}

/// Records servers that appeared or went away in the activity log.
fn note_server_changes(events: &EventLog, before: &[tunnels::TunnelView], after: &[tunnels::TunnelView]) {
    let ids = |v: &[tunnels::TunnelView]| {
        let mut ids: Vec<u64> = v.iter().map(|t| t.tunnel_id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let (old, new) = (ids(before), ids(after));
    let label = |v: &[tunnels::TunnelView], id: u64| {
        v.iter().find(|t| t.tunnel_id == id && !t.label.is_empty()).map(|t| t.label.clone()).unwrap_or_default()
    };
    for id in new.iter().filter(|i| !old.contains(i)) {
        let name = label(after, *id);
        events.push(
            kind::SERVER_ADDED,
            Level::Good,
            if name.is_empty() { format!("Server {id} added") } else { format!("Server {name} added") },
            serde_json::json!({ "id": id.to_string(), "name": name }),
        );
    }
    for id in old.iter().filter(|i| !new.contains(i)) {
        let name = label(before, *id);
        events.push(
            kind::SERVER_REMOVED,
            Level::Info,
            if name.is_empty() { format!("Server {id} removed") } else { format!("Server {name} removed") },
            serde_json::json!({ "id": id.to_string(), "name": name }),
        );
    }
}

/// Whether tunnel `id` has a TCP port; its health check then uses that.
fn has_tcp(table: &Table, id: u64) -> bool {
    table.list.endpoints.iter().any(|e| e.tunnel_id == id && e.proto == PROTO_TCP && !e.is_extra())
}

/// Where a health check of tunnel `id` looks, and which PROXY header the
/// server expects there. An error: nowhere to send players yet.
fn health_target(table: &Table, id: u64) -> Result<(SocketAddrV4, ProxyProtocol), Option<tunnels::Skip>> {
    let proto = if has_tcp(table, id) { PROTO_TCP } else { PROTO_UDP };
    let t = table.list.endpoints.iter().find(|e| e.tunnel_id == id && e.proto == proto && !e.is_extra()).ok_or(None)?;
    let pool = table.list.pools.iter().find(|p| p.pool_id == t.pool_id).ok_or(None)?.addr;
    let route = table.route(pool, proto, if t.alias_port != 0 { t.alias_port } else { t.public_port })?;
    let mut target = route.local;
    if target.ip().is_unspecified() {
        target.set_ip(std::net::Ipv4Addr::LOCALHOST);
    }
    Ok((target, route.proxy))
}

/// Union of the PoPs' tunnel lists, in a stable order.
/// This computer's address on its network: the source of its default route.
/// Nothing is sent.
pub(crate) fn lan_address() -> Option<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // TEST-NET-1: routed like any address on the internet.
    s.connect((std::net::Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(a) if !a.is_unspecified() && !a.is_loopback() => Some(a),
        _ => None,
    }
}

pub fn merge_lists<'a>(lists: impl Iterator<Item = &'a TunnelList>) -> TunnelList {
    let mut out = TunnelList::default();
    // A set: the lists are as long as a PoP makes them.
    let mut seen = std::collections::HashSet::new();
    for l in lists {
        out.config_version = out.config_version.max(l.config_version);
        for e in &l.endpoints {
            if seen.insert(*e) {
                out.endpoints.push(*e);
            }
        }
        for p in &l.pools {
            if !out.pools.contains(p) {
                out.pools.push(*p);
            }
        }
        out.bans.extend(&l.bans);
        out.allowed.extend(&l.allowed);
    }
    out.endpoints.sort_by_key(|e| (e.tunnel_id, e.proto, e.public_port, e.pool_id));
    out.pools.sort_by_key(|p| (p.pool_id, p.addr));
    for players in [&mut out.bans, &mut out.allowed] {
        players.sort_by_key(|p| (p.tunnel_id, p.addr));
        players.dedup();
    }
    out
}

/// Forgets lists that a PoP we are linked to has superseded. A PoP without a
/// link keeps its list until then, so nothing disappears in a failover, but
/// tunnels deleted since it was last heard do not stay for ever.
pub fn prune_lists(lists: &mut HashMap<Option<u16>, TunnelList>, up: &[Option<u16>]) {
    let newest = lists.iter().filter(|(p, _)| up.contains(p)).map(|(_, l)| l.config_version).max();
    lists.retain(|p, l| up.contains(p) || newest.is_none_or(|n| l.config_version >= n));
}

/// Send errors that a new socket can fix: the connected socket keeps the
/// source address it started with, which may no longer be ours.
fn needs_new_socket(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    return matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EADDRNOTAVAIL | libc::ENETUNREACH | libc::ENETDOWN));
    // The same errors from Winsock: WSAEINVAL, WSAEADDRNOTAVAIL,
    // WSAENETDOWN and WSAENETUNREACH.
    #[cfg(windows)]
    return matches!(e.raw_os_error(), Some(10022 | 10049 | 10050 | 10051));
}

fn link_socket(addr: SocketAddrV4) -> std::io::Result<(std::net::UdpSocket, UdpSocket)> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
    // Don't fragment, and let MTU probes larger than the path fail at the
    // PoP rather than being fragmented by us.
    crate::platform::probe_mtu(&s);
    crate::boost::go_around(&s, *addr.ip());
    s.connect(addr)?;
    s.set_nonblocking(true)?;
    Ok((s.try_clone()?, UdpSocket::from_std(s)?))
}

fn spawn_reader(sock: Arc<UdpSocket>, id: SlotId, tx: mpsc::Sender<Input>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            match sock.recv(&mut buf).await {
                Ok(n) => {
                    if tx.send(Input::Link(id, buf[..n].to_vec())).await.is_err() {
                        return;
                    }
                }
                // ICMP errors (port unreachable while a PoP restarts).
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
    })
}

fn unix_s() -> u64 {
    crate::time::unix_ms(SystemTime::now()) / 1000
}

fn os_description() -> String {
    crate::platform::os_description().chars().take(64).collect()
}

/// A future that resolves when the system or the user asks the agent to
/// stop. The handlers are in place when this returns.
#[cfg(unix)]
pub(crate) fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    Ok(async move {
        loop {
            tokio::select! {
                _ = term.recv() => return,
                _ = int.recv() => return,
                _ = hup.recv() => tracing::info!("SIGHUP ignored; restart the agent to apply config changes"),
            }
        }
    })
}

#[cfg(windows)]
pub(crate) fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::windows;
    let mut c = windows::ctrl_c()?;
    let mut brk = windows::ctrl_break()?;
    let mut close = windows::ctrl_close()?;
    let mut shutdown = windows::ctrl_shutdown()?;
    Ok(async move {
        tokio::select! {
            _ = c.recv() => {}
            _ = brk.recv() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}

async fn stopped(rx: Option<tokio::sync::oneshot::Receiver<()>>) {
    match rx {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending().await,
    }
}

pub fn run(setup: Setup) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(run_async(setup))
}

async fn run_async(s: Setup) -> anyhow::Result<()> {
    let clock = Clock::new();
    let (tx, mut rx) = mpsc::channel::<Input>(INPUT_QUEUE);
    let mut tasks = Vec::new();

    let measure_std = std::net::UdpSocket::bind("0.0.0.0:0")?;
    measure_std.set_nonblocking(true)?;
    let measure = measure_std.try_clone()?;
    {
        let m = UdpSocket::from_std(measure_std)?;
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match m.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        if tx.send(Input::Measure(from, buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                }
            }
        }));
    }

    #[cfg(unix)]
    let listener = {
        s.status_listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(s.status_listener)?
    };
    #[cfg(windows)]
    let mut listener = crate::platform::windows::pipe::Listener::bind(&s.paths.runtime, s.pipe_user)
        .map_err(|e| anyhow::anyhow!("cannot create the status pipe: {e}"))?;
    {
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let accepted = listener.accept().await;
                #[cfg(unix)]
                let accepted = accepted.map(|(stream, _)| {
                    let may_open = crate::status::may_open(&stream);
                    (stream, may_open)
                });
                // The pipe's access list already says who may use the app.
                #[cfg(windows)]
                let accepted = accepted.map(|stream| (stream, true));
                match accepted {
                    Ok((stream, may_open)) => {
                        if tx.send(Input::Status(Box::new(stream), may_open)).await.is_err() {
                            return;
                        }
                    }
                    // Out of descriptors, usually; it passes.
                    Err(e) => {
                        tracing::debug!("status socket: accept failed: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }));
    }

    let locals = tunnels::locals_from_config(&s.cfg);
    let udp_idle_ms = s.cfg.relay.udp_idle_secs.saturating_mul(1000);
    let (etx, erx) = mpsc::channel(INPUT_QUEUE);
    let mut seed = [0u8; 8];
    overlobby_proto::rand::SecureRandom::fill(&mut OsRandom, &mut seed).ok();
    let mut table = Table::new(locals, udp_idle_ms);
    if let Some(h) = &s.cfg.game_host {
        let h = tunnels::GameHost::look_up(h);
        match h.addr {
            Some(ip) => tracing::info!("looking for games on `{}` ({ip})", h.name),
            None => tracing::warn!("cannot find `{}`, where OVERLOBBY_GAME_HOST says the games are; looking again until it is there", h.name),
        }
        table.game_host = Some(h);
    }
    let web_keys = Arc::new(relay::web::Keys::new(s.identity.secret().clone()));
    web_keys.set_pops(pop_keys(&s.mgr.candidates, s.pop_list.as_ref()));
    let mut core = Relay::new(
        table,
        relay::Options {
            per_player_loopback: crate::platform::Platform::per_player_loopback(&crate::platform::Current),
            max_udp_per_tunnel: s.cfg.relay.max_udp_flows_per_tunnel,
            max_udp_per_player: s.cfg.relay.max_udp_per_player,
            max_tcp_per_tunnel: s.cfg.relay.max_tcp_per_tunnel,
            max_tcp_memory: s.cfg.relay.tcp_buffer_mib << 20,
            outside: None,
            max_tcp_per_player: s.cfg.relay.max_tcp_per_player,
            web: Some(web_keys.clone()),
        },
        u64::from_le_bytes(seed),
        clock.now(),
        etx,
    );
    let player_log = PlayerLog::load(&s.paths.player_history(), unix_s());
    let relay = RelayState {
        addrs: PlayerAddrs::load(s.paths.player_addresses(), &mut core.loopback),
        core: Box::new(core),
        events: erx,
    };

    let mut a = Agent {
        clock,
        identity: s.identity,
        rng: OsRandom,
        tai: TaiSource::resume(std::fs::read_to_string(s.paths.last_handshake()).ok().as_deref()),
        mgr: s.mgr,
        socks: HashMap::new(),
        measure,
        tx,
        relay,
        cfg: s.cfg,
        paths: s.paths,
        account: s.claim.as_ref().map(|c| c.account_label.clone()),
        pop_list: s.pop_list,
        web_keys,
        trusted: s.trusted,
        poplist_next: POPLIST_FIRST_MS,
        poplist_busy: false,
        poplist_lost: Default::default(),
        last_links: s.last_links,
        last_links_next: LAST_LINKS_EVERY_MS,
        last_rx: HashMap::new(),
        prev_active: None,
        last_failover: None,
        health: HashMap::new(),
        addons: Vec::new(),
        health_next: 2_000,
        quality: Quality::new(),
        link_stats: LinkStats::default(),
        player_log,
        played_at: 0,
        players_next: PLAYERS_EVERY_MS,
        players_save_next: PLAYERS_SAVE_EVERY_MS,
        players_saving: None,
        resolve_next: RESOLVE_RETRY_MS,
        resolve_busy: false,
        seal_buf: vec![0u8; SEAL_BUF],
        warnings: s.warnings,
        tasks,
        lists: HashMap::new(),
        claimed: s.claim.is_some(),
        paired: Arc::new(AtomicBool::new(s.claim.is_some())),
        claim: s.claim,
        unknown_since: None,
        claim_look_next: 0,
        saver: Saver::new(),
        app: None,
        events: EventLog::new(),
        last_state: None,
        buffer_warned: false,
    };
    a.events.push(
        kind::STARTED,
        Level::Info,
        format!("Overlobby {} started", env!("CARGO_PKG_VERSION")),
        serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }),
    );

    let local = if a.cfg.local_ui.enabled {
        let tx = a.tx.clone();
        let setup = crate::local::Setup {
            cfg: a.cfg.local_ui.clone(),
            paths: a.paths.clone(),
            game_host: a.cfg.game_host.clone(),
            api_url: Some(a.cfg.api.resolve()),
            update: a.cfg.update.clone(),
            identity: a.identity.clone(),
            events: a.events.clone(),
            source: Arc::new(AgentSource(a.tx.clone(), a.paths.clone())),
            paired: a.paired.clone(),
            on_claimed: Arc::new(move |rec| {
                let _ = tx.blocking_send(Input::Claimed(rec));
            }),
        };
        match crate::local::start(setup) {
            Ok(r) => {
                tracing::info!("app page on http://127.0.0.1:{}/ (open it with `overlobby open`)", r.port);
                if !crate::local::assets::BUNDLED {
                    tracing::info!("this build does not include the app's screens; the page says so");
                }
                Some(r)
            }
            Err(e) => {
                tracing::warn!("the app page is not available: {e:#}");
                None
            }
        }
    } else {
        None
    };

    a.app = local.as_ref().map(|l| l.ctx.clone());

    let signal = stop_signal()?;
    let by_caller = stopped(s.stop);
    let stop = async {
        tokio::select! {
            _ = signal => {}
            _ = by_caller => {}
        }
    };
    tokio::pin!(stop);
    crate::sd_notify("READY=1");
    tracing::info!("agent started");
    let mut next_expire = 1_000;
    let now = a.clock.now();
    a.poll(now);

    loop {
        let now = a.clock.now();
        let mut wake = a.mgr.next_wakeup(now).min(next_expire).min(a.health_next);
        if let Some(w) = a.relay.core.next_wakeup(now) {
            wake = wake.min(w);
        }
        let notify = a.relay.core.notify.clone();
        let deadline = tokio::time::Instant::from_std(a.clock.at(wake.max(now)));
        tokio::select! {
            _ = &mut stop => break,
            input = rx.recv() => {
                let Some(input) = input else { break };
                a.handle(input);
                // Drain what is already queued before running timers.
                for _ in 0..256 {
                    match rx.try_recv() {
                        Ok(i) => a.handle(i),
                        Err(_) => break,
                    }
                }
            }
            ev = a.relay.events.recv() => {
                if let Some(ev) = ev {
                    a.handle_relay(ev);
                }
                // Game servers' replies for every player, in batches like
                // the input above, so neither side starves the other.
                for _ in 0..256 {
                    match a.relay.events.try_recv() {
                        Ok(ev) => a.handle_relay(ev),
                        Err(_) => break,
                    }
                }
            }
            _ = notify.notified() => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
        let now = a.clock.now();
        a.poll(now);
        if now >= next_expire {
            a.expire(now);
            next_expire = now + 1_000;
        }
        if a.relay.core.backlog() {
            // The timer fires at once, so without this the loop would keep
            // the socket readers from running.
            tokio::task::yield_now().await;
        }
    }

    crate::sd_notify("STOPPING=1");
    tracing::info!("stopping");
    a.events.push(kind::STOPPING, Level::Info, "Overlobby is stopping", serde_json::Value::Null);
    if let Some(l) = local {
        l.stop();
    }
    a.save_last_links();
    a.saver.finish();
    a.last_look_at_players().await;
    a.mgr.shutdown();
    if let Some(t) = a.tai.text() {
        if let Err(e) = crate::paths::write_atomic(&a.paths.last_handshake(), t.as_bytes(), 0o600) {
            tracing::debug!("cannot save the last handshake's time: {e}");
        }
    }
    a.flush_mgr();
    for t in &a.tasks {
        t.abort();
    }
    #[cfg(unix)]
    let _ = std::fs::remove_file(a.paths.socket());
    Ok(())
}

impl Agent {
    fn handle(&mut self, input: Input) {
        let now = self.clock.now();
        match input {
            Input::Link(id, buf) => self.on_link(now, id, &buf),
            Input::Measure(from, buf) => {
                if self.mgr.candidates.iter().any(|c| SocketAddr::V4(c.target.addr) == from) {
                    self.mgr.on_measure_datagram(now, &buf);
                }
            }
            Input::Status(stream, may_open) => self.answer_status(now, stream, may_open),
            Input::Local(reply) => {
                let _ = reply.send(self.snapshot(now));
            }
            Input::Claimed(rec) => {
                self.on_claimed(now, rec);
            }
            Input::SetLocal(id, target, done) => {
                self.set_local(now, id, target);
                let _ = done.send(());
            }
            Input::History(id, limit, reply) => {
                self.look_at_players(now);
                let _ = reply.send(self.player_log.view(id, limit, &self.relay.table().list.bans));
            }
            Input::Choose(to, done) => {
                let _ = done.send(self.choice_of(to));
            }
            Input::Chosen(choice, done) => {
                match choice {
                    Some(c) => tracing::info!(primary = %c.primary.to_base64(), "locations chosen from the app"),
                    None => tracing::info!("locations are picked automatically again"),
                }
                self.mgr.choose(now, choice);
                let _ = done.send(());
            }
            // UDP players get it with their next packet; a TCP connection
            // already had its first bytes and stays as it is.
            Input::SetProxy(id, to, done) => {
                let (key, value) = to.key_value();
                tracing::info!(tunnel = id, "{key} set to {value} from the app");
                self.relay.table().set_proxy(id, to);
                self.saver.run(tunnels::store_cache(&self.paths, &self.relay.core.table));
                self.health_next = now;
                let _ = done.send(());
            }
            Input::SetExtra(id, profile, port, done) => {
                tracing::info!(tunnel = id, "extra port {profile} set to {port} from the app");
                self.relay.table().set_extra(id, &profile, port);
                self.saver.run(tunnels::store_cache(&self.paths, &self.relay.core.table));
                self.relay.core.retarget(id);
                let _ = done.send(());
            }
            Input::Health(id, _, _, tried) if health_target(self.relay.table(), id).is_ok_and(|(t, _)| t != tried) => {}
            Input::Health(id, r, rtt_us, _) => {
                if self.relay.table().list.endpoints.iter().any(|e| e.tunnel_id == id) {
                    // Players see "offline" or "online" from this, so a
                    // server that starts or stops is reported at once.
                    if self.health.insert(id, r) != Some(r) {
                        self.mgr.status_changed();
                    }
                    // The PoP learns the local leg at the first measurement,
                    // not 30 s later.
                    if rtt_us.is_some() && self.quality.local_rtt_us(now, id) == 0 {
                        self.mgr.status_changed();
                    }
                    self.quality.on_local(
                        id,
                        match rtt_us {
                            Some(rtt_us) => LocalProbe::Ok { rtt_us, at: now },
                            None if has_tcp(self.relay.table(), id) => LocalProbe::Failed { at: now },
                            None => LocalProbe::NotMeasurable,
                        },
                    );
                }
                if r == Reachability::Unreachable {
                    self.relay.table().guard.forget(id);
                    self.resolve_soon(now);
                }
            }
            Input::Addons(found) => {
                if self.addons != found {
                    self.addons = found;
                    self.mgr.status_changed();
                }
            }
            Input::Asked(server, verdict) => self.on_asked(now, server, verdict),
            Input::Resolved(found) => self.on_resolved(now, found),
            Input::PopList(r) => {
                self.poplist_busy = false;
                match r {
                    Ok(Some(l)) => {
                        tracing::info!(serial = l.list.serial, source = %l.source, "newer PoP list accepted");
                        let secs = crate::time::unix_ms(SystemTime::now()) / 1000;
                        let (paths, list) = (self.paths.clone(), l.clone());
                        self.saver.run(move || {
                            if let Err(e) = poplist::store_cache(&paths, &list, secs) {
                                tracing::warn!("cannot save the PoP list cache: {e}");
                            }
                        });
                        self.mgr.set_candidates(l.candidates());
                        self.web_keys.set_pops(pop_keys(&self.mgr.candidates, Some(&l)));
                        self.pop_list = Some(l);
                    }
                    Ok(None) => tracing::debug!("PoP list is up to date"),
                    Err(e) => tracing::info!("PoP list refresh failed (will retry): {e}"),
                }
            }
        }
    }

    fn on_link(&mut self, now: Ms, id: SlotId, buf: &[u8]) {
        let mut ctx = Ctx {
            identity: self.identity.secret(),
            rng: &mut self.rng,
            wall: SystemTime::now(),
            tai: &mut self.tai,
            agent_version: env!("CARGO_PKG_VERSION"),
        };
        let (pop, rx) = self.mgr.on_datagram(now, &mut ctx, id, buf);
        if let Some(p) = pop {
            self.last_rx.insert(p, now);
        }
        let Rx::Data(inner) = rx else { return };
        self.relay.inbound(now, pop.unwrap_or(0), inner);
    }

    /// Asks the servers the guard wants to know about.
    fn ask_servers(&mut self) {
        for server in self.relay.table().guard.take_wanted() {
            let tx = self.tx.clone();
            tokio::task::spawn_blocking(move || {
                let verdict = guard::probe::ask(&server);
                let _ = tx.blocking_send(Input::Asked(server, verdict));
            });
        }
    }

    /// A server said what it is: the players who waited go on.
    fn on_asked(&mut self, now: Ms, server: guard::Server, verdict: guard::Verdict) {
        let table = self.relay.table();
        let (found, held) = table.guard.answered(now, server, verdict);
        if found {
            let name = table.list.endpoints.iter().find(|e| e.tunnel_id == server.tunnel_id).map(|e| e.label.as_str().to_string()).unwrap_or_default();
            tracing::warn!(
                tunnel = server.tunnel_id,
                local = %server.addr,
                "this is a Minecraft Bedrock server, which would give players this computer's address; not serving it here. Add it as \"Minecraft: Bedrock\" instead"
            );
            self.events.push(
                kind::BEDROCK_REFUSED,
                Level::Problem,
                "This is a Minecraft: Bedrock server. Add it as that game",
                serde_json::json!({ "id": server.tunnel_id.to_string(), "name": name }),
            );
            self.relay.core.cut(server.addr);
        }
        for (pop, pkt) in held {
            self.relay.inbound(now, pop, &pkt);
        }
    }

    /// Looks at each guarded tunnel's server before a player comes, so the
    /// host app can say what is wrong. Also follows this computer's address.
    fn look_at_servers(&mut self, now: Ms) {
        self.relay.core.set_lan(lan_address());
        let table = self.relay.table();
        for e in table.list.endpoints.clone() {
            let Some(pool) = table.list.pools.iter().find(|p| p.pool_id == e.pool_id).map(|p| p.addr) else { continue };
            let Ok(route) = table.route(pool, e.proto, e.inner_port()) else { continue };
            if route.guarded {
                table.guard.look(now, route.server(route.local));
            }
        }
    }

    fn handle_relay(&mut self, ev: relay::Event) {
        let now = self.clock.now();
        let core = &mut self.relay.core;
        let failed = matches!(&ev, relay::Event::TcpConnected { result: Err(_), .. });
        match ev {
            relay::Event::UdpReply { id, data } => core.udp_reply(now, id, &data),
            relay::Event::TcpConnected { id, result } => core.tcp_connected(now, id, result),
        }
        // The TCP stack runs in `poll`, after every event.
        if failed {
            self.resolve_soon(now);
        }
    }

    fn send_inner(&mut self, pop: Option<u16>, pkt: &[u8]) {
        let pop = pop.filter(|p| *p != 0);
        if let Some((slot, n)) = self.mgr.seal_for(pop, pkt, &mut self.seal_buf) {
            if let Some((s, _)) = self.socks.get(&slot) {
                let _ = s.send(&self.seal_buf[..n]);
            }
        }
    }

    fn flush_mgr(&mut self) {
        let mut replaced = Vec::new();
        for (slot, d) in self.mgr.take_outgoing() {
            // No socket: opening it failed earlier (no network or no
            // descriptors then), so every packet is a chance to try again.
            if !self.socks.contains_key(&slot) {
                self.open_socket(slot);
            }
            let Some((s, _)) = self.socks.get(&slot) else { continue };
            if s.send(&d).is_err_and(|e| needs_new_socket(&e)) && self.open_socket(slot) {
                replaced.push(slot);
                if let Some((s, _)) = self.socks.get(&slot) {
                    let _ = s.send(&d);
                }
            }
        }
        let now = self.clock.now();
        for slot in replaced {
            self.mgr.path_changed(now, slot);
        }
        for (addr, d) in self.mgr.take_measure_out() {
            crate::boost::go_around(&self.measure, *addr.ip());
            let _ = self.measure.send_to(&d, SocketAddr::V4(addr));
        }
    }

    /// Opens (or replaces) the socket of a link slot.
    fn open_socket(&mut self, id: SlotId) -> bool {
        let Some(addr) = self.mgr.slot(id).and_then(|s| self.mgr.candidates.get(s.cand)).map(|c| c.target.addr) else { return false };
        match link_socket(addr) {
            Ok((send, s)) => {
                self.size_recv_buffer(&send);
                let task = spawn_reader(Arc::new(s), id, self.tx.clone());
                if let Some((_, old)) = self.socks.insert(id, (send, task)) {
                    old.abort();
                }
                true
            }
            Err(e) => {
                tracing::debug!(%addr, "cannot open a socket to the PoP: {e}");
                false
            }
        }
    }

    fn poll(&mut self, now: Ms) {
        let mut ctx = Ctx {
            identity: self.identity.secret(),
            rng: &mut self.rng,
            wall: SystemTime::now(),
            tai: &mut self.tai,
            agent_version: env!("CARGO_PKG_VERSION"),
        };
        self.mgr.poll(now, &mut ctx);
        for ev in self.mgr.take_events() {
            self.on_mgr_event(now, ev);
        }
        self.note_state(now);
        // Socket opens above may have queued handshakes.
        self.flush_mgr();
        let RelayState { core, addrs, .. } = &mut self.relay;
        if let Some(write) = addrs.save(&mut core.loopback) {
            self.saver.run(write);
        }
        core.poll(now);
        for (pop, p) in std::mem::take(&mut core.out) {
            self.send_inner(Some(pop), &p);
        }
        if self.mgr.status_due(now) {
            self.send_status_report(now);
        }
        if self.link_stats.due(now) {
            let samples = self.mgr.slots().iter().map(|s| {
                let (answered, lost) = s.link.keepalive_totals();
                Sample {
                    addr: s.link.target.addr,
                    slot: s.id.0,
                    up: s.link.is_up(),
                    rtt_us: s.link.srtt_us(),
                    totals: Totals {
                        rx_bytes: s.link.counters.rx_bytes,
                        tx_bytes: s.link.counters.tx_bytes,
                        answered,
                        lost,
                    },
                }
            });
            self.link_stats.record(now, samples);
        }
        if now >= self.health_next {
            self.health_next = now + HEALTH_EVERY_MS;
            self.check_health();
            self.look_at_servers(now);
        }
        if self.relay.core.take_answered_new() {
            self.mgr.status_changed();
        }
        self.ask_servers();
        if now >= self.resolve_next && !self.resolve_busy {
            self.resolve_locals(now);
        }
        if now >= self.poplist_next && !self.poplist_busy {
            self.poplist_next = now + POPLIST_EVERY_MS;
            self.refresh_pop_list(false);
        }
        if !self.poplist_busy {
            // "Update required" too: anyone at a PoP's old address can say it.
            let lost = matches!(self.mgr.state(now), AgentState::Isolated | AgentState::UpdateRequired);
            if self.poplist_lost.due(now, lost) {
                self.refresh_pop_list(true);
            }
        }
        self.flush_mgr();
        if now >= self.last_links_next {
            self.last_links_next = now + LAST_LINKS_EVERY_MS;
            self.save_last_links();
        }
    }

    /// Keeps the PoPs in use for the next start.
    fn save_last_links(&mut self) {
        let now = self.mgr.linked();
        if crate::lastlinks::changed(&self.last_links, &now) {
            self.last_links = now.clone();
            let paths = self.paths.clone();
            self.saver.run(move || crate::lastlinks::store(&paths, &now));
        }
    }

    /// Best effort: a link works with whatever the system grants.
    fn size_recv_buffer(&mut self, sock: &std::net::UdpSocket) {
        let want = udp::LINK_RECV_BUFFER;
        let warning = match udp::grow_recv_buffer(sock, want) {
            Ok(granted) => udp::small_buffer_warning(granted, want),
            Err(e) => Some(format!("cannot set the receive buffer of a link: {e}")),
        };
        if let Some(w) = warning.filter(|_| !self.buffer_warned) {
            self.buffer_warned = true;
            tracing::warn!("{w}");
        }
    }

    fn on_mgr_event(&mut self, now: Ms, ev: MgrEvent) {
        match ev {
            MgrEvent::Open(id, addr) => {
                if !self.open_socket(id) {
                    tracing::warn!(%addr, "cannot open a socket to the PoP; trying again");
                }
            }
            MgrEvent::Close(id) => {
                // Send what the link queued (its Close) before dropping.
                let last = self.mgr.take_outgoing_for(id);
                if let Some((s, task)) = self.socks.remove(&id) {
                    for d in last {
                        let _ = s.send(&d);
                    }
                    task.abort();
                }
            }
            MgrEvent::TunnelList(pop, list) => {
                // Each PoP lists the tunnels with the pool addresses it
                // knows; the agent serves the union, since with mesh a
                // player may arrive through any PoP's address.
                self.lists.insert(pop, list);
                self.apply_lists(now);
            }
            MgrEvent::ActiveChanged { pop, epoch } => {
                if let Some(old) = self.prev_active.filter(|o| Some(*o) != pop) {
                    let gap = self.last_rx.get(&old).map_or(0, |t| now.saturating_sub(*t));
                    tracing::warn!(from = old, to = ?pop, gap_ms = gap, "failover: active link moved");
                    let (from, to) = (self.pop_name(Some(old)), self.pop_name(pop));
                    self.events.push(
                        kind::SWITCHED_LOCATION,
                        Level::Warning,
                        format!("Switched from {from} to {to}"),
                        serde_json::json!({ "from": from, "to": to, "gap_ms": gap }),
                    );
                    self.last_failover = Some((
                        FailoverView {
                            from_pop: Some(old),
                            to_pop: pop,
                            gap_ms: gap,
                            ago_s: 0,
                        },
                        now,
                    ));
                    // The new active PoP hears of it at once (TLV 7), not
                    // at the next 30 s report.
                    self.mgr.status_changed();
                } else {
                    tracing::info!(pop = ?pop, epoch, "active link");
                }
                if pop.is_some() {
                    self.prev_active = pop;
                }
                crate::sd_notify("STATUS=serving");
            }
            MgrEvent::LinkUp(pop) => {
                tracing::info!(pop = ?pop, "link up");
                self.apply_mtu();
            }
            MgrEvent::LinkDown { pop, was_up } => {
                tracing::warn!(pop = ?pop, "link down");
                self.apply_mtu();
                // Failed attempts are not losses: while offline they would
                // fill the activity list every few seconds.
                if was_up {
                    let name = self.pop_name(pop);
                    self.events
                        .push(kind::LOCATION_LOST, Level::Warning, format!("Lost the link to {name}"), serde_json::json!({ "location": name }));
                }
                self.apply_lists(now);
            }
            MgrEvent::MtuChanged => self.apply_mtu(),
            MgrEvent::Refused(pop, r) => match r {
                Refusal::UnknownAgent => tracing::error!(
                    pop = ?pop,
                    "the PoP does not know this agent's key. Claim the agent with `overlobby claim` (or it was removed from its account)"
                ),
                Refusal::Suspended => tracing::error!(pop = ?pop, "the account or this agent is suspended; see the dashboard"),
                Refusal::Draining => tracing::info!(pop = ?pop, "the PoP is draining; using another"),
                other => tracing::warn!(pop = ?pop, "the PoP refused the link: {other:?}"),
            },
            MgrEvent::UpdateRequired(v) => {
                tracing::error!("the edge no longer supports this agent version ({v:?}); update Overlobby");
            }
            MgrEvent::PlayerReport(pop, r) => {
                let flows = self.relay.core.flows();
                self.quality.on_report(now, pop, &r, |k| flows.get(k).map(|f| f.tunnel_id));
            }
        }
    }

    /// A link that comes up starts with the default again, so this is for
    /// every link that comes or goes too.
    fn apply_mtu(&mut self) {
        let m = self.mgr.min_inner_mtu();
        self.relay.core.set_inner_mtu(m);
        tracing::debug!("inner MTU {m}");
    }

    /// Serves the union of the current tunnel lists.
    fn apply_lists(&mut self, now: Ms) {
        let up: Vec<Option<u16>> = self.mgr.slots().iter().filter(|s| s.link.is_up()).map(|s| s.link.pop_id()).collect();
        prune_lists(&mut self.lists, &up);
        let merged = merge_lists(self.lists.values());
        let table = self.relay.table();
        if table.list == merged {
            return;
        }
        let before = table.describe();
        table.list = merged;
        let access = Access::of(&table.list);
        self.relay.core.set_access(access);
        let table = self.relay.table();
        let after = table.describe();
        note_server_changes(&self.events, &before, &after);
        // A new version of the list or of who may join leaves the file as it is.
        if before != after {
            self.saver.run(tunnels::store_cache(&self.paths, table));
        }
        for t in after {
            tracing::info!(
                tunnel = t.tunnel_id,
                account = self.account.as_deref().unwrap_or("?"),
                "tunnel {} {} -> {}{}",
                t.proto,
                t.public.as_deref().unwrap_or("?"),
                t.local.as_deref().unwrap_or("not served"),
                t.note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default()
            );
        }
        self.health.retain(|id, _| table.list.endpoints.iter().any(|e| e.tunnel_id == *id));
        let list = &table.list;
        self.quality.retain_tunnels(|id| list.endpoints.iter().any(|e| e.tunnel_id == id));
        self.health_next = now;
        self.mgr.status_changed();
    }

    fn resolve_soon(&mut self, now: Ms) {
        self.resolve_next = self.resolve_next.min(now + RESOLVE_RETRY_MS);
    }

    /// Looks the configured host names up on a blocking thread.
    fn resolve_locals(&mut self, now: Ms) {
        let names = self.relay.table().named_hosts();
        self.resolve_next = now + RESOLVE_EVERY_MS;
        if names.is_empty() {
            return;
        }
        self.resolve_busy = true;
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let found = names.iter().map(|(id, h)| (*id, tunnels::resolve(h))).collect();
            let _ = tx.blocking_send(Input::Resolved(found));
        });
    }

    fn on_resolved(&mut self, now: Ms, found: Vec<(Option<u64>, Option<std::net::Ipv4Addr>)>) {
        self.resolve_busy = false;
        self.resolve_next = now + RESOLVE_EVERY_MS;
        for (id, ip) in found {
            let Some(ip) = ip else {
                // Keep the last known address: the name service may be down.
                self.resolve_soon(now);
                continue;
            };
            let table = self.relay.table();
            let moved = match id {
                Some(id) => vec![id],
                None => table.on_game_host(),
            };
            let addr = match id {
                Some(id) => table.locals.get_mut(&id).map(|l| &mut l.addr),
                None => table.game_host.as_mut().map(|h| &mut h.addr),
            };
            let Some(addr) = addr.filter(|a| **a != Some(ip)) else { continue };
            let was = addr.replace(ip);
            match id {
                Some(id) => tracing::info!(tunnel = id, ?was, "local target now resolves to {ip}"),
                None => tracing::info!(?was, "the game host now resolves to {ip}"),
            }
            moved.into_iter().for_each(|id| self.relay.core.retarget(id));
            self.health_next = now;
        }
    }

    /// Players of tunnel `id` go to `target` from now on. UDP players move
    /// with their next packet; a TCP connection stays with the program it is
    /// connected to until it ends.
    fn set_local(&mut self, now: Ms, id: u64, target: LocalTarget) {
        let table = self.relay.table();
        let was = table.set_local(id, target.clone());
        tracing::info!(tunnel = id, was = was.map(|t| t.to_string()), "local target set to {target} from the app");
        if table.locals.get(&id).is_some_and(|l| l.addr.is_none()) {
            self.resolve_next = now;
        }
        self.saver.run(tunnels::store_cache(&self.paths, &self.relay.core.table));
        self.relay.core.retarget(id);
        self.health_next = now;
        self.mgr.status_changed();
    }

    /// The keys of the locations the host asked for, if they may be used.
    /// The app saves them, then asks for them with `Input::Chosen`.
    fn choice_of(&self, to: Option<Wanted>) -> Result<Option<Choice>, ChooseError> {
        if !self.mgr.can_choose() {
            return Err(ChooseError::Unknown);
        }
        Ok(match to {
            None => None,
            Some(w) => {
                let find = |id: u16| self.mgr.candidates.iter().find(|c| c.target.id == Some(id)).ok_or(ChooseError::Unknown);
                let primary = find(w.primary)?;
                let backup = w.backup.map(find).transpose()?;
                if backup.is_some_and(|b| b.target.key == primary.target.key || !b.site.is_empty() && b.site == primary.site) {
                    return Err(ChooseError::SamePlace);
                }
                Some(Choice { primary: primary.target.key, backup: backup.map(|b| b.target.key) })
            }
        })
    }

    /// Who picks the locations, for the app.
    fn choice_view(&self) -> Option<ChoiceV1> {
        if !self.mgr.can_choose() {
            return None;
        }
        let Some(c) = self.mgr.choice() else { return Some(ChoiceV1 { automatic: true, ..Default::default() }) };
        let id = |key: PublicKey| self.mgr.candidates.iter().find(|x| x.target.key == key).and_then(|x| x.target.id);
        Some(ChoiceV1 {
            automatic: false,
            primary: id(c.primary),
            backup: c.backup.and_then(id),
        })
    }

    fn pop_name(&self, pop: Option<u16>) -> String {
        pop.and_then(|p| self.mgr.candidates.iter().find(|c| c.target.id == Some(p)))
            .map(|c| c.target.name.clone())
            .unwrap_or_else(|| pop.map_or_else(|| "a location".to_string(), |p| format!("location {p}")))
    }

    fn on_claimed(&mut self, now: Ms, rec: ClaimRecord) {
        tracing::info!("claimed by {} (agent {})", rec.account_label, rec.agent_id);
        self.account = Some(rec.account_label.clone());
        self.claim = Some(rec);
        self.now_claimed();
        self.unknown_since = None;
        self.mgr.claimed(now);
        self.mgr.status_changed();
    }

    fn now_claimed(&mut self) {
        self.claimed = true;
        self.warnings.retain(|w| !w.contains("not claimed"));
    }

    /// Whether this computer belongs to an account. The PoPs know best: they
    /// may serve it although the answer to our claim was lost, and no longer
    /// know it once the host removed it on the website.
    fn note_pairing(&mut self, now: Ms, st: AgentState) {
        match st {
            AgentState::Serving | AgentState::Suspended => {
                self.unknown_since = None;
                if !self.claimed {
                    self.now_claimed();
                }
            }
            AgentState::Unclaimed => {
                self.unknown_since.get_or_insert(now);
            }
            _ => {}
        }
        let removed = st == AgentState::Unclaimed && self.unknown_since.is_some_and(|t| now.saturating_sub(t) >= REMOVED_AFTER_MS);
        self.paired.store(self.claimed && !removed, Ordering::Relaxed);
    }

    /// `overlobby claim` saves its claim from another process.
    fn look_for_claim(&mut self, now: Ms) {
        if self.paired.load(Ordering::Relaxed) || now < self.claim_look_next {
            return;
        }
        self.claim_look_next = now + CLAIM_LOOK_EVERY_MS;
        if let Some(rec) = ClaimRecord::load(&self.paths).filter(|r| self.claim.as_ref() != Some(r)) {
            self.on_claimed(now, rec);
        }
    }

    /// Records changes of the overall state in the activity log.
    fn note_state(&mut self, now: Ms) {
        let st = self.mgr.state(now);
        self.note_pairing(now, st);
        if self.last_state == Some(st) {
            return;
        }
        let prev = self.last_state.replace(st);
        let active = self.mgr.active().and_then(|a| self.mgr.slot(a)).and_then(|s| s.link.pop_id());
        let (k, level, text, data) = match st {
            AgentState::Serving => {
                let name = self.pop_name(active);
                (kind::ONLINE, Level::Good, format!("Online through {name}"), serde_json::json!({ "location": name }))
            }
            AgentState::Isolated => (kind::OFFLINE, Level::Problem, "Cannot reach any location".to_string(), serde_json::Value::Null),
            AgentState::Unclaimed if self.claimed => (
                kind::NOT_KNOWN_YET,
                Level::Warning,
                "Our network does not know this PC yet".to_string(),
                serde_json::Value::Null,
            ),
            AgentState::Suspended => (kind::PAUSED, Level::Problem, "The account is paused".to_string(), serde_json::Value::Null),
            AgentState::UpdateRequired => (kind::UPDATE_NEEDED, Level::Problem, "Overlobby needs an update".to_string(), serde_json::Value::Null),
            _ => {
                if prev == Some(AgentState::Serving) {
                    (kind::OFFLINE, Level::Warning, "Connection lost; reconnecting".to_string(), serde_json::Value::Null)
                } else {
                    return;
                }
            }
        };
        self.events.push(k, level, text, data);
    }

    fn snapshot(&mut self, now: Ms) -> Snapshot {
        let tunnel_players = self.relay.core.players_by_tunnel();
        let guard = &self.relay.table().guard;
        let health = self
            .health
            .iter()
            .map(|(id, r)| {
                (
                    *id,
                    match r {
                        _ if guard.is_bedrock(*id) => "bedrock",
                        Reachability::Reachable => "reachable",
                        Reachability::Unreachable => "unreachable",
                        _ => "unknown",
                    },
                )
            })
            .collect();
        let pop_names = self
            .mgr
            .candidates
            .iter()
            .filter_map(|c| c.target.id.map(|id| (id, c.target.name.clone())))
            .collect();
        Snapshot {
            status: self.status(now),
            claimed: self.paired.load(Ordering::Relaxed),
            tunnel_players,
            health,
            pop_names,
            pop_sites: self
                .mgr
                .candidates
                .iter()
                .filter(|c| !c.site.is_empty())
                .filter_map(|c| Some((c.target.id?, c.site.clone())))
                .collect(),
            choice: self.choice_view(),
            players: self.players(now),
            link_history: self
                .mgr
                .slots()
                .iter()
                .filter_map(|s| Some((s.link.target.addr.to_string(), self.link_stats.history(&s.link.target.addr)?)))
                .collect(),
        }
    }

    fn expire(&mut self, now: Ms) {
        self.look_for_claim(now);
        self.relay.core.expire(now);
        self.quality.expire(now);
        if self.relay.core.players() > 0 {
            self.played_at = now;
        }
        if now >= self.players_next {
            self.look_at_players(now);
        }
        if now >= self.players_save_next && self.players_saving.as_ref().is_none_or(|t| t.is_finished()) {
            self.players_save_next = now + PLAYERS_SAVE_EVERY_MS;
            self.save_players();
        }
    }

    fn look_at_players(&mut self, now: Ms) {
        self.players_next = now + PLAYERS_EVERY_MS;
        self.player_log.look(now, unix_s(), self.relay.core.player_flows());
    }

    fn save_players(&mut self) {
        let Some(text) = self.player_log.take_text() else { return };
        let file = self.paths.player_history();
        self.players_saving = Some(tokio::task::spawn_blocking(move || {
            if let Err(e) = playerlog::write(&file, &text) {
                tracing::warn!("cannot save who played in {}: {e}", file.display());
            }
        }));
    }

    async fn last_look_at_players(&mut self) {
        self.look_at_players(self.clock.now());
        if let Some(t) = self.players_saving.take() {
            let _ = t.await;
        }
        self.save_players();
        if let Some(t) = self.players_saving.take() {
            let _ = t.await;
        }
    }

    /// The `players` document (players.v1.json).
    fn players(&self, now: Ms) -> PlayersDoc {
        let links: Vec<LinkInfo> = self
            .mgr
            .slots()
            .iter()
            .map(|s| LinkInfo {
                pop: s.link.pop_id(),
                name: self.mgr.candidates.get(s.cand).map(|c| c.target.name.clone()).unwrap_or_default(),
                active: Some(s.id) == self.mgr.active(),
                state: s.link.state().as_str().into(),
                rtt_us: s.link.srtt_us(),
                rttvar_us: s.link.rttvar_us(),
                loss_permille: s.link.loss_permille(),
            })
            .collect();
        let tunnels: Vec<TunnelInfo> = self.relay.core.table.describe()
        .into_iter()
        .map(|t| TunnelInfo {
            tunnel_id: t.tunnel_id,
            label: t.label,
            profile: t.profile,
        })
        .collect();
        let names = self
            .mgr
            .candidates
            .iter()
            .filter_map(|c| c.target.id.map(|id| (id, c.target.name.clone())))
            .collect();
        self.quality.document(&Inputs {
            now,
            unix_ms: crate::time::unix_ms(SystemTime::now()),
            links: &links,
            tunnels: &tunnels,
            flows: self.relay.core.flows(),
            names: &names,
            last_failover: self.last_failover.as_ref().map(|(f, at)| FailoverDoc {
                from_pop: f.from_pop,
                to_pop: f.to_pop,
                gap_ms: f.gap_ms,
                ago_s: now.saturating_sub(*at) / 1000,
            }),
        })
    }

    fn check_health(&mut self) {
        let table = self.relay.table();
        let mut seen = Vec::new();
        let mut udp = Vec::new();
        // Games that could have a mod with a port of its own, and where each is.
        let mut games = Vec::new();
        for e in table.list.endpoints.clone() {
            if seen.contains(&e.tunnel_id) {
                continue;
            }
            if !table.list.pools.iter().any(|p| p.pool_id == e.pool_id) {
                continue;
            }
            seen.push(e.tunnel_id);
            let target = match health_target(table, e.tunnel_id) {
                // Nothing to connect to: a container that is not running has
                // no address either.
                Err(Some(tunnels::Skip::NoGameHost(_))) => {
                    if self.health.insert(e.tunnel_id, Reachability::Unreachable) != Some(Reachability::Unreachable) {
                        self.mgr.status_changed();
                    }
                    continue;
                }
                t => t.ok(),
            };
            if let Some((t, _)) = target {
                if let Some(game) = table.list.endpoints.iter().find(|o| o.tunnel_id == e.tunnel_id && !o.is_extra()) {
                    games.push((game.profile.as_str().to_owned(), *t.ip()));
                }
            }
            if !has_tcp(table, e.tunnel_id) {
                self.quality.on_local(e.tunnel_id, LocalProbe::NotMeasurable);
                match target {
                    Some((target, _)) => udp.push((e.tunnel_id, target)),
                    None => drop(self.health.insert(e.tunnel_id, Reachability::Unknown)),
                }
                continue;
            }
            let Some((target, proxy)) = target else { continue };
            let tx = self.tx.clone();
            let id = e.tunnel_id;
            tokio::spawn(async move {
                // The connect's duration is the local leg.
                let started = std::time::Instant::now();
                let rtt = match tokio::time::timeout(std::time::Duration::from_secs(2), tokio::net::TcpStream::connect(target)).await {
                    Ok(Ok(mut s)) => {
                        let rtt_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX).max(1);
                        // A PROXY-aware server expects a header first; this
                        // one marks the connection as the agent's own.
                        let _ = s.write_all(crate::relay::proxy::own_connection(proxy)).await;
                        Some(rtt_us)
                    }
                    _ => None,
                };
                let r = if rtt.is_some() { Reachability::Reachable } else { Reachability::Unreachable };
                let _ = tx.send(Input::Health(id, r, rtt, target)).await;
            });
        }
        games.retain(|(g, _)| overlobby_profiles::builtin().profiles().iter().any(|p| p.extra_of.contains(g)));
        if games.is_empty() && !self.addons.is_empty() {
            self.addons.clear();
            self.mgr.status_changed();
        }
        if udp.is_empty() && games.is_empty() {
            return;
        }
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let open = crate::platform::listening_ports();
            if !games.is_empty() {
                let here: Vec<String> = games.into_iter().filter(|(_, ip)| crate::udpcheck::on_this_computer(*ip)).map(|(g, _)| g).collect();
                let found = crate::local::games::addons(&here, open.as_deref().unwrap_or_default());
                let _ = tx.blocking_send(Input::Addons(found));
            }
            for (id, target) in udp {
                let r = crate::udpcheck::one(target, open.as_deref());
                let _ = tx.blocking_send(Input::Health(id, r, None, target));
            }
        });
    }

    /// `lost`: no PoP can be reached, so the PoPs are not asked.
    fn refresh_pop_list(&mut self, lost: bool) {
        if self.trusted.is_empty() {
            return;
        }
        // Without any list yet, only the configured mirrors can give one.
        let (urls, serial) = match &self.pop_list {
            Some(l) if l.signed.is_none() => return,
            Some(l) if lost => (poplist::lost_urls(&self.trusted, &self.cfg.poplist.mirrors), l.list.serial),
            Some(l) => (
                poplist::refresh_urls(&l.list, &self.cfg.poplist.mirrors),
                l.list.serial,
            ),
            None => (self.cfg.poplist.mirrors.clone(), 0),
        };
        if urls.is_empty() {
            return;
        }
        let trusted = self.trusted.clone();
        let tx = self.tx.clone();
        self.poplist_busy = true;
        tokio::task::spawn_blocking(move || {
            let http = crate::api::UreqHttp::new(std::time::Duration::from_secs(10));
            let r = poplist::refresh(&http, &urls, &trusted, serial).map_err(|e| e.to_string());
            let _ = tx.blocking_send(Input::PopList(r));
        });
    }

    fn send_status_report(&mut self, now: Ms) {
        let os = os_description();
        let mut tunnels: Vec<TunnelHealth> = self
            .health
            .iter()
            .map(|(id, r)| TunnelHealth {
                tunnel_id: *id,
                state: *r,
                local_rtt_us: self.quality.local_rtt_us(now, *id),
            })
            .collect();
        tunnels.sort_by_key(|t| t.tunnel_id);
        tunnels.truncate(64);
        let addons = self.addons.join(" ");
        let answered: Vec<ExtraPort> = self.relay.core.answered().iter().copied().take(MAX_EXTRAS_REPORTED).collect();
        let report = StatusReport {
            agent_version: Some(env!("CARGO_PKG_VERSION")),
            os: Some(&os),
            tunnels: List::Slice(&tunnels),
            last_failover: self.last_failover.as_ref().map(|(f, at)| LastFailover {
                from_pop: f.from_pop.unwrap_or(0),
                to_pop: f.to_pop.unwrap_or(0),
                gap_ms: u32::try_from(f.gap_ms).unwrap_or(u32::MAX),
                ago_s: u32::try_from(now.saturating_sub(*at) / 1000).unwrap_or(u32::MAX),
            }),
            addons_found: (!addons.is_empty()).then_some(&addons),
            extras_answered: List::Slice(&answered),
        };
        self.mgr.send_status(now, &report);
    }

    fn status(&mut self, now: Ms) -> Status {
        let links = self
            .mgr
            .slots()
            .iter()
            .map(|s| {
                let l = &s.link;
                LinkView {
                    pop: l.pop_id(),
                    name: self.mgr.candidates.get(s.cand).map(|c| c.target.name.clone()).unwrap_or_default(),
                    addr: self.mgr.candidates.get(s.cand).map(|c| c.target.addr.to_string()).unwrap_or_default(),
                    role: if Some(s.id) == self.mgr.active() { "active" } else { "standby" }.into(),
                    state: l.state().as_str().into(),
                    rtt_ms: l.srtt_us().map(|u| f64::from(u) / 1000.0),
                    jitter_ms: l.rttvar_us().map(|u| f64::from(u) / 1000.0),
                    loss_permille: l.loss_permille(),
                    inner_mtu: l.inner_mtu(),
                    draining: l.draining(),
                    reflexive: l.reflexive().map(|r| r.to_string()),
                    up_for_s: l.up_for(now).map(|d| d.as_secs()),
                    refusal: l.refusal().map(|r| format!("{r:?}")),
                }
            })
            .collect();
        let core = &self.relay.core;
        let (u, t) = core.flow_count();
        let (players, flows) = (core.players(), u + t);
        let mut counters = serde_json::json!({
            "packets_in": core.counters.packets_in,
            "packets_out": core.counters.packets_out,
            "udp_flows_total": core.counters.udp_flows,
            "tcp_connections_total": core.counters.tcp_conns,
            "local_connect_failures": core.counters.local_connect_failures,
            "tcp_buffer_bytes": core.tcp_memory().0,
            "tcp_buffer_cap_bytes": core.tcp_memory().1,
            "drops": core.counters.drops,
            "loopback_addresses": core.loopback_addresses(),
        });
        let mut link_drops: HashMap<&'static str, u64> = HashMap::new();
        for s in self.mgr.slots() {
            for (d, n) in &s.link.counters.drops {
                *link_drops.entry(d.as_str()).or_default() += n;
            }
        }
        counters["link_drops"] = serde_json::json!(link_drops);
        let measuring = self.mgr.measuring();
        let others = self
            .mgr
            .others(now)
            .into_iter()
            .map(|(t, score)| OtherPop {
                pop: t.id,
                name: t.name.clone(),
                rtt_ms: score.map(|s| s.rtt_ms),
                measuring,
            })
            .collect();
        counters["player_reports"] = serde_json::json!(self.quality.counters);
        Status {
            format: crate::status::FORMAT,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            state: self.mgr.state(now).as_str().into(),
            account: self.account.clone(),
            uptime_s: now / 1000,
            link_epoch: self.mgr.epoch(),
            failovers: self.mgr.failovers(),
            last_failover: self.last_failover.as_ref().map(|(f, at)| FailoverView {
                ago_s: now.saturating_sub(*at) / 1000,
                ..f.clone()
            }),
            links,
            others,
            no_pops: self.mgr.candidates.is_empty(),
            tunnels: self.relay.table().describe(),
            players,
            idle_s: Some(if players > 0 { 0 } else { now.saturating_sub(self.played_at) / 1000 }),
            flows,
            inner_mtu: self.mgr.min_inner_mtu(),
            pop_list: self.pop_list.as_ref().map(|l| PopListView {
                source: l.source.clone(),
                serial: l.list.serial,
                signed: l.signed.is_some(),
            }),
            counters,
            // Only for who asks: it may read a file (`answer_status`).
            update: None,
            warnings: self.warnings.clone(),
        }
    }

    fn answer_status(&mut self, now: Ms, mut stream: Box<dyn StatusStream>, may_open: bool) {
        // Both answers are made now: the request line is read on another
        // task, which has no access to the agent.
        let mut status = self.status(now);
        let players = serde_json::to_vec(&self.players(now)).unwrap_or_default();
        let app = self.app.clone();
        tokio::spawn(async move {
            // The update note reads the updater's files: not in the loop.
            let note = |app: Option<Arc<crate::local::server::Ctx>>| async move {
                let app = app?;
                tokio::task::spawn_blocking(move || app.updates().note()).await.ok().flatten()
            };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                // Read the request line first: closing with unread input
                // would reset the connection before the client reads.
                let mut req = [0u8; 64];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut req).await.unwrap_or(0);
                let body = match &req[..n] {
                    r if r.starts_with(b"players") => players,
                    // Who may use the pipe may use the app; on the socket only
                    // the agent's own user or root (`status::may_open`).
                    r if r.starts_with(b"open") => {
                        if may_open {
                            app.map(|a| a.new_link().into_bytes()).unwrap_or_default()
                        } else {
                            crate::local::open::REFUSED.as_bytes().to_vec()
                        }
                    }
                    _ => {
                        status.update = note(app).await;
                        serde_json::to_vec(&status).unwrap_or_default()
                    }
                };
                let _ = stream.write_all(&body).await;
                let _ = stream.write_all(b"\n").await;
                let _ = stream.shutdown().await;
            })
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use overlobby_proto::control::{PlayerRecord, EndpointRecord};

    fn list(config_version: u64, tunnels: &[u64]) -> TunnelList {
        TunnelList {
            config_version,
            endpoints: tunnels.iter().map(|t| EndpointRecord::new(*t, 1, 17, 30_000 + *t as u16, 1)).collect(),
            pools: Vec::new(),
            bans: vec![PlayerRecord { tunnel_id: 1, addr: [203, 0, 113, config_version as u8].into() }],
            ..TunnelList::default()
        }
    }

    #[test]
    fn lists_survive_a_failover_but_not_a_newer_config() {
        let ids = |l: &HashMap<Option<u16>, TunnelList>| merge_lists(l.values()).endpoints.iter().map(|e| e.tunnel_id).collect::<Vec<_>>();
        let mut lists = HashMap::from([(Some(1), list(5, &[1, 2])), (Some(2), list(4, &[1]))]);
        // PoP 1, the only one that already has tunnel 2, is lost.
        prune_lists(&mut lists, &[Some(2)]);
        assert_eq!(ids(&lists), vec![1, 2]);
        prune_lists(&mut lists, &[]);
        assert_eq!(ids(&lists), vec![1, 2]);
        // PoP 2 catches up, then tunnel 1 is deleted.
        lists.insert(Some(2), list(5, &[1, 2]));
        prune_lists(&mut lists, &[Some(2)]);
        assert_eq!(ids(&lists), vec![1, 2]);
        lists.insert(Some(2), list(6, &[2]));
        prune_lists(&mut lists, &[Some(1), Some(2)]);
        assert_eq!(ids(&lists), vec![1, 2], "PoP 1 is linked and has not seen the change yet");
        // A ban holds as soon as one PoP has it, and until every one lifted it.
        assert_eq!(merge_lists(lists.values()).bans.len(), 2);
        prune_lists(&mut lists, &[Some(2)]);
        assert_eq!(merge_lists(lists.values()).bans.len(), 1);
        assert_eq!(ids(&lists), vec![2]);
    }
}
