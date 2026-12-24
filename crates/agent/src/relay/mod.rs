//! Delivery to the game server, without privileges. Inner
//! packets end in the agent: UDP is relayed per flow through ordinary sockets, TCP
//! through a userspace stack. Each player's local sockets use their own
//! 127.x address when the game server is on loopback. A game's web page is TCP
//! too, but arrives encrypted ([`web`]).

pub mod buffers;
pub mod loopback;
pub mod proxy;
pub mod tcp;
pub mod web;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::State as TcpState;
use smoltcp::wire::{IpAddress, IpEndpoint};
use overlobby_proto::control::{ExtraPort, PlayerRecord, TunnelList, ENDPOINT_ALLOW_ONLY};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::relay::buffers::Pool;
use crate::relay::tcp::Flow;
use crate::config::ProxyProtocol;
use crate::datapath::flows::{Admit, FlowKey, FlowTable, Limits};
use crate::datapath::packet::{self, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN};
use crate::guard;
use crate::time::Ms;
use crate::tunnels::{Route, Table};

const LOCAL_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// A connection whose local side never answered is dropped after this.
const CONNECTING_MAX_MS: Ms = 10_000;
/// A player who does not finish the TCP handshake this long after our
/// SYN-ACK loses the connection (and may start another): three SYN-ACKs.
const HANDSHAKE_MAX_MS: Ms = 10_000;
/// A connection that the game server closed is reset once the player has
/// neither taken nor sent anything for this long. The stack has no such
/// limit, so players could hold their slots for ever.
const CLOSING_MAX_MS: Ms = 60_000;
/// The stack asks to run again at once for as long as a SYN-ACK is held
/// back; this often is enough for the other connections.
const HELD_SYNACK_POLL_MS: Ms = 10;

/// Events from the per-flow tasks to the agent loop.
pub enum Event {
    UdpReply { id: u64, data: Vec<u8> },
    TcpConnected { id: u64, result: std::io::Result<tokio::net::TcpStream> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    Malformed,
    NotTcpUdp,
    Fragment,
    NoEndpoint,
    NoLocalTarget,
    TableFull,
    /// All of `[relay] tcp_buffer_mib` is in use.
    TcpMemoryFull,
    Busy,
    /// Kept until the server has said what it is ([`guard`]).
    Waiting,
    /// The server must not be served: [`guard`], or a public address.
    Refused,
    /// The host banned this player, or did not let them in ([`Access`]).
    NotAllowed,
    /// A reply larger than any link carries. Layer 4 does not fragment: the
    /// PoP drops fragments of game traffic.
    TooBig,
}

impl Drop {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::NotTcpUdp => "not_tcp_udp",
            Self::Fragment => "fragment",
            Self::NoEndpoint => "no_endpoint",
            Self::NoLocalTarget => "no_local_target",
            Self::TableFull => "table_full",
            Self::TcpMemoryFull => "tcp_memory_full",
            Self::Busy => "busy",
            Self::Waiting => "waiting",
            Self::Refused => "refused",
            Self::NotAllowed => "not_allowed",
            Self::TooBig => "too_big",
        }
    }
}

/// Who may join which tunnel, by tunnel id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Access {
    banned: HashSet<(u64, IpAddr)>,
    /// Tunnels that let in only those in `allowed`, also if there are none.
    allow_only: HashSet<u64>,
    allowed: HashSet<(u64, IpAddr)>,
}

impl Access {
    pub fn of(list: &TunnelList) -> Self {
        let players = |v: &[PlayerRecord]| v.iter().map(|p| (p.tunnel_id, p.addr)).collect();
        Self {
            banned: players(&list.bans),
            allow_only: list.endpoints.iter().filter(|e| e.flags & ENDPOINT_ALLOW_ONLY != 0).map(|e| e.tunnel_id).collect(),
            allowed: players(&list.allowed),
        }
    }

    /// A ban wins over being let in.
    pub fn refuses(&self, tunnel_id: u64, player: Ipv4Addr) -> bool {
        let who = (tunnel_id, IpAddr::V4(player));
        self.banned.contains(&who) || (self.allow_only.contains(&tunnel_id) && !self.allowed.contains(&who))
    }
}

struct UdpFlow {
    id: u64,
    tunnel_id: u64,
    /// Sending handle (tokio's `try_send` would drop the first datagram of
    /// a socket the reactor has not polled yet).
    socket: std::net::UdpSocket,
    task: JoinHandle<()>,
}

impl std::ops::Drop for UdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum ConnState {
    Connecting { task: JoinHandle<()>, since: Ms },
    /// `since`: when the SYN-ACK was let go.
    Open { since: Ms },
}

struct Conn {
    id: u64,
    handle: SocketHandle,
    key: FlowKey,
    state: ConnState,
    /// Player to game server: chunks for the writer task.
    to_local: Option<mpsc::Sender<Vec<u8>>>,
    /// Set while `to_local` is full; the writer task then wakes the loop
    /// once it has made room.
    to_local_full: Arc<AtomicBool>,
    /// Game server to player: chunks from the reader task.
    from_local: Option<mpsc::Receiver<Vec<u8>>>,
    pending: Option<(Vec<u8>, usize)>,
    /// The writer, then the reader.
    tasks: Vec<JoinHandle<()>>,
    /// While it closes: what was left to send and the next byte to read, and
    /// since when neither changed.
    closing: Option<(Ms, usize, u32)>,
    route: Route,
    /// Receive buffer size.
    rx: usize,
    /// What the reader task reads at once; grows with the send buffer.
    read_size: Arc<AtomicUsize>,
    /// The player has not finished the TCP handshake ([`Relay::half_open`]).
    handshaking: bool,
}

impl std::ops::Drop for Conn {
    fn drop(&mut self) {
        if let ConnState::Connecting { task, .. } = &self.state {
            task.abort();
        }
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub packets_in: u64,
    pub packets_out: u64,
    pub udp_flows: u64,
    pub tcp_conns: u64,
    pub local_connect_failures: u64,
    /// Connections whose handshake was not finished, closed to make room.
    pub half_open_evicted: u64,
    /// UDP flows the game server never answered, closed to make room.
    pub udp_evicted: u64,
    pub drops: HashMap<&'static str, u64>,
}

pub struct Options {
    /// Each player reaches the game server from a 127.x address of their own.
    pub per_player_loopback: bool,
    pub max_udp_per_tunnel: usize,
    pub max_udp_per_player: usize,
    pub max_tcp_per_tunnel: usize,
    /// Cap on the buffers of all TCP connections together, bytes.
    pub max_tcp_memory: usize,
    pub max_tcp_per_player: usize,
    /// Boost routing: the interface that relayed connections
    /// leave by, which is never the adapter their packets came from.
    pub outside: Option<Arc<AtomicU32>>,
    /// For the streams of web pages. Without it none are served.
    pub web: Option<Arc<web::Keys>>,
}

/// Keeps a relayed connection to `to` out of boost routing's adapter.
fn leave_by<S: crate::platform::RawSocket>(outside: Option<&Arc<AtomicU32>>, s: &S, to: Ipv4Addr) -> std::io::Result<()> {
    match outside {
        Some(o) if !to.is_loopback() => crate::boost::bind_outside(s, o.load(Ordering::Relaxed)),
        _ => Ok(()),
    }
}

pub struct Relay {
    pub table: Table,
    flows: FlowTable,
    udp: HashMap<FlowKey, UdpFlow>,
    udp_by_id: HashMap<u64, FlowKey>,
    udp_per_tunnel: HashMap<u64, usize>,
    udp_per_player: HashMap<(u64, Ipv4Addr), usize>,
    /// Per tunnel, UDP flows in the order they started, with their id, for
    /// finding the oldest one the game server never answered. Entries of
    /// flows that are gone or answered are skipped and pruned.
    udp_unanswered: HashMap<u64, VecDeque<(FlowKey, u64)>>,
    /// Reused to put a PROXY header in front of a datagram.
    proxied: Vec<u8>,
    tcp: tcp::Stack,
    buffers: Pool,
    memory_warned: bool,
    play_warned: bool,
    /// The stack stopped with packets left to send.
    backlog: bool,
    conns: HashMap<u64, Conn>,
    conn_by_key: HashMap<FlowKey, u64>,
    /// By [`Route::share`], like the next two.
    tcp_per_tunnel: HashMap<u64, usize>,
    tcp_per_player: HashMap<(u64, Ipv4Addr), usize>,
    /// Connections whose player has not finished the handshake: (share,
    /// id). Ids grow, so the first of a tunnel is its oldest.
    half_open: BTreeSet<(u64, u64)>,
    pub loopback: loopback::LoopbackPool,
    /// Tunnel and player address.
    access: Access,
    events: mpsc::Sender<Event>,
    /// Woken by reader tasks when a game server sent data.
    pub notify: Arc<Notify>,
    next_id: u64,
    opts: Options,
    /// Packets for the links: (PoP id of the flow's arrival link, packet).
    pub out: Vec<(u16, Vec<u8>)>,
    pub counters: Counters,
    inner_mtu: u16,
    /// The last [`Relay::poll`] stopped with data still moving.
    unfinished: bool,
    /// Extra ports where the local program answered someone. At most one per
    /// extra port in the list.
    answered: BTreeSet<ExtraPort>,
    /// One was added that the PoP has not been told of.
    answered_new: bool,
}

/// `key` is answered: noted if it is at an extra port.
fn note_answered(table: &Table, answered: &mut BTreeSet<ExtraPort>, key: &FlowKey) -> bool {
    let e = table.endpoint(*key.public.ip(), key.proto, key.public.port()).filter(|(e, _)| e.is_extra());
    e.is_some_and(|(e, _)| answered.insert(ExtraPort { tunnel_id: e.tunnel_id, proto: e.proto, public_port: e.public_port }))
}

fn count_down<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, k: K) {
    if let Some(n) = map.get_mut(&k) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&k);
        }
    }
}

fn endpoint(a: SocketAddrV4) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(*a.ip()), a.port())
}

fn is_public(ip: std::net::IpAddr) -> bool {
    let std::net::IpAddr::V4(a) = ip else { return true };
    // 100.64.0.0/10 is for networks behind a provider's NAT, and VPNs.
    let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
    !(a.is_loopback() || a.is_private() || a.is_link_local() || shared)
}

impl Relay {
    pub fn new(table: Table, opts: Options, seed: u64, now: Ms, events: mpsc::Sender<Event>) -> Self {
        Self {
            buffers: Pool::new(opts.max_tcp_memory),
            memory_warned: false,
            play_warned: false,
            backlog: false,
            table,
            flows: FlowTable::new(Limits {
                max_total: 65_536,
                max_per_tunnel: opts.max_udp_per_tunnel + opts.max_tcp_per_tunnel,
            }),
            udp: HashMap::new(),
            udp_by_id: HashMap::new(),
            udp_per_tunnel: HashMap::new(),
            udp_per_player: HashMap::new(),
            udp_unanswered: HashMap::new(),
            proxied: Vec::new(),
            // The largest inner MTU: segments follow the MSS, which is
            // clamped to the links' inner MTU both ways.
            tcp: tcp::Stack::new(seed, overlobby_proto::mtu::MAX_INNER_MTU, now),
            conns: HashMap::new(),
            conn_by_key: HashMap::new(),
            tcp_per_tunnel: HashMap::new(),
            tcp_per_player: HashMap::new(),
            half_open: BTreeSet::new(),
            loopback: loopback::LoopbackPool::new(65_536),
            access: Access::default(),
            events,
            notify: Arc::new(Notify::new()),
            next_id: 1,
            opts,
            out: Vec::new(),
            counters: Counters::default(),
            inner_mtu: overlobby_proto::mtu::DEFAULT_INNER_MTU,
            unfinished: false,
            answered: BTreeSet::new(),
            answered_new: false,
        }
    }

    /// Extra ports where the local program answered someone and that the
    /// agent still has.
    pub fn answered(&mut self) -> &BTreeSet<ExtraPort> {
        let list = &self.table.list.endpoints;
        self.answered.retain(|a| list.iter().any(|e| e.is_extra() && (e.tunnel_id, e.proto, e.public_port) == (a.tunnel_id, a.proto, a.public_port)));
        &self.answered
    }

    /// Whether there is a new one since the last call.
    pub fn take_answered_new(&mut self) -> bool {
        std::mem::take(&mut self.answered_new)
    }

    pub fn set_inner_mtu(&mut self, mtu: u16) {
        self.inner_mtu = mtu;
    }

    fn drop(&mut self, d: Drop) -> Drop {
        *self.counters.drops.entry(d.as_str()).or_default() += 1;
        d
    }

    pub fn players(&self) -> usize {
        let mut p: Vec<Ipv4Addr> = self.player_flows().map(|(k, _)| *k.player.ip()).collect();
        p.sort_unstable();
        p.dedup();
        p.len()
    }

    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// The flows of players. Whoever looks at a web page is none.
    pub fn player_flows(&self) -> impl Iterator<Item = (&FlowKey, &crate::datapath::flows::Flow)> {
        let web = |k: &FlowKey| self.conn_by_key.get(k).and_then(|id| self.conns.get(id)).is_some_and(|c| c.route.web);
        self.flows.iter().filter(move |(k, _)| !web(k))
    }

    /// The 127.x address of each player who is on now.
    pub fn loopback_addresses(&self) -> HashMap<Ipv4Addr, Ipv4Addr> {
        self.flows.iter().filter_map(|(k, _)| Some((*k.player.ip(), self.loopback.lookup(*k.player.ip())?))).collect()
    }

    /// Distinct player addresses per tunnel.
    pub fn players_by_tunnel(&self) -> HashMap<u64, usize> {
        crate::datapath::flows::players_by_tunnel(self.player_flows())
    }

    /// Buffer memory reserved for TCP connections, and its cap, in bytes.
    pub fn tcp_memory(&self) -> (usize, usize) {
        (self.buffers.used(), self.buffers.cap())
    }

    pub fn flow_count(&self) -> (usize, usize) {
        (self.udp.len(), self.conns.len())
    }

    fn source_for(&mut self, route: &Route, player: Ipv4Addr) -> Ipv4Addr {
        // Linux takes a loopback source towards its own network address too.
        let here = route.local.ip().is_loopback() || (route.bedrock_play && self.table.lan == Some(*route.local.ip()));
        if here && self.opts.per_player_loopback {
            self.loopback.get(player)
        } else {
            Ipv4Addr::UNSPECIFIED
        }
    }

    /// Handles one inner packet from a PoP.
    pub fn inbound(&mut self, now: Ms, pop: u16, pkt: &[u8]) -> Result<(), Drop> {
        let key = self.key_of(pkt)?;
        let public = key.public;
        let route = match self.table.route(*public.ip(), key.proto, public.port()) {
            Ok(r) => r,
            Err(Some(_)) => return Err(self.drop(Drop::NoLocalTarget)),
            Err(None) => return Err(self.drop(Drop::NoEndpoint)),
        };
        if self.access.refuses(route.tunnel_id, *key.player.ip()) {
            // A datagram gets no answer, as if the server were off.
            if let Some(p) = packet::parse(pkt).ok().filter(|i| i.proto == PROTO_TCP).and_then(|i| packet::reset_for(pkt, &i)) {
                self.out.push((pop, p));
            }
            return Err(self.drop(Drop::NotAllowed));
        }
        if route.guarded {
            self.guard(now, pop, pkt, &key, &route)?;
        }
        self.inbound_to(now, pop, pkt, key, route)
    }

    /// Asks [`guard`] about a TCP packet.
    fn guard(&mut self, now: Ms, pop: u16, pkt: &[u8], key: &FlowKey, route: &Route) -> Result<(), Drop> {
        let info = packet::parse(pkt).map_err(|_| self.drop(Drop::Malformed))?;
        let syn = info.tcp_flags.is_some_and(|f| f & TCP_SYN != 0 && f & TCP_ACK == 0);
        let opens = syn && self.flows.get(key).is_none();
        match self.table.guard.admit(now, route.server(route.local), opens, info.tcp_payload(pkt), pop, pkt) {
            guard::Admit::Yes => Ok(()),
            guard::Admit::Hold => Err(self.drop(Drop::Waiting)),
            guard::Admit::Refuse => {
                self.out.extend(packet::reset_for(pkt, &info).map(|p| (pop, p)));
                Err(self.drop(Drop::Refused))
            }
        }
    }

    /// The flow a packet belongs to.
    pub fn key_of(&mut self, pkt: &[u8]) -> Result<FlowKey, Drop> {
        let info = packet::parse(pkt).map_err(|_| self.drop(Drop::Malformed))?;
        if info.proto != PROTO_TCP && info.proto != PROTO_UDP {
            return Err(self.drop(Drop::NotTcpUdp));
        }
        if info.is_fragment() {
            // Game traffic fits the inner MTU; reassembly is not worth its
            // memory risk in a userspace relay.
            return Err(self.drop(Drop::Fragment));
        }
        let (player, public) = match (info.src_sock(), info.dst_sock()) {
            (Some(s), Some(d)) => (s, d),
            _ => return Err(self.drop(Drop::Malformed)),
        };
        Ok(FlowKey { proto: info.proto, player, public })
    }

    /// Handles a packet of flow `key`. Only a flow's first packet chooses
    /// where it goes.
    pub fn inbound_to(&mut self, now: Ms, pop: u16, pkt: &[u8], key: FlowKey, route: Route) -> Result<(), Drop> {
        let info = packet::parse(pkt).map_err(|_| self.drop(Drop::Malformed))?;
        self.counters.packets_in += 1;
        if !tcp::acceptable(key.player, key.public) {
            return Err(self.drop(Drop::Malformed));
        }
        if info.proto == PROTO_UDP {
            let payload = info.udp_payload(pkt).ok_or_else(|| self.drop(Drop::Malformed))?;
            self.udp_in(now, pop, key, route, payload)
        } else {
            self.tcp_in(now, pop, key, route, pkt, &info)
        }
    }

    fn udp_in(&mut self, now: Ms, pop: u16, key: FlowKey, mut route: Route, payload: &[u8]) -> Result<(), Drop> {
        if route.bedrock_play && route.local.ip().is_loopback() {
            // A Bedrock server takes no UDP on 127.0.0.1.
            let Some(lan) = self.table.lan else { return Err(self.drop(Drop::NoLocalTarget)) };
            route.local.set_ip(lan);
        }
        let tunnel = route.tunnel_id;
        let new = !self.udp.contains_key(&key);
        if new {
            let mine = self.udp_per_player.get(&(tunnel, *key.player.ip())).copied().unwrap_or(0);
            let all = self.udp_per_tunnel.get(&tunnel).copied().unwrap_or(0);
            if mine >= self.opts.max_udp_per_player || (all >= self.opts.max_udp_per_tunnel && !self.evict_udp(tunnel)) {
                return Err(self.drop(Drop::TableFull));
            }
        }
        if self.flows.inbound(key, tunnel, pop, now).is_err()
            && !(new && self.evict_udp(tunnel) && self.flows.inbound(key, tunnel, pop, now).is_ok())
        {
            return Err(self.drop(Drop::TableFull));
        }
        if new {
            let src = self.source_for(&route, *key.player.ip());
            let flow = match self.open_udp(tunnel, src, route.local, route.bedrock_play) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && route.bedrock_play => {
                    if !std::mem::replace(&mut self.play_warned, true) {
                        tracing::warn!(local = %route.local, "not sending Bedrock players to the game server: {e}");
                    }
                    self.flows.remove(&key);
                    return Err(self.drop(Drop::Refused));
                }
                Err(e) => {
                    tracing::warn!(local = %route.local, "cannot open a UDP socket for a player: {e}");
                    self.flows.remove(&key);
                    return Err(self.drop(Drop::Busy));
                }
            };
            self.counters.udp_flows += 1;
            tracing::debug!(tunnel, player = %key.player, "new UDP flow");
            *self.udp_per_tunnel.entry(tunnel).or_default() += 1;
            *self.udp_per_player.entry((tunnel, *key.player.ip())).or_default() += 1;
            let q = self.udp_unanswered.entry(tunnel).or_default();
            q.push_back((key, flow.id));
            if q.len() > 2 * self.opts.max_udp_per_tunnel.max(1) {
                let (udp, flows) = (&self.udp, &self.flows);
                q.retain(|(k, id)| udp.get(k).is_some_and(|f| f.id == *id) && flows.get(k).is_some_and(|f| f.packets_out == 0));
            }
            self.udp_by_id.insert(flow.id, key);
            self.udp.insert(key, flow);
        }
        if let Some(f) = self.udp.get(&key) {
            // A full socket buffer drops the datagram, as a network would.
            let _ = if route.proxy == ProxyProtocol::Off {
                f.socket.send(payload)
            } else {
                self.proxied.clear();
                self.proxied.extend_from_slice(&proxy::datagram(key.player, key.public));
                self.proxied.extend_from_slice(payload);
                f.socket.send(&self.proxied)
            };
        }
        Ok(())
    }

    /// Closes the socket of a UDP flow (the flow table entry stays).
    fn remove_udp(&mut self, key: &FlowKey) {
        let Some(f) = self.udp.remove(key) else { return };
        self.udp_by_id.remove(&f.id);
        count_down(&mut self.udp_per_tunnel, f.tunnel_id);
        count_down(&mut self.udp_per_player, (f.tunnel_id, *key.player.ip()));
    }

    /// Makes room in a full tunnel: ends its oldest UDP flow that the game
    /// server never answered, which anyone can start with forged addresses.
    /// Answered flows are never ended for a new one.
    fn evict_udp(&mut self, tunnel: u64) -> bool {
        let Some(q) = self.udp_unanswered.get_mut(&tunnel) else { return false };
        while let Some((k, id)) = q.pop_front() {
            let live = self.udp.get(&k).is_some_and(|f| f.id == id);
            if live && self.flows.get(&k).is_some_and(|f| f.packets_out == 0) {
                self.remove_udp(&k);
                self.flows.remove(&k);
                self.counters.udp_evicted += 1;
                return true;
            }
        }
        self.udp_unanswered.remove(&tunnel);
        false
    }

    /// Forgets every UDP flow; the next datagram of each starts a new one.
    pub fn drop_udp(&mut self) {
        for k in self.udp.keys() {
            self.flows.remove(k);
        }
        self.udp.clear();
        self.udp_by_id.clear();
        self.udp_per_tunnel.clear();
        self.udp_per_player.clear();
        self.udp_unanswered.clear();
    }

    /// `told`: the server tells the player the address it sees, so a public
    /// one of this computer is refused.
    fn open_udp(&mut self, tunnel_id: u64, src: Ipv4Addr, target: SocketAddrV4, told: bool) -> std::io::Result<UdpFlow> {
        let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(src, 0))?;
        leave_by(self.opts.outside.as_ref(), &std_sock, *target.ip())?;
        std_sock.connect(target)?;
        if told && is_public(std_sock.local_addr()?.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "they would see this computer's public address",
            ));
        }
        std_sock.set_nonblocking(true)?;
        let socket = std_sock.try_clone()?;
        let s2 = UdpSocket::from_std(std_sock)?;
        let id = self.next_id;
        self.next_id += 1;
        let tx = self.events.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                match s2.recv(&mut buf).await {
                    Ok(n) => {
                        if tx.send(Event::UdpReply { id, data: buf[..n].to_vec() }).await.is_err() {
                            return;
                        }
                    }
                    // ECONNREFUSED while the server is down: keep waiting.
                    // Windows reports the same thing as a connection reset.
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            }
        });
        Ok(UdpFlow { id, tunnel_id, socket, task })
    }

    /// The local target of `tunnel_id` moved: its UDP flows get new sockets,
    /// connected to the new address, with their next datagram. TCP
    /// connections end by themselves when their server is gone.
    pub fn retarget(&mut self, tunnel_id: u64) {
        let moved: Vec<FlowKey> = self.udp.iter().filter(|(_, f)| f.tunnel_id == tunnel_id).map(|(k, _)| *k).collect();
        for k in moved {
            self.remove_udp(&k);
        }
    }

    /// This computer's network address changed: Bedrock players follow.
    pub fn set_lan(&mut self, lan: Option<Ipv4Addr>) {
        if self.table.lan == lan {
            return;
        }
        self.table.lan = lan;
        let ids: Vec<u64> = self.table.list.endpoints.iter().filter(|e| e.proto == PROTO_UDP).map(|e| e.tunnel_id).collect();
        ids.into_iter().for_each(|id| self.retarget(id));
    }

    /// Resets the players' connections to a server that must not be served.
    pub fn cut(&mut self, addr: SocketAddrV4) {
        for c in self.conns.values().filter(|c| c.route.guarded && c.route.local == addr) {
            self.tcp.socket(c.handle).abort();
        }
    }

    /// Who may not join from now on. Those who are on are disconnected.
    pub fn set_access(&mut self, access: Access) {
        self.access = access;
        let out: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(k, f)| self.access.refuses(f.tunnel_id, *k.player.ip()))
            .map(|(k, _)| *k)
            .collect();
        for k in out {
            if let Some(c) = self.conn_by_key.get(&k).and_then(|id| self.conns.get(id)) {
                // `reap` does the rest.
                self.tcp.socket(c.handle).abort();
            } else {
                self.flows.remove(&k);
                self.remove_udp(&k);
            }
        }
    }

    /// A datagram from the game server for flow `id`.
    pub fn udp_reply(&mut self, now: Ms, id: u64, data: &[u8]) {
        let Some(key) = self.udp_by_id.get(&id).copied() else { return };
        let Some(link) = self.flows.outbound(&key, now) else { return };
        if self.flows.get(&key).is_some_and(|f| f.packets_out == 1) {
            self.loopback.answered(*key.player.ip());
            self.answered_new |= note_answered(&self.table, &mut self.answered, &key);
        }
        let ident = (id as u16) ^ (now as u16);
        let fits = data.len() + 28 <= usize::from(self.inner_mtu);
        match packet::build_udp(key.public, key.player, data, ident).filter(|_| fits) {
            Some(p) => {
                self.counters.packets_out += 1;
                self.out.push((link, p));
            }
            None => {
                if !self.counters.drops.contains_key(Drop::TooBig.as_str()) {
                    tracing::warn!(
                        size = data.len(),
                        "the game server sent a UDP reply too large for the tunnel; it was dropped (later ones are counted in `status --json`)"
                    );
                }
                self.drop(Drop::TooBig);
            }
        }
    }

    fn tcp_in(&mut self, now: Ms, pop: u16, key: FlowKey, route: Route, pkt: &[u8], info: &packet::Packet) -> Result<(), Drop> {
        let syn = info.tcp_flags.is_some_and(|f| f & TCP_SYN != 0 && f & TCP_ACK == 0);
        if self.flows.get(&key).is_some() {
            let _ = self.flows.inbound(key, route.tunnel_id, pop, now);
        } else if syn {
            // The stack would drop it, after we connected to the game server.
            if !packet::checksums_ok(pkt) {
                return Err(self.drop(Drop::Malformed));
            }
            let (tunnel, share) = (route.tunnel_id, route.share());
            let n = self.tcp_per_tunnel.get(&share).copied().unwrap_or(0);
            let mine = self.tcp_per_player.get(&(share, *key.player.ip())).copied().unwrap_or(0);
            // A full tunnel makes room by ending its oldest unfinished
            // handshake: a forged SYN costs us more than it costs to send.
            if mine >= self.opts.max_tcp_per_player || (n >= self.opts.max_tcp_per_tunnel && !self.evict_half_open(Some(share))) {
                return Err(self.drop(Drop::TableFull));
            }
            let rx = match self.buffers.open() {
                Some(rx) => Some(rx),
                None if self.evict_half_open(Some(share)) || self.evict_half_open(None) => self.buffers.open(),
                None => None,
            };
            let Some(rx) = rx else {
                if !self.memory_warned {
                    self.memory_warned = true;
                    tracing::warn!(
                        connections = self.conns.len(),
                        "refusing new TCP players: all {} MiB of buffer memory is in use; raise [relay] tcp_buffer_mib if this machine has memory to spare",
                        self.buffers.cap() >> 20
                    );
                }
                return Err(self.drop(Drop::TcpMemoryFull));
            };
            match self.flows.inbound(key, tunnel, pop, now) {
                Ok(Admit::New) => {}
                Ok(Admit::Existing) => {}
                Err(_) => {
                    self.buffers.cancel(rx);
                    return Err(self.drop(Drop::TableFull));
                }
            }
            if !self.open_conn(now, key, route, rx, pkt) {
                self.buffers.cancel(rx);
                self.flows.remove(&key);
                return Err(self.drop(Drop::Busy));
            }
        } else {
            // No such connection: answer as a closed port does, without
            // the stack, which would look at every socket.
            if let Some(p) = packet::reset_for(pkt, info) {
                self.counters.packets_out += 1;
                self.out.push((pop, p));
            }
            return Ok(());
        }
        let mut pkt = pkt.to_vec();
        if syn {
            // smoltcp fixes its interface MTU at creation, so both MSS
            // directions are clamped here (the stack honours the player's
            // MSS when sending).
            let _ = overlobby_proto::mtu::clamp_mss_ipv4(&mut pkt, self.inner_mtu);
        }
        self.tcp.rescue_ack(&(key.player, key.public), &pkt);
        if !self.tcp.push(pkt) {
            return Err(self.drop(Drop::Busy));
        }
        Ok(())
    }

    /// Ends the oldest connection of one [`Route::share`] (or of any) whose
    /// player has not finished the handshake. False: there is none.
    fn evict_half_open(&mut self, share: Option<u64>) -> bool {
        let oldest = match share {
            Some(t) => self.half_open.range((t, 0)..=(t, u64::MAX)).next(),
            None => self.half_open.iter().next(),
        };
        let Some(&(_, id)) = oldest else { return false };
        self.remove_conn(id);
        self.counters.half_open_evicted += 1;
        true
    }

    fn open_conn(&mut self, now: Ms, key: FlowKey, route: Route, rx: usize, syn: &[u8]) -> bool {
        let Some(handle) = self.tcp.open((key.player, key.public), rx, syn) else {
            return false;
        };
        let id = self.next_id;
        self.next_id += 1;
        let src = self.source_for(&route, *key.player.ip());
        let target = route.local;
        let tx = self.events.clone();
        let outside = self.opts.outside.clone();
        let task = tokio::spawn(async move {
            let result = async {
                let s = tokio::net::TcpSocket::new_v4()?;
                s.bind(SocketAddrV4::new(src, 0).into())?;
                leave_by(outside.as_ref(), &s, *target.ip())?;
                tokio::time::timeout(LOCAL_CONNECT_TIMEOUT, s.connect(target.into()))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))?
            }
            .await;
            let _ = tx.send(Event::TcpConnected { id, result }).await;
        });
        *self.tcp_per_tunnel.entry(route.share()).or_default() += 1;
        *self.tcp_per_player.entry((route.share(), *key.player.ip())).or_default() += 1;
        self.half_open.insert((route.share(), id));
        self.counters.tcp_conns += 1;
        self.conn_by_key.insert(key, id);
        self.conns.insert(
            id,
            Conn {
                id,
                handle,
                key,
                state: ConnState::Connecting { task, since: now },
                to_local: None,
                to_local_full: Arc::default(),
                from_local: None,
                pending: None,
                tasks: Vec::new(),
                closing: None,
                route,
                rx,
                read_size: Arc::new(AtomicUsize::new(buffers::chunk(0))),
                handshaking: true,
            },
        );
        true
    }

    /// The local connect for connection `id` finished.
    pub fn tcp_connected(&mut self, now: Ms, id: u64, result: std::io::Result<tokio::net::TcpStream>) {
        let Some(c) = self.conns.get_mut(&id) else { return };
        let stream = match result {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(local = %c.route.local, "cannot connect to the game server: {e}");
                self.counters.local_connect_failures += 1;
                self.table.guard.stopped(now, c.route.local);
                self.tcp.socket(c.handle).abort();
                return;
            }
        };
        // Only the player the connection was made for: the stack has their
        // SYN and nothing else since ([`tcp::Stack::poll`]).
        let s = self.tcp.socket(c.handle);
        if s.state() != TcpState::SynReceived || s.remote_endpoint() != Some(endpoint(c.key.player)) {
            s.abort();
            return;
        }
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (to_tx, mut to_rx) = mpsc::channel::<Vec<u8>>(buffers::TO_LOCAL_DEPTH);
        let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(buffers::FROM_LOCAL_DEPTH);
        if c.route.web {
            let Some(keys) = self.opts.web.clone() else {
                self.tcp.socket(c.handle).abort();
                return;
            };
            let pipes = web::Pipes { to_local: to_rx, full: c.to_local_full.clone(), to_player: from_tx, notify: self.notify.clone() };
            c.tasks = web::spawn(keys, c.route.tunnel_id, rd, wr, pipes, c.read_size.clone());
            c.to_local = Some(to_tx);
            c.from_local = Some(from_rx);
            c.state = ConnState::Open { since: now };
            self.tcp.socket(c.handle).pause_synack(false);
            return;
        }
        let header = proxy::connection(c.route.proxy, c.key.player, c.key.public);
        let (full, writer_notify) = (c.to_local_full.clone(), self.notify.clone());
        let read_size = c.read_size.clone();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if wr.write_all(&header).await.is_err() {
                return;
            }
            while let Some(chunk) = to_rx.recv().await {
                if full.swap(false, Ordering::Relaxed) {
                    writer_notify.notify_one();
                }
                if wr.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            let _ = wr.shutdown().await;
        });
        let notify = self.notify.clone();
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            loop {
                let mut buf = Vec::with_capacity(read_size.load(Ordering::Relaxed));
                match rd.read_buf(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if from_tx.send(buf).await.is_err() {
                            return;
                        }
                        notify.notify_one();
                    }
                }
            }
            drop(from_tx);
            notify.notify_one();
        });
        c.to_local = Some(to_tx);
        c.from_local = Some(from_rx);
        c.tasks = vec![writer, reader];
        c.state = ConnState::Open { since: now };
        self.tcp.socket(c.handle).pause_synack(false);
    }

    /// Runs the TCP stack and moves data between it and the local
    /// connections. Call after each batch of input and on timers: it looks at
    /// every connection, so calling it per packet would waste CPU.
    pub fn poll(&mut self, now: Ms) {
        for _ in 0..4 {
            self.backlog = self.tcp.poll(now);
            self.unfinished = self.shuttle();
            self.collect_tx(now);
            if !self.unfinished || self.backlog {
                break;
            }
        }
        self.reap(now);
    }

    fn shuttle(&mut self) -> bool {
        let mut moved = false;
        for c in self.conns.values_mut() {
            if !matches!(c.state, ConnState::Open { .. }) {
                continue;
            }
            let s = self.tcp.sockets.get_mut::<smoltcp::socket::tcp::Socket>(c.handle);
            let Some(flow) = self.tcp.by_key.get_mut(&(c.key.player, c.key.public)) else { continue };
            if s.remote_endpoint().is_some_and(|r| r != endpoint(c.key.player)) {
                // Never carry one player's bytes as another's.
                s.abort();
                continue;
            }
            if c.handshaking && !matches!(s.state(), TcpState::Listen | TcpState::SynReceived | TcpState::Closed) {
                c.handshaking = false;
                self.half_open.remove(&(c.route.share(), c.id));
                self.loopback.answered(*c.key.player.ip());
                self.answered_new |= note_answered(&self.table, &mut self.answered, &c.key);
            }
            let max = buffers::chunk(c.rx);
            // Player to game server, only as fast as the writer takes it.
            while s.can_recv() {
                let Some(tx) = &c.to_local else { break };
                let Ok(permit) = tx.try_reserve() else {
                    c.to_local_full.store(true, Ordering::Relaxed);
                    break;
                };
                let Ok(chunk) = s.recv(|b| {
                    let n = b.len().min(max);
                    (n, b[..n].to_vec())
                }) else {
                    break;
                };
                flow.next_read = flow.next_read.wrapping_add(chunk.len() as u32);
                permit.send(chunk);
                moved = true;
            }
            let player_finished = matches!(
                s.state(),
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait | TcpState::Closed
            );
            if player_finished && s.recv_queue() == 0 && c.to_local.is_some() {
                c.to_local = None;
            }
            if matches!(s.state(), TcpState::Listen | TcpState::SynReceived) {
                // Handshake with the player not finished yet.
                continue;
            }
            // Game server to player, as far as the send buffer has room.
            let send = &mut flow.send;
            loop {
                if c.pending.is_none() {
                    match c.from_local.as_mut().map(|r| r.try_recv()) {
                        Some(Ok(chunk)) => c.pending = Some((chunk, 0)),
                        Some(Err(mpsc::error::TryRecvError::Disconnected)) => {
                            c.from_local = None;
                            if s.may_send() {
                                s.close();
                                moved = true;
                            }
                            break;
                        }
                        _ => break,
                    }
                }
                let Some((chunk, off)) = c.pending.as_mut() else { break };
                if !s.may_send() {
                    c.pending = None;
                    c.from_local = None;
                    break;
                }
                let allowed = send.allowed();
                let room = send.room(chunk.len() - *off, s.send_queue(), &mut self.buffers);
                if send.allowed() != allowed {
                    c.read_size.store(buffers::chunk(send.allowed()), Ordering::Relaxed);
                }
                match s.send_slice(&chunk[*off..*off + room]) {
                    Ok(n) if n > 0 => {
                        send.wrote(n, s.send_queue());
                        *off += n;
                        moved = true;
                        if *off >= chunk.len() {
                            c.pending = None;
                        } else {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        moved
    }

    fn collect_tx(&mut self, now: Ms) {
        for mut p in self.tcp.take_tx() {
            let Ok(info) = packet::parse(&p) else { continue };
            if info.is_tcp_syn() {
                let _ = overlobby_proto::mtu::clamp_mss_ipv4(&mut p, self.inner_mtu);
            }
            let (Some(src), Some(dst)) = (info.src_sock(), info.dst_sock()) else { continue };
            let key = FlowKey {
                proto: PROTO_TCP,
                player: dst,
                public: src,
            };
            // RSTs for unknown connections go back on the active link.
            let link = self.flows.outbound(&key, now).unwrap_or(0);
            self.counters.packets_out += 1;
            self.out.push((link, p));
        }
    }

    fn reap(&mut self, now: Ms) {
        let mut dead = Vec::new();
        for c in self.conns.values_mut() {
            let s = self.tcp.sockets.get_mut::<smoltcp::socket::tcp::Socket>(c.handle);
            // After a normal end the game server still gets what the player
            // sent last. The stack ends `TimeWait` after 10 s.
            let writing = c.tasks.first().is_some_and(|writer| !writer.is_finished());
            let gone = s.state() == TcpState::Closed || s.state() == TcpState::TimeWait && !writing;
            if matches!(s.state(), TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck) {
                let left = s.send_queue();
                let read = self.tcp.by_key.get(&(c.key.player, c.key.public)).map_or(0, |f| f.next_read);
                let since = c.closing.filter(|c| (c.1, c.2) == (left, read)).map_or(now, |c| c.0);
                c.closing = Some((since, left, read));
                // The player has all the server sent, and it takes no more.
                let over = s.state() == TcpState::FinWait2 && c.to_local.as_ref().is_some_and(|t| t.is_closed());
                if over || now.saturating_sub(since) > CLOSING_MAX_MS {
                    // Removed at the next poll, once the reset is out.
                    s.abort();
                }
            }
            let stuck = match c.state {
                ConnState::Connecting { since, .. } => now.saturating_sub(since) > CONNECTING_MAX_MS,
                ConnState::Open { since } => {
                    matches!(s.state(), TcpState::Listen | TcpState::SynReceived) && now.saturating_sub(since) > HANDSHAKE_MAX_MS
                }
            };
            if gone || stuck {
                dead.push(c.id);
            }
        }
        for id in dead {
            self.remove_conn(id);
        }
    }

    fn remove_conn(&mut self, id: u64) {
        let Some(c) = self.conns.remove(&id) else { return };
        if let Some(send) = self.tcp.remove(&(c.key.player, c.key.public)) {
            self.buffers.close(c.rx, &send);
        }
        self.half_open.remove(&(c.route.share(), id));
        self.conn_by_key.remove(&c.key);
        self.flows.remove(&c.key);
        count_down(&mut self.tcp_per_tunnel, c.route.share());
        count_down(&mut self.tcp_per_player, (c.route.share(), *c.key.player.ip()));
    }

    /// Idle UDP flows, and send buffers that are larger than needed. Runs
    /// once a second.
    pub fn expire(&mut self, now: Ms) {
        self.table.guard.expire(now);
        for c in self.conns.values() {
            let queued = self.tcp.sockets.get::<smoltcp::socket::tcp::Socket>(c.handle).send_queue();
            if let Some(Flow { send, .. }) = self.tcp.by_key.get_mut(&(c.key.player, c.key.public)) {
                send.shrink(queued, &mut self.buffers);
                c.read_size.store(buffers::chunk(send.allowed()), Ordering::Relaxed);
            }
        }
        let table = &self.table;
        let conns = &self.conn_by_key;
        self.flows.expire(now, |k, _| {
            if k.proto == PROTO_TCP {
                // TCP flows live as long as their connection.
                if conns.contains_key(k) {
                    Ms::MAX
                } else {
                    0
                }
            } else {
                table.route(*k.public.ip(), k.proto, k.public.port()).map_or(table.default_udp_idle_ms, |r| r.udp_idle_ms)
            }
        });
        let gone: Vec<FlowKey> = self.udp.keys().filter(|k| self.flows.get(k).is_none()).copied().collect();
        for k in gone {
            self.remove_udp(&k);
        }
        // Players who are on keep their 127.x address before any newcomer.
        self.loopback.touch_all(self.flows.iter().map(|(k, _)| *k.player.ip()));
    }

    /// The stack has more to send right now; let other tasks run, then call
    /// [`Relay::poll`] again.
    pub fn backlog(&self) -> bool {
        self.backlog
    }

    pub fn next_wakeup(&mut self, now: Ms) -> Option<Ms> {
        let d = self.tcp.delay_ms(now)?;
        let held = d == 0 && !self.unfinished && !self.backlog && self.conns.values().any(|c| matches!(c.state, ConnState::Connecting { .. }));
        Some(now + if held { HELD_SYNACK_POLL_MS } else { d })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LocalTarget, UdpProxyProtocol};
    use crate::datapath::packet::{build_tcp, build_udp, parse, TCP_RST};
    use crate::tunnels::Local;
    use overlobby_proto::control::{EndpointRecord, PoolAddress, TunnelList};

    const POOL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

    /// Layer 4 serving tunnel 1 (TCP and UDP port 30001) at `local`.
    fn relay(local: SocketAddrV4, opts: Options) -> (Relay, mpsc::Receiver<Event>) {
        let target = LocalTarget::parse(&local.to_string()).unwrap();
        let entry = Local { target: Some(target), addr: Some(*local.ip()), proxy: ProxyProtocol::Off, proxy_udp: UdpProxyProtocol::Off, udp_idle_ms: None, pin: None, extras: Default::default() };
        let mut t = Table::new(HashMap::from([(1, entry)]), 120_000);
        t.list = TunnelList {
            config_version: 1,
            endpoints: vec![EndpointRecord::new(1, 1, PROTO_TCP, 30001, 1), EndpointRecord::new(1, 1, PROTO_UDP, 30001, 1)],
            pools: vec![PoolAddress { pool_id: 1, addr: POOL }],
            ..TunnelList::default()
        };
        t.guard.off = true;
        let (tx, rx) = mpsc::channel(64);
        (Relay::new(t, opts, 1, 0, tx), rx)
    }

    fn opts() -> Options {
        Options { per_player_loopback: true, max_udp_per_tunnel: 8, max_udp_per_player: 3, max_tcp_per_tunnel: 8, max_tcp_per_player: 3, max_tcp_memory: 8 << 20, outside: None, web: None }
    }

    fn player(ip: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, ip), port)
    }

    fn syn(from: SocketAddrV4) -> Vec<u8> {
        build_tcp(from, SocketAddrV4::new(POOL, 30001), 100, 0, TCP_SYN, Some(1400))
    }

    /// The agent loop always runs the stack after input, before a connect
    /// result can come in.
    async fn connected(l: &mut Relay, rx: &mut mpsc::Receiver<Event>, now: Ms) {
        l.poll(now);
        let Some(Event::TcpConnected { id, result }) = rx.recv().await else { panic!("no connect result") };
        l.tcp_connected(now, id, result);
        l.poll(now);
    }

    #[tokio::test]
    async fn every_datagram_says_who_the_player_is() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        l.table.locals.get_mut(&1).unwrap().proxy_udp = UdpProxyProtocol::V2;
        let public = SocketAddrV4::new(POOL, 30001);
        let mut buf = [0u8; 2048];
        let mut from = None;
        // The largest datagram a link carries still fits, twice.
        let big = vec![7u8; 1416];
        for body in [&b"one"[..], b"", &big, &big] {
            l.inbound(0, 1, &build_udp(player(1, 5000), public, body, 1).unwrap()).unwrap();
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            assert_eq!(buf[..28], proxy::datagram(player(1, 5000), public));
            assert_eq!(&buf[28..n], body);
            from = Some(peer);
        }
        // Replies go back as the server sent them.
        server.send_to(b"hi", from.unwrap()).unwrap();
        let Some(Event::UdpReply { id, data }) = rx.recv().await else { panic!("no reply") };
        l.udp_reply(1, id, &data);
        let reply = parse(&l.out[0].1).unwrap();
        assert_eq!((reply.dst_sock(), reply.udp_payload(&l.out[0].1)), (Some(player(1, 5000)), Some(&b"hi"[..])));
        assert!(!l.take_answered_new(), "the game's own port is no extra");
    }

    #[tokio::test]
    async fn an_extra_port_works_once_its_program_answers() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        let extra = EndpointRecord {
            flags: overlobby_proto::control::ENDPOINT_EXTRA,
            profile: overlobby_proto::control::FixedText::lossy("simple-voice-chat"),
            ..EndpointRecord::new(1, 1, PROTO_UDP, 30200, 1)
        };
        l.table.list.endpoints.push(extra);
        l.table.set_extra(1, "simple-voice-chat", addr.port());
        l.inbound(0, 1, &build_udp(player(1, 5000), SocketAddrV4::new(POOL, 30200), b"one", 1).unwrap()).unwrap();
        let (_, from) = server.recv_from(&mut [0; 64]).unwrap();
        assert!(l.answered().is_empty() && !l.take_answered_new(), "a packet alone shows nothing");
        server.send_to(b"hi", from).unwrap();
        let Some(Event::UdpReply { id, data }) = rx.recv().await else { panic!("no reply") };
        l.udp_reply(1, id, &data);
        let port = ExtraPort { tunnel_id: 1, proto: PROTO_UDP, public_port: 30200 };
        assert!(l.take_answered_new() && !l.take_answered_new());
        assert_eq!(l.answered().iter().copied().collect::<Vec<_>>(), [port]);
        l.table.list.endpoints.pop();
        assert!(l.answered().is_empty(), "taken away");
    }

    #[tokio::test]
    async fn a_banned_player_is_cut_off_and_kept_out() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        let hello = |ip| build_udp(player(ip, 5000), SocketAddrV4::new(POOL, 30001), b"hello", 1).unwrap();
        for ip in [1, 2] {
            l.inbound(0, 1, &syn(player(ip, 1000))).unwrap();
            connected(&mut l, &mut rx, 10).await;
            l.inbound(0, 1, &hello(ip)).unwrap();
        }
        assert_eq!(l.flow_count(), (2, 2));
        l.out.clear();
        let who = |t, ip: &str| (t, ip.parse().unwrap());
        l.set_access(Access { banned: HashSet::from([who(1, "203.0.113.1"), who(9, "203.0.113.2")]), ..Access::default() });
        l.poll(20);
        assert_eq!((l.flow_count(), l.players()), ((1, 1), 1), "only player 1 is off; tunnel 9 is another one");
        l.out.clear();
        assert_eq!(l.inbound(30, 1, &hello(1)), Err(Drop::NotAllowed));
        assert!(l.out.is_empty());
        assert_eq!(l.inbound(30, 1, &syn(player(1, 1001))), Err(Drop::NotAllowed));
        assert_eq!(parse(&l.out[0].1).unwrap().tcp_flags.unwrap() & TCP_RST, TCP_RST);
        // Only player 1 is let in: the other is cut off as by a ban.
        let only = |allowed, banned| Access { allow_only: HashSet::from([1]), allowed, banned };
        l.set_access(only(HashSet::from([who(1, "203.0.113.1")]), HashSet::new()));
        l.poll(35);
        assert_eq!(l.flow_count(), (0, 0));
        l.inbound(40, 1, &hello(1)).unwrap();
        l.inbound(40, 1, &syn(player(1, 1002))).unwrap();
        assert_eq!(l.inbound(40, 1, &hello(2)), Err(Drop::NotAllowed));
        // A ban wins, and an empty list lets nobody in.
        l.set_access(only(HashSet::from([who(1, "203.0.113.1")]), HashSet::from([who(1, "203.0.113.1")])));
        assert_eq!(l.inbound(50, 1, &hello(1)), Err(Drop::NotAllowed));
        l.set_access(only(HashSet::new(), HashSet::new()));
        assert_eq!(l.inbound(60, 1, &hello(1)), Err(Drop::NotAllowed));
    }

    #[tokio::test]
    async fn unfinished_handshakes_and_greedy_players_do_not_hold_the_tunnel() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        for port in 1000..1003 {
            l.inbound(0, 1, &syn(player(1, port))).unwrap();
        }
        assert_eq!(l.inbound(0, 1, &syn(player(1, 1003))), Err(Drop::TableFull), "cap per player");
        for port in 1000..1003 {
            l.inbound(0, 1, &syn(player(2, port))).unwrap();
        }
        for _ in 0..6 {
            connected(&mut l, &mut rx, 10).await;
        }
        assert_eq!(l.out.len(), 6, "a SYN-ACK each");
        // One player completes the handshake; the others never do.
        let synack = l.out.iter().map(|(_, p)| p).find(|p| parse(p).unwrap().dst_sock() == Some(player(1, 1000))).unwrap();
        let seq = u32::from_be_bytes(synack[24..28].try_into().unwrap());
        l.inbound(20, 1, &build_tcp(player(1, 1000), SocketAddrV4::new(POOL, 30001), 101, seq.wrapping_add(1), TCP_ACK, None)).unwrap();
        for now in (20..10_500).step_by(500) {
            l.poll(now);
        }
        assert_eq!(l.flow_count().1, 1);
        l.inbound(10_500, 1, &syn(player(1, 1004))).unwrap();
        l.inbound(10_500, 1, &syn(player(2, 1004))).unwrap();
        assert_eq!(l.tcp_per_player[&(1, Ipv4Addr::new(203, 0, 113, 1))], 2);
    }

    /// Player 1's connection, open, and the server's end of it.
    async fn open(ip: u8) -> (Relay, mpsc::Receiver<Event>, tokio::net::TcpStream, u32) {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        l.inbound(0, 1, &syn(player(ip, 1000))).unwrap();
        connected(&mut l, &mut rx, 10).await;
        let seq = u32::from_be_bytes(l.out[0].1[24..28].try_into().unwrap()).wrapping_add(1);
        l.inbound(20, 1, &build_tcp(player(ip, 1000), SocketAddrV4::new(POOL, 30001), 101, seq, TCP_ACK, None)).unwrap();
        l.poll(20);
        let (s, _) = server.accept().await.unwrap();
        (l, rx, s, seq)
    }

    async fn run_for(l: &mut Relay, from: Ms) {
        for i in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            l.poll(from + i);
        }
    }

    #[tokio::test]
    async fn a_player_who_never_closes_does_not_keep_the_slot() {
        let (mut l, _rx, server, seq) = open(1).await;
        drop(server);
        run_for(&mut l, 100).await;
        // The player acknowledges the server's FIN, and then says nothing.
        let ack = build_tcp(player(1, 1000), SocketAddrV4::new(POOL, 30001), 101, seq.wrapping_add(1), TCP_ACK, None);
        l.inbound(200, 1, &ack).unwrap();
        for now in (200..59_000).step_by(1_000) {
            l.poll(now);
        }
        assert_eq!(l.flow_count().1, 1);
        l.out.clear();
        for now in (59_000..63_000).step_by(1_000) {
            l.inbound(now, 1, &ack).ok();
            l.poll(now);
        }
        assert_eq!(l.flow_count().1, 0);
        assert!(l.out.iter().any(|(_, p)| parse(p).unwrap().tcp_flags.unwrap() & TCP_RST != 0));
    }

    #[tokio::test]
    async fn what_a_player_sends_last_reaches_a_server_that_closed_its_side() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut l, _rx, mut server, seq) = open(1).await;
        server.shutdown().await.unwrap();
        run_for(&mut l, 100).await;
        let public = SocketAddrV4::new(POOL, 30001);
        let ack = packet::build_ack(player(1, 1000), public, 101, seq.wrapping_add(1), 60_000);
        l.inbound(200, 1, &packet::extend_tcp(&ack, &[], &[7; 1000])).unwrap();
        l.inbound(200, 1, &build_tcp(player(1, 1000), public, 1101, seq.wrapping_add(1), TCP_ACK | packet::TCP_FIN, None)).unwrap();
        run_for(&mut l, 200).await;
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [7; 1000]);
        assert_eq!(l.flow_count().1, 0);
    }

    #[tokio::test]
    async fn one_player_cannot_take_every_udp_flow() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, _rx) = relay(addr, opts());
        let hi = |ip, port| build_udp(player(ip, port), SocketAddrV4::new(POOL, 30001), b"hi", 1).unwrap();
        for port in 1000..1003 {
            l.inbound(0, 1, &hi(1, port)).unwrap();
        }
        assert_eq!(l.inbound(0, 1, &hi(1, 1003)), Err(Drop::TableFull));
        l.inbound(0, 1, &hi(1, 1000)).unwrap();
        l.inbound(0, 1, &hi(2, 1003)).unwrap();
        l.drop_udp();
        assert_eq!((l.flow_count().0, l.players()), (0, 0));
    }

    #[tokio::test]
    async fn a_bedrock_server_on_another_kind_of_tunnel_is_refused() {
        use crate::guard::Verdict;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        l.table.guard.off = false;
        assert_eq!(l.inbound(0, 5, &syn(player(1, 1000))), Err(Drop::Waiting));
        let asked = l.table.guard.take_wanted();
        assert_eq!(asked[0].addr, addr);
        let (_, held) = l.table.guard.answered(1, asked[0], Verdict::Other);
        for (pop, pkt) in held {
            l.inbound(1, pop, &pkt).unwrap();
        }
        l.poll(1);
        connected(&mut l, &mut rx, 2).await;
        assert_eq!(l.flow_count().1, 1);
        // Another program took the port: those who are in are cut off.
        l.table.guard.answered(3, asked[0], Verdict::Bedrock);
        l.out.clear();
        l.cut(addr);
        l.poll(3);
        assert_eq!(l.flow_count().1, 0);
        l.out.clear();
        assert_eq!(l.inbound(4, 5, &syn(player(2, 1000))), Err(Drop::Refused));
        let (pop, p) = l.out.pop().unwrap();
        assert_eq!((pop, parse(&p).unwrap().tcp_flags), (5, Some(TCP_RST | TCP_ACK)));
    }

    /// A Bedrock server takes no UDP on 127.0.0.1, and tells each player the
    /// address they came from.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bedrock_play_goes_to_the_network_address_from_a_loopback_one() {
        let Some(lan) = crate::runtime::lan_address() else { return };
        let server = std::net::UdpSocket::bind((lan, 0)).unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let port = server.local_addr().unwrap().port();
        let (mut l, _rx) = relay(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), opts());
        l.table.list.endpoints[1].profile = overlobby_proto::control::FixedText::new("minecraft-bedrock").unwrap();
        let pkt = |n| build_udp(player(n, 5000), SocketAddrV4::new(POOL, 30001), b"hi", 1).unwrap();
        assert_eq!(l.inbound(0, 1, &pkt(1)), Err(Drop::NoLocalTarget), "no network address yet");
        l.set_lan(Some(lan));
        let mut from = Vec::new();
        for n in [1, 2] {
            l.inbound(0, 1, &pkt(n)).unwrap();
            from.push(server.recv_from(&mut [0; 16]).unwrap().1.ip());
        }
        assert!(from.iter().all(|a| a.is_loopback()) && from[0] != from[1], "{from:?}");
    }

    /// Finishes connects until no connection waits for one.
    async fn all_connected(l: &mut Relay, rx: &mut mpsc::Receiver<Event>, now: Ms) {
        l.poll(now);
        while l.conns.values().any(|c| matches!(c.state, ConnState::Connecting { .. })) {
            let Some(Event::TcpConnected { id, result }) = rx.recv().await else { panic!("no connect result") };
            l.tcp_connected(now, id, result);
        }
        l.poll(now);
    }

    fn synack_seq(l: &Relay, to: SocketAddrV4) -> Option<u32> {
        let p = l.out.iter().map(|(_, p)| p).find(|p| parse(p).unwrap().dst_sock() == Some(to) && parse(p).unwrap().tcp_flags == Some(TCP_SYN | TCP_ACK))?;
        Some(u32::from_be_bytes(p[24..28].try_into().unwrap()))
    }

    /// A player who resets the handshake, or whose SYN the stack drops,
    /// must not leave a socket that takes the next player's SYN: that
    /// player's connection would reach the game server under the first
    /// one's address.
    #[tokio::test]
    async fn a_connection_carries_only_its_own_player() {
        use tokio::io::AsyncReadExt;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        let public = SocketAddrV4::new(POOL, 30001);
        // 1 starts a handshake and resets it, with 2's SYN right behind.
        l.inbound(0, 1, &syn(player(1, 1000))).unwrap();
        l.poll(0);
        l.inbound(1, 1, &build_tcp(player(1, 1000), public, 101, 0, TCP_RST, None)).unwrap();
        l.inbound(1, 1, &syn(player(2, 1000))).unwrap();
        // 3's SYN is broken, and 4's follows.
        let mut bad = syn(player(3, 1000));
        bad[36] ^= 0xff;
        assert_eq!(l.inbound(1, 1, &bad), Err(Drop::Malformed));
        l.inbound(1, 1, &syn(player(4, 1000))).unwrap();
        all_connected(&mut l, &mut rx, 2).await;
        assert_eq!(l.flow_count().1, 2);
        assert_eq!((synack_seq(&l, player(1, 1000)), synack_seq(&l, player(3, 1000))), (None, None));
        for ip in [2, 4] {
            let seq = synack_seq(&l, player(ip, 1000)).expect("a SYN-ACK").wrapping_add(1);
            let ack = packet::build_ack(player(ip, 1000), public, 101, seq, 60_000);
            l.inbound(3, 1, &packet::extend_tcp(&ack, &[], &[ip; 10])).unwrap();
        }
        run_for(&mut l, 3).await;
        for _ in 0..2 {
            let (mut s, from) = server.accept().await.unwrap();
            let mut got = [0u8; 10];
            s.read_exact(&mut got).await.unwrap();
            let who = Ipv4Addr::new(203, 0, 113, got[0]);
            assert_eq!(got, [got[0]; 10]);
            assert_eq!(from.ip(), IpAddr::V4(l.loopback.lookup(who).unwrap()), "player {who} under their own address");
        }
    }

    /// Forged SYNs fill a tunnel with handshakes that never finish; the
    /// oldest of those make way, connected players never do.
    #[tokio::test]
    async fn unfinished_handshakes_make_way_for_new_players() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        let public = SocketAddrV4::new(POOL, 30001);
        l.inbound(0, 1, &syn(player(1, 1000))).unwrap();
        connected(&mut l, &mut rx, 0).await;
        let seq = synack_seq(&l, player(1, 1000)).unwrap().wrapping_add(1);
        l.inbound(1, 1, &build_tcp(player(1, 1000), public, 101, seq, TCP_ACK, None)).unwrap();
        l.poll(1);
        for ip in 10..19 {
            l.inbound(2, 1, &syn(player(ip, 1000))).unwrap();
        }
        l.poll(2);
        assert_eq!((l.flow_count().1, l.counters.half_open_evicted), (8, 2));
        let on = |l: &Relay, ip| l.conn_by_key.contains_key(&FlowKey { proto: PROTO_TCP, player: player(ip, 1000), public });
        assert!(on(&l, 1) && !on(&l, 10) && !on(&l, 11) && on(&l, 12) && on(&l, 18));
        assert_eq!(l.half_open.len(), 7);
        // The per-player cap still refuses, without taking anyone's place.
        for port in 1001..1003 {
            l.inbound(3, 1, &syn(player(18, port))).unwrap();
        }
        assert_eq!(l.inbound(3, 1, &syn(player(18, 1003))), Err(Drop::TableFull));

        // The same when buffer memory runs out first.
        let (mut l, _rx) = relay(addr, Options { max_tcp_memory: 1 << 20, ..opts() });
        for ip in 10..20 {
            l.inbound(0, 1, &syn(player(ip, 1000))).unwrap();
        }
        assert!(l.counters.half_open_evicted > 0 && l.tcp_memory().0 <= l.tcp_memory().1);
        l.poll(0);
        assert_eq!(l.half_open.len(), l.flow_count().1);
    }

    /// Flows from forged addresses fill a tunnel's UDP table; the oldest the
    /// game server never answered make way, answered ones never do.
    #[tokio::test]
    async fn unanswered_udp_flows_make_way_for_new_players() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, mut rx) = relay(addr, opts());
        let public = SocketAddrV4::new(POOL, 30001);
        let hi = |ip, port| build_udp(player(ip, port), public, b"hi", 1).unwrap();
        l.inbound(0, 1, &hi(1, 1000)).unwrap();
        let (_, from) = server.recv_from(&mut [0; 16]).unwrap();
        server.send_to(b"yo", from).unwrap();
        let Some(Event::UdpReply { id, data }) = rx.recv().await else { panic!("no reply") };
        l.udp_reply(1, id, &data);
        for ip in 10..19 {
            l.inbound(2, 1, &hi(ip, 1000)).unwrap();
        }
        assert_eq!((l.flow_count().0, l.counters.udp_evicted), (8, 2));
        let on = |l: &Relay, ip| l.udp.contains_key(&FlowKey { proto: PROTO_UDP, player: player(ip, 1000), public });
        assert!(on(&l, 1) && !on(&l, 10) && !on(&l, 11) && on(&l, 12) && on(&l, 18));
        assert_eq!((l.udp_per_tunnel[&1], l.flows().count_for(1)), (8, 8));
        // Player 1 kept their 127.x address, and it is the one saved.
        assert!(l.loopback.save().starts_with("203.0.113.1 "));
        // Datagrams that could not come from a player are refused.
        let lo = build_udp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5000), public, b"hi", 1).unwrap();
        assert_eq!(l.inbound(3, 1, &lo), Err(Drop::Malformed));
        l.drop_udp();
        assert!(l.udp_per_tunnel.is_empty() && l.udp_per_player.is_empty());
    }

    /// A segment for no connection is reset without the stack.
    #[tokio::test]
    async fn a_stray_segment_is_reset() {
        let (mut l, _rx) = relay("127.0.0.1:1".parse().unwrap(), opts());
        let stray = build_tcp(player(1, 1000), SocketAddrV4::new(POOL, 30001), 5, 9, TCP_ACK, None);
        l.inbound(0, 3, &stray).unwrap();
        let (pop, p) = l.out.pop().unwrap();
        assert_eq!((pop, parse(&p).unwrap().tcp_flags), (3, Some(TCP_RST)));
        assert!(l.tcp.dev.rx.is_empty());
    }

    #[test]
    fn public_addresses() {
        for (a, public) in [("127.64.0.9", false), ("192.168.1.5", false), ("100.64.0.1", false), ("100.128.0.1", true), ("203.0.113.7", true)] {
            assert_eq!(is_public(a.parse().unwrap()), public, "{a}");
        }
    }

    /// While the local connect is pending the stack wants to run at once,
    /// for ever; the event loop must not spin on that.
    #[tokio::test]
    async fn a_pending_local_connect_does_not_spin() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = server.local_addr().unwrap() else { panic!() };
        let (mut l, _rx) = relay(addr, opts());
        l.inbound(0, 1, &syn(player(1, 1000))).unwrap();
        l.poll(0);
        assert_eq!(l.tcp.delay_ms(0), Some(0), "what this guards against");
        assert_eq!(l.next_wakeup(0), Some(HELD_SYNACK_POLL_MS));
    }

    #[tokio::test]
    async fn a_refused_local_connect_still_resets_the_player() {
        let (mut l, _rx) = relay("127.0.0.1:1".parse().unwrap(), opts());
        l.inbound(0, 1, &syn(player(1, 1000))).unwrap();
        l.poll(0);
        l.tcp_connected(1, 1, Err(std::io::ErrorKind::ConnectionRefused.into()));
        l.poll(1);
        assert!(l.out.iter().any(|(_, p)| parse(p).unwrap().tcp_flags.unwrap() & TCP_RST != 0));
        assert_eq!(l.flow_count().1, 0);
    }

    #[tokio::test]
    async fn udp_replies_that_do_not_fit_are_counted_and_retargeting_reconnects() {
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new = UdpSocket::bind(("127.0.0.2", old.local_addr().unwrap().port())).await.unwrap();
        let std::net::SocketAddr::V4(addr) = old.local_addr().unwrap() else { panic!() };
        let (mut l, _rx) = relay(addr, opts());
        let pkt = build_udp(player(1, 1000), SocketAddrV4::new(POOL, 30001), b"hi", 1).unwrap();
        l.inbound(0, 1, &pkt).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(old.recv(&mut buf).await.unwrap(), 2);
        let id = *l.udp_by_id.keys().next().unwrap();
        // A reply fits when it fits the links' inner MTU (1444 on a
        // 1500-byte path: 1416 bytes of UDP payload).
        l.set_inner_mtu(1444);
        l.udp_reply(1, id, &[0; 1416]);
        l.udp_reply(1, id, &[0; 1417]);
        assert_eq!((l.out.len(), l.counters.drops["too_big"]), (1, 1));
        l.set_inner_mtu(1280);
        l.udp_reply(1, id, &[0; 1253]);
        assert_eq!((l.out.len(), l.counters.drops["too_big"]), (1, 2));

        l.table.locals.get_mut(&1).unwrap().addr = Some(Ipv4Addr::new(127, 0, 0, 2));
        l.retarget(1);
        l.inbound(2, 1, &pkt).unwrap();
        assert_eq!(new.recv(&mut buf).await.unwrap(), 2);
        assert_eq!(l.flow_count().0, 1);
    }
}
