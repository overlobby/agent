//! The event loop of boost routing: adapter, routes, measuring, and which
//! way each connection takes.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use overlobby_proto::control::{self, ControlMessage, Ping};
use overlobby_proto::poplist::{PopListVerifyingKey, PopState};
use overlobby_proto::rand::{OsRandom, SecureRandom};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};

use super::live::Live;
use super::lookup::{Lookup, Net, Trip, Way};
use super::{front, go_around, outside, wanted, Place, State, Status, ADDRESS};
use crate::relay::{self, Relay};
use crate::config::ProxyProtocol;
use crate::datapath::flows::FlowKey;
use crate::datapath::packet::{self, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN};
use crate::measure::Round;
use crate::paths::Paths;
use crate::platform::boost::Adapter;
use crate::poplist::{self, Loaded};
use crate::time::{Clock, Ms};
use crate::tunnels::{Route, Table};

const MTU: u16 = 1500;
/// How often files and the network are looked at.
const TICK_MS: Ms = 2_000;
const MEASURE_EVERY_MS: Ms = 600_000;
/// A new connection wants distances no older than this, so that a PoP that
/// went away is soon no longer chosen.
const MEASURE_FOR_GAME_MS: Ms = 60_000;
/// After a round that nobody answered.
const MEASURE_AGAIN_MS: Ms = 30_000;
const ADAPTER_AGAIN_MS: Ms = 30_000;
/// A new connection waits this long for the answer, then goes to the address
/// the game chose.
const HOLD: Duration = Duration::from_millis(700);
const HOLD_PACKETS: usize = 64;
/// New connections to the same game use the last answer. When it is this old
/// they wait for another: the PoP may be gone.
const FRESH_MS: Ms = 60_000;
const WAYS_MAX: usize = 1024;
const PINGS_MAX: usize = 64;
const PING_WAIT_MS: Ms = 4_000;
const MAX_UDP: usize = 1024;
const MAX_TCP: usize = 512;
const PROTO_ICMP: u8 = 1;

pub struct Options {
    pub paths: Paths,
    /// Besides the list the agent keeps in its state.
    pub list_file: Option<PathBuf>,
    pub trusted: Vec<PopListVerifyingKey>,
    /// The adapter's name, as people see it.
    pub adapter: String,
    pub tcp_memory: usize,
    /// Tests: plain HTTP on this port of the PoP's agent address.
    pub plain_port: Option<u16>,
}

/// A public endpoint: transport, address and port.
type Endpoint = (u8, SocketAddrV4);

#[derive(Default)]
struct Entry {
    /// The last answer; `None`: nothing better than the game's own choice.
    way: Option<Way>,
    /// Known, or given up on for now.
    settled: bool,
    asked: Ms,
    asking: bool,
    used: Ms,
    held: Vec<Vec<u8>>,
}

struct Echo {
    reply: Vec<u8>,
    at: Ms,
}

struct Found {
    to: Endpoint,
    way: Option<Way>,
    /// What the player wanted when this was asked.
    wanted: Option<u16>,
    /// The answer is still coming.
    late: bool,
}

struct Engine {
    o: Options,
    clock: Clock,
    lookup: Arc<Lookup>,
    relay: Relay,
    front: SocketAddrV4,
    /// The interface that open UDP flows leave by.
    udp_outside: u32,
    adapter: Option<Adapter>,
    adapter_next: Ms,
    error: Option<String>,
    routes: BTreeSet<Ipv4Addr>,
    on: bool,
    list: Option<Loaded>,
    /// Modification times of the list's files when last read.
    seen: Vec<Option<SystemTime>>,
    ways: HashMap<Endpoint, Entry>,
    /// Where each open connection entered.
    entered: HashMap<FlowKey, (Ms, Trip)>,
    /// The latest of them.
    live: Option<Live>,
    /// What games got and sent, in bytes.
    bytes: (u64, u64),
    found: mpsc::Sender<Found>,
    pings: HashMap<u64, Echo>,
    round: Option<Round>,
    round_ids: Vec<(u16, SocketAddrV4)>,
    measure_next: Ms,
    measured: Ms,
    status: watch::Sender<Status>,
}

/// Runs until `stop` is done. Errors only if it cannot start at all.
pub async fn run(o: Options, stop: impl Future<Output = ()>) -> anyhow::Result<()> {
    let clock = Clock::new();
    let lookup = Arc::new(Lookup::new(o.plain_port));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.context("cannot listen on this computer")?;
    let std::net::SocketAddr::V4(front_addr) = listener.local_addr()? else { anyhow::bail!("not IPv4") };
    let front_task = tokio::spawn(front::serve(listener, lookup.clone()));
    let pinger = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.context("cannot open a UDP socket")?;

    let mut seed = [0u8; 8];
    OsRandom.fill(&mut seed).map_err(|_| anyhow::anyhow!("no random numbers"))?;
    let (events_tx, mut events) = mpsc::channel(1024);
    let (found_tx, mut found) = mpsc::channel(WAYS_MAX);
    let opts = relay::Options {
        per_player_loopback: false,
        max_udp_per_tunnel: MAX_UDP,
        max_udp_per_player: MAX_UDP,
        max_tcp_per_tunnel: MAX_TCP,
        max_tcp_memory: o.tcp_memory,
        // All of them are this computer.
        max_tcp_per_player: MAX_TCP,
        outside: Some(lookup.outside.clone()),
        web: None,
    };
    let table = Table::new(HashMap::new(), 120_000);
    let mut relay = Relay::new(table, opts, u64::from_le_bytes(seed), 0, events_tx);
    relay.set_inner_mtu(MTU);
    let notify = relay.notify.clone();
    // Writing waits for the disk, and games must not.
    let (status, mut reports) = watch::channel(Status::default());
    let paths = o.paths.clone();
    let writer = tokio::spawn(async move {
        loop {
            let (s, paths) = (reports.borrow_and_update().clone(), paths.clone());
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.write(&paths)).await {
                tracing::warn!("cannot write the status: {e}");
            }
            if reports.changed().await.is_err() {
                break;
            }
        }
    });
    let files = 1 + usize::from(o.list_file.is_some());
    let mut e = Engine {
        o,
        clock,
        lookup,
        relay,
        front: front_addr,
        udp_outside: 0,
        adapter: None,
        adapter_next: 0,
        error: None,
        routes: BTreeSet::new(),
        on: false,
        list: None,
        seen: vec![None; files],
        ways: HashMap::new(),
        entered: HashMap::new(),
        live: None,
        bytes: (0, 0),
        found: found_tx,
        pings: HashMap::new(),
        round: None,
        round_ids: Vec::new(),
        measure_next: 0,
        measured: 0,
        status,
    };

    let mut packets: Option<mpsc::Receiver<Vec<u8>>> = None;
    let (mut tick_next, mut expire_next) = (0, 1_000);
    let mut buf = [0u8; 256];
    tokio::pin!(stop);
    loop {
        let now = e.clock.now();
        if now >= tick_next {
            e.tick(now, &mut packets, &pinger).await;
            tick_next = e.clock.now() + TICK_MS;
        }
        let now = e.clock.now();
        e.measure(now, &pinger);
        if now >= expire_next {
            e.relay.expire(now);
            e.pings.retain(|_, p| now.saturating_sub(p.at) < PING_WAIT_MS);
            expire_next = now + 1_000;
        }
        let wake = [Some(tick_next), Some(expire_next), e.relay.next_wakeup(now), e.round.as_ref().and_then(Round::next_wakeup)];
        let wake = wake.into_iter().flatten().min().unwrap_or(tick_next).max(now);
        tokio::select! {
            _ = &mut stop => break,
            p = async { match &mut packets { Some(r) => r.recv().await, None => std::future::pending().await } } => match p {
                Some(p) => {
                    let now = e.clock.now();
                    e.packet(now, p, &pinger);
                    for _ in 0..256 {
                        match packets.as_mut().and_then(|r| r.try_recv().ok()) {
                            Some(p) => e.packet(now, p, &pinger),
                            None => break,
                        }
                    }
                }
                None => {
                    packets = None;
                    e.adapter_lost("Windows or another program removed the network adapter");
                }
            },
            Some(ev) = events.recv() => e.event(ev),
            Some(f) = found.recv() => e.found(f),
            r = pinger.recv_from(&mut buf) => match r {
                Ok((n, _)) => e.pong(&buf[..n]),
                // Windows reports a PoP's "port unreachable" here.
                Err(_) => tokio::task::yield_now().await,
            },
            () = notify.notified() => {}
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(e.clock.at(wake))) => {}
        }
        e.relay.poll(e.clock.now());
        e.send_out();
        if e.relay.backlog() {
            tokio::task::yield_now().await;
        }
    }
    front_task.abort();
    // The adapter and its routes go first: games then connect as without us.
    e.adapter = None;
    e.status.send_replace(Status::default());
    drop(e);
    let _ = writer.await;
    Ok(())
}

impl Engine {
    async fn tick(&mut self, now: Ms, packets: &mut Option<mpsc::Receiver<Vec<u8>>>, pinger: &UdpSocket) {
        let super::Setting { on, location } = wanted(&self.o.paths);
        if on != self.on {
            tracing::info!("boost routing is {}", if on { "on" } else { "off" });
            self.on = on;
            self.adapter_next = 0;
        }
        if location != self.lookup.wanted() {
            tracing::info!(pop = location, "the location to enter at was changed");
            self.lookup.want(location);
            // For new connections; the open ones stay where they are.
            self.ways.retain(|_, w| w.asking);
        }
        self.read_list();
        self.look_outside();

        let want: BTreeSet<Ipv4Addr> =
            if self.on { self.lookup.net().player_addresses().into_iter().collect() } else { BTreeSet::new() };
        if !want.is_empty() && self.adapter.is_none() && now >= self.adapter_next {
            let (tx, rx) = mpsc::channel(4096);
            let name = self.o.adapter.clone();
            // Windows installs the driver the first time, which takes a while.
            let r = tokio::task::spawn_blocking(move || Adapter::open(&name, ADDRESS, MTU, tx)).await;
            match r.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
                Ok(a) => {
                    self.adapter = Some(a);
                    self.error = None;
                    *packets = Some(rx);
                }
                Err(e) => self.adapter_lost(&format!("cannot make the network adapter: {e}")),
            }
        }
        self.set_routes(&want);
        if want.is_empty() && self.routes.is_empty() && self.adapter.take().is_some() {
            *packets = None;
        }
        let flows = self.relay.flows();
        self.entered.retain(|k, _| flows.get(k).is_some());
        self.follow(pinger);
        self.report();
    }

    fn adapter_lost(&mut self, why: &str) {
        if self.error.as_deref() != Some(why) {
            tracing::error!("{why}; trying again every {} s", ADAPTER_AGAIN_MS / 1000);
        }
        self.error = Some(why.to_string());
        self.adapter = None;
        self.routes.clear();
        self.adapter_next = self.clock.now() + ADAPTER_AGAIN_MS;
    }

    /// Adds and removes routes. An address with open connections keeps its
    /// route until they end, so switching off never cuts a game.
    fn set_routes(&mut self, want: &BTreeSet<Ipv4Addr>) {
        let Some(a) = &mut self.adapter else { return };
        let busy: BTreeSet<Ipv4Addr> = self.relay.flows().iter().map(|(k, _)| *k.public.ip()).collect();
        let gone: Vec<Ipv4Addr> = self.routes.iter().copied().filter(|r| !want.contains(r) && !busy.contains(r)).collect();
        for r in gone {
            if let Err(e) = a.remove_route(r) {
                tracing::debug!("cannot remove the route to {r}: {e}");
            }
            self.routes.remove(&r);
        }
        for r in want {
            if self.routes.contains(r) {
                continue;
            }
            match a.add_route(*r) {
                Ok(()) => {
                    self.routes.insert(*r);
                }
                Err(e) => tracing::warn!("cannot route {r}: {e}"),
            }
        }
    }

    /// Takes over a newer list. It is signed, so it does not matter that the
    /// agent's account can write the file.
    fn read_list(&mut self) {
        let mut files = vec![self.o.paths.pops()];
        files.extend(self.o.list_file.clone());
        for (i, f) in files.iter().enumerate() {
            // The agent's account could make the first one a link.
            let meta = if i == 0 { std::fs::symlink_metadata(f) } else { std::fs::metadata(f) };
            let at = meta.and_then(|m| m.modified()).ok();
            if at == self.seen[i] {
                continue;
            }
            self.seen[i] = at;
            if at.is_none() {
                continue;
            }
            let new = if i == 0 {
                poplist::load_cache(&self.o.paths, &self.o.trusted).map(|(l, _)| l)
            } else {
                poplist::read_file(f)
                    .and_then(|b| poplist::parse(&b, &f.display().to_string(), &self.o.trusted, false))
                    .inspect_err(|e| tracing::warn!("{e:#}"))
                    .ok()
            };
            let Some(new) = new.filter(|n| self.list.as_ref().is_none_or(|l| n.list.serial > l.list.serial)) else { continue };
            tracing::info!(serial = new.list.serial, "{} locations in the list", new.list.pops.len());
            let was = self.lookup.net();
            self.set_net(Net { list: Some(new.list.clone()), rtt: was.rtt.clone(), ping: was.ping.clone() });
            self.list = Some(new);
            self.measure_next = 0;
        }
    }

    fn set_net(&self, n: Net) {
        *self.lookup.net.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(n);
    }

    /// Finds the interface that leads out.
    fn look_outside(&mut self) {
        let net = self.lookup.net();
        let Some(to) = net.pops().find_map(|p| p.agent_addrs_v4.first().copied()) else { return };
        let now = outside(to).unwrap_or(0);
        let was = self.lookup.outside.swap(now, Ordering::Relaxed);
        if now != was {
            tracing::info!(interface = now, "the network changed");
            // Another network has other distances.
            self.ways.retain(|_, w| w.asking);
            self.measure_next = 0;
        }
        // A UDP socket stays on the interface it was opened for. Back on the
        // same one after an outage, its flows just go on.
        if now != 0 && now != self.udp_outside {
            self.udp_outside = now;
            self.relay.drop_udp();
        }
    }

    fn measure(&mut self, now: Ms, socket: &UdpSocket) {
        if self.round.is_none() && self.on && now >= self.measure_next {
            let Some(l) = &self.list else { return };
            self.round_ids = l.candidates().iter().filter_map(|c| Some((c.target.id?, c.target.addr))).collect();
            let ids: Vec<Option<u16>> = self.round_ids.iter().map(|(id, _)| Some(*id)).collect();
            self.measure_next = now + MEASURE_EVERY_MS;
            self.measured = now;
            if ids.is_empty() {
                return;
            }
            self.round = Some(Round::new(now, &ids));
        }
        let Some(r) = &mut self.round else { return };
        for (c, data) in r.poll(now, &mut OsRandom) {
            if let Some((_, to)) = self.round_ids.get(c) {
                go_around(socket, *to.ip());
                let _ = socket.try_send_to(&data, (*to).into());
            }
        }
        if !r.done(now) {
            return;
        }
        let scores = r.scores();
        let answered = || scores.iter().zip(&self.round_ids).filter_map(|(s, (id, _))| Some((*id, s.filter(|s| !s.draining)?)));
        let rtt: HashMap<u16, f64> = answered().map(|(id, s)| (id, f64::from(s.value()))).collect();
        let ping = answered().map(|(id, s)| (id, s.rtt_ms)).collect();
        self.round = None;
        tracing::debug!("round trips: {rtt:?}");
        if rtt.is_empty() {
            self.measure_next = now + MEASURE_AGAIN_MS;
        }
        let was = self.lookup.net();
        let same = was.rtt.len() == rtt.len() && was.rtt.keys().all(|id| rtt.contains_key(id));
        self.set_net(Net { list: was.list.clone(), rtt, ping });
        if !same {
            // A PoP came or went: no way chosen before counts.
            self.ways.retain(|_, w| w.asking);
        }
    }

    /// A packet that a program on this computer sent to one of our addresses.
    fn packet(&mut self, now: Ms, pkt: Vec<u8>, pinger: &UdpSocket) {
        if pkt.get(9) == Some(&PROTO_ICMP) {
            self.ping(now, &pkt, pinger);
            return;
        }
        let Ok(key) = self.relay.key_of(&pkt) else { return };
        // Windows also sends its own broadcasts into an adapter.
        if !self.routes.contains(key.public.ip()) {
            return;
        }
        // An open connection stays where it is, and the PoP itself is asked
        // for, not a game.
        if self.lookup.is_pop_itself(key.proto, key.public) || self.relay.flows().get(&key).is_some() || !self.on {
            self.forward(now, &pkt, key, None);
            return;
        }
        if key.proto == PROTO_TCP && !packet::parse(&pkt).is_ok_and(|p| p.tcp_flags.is_some_and(|f| f & TCP_SYN != 0 && f & TCP_ACK == 0)) {
            // Of a connection we no longer have: the stack resets it.
            self.forward(now, &pkt, key, None);
            return;
        }
        let to = (key.proto, key.public);
        if !self.ways.contains_key(&to) && self.ways.len() >= WAYS_MAX {
            let oldest = self.ways.iter().filter(|(_, w)| !w.asking).min_by_key(|(_, w)| w.used).map(|(k, _)| *k);
            match oldest {
                Some(k) => drop(self.ways.remove(&k)),
                None => return self.forward(now, &pkt, key, None),
            }
        }
        let w = self.ways.entry(to).or_default();
        w.used = now;
        let ask = !w.asking && (!w.settled || now.saturating_sub(w.asked) > FRESH_MS);
        if ask {
            w.asking = true;
            w.asked = now;
            w.settled = false;
        }
        if w.settled {
            let way = w.way;
            self.forward(now, &pkt, key, way);
            self.measure_next = self.measure_next.min(self.measured + MEASURE_FOR_GAME_MS);
        } else if w.held.len() < HOLD_PACKETS {
            w.held.push(pkt);
        }
        if ask {
            let (lookup, found) = (self.lookup.clone(), self.found.clone());
            tokio::spawn(async move {
                let wanted = lookup.wanted();
                let ask = lookup.by_port(to.1, to.0 == PROTO_UDP);
                tokio::pin!(ask);
                let way = match tokio::time::timeout(HOLD, &mut ask).await {
                    Ok(w) => w,
                    Err(_) => {
                        let _ = found.send(Found { to, way: None, wanted, late: true }).await;
                        ask.await
                    }
                };
                let _ = found.send(Found { to, way, wanted, late: false }).await;
            });
        }
    }

    fn found(&mut self, f: Found) {
        let now = self.clock.now();
        let Some(w) = self.ways.get_mut(&f.to) else { return };
        if !f.late {
            w.way = f.way;
            w.asking = false;
        }
        // An answer to what the player no longer wants is not used again.
        w.settled = f.wanted == self.lookup.wanted();
        let way = w.way;
        for p in std::mem::take(&mut w.held) {
            if let Ok(key) = self.relay.key_of(&p) {
                self.forward(now, &p, key, way);
            }
        }
    }

    fn forward(&mut self, now: Ms, pkt: &[u8], key: FlowKey, way: Option<Way>) {
        let (local, proxy) = match way {
            Some(Way::To { addr, .. }) => (SocketAddrV4::new(addr, key.public.port()), ProxyProtocol::Off),
            Some(Way::ByHostname) if key.proto == PROTO_TCP => (self.front, ProxyProtocol::V2),
            _ => (key.public, ProxyProtocol::Off),
        };
        let is_new = self.relay.flows().get(&key).is_none();
        let route = Route {
            tunnel_id: 0,
            public: key.public,
            local,
            proxy,
            udp_idle_ms: 0,
            guarded: false,
            bedrock_play: false,
            web: false,
        };
        self.bytes.1 += pkt.len() as u64;
        if self.relay.inbound_to(now, 0, pkt, key, route).is_err() || !is_new || self.relay.flows().get(&key).is_none() {
            return;
        }
        if let Some(Way::To { addr, trip }) = way {
            tracing::info!(pop = trip.choice.pop, saved_ms = trip.choice.saved_ms, "a connection to {} enters at {addr}", key.public);
            self.lookup.tell(trip.choice.pop);
            self.entered.insert(key, (now, trip));
        }
    }

    fn event(&mut self, ev: relay::Event) {
        let now = self.clock.now();
        match ev {
            relay::Event::UdpReply { id, data } => self.relay.udp_reply(now, id, &data),
            relay::Event::TcpConnected { id, result } => self.relay.tcp_connected(now, id, result),
        }
    }

    fn send_out(&mut self) {
        for (_, p) in self.relay.out.drain(..) {
            self.bytes.0 += p.len() as u64;
            if let Some(a) = &self.adapter {
                a.send(&p);
            }
        }
    }

    /// Games and people ping a server to see how far it is. The answer takes
    /// as long as the PoP's own does.
    fn ping(&mut self, now: Ms, pkt: &[u8], pinger: &UdpSocket) {
        let Some(reply) = echo_reply(pkt) else { return };
        let to = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let Some(id) = self.lookup.net().owner(to).map(|(p, _)| p.id) else { return };
        if self.pings.len() >= PINGS_MAX {
            return;
        }
        if let Some(nonce) = self.ping_pop(id, pinger) {
            self.pings.insert(nonce, Echo { reply, at: now });
        }
    }

    /// Asks a PoP for an answer, which will have the returned number.
    fn ping_pop(&self, id: u16, pinger: &UdpSocket) -> Option<u64> {
        let pop = self.list.as_ref()?.candidates().into_iter().find(|c| c.target.id == Some(id))?;
        let (mut nonce, mut buf) = ([0u8; 8], [0u8; 64]);
        OsRandom.fill(&mut nonce).ok()?;
        let nonce = u64::from_le_bytes(nonce);
        let n = control::encode_unauthenticated(&ControlMessage::Ping(Ping::new(nonce)), &mut buf).ok()?;
        go_around(pinger, *pop.target.addr.ip());
        let _ = pinger.try_send_to(&buf[..n], pop.target.addr.into());
        Some(nonce)
    }

    /// Keeps the numbers of the latest open connection, and pings the PoP it
    /// entered at.
    fn follow(&mut self, pinger: &UdpSocket) {
        let by_name = self.lookup.by_hostname();
        let latest = self.entered.values().copied().chain(by_name.map(|t| (0, t))).max_by_key(|(at, _)| *at);
        let Some((_, trip)) = latest.filter(|_| self.on && self.adapter.is_some()) else {
            self.live = None;
            return;
        };
        let (now, bytes) = (self.clock.now(), self.bytes);
        let nonce = self.ping_pop(trip.choice.pop, pinger);
        // A game may open several connections that all go the same way.
        if self.live.as_ref().is_none_or(|l| (l.trip.choice.pop, l.trip.from, l.trip.onward.home) != (trip.choice.pop, trip.from, trip.onward.home)) {
            self.live = Some(Live::new(now, trip, bytes));
        }
        if let Some(l) = &mut self.live {
            l.trip = trip;
            l.step(now, bytes);
            if let Some(n) = nonce {
                l.sent(now, n);
            }
        }
    }

    fn pong(&mut self, data: &[u8]) {
        let now = self.clock.now();
        if self.round.as_mut().is_some_and(|r| r.on_datagram(now, data)) {
            return;
        }
        let Ok(ControlMessage::Pong(p)) = control::decode_packet(data).map(|p| p.message) else { return };
        if self.live.as_mut().is_some_and(|l| l.answered(now, p.nonce)) {
            return;
        }
        if let (Some(e), Some(a)) = (self.pings.remove(&p.nonce), &self.adapter) {
            a.send(&e.reply);
        }
    }

    fn report(&mut self) {
        let state = match (&self.adapter, &self.error) {
            _ if !self.on => State::Off,
            (Some(_), _) => State::On,
            (None, Some(_)) => State::Failed,
            (None, None) => State::Waiting,
        };
        let mut s = Status { state, error: self.error.clone().filter(|_| state == State::Failed), ..Status::default() };
        let net = self.lookup.net();
        let name = |id: u16| net.pops().find(|p| p.id == id).map(|p| p.name.clone());
        if state == State::On {
            let active = net.pops().filter(|p| p.state == PopState::Active);
            s.places = active.map(|p| Place { id: p.id, name: p.name.clone(), ping_ms: net.ping.get(&p.id).copied() }).collect();
            if let Some(Live { trip, history, .. }) = &self.live {
                s.location = name(trip.choice.pop);
                s.saved_ms = trip.choice.saved_ms.map(|ms| ms.round() as u32);
                s.way = Some(super::Way {
                    usual: name(trip.from),
                    home: trip.onward.home.and_then(name),
                    between_ms: trip.onward.between_ms,
                    host_ms: trip.onward.host_ms,
                    history: history.clone(),
                });
            }
        }
        self.status.send_if_modified(|was| {
            let new = *was != s;
            *was = s;
            new
        });
    }
}

/// The answer to a ping, if this is one.
fn echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    let info = packet::parse(pkt).ok()?;
    let icmp = pkt.get(info.ihl..info.total_len)?;
    if info.proto != PROTO_ICMP || info.is_fragment() || icmp.len() < 8 || icmp[..2] != [8, 0] {
        return None;
    }
    let mut r = pkt[..info.total_len].to_vec();
    // Swapping the addresses leaves the header's checksum as it was.
    r[12..16].copy_from_slice(&info.dst.octets());
    r[16..20].copy_from_slice(&info.src.octets());
    let body = &mut r[info.ihl..];
    body[0] = 0;
    body[2..4].fill(0);
    let sum = packet::fold(packet::sum16(body, 0));
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_are_answered() {
        let mut p = vec![0x45, 0, 0, 36, 0, 1, 0, 0, 64, 1, 0, 0, 10, 255, 79, 1, 198, 51, 100, 1];
        let sum = packet::fold(packet::sum16(&p, 0)).to_be_bytes();
        p[10..12].copy_from_slice(&sum);
        p.extend([8, 0, 0, 0, 0, 1, 0, 2]);
        p.extend(*b"abcdefgh");
        let r = echo_reply(&p).unwrap();
        assert_eq!((&r[12..16], &r[16..20]), (&[198, 51, 100, 1][..], &[10, 255, 79, 1][..]));
        assert_eq!((r[20], &r[24..]), (0, &p[24..]));
        // Both checksums add up.
        assert_eq!(packet::fold(packet::sum16(&r[..20], 0)), 0);
        assert_eq!(packet::fold(packet::sum16(&r[20..], 0)), 0);
        // An answer is not answered.
        assert_eq!(echo_reply(&r), None);
    }
}
