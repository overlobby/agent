//! Asking PoPs where the host behind an endpoint is, and choosing where to
//! enter. Shared by the engine and the front.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use overlobby_proto::control::{self, ControlMessage, Ping};
use overlobby_proto::poplist::{PopEntry, PopList, PopState};
use overlobby_proto::rand::{OsRandom, SecureRandom};
use overlobby_proto::EDGE_PORT;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::api::{Http, UreqHttp};
use crate::boost::go_around;
use crate::boost::pick::{self, Answer, Choice, Onward, Place};
use crate::datapath::packet::PROTO_UDP;

/// A PoP that takes longer than this to answer is of no use here.
const ASK_LIMIT: Duration = Duration::from_secs(3);
/// Before a connection, the game's own choice, the player's, and this many of
/// the nearest PoPs are asked if they are still there.
const CHECK_NEAREST: usize = 3;
/// How much later than usual an answer may be.
const CHECK_SPARE: Duration = Duration::from_millis(150);
/// A connection waits no longer; who is further away is not judged.
const CHECK_LIMIT: Duration = Duration::from_millis(400);
const CHECK_AGAIN: Duration = Duration::from_millis(50);
/// A PoP is told again that we use it after this long. Well under what it
/// allows.
const TELL_AGAIN: Duration = Duration::from_secs(30);
/// Most addresses routed into the adapter: far more than our PoPs have.
const MAX_ROUTES: usize = 256;

/// Whether an address may be routed into the adapter: one on the internet.
/// A signed list that says otherwise must not take this computer's own
/// network, or anything else that is not ours, through us.
fn routable(a: Ipv4Addr) -> bool {
    let [first, second, ..] = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_unspecified()
        // "This network", shared address space (carrier NAT), reserved.
        || first == 0
        || (first == 100 && second & 0xc0 == 64)
        || first >= 240)
}

/// What is known about our network now.
#[derive(Default)]
pub struct Net {
    pub list: Option<PopList>,
    /// Measured round trips in milliseconds, with lost answers on top, to
    /// choose by.
    pub rtt: HashMap<u16, f64>,
    /// The round trips alone, to show.
    pub ping: HashMap<u16, u32>,
}

impl Net {
    pub fn pops(&self) -> impl Iterator<Item = &PopEntry> {
        self.list.iter().flat_map(|l| &l.pops)
    }

    /// The PoP with this pool address, and the pool.
    pub fn owner(&self, addr: Ipv4Addr) -> Option<(&PopEntry, u32)> {
        self.pops().find_map(|p| Some((p, p.pool_addrs.iter().find(|a| a.addr == addr)?.pool_id)))
    }

    fn address(&self, pop: u16, pool: u32) -> Option<Ipv4Addr> {
        let p = self.pops().find(|p| p.id == pop)?;
        Some(p.pool_addrs.iter().find(|a| a.pool_id == pool)?.addr)
    }

    /// Addresses players connect to, and so the ones routed into the
    /// adapter: only addresses on the internet, and not too many.
    pub fn player_addresses(&self) -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = self
            .pops()
            .filter(|p| p.state != PopState::Retired)
            .flat_map(|p| p.pool_addrs.iter().map(|a| a.addr))
            .filter(|a| routable(*a))
            .collect();
        v.sort_unstable();
        v.dedup();
        if v.len() > MAX_ROUTES {
            tracing::warn!("the PoP list has {} player addresses; routing the first {MAX_ROUTES}", v.len());
            v.truncate(MAX_ROUTES);
        }
        v
    }
}

/// The way a connection takes, and the one the game would have taken.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Trip {
    pub choice: Choice,
    /// The PoP the game chose.
    pub from: u16,
    pub onward: Onward,
}

/// Where to connect instead of the address the game chose.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    To { addr: Ipv4Addr, trip: Trip },
    /// Ask again with the hostname the player sends.
    ByHostname,
}

pub struct Lookup {
    pub net: RwLock<Arc<Net>>,
    /// The interface relayed connections leave by; 0: none known.
    pub outside: Arc<AtomicU32>,
    /// The PoP the player wants to enter at.
    wanted: Mutex<Option<u16>>,
    /// Connections open through the front, and where the last one entered.
    by_hostname: Mutex<(usize, Option<Trip>)>,
    /// When each PoP was last told.
    told: Mutex<HashMap<u16, Instant>>,
    http: UreqHttp,
    /// Tests: plain HTTP on this port of the PoP's agent address.
    plain_port: Option<u16>,
}

impl Lookup {
    pub fn new(plain_port: Option<u16>) -> Self {
        Self { net: RwLock::default(), outside: Arc::default(), wanted: Mutex::default(), by_hostname: Mutex::default(), told: Mutex::default(), http: UreqHttp::new(ASK_LIMIT), plain_port }
    }

    pub fn net(&self) -> Arc<Net> {
        self.net.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn wanted(&self) -> Option<u16> {
        *self.wanted.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn want(&self, pop: Option<u16>) {
        *self.wanted.lock().unwrap_or_else(|p| p.into_inner()) = pop;
    }

    /// Notes a connection through the front until the result is dropped.
    pub fn entered(self: &Arc<Self>, t: Trip) -> Entered {
        let mut n = self.by_hostname.lock().unwrap_or_else(|p| p.into_inner());
        *n = (n.0 + 1, Some(t));
        Entered(self.clone())
    }

    /// Where the latest connection through the front entered, if any is open.
    pub fn by_hostname(&self) -> Option<Trip> {
        let n = self.by_hostname.lock().unwrap_or_else(|p| p.into_inner());
        n.1.filter(|_| n.0 > 0)
    }

    /// Whether a PoP's link port or public endpoint is there, which may have
    /// the address games use.
    pub fn is_pop_itself(&self, proto: u8, at: SocketAddrV4) -> bool {
        if proto == PROTO_UDP {
            return at.port() == EDGE_PORT;
        }
        self.net().owner(*at.ip()).is_some_and(|(p, _)| {
            let port = p.https_host.rsplit_once(':').map_or(Some(443), |(_, port)| port.parse().ok());
            self.plain_port.or(port) == Some(at.port())
        })
    }

    fn get(&self, p: &PopEntry, path: &str) -> Option<crate::api::Response> {
        let base = match self.plain_port {
            Some(port) => format!("http://{}:{port}", p.agent_addrs_v4.first()?),
            None if p.https_host.is_empty() => return None,
            None => format!("https://{}", p.https_host),
        };
        self.http.get(&format!("{base}{path}"), None).ok()
    }

    fn ask(&self, p: &PopEntry, path: &str) -> Option<Answer> {
        pick::parse(&self.get(p, path).filter(|r| r.status == 200)?.body)
    }

    /// Tells the PoP a connection enters at that it comes through us, which
    /// its traffic does not show. The connection does not wait for it.
    pub fn tell(self: &Arc<Self>, pop: u16) {
        let now = Instant::now();
        let mut told = self.told.lock().unwrap_or_else(|p| p.into_inner());
        if told.get(&pop).is_some_and(|at| now.duration_since(*at) < TELL_AGAIN) {
            return;
        }
        told.insert(pop, now);
        drop(told);
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            let net = me.net();
            if net.pops().find(|p| p.id == pop).and_then(|p| me.get(p, "/v1/boost")).is_none() {
                me.told.lock().unwrap_or_else(|p| p.into_inner()).remove(&pop);
            }
        });
    }

    /// PoPs that answered when last measured and do not now. Round trips can
    /// be minutes old, and a connection sent to a PoP that went down since is
    /// lost. Empty when nobody answers: then it is not the PoPs.
    async fn silent(&self, to: Ipv4Addr) -> HashSet<u16> {
        let net = self.net();
        let first = [net.owner(to).map(|(p, _)| p.id), self.wanted()];
        let mut near: Vec<(&PopEntry, Ipv4Addr, Duration)> = net
            .pops()
            .filter(|p| p.state != PopState::Retired)
            .filter_map(|p| {
                let wait = Duration::from_millis((*net.ping.get(&p.id)?).into()) + CHECK_SPARE;
                (wait <= CHECK_LIMIT).then_some((p, *p.agent_addrs_v4.first()?, wait))
            })
            .collect();
        near.sort_by_key(|(p, _, wait)| (!first.contains(&Some(p.id)), *wait));
        near.truncate(CHECK_NEAREST + first.iter().flatten().count());
        let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else { return HashSet::new() };
        let mut waiting = HashMap::new();
        let mut pings = Vec::new();
        for (p, addr, wait) in &near {
            let (mut nonce, mut buf) = ([0u8; 8], [0u8; 64]);
            if OsRandom.fill(&mut nonce).is_err() {
                return HashSet::new();
            }
            let nonce = u64::from_le_bytes(nonce);
            let Ok(n) = control::encode_unauthenticated(&ControlMessage::Ping(Ping::new(nonce)), &mut buf) else { continue };
            pings.push((SocketAddrV4::new(*addr, EDGE_PORT), buf, n));
            waiting.insert(nonce, (p.id, *wait));
        }
        let send = || {
            for (at, buf, n) in &pings {
                go_around(&socket, *at.ip());
                let _ = socket.try_send_to(&buf[..*n], (*at).into());
            }
        };
        // Twice, so that one lost packet is not a PoP lost.
        let started = Instant::now();
        let mut again = Some(started + CHECK_AGAIN);
        send();
        let mut answered = false;
        let mut buf = [0u8; 256];
        while let Some(last) = waiting.values().map(|(_, wait)| started + *wait).max() {
            match tokio::time::timeout_at(again.unwrap_or(last).min(last), socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => {
                    if let Ok(ControlMessage::Pong(p)) = control::decode_packet(&buf[..n]).map(|p| p.message) {
                        answered |= waiting.remove(&p.nonce).is_some();
                    }
                }
                // Windows reports an unreachable address on the next read.
                Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(5)).await,
                Err(_) => {}
            }
            if again.is_some_and(|at| Instant::now() >= at) {
                again = None;
                send();
            }
            if Instant::now() >= last {
                break;
            }
        }
        if answered { waiting.into_values().map(|(id, _)| id).collect() } else { HashSet::new() }
    }

    /// The way to take for a game that chose the pool address `to`. Blocks.
    /// `None`: nothing better is known.
    fn find(&self, to: Ipv4Addr, path: &str, silent: &HashSet<u16>) -> Option<Way> {
        let net = self.net();
        let rtt: HashMap<u16, f64> = net.rtt.iter().filter(|(id, _)| !silent.contains(id)).map(|(id, ms)| (*id, *ms)).collect();
        let (from, pool) = net.owner(to)?;
        let pops = || net.pops().filter(|p| p.state != PopState::Retired);
        // The nearest two answer soonest.
        let mut near: Vec<&PopEntry> = pops().filter(|p| rtt.contains_key(&p.id)).collect();
        near.sort_by(|a, b| rtt[&a.id].total_cmp(&rtt[&b.id]));
        let (asked, answer) = near.iter().take(2).find_map(|p| Some((p.id, self.ask(p, path)?)))?;
        let mut host = match answer {
            Answer::Shared => return Some(Way::ByHostname),
            Answer::Nobody => return None,
            Answer::Host(h) => h,
        };
        // The asked PoP may not have noticed yet. The host goes on with its
        // other link.
        if host.links.iter().any(|l| !silent.contains(&l.pop)) {
            host.links.retain(|l| !silent.contains(&l.pop));
        }
        let home = host.home()?.pop;
        let mut to_home: HashMap<u16, f64> = host.pop_rtt.get(&home).map(|ms| (asked, *ms)).into_iter().collect();
        if host.mesh {
            // Only the home PoP knows how far every other one is from it.
            let of_home = if asked == home {
                host.pop_rtt.clone()
            } else {
                match pops().find(|p| p.id == home && !silent.contains(&home)).and_then(|p| self.ask(p, path)) {
                    Some(Answer::Host(h)) => h.pop_rtt,
                    _ => HashMap::new(),
                }
            };
            to_home.extend(of_home);
        }
        let places: Vec<Place> = pops()
            .filter(|p| p.id == from.id || (p.state == PopState::Active && net.address(p.id, pool).is_some()))
            .map(|p| Place { pop: p.id, site: &p.site, rtt_ms: rtt.get(&p.id).copied() })
            .collect();
        let mut choice = pick::choose(&places, from.id, self.wanted(), &host, &to_home);
        if host.mesh && silent.contains(&choice.pop) {
            // Any PoP that is there beats one that is not.
            let there = places.iter().filter_map(|p| Some((p.pop, p.rtt_ms?))).min_by(|a, b| a.1.total_cmp(&b.1));
            choice = Choice { pop: there.map_or(choice.pop, |(id, _)| id), saved_ms: None };
        }
        let addr = if choice.pop == from.id { to } else { net.address(choice.pop, pool)? };
        let onward = pick::onward(&places, choice.pop, &host, &to_home);
        Some(Way::To { addr, trip: Trip { choice, from: from.id, onward } })
    }

    async fn find_async(self: &Arc<Self>, to: Ipv4Addr, path: String) -> Option<Way> {
        let silent = self.silent(to).await;
        if !silent.is_empty() {
            tracing::info!("no answer from PoPs {silent:?}");
        }
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.find(to, &path, &silent)).await.ok().flatten()
    }

    pub async fn by_port(self: &Arc<Self>, to: SocketAddrV4, udp: bool) -> Option<Way> {
        let pool = self.net().owner(*to.ip())?.1;
        let proto = if udp { "udp" } else { "tcp" };
        self.find_async(*to.ip(), format!("/v1/endpoint/{pool}/{proto}/{}", to.port())).await
    }

    /// `label`: the first part of a hostname, checked by the caller.
    pub async fn by_label(self: &Arc<Self>, to: Ipv4Addr, label: &str) -> Option<Way> {
        self.find_async(to, format!("/v1/status/{label}")).await
    }
}

pub struct Entered(Arc<Lookup>);

impl Drop for Entered {
    fn drop(&mut self) {
        let mut n = self.0.by_hostname.lock().unwrap_or_else(|p| p.into_inner());
        n.0 = n.0.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use overlobby_proto::control::PoolAddress;
    use overlobby_proto::keys::PublicKey;

    fn net(addrs: impl IntoIterator<Item = Ipv4Addr>) -> Net {
        let pool_addrs = addrs.into_iter().enumerate().map(|(i, addr)| PoolAddress { pool_id: i as u32, addr }).collect();
        let pop = PopEntry {
            id: 1,
            state: PopState::Active,
            static_key: PublicKey::from_bytes([1; 32]),
            name: "fra".into(),
            region: "eu".into(),
            https_host: String::new(),
            agent_addrs_v4: vec![],
            agent_addrs_v6: vec![],
            pool_addrs,
            site: String::new(),
        };
        Net { list: Some(PopList { serial: 1, issued_at: 0, pops: vec![pop], ..PopList::default() }), ..Net::default() }
    }

    #[test]
    fn only_internet_addresses_are_routed() {
        let ours = Ipv4Addr::new(198, 51, 100, 1);
        let bad = [
            "10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "239.1.1.1", "255.255.255.255", "0.0.0.0", "0.1.2.3",
            "100.64.0.1", "100.127.255.255", "240.0.0.1",
        ]
        .map(|a| a.parse::<Ipv4Addr>().unwrap());
        assert_eq!(net(bad.into_iter().chain([ours])).player_addresses(), vec![ours]);
        for good in ["1.1.1.1", "100.63.0.1", "100.128.0.1", "45.32.1.1", "223.255.255.254"] {
            assert!(routable(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn the_routes_are_capped() {
        let many = (0..2000u32).map(|i| Ipv4Addr::from(0x2d00_0000 + i));
        let v = net(many).player_addresses();
        assert_eq!(v.len(), MAX_ROUTES);
        assert_eq!(v[0], Ipv4Addr::from(0x2d00_0000));
    }
}
