//! The tunnel table: public endpoints from the PoP's
//! `SessionInfo`, merged with local targets that only this machine's config
//! may set. The merged table is cached so the agent can show it offline.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs};

use overlobby_proto::control::{EndpointRecord, TunnelList};
use serde::{Deserialize, Serialize};

use crate::config::{Config, LocalTarget, ProxyProtocol, ProxySetting, UdpProxyProtocol};
use crate::datapath::packet::{PROTO_TCP, PROTO_UDP};
use crate::guard::{Guard, Server};
use crate::time::Ms;

/// Longest run of ports one `[[tunnel]]` entry exposes, counted from its
/// `local` port: the most the control plane sells. The block's length comes
/// from the PoP, which must not be able to reach further up this machine.
pub const MAX_LOCAL_PORTS: u16 = 64;

/// Most endpoints and pool addresses one PoP's tunnel list may hold. An
/// agent has a handful; a list beyond these is refused whole, so that
/// merging the lists of all PoPs stays cheap.
pub const MAX_ENDPOINTS: usize = 1024;
pub const MAX_POOLS: usize = 256;

/// Whether a PoP's list is small enough to take.
pub fn within_limits(l: &TunnelList) -> bool {
    l.endpoints.len() <= MAX_ENDPOINTS && l.pools.len() <= MAX_POOLS
}

/// Where Minecraft Bedrock answers players on the same network with its
/// addresses. Never served: that answer holds this computer's home address.
const BEDROCK_LAN_PORT: u16 = 7551;

/// One tunnel's local settings, from the config file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Local {
    pub target: Option<LocalTarget>,
    /// Resolved IPv4 address of `target` (None if not set or unresolvable).
    pub addr: Option<Ipv4Addr>,
    pub proxy: ProxyProtocol,
    pub proxy_udp: UdpProxyProtocol,
    pub udp_idle_ms: Option<Ms>,
    /// What the host confirmed with the target; `None`: nothing is known
    /// beyond the target, so only [`MAX_LOCAL_PORTS`] holds.
    pub pin: Option<Pin>,
    /// The local ports of its extra ports, by profile. One that is not here
    /// is on its usual port, if it has one.
    pub extras: BTreeMap<String, u16>,
}

/// The ports the host agreed to when it set a target: how many on each
/// transport, counted from the target's port. The PoP says which transport
/// and port a player came in on, and must not reach beyond these (a TCP port
/// next to a UDP game, say).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    #[serde(default)]
    pub tcp: u16,
    #[serde(default)]
    pub udp: u16,
}

impl Pin {
    fn count(&self, proto: u8) -> u16 {
        match proto {
            PROTO_TCP => self.tcp,
            PROTO_UDP => self.udp,
            _ => 0,
        }
    }

    fn widen(&mut self, proto: u8, ports: u32) {
        let n = u16::try_from(ports).unwrap_or(u16::MAX).min(MAX_LOCAL_PORTS);
        match proto {
            PROTO_TCP => self.tcp = self.tcp.max(n),
            PROTO_UDP => self.udp = self.udp.max(n),
            _ => {}
        }
    }

    /// What a tunnel's views (as the app shows them) expose, for saving
    /// with the port the host chose (`local/port.rs`).
    pub fn of(views: &[&TunnelView]) -> Self {
        let first = views.iter().filter(|v| !v.hostname_routed && !v.extra).filter_map(|v| v.public_port()).min();
        let mut pin = Self::default();
        for v in views.iter().filter(|v| !v.extra) {
            let proto = if v.proto == "tcp" { PROTO_TCP } else { PROTO_UDP };
            let end = match (v.hostname_routed, v.public_port(), first) {
                (false, Some(p), Some(f)) => u32::from(p.saturating_sub(f)) + u32::from(v.port_count.max(1)),
                _ => 1,
            };
            pin.widen(proto, end);
        }
        pin
    }
}

/// `$OVERLOBBY_GAME_HOST`: where the games without a local target are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameHost {
    pub name: String,
    /// None until the name resolves: a container that is not running has none.
    pub addr: Option<Ipv4Addr>,
}

impl GameHost {
    pub fn look_up(name: &str) -> Self {
        Self { name: name.into(), addr: resolve(name) }
    }
}

/// Where one inbound packet goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub tunnel_id: u64,
    /// Public endpoint the player addressed (pool address, public port).
    pub public: SocketAddrV4,
    /// The local target address.
    pub local: SocketAddrV4,
    /// PROXY protocol header for this transport: per connection (TCP) or
    /// per datagram (UDP).
    pub proxy: ProxyProtocol,
    pub udp_idle_ms: Ms,
    /// TCP that the PoP passes on unread, so the server must not be a
    /// Bedrock one ([`crate::guard`]).
    pub guarded: bool,
    /// The UDP of a Bedrock game. Its server tells the player which address
    /// it was spoken to from, so that must not be a public one.
    pub bedrock_play: bool,
    /// The tunnel's web page: an encrypted stream ([`crate::relay::web`]).
    pub web: bool,
}

impl Route {
    /// What its connections are counted under: browsers have a share of their
    /// own, so that they never keep a player out.
    pub fn share(&self) -> u64 {
        if self.web { !self.tunnel_id } else { self.tunnel_id }
    }

    /// The server to ask about for a player delivered to `addr`.
    pub fn server(&self, addr: SocketAddrV4) -> Server {
        Server {
            addr,
            proxy: self.proxy,
            tunnel_id: self.tunnel_id,
        }
    }
}

/// Why an endpoint is not served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// No local target set and the port is not a known game default.
    NoLocalTarget,
    /// The local target's host name did not resolve to IPv4.
    Unresolved(String),
    /// The game host's name did not resolve: its container is not running,
    /// or the name is wrong.
    NoGameHost(String),
    /// UDP 7551, which gives out this computer's address.
    BedrockLan,
    /// A transport or port beyond what the host confirmed with its target.
    Unconfirmed,
}

#[derive(Clone, Debug, Default)]
pub struct Table {
    pub list: TunnelList,
    pub locals: HashMap<u64, Local>,
    /// None: this computer.
    pub game_host: Option<GameHost>,
    pub default_udp_idle_ms: Ms,
    pub guard: Guard,
    /// This computer's address on its network, when it has one.
    pub lan: Option<Ipv4Addr>,
}

fn transport(proto: u8) -> Option<overlobby_profiles::Transport> {
    match proto {
        PROTO_TCP => Some(overlobby_profiles::Transport::Tcp),
        PROTO_UDP => Some(overlobby_profiles::Transport::Udp),
        _ => None,
    }
}

/// Whether `(proto, port)` is a default port of some built-in game profile,
/// and that port's UDP idle time if the profile sets one.
pub fn profile_default(proto: u8, port: u16) -> Option<Option<Ms>> {
    let t = transport(proto)?;
    let mut found: Option<Option<Ms>> = None;
    for p in overlobby_profiles::builtin().profiles() {
        for e in &p.ports {
            if e.transport == t && e.contains(port) {
                let idle = e.udp_idle.map(|d| d.as_millis() as Ms);
                found = Some(match found {
                    None => idle,
                    Some(prev) => prev.max(idle),
                });
            }
        }
    }
    found
}

fn is_bedrock(e: &EndpointRecord) -> bool {
    overlobby_profiles::builtin()
        .get(e.profile.as_str())
        .is_some_and(|p| p.routing == overlobby_profiles::Routing::BedrockNethernet)
}

pub fn locals_from_config(cfg: &Config) -> HashMap<u64, Local> {
    let mut out = HashMap::new();
    for (id, t) in cfg.tunnel_ids() {
        let target = t.local.as_deref().and_then(|s| LocalTarget::parse(s).ok());
        let addr = target.as_ref().and_then(|t| resolve(&t.host));
        out.insert(
            id,
            Local {
                target,
                addr,
                proxy: t.proxy_protocol,
                proxy_udp: t.proxy_protocol_udp,
                udp_idle_ms: t.udp_idle_secs.map(|s| s.saturating_mul(1000)),
                pin: (t.tcp_ports.is_some() || t.udp_ports.is_some()).then(|| Pin {
                    tcp: t.tcp_ports.unwrap_or(0).min(MAX_LOCAL_PORTS),
                    udp: t.udp_ports.unwrap_or(0).min(MAX_LOCAL_PORTS),
                }),
                extras: t.extra_ports.iter().map(|(p, port)| (p.clone(), port.get())).collect(),
            },
        );
    }
    out
}

pub fn resolve(host: &str) -> Option<Ipv4Addr> {
    if let Ok(a) = host.parse() {
        return Some(a);
    }
    if host == "localhost" {
        return Some(Ipv4Addr::LOCALHOST);
    }
    (host, 0).to_socket_addrs().ok()?.find_map(|a| match a {
        std::net::SocketAddr::V4(v) => Some(*v.ip()),
        _ => None,
    })
}

/// How the note about a missing game host starts.
pub const NO_GAME_HOST: &str = "cannot find";

impl Table {
    pub fn new(locals: HashMap<u64, Local>, default_udp_idle_ms: Ms) -> Self {
        Self {
            list: TunnelList::default(),
            locals,
            game_host: None,
            default_udp_idle_ms,
            guard: Guard::default(),
            lan: None,
        }
    }

    /// Sets a tunnel's local target and returns the one before. The address
    /// of a host it already had stays; another name is left to resolve. The
    /// ports the tunnel has now are what the host confirmed with it.
    pub fn set_local(&mut self, id: u64, target: LocalTarget) -> Option<LocalTarget> {
        let pin = self.shape(id);
        let l = self.locals.entry(id).or_default();
        if l.target.as_ref().is_none_or(|t| t.host != target.host) {
            let game_host = self.game_host.as_ref().filter(|h| h.name == target.host);
            l.addr = target.ipv4().or_else(|| (target.host == "localhost").then_some(Ipv4Addr::LOCALHOST)).or_else(|| game_host?.addr);
        }
        l.pin = Some(pin);
        l.target.replace(target)
    }

    /// Sets the local port of one of a tunnel's extra ports.
    pub fn set_extra(&mut self, id: u64, profile: &str, port: u16) {
        self.locals.entry(id).or_default().extras.insert(profile.into(), port);
    }

    /// The ports tunnel `id` exposes in the list now, from its first one.
    pub fn shape(&self, id: u64) -> Pin {
        let mut pin = Pin::default();
        for e in self.list.endpoints.iter().filter(|e| e.tunnel_id == id && !e.is_extra()) {
            let end = if e.is_hostname_routed() { 1 } else { self.offset_from_first(e) + u32::from(e.port_count.max(1)) };
            pin.widen(e.proto, end);
        }
        pin
    }

    pub fn set_proxy(&mut self, id: u64, to: ProxySetting) {
        let l = self.locals.entry(id).or_default();
        match to {
            ProxySetting::Tcp(v) => l.proxy = v,
            ProxySetting::Udp(v) => l.proxy_udp = v,
        }
    }

    /// The PROXY header the server behind an endpoint gets. It is the
    /// game's setting, and an extra port is another server.
    fn proxy(&self, e: &EndpointRecord) -> ProxyProtocol {
        match self.locals.get(&e.tunnel_id) {
            _ if e.is_extra() => ProxyProtocol::Off,
            Some(l) if e.proto == PROTO_TCP => l.proxy,
            Some(l) => l.proxy_udp.into(),
            None => ProxyProtocol::Off,
        }
    }

    /// Names whose address can change: a tunnel's target, or the game host
    /// (no tunnel id).
    pub fn named_hosts(&self) -> Vec<(Option<u64>, String)> {
        let targets = self.locals.iter().filter_map(|(id, l)| Some((Some(*id), l.target.as_ref()?.host.clone())));
        let game_host = self.game_host.iter().map(|h| (None, h.name.clone()));
        targets.chain(game_host).filter(|(_, h)| h.parse::<Ipv4Addr>().is_err() && h != "localhost").collect()
    }

    /// The tunnels served on the game host.
    pub fn on_game_host(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.list.endpoints.iter().map(|e| e.tunnel_id).collect();
        ids.dedup();
        ids.retain(|id| self.locals.get(id).is_none_or(|l| l.target.is_none()));
        ids
    }

    /// The endpoint for an inbound packet and the offset into its port
    /// range ([`TunnelList::lookup`]: hostname-routed endpoints match only
    /// their alias port, where the PoP relays their connections).
    pub fn endpoint(&self, dst: Ipv4Addr, proto: u8, port: u16) -> Option<(&EndpointRecord, u16)> {
        self.list.lookup(dst, proto, port).map(|m| (m.endpoint, m.offset))
    }

    /// How far an endpoint's public port is from its tunnel's first one. The
    /// control plane keeps the profile's offsets, so it is the same here.
    fn offset_from_first(&self, e: &EndpointRecord) -> u32 {
        if e.is_hostname_routed() {
            return 0;
        }
        let own = self.list.endpoints.iter().filter(|o| o.tunnel_id == e.tunnel_id && !o.is_hostname_routed() && !o.is_extra());
        let first = own.map(|o| o.public_port).min().unwrap_or(e.public_port);
        u32::from(e.public_port.saturating_sub(first))
    }

    /// Where a tunnel without a local entry is served, and the UDP idle time
    /// there: the usual port of its game. Always a port of a built-in
    /// profile, whatever the PoP says.
    fn default_port(&self, e: &EndpointRecord, offset: u16) -> Option<(u16, Option<Ms>)> {
        let profile = overlobby_profiles::builtin().get(e.profile.as_str());
        if let Some(p) = profile.filter(|p| !e.is_hostname_routed() && !p.user_ports && !p.matching_ports) {
            let t = transport(e.proto)?;
            let offset = u16::try_from(self.offset_from_first(e) + u32::from(offset)).ok()?;
            let port = p.ports.iter().map(|p| p.port).min()?.checked_add(offset)?;
            let entry = p.port_entry(port, t)?;
            return Some((port, entry.udp_idle.map(|d| d.as_millis() as Ms)));
        }
        let port = e.public_port.checked_add(offset)?;
        Some((port, profile_default(e.proto, port)?))
    }

    /// Where an extra port goes: the computer its game is on, and there the
    /// port the host set, or the usual one of a built-in extra. The PoP can
    /// name no other port, so it reaches nothing the host did not choose.
    fn extra_target(&self, e: &EndpointRecord, offset: u16) -> Result<(Ipv4Addr, u16, Option<Ms>), Option<Skip>> {
        let id = e.profile.as_str();
        let t = transport(e.proto).ok_or(None)?;
        let usual = overlobby_profiles::builtin().get(id).and_then(|p| p.extra_port(t)).filter(|_| offset == 0);
        let usual = usual.ok_or(Some(Skip::NoLocalTarget))?;
        let local = self.locals.get(&e.tunnel_id);
        let port = local.and_then(|l| l.extras.get(id).copied()).unwrap_or(usual.port);
        if port == 0 {
            return Err(Some(Skip::NoLocalTarget));
        }
        let addr = match local.and_then(|l| l.target.as_ref().map(|t| (l, t))) {
            Some((l, t)) => l.addr.ok_or_else(|| Some(Skip::Unresolved(t.host.clone())))?,
            None => self.default_host()?,
        };
        Ok((addr, port, usual.udp_idle.map(|d| d.as_millis() as Ms)))
    }

    /// Where the games without a local target are.
    fn default_host(&self) -> Result<Ipv4Addr, Option<Skip>> {
        match &self.game_host {
            None => Ok(Ipv4Addr::LOCALHOST),
            Some(h) => h.addr.ok_or_else(|| Some(Skip::NoGameHost(h.name.clone()))),
        }
    }

    pub fn route(&self, dst: Ipv4Addr, proto: u8, port: u16) -> Result<Route, Option<Skip>> {
        let (e, offset) = self.endpoint(dst, proto, port).ok_or(None)?;
        let local = self.locals.get(&e.tunnel_id);
        let (addr, local_port, idle) = match local.and_then(|l| l.target.as_ref().map(|t| (l, t))) {
            _ if e.is_extra() => self.extra_target(e, offset)?,
            Some((l, t)) => {
                let a = l.addr.ok_or_else(|| Some(Skip::Unresolved(t.host.clone())))?;
                let offset = self.offset_from_first(e) + u32::from(offset);
                if l.pin.is_some_and(|p| offset >= u32::from(p.count(proto))) {
                    return Err(Some(Skip::Unconfirmed));
                }
                let offset = u16::try_from(offset).ok().filter(|o| *o < MAX_LOCAL_PORTS);
                let port = offset.and_then(|o| t.port.checked_add(o)).ok_or(Some(Skip::NoLocalTarget))?;
                (a, port, l.udp_idle_ms)
            }
            None => {
                // Local-target safety: without a local entry
                // only well-known game ports are served, whatever range the
                // PoP says the tunnel has, and only on this machine or the
                // one the host named in its environment.
                let (port, idle) = self.default_port(e, offset).ok_or(Some(Skip::NoLocalTarget))?;
                (self.default_host()?, port, local.and_then(|l| l.udp_idle_ms).or(idle))
            }
        };
        if proto == PROTO_UDP && local_port == BEDROCK_LAN_PORT {
            return Err(Some(Skip::BedrockLan));
        }
        Ok(Route {
            tunnel_id: e.tunnel_id,
            public: SocketAddrV4::new(dst, port),
            local: SocketAddrV4::new(addr, local_port),
            proxy: self.proxy(e),
            udp_idle_ms: idle.unwrap_or(self.default_udp_idle_ms),
            guarded: proto == PROTO_TCP && !e.is_hostname_routed(),
            bedrock_play: proto == PROTO_UDP && is_bedrock(e),
            web: e.is_web(),
        })
    }

    /// One line per endpoint for logs and `status`.
    pub fn describe(&self) -> Vec<TunnelView> {
        let mut out = Vec::new();
        for e in &self.list.endpoints {
            let addr = self.list.pools.iter().find(|p| p.pool_id == e.pool_id).map(|p| p.addr);
            let local = addr.map(|a| self.route(a, e.proto, e.inner_port()));
            let (local, note) = match local {
                Some(Ok(r)) => (Some(r.local.to_string()), None),
                Some(Err(Some(Skip::NoLocalTarget))) => (None, Some("no local target set".to_string())),
                Some(Err(Some(Skip::Unresolved(h)))) => (None, Some(format!("cannot resolve {h}"))),
                Some(Err(Some(Skip::NoGameHost(h)))) => (None, Some(format!("{NO_GAME_HOST} `{h}`: start the game server, or correct OVERLOBBY_GAME_HOST"))),
                Some(Err(Some(Skip::BedrockLan))) => (None, Some("UDP port 7551 gives out this computer's address, so it is not served".into())),
                Some(Err(Some(Skip::Unconfirmed))) => (None, Some("not among the ports confirmed with the local target; set the port again".into())),
                _ if e.is_hostname_routed() && e.alias_port == 0 => {
                    (None, Some("hostname-routed without an alias port".into()))
                }
                _ => (None, Some("no pool address".into())),
            };
            out.push(TunnelView {
                tunnel_id: e.tunnel_id,
                proto: if e.proto == PROTO_TCP { "tcp" } else { "udp" }.into(),
                public: addr.map(|a| format!("{a}:{}", e.public_port)),
                port_count: e.port_count,
                hostname_routed: e.is_hostname_routed(),
                label: e.label.as_str().to_string(),
                domain: e.domain.as_str().to_string(),
                profile: e.profile.as_str().to_string(),
                mesh: e.mesh(),
                proxy_v2_hint: e.proxy_v2_hint(),
                proxy: self.proxy(e),
                extra: e.is_extra(),
                local,
                note,
            });
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelView {
    pub tunnel_id: u64,
    pub proto: String,
    pub public: Option<String>,
    pub port_count: u16,
    pub hostname_routed: bool,
    /// The tunnel's hostname label (empty from an older PoP).
    #[serde(default)]
    pub label: String,
    /// The player domain the label is under (empty from an older PoP).
    #[serde(default)]
    pub domain: String,
    /// Profile id (empty from an older PoP).
    #[serde(default)]
    pub profile: String,
    /// Effective mesh flag.
    #[serde(default)]
    pub mesh: bool,
    /// The profile says the server accepts PROXY protocol v2 (a hint; the
    /// agent sends it only when this machine's config turns it on).
    #[serde(default)]
    pub proxy_v2_hint: bool,
    /// The PROXY header this machine's config asks for.
    #[serde(default)]
    pub proxy: ProxyProtocol,
    /// An extra port of the tunnel, such as a voice mod's; `profile` is then
    /// the extra's.
    #[serde(default)]
    pub extra: bool,
    pub local: Option<String>,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    config_version: u64,
    tunnels: Vec<TunnelView>,
}

/// How many ports a tunnel's views span, counted from its first public port.
pub fn port_span(views: &[&TunnelView]) -> u16 {
    let own = || views.iter().filter(|v| !v.hostname_routed && !v.extra).filter_map(|v| Some((v.public_port()?, v.port_count.max(1))));
    let last = own().map(|(p, n)| p.saturating_add(n - 1)).max();
    last.zip(own().map(|(p, _)| p).min()).map_or(1, |(last, first)| last.saturating_sub(first).saturating_add(1))
}

impl TunnelView {
    pub fn public_port(&self) -> Option<u16> {
        self.public.as_deref()?.rsplit_once(':')?.1.parse().ok()
    }
}

/// The write that saves the tunnels, for [`crate::saver`].
pub fn store_cache(paths: &crate::paths::Paths, t: &Table) -> impl FnOnce() + Send + 'static {
    let c = CacheFile {
        config_version: t.list.config_version,
        tunnels: t.describe(),
    };
    let file = paths.tunnels();
    move || {
        if let Ok(text) = toml::to_string(&c) {
            if let Err(e) = crate::paths::write_atomic(&file, text.as_bytes(), 0o644) {
                tracing::debug!("cannot write tunnel cache: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use overlobby_proto::control::{PoolAddress, ENDPOINT_HOSTNAME_ROUTED};

    fn table() -> Table {
        let mut locals = HashMap::new();
        locals.insert(
            1,
            Local {
                target: Some(LocalTarget::parse("127.0.0.1:25001").unwrap()),
                addr: Some(Ipv4Addr::LOCALHOST),
                proxy: ProxyProtocol::V1,
                proxy_udp: UdpProxyProtocol::Off,
                udp_idle_ms: Some(5000),
                pin: None,
                extras: BTreeMap::new(),
            },
        );
        let mut t = Table::new(locals, 120_000);
        let ep = |tunnel_id, proto, public_port, port_count, alias_port, flags| EndpointRecord {
            tunnel_id,
            pool_id: 1,
            proto,
            public_port,
            port_count,
            alias_port,
            flags,
            ..EndpointRecord::default()
        };
        t.list = TunnelList {
            config_version: 3,
            endpoints: vec![
                ep(1, PROTO_TCP, 30000, 1, 0, 0),
                ep(1, PROTO_UDP, 30000, 10, 0, 0),
                ep(2, PROTO_TCP, 25565, 1, 40001, ENDPOINT_HOSTNAME_ROUTED),
                ep(3, PROTO_TCP, 22, 1, 0, 0),
            ],
            pools: vec![PoolAddress {
                pool_id: 1,
                addr: Ipv4Addr::new(198, 51, 100, 1),
            }],
            ..TunnelList::default()
        };
        t
    }

    #[test]
    fn a_new_port_is_used_at_once() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        // Port 22 is no game's: not served until the host says where it is.
        assert_eq!(t.route(pool, PROTO_TCP, 22), Err(Some(Skip::NoLocalTarget)));
        assert_eq!(t.set_local(3, LocalTarget::parse("127.0.0.1:2222").unwrap()), None);
        assert_eq!(t.route(pool, PROTO_TCP, 22).unwrap().local, "127.0.0.1:2222".parse().unwrap());
        // The other settings of a tunnel stay.
        t.set_local(1, LocalTarget::parse("127.0.0.1:25009").unwrap());
        let r = t.route(pool, PROTO_TCP, 30000).unwrap();
        assert_eq!((r.local.port(), r.proxy, r.udp_idle_ms), (25009, ProxyProtocol::V1, 5000));
        // Another port of a name keeps its address; another name is looked up.
        t.locals.get_mut(&1).unwrap().target = Some(LocalTarget::parse("game:1").unwrap());
        t.set_local(1, LocalTarget::parse("game:2").unwrap());
        assert_eq!(t.locals[&1].addr, Some(Ipv4Addr::LOCALHOST));
        t.set_local(1, LocalTarget::parse("other:2").unwrap());
        assert_eq!(t.locals[&1].addr, None);
        t.game_host = Some(GameHost { name: "nas".into(), addr: Some(Ipv4Addr::new(192, 168, 1, 20)) });
        t.set_local(1, LocalTarget::parse("nas:2").unwrap());
        assert_eq!(t.locals[&1].addr, Some(Ipv4Addr::new(192, 168, 1, 20)), "known already");
    }

    #[test]
    fn routes() {
        let mut t = table();
        let pool = Ipv4Addr::new(198, 51, 100, 1);
        let r = t.route(pool, PROTO_TCP, 30000).unwrap();
        assert_eq!(r.local, "127.0.0.1:25001".parse().unwrap());
        assert_eq!(r.proxy, ProxyProtocol::V1);
        // A tunnel without settings of its own keeps its usual port.
        t.set_proxy(2, ProxySetting::Tcp(ProxyProtocol::V2));
        let r2 = t.route(pool, PROTO_TCP, 40001).unwrap();
        assert_eq!((r2.local.port(), r2.proxy), (25565, ProxyProtocol::V2));
        // Port blocks keep their offset; UDP has its own PROXY setting.
        let r = t.route(pool, PROTO_UDP, 30004).unwrap();
        assert_eq!(r.local.port(), 25005);
        assert_eq!(r.proxy, ProxyProtocol::Off);
        t.set_proxy(1, ProxySetting::Udp(UdpProxyProtocol::V2));
        assert_eq!(t.route(pool, PROTO_UDP, 30004).unwrap().proxy, ProxyProtocol::V2);
        assert_eq!(t.route(pool, PROTO_TCP, 30000).unwrap().proxy, ProxyProtocol::V1);
        assert_eq!(r.udp_idle_ms, 5000);
        assert!(t.route(pool, PROTO_UDP, 30010).is_err());
        // Hostname-routed: matched on the alias port, served on the default.
        let r = t.route(pool, PROTO_TCP, 40001).unwrap();
        assert_eq!(r.local, "127.0.0.1:25565".parse().unwrap());
        assert_eq!(r.public.port(), 40001);
        assert!(t.route(pool, PROTO_TCP, 25565).is_err());
        // An unconfigured tunnel on a non-game port is not served.
        assert_eq!(t.route(pool, PROTO_TCP, 22), Err(Some(Skip::NoLocalTarget)));
        // Unknown pool address.
        assert_eq!(t.route(Ipv4Addr::new(1, 2, 3, 4), PROTO_TCP, 30000), Err(None));
        let v = t.describe();
        assert_eq!(v.len(), 4);
        assert_eq!(v[3].note.as_deref(), Some("no local target set"));
    }

    /// `port_count` comes from the PoP: it must not open ports the host
    /// never agreed to.
    #[test]
    fn a_port_range_stays_inside_what_the_host_exposed() {
        let mut t = table();
        let pool = Ipv4Addr::new(198, 51, 100, 1);
        t.list.endpoints = vec![EndpointRecord::new(9, 1, PROTO_TCP, 25565, 39_970), EndpointRecord::new(1, 1, PROTO_UDP, 30000, 1000)];
        assert!(t.route(pool, PROTO_TCP, 25565).is_ok());
        for port in [25566, 27017, 47844, 65534] {
            assert_eq!(t.route(pool, PROTO_TCP, port), Err(Some(Skip::NoLocalTarget)), "port {port}");
        }
        assert_eq!(t.route(pool, PROTO_UDP, 30063).unwrap().local.port(), 25064);
        assert_eq!(t.route(pool, PROTO_UDP, 30064), Err(Some(Skip::NoLocalTarget)));
    }

    /// A named game is found on its usual ports, whatever public ones it got.
    #[test]
    fn a_known_game_is_served_on_its_usual_ports() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        let ep = |id, profile: &str, proto, port, count| {
            let mut e = EndpointRecord::new(id, 1, proto, port, count);
            e.profile = overlobby_proto::control::FixedText::lossy(profile);
            e
        };
        t.list.endpoints = vec![
            ep(20, "terraria", PROTO_TCP, 44020, 1),
            ep(21, "7-days-to-die", PROTO_TCP, 45000, 1),
            ep(21, "7-days-to-die", PROTO_UDP, 45000, 4),
            ep(22, "satisfactory", PROTO_TCP, 46000, 1),
            ep(22, "satisfactory", PROTO_TCP, 46001, 1),
            ep(22, "satisfactory", PROTO_UDP, 46000, 1),
            ep(23, "generic-tcp", PROTO_TCP, 47000, 1),
            // More ports than the game has.
            ep(24, "valheim", PROTO_UDP, 48000, 60),
        ];
        let port = |t: &Table, proto, port| t.route(pool, proto, port).map(|r| r.local.port());
        let none = Err(Some(Skip::NoLocalTarget));
        assert_eq!(port(&t, PROTO_TCP, 44020), Ok(7777));
        assert_eq!(port(&t, PROTO_TCP, 45000), Ok(26900));
        assert_eq!(port(&t, PROTO_UDP, 45003), Ok(26903));
        assert_eq!(port(&t, PROTO_TCP, 47000), none);
        assert_eq!(port(&t, PROTO_UDP, 48001), Ok(2457));
        assert_eq!(port(&t, PROTO_UDP, 48003), none);
        // This one has to run on the public ports, which the PoP must not
        // pick for us: the host confirms the number first.
        assert_eq!(port(&t, PROTO_UDP, 46000), none);
        t.set_local(22, LocalTarget::parse("127.0.0.1:46000").unwrap());
        assert_eq!(port(&t, PROTO_UDP, 46000), Ok(46000));
        assert_eq!(port(&t, PROTO_TCP, 46000), Ok(46000));
        assert_eq!(port(&t, PROTO_TCP, 46001), Ok(46001));
        let views = t.describe();
        let of = |id| views.iter().filter(|v| v.tunnel_id == id).collect::<Vec<_>>();
        assert_eq!((port_span(&of(20)), port_span(&of(21)), port_span(&of(22))), (1, 4, 2));
    }

    #[test]
    fn only_names_are_looked_up_again() {
        let mut t = table();
        assert!(t.named_hosts().is_empty());
        for (id, target) in [(5, "localhost:1"), (6, "game:25565")] {
            let target = Some(LocalTarget::parse(target).unwrap());
            t.locals.insert(id, Local { target, addr: None, proxy: ProxyProtocol::Off, proxy_udp: UdpProxyProtocol::Off, udp_idle_ms: None, pin: None, extras: BTreeMap::new() });
        }
        assert_eq!(t.named_hosts(), vec![(Some(6), "game".to_string())]);
        t.game_host = Some(GameHost::look_up("192.168.1.20"));
        assert_eq!(t.named_hosts().len(), 1);
        t.game_host = Some(GameHost { name: "minecraft".into(), addr: None });
        assert!(t.named_hosts().contains(&(None, "minecraft".to_string())));
    }

    #[test]
    fn games_are_looked_for_on_the_game_host() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        t.game_host = Some(GameHost { name: "minecraft".into(), addr: None });
        assert_eq!(t.route(pool, PROTO_TCP, 40001), Err(Some(Skip::NoGameHost("minecraft".into()))));
        assert!(t.describe().iter().any(|v| v.tunnel_id == 2 && v.note.as_deref().is_some_and(|n| n.starts_with(NO_GAME_HOST) && n.contains("minecraft"))));
        assert_eq!(t.on_game_host(), [2, 3]);

        t.game_host = Some(GameHost::look_up("172.18.0.3"));
        // A tunnel's own settings without a target do not change where it is.
        t.set_proxy(2, ProxySetting::Tcp(ProxyProtocol::V2));
        let r = t.route(pool, PROTO_TCP, 40001).unwrap();
        assert_eq!((r.local, r.proxy), ("172.18.0.3:25565".parse().unwrap(), ProxyProtocol::V2));
        // Only the games' ports, as on this computer.
        assert_eq!(t.route(pool, PROTO_TCP, 22), Err(Some(Skip::NoLocalTarget)));
        // A local target wins, even this computer.
        assert_eq!(t.route(pool, PROTO_TCP, 30000).unwrap().local, "127.0.0.1:25001".parse().unwrap());
        t.set_local(2, LocalTarget::parse("127.0.0.1:25565").unwrap());
        assert_eq!(t.route(pool, PROTO_TCP, 40001).unwrap().local, "127.0.0.1:25565".parse().unwrap());
        assert_eq!(t.on_game_host(), [3]);
    }

    /// Nobody gets to a Bedrock server there either, except through a
    /// Bedrock tunnel.
    #[test]
    fn the_game_host_is_guarded_like_this_computer() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        t.game_host = Some(GameHost::look_up("172.18.0.3"));
        let mut java = EndpointRecord::new(8, 1, PROTO_TCP, 31000, 1);
        java.profile = overlobby_proto::control::FixedText::new("terraria").unwrap();
        let mut join = EndpointRecord::new(9, 1, PROTO_TCP, 19132, 1);
        (join.alias_port, join.flags) = (40009, ENDPOINT_HOSTNAME_ROUTED);
        let mut play = EndpointRecord::new(9, 1, PROTO_UDP, 30123, 1);
        join.profile = overlobby_proto::control::FixedText::new("minecraft-bedrock").unwrap();
        play.profile = join.profile;
        t.list.endpoints = vec![java, join, play];
        let r = t.route(pool, PROTO_TCP, 31000).unwrap();
        assert_eq!((r.local, r.guarded), ("172.18.0.3:7777".parse().unwrap(), true));
        for (proto, port) in [(PROTO_TCP, 40009), (PROTO_UDP, 30123)] {
            let r = t.route(pool, proto, port).unwrap();
            assert_eq!((r.local, r.bedrock_play), ("172.18.0.3:19132".parse().unwrap(), proto == PROTO_UDP));
        }
    }

    #[test]
    fn bedrock_plays_on_the_games_port_and_is_not_guarded() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        let mut join = EndpointRecord::new(9, 1, PROTO_TCP, 19132, 1);
        (join.alias_port, join.flags) = (40009, ENDPOINT_HOSTNAME_ROUTED);
        let mut play = EndpointRecord::new(9, 1, PROTO_UDP, 30123, 1);
        join.profile = overlobby_proto::control::FixedText::new("minecraft-bedrock").unwrap();
        play.profile = join.profile;
        t.list.endpoints.extend([join, play]);
        let r = t.route(pool, PROTO_TCP, 40009).unwrap();
        assert_eq!((r.local.port(), r.guarded, r.bedrock_play), (19132, false, false));
        let r = t.route(pool, PROTO_UDP, 30123).unwrap();
        assert_eq!((r.local.port(), r.guarded, r.bedrock_play), (19132, false, true));
        t.set_local(9, LocalTarget::parse("127.0.0.1:19140").unwrap());
        assert_eq!(t.route(pool, PROTO_UDP, 30123).unwrap().local.port(), 19140);
        // Every other TCP tunnel is.
        assert!(t.route(pool, PROTO_TCP, 30000).unwrap().guarded);
        // Bedrock's LAN port gives out addresses whatever tunnel it is on.
        t.set_local(1, LocalTarget::parse("127.0.0.1:7550").unwrap());
        assert!(t.route(pool, PROTO_UDP, 30000).is_ok());
        assert_eq!(t.route(pool, PROTO_UDP, 30001), Err(Some(Skip::BedrockLan)));
    }

    /// A target set for a UDP game does not open TCP on the same ports, nor
    /// more ports than the game had, whatever the PoP says later.
    #[test]
    fn a_target_serves_only_what_the_host_confirmed() {
        let mut t = table();
        let pool = t.list.pools[0].addr;
        t.list.endpoints = vec![EndpointRecord::new(7, 1, PROTO_UDP, 31000, 3)];
        t.set_local(7, LocalTarget::parse("127.0.0.1:2456").unwrap());
        assert_eq!(t.locals[&7].pin, Some(Pin { tcp: 0, udp: 3 }));
        assert_eq!(t.route(pool, PROTO_UDP, 31002).unwrap().local.port(), 2458);
        // Later the list says more.
        t.list.endpoints = vec![EndpointRecord::new(7, 1, PROTO_UDP, 31000, 10), EndpointRecord::new(7, 1, PROTO_TCP, 31000, 64)];
        assert_eq!(t.route(pool, PROTO_UDP, 31002).unwrap().local.port(), 2458);
        assert_eq!(t.route(pool, PROTO_UDP, 31003), Err(Some(Skip::Unconfirmed)));
        assert_eq!(t.route(pool, PROTO_TCP, 31000), Err(Some(Skip::Unconfirmed)));
        assert!(t.describe().iter().any(|v| v.note.as_deref().is_some_and(|n| n.contains("confirmed"))));
        // Setting the port again confirms what there is now.
        t.set_local(7, LocalTarget::parse("127.0.0.1:2456").unwrap());
        assert_eq!(t.route(pool, PROTO_TCP, 31005).unwrap().local.port(), 2461);
    }

    #[test]
    fn a_pin_from_the_apps_views() {
        let mut t = table();
        t.list.endpoints = vec![
            EndpointRecord::new(7, 1, PROTO_TCP, 46000, 2),
            EndpointRecord::new(7, 1, PROTO_UDP, 46001, 1),
            EndpointRecord::new(8, 1, PROTO_UDP, 1, 65535),
        ];
        let views = t.describe();
        let of = |id| views.iter().filter(|v| v.tunnel_id == id).collect::<Vec<_>>();
        assert_eq!(Pin::of(&of(7)), Pin { tcp: 2, udp: 2 });
        assert_eq!(Pin::of(&of(7)), t.shape(7));
        assert_eq!(Pin::of(&of(8)), Pin { tcp: 0, udp: MAX_LOCAL_PORTS });
    }

    #[test]
    fn a_port_span_does_not_overflow() {
        let v = |public: &str, port_count| TunnelView {
            tunnel_id: 1,
            proto: "udp".into(),
            public: Some(public.into()),
            port_count,
            hostname_routed: false,
            label: String::new(),
            domain: String::new(),
            profile: String::new(),
            mesh: false,
            proxy_v2_hint: false,
            proxy: ProxyProtocol::Off,
            extra: false,
            local: None,
            note: None,
        };
        let (a, b) = (v("1.2.3.4:0", 65535), v("1.2.3.4:65535", 1));
        assert_eq!(port_span(&[&a, &b]), u16::MAX);
    }

    #[test]
    fn a_huge_list_is_refused() {
        let mut l = TunnelList::default();
        assert!(within_limits(&l));
        l.endpoints = vec![EndpointRecord::default(); MAX_ENDPOINTS + 1];
        assert!(!within_limits(&l));
    }

    #[test]
    fn profile_defaults() {
        assert!(profile_default(PROTO_TCP, 25565).is_some());
        assert!(profile_default(PROTO_TCP, 22).is_none());
        assert!(profile_default(1, 25565).is_none());
    }

    /// A voice mod next to Minecraft, and a generic port next to a game with
    /// a port of its own.
    #[test]
    fn an_extra_port_has_a_local_port_of_its_own() {
        use overlobby_proto::control::ENDPOINT_EXTRA;
        let ep = |tunnel_id, proto, public_port, alias_port, flags, profile| EndpointRecord {
            alias_port,
            flags,
            profile: overlobby_proto::control::FixedText::lossy(profile),
            ..EndpointRecord::new(tunnel_id, 1, proto, public_port, 1)
        };
        let pool: Ipv4Addr = "198.51.100.1".parse().unwrap();
        let mut t = Table::new(HashMap::new(), 120_000);
        t.list = TunnelList {
            endpoints: vec![
                ep(2, PROTO_TCP, 25565, 40001, ENDPOINT_HOSTNAME_ROUTED, "minecraft-java"),
                ep(2, PROTO_UDP, 30500, 0, ENDPOINT_EXTRA, "simple-voice-chat"),
                // Below and above the game's ports, and not counted with them.
                ep(3, PROTO_UDP, 30100, 0, ENDPOINT_EXTRA, "generic-udp"),
                ep(3, PROTO_UDP, 31000, 0, 0, "valheim"),
                ep(3, PROTO_TCP, 31001, 0, ENDPOINT_EXTRA, "generic-tcp"),
                // No extra of ours: a PoP cannot reach a game's port this way.
                ep(3, PROTO_TCP, 31002, 0, ENDPOINT_EXTRA, "terraria"),
            ],
            pools: vec![PoolAddress { pool_id: 1, addr: pool }],
            ..Default::default()
        };
        let at = |t: &Table, proto, port| t.route(pool, proto, port).map(|r| r.local.to_string());
        let no = || Err(Some(Skip::NoLocalTarget));
        assert_eq!(at(&t, PROTO_UDP, 30500), Ok("127.0.0.1:24454".into()), "its usual port");
        assert_eq!(at(&t, PROTO_UDP, 31000), Ok("127.0.0.1:2456".into()), "the game's is the same as without");
        assert_eq!((at(&t, PROTO_UDP, 30100), at(&t, PROTO_TCP, 31001), at(&t, PROTO_TCP, 31002)), (no(), no(), no()));

        // It is where its game is. The game's port and settings are not its.
        t.set_local(2, LocalTarget::parse("192.168.1.20:25570").unwrap());
        t.set_local(3, LocalTarget::parse("127.0.0.1:2500").unwrap());
        t.set_proxy(3, ProxySetting::Udp(UdpProxyProtocol::V2));
        assert_eq!(t.locals[&2].pin, Some(Pin { tcp: 1, udp: 0 }));
        assert_eq!(at(&t, PROTO_UDP, 30500), Ok("192.168.1.20:24454".into()));
        t.set_extra(2, "simple-voice-chat", 24455);
        t.set_extra(3, "generic-udp", 9987);
        t.set_extra(3, "terraria", 22);
        assert_eq!(at(&t, PROTO_UDP, 30500), Ok("192.168.1.20:24455".into()));
        assert_eq!(at(&t, PROTO_UDP, 30100), Ok("127.0.0.1:9987".into()));
        assert_eq!((at(&t, PROTO_TCP, 31001), at(&t, PROTO_TCP, 31002)), (no(), no()), "each transport's own, and never a game's");
        assert_eq!(at(&t, PROTO_UDP, 31000), Ok("127.0.0.1:2500".into()));
        assert_eq!(t.route(pool, PROTO_UDP, 30100).unwrap().proxy, ProxyProtocol::Off);
        assert_eq!(t.route(pool, PROTO_UDP, 31000).unwrap().proxy, ProxyProtocol::V2);
        let views = t.describe();
        assert_eq!(port_span(&views.iter().filter(|v| v.tunnel_id == 3).collect::<Vec<_>>()), 1);
    }
}
