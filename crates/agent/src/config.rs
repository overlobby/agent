//! The config file (`agent.toml`). Holds only what the
//! host decides on their own machine: local targets and options. No
//! secrets, so it can be shared in support requests.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[default]
    Off,
    V1,
    V2,
}

/// Version 1 has no form for UDP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpProxyProtocol {
    #[default]
    Off,
    V2,
}

/// A tunnel's PROXY protocol setting for one transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxySetting {
    Tcp(ProxyProtocol),
    Udp(UdpProxyProtocol),
}

impl ProxySetting {
    /// Its key in a `[[tunnel]]` block, and its value there.
    pub fn key_value(self) -> (&'static str, &'static str) {
        match self {
            Self::Tcp(v) => ("proxy_protocol", v.as_str()),
            Self::Udp(v) => ("proxy_protocol_udp", ProxyProtocol::from(v).as_str()),
        }
    }
}

impl ProxyProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

impl From<UdpProxyProtocol> for ProxyProtocol {
    fn from(v: UdpProxyProtocol) -> Self {
        match v {
            UdpProxyProtocol::Off => Self::Off,
            UdpProxyProtocol::V2 => Self::V2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RelayConfig {
    /// UDP flows with no packet for this long are closed.
    pub udp_idle_secs: u64,
    pub max_udp_flows_per_tunnel: usize,
    pub max_tcp_per_tunnel: usize,
    /// Most memory the buffers of all TCP connections together may take, in
    /// MiB (relay/buffers.rs).
    pub tcp_buffer_mib: usize,
    /// Per player address within one tunnel. Generous, because a household
    /// or a mobile network shares one; raise it when all players arrive
    /// through one proxy.
    pub max_tcp_per_player: usize,
    /// The same for UDP flows.
    pub max_udp_per_player: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            // Linux's conntrack default for a UDP "stream"; a starting point
            // until per-game measurements exist.
            udp_idle_secs: 120,
            max_udp_flows_per_tunnel: 1024,
            max_tcp_per_tunnel: 512,
            tcp_buffer_mib: 72,
            max_tcp_per_player: 64,
            max_udp_per_player: 64,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    /// Control-plane base URL, only to use another one than ours.
    pub url: Option<String>,
}

/// Overlobby's own control plane.
pub const DEFAULT_API_URL: &str = "https://api.overlobby.com";

impl ApiConfig {
    /// The URL to use: the config's, else `$OVERLOBBY_API_URL`, else ours.
    pub fn resolve(&self) -> String {
        self.url
            .clone()
            .or_else(|| std::env::var("OVERLOBBY_API_URL").ok().filter(|u| !u.is_empty()))
            .unwrap_or_else(|| DEFAULT_API_URL.to_owned())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PopListConfig {
    /// A signed PoP list file to use instead of the cached one.
    pub file: Option<PathBuf>,
    /// Extra PoP-list verifying keys (base64), for development networks.
    pub trusted_keys: Vec<String>,
    /// HTTPS URLs serving the signed list (static mirrors).
    pub mirrors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpdateConfig {
    /// Which `<channel>.signed` to follow.
    pub channel: String,
    /// On by default. The app's switch
    /// (`Paths::update_setting`) wins.
    pub auto_apply: bool,
    /// Where releases are. Only ones signed by our release key count, so
    /// another address cannot give this computer other programs.
    pub url: String,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            channel: "stable".into(),
            auto_apply: true,
            url: "https://dl.overlobby.com".into(),
        }
    }
}

/// The local app page (src/local): a web page served by the running agent
/// on this machine only, opened with `overlobby open`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LocalUiConfig {
    /// Serve the page. Off: `overlobby open` says so and nothing listens.
    pub enabled: bool,
    /// Port on 127.0.0.1. If it is taken, the next few ports are tried,
    /// then any free port; `overlobby open` always finds the one in use.
    pub port: u16,
    /// The account dashboard's address, for the app's links to it. Unset:
    /// the app shows none (the agent does not guess it).
    pub dashboard_url: Option<String>,
}

pub const DEFAULT_LOCAL_UI_PORT: u16 = 47844;

impl Default for LocalUiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: DEFAULT_LOCAL_UI_PORT,
            dashboard_url: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Tunnel id from the control plane (a number, written as a string).
    pub id: String,
    /// `HOST:PORT` of the game server.
    #[serde(default)]
    pub local: Option<String>,
    /// PROXY protocol header on each TCP connection.
    #[serde(default)]
    pub proxy_protocol: ProxyProtocol,
    /// PROXY protocol header on every UDP datagram. Apart from
    /// the TCP one, because a server may read it on only one of the two.
    #[serde(default)]
    pub proxy_protocol_udp: UdpProxyProtocol,
    #[serde(default)]
    pub udp_idle_secs: Option<u64>,
    /// How many TCP ports, counted from `local`'s, players may reach. The app
    /// writes both counts with the port. With neither, 64 ports of either
    /// kind; with one, none of the other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ports: Option<u16>,
    /// The same for UDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_ports: Option<u16>,
    /// The ports of its extra ports on the computer of `local`, by what they
    /// are: `{ simple-voice-chat = 24455 }`. Written by the app.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_ports: BTreeMap<String, std::num::NonZeroU16>,
}

impl TunnelConfig {
    /// What it says now for the transport of `like`.
    pub fn proxy(&self, like: ProxySetting) -> ProxySetting {
        match like {
            ProxySetting::Tcp(_) => ProxySetting::Tcp(self.proxy_protocol),
            ProxySetting::Udp(_) => ProxySetting::Udp(self.proxy_protocol_udp),
        }
    }

    pub fn set_proxy(&mut self, to: ProxySetting) {
        match to {
            ProxySetting::Tcp(v) => self.proxy_protocol = v,
            ProxySetting::Udp(v) => self.proxy_protocol_udp = v,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub poplist: PopListConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    #[serde(default)]
    pub local_ui: LocalUiConfig,
    #[serde(default, rename = "tunnel")]
    pub tunnels: Vec<TunnelConfig>,
    /// `$OVERLOBBY_GAME_HOST`: the computer or container to look for games
    /// on, instead of this computer. Not a key of the file. Only this
    /// computer's owner may say it: never the website, a PoP or the app page.
    #[serde(skip)]
    pub game_host: Option<String>,
}

fn default_log_level() -> String {
    "info".into()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            relay: RelayConfig::default(),
            api: ApiConfig::default(),
            poplist: PopListConfig::default(),
            update: UpdateConfig::default(),
            local_ui: LocalUiConfig::default(),
            tunnels: Vec::new(),
            game_host: None,
        }
    }
}

const GAME_HOST: &str = "OVERLOBBY_GAME_HOST";

/// Checks the value of `$OVERLOBBY_GAME_HOST`; empty is the same as unset.
fn parse_game_host(s: &str) -> anyhow::Result<Option<String>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let example = "It takes one name or IPv4 address without a port, like minecraft or 192.168.1.20";
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        if a.is_unspecified() || a.is_broadcast() || a.is_multicast() {
            bail!("{GAME_HOST}: {a} is not the address of one computer. {example}");
        }
        return Ok(Some(s.to_string()));
    }
    let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    // Names that end in a number are mistyped addresses, which the system's
    // lookup would still take: 192.168.1 as 192.168.0.1.
    let number = s.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if s.len() > 253 || !s.split('.').all(label) || number {
        bail!("{GAME_HOST}: `{s}` is not a host name. {example}");
    }
    Ok(Some(s.to_string()))
}

/// A validated local target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTarget {
    pub host: String,
    pub port: u16,
}

impl LocalTarget {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (host, port) = s
            .rsplit_once(':')
            .with_context(|| format!("`{s}` is not HOST:PORT (for example 127.0.0.1:25565)"))?;
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .with_context(|| format!("`{port}` in `{s}` is not a port number between 1 and 65535"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() || host.len() > 253 {
            bail!("`{s}` has no host name");
        }
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }

    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        self.host.parse().ok()
    }
}

impl std::fmt::Display for LocalTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Config {
    pub fn parse(text: &str, origin: &Path) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text).map_err(|e| {
            anyhow::anyhow!(
                "The config file {} has a mistake:\n{e}\nFix the line shown above, or move the file away to start from defaults.",
                origin.display()
            )
        })?;
        cfg.validate().with_context(|| format!("in config file {}", origin.display()))?;
        Ok(cfg)
    }

    /// Loads the file, or defaults if it does not exist, and the game host
    /// from the environment.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut cfg = match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => bail!("cannot read config file {}: {e}", path.display()),
        };
        if let Some(h) = std::env::var_os(GAME_HOST) {
            cfg.game_host = parse_game_host(&h.to_string_lossy())?;
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen = HashSet::new();
        for t in &self.tunnels {
            let id: u64 = t
                .id
                .trim()
                .parse()
                .with_context(|| format!("tunnel id `{}` must be the number shown in the dashboard", t.id))?;
            if !seen.insert(id) {
                bail!("tunnel {id} is listed twice; keep one [[tunnel]] block per tunnel");
            }
            if let Some(l) = &t.local {
                LocalTarget::parse(l).with_context(|| format!("tunnel {id}: bad `local`"))?;
            }
        }
        if let Err(e) = crate::api::check_base_url(&self.update.url) {
            bail!("[update] url: {e}");
        }
        let channel = &self.update.channel;
        if channel.is_empty() || !channel.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            bail!("[update] channel `{channel}` is not a channel's name, like stable");
        }
        if self.local_ui.port == 0 {
            bail!("[local_ui] port must be between 1 and 65535");
        }
        if let Some(u) = &self.local_ui.dashboard_url {
            // The app links to it: only a plain web address. The host sets
            // it, so any site of theirs.
            if u.len() > 500 || crate::api::check_link(u, None).is_none() {
                bail!("[local_ui] dashboard_url `{u}` is not a web address like https://dashboard.example.gg (http only to this computer)");
            }
        }
        if self.relay.udp_idle_secs == 0 || self.relay.udp_idle_secs > 86_400 {
            bail!("[relay] udp_idle_secs must be between 1 and 86400");
        }
        if !(1..=4096).contains(&self.relay.tcp_buffer_mib) {
            bail!("[relay] tcp_buffer_mib must be between 1 and 4096");
        }
        Ok(())
    }

    pub fn tunnel_ids(&self) -> Vec<(u64, &TunnelConfig)> {
        self.tunnels
            .iter()
            .filter_map(|t| t.id.trim().parse().ok().map(|id| (id, t)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_sh_p7_format_parses() {
        let text = r#"log_level = "debug"

[[tunnel]]
id = "1"
local = "127.0.0.1:25001"
proxy_protocol = "off"

[[tunnel]]
id = "2"
local = "127.0.0.1:25002"
proxy_protocol = "v2"
"#;
        let c = Config::parse(text, Path::new("t.toml")).unwrap();
        assert_eq!(c.tunnels.len(), 2);
        assert_eq!(c.tunnels[1].proxy_protocol, ProxyProtocol::V2);
    }

    #[test]
    fn proxy_protocol_is_set_apart_for_tcp_and_udp() {
        let parse = |line: &str| Config::parse(&format!("[[tunnel]]\nid = \"1\"\n{line}\n"), Path::new("t.toml")).map(|c| c.tunnels[0].clone());
        let t = parse("proxy_protocol = \"v1\"").unwrap();
        assert_eq!((t.proxy_protocol, t.proxy_protocol_udp), (ProxyProtocol::V1, UdpProxyProtocol::Off));
        let t = parse("proxy_protocol_udp = \"v2\"").unwrap();
        assert_eq!((t.proxy_protocol, t.proxy_protocol_udp), (ProxyProtocol::Off, UdpProxyProtocol::V2));
        assert!(parse("proxy_protocol_udp = \"v1\"").is_err(), "version 1 has no UDP form");
    }

    #[test]
    fn design_sketch_parses_and_round_trips() {
        let text = r#"log_level = "info"
[api]
url = "https://api.example.invalid"
[update]
channel = "stable"
auto_apply = false
[[tunnel]]
id = "42"
local = "127.0.0.1:25565"
proxy_protocol = "off"
"#;
        let c = Config::parse(text, Path::new("t.toml")).unwrap();
        let back = toml::to_string(&c).unwrap();
        assert_eq!(Config::parse(&back, Path::new("t.toml")).unwrap(), c);
    }

    #[test]
    fn mistakes_are_explained() {
        let e = Config::parse("log_levle = \"info\"\n", Path::new("/etc/overlobby/agent.toml")).unwrap_err().to_string();
        assert!(e.contains("/etc/overlobby/agent.toml") && e.contains("log_levle"), "{e}");
        let e = format!("{:#}", Config::parse("[[tunnel]]\nid = \"x\"\n", Path::new("a")).unwrap_err());
        assert!(e.contains("number shown in the dashboard"), "{e}");
        let e = format!("{:#}", Config::parse("[[tunnel]]\nid = \"1\"\nlocal = \"mc\"\n", Path::new("a")).unwrap_err());
        assert!(e.contains("HOST:PORT"), "{e}");
        assert!(Config::parse("[[tunnel]]\nid=\"1\"\n[[tunnel]]\nid=\"1\"\n", Path::new("a")).is_err());
        assert!(Config::parse("[local_ui]\nport = 0\n", Path::new("a")).is_err());
        assert!(Config::parse("[local_ui]\ndashboard_url = \"javascript:alert(1)\"\n", Path::new("a")).is_err());
        assert!(Config::parse("[local_ui]\ndashboard_url = \"https://dashboard.example.gg\"\n", Path::new("a")).is_ok());
        for bad in ["http://dashboard.example.gg", "https://ours@evil.example/", "https://dash.example.gg/\u{202e}x"] {
            assert!(Config::parse(&format!("[local_ui]\ndashboard_url = \"{bad}\"\n"), Path::new("a")).is_err(), "{bad}");
        }
    }

    #[test]
    fn game_hosts() {
        for ok in ["minecraft", "my_game-1", "nas.home.arpa", "192.168.1.20", "127.0.0.1", "localhost", " game "] {
            assert_eq!(parse_game_host(ok).unwrap().as_deref(), Some(ok.trim()));
        }
        assert_eq!(parse_game_host(" ").unwrap(), None);
        for bad in ["minecraft:25565", "http://minecraft", "a b", "a,b", "a..b", ".", "::1", "0.0.0.0", "224.0.0.1", "192.168.1", "300.1.1.1", "25565", "spiel\u{fffd}", &"a".repeat(64)] {
            let e = parse_game_host(bad).unwrap_err().to_string();
            assert!(e.starts_with("OVERLOBBY_GAME_HOST: ") && e.contains(bad) && e.contains("without a port"), "{e}");
        }
        // Not a key of the file, which the app may write.
        assert!(Config::parse("game_host = \"nas\"\n", Path::new("a")).is_err());
    }

    #[test]
    fn local_targets() {
        let t = LocalTarget::parse("mc:25565").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.ipv4()), ("mc", 25565, None));
        assert_eq!(LocalTarget::parse("127.0.0.1:1").unwrap().ipv4(), Some(Ipv4Addr::LOCALHOST));
        assert!(LocalTarget::parse("x:0").is_err());
        assert!(LocalTarget::parse(":80").is_err());
        assert!(LocalTarget::parse("x:99999").is_err());
    }
}
