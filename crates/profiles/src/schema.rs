//! Profile file format (schema version 1), parsing and validation.
//!
//! This module is also compiled into `build.rs` (via `#[path]`) to reject
//! invalid profiles at build time, so it must not refer to anything else in
//! the crate.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Newest profile file format this build understands. Files declaring a
/// higher `schema` are refused with [`Issue::UnsupportedSchema`].
pub const SCHEMA_VERSION: u16 = 1;

/// Longest accepted profile id.
pub const MAX_ID_LEN: usize = 64;

/// Longest accepted port role name.
pub const MAX_PORT_NAME_LEN: usize = 32;

/// Bounds for `udp_idle`.
pub const UDP_IDLE_MIN: Duration = Duration::from_secs(1);
/// Upper bound for `udp_idle`.
pub const UDP_IDLE_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// Transport protocol of a port entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Transport {
    /// The lowercase name used in profile files and the JSON export.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the edge tells tunnels apart when several share one public port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Routing {
    /// One public IP:port (or port block) per tunnel.
    #[default]
    Port,
    /// Shared TCP port, routed by the server address in the Minecraft Java
    /// handshake (see [`crate::minecraft`]).
    MinecraftHandshake,
    /// Minecraft Bedrock's NetherNet: the player joins on a shared TCP port,
    /// routed by the HTTP `Host` header, and plays on a UDP port of the
    /// tunnel's own.
    BedrockNethernet,
}

/// How public ports relate to each other when a profile has several.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortLayout {
    /// Each port entry may be allocated anywhere.
    Independent,
    /// Every public port keeps the same offset from the first entry's public
    /// port as the local ports have.
    FixedOffsets,
}

/// Named destination sets the agent keeps out of the tunnel even when
/// `outbound_via_tunnel` is set. The agent owns each set's address list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundSet {
    /// Steam Datagram Relay.
    SteamSdr,
    /// PlayFab relays.
    Playfab,
}

/// First-packet validator the edge applies to a port (4.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Validator {
    /// Nothing beyond rate limits.
    #[default]
    None,
    /// First TCP payload is a Minecraft Java handshake.
    MinecraftJavaHandshake,
    /// First UDP datagram is a STUN binding request (WebRTC).
    StunBinding,
    /// A custom TCP game: the first data is not the web, SSH, a remote
    /// desktop or a proxy, and only so many addresses connect at once.
    CustomTcp,
    /// A listed game whose first message is not known: not the web, SSH, a remote desktop or a proxy.
    NotWeb,
    /// Satisfactory: as `CustomTcp`, but TLS is allowed.
    Satisfactory,
    /// FiveM: TLS, or the HTTP requests of the game.
    Fivem,
    /// Terraria's or tModLoader's first message.
    Terraria,
    /// Starbound's first message.
    Starbound,
    /// OpenTTD's first message.
    Openttd,
    /// Veloren's first message.
    Veloren,
    /// BeamMP's first message.
    Beammp,
    /// Vintage Story's first message.
    VintageStory,
    /// Datagram starts with a Steam A2S query header.
    SteamA2s,
}

impl Validator {
    /// The transport this validator works on, or `None` for any.
    pub fn transport(self) -> Option<Transport> {
        match self {
            Validator::None => None,
            Validator::MinecraftJavaHandshake
            | Validator::CustomTcp
            | Validator::NotWeb
            | Validator::Satisfactory
            | Validator::Fivem
            | Validator::Terraria
            | Validator::Starbound
            | Validator::Openttd
            | Validator::Veloren
            | Validator::Beammp
            | Validator::VintageStory => Some(Transport::Tcp),
            Validator::StunBinding | Validator::SteamA2s => Some(Transport::Udp),
        }
    }
}

/// How the agent or share page checks that a server is up (4.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Probe {
    /// No probe.
    #[default]
    None,
    /// TCP connect only.
    TcpConnect,
    /// Minecraft Java server list ping (status).
    MinecraftJavaStatus,
    /// `GET /v1/join`, the request a Minecraft Bedrock player starts with.
    BedrockJoin,
    /// Steam A2S_INFO query.
    SteamA2sInfo,
}

impl Probe {
    /// The transport this probe works on, or `None` for `none`.
    pub fn transport(self) -> Option<Transport> {
        match self {
            Probe::None => None,
            Probe::TcpConnect | Probe::MinecraftJavaStatus | Probe::BedrockJoin => {
                Some(Transport::Tcp)
            }
            Probe::SteamA2sInfo => Some(Transport::Udp),
        }
    }
}

/// Whether the game server can accept PROXY protocol on a port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyProtocol {
    /// Not supported (or not tested).
    #[default]
    None,
    /// PROXY protocol version 2.
    V2,
}

/// What a player types to join, for the share page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JoinAddress {
    /// The hostname alone.
    Host,
    /// The hostname and the port.
    HostPort,
    /// The IP and the port: the game does not take a hostname, or forgets it.
    IpPort,
}

/// Share-page join data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    /// What the player types.
    pub address: JoinAddress,
    /// Offer a `steam://connect` button.
    #[serde(default)]
    pub steam_connect: bool,
    /// Link to the game's own join help (http or https URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

/// A release version `MAJOR.MINOR.PATCH`, used by `min_agent` / `min_edge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version {
    /// Major component.
    pub major: u32,
    /// Minor component.
    pub minor: u32,
    /// Patch component.
    pub patch: u32,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || format!("`{s}` is not a version of the form MAJOR.MINOR.PATCH");
        let mut parts = s.split('.');
        let mut next = || -> Result<u32, String> {
            let part = parts.next().ok_or_else(bad)?;
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            part.parse().map_err(|_| bad())
        };
        let version = Version {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(version)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// One port entry (`[[ports]]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    /// Role of the port: `game`, `query`, `voice`, ...
    #[serde(default = "default_port_name")]
    pub name: String,
    /// Default local port, and the public port when ports must match. `0`
    /// only in `user_ports` profiles, meaning "chosen per tunnel".
    pub port: u16,
    /// Number of consecutive ports starting at `port`.
    #[serde(default = "one")]
    pub count: u16,
    /// Transport of every port in this entry.
    pub transport: Transport,
    /// Optional ports are off unless the host enables them on the tunnel.
    #[serde(default = "yes")]
    pub required: bool,
    /// First-packet validator applied by the edge.
    #[serde(default)]
    pub validation: Validator,
    /// How to check that the server is up on this port.
    #[serde(default)]
    pub probe: Probe,
    /// Whether the server can accept PROXY protocol on this port.
    #[serde(default)]
    pub proxy_protocol: ProxyProtocol,
    /// Idle time after which a UDP flow may be forgotten. Written as an
    /// integer with a unit: `"30s"`, `"5m"`, `"1h"`.
    #[serde(
        default,
        with = "duration_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub udp_idle: Option<Duration>,
}

impl Port {
    /// Last port number of this entry as `u32`, so it cannot overflow even
    /// for an invalid entry.
    pub fn last(&self) -> u32 {
        u32::from(self.port) + u32::from(self.count).saturating_sub(1)
    }

    /// Whether the entry covers `port` (always false for a `user_ports`
    /// placeholder).
    pub fn contains(&self, port: u16) -> bool {
        self.port != 0 && port >= self.port && u32::from(port) <= self.last()
    }
}

fn default_port_name() -> String {
    "game".to_owned()
}

fn one() -> u16 {
    1
}

fn yes() -> bool {
    true
}

fn default_schema() -> u16 {
    1
}

fn default_revision() -> u32 {
    1
}

/// In [`Profile::extra_of`]: an extra every game can have.
pub const ANY_GAME: &str = "*";

/// A game profile: what a game needs from a tunnel.
///
/// Each field's meaning is in its doc comment.
/// Construct with [`Profile::parse`], which also validates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Version of the profile file format.
    #[serde(default = "default_schema")]
    pub schema: u16,
    /// Stable identifier, equal to the file name without `.toml`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Bumped on every change to this profile.
    #[serde(default = "default_revision")]
    pub revision: u32,
    /// How the edge tells tunnels apart.
    #[serde(default)]
    pub routing: Routing,
    /// The public port must equal the local port.
    #[serde(default)]
    pub matching_ports: bool,
    /// Explicit port layout; see [`Profile::port_layout`] for the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_layout: Option<PortLayout>,
    /// The game server's outbound traffic must leave through the tunnel.
    #[serde(default)]
    pub outbound_via_tunnel: bool,
    /// Destination sets kept out of the tunnel despite `outbound_via_tunnel`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbound_exclude: Vec<OutboundSet>,
    /// Ports come from the tunnel, not the profile (generic profiles). Port
    /// entries then carry `port = 0` and only say which transports are used.
    #[serde(default)]
    pub user_ports: bool,
    /// The games this is an extra port of, such as a voice mod. Then it is
    /// not a game of its own, and the port is one number next to the game's.
    /// [`ANY_GAME`] stands for every game.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_of: Vec<String>,
    /// The extra is a website, opened in a browser at an address of its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web: bool,
    /// DNS SRV service and protocol label, e.g. `_minecraft._tcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv: Option<String>,
    /// Share-page join data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<Join>,
    /// Documentation used to verify the profile: http(s) URLs, or free-text
    /// notes (for example to say that nothing has been verified yet).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Oldest agent release implementing everything the profile uses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_agent: Option<Version>,
    /// Oldest edge release implementing everything the profile uses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_edge: Option<Version>,
    /// Ports the game uses.
    pub ports: Vec<Port>,
}

/// Reads only `schema`, ignoring everything else, so that a file from a newer
/// format fails with "unsupported schema" rather than "unknown field".
#[derive(Deserialize)]
struct SchemaOnly {
    #[serde(default)]
    schema: Option<i64>,
}

impl Profile {
    /// Parses and validates a profile from TOML text.
    pub fn parse(text: &str) -> Result<Self, Error> {
        Self::parse_named("<string>", text)
    }

    /// Like [`Profile::parse`], with `origin` (a file name or similar) used
    /// in error messages.
    pub fn parse_named(origin: &str, text: &str) -> Result<Self, Error> {
        Self::parse_inner(origin, text, None)
    }

    /// Parses a profile file and checks that its id equals `file_stem` (the
    /// file name without `.toml`).
    pub fn parse_file(file_stem: &str, text: &str) -> Result<Self, Error> {
        Self::parse_inner(&format!("{file_stem}.toml"), text, Some(file_stem))
    }

    fn parse_inner(origin: &str, text: &str, file_stem: Option<&str>) -> Result<Self, Error> {
        let parse_error = |source: toml::de::Error| Error::Parse {
            origin: origin.to_owned(),
            source: Box::new(source),
        };
        let invalid = |issues: Vec<Issue>| Error::Invalid {
            origin: origin.to_owned(),
            issues,
        };

        let schema = toml::from_str::<SchemaOnly>(text)
            .map_err(parse_error)?
            .schema;
        if let Some(found) = schema {
            if found < 1 || found > i64::from(SCHEMA_VERSION) {
                return Err(invalid(vec![Issue::UnsupportedSchema { found }]));
            }
        }
        let profile: Profile = toml::from_str(text).map_err(parse_error)?;
        let mut issues = profile.validate().err().unwrap_or_default();
        if let Some(stem) = file_stem.filter(|stem| *stem != profile.id) {
            issues.insert(
                0,
                Issue::IdMismatch {
                    id: profile.id.clone(),
                    file_stem: stem.to_owned(),
                },
            );
        }
        if issues.is_empty() {
            Ok(profile)
        } else {
            Err(invalid(issues))
        }
    }

    /// The effective port layout: the explicit `port_layout`, otherwise
    /// `fixed-offsets` when `matching_ports` is set or there is more than one
    /// port entry, otherwise `independent`.
    pub fn port_layout(&self) -> PortLayout {
        match self.port_layout {
            Some(layout) => layout,
            None if self.matching_ports || self.ports.len() > 1 => PortLayout::FixedOffsets,
            None => PortLayout::Independent,
        }
    }

    /// The entry for `transport` if this can be an extra port of a game: an
    /// extra, or a generic profile, which every game takes.
    pub fn extra_port(&self, transport: Transport) -> Option<&Port> {
        (self.user_ports || !self.extra_of.is_empty())
            .then(|| self.ports.iter().find(|p| p.transport == transport))
            .flatten()
    }

    /// Port entries that are required (on by default).
    pub fn required_ports(&self) -> impl Iterator<Item = &Port> {
        self.ports.iter().filter(|p| p.required)
    }

    /// The port entry covering `(port, transport)`, if any.
    pub fn port_entry(&self, port: u16, transport: Transport) -> Option<&Port> {
        self.ports
            .iter()
            .find(|p| p.transport == transport && p.contains(port))
    }

    /// Checks every schema rule and returns all problems found.
    pub fn validate(&self) -> Result<(), Vec<Issue>> {
        let mut issues = Vec::new();

        if self.schema < 1 || self.schema > SCHEMA_VERSION {
            issues.push(Issue::UnsupportedSchema {
                found: i64::from(self.schema),
            });
        }
        if let Err(reason) = check_slug(&self.id, MAX_ID_LEN) {
            issues.push(Issue::InvalidId {
                id: self.id.clone(),
                reason,
            });
        }
        if self.name.trim().is_empty() {
            issues.push(Issue::EmptyName);
        }
        if self.revision == 0 {
            issues.push(Issue::ZeroRevision);
        }

        self.validate_ports(&mut issues);
        self.validate_routing(&mut issues);
        self.validate_extra(&mut issues);
        self.validate_outbound(&mut issues);
        self.validate_srv_and_join(&mut issues);
        self.validate_sources(&mut issues);

        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }

    fn validate_ports(&self, issues: &mut Vec<Issue>) {
        if self.ports.is_empty() {
            issues.push(Issue::NoPorts);
            return;
        }
        if !self.ports.iter().any(|p| p.required) {
            issues.push(Issue::NoRequiredPort);
        }

        for (index, port) in self.ports.iter().enumerate() {
            if let Err(reason) = check_slug(&port.name, MAX_PORT_NAME_LEN) {
                issues.push(Issue::InvalidPortName {
                    index,
                    name: port.name.clone(),
                    reason,
                });
            }
            if self.user_ports {
                if port.port != 0 {
                    issues.push(Issue::UserPortNotZero {
                        index,
                        port: port.port,
                    });
                }
                if port.count != 1 {
                    issues.push(Issue::UserPortCount {
                        index,
                        count: port.count,
                    });
                }
            } else {
                if port.port == 0 {
                    issues.push(Issue::PortZero { index });
                }
                if port.count == 0 {
                    issues.push(Issue::CountZero { index });
                } else if port.last() > u32::from(u16::MAX) {
                    issues.push(Issue::PortRangeOverflow {
                        index,
                        port: port.port,
                        count: port.count,
                    });
                }
            }
            if let Some(needed) = port.validation.transport() {
                if needed != port.transport {
                    issues.push(Issue::TransportMismatch {
                        index,
                        field: "validation",
                        value: kebab(&port.validation),
                        needs: needed,
                    });
                }
            }
            if let Some(needed) = port.probe.transport() {
                if needed != port.transport {
                    issues.push(Issue::TransportMismatch {
                        index,
                        field: "probe",
                        value: kebab(&port.probe),
                        needs: needed,
                    });
                }
            }
            if let Some(idle) = port.udp_idle {
                if port.transport != Transport::Udp {
                    issues.push(Issue::UdpIdleOnTcp { index });
                } else if !(UDP_IDLE_MIN..=UDP_IDLE_MAX).contains(&idle) {
                    issues.push(Issue::UdpIdleOutOfRange {
                        index,
                        seconds: idle.as_secs(),
                    });
                }
            }
        }

        for (second, b) in self.ports.iter().enumerate() {
            for (first, a) in self.ports.iter().enumerate().take(second) {
                if a.transport != b.transport {
                    continue;
                }
                let overlaps = if self.user_ports {
                    true
                } else {
                    a.count > 0
                        && b.count > 0
                        && u32::from(a.port) <= b.last()
                        && u32::from(b.port) <= a.last()
                };
                if overlaps {
                    issues.push(Issue::PortOverlap {
                        first,
                        second,
                        transport: a.transport,
                    });
                }
            }
        }
    }

    fn validate_extra(&self, issues: &mut Vec<Issue>) {
        if self.web && (self.extra_of.is_empty() || !matches!(self.ports.as_slice(), [p] if p.transport == Transport::Tcp)) {
            issues.push(Issue::WebNotOneTcpPort);
        }
        if self.extra_of.is_empty() {
            return;
        }
        for id in self.extra_of.iter().filter(|id| *id != ANY_GAME) {
            if let Err(reason) = check_slug(id, MAX_ID_LEN) {
                issues.push(Issue::InvalidId {
                    id: id.clone(),
                    reason,
                });
            }
        }
        let first = self.ports.first().map(|p| p.port);
        let one_port = self
            .ports
            .iter()
            .all(|p| Some(p.port) == first && p.count == 1 && p.required);
        if self.routing != Routing::Port
            || self.matching_ports
            || self.user_ports
            || self.outbound_via_tunnel
            || !one_port
        {
            issues.push(Issue::ExtraNotOnePort);
        }
    }

    fn validate_routing(&self, issues: &mut Vec<Issue>) {
        if self.matching_ports && self.port_layout == Some(PortLayout::Independent) {
            issues.push(Issue::MatchingPortsWithIndependentLayout);
        }
        if self.routing != Routing::Port {
            if self.user_ports {
                issues.push(Issue::HandshakeRoutingWithUserPorts);
            }
            let game_tcp: Vec<&Port> = self
                .ports
                .iter()
                .filter(|p| p.transport == Transport::Tcp && p.name == "game")
                .collect();
            let ok = match game_tcp.as_slice() {
                [only] => only.count == 1 && only.required,
                _ => false,
            };
            if !ok {
                issues.push(Issue::HandshakeRoutingNeedsOneTcpGamePort);
            }
        }
        if self.routing == Routing::BedrockNethernet {
            let udp: Vec<&Port> = self
                .ports
                .iter()
                .filter(|p| p.transport == Transport::Udp)
                .collect();
            if !matches!(udp.as_slice(), [only] if only.count == 1 && only.required) {
                issues.push(Issue::NethernetNeedsOneUdpPort);
            }
        }
    }

    fn validate_outbound(&self, issues: &mut Vec<Issue>) {
        if !self.outbound_exclude.is_empty() && !self.outbound_via_tunnel {
            issues.push(Issue::OutboundExcludeWithoutOutbound);
        }
        for (i, set) in self.outbound_exclude.iter().enumerate() {
            if self.outbound_exclude[..i].contains(set) {
                issues.push(Issue::DuplicateOutboundExclude { name: kebab(set) });
            }
        }
    }

    fn validate_srv_and_join(&self, issues: &mut Vec<Issue>) {
        if let Some(srv) = &self.srv {
            match parse_srv(srv) {
                Err(reason) => issues.push(Issue::InvalidSrv {
                    srv: srv.clone(),
                    reason,
                }),
                Ok(transport) => {
                    if !self.ports.iter().any(|p| p.transport == transport) {
                        issues.push(Issue::SrvTransportMissing {
                            srv: srv.clone(),
                            transport,
                        });
                    }
                }
            }
        }
        if let Some(join) = &self.join {
            let port_implied = self.srv.is_some()
                || self.matching_ports
                || self.routing != Routing::Port;
            if join.address == JoinAddress::Host && !port_implied {
                issues.push(Issue::JoinHostNeedsDefaultPort);
            }
            if let Some(help) = &join.help {
                if !is_http_url(help) {
                    issues.push(Issue::InvalidUrl {
                        field: "join.help",
                        value: help.clone(),
                    });
                }
            }
        }
    }

    fn validate_sources(&self, issues: &mut Vec<Issue>) {
        for source in &self.sources {
            if looks_like_url(source) {
                if !is_http_url(source) {
                    issues.push(Issue::InvalidUrl {
                        field: "sources",
                        value: source.clone(),
                    });
                }
            } else if source.trim().is_empty() {
                issues.push(Issue::EmptySource);
            }
        }
    }

    /// Non-fatal findings a reviewer should look at, such as a port equal to
    /// a known admin-port default (4.8).
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        for (index, port) in self.ports.iter().enumerate() {
            for &(admin_port, transport, what) in ADMIN_PORTS {
                if port.transport == transport && port.contains(admin_port) {
                    warnings.push(Warning::AdminPort {
                        index,
                        port: admin_port,
                        transport,
                        what,
                    });
                }
            }
        }
        warnings
    }
}

/// Known admin-port defaults. They are believed, not checked
/// against each program; a hit is only a prompt for review, never an error.
pub const ADMIN_PORTS: &[(u16, Transport, &str)] = &[
    (25575, Transport::Tcp, "RCON default (Minecraft, Palworld)"),
    (7878, Transport::Tcp, "TShock REST API default"),
    (8212, Transport::Tcp, "Palworld REST API default"),
];

/// Lowercase letters, digits and single inner hyphens.
fn check_slug(value: &str, max_len: usize) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("must not be empty");
    }
    if value.len() > max_len {
        return Err("is too long");
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("may contain only lowercase ASCII letters, digits and hyphens");
    }
    if value.starts_with('-') || value.ends_with('-') || value.contains("--") {
        return Err("must not start or end with a hyphen or contain two hyphens in a row");
    }
    Ok(())
}

/// `_service._tcp` or `_service._udp`, service label per RFC 6335 style
/// (letters, digits, inner hyphens, at most 15 characters).
fn parse_srv(srv: &str) -> Result<Transport, &'static str> {
    let (service, proto) = srv
        .split_once('.')
        .ok_or("must look like `_service._tcp` or `_service._udp`")?;
    let transport = match proto {
        "_tcp" => Transport::Tcp,
        "_udp" => Transport::Udp,
        _ => return Err("protocol label must be `_tcp` or `_udp`"),
    };
    let name = service
        .strip_prefix('_')
        .ok_or("service label must start with `_`")?;
    if name.is_empty() || name.len() > 15 {
        return Err("service name must be 1 to 15 characters");
    }
    check_slug(name, 15)
        .map_err(|_| "service name may contain only lowercase letters, digits and inner hyphens")?;
    Ok(transport)
}

fn looks_like_url(value: &str) -> bool {
    value.contains("://")
}

fn is_http_url(value: &str) -> bool {
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    match rest {
        Some(rest) => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            !host.is_empty() && !value.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

/// The file-format spelling of a unit enum value, for messages.
fn kebab<T: Serialize>(value: &T) -> String {
    match toml::Value::try_from(value) {
        Ok(toml::Value::String(s)) => s,
        _ => "?".to_owned(),
    }
}

/// A rule broken by a profile. `index` fields count `[[ports]]` entries from 0.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Issue {
    /// `schema` is newer than this build supports, or not a valid version.
    UnsupportedSchema {
        /// The declared value.
        found: i64,
    },
    /// `id` is not a valid identifier.
    InvalidId {
        /// The id.
        id: String,
        /// Why.
        reason: &'static str,
    },
    /// `id` does not equal the file name.
    IdMismatch {
        /// The id in the file.
        id: String,
        /// The file name without extension.
        file_stem: String,
    },
    /// `name` is empty.
    EmptyName,
    /// `revision` is 0.
    ZeroRevision,
    /// An `extra_of` profile with more than one port number, or with
    /// settings only a game can have.
    ExtraNotOnePort,
    /// A `web` profile that is not an extra with one TCP port.
    WebNotOneTcpPort,
    /// `ports` is empty.
    NoPorts,
    /// Every port is optional.
    NoRequiredPort,
    /// A port's `name` is not a valid role name.
    InvalidPortName {
        /// Port entry index.
        index: usize,
        /// The name.
        name: String,
        /// Why.
        reason: &'static str,
    },
    /// `port = 0` outside a `user_ports` profile.
    PortZero {
        /// Port entry index.
        index: usize,
    },
    /// A `user_ports` profile with a non-zero `port`.
    UserPortNotZero {
        /// Port entry index.
        index: usize,
        /// The port.
        port: u16,
    },
    /// A `user_ports` profile with `count` other than 1.
    UserPortCount {
        /// Port entry index.
        index: usize,
        /// The count.
        count: u16,
    },
    /// `count = 0`.
    CountZero {
        /// Port entry index.
        index: usize,
    },
    /// `port + count - 1` exceeds 65535.
    PortRangeOverflow {
        /// Port entry index.
        index: usize,
        /// First port.
        port: u16,
        /// Count.
        count: u16,
    },
    /// Two entries cover the same port number on the same transport.
    PortOverlap {
        /// Earlier entry index.
        first: usize,
        /// Later entry index.
        second: usize,
        /// Shared transport.
        transport: Transport,
    },
    /// A validator or probe used on the wrong transport.
    TransportMismatch {
        /// Port entry index.
        index: usize,
        /// `validation` or `probe`.
        field: &'static str,
        /// The validator or probe name.
        value: String,
        /// The transport it requires.
        needs: Transport,
    },
    /// `udp_idle` on a TCP port.
    UdpIdleOnTcp {
        /// Port entry index.
        index: usize,
    },
    /// `udp_idle` outside the accepted range.
    UdpIdleOutOfRange {
        /// Port entry index.
        index: usize,
        /// The value in seconds.
        seconds: u64,
    },
    /// `matching_ports = true` with `port_layout = "independent"`.
    MatchingPortsWithIndependentLayout,
    /// Hostname routing without exactly one required, single-port TCP entry
    /// named `game`.
    HandshakeRoutingNeedsOneTcpGamePort,
    /// Hostname routing with `user_ports = true`.
    HandshakeRoutingWithUserPorts,
    /// `routing = "bedrock-nethernet"` without exactly one UDP entry, required
    /// and of one port.
    NethernetNeedsOneUdpPort,
    /// `outbound_exclude` set while `outbound_via_tunnel` is false.
    OutboundExcludeWithoutOutbound,
    /// The same name listed twice in `outbound_exclude`.
    DuplicateOutboundExclude {
        /// The name.
        name: String,
    },
    /// `srv` is malformed.
    InvalidSrv {
        /// The value.
        srv: String,
        /// Why.
        reason: &'static str,
    },
    /// `srv` names a transport no port uses.
    SrvTransportMissing {
        /// The value.
        srv: String,
        /// The transport it names.
        transport: Transport,
    },
    /// `join.address = "host"` although nothing lets the player omit the port.
    JoinHostNeedsDefaultPort,
    /// A URL that is not an absolute http(s) URL.
    InvalidUrl {
        /// Field name.
        field: &'static str,
        /// The value.
        value: String,
    },
    /// An empty entry in `sources`.
    EmptySource,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Issue::UnsupportedSchema { found } => write!(
                f,
                "schema = {found} is not supported: this build understands schema 1 to {SCHEMA_VERSION}"
            ),
            Issue::InvalidId { id, reason } => write!(f, "id `{id}` {reason}"),
            Issue::IdMismatch { id, file_stem } => {
                write!(f, "id `{id}` must equal the file name `{file_stem}`")
            }
            Issue::EmptyName => f.write_str("name must not be empty"),
            Issue::ZeroRevision => f.write_str("revision must be at least 1"),
            Issue::ExtraNotOnePort => f.write_str(
                "an `extra_of` profile is one port number, without a game's other settings",
            ),
            Issue::WebNotOneTcpPort => f.write_str("a `web` profile is an extra with one TCP port"),
            Issue::NoPorts => f.write_str("ports must have at least one entry"),
            Issue::NoRequiredPort => f.write_str("at least one port must be required"),
            Issue::InvalidPortName { index, name, reason } => {
                write!(f, "ports[{index}]: name `{name}` {reason}")
            }
            Issue::PortZero { index } => write!(
                f,
                "ports[{index}]: port must be 1 to 65535 (0 is allowed only with user_ports = true)"
            ),
            Issue::UserPortNotZero { index, port } => write!(
                f,
                "ports[{index}]: port is {port} but user_ports = true requires port = 0"
            ),
            Issue::UserPortCount { index, count } => write!(
                f,
                "ports[{index}]: count is {count} but user_ports = true requires count = 1"
            ),
            Issue::CountZero { index } => write!(f, "ports[{index}]: count must be at least 1"),
            Issue::PortRangeOverflow { index, port, count } => write!(
                f,
                "ports[{index}]: port {port} with count {count} runs past 65535"
            ),
            Issue::PortOverlap { first, second, transport } => write!(
                f,
                "ports[{first}] and ports[{second}] overlap on {transport}"
            ),
            Issue::TransportMismatch { index, field, value, needs } => write!(
                f,
                "ports[{index}]: {field} `{value}` works only on {needs} ports"
            ),
            Issue::UdpIdleOnTcp { index } => {
                write!(f, "ports[{index}]: udp_idle is only meaningful on udp ports")
            }
            Issue::UdpIdleOutOfRange { index, seconds } => write!(
                f,
                "ports[{index}]: udp_idle of {seconds}s is outside {}s to {}s",
                UDP_IDLE_MIN.as_secs(),
                UDP_IDLE_MAX.as_secs()
            ),
            Issue::MatchingPortsWithIndependentLayout => f.write_str(
                "matching_ports = true cannot be combined with port_layout = \"independent\"",
            ),
            Issue::HandshakeRoutingNeedsOneTcpGamePort => f.write_str(
                "hostname routing needs exactly one required tcp port entry named \"game\" with count = 1",
            ),
            Issue::HandshakeRoutingWithUserPorts => {
                f.write_str("hostname routing cannot be used with user_ports = true")
            }
            Issue::NethernetNeedsOneUdpPort => f.write_str(
                "routing = \"bedrock-nethernet\" needs exactly one udp port entry, required and with count = 1",
            ),
            Issue::OutboundExcludeWithoutOutbound => {
                f.write_str("outbound_exclude is set but outbound_via_tunnel is false")
            }
            Issue::DuplicateOutboundExclude { name } => {
                write!(f, "outbound_exclude lists `{name}` more than once")
            }
            Issue::InvalidSrv { srv, reason } => write!(f, "srv `{srv}`: {reason}"),
            Issue::SrvTransportMissing { srv, transport } => {
                write!(f, "srv `{srv}` names {transport} but no port uses {transport}")
            }
            Issue::JoinHostNeedsDefaultPort => f.write_str(
                "join.address = \"host\" needs srv, matching_ports or hostname routing so players can omit the port",
            ),
            Issue::InvalidUrl { field, value } => {
                write!(f, "{field}: `{value}` is not an absolute http(s) URL")
            }
            Issue::EmptySource => f.write_str("sources must not contain empty entries"),
        }
    }
}

/// A non-fatal finding from [`Profile::warnings`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// A port entry covers a known admin-port default.
    AdminPort {
        /// Port entry index.
        index: usize,
        /// The admin port.
        port: u16,
        /// Its transport.
        transport: Transport,
        /// What usually listens there.
        what: &'static str,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Warning::AdminPort { index, port, transport, what } => write!(
                f,
                "ports[{index}] covers {transport} {port}, a known admin port ({what}); admin ports must never be in a profile"
            ),
        }
    }
}

/// Errors from parsing, validating and loading profiles.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The TOML is malformed or does not match the schema (unknown field,
    /// wrong type, unknown validator name, ...).
    Parse {
        /// File name or other label.
        origin: String,
        /// The TOML error, with line and column.
        source: Box<toml::de::Error>,
    },
    /// The profile parsed but breaks one or more schema rules.
    Invalid {
        /// File name or other label.
        origin: String,
        /// Every rule broken.
        issues: Vec<Issue>,
    },
    /// Two profiles in one registry share an id.
    DuplicateId {
        /// The id.
        id: String,
    },
    /// Reading a profile directory failed.
    Io {
        /// The path being read.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// A file name in a profile directory is not valid UTF-8.
    BadFileName {
        /// The path.
        path: PathBuf,
    },
    /// Serialising the JSON export failed.
    Export(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Parse { origin, source } => write!(f, "{origin}: {source}"),
            Error::Invalid { origin, issues } => {
                write!(f, "{origin}: invalid profile")?;
                for issue in issues {
                    write!(f, "\n  - {issue}")?;
                }
                Ok(())
            }
            Error::DuplicateId { id } => write!(f, "profile id `{id}` appears more than once"),
            Error::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Error::BadFileName { path } => {
                write!(f, "{}: file name is not valid UTF-8", path.display())
            }
            Error::Export(message) => write!(f, "JSON export failed: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Parse { source, .. } => Some(source.as_ref()),
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// `udp_idle` as `"<integer><s|m|h>"`.
mod duration_opt {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(d) => s.collect_str(&format_args!("{}s", d.as_secs())),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
        let text = String::deserialize(d)?;
        parse(&text).map(Some).map_err(serde::de::Error::custom)
    }

    pub fn parse(text: &str) -> Result<Duration, String> {
        let bad = || format!("`{text}` is not a duration like \"30s\", \"5m\" or \"1h\"");
        let split = text.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
        let (digits, unit) = text.split_at(split);
        if digits.is_empty() {
            return Err(bad());
        }
        let n: u64 = digits.parse().map_err(|_| bad())?;
        let factor = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            _ => return Err(bad()),
        };
        n.checked_mul(factor)
            .map(Duration::from_secs)
            .ok_or_else(bad)
    }
}
