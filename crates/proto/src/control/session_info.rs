//! `SessionInfo`: the tunnel list the PoP gives the agent. The PoP
//! is the agent's source of truth for its tunnels.
//!
//! Body (after the type byte), all big-endian:
//!
//! | Field | Size | Notes |
//! |---|---|---|
//! | `format` | u8 | [`SESSION_INFO_FORMAT`] (1). Bumped only for incompatible changes. |
//! | `config_version` | u64 | The PoP's config version for this agent's tunnels |
//! | `page` | u16 | 0-based page index |
//! | `pages` | u16 | Total pages for this `config_version` (at least 1) |
//! | endpoints | list | [`EndpointRecord`]s, see [`super::List`] |
//! | pools | list | [`PoolAddress`]es covering every PoP address of the pools used |
//! | bans | list | [`PlayerRecord`]s: players the agent must refuse. Absent from older PoPs |
//! | guarded | list | [`EndpointRecord`]s of tunnels with [`ENDPOINT_ALLOW_ONLY`]. Not among the endpoints above, so that an agent too old to keep strangers out does not serve them. Absent from older PoPs |
//! | allowed | list | [`PlayerRecord`]s: the only players the agent lets in to those. Absent from older PoPs |
//!
//! The agent asks for pages with `SessionInfoRequest` and asks again for any
//! page it is missing; the PoP may also send page 0 unsolicited after the
//! session is confirmed. A `KeepaliveAck` with a different `config_version`
//! tells the agent to refetch. To find the tunnel for an inner packet the
//! agent maps the inner destination address to a pool (pool records), then
//! looks up `(pool, protocol, port)` in the endpoint records.

use super::list::{List, Record, Sealed};
use crate::wire::{Reader, Writer};
use crate::{DecodeError, EncodeError};
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Current `SessionInfo` body format.
pub const SESSION_INFO_FORMAT: u8 = 1;

/// `EndpointRecord::flags` bit: the endpoint is hostname-routed (shared
/// Minecraft Java port). Players connect to `public_port`; the PoP's relay
/// terminates those connections and opens its own to `(pool address,
/// alias_port)`, so inner packets for this endpoint arrive at `alias_port`.
pub const ENDPOINT_HOSTNAME_ROUTED: u16 = 1 << 0;
/// `EndpointRecord::flags` bit: the tunnel's effective mesh setting (plan
/// and tunnel toggle resolved by the control plane). Without it players reach the tunnel only through PoPs that
/// hold the agent's link.
pub const ENDPOINT_MESH: u16 = 1 << 1;
/// `EndpointRecord::flags` bit: the tunnel's game profile is known to work
/// with PROXY protocol v2. A hint for the agent's
/// `status`/`doctor` output; the agent's local config still
/// decides whether a header is sent.
pub const ENDPOINT_PROXY_V2: u16 = 1 << 2;
/// `EndpointRecord::flags` bit: only the tunnel's allowed players may join.
/// Holds with an empty list too.
pub const ENDPOINT_ALLOW_ONLY: u16 = 1 << 3;
/// Not the game's own port but an extra one of the tunnel, such as a voice
/// mod's. `profile` is then the extra's; a tunnel has each at most once per
/// transport.
pub const ENDPOINT_EXTRA: u16 = 1 << 4;
/// An extra port with a web page. Also [`ENDPOINT_HOSTNAME_ROUTED`]: browsers
/// connect to a PoP, and each connection it makes to `alias_port` holds an
/// encrypted stream ([`crate::stream`]) with the HTTP inside.
pub const ENDPOINT_WEB: u16 = 1 << 5;

/// Width of [`EndpointRecord::profile`] on the wire (the profile id limit of
/// crates/profiles).
pub const PROFILE_ID_LEN: usize = 64;
/// Width of [`EndpointRecord::label`] on the wire (one DNS label).
pub const LABEL_LEN: usize = 63;
/// Width of [`EndpointRecord::domain`] on the wire (the length limit of a
/// player domain in the control plane).
pub const DOMAIN_LEN: usize = 63;

/// First revision of the endpoint record (format 1 as first shipped): the
/// fields up to `flags`. Readers accept this stride and default the rest.
pub const ENDPOINT_RECORD_V1_LEN: usize = 21;

/// Fixed-width ASCII text in a record: zero-padded on the wire, at most `N`
/// visible ASCII bytes (`0x21..=0x7e`), no NUL inside.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FixedText<const N: usize> {
    len: u8,
    bytes: [u8; N],
}

impl<const N: usize> FixedText<N> {
    /// Empty text.
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; N],
    };

    /// Text from `s`; fails if longer than `N` or not visible ASCII.
    pub fn new(s: &str) -> Result<Self, EncodeError> {
        let b = s.as_bytes();
        if b.len() > N || N > u8::MAX as usize {
            return Err(EncodeError::Invalid("record text too long"));
        }
        if !b.iter().all(|c| (0x21..=0x7e).contains(c)) {
            return Err(EncodeError::Invalid("record text not visible ASCII"));
        }
        let mut bytes = [0u8; N];
        if let Some(dst) = bytes.get_mut(..b.len()) {
            dst.copy_from_slice(b);
        }
        Ok(Self {
            len: b.len() as u8,
            bytes,
        })
    }

    /// Like [`FixedText::new`], but cuts overlong text and replaces bytes
    /// that are not visible ASCII with `?` (for display-only fields).
    pub fn lossy(s: &str) -> Self {
        let mut bytes = [0u8; N];
        let mut len = 0usize;
        for (dst, c) in bytes.iter_mut().zip(s.bytes()) {
            *dst = if (0x21..=0x7e).contains(&c) { c } else { b'?' };
            len += 1;
        }
        Self {
            len: len.min(u8::MAX as usize) as u8,
            bytes,
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        let b = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
        // Only visible ASCII is ever stored.
        core::str::from_utf8(b).unwrap_or("")
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let raw = r.bytes(N)?;
        let len = raw.iter().position(|&c| c == 0).unwrap_or(N);
        let (text, pad) = raw.split_at(len);
        if !text.iter().all(|c| (0x21..=0x7e).contains(c)) || pad.iter().any(|&c| c != 0) {
            return Err(DecodeError::Invalid("record text"));
        }
        let mut bytes = [0u8; N];
        if let Some(dst) = bytes.get_mut(..len) {
            dst.copy_from_slice(text);
        }
        Ok(Self {
            len: len as u8,
            bytes,
        })
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.put(&self.bytes)
    }
}

impl<const N: usize> Default for FixedText<N> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<const N: usize> fmt::Debug for FixedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for FixedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One public endpoint (or block of consecutive ports) of a tunnel, with
/// what the agent needs to serve the tunnel without the control plane.
///
/// Wire layout (211 bytes; the first 21 are revision 1, the first 148
/// revision 2; readers accept both and default the rest):
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 8 | `tunnel_id` |
/// | 8 | 4 | `pool_id` |
/// | 12 | 1 | `proto` |
/// | 13 | 2 | `public_port` |
/// | 15 | 2 | `port_count` |
/// | 17 | 2 | `alias_port` |
/// | 19 | 2 | `flags` |
/// | 21 | 64 | `profile` (zero-padded ASCII) |
/// | 85 | 63 | `label` (zero-padded ASCII) |
/// | 148 | 63 | `domain` (zero-padded ASCII) |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EndpointRecord {
    /// Tunnel id from the config snapshot.
    pub tunnel_id: u64,
    /// IP pool the endpoint is served on.
    pub pool_id: u32,
    /// IP protocol number (6 TCP, 17 UDP).
    pub proto: u8,
    /// First public port (for hostname-routed endpoints: the shared port
    /// players connect to).
    pub public_port: u16,
    /// Number of consecutive ports starting at `public_port` (at least 1).
    pub port_count: u16,
    /// Hostname-routed endpoints only: the port the PoP's relay connects to,
    /// which is the inner destination port the agent sees for this tunnel.
    /// The agent serves it exactly like `public_port` (same local target).
    /// Zero, and to be ignored, on port-routed endpoints.
    pub alias_port: u16,
    /// `ENDPOINT_*` bits; unknown bits must be ignored.
    pub flags: u16,
    /// The tunnel's game profile id (crates/profiles), e.g. `minecraft-java`,
    /// or the extra's ([`ENDPOINT_EXTRA`]).
    pub profile: FixedText<PROFILE_ID_LEN>,
    /// The tunnel's hostname label, e.g. `cozy-otter`.
    pub label: FixedText<LABEL_LEN>,
    /// The player domain the label is under, e.g. `example.gg`.
    pub domain: FixedText<DOMAIN_LEN>,
}

impl EndpointRecord {
    /// A port-routed endpoint with no flags or texts.
    pub const fn new(tunnel_id: u64, pool_id: u32, proto: u8, public_port: u16, port_count: u16) -> Self {
        Self {
            tunnel_id,
            pool_id,
            proto,
            public_port,
            port_count,
            alias_port: 0,
            flags: 0,
            profile: FixedText::EMPTY,
            label: FixedText::EMPTY,
            domain: FixedText::EMPTY,
        }
    }

    /// Whether `(proto, port)` falls in this endpoint's public port range.
    pub fn matches(&self, proto: u8, port: u16) -> bool {
        proto == self.proto
            && port >= self.public_port
            && u32::from(port) < u32::from(self.public_port) + u32::from(self.port_count)
    }

    /// Whether the endpoint is hostname-routed (shared port, alias port).
    pub fn is_hostname_routed(&self) -> bool {
        self.flags & ENDPOINT_HOSTNAME_ROUTED != 0
    }

    /// Whether mesh is on for the tunnel.
    pub fn mesh(&self) -> bool {
        self.flags & ENDPOINT_MESH != 0
    }

    /// Whether the profile is known to work with PROXY protocol v2.
    pub fn proxy_v2_hint(&self) -> bool {
        self.flags & ENDPOINT_PROXY_V2 != 0
    }

    /// [`ENDPOINT_EXTRA`].
    pub const fn is_extra(&self) -> bool {
        self.flags & ENDPOINT_EXTRA != 0
    }

    /// [`ENDPOINT_WEB`].
    pub const fn is_web(&self) -> bool {
        self.flags & ENDPOINT_WEB != 0
    }

    /// Whether an inner packet with destination port `port` (and protocol
    /// `proto`) belongs to this endpoint, and if so its offset from
    /// `public_port`, which the agent adds to the local target's port.
    ///
    /// Port-routed endpoints serve `public_port .. public_port +
    /// port_count`. Hostname-routed endpoints serve only `alias_port`
    /// (offset 0): the shared port itself never reaches the agent, because
    /// the PoP relays those connections to the alias.
    pub fn serves(&self, proto: u8, port: u16) -> Option<u16> {
        if proto != self.proto {
            return None;
        }
        if self.is_hostname_routed() {
            return (self.alias_port != 0 && port == self.alias_port).then_some(0);
        }
        self.matches(proto, port)
            .then(|| port.wrapping_sub(self.public_port))
    }

    /// The inner destination port that reaches the first port of this
    /// endpoint: `alias_port` for hostname-routed endpoints, else
    /// `public_port`.
    pub fn inner_port(&self) -> u16 {
        if self.is_hostname_routed() && self.alias_port != 0 {
            self.alias_port
        } else {
            self.public_port
        }
    }
}

impl Sealed for EndpointRecord {}
impl Record for EndpointRecord {
    const WIRE_LEN: usize = ENDPOINT_RECORD_V1_LEN + PROFILE_ID_LEN + LABEL_LEN + DOMAIN_LEN;
    const MIN_WIRE_LEN: usize = ENDPOINT_RECORD_V1_LEN;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let mut rec = Self {
            tunnel_id: r.u64()?,
            pool_id: r.u32()?,
            proto: r.u8()?,
            public_port: r.u16()?,
            port_count: r.u16()?,
            alias_port: r.u16()?,
            flags: r.u16()?,
            ..Self::default()
        };
        if rec.port_count == 0 {
            return Err(DecodeError::Invalid("endpoint port_count zero"));
        }
        if u32::from(rec.public_port) + u32::from(rec.port_count) > 65536 {
            return Err(DecodeError::Invalid("endpoint port range"));
        }
        // Later revisions' fields, present when the stride carries them.
        if r.remaining() >= PROFILE_ID_LEN + LABEL_LEN {
            rec.profile = FixedText::read(&mut r)?;
            rec.label = FixedText::read(&mut r)?;
        }
        if r.remaining() >= DOMAIN_LEN {
            rec.domain = FixedText::read(&mut r)?;
        }
        Ok(rec)
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        if self.port_count == 0 || u32::from(self.public_port) + u32::from(self.port_count) > 65536
        {
            return Err(EncodeError::Invalid("endpoint port range"));
        }
        let mut w = Writer::new(out);
        w.u64(self.tunnel_id)?;
        w.u32(self.pool_id)?;
        w.u8(self.proto)?;
        w.u16(self.public_port)?;
        w.u16(self.port_count)?;
        w.u16(self.alias_port)?;
        w.u16(self.flags)?;
        self.profile.write(&mut w)?;
        self.label.write(&mut w)?;
        self.domain.write(&mut w)
    }
}

/// One address of a pool, at some PoP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolAddress {
    /// Pool id.
    pub pool_id: u32,
    /// An IPv4 address in the pool.
    pub addr: Ipv4Addr,
}

impl Sealed for PoolAddress {}
impl Record for PoolAddress {
    const WIRE_LEN: usize = 8;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        Ok(Self {
            pool_id: r.u32()?,
            addr: Ipv4Addr::from(r.u32()?),
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        let mut w = Writer::new(out);
        w.u32(self.pool_id)?;
        w.u32(u32::from(self.addr))
    }
}

/// A player the host banned from a tunnel or lets in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlayerRecord {
    /// Tunnel id.
    pub tunnel_id: u64,
    /// The player's address; an IPv4 one is sent IPv4-mapped.
    pub addr: IpAddr,
}

impl Sealed for PlayerRecord {}
impl Record for PlayerRecord {
    const WIRE_LEN: usize = 24;

    fn read(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let tunnel_id = r.u64()?;
        let addr = (u128::from(r.u64()?) << 64) | u128::from(r.u64()?);
        Ok(Self {
            tunnel_id,
            addr: Ipv6Addr::from(addr).to_canonical(),
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<(), EncodeError> {
        let addr = match self.addr {
            IpAddr::V4(a) => a.to_ipv6_mapped(),
            IpAddr::V6(a) => a,
        };
        let mut w = Writer::new(out);
        w.u64(self.tunnel_id)?;
        w.put(&addr.octets())
    }
}

/// `SessionInfoRequest` (agent to PoP, MAC): ask for one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionInfoRequest {
    /// Page wanted (0-based).
    pub page: u16,
}

impl SessionInfoRequest {
    pub(crate) const BODY_LEN: usize = 2;

    pub(crate) fn decode_body(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self { page: r.u16()? })
    }

    pub(crate) fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u16(self.page)
    }
}

/// `SessionInfo` (PoP to agent, MAC): one page of the tunnel list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionInfo<'a> {
    /// Config version this page belongs to.
    pub config_version: u64,
    /// Page index.
    pub page: u16,
    /// Total pages.
    pub pages: u16,
    /// Endpoint records on this page.
    pub endpoints: List<'a, EndpointRecord>,
    /// Pool address records on this page.
    pub pools: List<'a, PoolAddress>,
    /// Ban records on this page.
    pub bans: List<'a, PlayerRecord>,
    /// Endpoint records of allow-only tunnels on this page.
    pub guarded: List<'a, EndpointRecord>,
    /// Allowed players on this page.
    pub allowed: List<'a, PlayerRecord>,
}

impl<'a> SessionInfo<'a> {
    /// Fixed bytes before the lists (format, version, page, pages).
    pub const FIXED_LEN: usize = 1 + 8 + 2 + 2;

    pub(crate) fn body_len(&self) -> usize {
        Self::FIXED_LEN
            + self.endpoints.encoded_len()
            + self.pools.encoded_len()
            + self.bans.encoded_len()
            + self.guarded.encoded_len()
            + self.allowed.encoded_len()
    }

    pub(crate) fn decode_body(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let format = r.u8()?;
        if format != SESSION_INFO_FORMAT {
            return Err(DecodeError::UnsupportedFormat(format));
        }
        let config_version = r.u64()?;
        let page = r.u16()?;
        let pages = r.u16()?;
        if pages == 0 || page >= pages {
            return Err(DecodeError::Invalid("session info page"));
        }
        let endpoints = List::decode(r)?;
        let pools = List::decode(r)?;
        let bans = List::decode_if_any(r)?;
        let guarded = List::decode_if_any(r)?;
        let allowed = List::decode_if_any(r)?;
        Ok(Self {
            config_version,
            page,
            pages,
            endpoints,
            pools,
            bans,
            guarded,
            allowed,
        })
    }

    pub(crate) fn encode_body(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.pages == 0 || self.page >= self.pages {
            return Err(EncodeError::Invalid("session info page"));
        }
        w.u8(SESSION_INFO_FORMAT)?;
        w.u64(self.config_version)?;
        w.u16(self.page)?;
        w.u16(self.pages)?;
        self.endpoints.encode(w)?;
        self.pools.encode(w)?;
        self.bans.encode(w)?;
        self.guarded.encode(w)?;
        self.allowed.encode(w)
    }
}

#[cfg(feature = "std")]
pub use owned::{
    paginate_session_info, EndpointMatch, SessionInfoPage, TunnelList, TunnelListAssembler,
    MAX_SESSION_INFO_PAGES,
};

#[cfg(feature = "std")]
mod owned {
    use super::*;
    use crate::control::ControlMessage;
    use std::collections::BTreeMap;

    /// Most pages one tunnel list may have. A PoP never sends more
    /// ([`paginate_session_info`] refuses), and the agent's
    /// [`TunnelListAssembler`] ignores pages that claim more, so a peer
    /// cannot make the agent hold more than this many pages (about 6 MB at
    /// the largest inner MTU). A page holds 7 endpoint records at a
    /// 1200-byte payload and 9 at the default inner MTU, so this allows
    /// about 20 000 endpoints per agent; plans cap tunnels far lower
    /// (`max_tunnels`).
    pub const MAX_SESSION_INFO_PAGES: u16 = 4096;

    /// An owned page, as produced by [`paginate_session_info`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SessionInfoPage {
        /// Config version.
        pub config_version: u64,
        /// Page index.
        pub page: u16,
        /// Total pages.
        pub pages: u16,
        /// Endpoints on this page.
        pub endpoints: Vec<EndpointRecord>,
        /// Pool addresses on this page.
        pub pools: Vec<PoolAddress>,
        /// Bans on this page.
        pub bans: Vec<PlayerRecord>,
        /// Endpoints of allow-only tunnels on this page.
        pub guarded: Vec<EndpointRecord>,
        /// Allowed players on this page.
        pub allowed: Vec<PlayerRecord>,
    }

    impl SessionInfoPage {
        /// Borrows the page as a message to encode.
        pub fn as_message(&self) -> ControlMessage<'_> {
            ControlMessage::SessionInfo(SessionInfo {
                config_version: self.config_version,
                page: self.page,
                pages: self.pages,
                endpoints: List::Slice(&self.endpoints),
                pools: List::Slice(&self.pools),
                bans: List::Slice(&self.bans),
                guarded: List::Slice(&self.guarded),
                allowed: List::Slice(&self.allowed),
            })
        }
    }

    /// Splits a tunnel list into pages whose control payload (type byte
    /// included) is at most `max_payload` bytes. Endpoints come first, then
    /// pool addresses, bans, the endpoints of allow-only tunnels and the
    /// allowed players, filling each page. Always returns at least one page.
    ///
    /// The PoP should use `max_payload` = the session's inner MTU (the
    /// default 1400 before probing), so a page fits any path the session
    /// works on.
    pub fn paginate_session_info(
        config_version: u64,
        endpoints: &[EndpointRecord],
        pools: &[PoolAddress],
        bans: &[PlayerRecord],
        allowed: &[PlayerRecord],
        max_payload: usize,
    ) -> Result<Vec<SessionInfoPage>, EncodeError> {
        let fixed = 1 + SessionInfo::FIXED_LEN + 5 * 3;
        let room = max_payload
            .checked_sub(fixed)
            .ok_or(EncodeError::Invalid("max_payload too small"))?;
        if room < EndpointRecord::WIRE_LEN {
            return Err(EncodeError::Invalid("max_payload too small"));
        }
        let empty = || SessionInfoPage {
            config_version,
            page: 0,
            pages: 0,
            endpoints: Vec::new(),
            pools: Vec::new(),
            bans: Vec::new(),
            guarded: Vec::new(),
            allowed: Vec::new(),
        };
        let mut pages = vec![empty()];
        let mut used = 0usize;
        let mut add = |len: usize, put: &dyn Fn(&mut SessionInfoPage)| {
            if used + len > room {
                pages.push(empty());
                used = 0;
            }
            used += len;
            if let Some(p) = pages.last_mut() {
                put(p);
            }
        };
        let (guarded, open): (Vec<&EndpointRecord>, Vec<&EndpointRecord>) = endpoints
            .iter()
            .partition(|e| e.flags & ENDPOINT_ALLOW_ONLY != 0);
        for e in open {
            add(EndpointRecord::WIRE_LEN, &|p| p.endpoints.push(*e));
        }
        for a in pools {
            add(PoolAddress::WIRE_LEN, &|p| p.pools.push(*a));
        }
        for b in bans {
            add(PlayerRecord::WIRE_LEN, &|p| p.bans.push(*b));
        }
        for e in guarded {
            add(EndpointRecord::WIRE_LEN, &|p| p.guarded.push(*e));
        }
        for a in allowed {
            add(PlayerRecord::WIRE_LEN, &|p| p.allowed.push(*a));
        }
        let total = u16::try_from(pages.len())
            .ok()
            .filter(|n| *n <= MAX_SESSION_INFO_PAGES)
            .ok_or(EncodeError::TooLong)?;
        for (i, p) in pages.iter_mut().enumerate() {
            p.page = i as u16;
            p.pages = total;
        }
        debug_assert!(pages
            .iter()
            .all(|p| p.as_message().encoded_len() <= max_payload));
        Ok(pages)
    }

    /// The complete tunnel list for one config version.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct TunnelList {
        /// Config version.
        pub config_version: u64,
        /// All endpoints, those of allow-only tunnels too
        /// ([`ENDPOINT_ALLOW_ONLY`]).
        pub endpoints: Vec<EndpointRecord>,
        /// All pool addresses.
        pub pools: Vec<PoolAddress>,
        /// Who may not join which tunnel.
        pub bans: Vec<PlayerRecord>,
        /// Who may join the allow-only ones.
        pub allowed: Vec<PlayerRecord>,
    }

    /// The endpoint an inner packet belongs to, from [`TunnelList::lookup`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct EndpointMatch<'a> {
        /// The endpoint.
        pub endpoint: &'a EndpointRecord,
        /// Offset of the packet's port from the endpoint's first port; the
        /// agent adds it to the local target's port (0 for an alias port).
        pub offset: u16,
    }

    impl TunnelList {
        /// The pool an inner destination address belongs to.
        pub fn pool_of(&self, addr: Ipv4Addr) -> Option<u32> {
            self.pools
                .iter()
                .find(|p| p.addr == addr)
                .map(|p| p.pool_id)
        }

        /// The endpoint an inner packet to `(addr, proto, port)` belongs to:
        /// the address gives the pool, then `(pool, proto, port)` is matched
        /// with [`EndpointRecord::serves`] (port ranges for port-routed
        /// endpoints, the alias port for hostname-routed ones).
        pub fn lookup(&self, addr: Ipv4Addr, proto: u8, port: u16) -> Option<EndpointMatch<'_>> {
            let pool = self.pool_of(addr)?;
            self.endpoints
                .iter()
                .filter(|e| e.pool_id == pool)
                .find_map(|e| {
                    e.serves(proto, port).map(|offset| EndpointMatch {
                        endpoint: e,
                        offset,
                    })
                })
        }
    }

    /// Collects `SessionInfo` pages on the agent until a full list for one
    /// config version is present. Pages of a newer config version discard
    /// older partial state; pages of an older version are ignored, as are
    /// pages claiming more than [`MAX_SESSION_INFO_PAGES`]. Memory grows
    /// only with pages actually received.
    #[derive(Clone, Debug, Default)]
    pub struct TunnelListAssembler {
        config_version: Option<u64>,
        pages: u16,
        got: BTreeMap<u16, SessionInfoPage>,
    }

    impl TunnelListAssembler {
        /// An empty assembler.
        pub fn new() -> Self {
            Self::default()
        }

        /// Adds a received page. Returns the complete list once every page
        /// of its config version has arrived.
        pub fn add(&mut self, info: &SessionInfo<'_>) -> Option<TunnelList> {
            if info.pages == 0 || info.pages > MAX_SESSION_INFO_PAGES || info.page >= info.pages {
                return None;
            }
            match self.config_version {
                Some(v) if info.config_version < v => return None,
                Some(v) if info.config_version == v && self.pages == info.pages => {}
                _ => {
                    self.config_version = Some(info.config_version);
                    self.pages = info.pages;
                    self.got.clear();
                }
            }
            self.got.insert(
                info.page,
                SessionInfoPage {
                    config_version: info.config_version,
                    page: info.page,
                    pages: info.pages,
                    endpoints: info.endpoints.to_vec(),
                    pools: info.pools.to_vec(),
                    bans: info.bans.to_vec(),
                    guarded: info.guarded.to_vec(),
                    allowed: info.allowed.to_vec(),
                },
            );
            if self.got.len() == usize::from(self.pages) {
                let mut list = TunnelList {
                    config_version: info.config_version,
                    ..TunnelList::default()
                };
                for p in self.got.values() {
                    list.endpoints.extend_from_slice(&p.endpoints);
                    // Whatever its flags say: its place says it too.
                    list.endpoints
                        .extend(p.guarded.iter().map(|e| EndpointRecord {
                            flags: e.flags | ENDPOINT_ALLOW_ONLY,
                            ..*e
                        }));
                    list.pools.extend_from_slice(&p.pools);
                    list.bans.extend_from_slice(&p.bans);
                    list.allowed.extend_from_slice(&p.allowed);
                }
                return Some(list);
            }
            None
        }

        /// Pages still missing for the current config version (ask for these
        /// with `SessionInfoRequest`).
        pub fn missing_pages(&self) -> Vec<u16> {
            (0..self.pages)
                .filter(|p| !self.got.contains_key(p))
                .collect()
        }

        /// The config version being assembled.
        pub fn config_version(&self) -> Option<u64> {
            self.config_version
        }
    }
}
