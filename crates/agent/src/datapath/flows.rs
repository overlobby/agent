//! Per-flow state for the reply path.
//!
//! A flow is one player talking to one public endpoint. The agent records
//! which link the flow last arrived on, because replies must leave on that
//! link, and which public address the player used, because with mesh that
//! may be any PoP's address and the reply must come from exactly it.
//! Everything here grows from untrusted input, so it is bounded per tunnel
//! and in total, and idle flows expire.

use std::collections::HashMap;
use std::net::SocketAddrV4;

use crate::time::Ms;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub player: SocketAddrV4,
    pub public: SocketAddrV4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub tunnel_id: u64,
    /// PoP id of the link the flow's latest packet arrived on.
    pub link: u16,
    pub created: Ms,
    pub last_seen: Ms,
    pub packets_in: u64,
    pub packets_out: u64,
}

/// Distinct player addresses per tunnel, from a flow table's entries.
pub fn players_by_tunnel<'a>(flows: impl Iterator<Item = (&'a FlowKey, &'a Flow)>) -> std::collections::HashMap<u64, usize> {
    let mut seen: std::collections::HashSet<(u64, std::net::Ipv4Addr)> = std::collections::HashSet::new();
    let mut out = std::collections::HashMap::new();
    for (k, f) in flows {
        if seen.insert((f.tunnel_id, *k.player.ip())) {
            *out.entry(f.tunnel_id).or_insert(0) += 1;
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_total: usize,
    pub max_per_tunnel: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_total: 65_536,
            max_per_tunnel: 8_192,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Existing,
    New,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableFull;

#[derive(Debug, Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    per_tunnel: HashMap<u64, usize>,
    limits: Limits,
}

impl FlowTable {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn count_for(&self, tunnel_id: u64) -> usize {
        self.per_tunnel.get(&tunnel_id).copied().unwrap_or(0)
    }

    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&FlowKey, &Flow)> {
        self.flows.iter()
    }

    /// Records an inbound packet. A new flow needs room in its tunnel and in
    /// the table.
    pub fn inbound(
        &mut self,
        key: FlowKey,
        tunnel_id: u64,
        link: u16,
        now: Ms,
    ) -> Result<Admit, TableFull> {
        if let Some(f) = self.flows.get_mut(&key) {
            f.link = link;
            f.last_seen = now;
            f.packets_in += 1;
            return Ok(Admit::Existing);
        }
        if self.count_for(tunnel_id) >= self.limits.max_per_tunnel {
            return Err(TableFull);
        }
        if self.flows.len() >= self.limits.max_total {
            return Err(TableFull);
        }
        self.flows.insert(
            key,
            Flow {
                tunnel_id,
                link,
                created: now,
                last_seen: now,
                packets_in: 1,
                packets_out: 0,
            },
        );
        *self.per_tunnel.entry(tunnel_id).or_default() += 1;
        Ok(Admit::New)
    }

    /// Records an outbound packet of a known flow; returns its link.
    pub fn outbound(&mut self, key: &FlowKey, now: Ms) -> Option<u16> {
        let f = self.flows.get_mut(key)?;
        f.last_seen = now;
        f.packets_out += 1;
        Some(f.link)
    }

    pub fn remove(&mut self, key: &FlowKey) -> Option<Flow> {
        let f = self.flows.remove(key)?;
        if let Some(c) = self.per_tunnel.get_mut(&f.tunnel_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per_tunnel.remove(&f.tunnel_id);
            }
        }
        Some(f)
    }

    /// Removes flows idle for longer than `idle(key, flow)`; returns how many.
    pub fn expire(&mut self, now: Ms, idle: impl Fn(&FlowKey, &Flow) -> Ms) -> usize {
        let dead: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(k, f)| now.saturating_sub(f.last_seen) > idle(k, f))
            .map(|(k, _)| *k)
            .collect();
        for k in &dead {
            self.remove(k);
        }
        dead.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(player: &str, public: &str) -> FlowKey {
        FlowKey {
            proto: 17,
            player: player.parse().unwrap(),
            public: public.parse().unwrap(),
        }
    }

    #[test]
    fn a_flow_follows_its_latest_link() {
        let mut t = FlowTable::new(Limits::default());
        let a = key("203.0.113.5:5000", "198.51.100.1:30001");
        assert_eq!(t.inbound(a, 1, 1, 0), Ok(Admit::New));
        assert_eq!(t.inbound(a, 1, 2, 10), Ok(Admit::Existing));
        assert_eq!(t.outbound(&a, 20), Some(2));
        assert_eq!(t.outbound(&key("203.0.113.5:5001", "198.51.100.1:30001"), 20), None);
    }

    #[test]
    fn bounded_per_tunnel_and_total() {
        let mut t = FlowTable::new(Limits {
            max_total: 3,
            max_per_tunnel: 2,
        });
        for p in 0..2u16 {
            let k = key(&format!("203.0.113.5:{}", 1000 + p), "198.51.100.1:1");
            t.inbound(k, 1, 1, 0).unwrap();
        }
        assert_eq!(t.inbound(key("203.0.113.5:2000", "198.51.100.1:1"), 1, 1, 0), Err(TableFull));
        t.inbound(key("203.0.113.5:2000", "198.51.100.1:2"), 2, 1, 0).unwrap();
        assert_eq!(t.inbound(key("203.0.113.6:2000", "198.51.100.1:2"), 2, 1, 0), Err(TableFull));
        assert_eq!(t.len(), 3);
        assert_eq!(t.expire(100_000, |_, _| 50_000), 3);
        assert_eq!(t.len(), 0);
        assert_eq!(t.count_for(1), 0);
    }

    fn tcp_key(n: u32) -> FlowKey {
        FlowKey {
            proto: 6,
            player: SocketAddrV4::new(std::net::Ipv4Addr::from(0x0b00_0000 + n), 5000),
            public: "198.51.100.1:1".parse().unwrap(),
        }
    }

    /// Removing many flows at once must not scan the table for each.
    #[test]
    fn bulk_expiry_is_fast() {
        let mut t = FlowTable::new(Limits { max_total: 65_536, max_per_tunnel: 65_536 });
        for n in 0..65_536 {
            t.inbound(tcp_key(n), 1, 1, 0).unwrap();
        }
        let start = std::time::Instant::now();
        assert_eq!(t.expire(10, |_, _| 5), 65_536);
        assert!(start.elapsed() < std::time::Duration::from_secs(2), "{:?}", start.elapsed());
        assert!(t.per_tunnel.is_empty());
    }
}
