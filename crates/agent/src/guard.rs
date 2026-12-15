//! Keeps Minecraft Bedrock servers off tunnels that cannot carry them.
//!
//! A Bedrock server tells each player which address to send the game's UDP
//! to: its own, so this computer's home address. The PoP writes that answer
//! again, but only for a tunnel of the Bedrock profile. On any other TCP
//! tunnel the answer would reach the player as it is and the game would go
//! around us. So before a player's connection reaches a server, the agent
//! asks the server whether it is a Bedrock one, and nobody gets in until it
//! has answered.
//!
//! - One answer per local address and port, asked for when a player connects.
//!   The player's first packet waits for it ([`Admit::Hold`]).
//! - An answer is used for [`TRUST_MS`]. A server that refuses a connection
//!   has stopped, and another program may start on its port, so it is asked
//!   again at once.
//! - A packet that starts a Bedrock join is let through only if the server was
//!   asked just before it.
//!
//! No I/O here: [`Guard::take_wanted`] says what to ask, [`probe`] asks.

pub mod probe;

use std::collections::HashMap;
use std::net::SocketAddrV4;

use crate::config::ProxyProtocol;
use crate::time::Ms;

/// How long "not a Bedrock server" holds without asking again.
pub const TRUST_MS: Ms = 5 * 60_000;
/// From this age on, a player's connection has the server asked again
/// without waiting for it.
const REFRESH_MS: Ms = 60_000;
/// How fresh the answer must be for a packet that looks like a join.
const JOIN_FRESH_MS: Ms = 2_000;
/// A Bedrock server is asked again after this, in case it was replaced.
const BEDROCK_MS: Ms = 5_000;
/// A server that is not running is asked again after this.
const DOWN_MS: Ms = 1_000;
/// An answer that never came is asked for again after this.
const LOST_MS: Ms = 10_000;
/// Packets that wait for one server, and for all of them.
const MAX_HELD: usize = 32;
const MAX_HELD_TOTAL: usize = 256;
/// Servers remembered: every port a host can open, several times over.
const MAX_SERVERS: usize = 4_096;

/// How a Bedrock join starts, in plain HTTP.
const JOINS: [&[u8]; 2] = [b"GET /v1/join", b"POST /v1/join"];

/// What a server said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Something else than a Bedrock server.
    Other,
    Bedrock,
    /// Nothing runs there.
    Down,
    /// It did not take the connection in time.
    Busy,
}

/// A server to ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server {
    pub addr: SocketAddrV4,
    /// The header it expects first on every connection.
    pub proxy: ProxyProtocol,
    pub tunnel_id: u64,
}

/// What to do with a player's packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// The guard keeps it and gives it back with the answer.
    Hold,
    /// Reset the connection.
    Refuse,
}

/// A packet that waited: the PoP it came from, and its bytes.
pub type Held = (u16, Vec<u8>);

#[derive(Clone, Debug)]
struct Entry {
    server: Server,
    known: Option<(Verdict, Ms)>,
    /// When it was last asked, while the answer is out.
    asked: Option<Ms>,
    used: Ms,
    held: Vec<Held>,
}

#[derive(Clone, Debug, Default)]
pub struct Guard {
    servers: HashMap<SocketAddrV4, Entry>,
    wanted: Vec<Server>,
    held: usize,
    /// Lets everybody in, for tests of other things.
    #[cfg(test)]
    pub off: bool,
}

impl Guard {
    /// Decides about a TCP packet for `server`. `opens`: it belongs to no
    /// connection known yet. `payload` is its data, `pkt` all of it.
    pub fn admit(&mut self, now: Ms, server: Server, opens: bool, payload: &[u8], pop: u16, pkt: &[u8]) -> Admit {
        #[cfg(test)]
        if self.off {
            return Admit::Yes;
        }
        let joins = JOINS.iter().any(|j| payload.starts_with(j));
        if !opens && !joins {
            return Admit::Yes;
        }
        let Some(e) = self.entry(now, server) else { return Admit::Refuse };
        let age = e.known.map_or(0, |(_, at)| now.saturating_sub(at));
        let (admit, ask) = match e.known.map(|(v, _)| v) {
            Some(Verdict::Other) if joins => (if age < JOIN_FRESH_MS { Admit::Yes } else { Admit::Hold }, age >= JOIN_FRESH_MS),
            Some(Verdict::Other) if age < TRUST_MS => (Admit::Yes, age >= REFRESH_MS),
            Some(Verdict::Bedrock) if age < BEDROCK_MS => (Admit::Refuse, false),
            Some(Verdict::Down | Verdict::Busy) if age < DOWN_MS => (Admit::Refuse, false),
            _ => (Admit::Hold, true),
        };
        let hold = admit == Admit::Hold && e.held.len() < MAX_HELD;
        if ask {
            self.ask(now, server.addr);
        }
        if hold && self.held < MAX_HELD_TOTAL {
            if let Some(e) = self.servers.get_mut(&server.addr) {
                e.held.push((pop, pkt.to_vec()));
                self.held += 1;
            }
        }
        admit
    }

    /// Asks about `server` unless the last answer, "something else", holds:
    /// for the host app, before any player comes.
    pub fn look(&mut self, now: Ms, server: Server) {
        if let Some(e) = self.entry(now, server) {
            if !matches!(e.known, Some((Verdict::Other, _))) {
                self.ask(now, server.addr);
            }
        }
    }

    fn entry(&mut self, now: Ms, server: Server) -> Option<&mut Entry> {
        if self.servers.len() >= MAX_SERVERS && !self.servers.contains_key(&server.addr) {
            self.expire(now);
            if self.servers.len() >= MAX_SERVERS {
                return None;
            }
        }
        let e = self.servers.entry(server.addr).or_insert(Entry {
            server,
            known: None,
            asked: None,
            used: now,
            held: Vec::new(),
        });
        if e.server.proxy != server.proxy {
            // Asked with the wrong header, the server may not have answered.
            (e.known, e.asked) = (None, None);
        }
        e.server = server;
        e.used = now;
        Some(e)
    }

    fn ask(&mut self, now: Ms, addr: SocketAddrV4) {
        let Some(e) = self.servers.get_mut(&addr) else { return };
        if e.asked.is_none_or(|at| now.saturating_sub(at) >= LOST_MS) {
            e.asked = Some(now);
            self.wanted.push(e.server);
        }
    }

    /// The servers to ask now.
    pub fn take_wanted(&mut self) -> Vec<Server> {
        std::mem::take(&mut self.wanted)
    }

    /// `server` answered. Returns whether it has just been found to be a
    /// Bedrock server, and the packets that waited, to be handled again.
    pub fn answered(&mut self, now: Ms, server: Server, verdict: Verdict) -> (bool, Vec<Held>) {
        let Some(e) = self.servers.get_mut(&server.addr).filter(|e| e.server.proxy == server.proxy) else {
            return (false, Vec::new());
        };
        e.asked = None;
        let was = e.known.map(|(v, _)| v);
        // A busy server is still the one that answered before.
        if verdict != Verdict::Busy || was != Some(Verdict::Other) {
            e.known = Some((verdict, now));
        }
        let held = std::mem::take(&mut e.held);
        self.held -= held.len();
        // Still too old an answer: they would only wait again.
        let trusted = matches!(e.known, Some((Verdict::Other, at)) if now.saturating_sub(at) >= TRUST_MS);
        let found = verdict == Verdict::Bedrock && was != Some(Verdict::Bedrock);
        (found, if trusted { Vec::new() } else { held })
    }

    /// The server at `addr` refused a connection, so it has stopped.
    pub fn stopped(&mut self, now: Ms, addr: SocketAddrV4) {
        if let Some(e) = self.servers.get_mut(&addr) {
            e.known = Some((Verdict::Down, now));
        }
    }

    /// The health check could not connect to a server of this tunnel, so the
    /// next player has it asked again.
    pub fn forget(&mut self, tunnel_id: u64) {
        for e in self.servers.values_mut() {
            if e.server.tunnel_id == tunnel_id && matches!(e.known, Some((Verdict::Other, _))) {
                e.known = None;
            }
        }
    }

    /// Whether a server of this tunnel is a Bedrock one.
    pub fn is_bedrock(&self, tunnel_id: u64) -> bool {
        self.servers
            .values()
            .any(|e| e.server.tunnel_id == tunnel_id && matches!(e.known, Some((Verdict::Bedrock, _))))
    }

    /// Forgets servers no player has asked for in a while.
    pub fn expire(&mut self, now: Ms) {
        let mut freed = 0;
        self.servers.retain(|_, e| {
            let keep = now.saturating_sub(e.used) < TRUST_MS;
            freed += if keep { 0 } else { e.held.len() };
            keep
        });
        self.held -= freed;
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 25001);
    const S: Server = Server { addr: ADDR, proxy: ProxyProtocol::Off, tunnel_id: 1 };
    const JOIN: &[u8] = b"POST /v1/join/7 HTTP/1.1\r\n";

    fn open(g: &mut Guard, now: Ms) -> Admit {
        g.admit(now, S, true, b"", 3, b"syn")
    }

    #[test]
    fn nobody_gets_in_before_the_server_has_answered() {
        let mut g = Guard::default();
        assert_eq!(open(&mut g, 0), Admit::Hold);
        assert_eq!(open(&mut g, 1), Admit::Hold);
        assert_eq!(g.take_wanted(), [S], "asked once");
        let (found, held) = g.answered(2, S, Verdict::Other);
        assert_eq!((found, held), (false, vec![(3, b"syn".to_vec()); 2]));
        assert_eq!(open(&mut g, 3), Admit::Yes);
        assert!(g.take_wanted().is_empty());
        // Older: still let in, and asked again behind the player's back.
        assert_eq!(open(&mut g, 2 + REFRESH_MS), Admit::Yes);
        assert_eq!(g.take_wanted(), [S]);
        g.answered(3 + REFRESH_MS, S, Verdict::Other);
        // Too old: they wait again.
        assert_eq!(open(&mut g, 3 + REFRESH_MS + TRUST_MS), Admit::Hold);
        // Data of an open connection is not looked up at all.
        assert_eq!(g.admit(9_999_999, S, false, b"data", 3, b""), Admit::Yes);
    }

    #[test]
    fn a_bedrock_server_is_refused_until_it_is_gone() {
        let mut g = Guard::default();
        open(&mut g, 0);
        g.take_wanted();
        let (found, held) = g.answered(1, S, Verdict::Bedrock);
        assert!(found && held.len() == 1);
        assert_eq!(open(&mut g, 1), Admit::Refuse);
        assert!(g.is_bedrock(1) && !g.is_bedrock(2));
        assert_eq!(open(&mut g, 1 + BEDROCK_MS), Admit::Hold);
        assert_eq!(g.take_wanted(), [S]);
        assert!(!g.answered(2 + BEDROCK_MS, S, Verdict::Bedrock).0, "said once");
        open(&mut g, 3 + 2 * BEDROCK_MS);
        g.answered(4 + 2 * BEDROCK_MS, S, Verdict::Other);
        assert_eq!(open(&mut g, 5 + 2 * BEDROCK_MS), Admit::Yes);
        assert!(!g.is_bedrock(1));
    }

    #[test]
    fn another_program_on_the_port_is_asked_before_players_get_in() {
        let mut g = Guard::default();
        open(&mut g, 0);
        g.answered(0, S, Verdict::Other);
        g.take_wanted();
        g.stopped(10, ADDR);
        assert_eq!(open(&mut g, 11), Admit::Refuse);
        assert!(g.take_wanted().is_empty(), "at most once a second");
        assert_eq!(open(&mut g, 10 + DOWN_MS), Admit::Hold);
        assert_eq!(g.take_wanted(), [S]);
        g.answered(1_020, S, Verdict::Other);
        g.forget(2);
        assert_eq!(open(&mut g, 1_030), Admit::Yes);
        g.forget(1);
        assert_eq!(open(&mut g, 1_031), Admit::Hold);
        // A server that is only slow is still the same one.
        g.answered(3_000, S, Verdict::Other);
        g.answered(4_000, S, Verdict::Busy);
        assert_eq!(open(&mut g, 4_001), Admit::Yes);
        // Another header: the old answer may have been to nonsense.
        let v2 = Server { proxy: ProxyProtocol::V2, ..S };
        assert_eq!(g.admit(4_002, v2, true, b"", 0, b""), Admit::Hold);
        assert_eq!(g.answered(4_003, S, Verdict::Other), (false, vec![]), "an answer to the old one");
    }

    #[test]
    fn a_join_needs_a_fresh_answer() {
        let mut g = Guard::default();
        open(&mut g, 0);
        g.answered(0, S, Verdict::Other);
        g.take_wanted();
        assert_eq!(g.admit(1, S, false, JOIN, 3, b"join"), Admit::Yes);
        assert_eq!(g.admit(JOIN_FRESH_MS, S, false, JOIN, 3, b"join"), Admit::Hold);
        assert_eq!(g.take_wanted(), [S]);
        // Nobody was refused a connection, and a Bedrock server is there now.
        let (found, held) = g.answered(JOIN_FRESH_MS + 5, S, Verdict::Bedrock);
        assert!(found);
        assert_eq!(held, [(3, b"join".to_vec())]);
        assert_eq!(g.admit(JOIN_FRESH_MS + 6, S, false, JOIN, 3, b"join"), Admit::Refuse);
    }

    #[test]
    fn what_players_send_is_bounded() {
        let mut g = Guard::default();
        for i in 0..(MAX_SERVERS as u32 + 10) {
            let s = Server { addr: SocketAddrV4::new(Ipv4Addr::from(0x0a00_0000 + i), 1), ..S };
            for _ in 0..40 {
                assert_ne!(g.admit(0, s, true, b"", 0, b"x"), Admit::Yes);
            }
        }
        assert_eq!((g.servers.len(), g.held), (MAX_SERVERS, MAX_HELD_TOTAL));
        g.expire(TRUST_MS);
        assert_eq!((g.servers.len(), g.held), (0, 0));
    }
}
