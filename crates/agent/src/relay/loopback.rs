//! Per-player loopback addresses: on Linux and Windows all
//! of 127.0.0.0/8 is loopback, so each player gets a 127.x.y.z source address
//! of their own towards a game server on this machine. A host may ban such an
//! address, so it stays with its player across restarts ([`crate::playeraddrs`]
//! saves it) and, once taken, goes to nobody else until all four million have
//! been used.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::net::Ipv4Addr;

/// 127.64.0.1 upwards, avoiding 127.0.0.0/16 where local services and
/// resolvers (127.0.0.53, 127.0.1.1) live.
const FIRST: u32 = u32::from_be_bytes([127, 64, 0, 1]);
const LAST: u32 = u32::from_be_bytes([127, 127, 255, 254]);

/// A player's address is forgotten after this many days unused (player IPs
/// are kept 30 days).
pub const KEEP_DAYS: u32 = 30;

struct Entry {
    addr: Ipv4Addr,
    /// When it was last used: a count, not a time, so the order survives a
    /// restart.
    used: u64,
    /// The game server answered this player. Anyone can send a first packet
    /// from a forged address, so those who were never answered go first
    /// when the pool is full, and are not saved.
    answered: bool,
    /// Day it was last used (days since 1970).
    day: u32,
}

pub struct LoopbackPool {
    by_player: HashMap<Ipv4Addr, Entry>,
    /// Who is forgotten first: never answered, then least recently used.
    order: BTreeMap<(bool, u64), Ipv4Addr>,
    taken: HashSet<Ipv4Addr>,
    uses: u64,
    next: u32,
    max: usize,
    today: u32,
    /// Answered since the last [`Self::take_new`].
    new: Vec<(Ipv4Addr, Ipv4Addr)>,
}

fn after(a: u32) -> u32 {
    if a >= LAST { FIRST } else { a + 1 }
}

impl LoopbackPool {
    pub fn new(max: usize) -> Self {
        Self {
            by_player: HashMap::new(),
            order: BTreeMap::new(),
            taken: HashSet::new(),
            uses: 0,
            next: FIRST,
            // Far fewer than there are addresses, so a free one always exists.
            max: max.clamp(1, 1 << 20),
            today: 0,
            new: Vec::new(),
        }
    }

    /// The date, in days since 1970, that uses are stamped with.
    pub fn set_today(&mut self, day: u32) {
        self.today = day;
    }

    /// The address for `player`, allocating one if needed. When the map is
    /// full a player is forgotten (never answered ones first); the address is not given
    /// to the next one, who might inherit a ban with it.
    pub fn get(&mut self, player: Ipv4Addr) -> Ipv4Addr {
        if let Some(a) = self.touch(player) {
            return a;
        }
        while self.taken.contains(&Ipv4Addr::from(self.next)) {
            self.next = after(self.next);
        }
        let addr = Ipv4Addr::from(self.next);
        self.uses += 1;
        self.insert(player, addr, false, self.today);
        tracing::debug!(%player, local = %addr, "player is shown to the game server as {addr}");
        addr
    }

    /// `player` is still on: they are forgotten last. Returns their address.
    pub fn touch(&mut self, player: Ipv4Addr) -> Option<Ipv4Addr> {
        self.uses += 1;
        let e = self.by_player.get_mut(&player)?;
        self.order.remove(&(e.answered, e.used));
        e.used = self.uses;
        e.day = self.today;
        self.order.insert((e.answered, e.used), player);
        Some(e.addr)
    }

    /// Refreshes every player in `players` that is on (repeats are cheap).
    pub fn touch_all(&mut self, players: impl Iterator<Item = Ipv4Addr>) {
        let round = self.uses;
        for p in players {
            if self.by_player.get(&p).is_some_and(|e| e.used <= round) {
                self.touch(p);
            }
        }
    }

    /// The game server answered `player` (or they finished a TCP
    /// handshake): their address is kept before others, and saved.
    pub fn answered(&mut self, player: Ipv4Addr) {
        let Some(e) = self.by_player.get_mut(&player) else { return };
        if e.answered {
            return;
        }
        self.order.remove(&(false, e.used));
        e.answered = true;
        self.order.insert((true, e.used), player);
        self.new.push((player, e.addr));
    }

    fn insert(&mut self, player: Ipv4Addr, addr: Ipv4Addr, answered: bool, day: u32) {
        if self.by_player.len() >= self.max {
            if let Some((_, p)) = self.order.pop_first() {
                if let Some(e) = self.by_player.remove(&p) {
                    self.taken.remove(&e.addr);
                }
            }
        }
        self.next = after(u32::from(addr));
        self.taken.insert(addr);
        self.order.insert((answered, self.uses), player);
        self.by_player.insert(player, Entry { addr, used: self.uses, answered, day });
    }

    fn forget(&mut self, player: Ipv4Addr) {
        if let Some(e) = self.by_player.remove(&player) {
            self.order.remove(&(e.answered, e.used));
            self.taken.remove(&e.addr);
        }
    }

    pub fn lookup(&self, player: Ipv4Addr) -> Option<Ipv4Addr> {
        self.by_player.get(&player).map(|e| e.addr)
    }

    pub fn max(&self) -> usize {
        self.max
    }

    fn stale(&self, day: u32) -> bool {
        self.today.saturating_sub(day) >= KEEP_DAYS
    }

    /// Lines for the players answered since the last call, to put after what
    /// [`Self::save`] wrote. None: nobody was.
    pub fn take_new(&mut self) -> Option<String> {
        if self.new.is_empty() {
            return None;
        }
        let today = self.today;
        Some(self.new.drain(..).fold(String::new(), |mut s, (p, a)| {
            let _ = writeln!(s, "{p} {a} {today}");
            s
        }))
    }

    /// Everything worth keeping, as text: a line for each answered player,
    /// their address and the day they were last on, the least recently used
    /// first, then where to go on. Players unused for [`KEEP_DAYS`] are
    /// forgotten.
    pub fn save(&mut self) -> String {
        self.new.clear();
        let old: Vec<Ipv4Addr> = self.by_player.iter().filter(|(_, e)| self.stale(e.day)).map(|(p, _)| *p).collect();
        for p in old {
            self.forget(p);
        }
        let mut out = String::with_capacity(self.order.len() * 40 + 64);
        for ((_, _), p) in self.order.range((true, 0)..) {
            if let Some(e) = self.by_player.get(p) {
                let _ = writeln!(out, "{p} {} {}", e.addr, e.day);
            }
        }
        let _ = writeln!(out, "next {}", Ipv4Addr::from(self.next));
        out
    }

    /// Reads back [`Self::save`] and any later [`Self::take_new`]; a later
    /// line for a player wins. Lines that make no sense (cut short by a
    /// crash, or edited) and players unused for [`KEEP_DAYS`] are left out.
    pub fn restore(&mut self, text: &str) {
        for line in text.lines() {
            let mut words = line.split(' ');
            let (Some(who), Some(addr), day, None) = (words.next(), words.next(), words.next(), words.next()) else { continue };
            let Ok(addr) = addr.parse::<Ipv4Addr>() else { continue };
            if !(FIRST..=LAST).contains(&u32::from(addr)) {
                continue;
            }
            if who == "next" {
                if day.is_none() {
                    self.next = u32::from(addr);
                }
                continue;
            }
            let (Ok(player), Some(Ok(day))) = (who.parse::<Ipv4Addr>(), day.map(str::parse::<u32>)) else { continue };
            if self.stale(day) || (self.taken.contains(&addr) && self.lookup(player) != Some(addr)) {
                continue;
            }
            self.forget(player);
            self.uses += 1;
            self.insert(player, addr, true, day);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn p(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, n)
    }

    const fn local(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(127, 64, 0, n)
    }

    fn on(pool: &mut LoopbackPool, n: u8) -> Ipv4Addr {
        let a = pool.get(p(n));
        pool.answered(p(n));
        a
    }

    #[test]
    fn distinct_bounded_and_never_passed_on() {
        let mut pool = LoopbackPool::new(2);
        assert_eq!([on(&mut pool, 1), on(&mut pool, 2), on(&mut pool, 1)], [local(1), local(2), local(1)]);
        // Full: the least recently used (2) is forgotten, and nobody gets
        // the address, not even after a restart.
        assert_eq!(on(&mut pool, 3), local(3));
        assert_eq!((pool.by_player.len(), pool.taken.len(), pool.lookup(p(2))), (2, 2, None));
        let mut again = LoopbackPool::new(2);
        again.restore(&pool.save());
        assert_eq!([on(&mut again, 2), on(&mut again, 3)], [local(4), local(3)]);
        assert_eq!(again.lookup(p(1)), None, "the order of use was kept");
    }

    /// Forged first packets cannot push out players who are on.
    #[test]
    fn players_who_are_on_or_answered_stay() {
        let mut pool = LoopbackPool::new(4);
        on(&mut pool, 1);
        pool.get(p(2));
        for n in 10..200 {
            pool.get(p(n));
            // Player 2 still has flows; they are refreshed now and then.
            if n % 2 == 0 {
                pool.touch_all([p(2), p(2)].into_iter());
            }
        }
        assert_eq!((pool.lookup(p(1)), pool.lookup(p(2))), (Some(local(1)), Some(local(2))));
        assert_eq!((pool.by_player.len(), pool.order.len(), pool.taken.len()), (4, 4, 4));
        // Only answered players are saved.
        assert_eq!(pool.save(), "203.0.113.1 127.64.0.1 0\nnext 127.64.0.193\n");
    }

    #[test]
    fn wraps_round_past_addresses_in_use() {
        let mut pool = LoopbackPool::new(3);
        pool.get(p(1));
        pool.restore("next 127.127.255.254\n");
        assert_eq!(pool.get(p(2)), Ipv4Addr::new(127, 127, 255, 254));
        assert_eq!(pool.get(p(3)), local(2), "1 is taken");
    }

    #[test]
    fn restores_what_was_saved_and_added() {
        let mut pool = LoopbackPool::new(10);
        pool.set_today(20_000);
        assert_eq!(pool.take_new(), None);
        on(&mut pool, 1);
        let mut file = pool.save();
        assert_eq!(pool.take_new(), None, "already in there");
        pool.get(p(2));
        assert_eq!(pool.take_new(), None, "not answered yet");
        pool.answered(p(2));
        on(&mut pool, 1);
        file += &pool.take_new().unwrap();
        assert_eq!(file, "203.0.113.1 127.64.0.1 20000\nnext 127.64.0.2\n203.0.113.2 127.64.0.2 20000\n");
        let mut again = LoopbackPool::new(10);
        again.set_today(20_000);
        again.restore(&file);
        assert_eq!([again.get(p(3)), again.get(p(2)), again.get(p(1))], [local(3), local(2), local(1)]);
    }

    #[test]
    fn players_unused_for_thirty_days_are_forgotten() {
        let mut pool = LoopbackPool::new(10);
        pool.set_today(20_000);
        on(&mut pool, 1);
        on(&mut pool, 2);
        pool.set_today(20_000 + KEEP_DAYS - 1);
        pool.touch(p(2));
        let file = pool.save();
        let mut later = LoopbackPool::new(10);
        later.set_today(20_000 + KEEP_DAYS);
        later.restore(&file);
        assert_eq!((later.lookup(p(1)), later.lookup(p(2))), (None, Some(local(2))));
        pool.set_today(20_000 + KEEP_DAYS);
        assert_eq!(pool.save(), format!("203.0.113.2 127.64.0.2 {}\nnext 127.64.0.3\n", 20_000 + KEEP_DAYS - 1));
        assert_eq!(pool.lookup(p(1)), None);
    }

    #[test]
    fn ignores_lines_that_make_no_sense() {
        let mut pool = LoopbackPool::new(10);
        pool.restore("\u{0}\nx y 1\n203.0.113.1 10.0.0.1 1\n203.0.113.1 127.0.0.53 1\nnext 8.8.8.8\n203.0.113.1 127.64.0.9\n203.0.113.1 127.64.0.9 1\n203.0.113.2 127.64.0.9 1\n203.0.113.1 127.64.0.8 1 x\n203.0.113.3 127.6");
        assert_eq!(pool.by_player.len(), 1, "an address has one player, a player one address");
        assert_eq!([pool.get(p(1)), pool.get(p(2))], [local(9), local(10)]);
        // A later line for the same player wins.
        pool.restore("203.0.113.1 127.64.0.20 1\n");
        assert_eq!((pool.lookup(p(1)), pool.taken.contains(&local(9))), (Some(Ipv4Addr::new(127, 64, 0, 20)), false));
    }
}
