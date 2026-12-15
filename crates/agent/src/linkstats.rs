//! The last ten minutes of each link, for the host app's Connection screen:
//! round trip, keepalive loss and the traffic it carried. Only the agent's
//! own numbers: nothing is asked of a PoP or the control plane.
//!
//! Every [`STEP_MS`] the runtime hands in each link's totals and the
//! difference to the last time becomes a point. A link that was not up, or a
//! computer that slept, leaves gaps, never zeros.
//!
//! Loss is worked out over the last minute ([`LOSS_STEPS`]), not per step: a
//! step has only 20 keepalives on the active link, so one lost would read as
//! 5 %. With fewer than [`LOSS_MIN`] of them it is unknown.
//!
//! Traffic is what players' packets add up to inside the tunnel, not how fast
//! the connection could go.
//!
//! Sans-IO and bounded: at most [`MAX_LINKS`] links of [`KEPT`] points.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddrV4;

use serde::Serialize;

use crate::time::Ms;

pub const STEP_MS: Ms = 5_000;
/// Points shown (10 minutes).
pub const POINTS: usize = 120;
/// Steps the loss is worked out over (1 minute).
const LOSS_STEPS: usize = 12;
/// Fewest keepalives that say anything about loss.
const LOSS_MIN: u32 = 50;
/// The oldest point shown needs the minute before it.
const KEPT: usize = POINTS + LOSS_STEPS - 1;
const MAX_LINKS: usize = 8;

/// One link's totals right now.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    /// Where the link goes: its history outlives a replaced link.
    pub addr: SocketAddrV4,
    /// The link itself: another one counts from zero again.
    pub slot: u64,
    pub up: bool,
    pub rtt_us: Option<u32>,
    pub totals: Totals,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// From players to this computer.
    pub rx_bytes: u64,
    /// From this computer to players.
    pub tx_bytes: u64,
    pub answered: u64,
    pub lost: u64,
}

/// Oldest first, one value per `step_s`; null where nothing was measured.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct LinkHistory {
    pub step_s: u64,
    pub ping_ms: Vec<Option<f64>>,
    /// Over the minute before each point.
    pub loss_percent: Vec<Option<f64>>,
    /// Bits per second from players to this computer.
    pub down_bps: Vec<Option<u64>>,
    /// Bits per second from this computer to players.
    pub up_bps: Vec<Option<u64>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Point {
    up: bool,
    rtt_us: Option<u32>,
    answered: u32,
    lost: u32,
    /// Down and up, bits per second.
    bps: Option<(u64, u64)>,
}

#[derive(Debug, Default)]
struct Entry {
    points: VecDeque<Point>,
    last: Option<(u64, Totals)>,
    /// Points since the link was last up.
    idle: usize,
}

impl Entry {
    fn push(&mut self, p: Point) {
        self.idle = if p.up { 0 } else { self.idle + 1 };
        self.points.push_back(p);
        if self.points.len() > KEPT {
            self.points.pop_front();
        }
    }

    fn history(&self) -> LinkHistory {
        let mut h = LinkHistory {
            step_s: STEP_MS / 1000,
            ..Default::default()
        };
        let mut window = VecDeque::with_capacity(LOSS_STEPS + 1);
        let (mut answered, mut lost) = (0u32, 0u32);
        let skip = self.points.len().saturating_sub(POINTS);
        for (i, p) in self.points.iter().enumerate() {
            window.push_back((p.answered, p.lost));
            answered += p.answered;
            lost += p.lost;
            if window.len() > LOSS_STEPS {
                if let Some((a, l)) = window.pop_front() {
                    answered -= a;
                    lost -= l;
                }
            }
            if i < skip {
                continue;
            }
            let round1 = |v: f64| (v * 10.0).round() / 10.0;
            let settled = answered + lost;
            h.ping_ms.push(p.rtt_us.map(|us| round1(f64::from(us) / 1000.0)));
            h.loss_percent
                .push((p.up && settled >= LOSS_MIN).then(|| round1(f64::from(lost) * 100.0 / f64::from(settled))));
            h.down_bps.push(p.bps.map(|b| b.0));
            h.up_bps.push(p.bps.map(|b| b.1));
        }
        h
    }
}

#[derive(Debug, Default)]
pub struct LinkStats {
    links: BTreeMap<SocketAddrV4, Entry>,
    last: Option<Ms>,
}

impl LinkStats {
    /// Whether it is time for the next [`LinkStats::record`].
    pub fn due(&self, now: Ms) -> bool {
        self.last.is_none_or(|t| now.saturating_sub(t) >= STEP_MS)
    }

    pub fn record(&mut self, now: Ms, samples: impl IntoIterator<Item = Sample>) {
        let elapsed = self.last.map_or(STEP_MS, |t| now.saturating_sub(t)).max(1);
        self.last = Some(now);
        let missed = ((elapsed / STEP_MS).saturating_sub(1)).min(KEPT as u64) as usize;
        for e in self.links.values_mut() {
            for _ in 0..missed {
                e.push(Point::default());
            }
        }
        let mut points: BTreeMap<SocketAddrV4, Point> = BTreeMap::new();
        for s in samples {
            if !self.links.contains_key(&s.addr) && (!s.up || !self.make_room()) {
                continue;
            }
            let e = self.links.entry(s.addr).or_default();
            let before = e.last.replace((s.slot, s.totals)).filter(|(slot, _)| *slot == s.slot).map(|(_, t)| t);
            if !s.up {
                continue;
            }
            let mut p = Point {
                up: true,
                rtt_us: s.rtt_us,
                ..Default::default()
            };
            // After a sleep the difference belongs to no one step.
            if let Some(b) = before.filter(|_| missed == 0) {
                let d = |now: u64, then: u64| now.saturating_sub(then);
                let bps = |bytes: u64| bytes.saturating_mul(8_000) / elapsed;
                p.answered = u32::try_from(d(s.totals.answered, b.answered)).unwrap_or(0);
                p.lost = u32::try_from(d(s.totals.lost, b.lost)).unwrap_or(0);
                p.bps = Some((bps(d(s.totals.rx_bytes, b.rx_bytes)), bps(d(s.totals.tx_bytes, b.tx_bytes))));
            }
            points.insert(s.addr, p);
        }
        for (addr, e) in &mut self.links {
            e.push(points.remove(addr).unwrap_or_default());
        }
        self.links.retain(|_, e| e.idle < POINTS);
    }

    /// Room for one more link: the one that was down longest goes. False
    /// when all of them are up.
    fn make_room(&mut self) -> bool {
        if self.links.len() < MAX_LINKS {
            return true;
        }
        let gone = self.links.iter().filter(|(_, e)| e.idle > 0).max_by_key(|(_, e)| e.idle).map(|(a, _)| *a);
        gone.is_some_and(|a| self.links.remove(&a).is_some())
    }

    pub fn history(&self, addr: &SocketAddrV4) -> Option<LinkHistory> {
        self.links.get(addr).map(Entry::history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> SocketAddrV4 {
        SocketAddrV4::new([192, 0, 2, n].into(), 7844)
    }

    /// A link after `n` steps of 20 keepalives, 1 MB down and 2 MB up each.
    fn at(n: u64) -> Sample {
        Sample {
            addr: addr(1),
            slot: 1,
            up: true,
            rtt_us: Some(12_340),
            totals: Totals {
                rx_bytes: n * 1_000_000,
                tx_bytes: n * 2_000_000,
                answered: n * 20,
                lost: 0,
            },
        }
    }

    #[test]
    fn rates_come_from_the_difference() {
        let mut s = LinkStats::default();
        assert!(s.due(0));
        s.record(0, [at(7)]);
        assert!(!s.due(STEP_MS - 1));
        assert!(s.due(STEP_MS));
        s.record(STEP_MS, [at(8)]);
        // Late by a second: the rate uses the time that really passed.
        s.record(STEP_MS * 2 + 1_000, [at(9)]);
        let h = s.history(&addr(1)).unwrap();
        assert_eq!(h.step_s, 5);
        assert_eq!(h.ping_ms, [Some(12.3); 3]);
        assert_eq!(h.down_bps, [None, Some(1_600_000), Some(1_333_333)], "the first has nothing to compare with");
        assert_eq!(h.up_bps, [None, Some(3_200_000), Some(2_666_666)]);
        assert!(s.history(&addr(2)).is_none());
    }

    #[test]
    fn loss_is_over_a_minute_and_unknown_until_there_is_enough() {
        let mut s = LinkStats::default();
        for n in 0..40 {
            let mut x = at(n);
            if n >= 10 {
                x.totals.lost = 1;
                x.totals.answered -= 1;
            }
            s.record(n * STEP_MS, [x]);
        }
        let l = s.history(&addr(1)).unwrap().loss_percent;
        assert_eq!(l[..3], [None; 3], "40 keepalives say nothing yet");
        assert_eq!(l[3], Some(0.0));
        assert_eq!(l[10], Some(0.5), "one of 200");
        assert_eq!(l[21], Some(0.4), "one of 240");
        assert_eq!(l[22], Some(0.0), "forgotten after a minute");
    }

    #[test]
    fn down_and_asleep_are_gaps() {
        let mut s = LinkStats::default();
        s.record(0, [at(0)]);
        s.record(STEP_MS, [at(1)]);
        s.record(STEP_MS * 2, [Sample { up: false, ..at(1) }]);
        s.record(STEP_MS * 3, []);
        // The link was replaced, and counts from zero again.
        s.record(STEP_MS * 4, [Sample { slot: 2, ..at(0) }]);
        s.record(STEP_MS * 5, [Sample { slot: 2, ..at(1) }]);
        // Asleep for three steps.
        s.record(STEP_MS * 9, [Sample { slot: 2, ..at(2) }]);
        let h = s.history(&addr(1)).unwrap();
        let known: Vec<bool> = h.ping_ms.iter().map(Option::is_some).collect();
        assert_eq!(known, [true, true, false, false, true, true, false, false, false, true]);
        let known: Vec<bool> = h.down_bps.iter().map(Option::is_some).collect();
        assert_eq!(known, [false, true, false, false, false, true, false, false, false, false]);
    }

    #[test]
    fn stays_bounded() {
        let mut s = LinkStats::default();
        // A link that never came up has no history.
        s.record(0, [Sample { up: false, ..at(0) }]);
        assert!(s.links.is_empty());
        for n in 1..1_000 {
            s.record(n * STEP_MS, [at(n)]);
        }
        let h = s.history(&addr(1)).unwrap();
        assert_eq!((h.ping_ms.len(), h.loss_percent.len(), h.up_bps.len()), (POINTS, POINTS, POINTS));
        assert_eq!(h.loss_percent[0], Some(0.0), "the first point shown has its minute too");
        assert_eq!(s.links[&addr(1)].points.len(), KEPT);
        for n in 0..100u8 {
            s.record((1_000 + u64::from(n)) * STEP_MS, [Sample { addr: addr(n), ..at(1) }]);
            assert!(s.links.len() <= MAX_LINKS);
        }
        // A long sleep costs no more than the history holds; then all is old.
        s.record(u64::MAX / 2, []);
        assert!(s.links.is_empty());
    }
}
