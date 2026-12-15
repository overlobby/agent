//! The open game's numbers for the app: its ping to the PoP it enters at, and
//! what it sends and gets. Pure and bounded.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use super::lookup::Trip;
use crate::time::Ms;

const STEP_MS: Ms = 6_000;
/// Ten minutes.
const POINTS: usize = 100;

/// Oldest first, one value per `step_s`; null where nothing was measured.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct History {
    pub step_s: u64,
    pub ping_ms: VecDeque<Option<f64>>,
    /// Bits per second to this computer.
    pub down_bps: VecDeque<u64>,
    /// Bits per second from this computer.
    pub up_bps: VecDeque<u64>,
}

pub struct Live {
    pub trip: Trip,
    pub history: History,
    /// The ping on its way: its nonce, and when it left.
    ping: Option<(u64, Ms)>,
    answers: Vec<Ms>,
    since: Ms,
    /// Bytes down and up at `since`.
    from: (u64, u64),
}

impl Live {
    pub fn new(now: Ms, trip: Trip, bytes: (u64, u64)) -> Self {
        let history = History { step_s: STEP_MS / 1000, ..History::default() };
        Self { trip, history, ping: None, answers: Vec::new(), since: now, from: bytes }
    }

    pub fn sent(&mut self, now: Ms, nonce: u64) {
        self.ping = Some((nonce, now));
    }

    /// Whether the answer was to our ping.
    pub fn answered(&mut self, now: Ms, nonce: u64) -> bool {
        let Some((_, at)) = self.ping.take_if(|(n, _)| *n == nonce) else { return false };
        self.answers.push(now.saturating_sub(at));
        true
    }

    /// Adds a point when it is time. `bytes`: down and up, since the start.
    pub fn step(&mut self, now: Ms, bytes: (u64, u64)) {
        let took = now.saturating_sub(self.since);
        if took < STEP_MS {
            return;
        }
        let bps = |now: u64, was: u64| now.saturating_sub(was).saturating_mul(8_000) / took;
        let n = self.answers.len() as f64;
        let ping = (n > 0.0).then(|| self.answers.drain(..).sum::<Ms>() as f64 / n);
        let h = &mut self.history;
        h.ping_ms.push_back(ping.map(|ms| (ms * 10.0).round() / 10.0));
        h.down_bps.push_back(bps(bytes.0, self.from.0));
        h.up_bps.push_back(bps(bytes.1, self.from.1));
        if h.ping_ms.len() > POINTS {
            h.ping_ms.pop_front();
            h.down_bps.pop_front();
            h.up_bps.pop_front();
        }
        (self.since, self.from) = (now, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boost::pick::{Choice, Onward};

    #[test]
    fn a_point_every_step() {
        let trip = Trip { choice: Choice { pop: 1, saved_ms: None }, from: 1, onward: Onward::default() };
        let mut l = Live::new(1_000, trip, (500, 0));
        l.sent(1_000, 7);
        assert!(!l.answered(1_010, 8));
        assert!(l.answered(1_020, 7) && !l.answered(1_030, 7));
        l.sent(3_000, 9);
        assert!(l.answered(3_025, 9));
        l.step(6_900, (9_999, 0));
        assert!(l.history.ping_ms.is_empty());
        l.step(7_000, (500 + 6_000, 750));
        // Nobody answered since.
        l.step(13_000, (6_500, 750));
        assert_eq!(l.history.ping_ms, [Some(22.5), None]);
        assert_eq!((&l.history.down_bps, &l.history.up_bps), (&[8_000, 0].into(), &[1_000, 0].into()));
        for i in 3..200 {
            l.step(1_000 + i * 6_000, (6_500, 750));
        }
        assert_eq!((l.history.ping_ms.len(), l.history.up_bps.len()), (POINTS, POINTS));
    }
}
