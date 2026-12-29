//! Measuring candidate PoPs with unauthenticated `Ping`/`Pong` before any
//! session exists. Sans-IO.
//!
//! Pings are spread over the round rather than sent in a burst. A `Pong` is
//! unauthenticated, so it only ever influences ranking; the 64-bit random
//! nonce stops off-path forgery.

use std::collections::HashMap;

use overlobby_proto::control::{self, ControlMessage, Ping};
use overlobby_proto::rand::SecureRandom;

use crate::time::Ms;

pub const PINGS_PER_ROUND: u32 = 10;
const SPACING_MS: Ms = 100;
const WAIT_MS: Ms = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Score {
    pub rtt_ms: u32,
    pub loss_percent: u32,
    pub draining: bool,
}

impl Score {
    /// Lower is better. One lost ping of ten is chance and adds 5 ms; losing
    /// half of them adds 125. Draining PoPs sort last.
    pub fn value(&self) -> u32 {
        let base = self.rtt_ms.saturating_add(self.loss_percent.saturating_mul(self.loss_percent) / 20);
        if self.draining {
            base.saturating_add(1_000_000)
        } else {
            base
        }
    }
}

#[derive(Debug, Default)]
pub struct Round {
    plan: Vec<(Ms, usize)>,
    next: usize,
    inflight: HashMap<u64, (usize, Ms, Option<u16>)>,
    samples: Vec<Vec<u32>>,
    sent: Vec<u32>,
    draining: Vec<bool>,
    expected_ids: Vec<Option<u16>>,
    last_send: Ms,
}

impl Round {
    /// Plans a round over candidates whose PoP ids are `ids`.
    pub fn new(now: Ms, ids: &[Option<u16>]) -> Self {
        let n = ids.len().max(1) as Ms;
        let mut plan = Vec::new();
        for i in 0..PINGS_PER_ROUND as Ms {
            for c in 0..ids.len() {
                plan.push((now + i * SPACING_MS + (c as Ms) * SPACING_MS / n, c));
            }
        }
        plan.sort();
        let last_send = plan.last().map_or(now, |p| p.0);
        Self {
            plan,
            next: 0,
            inflight: HashMap::new(),
            samples: vec![Vec::new(); ids.len()],
            sent: vec![0; ids.len()],
            draining: vec![false; ids.len()],
            expected_ids: ids.to_vec(),
            last_send,
        }
    }

    /// Pings due by `now`: (candidate index, datagram).
    pub fn poll(&mut self, now: Ms, rng: &mut dyn SecureRandom) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(&(at, c)) = self.plan.get(self.next) {
            if at > now {
                break;
            }
            self.next += 1;
            let mut b = [0u8; 8];
            if rng.fill(&mut b).is_err() {
                continue;
            }
            let nonce = u64::from_le_bytes(b);
            let mut buf = [0u8; 64];
            if let Ok(n) = control::encode_unauthenticated(&ControlMessage::Ping(Ping::new(nonce)), &mut buf) {
                self.inflight.insert(nonce, (c, now, self.expected_ids.get(c).copied().flatten()));
                if let Some(s) = self.sent.get_mut(c) {
                    *s += 1;
                }
                out.push((c, buf[..n].to_vec()));
            }
        }
        out
    }

    /// Handles a datagram that may be a `Pong`. Returns whether it was one
    /// of ours.
    pub fn on_datagram(&mut self, now: Ms, buf: &[u8]) -> bool {
        let Ok(pkt) = control::decode_packet(buf) else { return false };
        let ControlMessage::Pong(p) = pkt.message else { return false };
        let Some(&(c, sent, expect)) = self.inflight.get(&p.nonce) else { return false };
        if expect.is_some_and(|id| id != p.pop_id) {
            return false;
        }
        self.inflight.remove(&p.nonce);
        if let Some(s) = self.samples.get_mut(c) {
            s.push(now.saturating_sub(sent).min(u64::from(u32::MAX)) as u32);
        }
        if let Some(d) = self.draining.get_mut(c) {
            *d |= p.draining;
        }
        true
    }

    pub fn next_wakeup(&self) -> Option<Ms> {
        self.plan.get(self.next).map(|p| p.0).or(Some(self.last_send + WAIT_MS))
    }

    pub fn done(&self, now: Ms) -> bool {
        self.next >= self.plan.len() && now >= self.last_send + WAIT_MS
    }

    /// Scores per candidate; `None` when nothing came back.
    pub fn scores(&self) -> Vec<Option<Score>> {
        self.samples
            .iter()
            .enumerate()
            .map(|(i, s)| {
                if s.is_empty() {
                    return None;
                }
                let mut v = s.clone();
                v.sort_unstable();
                let sent = self.sent.get(i).copied().unwrap_or(0).max(1);
                let lost = sent.saturating_sub(s.len() as u32);
                Some(Score {
                    rtt_ms: v[v.len() / 2],
                    loss_percent: lost * 100 / sent,
                    draining: self.draining.get(i).copied().unwrap_or(false),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::tests::TestRng;
    use overlobby_proto::control::Pong;

    fn pong(nonce: u64, pop_id: u16) -> Vec<u8> {
        let mut out = [0u8; 64];
        let n = control::encode_unauthenticated(
            &ControlMessage::Pong(Pong { nonce, pop_id, draining: false }),
            &mut out,
        )
        .unwrap();
        out[..n].to_vec()
    }

    fn nonce_of(ping: &[u8]) -> u64 {
        match control::decode_packet(ping).unwrap().message {
            ControlMessage::Ping(p) => p.nonce,
            _ => panic!(),
        }
    }

    #[test]
    fn spread_pings_score_rtt_and_loss() {
        let mut rng = TestRng(1);
        let mut r = Round::new(0, &[Some(1), Some(2)]);
        let mut t = 0;
        let mut sent = Vec::new();
        while !r.done(t) {
            let out = r.poll(t, &mut rng);
            assert!(out.len() <= 1, "pings are spread, not bursted");
            for (c, p) in out {
                sent.push((c, nonce_of(&p), t));
            }
            t += 10;
        }
        assert_eq!(sent.len(), 2 * PINGS_PER_ROUND as usize);
        // Pop 1 answers every ping in 20 ms; pop 2 answers one in 5 ms.
        let mut r = Round::new(0, &[Some(1), Some(2)]);
        let mut answered2 = false;
        for t in (0..2000).step_by(5) {
            for (c, p) in r.poll(t, &mut rng) {
                let n = nonce_of(&p);
                if c == 0 {
                    assert!(r.on_datagram(t + 20, &pong(n, 1)));
                } else if !answered2 {
                    answered2 = true;
                    assert!(r.on_datagram(t + 5, &pong(n, 2)));
                }
            }
        }
        let s = r.scores();
        assert_eq!(s[0].unwrap().rtt_ms, 20);
        assert_eq!(s[0].unwrap().loss_percent, 0);
        let s2 = s[1].unwrap();
        assert_eq!((s2.rtt_ms, s2.loss_percent), (5, 90));
        assert!(s[0].unwrap().value() < s2.value(), "loss outweighs a small RTT gain");
    }

    /// One lost ping made a PoP 60 ms away look farther than one at 110.
    #[test]
    fn one_lost_ping_is_chance() {
        let score = |rtt_ms, loss_percent| Score { rtt_ms, loss_percent, draining: false }.value();
        assert!(score(60, 10) < score(110, 0));
        assert!(score(60, 50) > score(110, 0));
    }

    #[test]
    fn foreign_or_wrong_id_pongs_ignored() {
        let mut rng = TestRng(1);
        let mut r = Round::new(0, &[Some(1)]);
        let (_, p) = r.poll(0, &mut rng).remove(0);
        let n = nonce_of(&p);
        assert!(!r.on_datagram(1, &pong(n ^ 1, 1)));
        assert!(!r.on_datagram(1, &pong(n, 7)));
        assert!(!r.on_datagram(1, b"junk"));
        assert!(r.scores()[0].is_none());
    }
}
