//! What a peer's selective acknowledgements (RFC 2018) say about the data in
//! flight: which parts are missing, and when each counts as lost.
//!
//! A missing part counts as lost
//! - when three segments' worth of later data has arrived (RFC 6675,
//!   `IsLost`), or
//! - a quarter of a round trip after the first later data arrived. This is the
//!   reordering window of RFC 8985 (RACK). It finds losses in sparse traffic,
//!   which never has three later segments in flight. RFC 8985 counts from the
//!   time a segment was sent. We do not keep that, so we count from the first
//!   sign of a gap, which is never earlier.
//!
//! A retransmission counts as lost once data that was first sent after it has
//! arrived and a reordering window has passed.

use heapless::Vec;

use crate::time::{Duration, Instant};
use crate::wire::TcpSeqNumber;

/// Most gaps remembered. A report that needs more is ignored, which can only
/// cause a needless retransmission.
const MAX_HOLES: usize = 128;

/// The largest reordering window, in quarters of a round trip.
const REO_MAX: u8 = 4;

/// How many recoveries a widened reordering window lasts (RFC 8985, 6.2).
const REO_PERSIST: u8 = 16;

/// Octets that have not arrived although later ones have, or that a
/// retransmission timeout declared lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Hole {
    start: TcpSeqNumber,
    end: TcpSeqNumber,
    /// Everything before this has been retransmitted.
    next: TcpSeqNumber,
    /// The next new octet when something here was last retransmitted. Later
    /// octets were sent after that.
    sent_before: TcpSeqNumber,
    /// From when the part that has not been retransmitted counts as lost.
    lost_at: Instant,
}

impl Hole {
    fn new(start: TcpSeqNumber, end: TcpSeqNumber, lost_at: Instant) -> Hole {
        Hole {
            start,
            end,
            next: start,
            sent_before: start,
            lost_at,
        }
    }

    fn is_retransmitted(&self) -> bool {
        self.next > self.start
    }
}

/// The holes, in order and not overlapping. If there are any, everything else
/// from the first one up to `high` has arrived; if not, nothing is known.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Scoreboard {
    holes: Vec<Hole, MAX_HOLES>,
    high: TcpSeqNumber,
    /// End of the last octets that have arrived.
    delivered: TcpSeqNumber,
    /// A timeout marked everything lost, and nothing new was acknowledged since.
    timed_out: bool,
    /// The reordering window, in quarters of a round trip.
    reo_quarters: u8,
    /// Recoveries until the reordering window is back to normal.
    reo_persist: u8,
    /// The window is widened at most once until this is acknowledged.
    reo_round: Option<TcpSeqNumber>,
}

/// The surroundings of a selective acknowledgement.
pub(super) struct AckInfo {
    pub now: Instant,
    /// The cumulative acknowledgement.
    pub ack: TcpSeqNumber,
    /// The next new octet to send.
    pub sent: TcpSeqNumber,
    pub mss: usize,
    pub rtt: Duration,
}

impl Scoreboard {
    pub fn new() -> Scoreboard {
        Scoreboard {
            holes: Vec::new(),
            high: TcpSeqNumber(0),
            delivered: TcpSeqNumber(0),
            timed_out: false,
            reo_quarters: 1,
            reo_persist: 0,
            reo_round: None,
        }
    }

    /// Forgets everything about the data in flight.
    pub fn clear(&mut self) {
        self.holes.clear();
        self.timed_out = false;
    }

    /// Everything before `ack` has arrived. `advanced`: that is news.
    pub fn on_ack(&mut self, ack: TcpSeqNumber, advanced: bool) {
        if advanced {
            self.timed_out = false;
        }
        if self.reo_round.is_some_and(|round| ack >= round) {
            self.reo_round = None;
        }
        self.holes.retain(|h| h.end > ack);
        if let Some(h) = self.holes.first_mut() {
            h.start = h.start.max(ack);
            h.next = h.next.max(ack);
        }
    }

    /// Takes in the reported ranges, after [`Scoreboard::on_ack`]. Returns
    /// whether they report anything new, which makes the segment a duplicate
    /// acknowledgement in the sense of RFC 6675, whatever else it carries.
    pub fn on_sack(&mut self, info: &AckInfo, ranges: &[Option<(u32, u32)>; 3]) -> bool {
        let at = |seq: u32| TcpSeqNumber(seq as i32);
        let offset = |seq: u32| seq.wrapping_sub(info.ack.0 as u32);
        // When all is sent again after a timeout, the ACK can be ahead.
        let in_flight = (info.sent.max(info.ack) - info.ack) as u32;

        // RFC 2883: the first range repeats what had arrived before, so we
        // sent something twice for nothing: segments overtake each other more
        // than we allowed for.
        if let Some((left, right)) = ranges[0] {
            let old = at(right) <= info.ack && at(left) < at(right);
            let inside = ranges[1].is_some_and(|(l, r)| {
                offset(l) <= offset(left) && offset(right) <= offset(r) && offset(r) <= in_flight
            });
            if (old || inside) && self.reo_round.is_none() {
                self.reo_round = Some(info.sent);
                self.reo_quarters = (self.reo_quarters + 1).min(REO_MAX);
                self.reo_persist = REO_PERSIST;
            }
        }

        let window = (info.rtt * self.reo_quarters as u32 / 4).max(Duration::from_millis(1));
        let suspect_at = info.now + window;
        let mut news = false;
        for &(left, right) in ranges.iter().flatten() {
            let (l, r) = (offset(left), offset(right));
            if 0 < l && l < r && r <= in_flight {
                news |= self.add(info.ack, at(left), at(right), suspect_at);
            }
        }
        if !news {
            return false;
        }

        let (mut later, mut ranges_later, mut upper) = (0, 0, self.high);
        for h in self.holes.iter_mut().rev() {
            if upper > h.end {
                later += upper - h.end;
                ranges_later += 1;
            }
            upper = h.start;
            if h.is_retransmitted() {
                if self.delivered > h.sent_before {
                    h.next = h.start;
                    h.lost_at = suspect_at;
                }
            } else if self.reo_quarters == 1 && (later > 2 * info.mss || ranges_later >= 3) {
                h.lost_at = h.lost_at.min(info.now);
            }
        }
        true
    }

    fn add(
        &mut self,
        ack: TcpSeqNumber,
        left: TcpSeqNumber,
        right: TcpSeqNumber,
        suspect_at: Instant,
    ) -> bool {
        if self.holes.is_empty() {
            self.high = ack;
            self.delivered = ack;
        }
        let mut news = false;
        let mut i = 0;
        while i < self.holes.len() {
            let h = self.holes[i];
            if h.end <= left {
                i += 1;
                continue;
            }
            if h.start >= right {
                break;
            }
            let lower = Hole {
                end: left,
                next: h.next.min(left),
                ..h
            };
            let upper = Hole {
                start: right,
                next: h.next.max(right),
                ..h
            };
            match (h.start < left, right < h.end) {
                (true, true) => {
                    if self.holes.insert(i + 1, upper).is_err() {
                        return news;
                    }
                    self.holes[i] = lower;
                    i += 1;
                }
                (true, false) => self.holes[i] = lower,
                (false, true) => self.holes[i] = upper,
                (false, false) => {
                    self.holes.remove(i);
                    news = true;
                    continue;
                }
            }
            news = true;
            i += 1;
        }
        if right > self.high {
            if left > self.high {
                let hole = Hole::new(self.high, left, suspect_at);
                if self.holes.push(hole).is_err() {
                    return news;
                }
            }
            self.high = right;
            news = true;
        }
        if news {
            self.delivered = self.delivered.max(right);
        }
        news
    }

    /// The third duplicate acknowledgement: the first hole is lost.
    pub fn on_third_dup_ack(&mut self, now: Instant) {
        if let Some(h) = self.holes.first_mut()
            && self.reo_quarters == 1
            && !h.is_retransmitted()
        {
            h.lost_at = h.lost_at.min(now);
        }
    }

    /// The retransmission timer fired: everything up to `sent` that is not
    /// known to have arrived is lost.
    ///
    /// Returns false if the peer's reports cannot be trusted for that, because
    /// it may have discarded what it reported (RFC 2018, section 8): it does
    /// not acknowledge data next to what it already did, or this is the second
    /// timeout in a row. Then nothing is known, and all has to be sent again.
    pub fn on_timeout(&mut self, ack: TcpSeqNumber, sent: TcpSeqNumber, now: Instant) -> bool {
        let trusted = !self.timed_out && self.holes.first().is_none_or(|h| h.start == ack);
        if self.holes.is_empty() {
            self.high = ack;
            self.delivered = ack;
        }
        if !trusted || self.high < sent && self.holes.push(Hole::new(self.high, sent, now)).is_err()
        {
            self.clear();
            return false;
        }
        self.high = sent;
        for h in self.holes.iter_mut() {
            h.next = h.start;
            h.lost_at = now;
        }
        self.timed_out = true;
        true
    }

    /// A recovery is over.
    pub fn on_recovered(&mut self) {
        self.reo_persist = self.reo_persist.saturating_sub(1);
        if self.reo_persist == 0 {
            self.reo_quarters = 1;
        }
    }

    /// The first octets to retransmit.
    pub fn lost(&self, now: Instant) -> Option<(TcpSeqNumber, TcpSeqNumber)> {
        self.holes
            .iter()
            .find(|h| h.next < h.end && h.lost_at <= now)
            .map(|h| (h.next, h.end))
    }

    /// When the next hole will count as lost.
    pub fn next_loss_at(&self, now: Instant) -> Option<Instant> {
        self.holes
            .iter()
            .filter(|h| h.next < h.end && h.lost_at > now)
            .map(|h| h.lost_at)
            .min()
    }

    /// `start..end` was retransmitted. `sent`: the next new octet to send.
    pub fn on_retransmit(&mut self, start: TcpSeqNumber, end: TcpSeqNumber, sent: TcpSeqNumber) {
        // Two holes can touch: not the one before, which ends where this starts.
        let part_of = |h: &&mut Hole| h.next == start && h.next < h.end;
        if let Some(h) = self.holes.iter_mut().find(part_of) {
            h.next = end.min(h.end);
            h.sent_before = sent;
        }
    }

    /// Whether the octet before `seq` has arrived.
    pub fn has_arrived(&self, seq: TcpSeqNumber) -> bool {
        self.holes.first().is_some_and(|h| h.start < seq)
            && seq <= self.high
            && !self.holes.iter().any(|h| h.start < seq && seq <= h.end)
    }

    /// Octets from `ack` that are no longer in the network: they have arrived,
    /// or are lost and have not been retransmitted (RFC 6675, `SetPipe`).
    pub fn left_network(&self, ack: TcpSeqNumber, now: Instant) -> usize {
        if self.holes.is_empty() {
            return 0;
        }
        self.holes.iter().fold(self.high - ack, |sum, h| {
            let counted = if h.lost_at <= now { h.next } else { h.end };
            sum - (counted - h.start)
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const ACK: i32 = i32::MAX - 150; // the sequence numbers wrap

    fn seq(n: i32) -> TcpSeqNumber {
        TcpSeqNumber(ACK.wrapping_add(n))
    }

    fn ms(n: i64) -> Instant {
        Instant::from_millis(n)
    }

    /// Reports `ranges` at `now`, with 1000 octets sent, a segment size of
    /// 100 and a round trip of 40 ms, so a reordering window of 10 ms.
    fn sack(b: &mut Scoreboard, now: i64, ack: i32, ranges: &[(i32, i32)]) -> bool {
        let mut r = [None; 3];
        for (r, &(a, b)) in r.iter_mut().zip(ranges) {
            *r = Some((seq(a).0 as u32, seq(b).0 as u32));
        }
        b.on_ack(seq(ack), false);
        let info = AckInfo {
            now: ms(now),
            ack: seq(ack),
            sent: seq(1000),
            mss: 100,
            rtt: Duration::from_millis(40),
        };
        b.on_sack(&info, &r)
    }

    fn holes(b: &Scoreboard) -> std::vec::Vec<(i32, i32)> {
        let n = |s: TcpSeqNumber| s.0.wrapping_sub(ACK);
        b.holes.iter().map(|h| (n(h.start), n(h.end))).collect()
    }

    #[test]
    fn holes_are_cut_out_of_the_reports() {
        let mut b = Scoreboard::new();
        assert!(sack(&mut b, 0, 0, &[(100, 200)]));
        assert_eq!(holes(&b), [(0, 100)]);
        assert!(sack(&mut b, 0, 0, &[(400, 500), (100, 200)]));
        assert_eq!(holes(&b), [(0, 100), (200, 400)]);
        // Nothing new.
        assert!(!sack(&mut b, 0, 0, &[(400, 500), (100, 200)]));
        // The middle, the edges and all of a hole.
        assert!(sack(&mut b, 0, 0, &[(250, 300)]));
        assert_eq!(holes(&b), [(0, 100), (200, 250), (300, 400)]);
        assert!(sack(&mut b, 0, 0, &[(200, 220), (350, 500)]));
        assert_eq!(holes(&b), [(0, 100), (220, 250), (300, 350)]);
        assert!(sack(&mut b, 0, 0, &[(200, 600)]));
        assert_eq!(holes(&b), [(0, 100)]);
        b.on_ack(seq(40), true);
        assert_eq!(holes(&b), [(40, 100)]);
        // The hole is lost, so it is not in the network either.
        assert_eq!(b.left_network(seq(40), ms(0)), 560);
        b.on_ack(seq(600), true);
        assert_eq!(holes(&b), []);
        assert_eq!(b.left_network(seq(600), ms(0)), 0);
    }

    #[test]
    fn nonsense_is_ignored() {
        let mut b = Scoreboard::new();
        for r in [(0, 100), (-200, 100), (100, 1001), (300, 200), (100, 100)] {
            assert!(!sack(&mut b, 0, 0, &[r]), "{r:?}");
        }
        // Ranges half the sequence space long.
        for r in [(i32::MAX, -2), (100, i32::MIN), (i32::MIN, 500)] {
            assert!(!sack(&mut b, 0, 0, &[(500, 400), r]), "{r:?}");
        }
        assert_eq!(holes(&b), []);
    }

    #[test]
    fn lost_after_the_reordering_window_or_three_segments() {
        let mut b = Scoreboard::new();
        sack(&mut b, 0, 0, &[(100, 200)]);
        assert_eq!(b.lost(ms(9)), None);
        assert_eq!(b.next_loss_at(ms(9)), Some(ms(10)));
        assert_eq!(b.lost(ms(10)), Some((seq(0), seq(100))));
        assert_eq!(b.next_loss_at(ms(10)), None);
        sack(&mut b, 1, 0, &[(100, 300)]);
        assert_eq!(b.lost(ms(1)), None);
        sack(&mut b, 2, 0, &[(100, 400)]);
        assert_eq!(b.lost(ms(2)), Some((seq(0), seq(100))));
        // Three small segments with gaps between them do as well.
        let mut b = Scoreboard::new();
        sack(&mut b, 0, 0, &[(50, 60), (70, 80)]);
        assert_eq!(b.lost(ms(0)), None);
        sack(&mut b, 0, 0, &[(90, 95)]);
        assert_eq!(b.lost(ms(0)), Some((seq(0), seq(50))));
    }

    #[test]
    fn a_lost_retransmission_is_found_by_later_data() {
        let mut b = Scoreboard::new();
        sack(&mut b, 0, 0, &[(100, 400)]);
        b.on_retransmit(seq(0), seq(100), seq(600));
        assert_eq!(b.lost(ms(0)), None);
        // Sent before the retransmission, so it says nothing about it.
        sack(&mut b, 50, 0, &[(100, 600)]);
        assert_eq!(b.lost(ms(1000)), None);
        sack(&mut b, 60, 0, &[(100, 700)]);
        assert_eq!(b.lost(ms(69)), None);
        assert_eq!(b.lost(ms(70)), Some((seq(0), seq(100))));
    }

    #[test]
    fn a_needless_retransmission_widens_the_window_for_a_while() {
        let mut b = Scoreboard::new();
        assert!(!sack(&mut b, 0, 100, &[(0, 100)]));
        // Only once per round trip.
        assert!(!sack(&mut b, 0, 100, &[(0, 100)]));
        assert!(sack(&mut b, 0, 100, &[(200, 600)]));
        assert_eq!(b.lost(ms(19)), None);
        assert_eq!(b.lost(ms(20)), Some((seq(100), seq(200))));
        for _ in 0..REO_PERSIST {
            assert_eq!(b.reo_quarters, 2);
            b.on_recovered();
        }
        assert_eq!(b.reo_quarters, 1);
        // The other form: the first range lies inside the second.
        assert!(sack(&mut b, 0, 100, &[(300, 400), (200, 700)]));
        assert_eq!(b.reo_quarters, 1, "still the same round trip");
        b.on_ack(seq(1000), true);
        b.on_ack(seq(100), false);
        sack(&mut b, 0, 100, &[(300, 400), (200, 700)]);
        assert_eq!(b.reo_quarters, 2);
    }

    #[test]
    fn a_timeout_loses_all_but_what_arrived() {
        let mut b = Scoreboard::new();
        sack(&mut b, 0, 0, &[(100, 200)]);
        b.on_retransmit(seq(0), seq(100), seq(500));
        assert!(b.on_timeout(seq(0), seq(500), ms(300)));
        assert_eq!(holes(&b), [(0, 100), (200, 500)]);
        assert_eq!(b.lost(ms(300)), Some((seq(0), seq(100))));
        assert_eq!(b.left_network(seq(0), ms(300)), 500);
        b.on_retransmit(seq(0), seq(100), seq(500));
        assert_eq!(b.lost(ms(300)), Some((seq(200), seq(500))));
        assert_eq!(b.left_network(seq(0), ms(300)), 400);
        // The second time the reports are not trusted.
        assert!(!b.on_timeout(seq(0), seq(500), ms(900)));
        assert_eq!(holes(&b), []);
        // Progress brings the trust back.
        assert!(b.on_timeout(seq(0), seq(500), ms(900)));
        b.on_ack(seq(100), true);
        assert!(b.on_timeout(seq(100), seq(500), ms(1900)));
    }

    #[test]
    fn touching_holes() {
        let mut b = Scoreboard::new();
        assert!(b.on_timeout(seq(0), seq(200), ms(0)));
        sack(&mut b, 0, 0, &[(300, 400)]);
        assert_eq!(holes(&b), [(0, 200), (200, 300)]);
        b.on_retransmit(seq(0), seq(200), seq(400));
        assert_eq!(b.lost(ms(10)), Some((seq(200), seq(300))));
        b.on_retransmit(seq(200), seq(300), seq(400));
        assert_eq!(b.lost(ms(10)), None);
    }

    #[test]
    fn a_peer_that_discards_what_it_reported() {
        let mut b = Scoreboard::new();
        sack(&mut b, 0, 0, &[(100, 200), (300, 400)]);
        // Would be 200 if the peer still had the range.
        b.on_ack(seq(100), true);
        assert!(!b.on_timeout(seq(100), seq(500), ms(300)));
        assert_eq!(holes(&b), []);
    }

    #[test]
    fn too_many_holes() {
        let mut b = Scoreboard::new();
        for i in 1..450 {
            sack(&mut b, 0, 0, &[(2 * i, 2 * i + 1)]);
        }
        assert_eq!(b.holes.len(), MAX_HOLES);
        // A report in the middle of a hole that cannot be split is dropped.
        assert!(sack(&mut b, 0, 0, &[(1, 250)]));
        assert!(sack(&mut b, 0, 0, &[(900, 901)]));
        assert!(b.left_network(seq(0), ms(0)) <= 1000);
    }

    /// Against a plain map of which octets have arrived.
    #[test]
    fn random_reports() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(1);
        for _ in 0..200 {
            let mut b = Scoreboard::new();
            let mut arrived = [false; 1000];
            for now in 0..60 {
                let ack = arrived.iter().position(|a| !a).unwrap() as i32;
                if ack >= 998 {
                    break;
                }
                let l = rng.gen_range(ack + 1..999);
                let r = rng.gen_range(l + 1..1000).min(l + 80);
                let new = !arrived[l as usize..r as usize].iter().all(|a| *a);
                assert_eq!(sack(&mut b, now, ack, &[(l, r)]), new);
                arrived[l as usize..r as usize].fill(true);
                let high = arrived.iter().rposition(|a| *a).unwrap() + 1;
                let mut missing = [false; 1000];
                for (s, e) in holes(&b) {
                    missing[s as usize..e as usize].fill(true);
                }
                for i in ack as usize..high {
                    assert_eq!(missing[i], !arrived[i]);
                    assert_eq!(b.has_arrived(seq(i as i32 + 1)), arrived[i]);
                }
                if rng.gen_ratio(1, 4) {
                    let to = (ack as usize + rng.gen_range(1..30)).min(998);
                    arrived[..to].fill(true);
                    let ack = arrived.iter().position(|a| !a).unwrap() as i32;
                    b.on_ack(seq(ack), true);
                }
            }
        }
    }
}
