//! Replay protection: sliding windows over sequence counters.
//!
//! Always run these checks **after** the MAC has verified; nothing about an
//! unauthenticated packet may change replay state.
//!
//! # The window
//!
//! [`ReplayWindow`] is a 1024-bit ring bitmap plus the highest counter
//! accepted (RFC 6479 / WireGuard style). Bits are cleared a 64-bit block at
//! a time as the window slides, so the guaranteed depth is
//! [`WINDOW`] = 960 counters: any counter more than 960 below the highest
//! accepted one is rejected as too old, every counter within 960 is tracked
//! exactly. Receivers that check in one thread use it: the agent, and the
//! edge daemon's own checks of what XDP passes up. The PoP's XDP program
//! uses [`SharedWindow`] instead (below).
//!
//! # Agent
//!
//! The agent receives on lane 0 (PoP XDP) and lane 1 (PoP daemon), so it
//! keeps a [`LaneReplay<2>`]: one window per lane, lanes fully independent.
//! Mesh receivers accept lane 0 only and use [`LaneReplay<1>`].
//!
//! # PoP: one window shared by every CPU
//!
//! XDP runs on every CPU at once and a multi-queue NIC may deliver one
//! session's packets, and a replay of any of them, to any CPU. So the PoP
//! keeps one [`SharedWindow`] per session that all CPUs update with
//! compare-and-swap, next to the shared `rx_max` (highest accepted `seq`,
//! also compare-and-swap). Acceptance of a counter is the single
//! compare-and-swap that sets its bit, so it happens at most once, whatever
//! CPU each copy lands on. (Before layout 4 the bitmap was per CPU, and a
//! replay processed on another CPU than the original was accepted,
//! which a test on real machines showed.)
//!
//! The pure decision is [`pop_check`] (lane, zero, too old against
//! `rx_max`, rebinding gate); the XDP program then claims the counter with
//! [`claim_with`] and performs what the returned [`PopAction`] says:
//!
//! ```text
//! match replay::pop_check(rx_max_seen, seq, same_endpoint)? {
//!     PopAction::Accept { raise_rx_max } => {
//!         claim_with(seq, load(slot), cas(slot))?;           // else drop
//!         if raise_rx_max { CAS loop: while let Some(new) = replay::raise_to(cur, seq)
//!                           (at most RX_MAX_CAS_RETRIES attempts) }
//!     }
//!     PopAction::Rebind => {
//!         claim_with(seq, ...)?;                              // else drop
//!         if CAS(rx_max, rx_max_seen -> seq) fails { drop }
//!         store new endpoint atomically; emit event
//!     }
//! }
//! ```
//!
//! ## The shared window
//!
//! [`SHARED_SLOTS`] = 32 words of 64 bits. Counter `c` belongs to block
//! `b = c / 32` and lives in slot `b % 32`; the slot holds the low 32 bits
//! of the block number it currently tracks (its *tag*, high half) and that
//! block's 32 bits (low half), so one 64-bit compare-and-swap reads and
//! changes both together. [`shared_slot_update`] is the step:
//!
//! - slot never written (no bit set; every write sets one): taken for `b`;
//! - slot tag = `b`: bit set means duplicate; else set it;
//! - slot tag older than `b`: the slot is reclaimed for block `b` with only
//!   this bit set (its old block is more than [`SHARED_EXACT_DEPTH`] below);
//! - slot tag newer than `b`: too old.
//!
//! A slot's tag only ever moves forward and a bit is only cleared by moving
//! the tag forward, after which every counter of the old block is too old.
//! So no counter is accepted twice. A counter is refused as too old by the
//! slot only if a counter at least [`SHARED_EXACT_DEPTH`] + 1 = 993 above it
//! was accepted, so with the 960-counter `rx_max` check in front
//! ([`WINDOW`], the same depth as [`ReplayWindow`]) nothing inside the
//! window is ever dropped by the slot.
//!
//! Tags are compared with wrapping arithmetic on 32 bits, which is exact
//! while the counters of one session that are being processed at the same
//! moment, and the counters seen by one slot in a row, are less than 2^36
//! apart (sequential counters from 1, rekey at 2^55, and a bounded number
//! of packets in flight make that hold in practice).
//!
//! The claim loop retries a lost compare-and-swap at most
//! [`CLAIM_ATTEMPTS`] times. Every lost attempt means another CPU changed
//! the same slot; while the counters in flight for a session span fewer
//! than 1024 (so a slot sees at most two blocks: 32 + 31 other bits plus one
//! reclaim), 64 attempts always reach a verdict. Exhausting them returns
//! [`ReplayError::Contended`] (the packet is dropped, never accepted).

use crate::seq;
use core::fmt;

/// Bits in the window bitmap.
pub const WINDOW_BITS: u64 = 1024;
/// 64-bit words in the bitmap.
pub const WINDOW_WORDS: usize = 16;
/// Guaranteed window depth: counters within this distance below the highest
/// accepted counter are tracked exactly; older ones are rejected.
pub const WINDOW: u64 = WINDOW_BITS - 64;
/// Bound for the XDP program's compare-and-swap retry loop when raising
/// `rx_max`. Losing every attempt only means another CPU raised it higher.
pub const RX_MAX_CAS_RETRIES: usize = 8;
/// Words in a [`SharedWindow`].
pub const SHARED_SLOTS: usize = 32;
/// Counters per [`SharedWindow`] slot (the low half of the word).
pub const SHARED_SLOT_COUNTERS: u64 = 32;
/// Every counter at most this far below the highest claimed one is tracked
/// exactly by a [`SharedWindow`]: `(SHARED_SLOTS - 1) * 32` = 992.
pub const SHARED_EXACT_DEPTH: u64 = (SHARED_SLOTS as u64 - 1) * SHARED_SLOT_COUNTERS;
/// Bound of the claim loop ([`claim_with`]); see the module docs.
pub const CLAIM_ATTEMPTS: usize = 64;

const _: () = assert!(SHARED_EXACT_DEPTH >= WINDOW);

/// Why a packet was rejected by a replay check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Counter zero is never sent.
    ZeroCounter,
    /// The lane is not one this receiver accepts.
    WrongLane(u8),
    /// More than [`WINDOW`] below the highest accepted counter.
    TooOld,
    /// Already accepted.
    Duplicate,
    /// From a new outer source but not above `rx_max`: a possible replay
    /// trying to move the agent's endpoint.
    RebindNotNewer,
    /// The shared window's compare-and-swap lost [`CLAIM_ATTEMPTS`] times
    /// in a row to other CPUs; the packet is dropped, never accepted.
    Contended,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCounter => f.write_str("sequence counter zero"),
            Self::WrongLane(l) => write!(f, "unexpected sequence lane {l}"),
            Self::TooOld => f.write_str("sequence too old"),
            Self::Duplicate => f.write_str("duplicate sequence"),
            Self::RebindNotNewer => f.write_str("rebinding packet not newer than rx_max"),
            Self::Contended => f.write_str("replay window contended"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ReplayError {}

/// Sliding replay window for one lane. See the module docs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    /// Highest counter marked (0 = none yet).
    pub top: u64,
    /// Ring bitmap: bit `c % 64` of word `(c / 64) % 16` is counter `c`.
    pub bits: [u64; WINDOW_WORDS],
}

#[inline(always)]
const fn word_index(counter: u64) -> usize {
    ((counter >> 6) & (WINDOW_WORDS as u64 - 1)) as usize
}

#[inline(always)]
const fn bit_mask(counter: u64) -> u64 {
    1u64.wrapping_shl((counter & 63) as u32)
}

impl ReplayWindow {
    /// An empty window.
    pub const fn new() -> Self {
        Self {
            top: 0,
            bits: [0; WINDOW_WORDS],
        }
    }

    /// Whether `counter` would be accepted. Does not change the window.
    #[inline(always)]
    pub fn check(&self, counter: u64) -> Result<(), ReplayError> {
        if counter == 0 {
            return Err(ReplayError::ZeroCounter);
        }
        if counter > self.top {
            return Ok(());
        }
        if self.top - counter >= WINDOW {
            return Err(ReplayError::TooOld);
        }
        let word = self
            .bits
            .get(word_index(counter))
            .copied()
            .unwrap_or(u64::MAX);
        if word & bit_mask(counter) != 0 {
            Err(ReplayError::Duplicate)
        } else {
            Ok(())
        }
    }

    /// Records `counter` as seen, sliding the window forward if it is new.
    /// Call only after [`ReplayWindow::check`] passed (and the MAC before
    /// that). The loop runs at most 16 times.
    #[inline(always)]
    pub fn mark(&mut self, counter: u64) {
        if counter > self.top {
            let cur = self.top >> 6;
            let new = counter >> 6;
            let advance = new - cur;
            for i in 0..WINDOW_WORDS as u64 {
                if i >= advance {
                    break;
                }
                let idx = word_index((cur + 1 + i) << 6);
                if let Some(w) = self.bits.get_mut(idx) {
                    *w = 0;
                }
            }
            self.top = counter;
        }
        if let Some(w) = self.bits.get_mut(word_index(counter)) {
            *w |= bit_mask(counter);
        }
    }

    /// [`check`](Self::check) then [`mark`](Self::mark).
    #[inline(always)]
    pub fn check_and_mark(&mut self, counter: u64) -> Result<(), ReplayError> {
        self.check(counter)?;
        self.mark(counter);
        Ok(())
    }
}

/// Per-lane replay state for a receiver accepting lanes `0..N`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneReplay<const N: usize> {
    lanes: [ReplayWindow; N],
}

impl<const N: usize> Default for LaneReplay<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LaneReplay<N> {
    /// Empty windows for every lane.
    pub const fn new() -> Self {
        Self {
            lanes: [ReplayWindow::new(); N],
        }
    }

    /// Checks a raw `seq` value without recording it.
    pub fn check(&self, raw_seq: u64) -> Result<(), ReplayError> {
        let lane = seq::lane(raw_seq);
        self.lanes
            .get(lane as usize)
            .ok_or(ReplayError::WrongLane(lane))?
            .check(seq::counter(raw_seq))
    }

    /// Checks and records a raw `seq` value.
    pub fn check_and_mark(&mut self, raw_seq: u64) -> Result<(), ReplayError> {
        let lane = seq::lane(raw_seq);
        self.lanes
            .get_mut(lane as usize)
            .ok_or(ReplayError::WrongLane(lane))?
            .check_and_mark(seq::counter(raw_seq))
    }

    /// The window of one lane.
    pub fn lane(&self, lane: u8) -> Option<&ReplayWindow> {
        self.lanes.get(lane as usize)
    }
}

/// What the PoP must do with a packet that passed [`pop_check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopAction {
    /// From the session's current endpoint: claim the counter in the
    /// shared window ([`claim_with`]) and, if that succeeds and
    /// `raise_rx_max`, raise the shared `rx_max` to `seq` by CAS.
    Accept {
        /// `seq` is above the `rx_max` value that was read.
        raise_rx_max: bool,
    },
    /// From a new outer source with a `seq` above `rx_max`: NAT rebinding.
    /// Claim the counter, then CAS `rx_max` from the value read to `seq`;
    /// only if both succeed store the new endpoint; otherwise drop.
    Rebind,
}

/// The PoP's replay decision for an agent or mesh packet, before
/// the shared window is claimed.
///
/// - `rx_max`: the shared highest accepted `seq`, as read;
/// - `raw_seq`: the packet's `seq` (lane 0 required, so it equals the
///   counter);
/// - `same_endpoint`: the outer source equals the session's peer endpoint.
#[inline(always)]
pub fn pop_check(rx_max: u64, raw_seq: u64, same_endpoint: bool) -> Result<PopAction, ReplayError> {
    let lane = seq::lane(raw_seq);
    if lane != seq::LANE_AGENT {
        return Err(ReplayError::WrongLane(lane));
    }
    if raw_seq == 0 {
        return Err(ReplayError::ZeroCounter);
    }
    if !same_endpoint {
        return if raw_seq > rx_max {
            Ok(PopAction::Rebind)
        } else {
            Err(ReplayError::RebindNotNewer)
        };
    }
    if rx_max >= raw_seq && rx_max - raw_seq >= WINDOW {
        return Err(ReplayError::TooOld);
    }
    Ok(PopAction::Accept {
        raise_rx_max: raw_seq > rx_max,
    })
}

/// One step of the `rx_max` CAS loop: `Some(seq)` if `seq` is still above
/// the current value (try the CAS), `None` if there is nothing to do.
#[inline(always)]
pub const fn raise_to(current_rx_max: u64, raw_seq: u64) -> Option<u64> {
    if raw_seq > current_rx_max {
        Some(raw_seq)
    } else {
        None
    }
}

/// The PoP's per-session replay bitmap, shared by every CPU (the `REPLAY`
/// map value, 256 bytes, `repr(C)`). See the module docs. Only
/// ever change a slot with [`shared_slot_update`] and a 64-bit
/// compare-and-swap ([`claim_with`]); [`SharedWindow::claim`] is the
/// single-threaded form.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedWindow {
    /// Tag (low 32 bits of the block number) in the high half, the block's
    /// counters in the low half.
    pub slots: [u64; SHARED_SLOTS],
}

impl Default for SharedWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// The slot of `counter` in a [`SharedWindow`] (always `< SHARED_SLOTS`).
#[inline(always)]
pub const fn shared_slot(counter: u64) -> usize {
    ((counter / SHARED_SLOT_COUNTERS) % SHARED_SLOTS as u64) as usize
}

/// The value a slot currently holding `slot` must be changed to so that
/// `counter` is claimed, or why it cannot be. `counter` must not be 0.
#[inline(always)]
pub const fn shared_slot_update(slot: u64, counter: u64) -> Result<u64, ReplayError> {
    let block = counter / SHARED_SLOT_COUNTERS;
    let tag = block as u32;
    let bit = 1u64 << (counter % SHARED_SLOT_COUNTERS);
    let slot_tag = (slot >> 32) as u32;
    if slot as u32 == 0 {
        // Never written (every write sets a bit): any block may take it.
        Ok(((tag as u64) << 32) | bit)
    } else if slot_tag == tag {
        if slot & bit != 0 {
            Err(ReplayError::Duplicate)
        } else {
            Ok(slot | bit)
        }
    } else if (tag.wrapping_sub(slot_tag) as i32) > 0 {
        Ok(((tag as u64) << 32) | bit)
    } else {
        Err(ReplayError::TooOld)
    }
}

/// Claims `counter` in one slot of a shared window: `load` reads the slot,
/// `cas(old, new)` replaces it (`Ok(old)`) or returns what it held
/// (`Err(actual)`). Gives up with [`ReplayError::Contended`] after
/// [`CLAIM_ATTEMPTS`] lost compare-and-swaps. Returns `Ok` exactly when
/// this call set the counter's bit.
#[inline(always)]
pub fn claim_with<L, C>(counter: u64, load: L, mut cas: C) -> Result<(), ReplayError>
where
    L: FnOnce() -> u64,
    C: FnMut(u64, u64) -> Result<u64, u64>,
{
    if counter == 0 {
        return Err(ReplayError::ZeroCounter);
    }
    let mut cur = load();
    for _ in 0..CLAIM_ATTEMPTS {
        let new = shared_slot_update(cur, counter)?;
        match cas(cur, new) {
            Ok(_) => return Ok(()),
            Err(actual) => cur = actual,
        }
    }
    Err(ReplayError::Contended)
}

impl SharedWindow {
    /// An empty window.
    pub const fn new() -> Self {
        Self {
            slots: [0; SHARED_SLOTS],
        }
    }

    /// Claims `counter` (single-threaded). `Ok` if it was not claimed
    /// before and is not too old for its slot.
    pub fn claim(&mut self, counter: u64) -> Result<(), ReplayError> {
        let slot = self
            .slots
            .get_mut(shared_slot(counter))
            .ok_or(ReplayError::TooOld)?;
        let v = *slot;
        claim_with(counter, || v, |old, new| {
            *slot = new;
            Ok(old)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_and_duplicates() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.check_and_mark(0), Err(ReplayError::ZeroCounter));
        for c in 1..=3000 {
            assert_eq!(w.check_and_mark(c), Ok(()), "{c}");
            assert_eq!(w.check_and_mark(c), Err(ReplayError::Duplicate), "{c}");
        }
        assert_eq!(w.top, 3000);
    }

    #[test]
    fn reordered_within_window() {
        let mut w = ReplayWindow::new();
        w.check_and_mark(2000).unwrap();
        // Everything in (2000 - 960, 2000) is still acceptable once.
        for c in (2000 - WINDOW + 1..2000).rev() {
            assert_eq!(w.check_and_mark(c), Ok(()), "{c}");
        }
        for c in 2000 - WINDOW + 1..=2000 {
            assert_eq!(w.check(c), Err(ReplayError::Duplicate), "{c}");
        }
        assert_eq!(w.check(2000 - WINDOW), Err(ReplayError::TooOld));
        assert_eq!(w.check(1), Err(ReplayError::TooOld));
    }

    #[test]
    fn window_edge_exact() {
        // For every alignment of top, the 960 counters below it are exact
        // and the 961st is too old.
        for top in 1000..1128u64 {
            let mut w = ReplayWindow::new();
            w.check_and_mark(top).unwrap();
            assert_eq!(w.check(top - WINDOW + 1), Ok(()));
            assert_eq!(w.check(top - WINDOW), Err(ReplayError::TooOld));
            w.mark(top - WINDOW + 1);
            assert_eq!(w.check(top - WINDOW + 1), Err(ReplayError::Duplicate));
        }
    }

    #[test]
    fn large_jump_clears_window() {
        let mut w = ReplayWindow::new();
        for c in 1..=100 {
            w.mark(c);
        }
        let far = 1u64 << 50;
        assert_eq!(w.check_and_mark(far), Ok(()));
        assert_eq!(w.check(100), Err(ReplayError::TooOld));
        // Counters just below the jump were never seen, so they pass.
        for c in far - 500..far {
            assert_eq!(w.check(c), Ok(()), "{c}");
        }
        // Jumping exactly 16 blocks must not leave stale bits.
        let mut w = ReplayWindow::new();
        w.mark(5);
        w.mark(5 + 16 * 64);
        assert_eq!(w.check(5 + 16 * 64 - 1), Ok(()));
        assert_eq!(w.bits.iter().map(|b| b.count_ones()).sum::<u32>(), 1);
    }

    #[test]
    fn counter_max_wraparound_edge() {
        let mut w = ReplayWindow::new();
        let max = crate::seq::COUNTER_MAX;
        assert_eq!(w.check_and_mark(max), Ok(()));
        assert_eq!(w.check_and_mark(max), Err(ReplayError::Duplicate));
        assert_eq!(w.check_and_mark(max - 1), Ok(()));
        assert_eq!(w.check(1), Err(ReplayError::TooOld));
        // A full u64 counter (never produced by Seq) is still handled
        // without overflow.
        let mut w = ReplayWindow::new();
        assert_eq!(w.check_and_mark(u64::MAX), Ok(()));
        assert_eq!(w.check_and_mark(u64::MAX - WINDOW + 1), Ok(()));
        assert_eq!(w.check(u64::MAX - WINDOW), Err(ReplayError::TooOld));
    }

    #[test]
    fn lanes_are_independent() {
        let mut r = LaneReplay::<2>::new();
        let l0 = |c| seq::pack(0, c);
        let l1 = |c| seq::pack(1, c);
        assert_eq!(r.check_and_mark(l1(5000)), Ok(()));
        // Lane 1 far ahead neither advances nor blocks lane 0.
        assert_eq!(r.check_and_mark(l0(1)), Ok(()));
        assert_eq!(r.lane(0).unwrap().top, 1);
        assert_eq!(r.check_and_mark(l0(1)), Err(ReplayError::Duplicate));
        assert_eq!(r.check_and_mark(l1(1)), Err(ReplayError::TooOld));
        assert_eq!(r.check_and_mark(l0(2)), Ok(()));
        assert_eq!(
            r.check_and_mark(seq::pack(2, 1)),
            Err(ReplayError::WrongLane(2))
        );
        let mut mesh = LaneReplay::<1>::new();
        assert_eq!(mesh.check_and_mark(l1(1)), Err(ReplayError::WrongLane(1)));
        assert_eq!(mesh.check_and_mark(l0(1)), Ok(()));
    }

    /// Model of the PoP design: shared rx_max and one shared window. `cpu`
    /// is irrelevant to the outcome now, which is the point.
    struct PopModel {
        rx_max: u64,
        window: SharedWindow,
        endpoint: u64,
    }

    impl PopModel {
        fn rx(&mut self, _cpu: usize, seq: u64, src: u64) -> Result<(), ReplayError> {
            let seen = self.rx_max;
            match pop_check(seen, seq, src == self.endpoint)? {
                PopAction::Accept { raise_rx_max } => {
                    self.window.claim(seq)?;
                    if raise_rx_max {
                        if let Some(n) = raise_to(self.rx_max, seq) {
                            self.rx_max = n;
                        }
                    }
                }
                PopAction::Rebind => {
                    self.window.claim(seq)?;
                    // CAS from the value read.
                    if self.rx_max != seen {
                        return Err(ReplayError::RebindNotNewer);
                    }
                    self.rx_max = seq;
                    self.endpoint = src;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn pop_design() {
        let mut m = PopModel {
            rx_max: 0,
            window: SharedWindow::new(),
            endpoint: 1,
        };
        for s in 1..=10 {
            m.rx(0, s, 1).unwrap();
        }
        // Replay from the same endpoint, on any CPU: rejected.
        assert_eq!(m.rx(0, 7, 1), Err(ReplayError::Duplicate));
        assert_eq!(m.rx(3, 7, 1), Err(ReplayError::Duplicate));
        // Replay from a different source: rejected, endpoint unchanged.
        assert_eq!(m.rx(2, 7, 99), Err(ReplayError::RebindNotNewer));
        assert_eq!(m.rx(2, 10, 99), Err(ReplayError::RebindNotNewer));
        assert_eq!(m.endpoint, 1);
        // Reordered packet within the window: accepted once.
        m.rx(0, 12, 1).unwrap();
        m.rx(1, 11, 1).unwrap();
        assert_eq!(m.rx(2, 11, 1), Err(ReplayError::Duplicate));
        // A rebinding packet with a new higher seq: accepted, endpoint moves.
        m.rx(1, 13, 2).unwrap();
        assert_eq!(m.endpoint, 2);
        assert_eq!(m.rx_max, 13);
        // A copy of it from the old endpoint is a replay.
        assert_eq!(m.rx(0, 13, 1), Err(ReplayError::RebindNotNewer));
        assert_eq!(m.rx(0, 13, 2), Err(ReplayError::Duplicate));
        // Too old relative to the shared rx_max.
        m.rx(1, 5000, 2).unwrap();
        assert_eq!(m.rx(3, 5000 - WINDOW, 2), Err(ReplayError::TooOld));
        // Within the window: accepted once, on any CPU.
        m.rx(3, 4500, 2).unwrap();
        assert_eq!(m.rx(0, 4500, 2), Err(ReplayError::Duplicate));
        // Agent packets must be lane 0.
        assert_eq!(
            m.rx(0, seq::pack(1, 6000), 2),
            Err(ReplayError::WrongLane(1))
        );
        assert_eq!(m.rx(0, 0, 2), Err(ReplayError::ZeroCounter));
    }

    #[test]
    fn shared_window_in_order_and_duplicates() {
        let mut w = SharedWindow::new();
        assert_eq!(w.claim(0), Err(ReplayError::ZeroCounter));
        for c in 1..=5000 {
            assert_eq!(w.claim(c), Ok(()), "{c}");
            assert_eq!(w.claim(c), Err(ReplayError::Duplicate), "{c}");
        }
    }

    #[test]
    fn shared_window_exact_depth() {
        // For every alignment of the newest counter, every counter within
        // SHARED_EXACT_DEPTH below it is still claimable once (in any
        // order), and the slot refuses only counters further down.
        for top in 2000..2100u64 {
            let mut w = SharedWindow::new();
            w.claim(top).unwrap();
            for c in (top - SHARED_EXACT_DEPTH..top).rev() {
                assert_eq!(w.claim(c), Ok(()), "top {top} counter {c}");
            }
            for c in top - SHARED_EXACT_DEPTH..=top {
                assert_eq!(w.claim(c), Err(ReplayError::Duplicate), "top {top} counter {c}");
            }
            // The block 32 below the top's block is always gone.
            let gone = (top / 32 - 32) * 32;
            assert_eq!(w.claim(gone), Err(ReplayError::TooOld), "top {top}");
            assert_eq!(w.claim(1), Err(ReplayError::TooOld), "top {top}");
        }
    }

    #[test]
    fn shared_window_jumps() {
        let mut w = SharedWindow::new();
        for c in 1..=100 {
            w.claim(c).unwrap();
        }
        // A jump of 2^34 (below the 2^36 tag range; see the module docs).
        let far = 1u64 << 34;
        assert_eq!(w.claim(far), Ok(()));
        // Counters just below the jump were never seen, so they pass.
        for c in far - 500..far {
            assert_eq!(w.claim(c), Ok(()), "{c}");
        }
        // Slots the jump did not touch still hold their old blocks; the
        // rx_max check in pop_check is what refuses those counters.
        assert_eq!(w.claim(100), Err(ReplayError::Duplicate));
        assert_eq!(
            pop_check(far, 100, true),
            Err(ReplayError::TooOld)
        );
        // Largest counter.
        let max = crate::seq::COUNTER_MAX;
        let mut w = SharedWindow::new();
        assert_eq!(w.claim(max), Ok(()));
        assert_eq!(w.claim(max), Err(ReplayError::Duplicate));
        assert_eq!(w.claim(max - 1), Ok(()));
        assert_eq!(w.claim(max - SHARED_EXACT_DEPTH), Ok(()));
    }

    #[test]
    fn shared_slot_steps() {
        // An empty slot takes any block.
        assert_eq!(shared_slot_update(0, 1), Ok(0b10));
        // Block 2^45 + 5 (tag 5), counter 3 of it.
        assert_eq!(shared_slot_update(0, (1 << 50) + 5 * 32 + 3), Ok((5 << 32) | (1 << 3)));
        assert_eq!(shared_slot_update(7 << 32, 32 * 3), Ok((3 << 32) | 1));
        assert_eq!(shared_slot_update(0b10, 1), Err(ReplayError::Duplicate));
        // Block 32 reclaims slot 0 from block 0.
        assert_eq!(shared_slot(32 * 32 + 5), 0);
        assert_eq!(shared_slot_update(0b10, 32 * 32 + 5), Ok((32 << 32) | (1 << 5)));
        // And block 0 is then too old there.
        assert_eq!(
            shared_slot_update((32 << 32) | (1 << 5), 1),
            Err(ReplayError::TooOld)
        );
        // Tags compare with wrap-around across 2^32 blocks.
        let old = (u32::MAX as u64) << 32;
        let next = (1u64 << 37) + 31 * 32; // block 2^32 + 31: tag 31
        assert!(shared_slot_update(old | 1, next).is_ok());
        assert_eq!(shared_slot(next), 31);
        assert_eq!(shared_slot(u64::MAX), 31);
    }

    #[test]
    fn claim_gives_up_only_when_contended() {
        // A CAS that always loses to a slot holding the same value never
        // reaches a verdict: Contended after CLAIM_ATTEMPTS, never Ok.
        let mut calls = 0;
        let r = claim_with(5, || 0, |_, _| {
            calls += 1;
            Err(0)
        });
        assert_eq!(r, Err(ReplayError::Contended));
        assert_eq!(calls, CLAIM_ATTEMPTS);
    }

    /// The claim loop with real atomics and threads: every thread offers
    /// every counter (in its own shuffled order, batches inside the
    /// window, a barrier between batches). Each counter must be claimed
    /// exactly once.
    #[test]
    fn shared_window_threads() {
        use std::sync::{
            atomic::{AtomicU64, Ordering::SeqCst},
            Barrier,
        };
        const THREADS: usize = 8;
        const BATCH: u64 = 480;
        const BATCHES: u64 = 200;
        let slots: [AtomicU64; SHARED_SLOTS] = core::array::from_fn(|_| AtomicU64::new(0));
        let rx_max = AtomicU64::new(0);
        let barrier = Barrier::new(THREADS);
        let wins: Vec<Vec<u64>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..THREADS)
                .map(|t| {
                    let (slots, rx_max, barrier) = (&slots, &rx_max, &barrier);
                    s.spawn(move || {
                        let mut rng = 0x2545_f491_4f6c_dd1du64 ^ ((t as u64 + 1) * 0x9e37_79b9);
                        let mut won = Vec::new();
                        for b in 0..BATCHES {
                            let mut order: Vec<u64> = (b * BATCH + 1..=(b + 1) * BATCH).collect();
                            for i in (1..order.len()).rev() {
                                rng ^= rng << 13;
                                rng ^= rng >> 7;
                                rng ^= rng << 17;
                                order.swap(i, (rng % (i as u64 + 1)) as usize);
                            }
                            barrier.wait();
                            for c in order {
                                let seen = rx_max.load(SeqCst);
                                let Ok(PopAction::Accept { raise_rx_max }) = pop_check(seen, c, true) else {
                                    continue;
                                };
                                let slot = &slots[shared_slot(c)];
                                let r = claim_with(c, || slot.load(SeqCst), |o, n| {
                                    slot.compare_exchange(o, n, SeqCst, SeqCst)
                                });
                                match r {
                                    Ok(()) => won.push(c),
                                    Err(ReplayError::Duplicate) => {}
                                    Err(e) => panic!("counter {c}: {e}"),
                                }
                                if r.is_ok() && raise_rx_max {
                                    rx_max.fetch_max(c, SeqCst);
                                }
                            }
                        }
                        won
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut all: Vec<u64> = wins.into_iter().flatten().collect();
        all.sort_unstable();
        let expected: Vec<u64> = (1..=BATCH * BATCHES).collect();
        assert_eq!(all.len(), expected.len(), "duplicates or misses");
        assert_eq!(all, expected);
    }
}
