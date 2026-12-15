//! Sequence numbers: the envelope's 64-bit `seq` field.
//!
//! ```text
//!  63        56 55                                                0
//! +------------+---------------------------------------------------+
//! |   lane     |                    counter                        |
//! +------------+---------------------------------------------------+
//! ```
//!
//! Each lane is an independent sender with its own counter starting at 1.
//! Every authenticated packet, data or control, takes the next counter value
//! of its lane. Lane 0 is the XDP program on the PoP and the agent; lane 1
//! is the edge daemon; lanes 2 to 255 are reserved. A receiver keeps one
//! replay window per lane it accepts ([`crate::replay`]).
//!
//! `seq` is zero only on unauthenticated control messages (session zero).

/// Bits of `seq` used by the counter.
pub const COUNTER_BITS: u32 = 56;

/// Largest counter value in a lane.
pub const COUNTER_MAX: u64 = (1 << COUNTER_BITS) - 1;

/// When any lane's counter passes this value the agent must rekey
/// ("Rekey"). Half the counter space, so rekeying has ample room.
pub const REKEY_AFTER_COUNTER: u64 = 1 << 55;

/// Lane of the PoP's XDP program (to-agent and mesh data).
pub const LANE_XDP: u8 = 0;
/// Lane the agent sends on. Agents send on lane 0 only.
pub const LANE_AGENT: u8 = 0;
/// Lane of the PoP's edge daemon (control replies and relayed data).
pub const LANE_DAEMON: u8 = 1;
/// First reserved lane. Lanes from here to 255 must not be sent on yet.
pub const LANE_FIRST_RESERVED: u8 = 2;

/// A sequence number split into lane and counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(u64);

impl Seq {
    /// Builds a sequence number. `None` if `counter` is 0 or above
    /// [`COUNTER_MAX`].
    #[inline(always)]
    pub const fn new(lane: u8, counter: u64) -> Option<Self> {
        if counter == 0 || counter > COUNTER_MAX {
            None
        } else {
            Some(Self(pack(lane, counter)))
        }
    }

    /// Wraps the raw `seq` header field without checking it.
    #[inline(always)]
    pub const fn from_wire(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw `seq` header field.
    #[inline(always)]
    pub const fn to_wire(self) -> u64 {
        self.0
    }

    /// The lane (top 8 bits).
    #[inline(always)]
    pub const fn lane(self) -> u8 {
        lane(self.0)
    }

    /// The counter (low 56 bits).
    #[inline(always)]
    pub const fn counter(self) -> u64 {
        counter(self.0)
    }
}

/// Packs a lane and counter into a raw `seq` value. The counter is masked
/// to 56 bits.
#[inline(always)]
pub const fn pack(lane: u8, counter: u64) -> u64 {
    ((lane as u64) << COUNTER_BITS) | (counter & COUNTER_MAX)
}

/// Lane of a raw `seq` value.
#[inline(always)]
pub const fn lane(raw: u64) -> u8 {
    (raw >> COUNTER_BITS) as u8
}

/// Counter of a raw `seq` value.
#[inline(always)]
pub const fn counter(raw: u64) -> u64 {
    raw & COUNTER_MAX
}

/// The send side of one lane: hands out counters 1, 2, 3, ...
///
/// Single-threaded. A multi-threaded agent keeps an `AtomicU64` instead and
/// calls [`pack`] on `fetch_add(1) + 1`; XDP does the same with an atomic
/// add on `SessionState::tx_seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqCounter {
    lane: u8,
    last: u64,
}

/// The lane's counter space is used up; the session must be replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterExhausted;

impl core::fmt::Display for CounterExhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("sequence counter exhausted")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CounterExhausted {}

impl SeqCounter {
    /// A fresh counter for `lane`; the first value handed out is 1.
    pub const fn new(lane: u8) -> Self {
        Self { lane, last: 0 }
    }

    /// A counter going on after `last`, the last one another holder of the
    /// same lane handed out (a daemon that replaces another).
    pub const fn resume(lane: u8, last: u64) -> Self {
        Self { lane, last }
    }

    /// The next sequence number.
    pub fn next_seq(&mut self) -> Result<Seq, CounterExhausted> {
        let next = self.last.checked_add(1).ok_or(CounterExhausted)?;
        let seq = Seq::new(self.lane, next).ok_or(CounterExhausted)?;
        self.last = next;
        Ok(seq)
    }

    /// The last counter handed out (0 if none).
    pub const fn last(&self) -> u64 {
        self.last
    }

    /// Whether this lane has passed [`REKEY_AFTER_COUNTER`].
    pub const fn needs_rekey(&self) -> bool {
        self.last > REKEY_AFTER_COUNTER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        let s = Seq::new(1, 42).unwrap();
        assert_eq!(s.to_wire(), 0x0100_0000_0000_002a);
        assert_eq!(s.lane(), 1);
        assert_eq!(s.counter(), 42);
        assert_eq!(Seq::new(0, 0), None);
        assert_eq!(Seq::new(0, COUNTER_MAX + 1), None);
        assert_eq!(Seq::new(255, COUNTER_MAX).unwrap().to_wire(), u64::MAX);
        assert_eq!(lane(u64::MAX), 255);
        assert_eq!(counter(u64::MAX), COUNTER_MAX);
    }

    #[test]
    fn counter_runs_out() {
        let mut c = SeqCounter::new(LANE_DAEMON);
        assert_eq!(c.next_seq().unwrap().counter(), 1);
        assert_eq!(c.next_seq().unwrap().lane(), LANE_DAEMON);
        assert_eq!(SeqCounter::resume(LANE_DAEMON, c.last()), c);
        c.last = COUNTER_MAX - 1;
        assert!(c.needs_rekey());
        assert_eq!(c.next_seq().unwrap().counter(), COUNTER_MAX);
        assert_eq!(c.next_seq(), Err(CounterExhausted));
    }
}
