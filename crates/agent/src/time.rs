//! Time as plain numbers so every state machine can be driven by tests
//! without sleeping. The runtime converts its clock into [`Ms`] once per
//! event; nothing below the runtime reads a clock.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Monotonic milliseconds since the agent started.
pub type Ms = u64;

#[derive(Clone, Copy, Debug)]
pub struct Clock {
    start: Instant,
}

impl Clock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    pub fn now(&self) -> Ms {
        self.start.elapsed().as_millis() as Ms
    }

    pub fn at(&self, ms: Ms) -> Instant {
        self.start + std::time::Duration::from_millis(ms)
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

/// Wall-clock seconds since the Unix epoch, now.
pub fn unix_s() -> u64 {
    unix_ms(SystemTime::now()) / 1000
}

/// Wall-clock milliseconds since the Unix epoch (0 if the clock is before
/// 1970). Used for link epochs and handshake timestamps only.
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
