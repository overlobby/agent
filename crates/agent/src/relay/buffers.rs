//! Buffers of layer-4 TCP connections, under one memory cap for the whole
//! agent.
//!
//! One connection moves at most one buffer per round trip, so fast transfers
//! need big buffers, but giving every connection big ones could take
//! hundreds of megabytes. So connections start small and the busy ones grow.
//!
//! smoltcp cannot resize the buffers of a live socket. The send buffer grows
//! anyway, because it is address space that takes no memory until written:
//! every socket gets [`TX_MAX`] of it, and [`SendBuffer`] limits how far into
//! it the agent writes. That works because smoltcp goes back to the start of
//! the buffer whenever it has emptied. The receive buffer has no such limit
//! (the player decides when to fill it), so its size is fixed when the
//! connection opens.

use crate::platform::memory::Reserved;

const KIB: usize = 1024;

/// Largest send buffer: about 200 Mbit/s to one player at 20 ms.
const TX_MAX: usize = 512 * KIB;
const TX_START: usize = 16 * KIB;
/// What a busy connection may grow to, best first.
const TX_STEPS: [usize; 3] = [TX_MAX, 128 * KIB, 64 * KIB];
/// Receive buffers. Players upload little, so most connections do with the
/// small one. The large one is about 100 Mbit/s at 20 ms, which is also about
/// what the edge lets one player send (`[limits] host_bulk_*`).
const RX_LARGE: usize = 256 * KIB;
const RX_SMALL: usize = 80 * KIB;

/// Channel depths between the stack and the local socket, in chunks: game
/// server to player, and player to server.
pub const FROM_LOCAL_DEPTH: usize = 4;
pub const TO_LOCAL_DEPTH: usize = 4;

/// Most bytes moved between a buffer of this size and the local socket at
/// once: fewer system calls for busy connections, little memory for others.
pub fn chunk(buffer: usize) -> usize {
    (buffer / 16).clamp(2 * KIB, 16 * KIB)
}

/// Worst-case memory of a send direction: its buffer, the full channel, and
/// the chunks being read, waiting to enter the channel and leaving it.
fn tx_cost(tx: usize) -> usize {
    tx + (FROM_LOCAL_DEPTH + 3) * chunk(tx)
}

/// The same for a receive direction, where only the writer holds a chunk.
fn rx_cost(rx: usize) -> usize {
    rx + (TO_LOCAL_DEPTH + 1) * chunk(rx)
}

/// Shares out the cap.
#[derive(Debug)]
pub struct Pool {
    cap: usize,
    used: usize,
}

impl Pool {
    pub fn new(cap: usize) -> Self {
        Self { cap, used: 0 }
    }

    /// Reserves the starting buffers of a connection and returns its receive
    /// buffer size; `None` when the cap is reached. The first connections
    /// get the large one, until a sixteenth of the cap is in use.
    ///
    /// With the default 72 MiB, at least 512 connections fit, which is one
    /// tunnel's default limit.
    pub fn open(&mut self) -> Option<usize> {
        let rx = if self.used + rx_cost(RX_LARGE) <= self.cap / 16 {
            RX_LARGE
        } else {
            RX_SMALL
        };
        let cost = rx_cost(rx) + tx_cost(TX_START);
        if self.used + cost > self.cap {
            return None;
        }
        self.used += cost;
        Some(rx)
    }

    /// Undoes `open` for a connection that could not be set up.
    pub fn cancel(&mut self, rx: usize) {
        self.used = self.used.saturating_sub(rx_cost(rx) + tx_cost(TX_START));
    }

    pub fn close(&mut self, rx: usize, tx: &SendBuffer) {
        self.used = self.used.saturating_sub(rx_cost(rx) + tx_cost(tx.allowed));
    }

    /// Whether a connection may grow by `more` bytes. One growth takes at
    /// most 1/32 of what is free, so the more is in use the less a busy
    /// connection gets, and busy ones alone never use up what new ones need
    /// to start. With 72 MiB, about 135 connections can be busy at the same
    /// moment, 80 of them with the largest buffer.
    fn grow(&mut self, more: usize) -> bool {
        let ok = more <= self.cap.saturating_sub(self.used) / 32;
        if ok {
            self.used += more;
        }
        ok
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// How much of a socket's send buffer is in use, and may be.
pub struct SendBuffer {
    mem: Reserved,
    allowed: usize,
    /// How far into the buffer was written since it was last empty.
    extent: usize,
    /// Most bytes queued since [`SendBuffer::shrink`] last looked.
    peak: usize,
}

impl SendBuffer {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            mem: Reserved::new(TX_MAX)?,
            allowed: TX_START,
            extent: 0,
            peak: 0,
        })
    }

    /// The memory to give to the socket.
    ///
    /// # Safety
    /// Call it once, and drop the socket before `self`. [`Self::shrink`]
    /// later discards pages behind the slice while it is in use; see there
    /// why that is acceptable.
    pub unsafe fn storage(&mut self) -> &'static mut [u8] {
        // SAFETY: same contract.
        unsafe { self.mem.slice() }
    }

    pub fn allowed(&self) -> usize {
        self.allowed
    }

    /// How many of `want` bytes may be queued now, with `queued` bytes still
    /// in the socket. Grows the buffer if this connection has filled its
    /// share and there is memory for it.
    pub fn room(&mut self, want: usize, queued: usize, pool: &mut Pool) -> usize {
        if queued == 0 {
            self.extent = 0;
        }
        if self.extent + want > self.allowed {
            for step in TX_STEPS {
                if step > self.allowed && pool.grow(tx_cost(step) - tx_cost(self.allowed)) {
                    self.allowed = step;
                    break;
                }
            }
        }
        if self.allowed == TX_MAX {
            // All of it may be used, so wrapping around is fine.
            return want;
        }
        want.min(self.allowed - self.extent)
    }

    /// `n` bytes were queued, which makes `queued` in the socket.
    pub fn wrote(&mut self, n: usize, queued: usize) {
        self.extent += n;
        self.peak = self.peak.max(queued);
    }

    /// Called now and then: returns a grown buffer's memory once the
    /// connection no longer needs it. Only an empty buffer can shrink.
    pub fn shrink(&mut self, queued: usize, pool: &mut Pool) {
        let peak = std::mem::replace(&mut self.peak, queued);
        if self.allowed > TX_START && queued == 0 && peak <= TX_START {
            // This discards pages behind the `&'static mut [u8]` that the
            // socket still holds, which Rust's aliasing rules do not cover:
            // the kernel changes the memory under a live unique reference.
            // It is sound in practice because the memory stays mapped (it
            // reads as zero afterwards), the socket is empty (`queued == 0`),
            // so smoltcp holds nothing there that it will read again, and
            // smoltcp starts writing at the beginning of an emptied buffer,
            // where nothing is released. No code here or in smoltcp keeps a
            // value read from the released range across this call.
            self.mem.release_from(TX_START);
            pool.used = pool
                .used
                .saturating_sub(tx_cost(self.allowed) - tx_cost(TX_START));
            self.allowed = TX_START;
            self.extent = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayConfig;

    fn default_cap() -> usize {
        RelayConfig::default().tcp_buffer_mib << 20
    }

    /// Fills the buffer as far as it may go, without ever draining it.
    fn fill(b: &mut SendBuffer, p: &mut Pool) -> usize {
        let mut queued = 0;
        while queued < TX_MAX {
            let n = b.room(16 * KIB, queued, p).min(TX_MAX - queued);
            if n == 0 {
                break;
            }
            queued += n;
            b.wrote(n, queued);
        }
        queued
    }

    #[test]
    fn a_full_tunnel_of_idle_connections_fits_under_the_cap() {
        let mut p = Pool::new(default_cap());
        let all: Vec<usize> = std::iter::from_fn(|| p.open()).collect();
        assert!(p.used() <= p.cap());
        assert!(
            all.len() >= RelayConfig::default().max_tcp_per_tunnel,
            "{}",
            all.len()
        );
        assert_eq!(all[0], RX_LARGE);
        assert_eq!(all[all.len() - 1], RX_SMALL);
    }

    #[test]
    fn a_busy_connection_grows_next_to_many_idle_ones() {
        let mut p = Pool::new(default_cap());
        for _ in 0..200 {
            p.open().unwrap();
        }
        let rx = p.open().unwrap();
        let mut b = SendBuffer::new().unwrap();
        assert_eq!(fill(&mut b, &mut p), TX_MAX);
        assert_eq!(b.allowed(), TX_MAX);

        // Still busy, then quiet but not drained, then drained.
        b.shrink(TX_START, &mut p);
        b.shrink(1, &mut p);
        assert_eq!(b.allowed(), TX_MAX);
        let grown = p.used();
        b.shrink(0, &mut p);
        assert_eq!(b.allowed(), TX_START);
        assert!(p.used() < grown);
        p.close(rx, &b);
    }

    #[test]
    fn busy_connections_stay_under_the_cap_and_leave_room_for_new_ones() {
        let mut p = Pool::new(default_cap());
        let mut busy = Vec::new();
        while let Some(rx) = p.open() {
            let mut b = SendBuffer::new().unwrap();
            // Without memory to grow, a connection keeps its starting share.
            assert!(fill(&mut b, &mut p) >= TX_START);
            assert!(p.used() <= p.cap());
            busy.push((rx, b));
        }
        let grown = busy.iter().filter(|(_, b)| b.allowed() == TX_MAX).count();
        assert!(grown >= 70, "{grown}");
        assert!(busy.len() >= 130, "{}", busy.len());
        for (rx, b) in &busy {
            p.close(*rx, b);
        }
        assert_eq!(p.used(), 0, "everything is given back");
    }

    #[test]
    fn a_connection_that_cannot_grow_never_writes_past_its_share() {
        let mut none = Pool::new(0);
        let mut b = SendBuffer::new().unwrap();
        // SAFETY: the only use of the storage; the socket is dropped first.
        let store = unsafe { b.storage() };
        let mut ring = smoltcp::socket::tcp::SocketBuffer::new(store);
        for round in 0..200 {
            // Uneven writes and reads, sometimes leaving data queued.
            let n = b.room(5000, ring.len(), &mut none);
            let wrote = ring.enqueue_slice(&vec![1u8; n]);
            b.wrote(wrote, ring.len());
            let take = if round % 5 == 0 { ring.len() } else { 3000 };
            let _ = ring.dequeue_many(take);
        }
        drop(ring);
        // SAFETY: the ring that held the earlier slice is gone.
        let store = unsafe { b.storage() };
        assert!(store[..TX_START].contains(&1));
        assert!(store[TX_START..].iter().all(|x| *x == 0));
    }
}
