//! Session lifecycle rules shared by the agent and the edge daemon:
//! keepalive timing, link roles, and the pending-to-confirmed takeover.
//!
//! # Takeover
//!
//! A new session (from a handshake or rekey) is **pending** until the first
//! packet that passes the MAC check under it arrives. Only then does it
//! replace the agent's existing session for forwarding; the old one is kept
//! for a grace period and then deleted. A pending session that is never
//! confirmed is deleted after [`PENDING_TIMEOUT_MS`]. This is what stops a
//! replayed handshake message 1 (for example after a PoP restart) from
//! displacing a working session: the replay never gets confirmed.
//!
//! [`SessionTakeover`] is the per-link state machine; the daemon feeds it
//! events and applies the returned map changes. Times are caller-supplied
//! monotonic milliseconds.

/// Rekey interval: the agent starts a fresh handshake on a link this often.
pub const REKEY_INTERVAL_MS: u64 = 2 * 60 * 60 * 1000;
/// A pending session not confirmed within this time is deleted.
pub const PENDING_TIMEOUT_MS: u64 = 10_000;
/// How long a replaced session keeps being accepted after takeover.
pub const RETIRE_GRACE_MS: u64 = 30_000;

/// The role the agent gives a link, carried in handshake message 1 and in
/// every keepalive (the `ACTIVE` flag).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkRole {
    /// The agent's preferred link (home PoP).
    Active = 1,
    /// The warm standby link.
    Standby = 2,
}

impl LinkRole {
    /// Parses the wire value.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Standby),
            _ => None,
        }
    }
}

/// Keepalive intervals and timeouts. The PoP sends these in handshake
/// message 2 so they can be tuned without an agent release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeepaliveTiming {
    /// Agent keepalive interval on the active link.
    pub active_interval_ms: u32,
    /// The agent declares the active link dead after this long with no
    /// authenticated packet from the PoP.
    pub active_dead_after_ms: u32,
    /// Agent keepalive interval on the standby link.
    pub standby_interval_ms: u32,
    /// Dead-after time for the standby link.
    pub standby_dead_after_ms: u32,
    /// The PoP deletes a session after this long with no authenticated
    /// packet from the agent. Informational for the agent.
    pub session_timeout_ms: u32,
}

impl KeepaliveTiming {
    /// The defaults: 250 ms on the active link, 1 second on the standby.
    pub const DEFAULT: Self = Self {
        active_interval_ms: 250,
        active_dead_after_ms: 750,
        standby_interval_ms: 1_000,
        standby_dead_after_ms: 5_000,
        session_timeout_ms: 30_000,
    };

    /// Keepalive interval for a role.
    pub const fn interval_ms(&self, role: LinkRole) -> u32 {
        match role {
            LinkRole::Active => self.active_interval_ms,
            LinkRole::Standby => self.standby_interval_ms,
        }
    }

    /// Dead-after time for a role.
    pub const fn dead_after_ms(&self, role: LinkRole) -> u32 {
        match role {
            LinkRole::Active => self.active_dead_after_ms,
            LinkRole::Standby => self.standby_dead_after_ms,
        }
    }

    /// Whether the values are usable: non-zero, and each dead-after longer
    /// than its interval.
    pub const fn is_sane(&self) -> bool {
        self.active_interval_ms > 0
            && self.standby_interval_ms > 0
            && self.active_dead_after_ms > self.active_interval_ms
            && self.standby_dead_after_ms > self.standby_interval_ms
            && self.session_timeout_ms > 0
    }
}

impl Default for KeepaliveTiming {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the daemon must do after [`SessionTakeover::on_authenticated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverEvent {
    /// The pending session `new` is now confirmed: point forwarding
    /// (`ROUTES.session`) at it. `retiring` is the previous session, now in
    /// its grace period. `evicted` is an older retiring session to delete now.
    Confirmed {
        /// Newly confirmed session.
        new: u64,
        /// Previous forwarding session, kept for the grace period.
        retiring: Option<u64>,
        /// Session to delete immediately.
        evicted: Option<u64>,
    },
    /// The packet was under the current confirmed session; nothing changes.
    Current,
    /// The packet was under the retiring session; accept it, nothing changes.
    Retiring,
    /// Not a session of this link.
    Unknown,
}

/// Sessions whose time ran out; the daemon deletes them from its maps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expired {
    /// A pending session never confirmed.
    pub pending: Option<u64>,
    /// A retiring session past its grace period.
    pub retiring: Option<u64>,
}

/// Per-link session takeover state (see the module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionTakeover {
    current: Option<u64>,
    pending: Option<(u64, u64)>,
    retiring: Option<(u64, u64)>,
}

impl SessionTakeover {
    /// No sessions.
    pub const fn new() -> Self {
        Self {
            current: None,
            pending: None,
            retiring: None,
        }
    }

    /// The session forwarding should use: the confirmed one, if any. A link
    /// whose only session is pending carries no forwarded traffic yet.
    pub const fn forwarding(&self) -> Option<u64> {
        self.current
    }

    /// The pending session, if any.
    pub fn pending(&self) -> Option<u64> {
        self.pending.map(|(id, _)| id)
    }

    /// The retiring session, if any.
    pub fn retiring(&self) -> Option<u64> {
        self.retiring.map(|(id, _)| id)
    }

    /// Whether `id` is a confirmed (current) session. The PoP reports
    /// "not confirmed yet" in `KeepaliveAck` while this is false.
    pub fn is_confirmed(&self, id: u64) -> bool {
        self.current == Some(id)
    }

    /// Records a session just installed after sending message 2. Returns a
    /// previous pending session that it replaces; delete that one.
    pub fn install_pending(&mut self, id: u64, now_ms: u64) -> Option<u64> {
        let old = self.pending.take().map(|(old, _)| old);
        self.pending = Some((id, now_ms.saturating_add(PENDING_TIMEOUT_MS)));
        old.filter(|&o| o != id)
    }

    /// Call for every packet that passed the MAC check, with its session.
    pub fn on_authenticated(&mut self, id: u64, now_ms: u64) -> TakeoverEvent {
        if self.current == Some(id) {
            return TakeoverEvent::Current;
        }
        if let Some((p, _)) = self.pending {
            if p == id {
                self.pending = None;
                let evicted = self.retiring.take().map(|(r, _)| r);
                let retiring = self.current.replace(id);
                if let Some(r) = retiring {
                    self.retiring = Some((r, now_ms.saturating_add(RETIRE_GRACE_MS)));
                }
                return TakeoverEvent::Confirmed {
                    new: id,
                    retiring,
                    evicted,
                };
            }
        }
        if self.retiring.map(|(r, _)| r) == Some(id) {
            return TakeoverEvent::Retiring;
        }
        TakeoverEvent::Unknown
    }

    /// Expires pending and retiring sessions whose deadline has passed.
    pub fn poll(&mut self, now_ms: u64) -> Expired {
        let mut out = Expired::default();
        if let Some((id, deadline)) = self.pending {
            if now_ms >= deadline {
                self.pending = None;
                out.pending = Some(id);
            }
        }
        if let Some((id, deadline)) = self.retiring {
            if now_ms >= deadline {
                self.retiring = None;
                out.retiring = Some(id);
            }
        }
        out
    }

    /// Forgets session `id` in whatever state it is (for example when the
    /// agent sends `Close` on it, or the PoP times it out): a pending session
    /// is dropped without ever taking over, a retiring one ends its grace
    /// period early, the confirmed one stops forwarding. Returns the state it
    /// was in; the daemon deletes it from its maps.
    pub fn remove(&mut self, id: u64) -> Option<SessionRole> {
        if self.current == Some(id) {
            self.current = None;
            return Some(SessionRole::Current);
        }
        if self.pending.is_some_and(|(p, _)| p == id) {
            self.pending = None;
            return Some(SessionRole::Pending);
        }
        if self.retiring.is_some_and(|(r, _)| r == id) {
            self.retiring = None;
            return Some(SessionRole::Retiring);
        }
        None
    }

    /// Every session of the link: current, pending, retiring.
    pub fn sessions(&self) -> impl Iterator<Item = u64> {
        [
            self.current,
            self.pending.map(|(p, _)| p),
            self.retiring.map(|(r, _)| r),
        ]
        .into_iter()
        .flatten()
    }

    /// Whether the link has no session at all.
    pub fn is_empty(&self) -> bool {
        self.current.is_none() && self.pending.is_none() && self.retiring.is_none()
    }
}

/// Where a session stands on its link ([`SessionTakeover::remove`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionRole {
    /// Confirmed; forwarding uses it.
    Current,
    /// Installed, waiting for its first authenticated packet.
    Pending,
    /// Replaced, in its grace period.
    Retiring,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayed_handshake_never_takes_over() {
        let mut t = SessionTakeover::new();
        t.install_pending(1, 0);
        assert_eq!(t.forwarding(), None);
        assert_eq!(
            t.on_authenticated(1, 5),
            TakeoverEvent::Confirmed {
                new: 1,
                retiring: None,
                evicted: None
            }
        );
        assert_eq!(t.forwarding(), Some(1));
        // A replayed message 1 creates pending session 2, never confirmed.
        assert_eq!(t.install_pending(2, 100), None);
        assert_eq!(t.on_authenticated(1, 200), TakeoverEvent::Current);
        assert_eq!(t.forwarding(), Some(1));
        assert!(!t.is_confirmed(2));
        assert_eq!(
            t.poll(100 + PENDING_TIMEOUT_MS),
            Expired {
                pending: Some(2),
                retiring: None
            }
        );
        assert_eq!(t.forwarding(), Some(1));
    }

    #[test]
    fn rekey_takes_over_after_first_packet() {
        let mut t = SessionTakeover::new();
        t.install_pending(1, 0);
        t.on_authenticated(1, 0);
        t.install_pending(2, 1000);
        assert_eq!(t.on_authenticated(1, 1001), TakeoverEvent::Current);
        assert_eq!(
            t.on_authenticated(2, 1002),
            TakeoverEvent::Confirmed {
                new: 2,
                retiring: Some(1),
                evicted: None
            }
        );
        assert_eq!(t.on_authenticated(1, 1003), TakeoverEvent::Retiring);
        assert_eq!(t.on_authenticated(9, 1003), TakeoverEvent::Unknown);
        assert_eq!(t.poll(1002 + RETIRE_GRACE_MS - 1), Expired::default());
        assert_eq!(t.poll(1002 + RETIRE_GRACE_MS).retiring, Some(1));
        // A second rekey inside the grace period evicts the oldest at once.
        t.install_pending(3, 2000);
        t.on_authenticated(3, 2001);
        t.install_pending(4, 2002);
        assert_eq!(
            t.on_authenticated(4, 2003),
            TakeoverEvent::Confirmed {
                new: 4,
                retiring: Some(3),
                evicted: Some(2)
            }
        );
        assert_eq!(t.install_pending(5, 3000), None);
        assert_eq!(t.install_pending(6, 3001), Some(5));
    }

    #[test]
    fn close_on_a_pending_session_drops_it_without_takeover() {
        let mut t = SessionTakeover::new();
        t.install_pending(1, 0);
        t.on_authenticated(1, 1);
        t.install_pending(2, 10);
        assert_eq!(t.remove(2), Some(SessionRole::Pending));
        assert_eq!(t.pending(), None);
        // A late packet under it can no longer take over.
        assert_eq!(t.on_authenticated(2, 20), TakeoverEvent::Unknown);
        assert_eq!(t.forwarding(), Some(1));
        assert_eq!(t.poll(10 + PENDING_TIMEOUT_MS), Expired::default());
        // Retiring and current go the same way.
        t.install_pending(3, 30);
        t.on_authenticated(3, 31);
        assert_eq!(t.sessions().collect::<std::vec::Vec<_>>(), [3, 1]);
        assert_eq!(t.remove(1), Some(SessionRole::Retiring));
        assert_eq!(t.remove(3), Some(SessionRole::Current));
        assert_eq!(t.remove(3), None);
        assert!(t.is_empty());
    }

    #[test]
    fn timing() {
        let t = KeepaliveTiming::DEFAULT;
        assert!(t.is_sane());
        assert_eq!(t.interval_ms(LinkRole::Standby), 1000);
        assert_eq!(t.dead_after_ms(LinkRole::Active), 750);
        assert!(!KeepaliveTiming {
            active_dead_after_ms: 100,
            ..t
        }
        .is_sane());
    }
}
