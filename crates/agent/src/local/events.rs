//! A bounded, in-memory log of things the host may want to know about:
//! connected, switched location, server added. Shown on the app's Activity
//! screen. Not persisted; nothing secret goes in.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde::Serialize;

/// Most events kept; older ones are dropped.
pub const CAPACITY: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Good,
    Warning,
    Problem,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    /// Increases by one per event, from 1, for the life of the process.
    pub seq: u64,
    pub at_unix_ms: u64,
    /// Stable machine-readable kind (the app words it); see [`Kind`].
    pub kind: &'static str,
    pub level: Level,
    /// A plain-English fallback text, for kinds the app does not know.
    pub text: String,
    /// Values the app may show (location names, server names, counts).
    pub data: serde_json::Value,
}

/// Every kind the agent records.
pub mod kind {
    pub const STARTED: &str = "started";
    pub const ONLINE: &str = "online";
    pub const OFFLINE: &str = "offline";
    pub const SWITCHED_LOCATION: &str = "switched_location";
    pub const LOCATION_LOST: &str = "location_lost";
    pub const SERVER_ADDED: &str = "server_added";
    pub const SERVER_REMOVED: &str = "server_removed";
    /// A Bedrock server on a tunnel of another kind.
    pub const BEDROCK_REFUSED: &str = "bedrock_refused";
    pub const PORT_CHANGED: &str = "port_changed";
    pub const PROXY_CHANGED: &str = "proxy_changed";
    pub const NOT_KNOWN_YET: &str = "not_known_yet";
    pub const PAUSED: &str = "paused";
    pub const UPDATE_NEEDED: &str = "update_needed";
    pub const SETUP_STARTED: &str = "setup_started";
    pub const SETUP_DONE: &str = "setup_done";
    pub const SETUP_FAILED: &str = "setup_failed";
    pub const STOPPING: &str = "stopping";
}

#[derive(Default)]
struct Inner {
    next: u64,
    items: VecDeque<Event>,
}

/// Cheap to clone; all clones share one log.
#[derive(Clone, Default)]
pub struct EventLog(Arc<Mutex<Inner>>);

impl EventLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, kind: &'static str, level: Level, text: impl Into<String>, data: serde_json::Value) {
        let at = crate::time::unix_ms(std::time::SystemTime::now());
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        g.next += 1;
        let seq = g.next;
        if g.items.len() == CAPACITY {
            g.items.pop_front();
        }
        g.items.push_back(Event {
            seq,
            at_unix_ms: at,
            kind,
            level,
            text: text.into(),
            data,
        });
    }

    /// Events with `seq > after`, oldest first, at most `limit`, and the seq
    /// to pass as `after` next time: the newest event's when all were
    /// returned, else the last returned one's, so a caller that pages with a
    /// small `limit` skips nothing.
    pub fn since(&self, after: u64, limit: usize) -> (Vec<Event>, u64) {
        let g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let mut newer = g.items.iter().filter(|e| e.seq > after);
        let items: Vec<Event> = newer.by_ref().take(limit).cloned().collect();
        let truncated = newer.next().is_some();
        let last = match (truncated, items.last()) {
            (false, _) => g.next,
            (true, Some(e)) => e.seq,
            // `limit` 0 with newer events: nothing was handed out yet.
            (true, None) => after,
        };
        (items, last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_ordered() {
        let log = EventLog::new();
        for i in 0..(CAPACITY + 10) {
            log.push(kind::ONLINE, Level::Good, format!("e{i}"), serde_json::Value::Null);
        }
        let (all, last) = log.since(0, 1000);
        assert_eq!(all.len(), CAPACITY);
        assert_eq!(last, (CAPACITY + 10) as u64);
        assert_eq!(all[0].seq, 11);
        assert!(all.windows(2).all(|w| w[0].seq < w[1].seq));
        let (tail, _) = log.since(last - 2, 1000);
        assert_eq!(tail.len(), 2);
        assert_eq!(log.since(0, 5).0.len(), 5);
    }

    #[test]
    fn paging_with_a_limit_skips_nothing() {
        let log = EventLog::new();
        for i in 0..7 {
            log.push(kind::ONLINE, Level::Good, format!("e{i}"), serde_json::Value::Null);
        }
        let (mut seen, mut after) = (Vec::new(), 0);
        loop {
            let (page, last) = log.since(after, 3);
            if page.is_empty() {
                assert_eq!(last, 7);
                break;
            }
            assert_eq!(last, page.last().unwrap().seq);
            seen.extend(page.iter().map(|e| e.seq));
            after = last;
        }
        assert_eq!(seen, (1..=7).collect::<Vec<u64>>());
        // A limit of 0 hands nothing out and so moves nothing on.
        assert_eq!(log.since(2, 0), (Vec::new(), 2));
        // Nothing newer: the newest seq.
        assert_eq!(log.since(7, 3).1, 7);
    }
}
