//! Who played on each tunnel and when, for the last [`KEEP_DAYS`] days
//! (`state/player-history.txt`). It holds players' real IPs: they stay on this
//! computer, and only the app page shows them. Games tell us no names. The
//! website has its own history, and the only bans: they come with
//! the tunnel list.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::net::IpAddr;
use std::path::Path;

use serde::Serialize;

use crate::datapath::flows::{Flow, FlowKey};
use crate::paths::write_atomic;
use crate::time::Ms;
use overlobby_proto::control::PlayerRecord;

pub const KEEP_DAYS: u64 = 7;
/// Someone who is back within this long never left.
const GAP_S: u64 = 5 * 60;
/// A shorter connection is a server list asking for the status, or a scan.
const PLAYED_MS: Ms = 10_000;
const MAX_VISITS: usize = 20_000;
/// Far more than the most lines take; anything larger is not ours.
const MAX_FILE: u64 = 4 << 20;

/// A player, as far as we can tell them apart: tunnel and address.
type Who = (u64, IpAddr);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Visit {
    who: Who,
    /// Unix seconds.
    from: u64,
    to: u64,
}

struct Recent {
    from: u64,
    to: u64,
    /// Still connected when last looked at.
    on: bool,
}

#[derive(Default)]
pub struct PlayerLog {
    /// Ended, the oldest first.
    past: VecDeque<Visit>,
    /// Not over, or so recent that it may go on.
    recent: HashMap<Who, Recent>,
    changed: bool,
}

/// `GET /local/v1/servers/players`.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryV1 {
    pub days: u64,
    /// All of them; `visits` may have fewer.
    pub total: usize,
    /// The last seen first.
    pub visits: Vec<VisitV1>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct VisitV1 {
    pub ip: IpAddr,
    pub from_unix_s: u64,
    pub to_unix_s: u64,
    pub playing: bool,
    /// On the website, and lifted there.
    pub banned: bool,
}

/// The fields of each line of the file. Broken lines (cut short by a
/// crash, or edited) are left out.
fn lines<const N: usize, T>(file: &Path, parse: impl Fn([&str; N]) -> Option<T>) -> Vec<T> {
    if !std::fs::metadata(file).is_ok_and(|m| m.len() <= MAX_FILE) {
        return Vec::new();
    }
    let text = std::fs::read(file).unwrap_or_else(|e| {
        tracing::warn!("cannot read {}: {e}", file.display());
        Vec::new()
    });
    String::from_utf8_lossy(&text)
        .lines()
        .filter_map(|l| parse(l.split(' ').collect::<Vec<_>>().try_into().ok()?))
        .collect()
}

impl PlayerLog {
    pub fn load(file: &Path, now_s: u64) -> Self {
        let mut log = Self::default();
        let mut visits = lines(file, |[id, ip, from, to]| {
            Some(Visit { who: (id.parse().ok()?, ip.parse().ok()?), from: from.parse().ok()?, to: to.parse().ok()? })
        });
        visits.sort_by_key(|v| v.to);
        for v in visits {
            if v.to + GAP_S >= now_s {
                log.recent.insert(v.who, Recent { from: v.from, to: v.to, on: false });
            } else {
                log.past.push_back(v);
            }
        }
        log.prune(now_s);
        log
    }

    /// Looks at who is connected. Call it every few seconds.
    pub fn look<'a>(&mut self, now: Ms, now_s: u64, flows: impl Iterator<Item = (&'a FlowKey, &'a Flow)>) {
        self.recent.values_mut().for_each(|r| r.on = false);
        let at = |ms: Ms| now_s.saturating_sub(now.saturating_sub(ms) / 1000);
        for (k, f) in flows {
            if f.packets_out == 0 || f.last_seen.saturating_sub(f.created) < PLAYED_MS {
                continue;
            }
            let (from, to) = (at(f.created), at(f.last_seen));
            let r = self.recent.entry((f.tunnel_id, IpAddr::V4(*k.player.ip()))).or_insert(Recent { from, to, on: true });
            r.from = r.from.min(from);
            r.to = r.to.max(to);
            r.on = true;
            self.changed = true;
        }
        let mut over: Vec<Visit> = Vec::new();
        self.recent.retain(|who, r| {
            let stays = r.on || r.to + GAP_S >= now_s;
            if !stays {
                over.push(Visit { who: *who, from: r.from, to: r.to });
            }
            stays
        });
        over.sort_by_key(|v| v.to);
        self.past.extend(over);
        self.prune(now_s);
    }

    fn prune(&mut self, now_s: u64) {
        let oldest = now_s.saturating_sub(KEEP_DAYS * 86_400);
        while self.past.front().is_some_and(|v| v.to < oldest || self.past.len() > MAX_VISITS) {
            self.past.pop_front();
            self.changed = true;
        }
    }

    /// What to write to the file, if it changed since the last call.
    pub fn take_text(&mut self) -> Option<String> {
        if !std::mem::take(&mut self.changed) {
            return None;
        }
        let recent = self.recent.iter().map(|(who, r)| Visit { who: *who, from: r.from, to: r.to });
        Some(self.past.iter().copied().chain(recent).fold(String::new(), |mut s, v| {
            let _ = writeln!(s, "{} {} {} {}", v.who.0, v.who.1, v.from, v.to);
            s
        }))
    }

    pub fn view(&self, tunnel_id: u64, limit: usize, bans: &[PlayerRecord]) -> HistoryV1 {
        let recent = self.recent.iter().map(|(who, r)| (*who, r.from, r.to, r.on));
        let past = self.past.iter().map(|v| (v.who, v.from, v.to, false));
        let mut visits: Vec<VisitV1> = recent
            .chain(past)
            .filter(|(who, ..)| who.0 == tunnel_id)
            .map(|((_, ip), from_unix_s, to_unix_s, playing)| VisitV1 { ip, from_unix_s, to_unix_s, playing, banned: false })
            .collect();
        visits.sort_by_key(|v| std::cmp::Reverse((v.playing, v.to_unix_s, v.from_unix_s, v.ip)));
        let total = visits.len();
        visits.truncate(limit);
        for v in &mut visits {
            v.banned = bans.iter().any(|b| b.tunnel_id == tunnel_id && b.addr == v.ip);
        }
        HistoryV1 { days: KEEP_DAYS, total, visits }
    }
}

/// Writes the file.
pub fn write(file: &Path, text: &str) -> std::io::Result<()> {
    write_atomic(file, text.as_bytes(), 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const T: u64 = 1_800_000_000;

    fn flow(n: u8, created: Ms, last_seen: Ms) -> (FlowKey, Flow) {
        let key = FlowKey { proto: 17, player: format!("203.0.113.{n}:5000").parse().unwrap(), public: "198.51.100.1:30000".parse().unwrap() };
        (key, Flow { tunnel_id: 7, link: 1, created, last_seen, packets_in: 9, packets_out: 9 })
    }

    fn look(log: &mut PlayerLog, now: Ms, flows: &[(FlowKey, Flow)]) {
        log.look(now, T + now / 1000, flows.iter().map(|(k, f)| (k, f)));
    }

    /// (last octet, from, to, playing), times since [`T`].
    fn seen(log: &PlayerLog) -> Vec<(u8, u64, u64, bool)> {
        let v = log.view(7, 100, &[]).visits;
        v.iter().map(|v| (v.ip.to_string().rsplit('.').next().unwrap().parse().unwrap(), v.from_unix_s - T, v.to_unix_s - T, v.playing)).collect()
    }

    #[test]
    fn records_visits_and_keeps_them_a_week() {
        let mut log = PlayerLog::default();
        // 2 only asked for the status.
        look(&mut log, 60_000, &[flow(1, 0, 60_000), flow(2, 50_000, 51_000)]);
        assert_eq!(seen(&log), [(1, 0, 60, true)]);
        // Back within five minutes: the same visit. Back later: another one.
        look(&mut log, 200_000, &[]);
        look(&mut log, 320_000, &[flow(1, 300_000, 320_000)]);
        assert_eq!(seen(&log), [(1, 0, 320, true)]);
        look(&mut log, 1_000_000, &[]);
        look(&mut log, 2_000_000, &[flow(1, 1_900_000, 2_000_000), flow(3, 1_000_000, 2_000_000)]);
        assert_eq!(seen(&log), [(1, 1900, 2000, true), (3, 1000, 2000, true), (1, 0, 320, false)]);
        assert_eq!(log.view(8, 100, &[]).total, 0, "another tunnel");
        let short = log.view(7, 1, &[]);
        assert_eq!((short.total, short.visits.len()), (3, 1));
        let bans = [(7, "203.0.113.3"), (8, "203.0.113.1")].map(|(tunnel_id, ip)| PlayerRecord { tunnel_id, addr: ip.parse().unwrap() });
        let banned: Vec<bool> = log.view(7, 100, &bans).visits.iter().map(|v| v.banned).collect();
        assert_eq!(banned, [false, true, false], "only 3, on this tunnel");

        let dir = std::env::temp_dir().join(format!("overlobby-playerlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("player-history.txt");
        write(&file, &(log.take_text().unwrap() + "x y\n7 203.0.113.9 1")).unwrap();
        assert_eq!(log.take_text(), None, "nothing new");
        // A restart goes on with the same visit.
        let mut log = PlayerLog::load(&file, T + 2_100);
        log.look(5_000_000, T + 2_100, [flow(1, 4_980_000, 5_000_000)].iter().map(|(k, f)| (k, f)));
        assert_eq!(seen(&log), [(1, 1900, 2100, true), (3, 1000, 2000, false), (1, 0, 320, false)]);
        let log = PlayerLog::load(&file, T + 7 * DAY + 1_000);
        assert_eq!(seen(&log), [(1, 1900, 2000, false), (3, 1000, 2000, false)]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
