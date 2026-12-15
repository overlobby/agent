//! Keeps the 127.x address of each player across restarts
//! (`state/player-addresses.txt`), so a ban in the game stays with the player
//! it was meant for. Players' real IPs are in it: it is private to the agent.
//!
//! Only players the game server answered are kept, each for 30 days after
//! they were last on. A new player adds a line, which costs next to nothing.
//! The whole file is written again now and then, and at least once a day, to
//! drop what is out of date.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use crate::relay::loopback::LoopbackPool;
use crate::paths::write_atomic;

/// "255.255.255.255 127.127.255.254 99999\n"
const LINE: u64 = 38;

/// Days since 1970.
fn today() -> u32 {
    let secs = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    u32::try_from(secs / 86_400).unwrap_or(u32::MAX)
}

pub struct PlayerAddrs {
    file: PathBuf,
    /// Bytes that may still be added before the file is written again.
    /// Starts at 0: a crash may have left half a line at the end.
    room: u64,
    /// The day the whole file was last written.
    written: u32,
    /// The last write failed.
    failed: Arc<AtomicBool>,
    warned: Arc<AtomicBool>,
}

/// What the lines of a full pool take.
fn full(pool: &LoopbackPool) -> u64 {
    pool.max() as u64 * LINE
}

impl PlayerAddrs {
    /// Reads the file into `pool`.
    pub fn load(file: PathBuf, pool: &mut LoopbackPool) -> Self {
        Self::load_on(file, pool, today())
    }

    fn load_on(file: PathBuf, pool: &mut LoopbackPool, today: u32) -> Self {
        pool.set_today(today);
        // It never grows past this by itself (see `save`).
        let sane = std::fs::metadata(&file).is_ok_and(|m| m.len() <= 2 * full(pool) + 2 * LINE);
        if sane {
            match std::fs::read(&file) {
                Ok(b) => pool.restore(&String::from_utf8_lossy(&b)),
                Err(e) => tracing::warn!("cannot read {}: {e}; players get new 127.x addresses", file.display()),
            }
        }
        Self { file, room: 0, written: today, failed: Arc::default(), warned: Arc::default() }
    }

    /// The write that saves players answered since the last call, or drops
    /// those out of date once a day, for [`crate::saver`]. Cheap enough to
    /// call on every turn of the agent loop.
    pub fn save(&mut self, pool: &mut LoopbackPool) -> Option<impl FnOnce() + Send + 'static> {
        self.save_on(pool, today())
    }

    fn save_on(&mut self, pool: &mut LoopbackPool, today: u32) -> Option<impl FnOnce() + Send + 'static> {
        pool.set_today(today);
        let new_day = today != self.written;
        let lines = pool.take_new();
        if lines.is_none() && !new_day {
            return None;
        }
        let lines = lines.unwrap_or_default();
        let len = lines.len() as u64;
        // After a failure the next new player has it all written again.
        let add = !self.failed.swap(false, Ordering::Relaxed) && len <= self.room && !new_day;
        let text = if add {
            self.room -= len;
            lines
        } else {
            self.room = full(pool);
            self.written = today;
            pool.save()
        };
        let (file, failed, warned) = (self.file.clone(), self.failed.clone(), self.warned.clone());
        Some(move || {
            let done = if add { append(&file, &text) } else { write_atomic(&file, text.as_bytes(), 0o600) };
            if let Err(e) = done {
                failed.store(true, Ordering::Relaxed);
                if !warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!("cannot save players' 127.x addresses in {}: {e}; they will change when Overlobby restarts", file.display());
                }
            }
        })
    }
}

fn append(file: &Path, lines: &str) -> std::io::Result<()> {
    std::fs::OpenOptions::new().append(true).open(file)?.write_all(lines.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const DAY: u32 = 20_000;

    fn save(saved: &mut PlayerAddrs, pool: &mut LoopbackPool) {
        save_on(saved, pool, DAY);
    }

    fn save_on(saved: &mut PlayerAddrs, pool: &mut LoopbackPool, day: u32) {
        if let Some(write) = saved.save_on(pool, day) {
            write();
        }
    }

    /// A player the game server answered.
    fn on(pool: &mut LoopbackPool, n: u8) -> Ipv4Addr {
        let a = pool.get(p(n));
        pool.answered(p(n));
        a
    }

    fn p(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, n)
    }

    #[test]
    fn a_restart_keeps_every_address() {
        let d = std::env::temp_dir().join(format!("overlobby-playeraddrs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("player-addresses.txt");
        let start_on = |day| {
            let mut pool = LoopbackPool::new(4);
            let saved = PlayerAddrs::load_on(file.clone(), &mut pool, day);
            (pool, saved)
        };
        let start = || start_on(DAY);
        let (mut pool, mut saved) = start();
        save(&mut saved, &mut pool);
        assert!(!file.exists(), "nothing to write yet");
        let first: Vec<_> = (1..4)
            .map(|n| {
                let a = on(&mut pool, n);
                save(&mut saved, &mut pool);
                a
            })
            .collect();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // A crash cut the last line short; other players come first now.
        append(&file, "203.0.113.200 127.64").unwrap();
        let (mut pool, mut saved) = start();
        let new = on(&mut pool, 9);
        save(&mut saved, &mut pool);
        assert!(!first.contains(&new));
        assert_eq!((1..4).map(|n| pool.get(p(n))).collect::<Vec<_>>(), first);

        // However many come and go, the file stays small, and the last ones
        // are still known.
        for n in 10..250 {
            on(&mut pool, n);
            save(&mut saved, &mut pool);
            assert!(std::fs::metadata(&file).unwrap().len() <= 2 * full(&pool) + 2 * LINE);
        }
        let last = pool.get(p(249));
        assert_eq!(start().0.get(p(249)), last);

        // A file it cannot add to is written again for the next player.
        std::fs::remove_file(&file).unwrap();
        for n in [1, 2] {
            on(&mut pool, n);
            save(&mut saved, &mut pool);
        }
        assert_eq!(start().0.get(p(249)), last);

        // Thirty days on, players who were not back are gone from the file,
        // with no new player needed to write it again.
        save_on(&mut saved, &mut pool, DAY + 29);
        pool.touch(p(2));
        save_on(&mut saved, &mut pool, DAY + 30);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with("203.0.113.2 ") && !text.contains("203.0.113.1 "), "{text}");
        assert_eq!(start_on(DAY + 30).0.lookup(p(249)), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
