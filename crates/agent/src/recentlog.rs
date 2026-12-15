//! The last part of this program's own log, for bug reports
//! (`local::bugreport`): read back from the log file where there is one, else
//! kept in memory, because a log on stderr belongs to whoever started us.

use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Most log kept in memory, and most read from a file.
pub const MAX: usize = 192 << 10;

static FILE: OnceLock<PathBuf> = OnceLock::new();
static MEMORY: Mutex<Ring> = Mutex::new(Ring(VecDeque::new()));

struct Ring(VecDeque<u8>);

impl Ring {
    fn push(&mut self, b: &[u8]) {
        let b = &b[b.len().saturating_sub(MAX)..];
        let over = (self.0.len() + b.len()).saturating_sub(MAX);
        self.0.drain(..over);
        self.0.extend(b);
    }
}

/// Writes to stderr and keeps a copy.
pub struct Stderr;

impl Write for Stderr {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        MEMORY.lock().unwrap_or_else(|p| p.into_inner()).push(b);
        // A closed stderr must not cost the copy.
        let _ = std::io::stderr().write_all(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

/// The log goes to `path`, which starts over as `old_file(path)`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn in_file(path: &Path) {
    let _ = FILE.set(path.to_path_buf());
}

/// Where a log file that got too long was moved to.
pub fn old_file(path: &Path) -> PathBuf {
    path.with_extension("old.log")
}

/// The newest part of our own log.
pub fn own() -> String {
    match FILE.get() {
        Some(p) => file(p, MAX),
        None => {
            let ring = MEMORY.lock().unwrap_or_else(|p| p.into_inner());
            let full = ring.0.len() == MAX;
            let bytes: Vec<u8> = ring.0.iter().copied().collect();
            drop(ring);
            whole_lines(&bytes, full)
        }
    }
}

/// The newest `max` bytes of a log file and, if that is less, of the one
/// before it. Empty when there is none.
pub fn file(path: &Path, max: usize) -> String {
    let (new, cut) = tail(path, max);
    if cut {
        return whole_lines(&new, true);
    }
    let (mut all, cut) = tail(&old_file(path), max - new.len());
    all.extend(new);
    whole_lines(&all, cut)
}

/// The last `max` bytes, and whether there was more.
fn tail(path: &Path, max: usize) -> (Vec<u8>, bool) {
    let read = || -> std::io::Result<(Vec<u8>, bool)> {
        let mut f = std::fs::File::open(path)?;
        let len = f.metadata()?.len();
        let from = len.saturating_sub(max as u64);
        f.seek(SeekFrom::Start(from))?;
        let mut out = Vec::new();
        f.take(max as u64).read_to_end(&mut out)?;
        Ok((out, from > 0))
    };
    read().unwrap_or_default()
}

/// Leaves out the first line when its start is missing.
fn whole_lines(b: &[u8], cut: bool) -> String {
    let from = if cut { b.iter().position(|c| *c == b'\n').map_or(b.len(), |i| i + 1) } else { 0 };
    String::from_utf8_lossy(&b[from..]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_keeps_the_newest_part() {
        let mut r = Ring(VecDeque::new());
        r.push(b"first\n");
        r.push(&vec![b'x'; MAX - 3]);
        r.push(b"\nlast\n");
        assert_eq!(r.0.len(), MAX);
        assert!(r.0.iter().copied().collect::<Vec<_>>().ends_with(b"\nlast\n"));
        r.push(&vec![b'y'; MAX * 2]);
        assert_eq!(r.0.len(), MAX);
    }

    #[test]
    fn reads_the_end_of_a_file_and_the_one_before_it() {
        let d = std::env::temp_dir().join(format!("overlobby-recentlog-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("x.log");
        assert_eq!(file(&p, 100), "");
        std::fs::write(old_file(&p), "one\ntwo\nthree\n").unwrap();
        std::fs::write(&p, "four\n").unwrap();
        assert_eq!(file(&p, 100), "one\ntwo\nthree\nfour\n");
        assert_eq!(file(&p, 12), "three\nfour\n", "no half lines");
        std::fs::write(&p, "four\nfive\nsix\n").unwrap();
        assert_eq!(file(&p, 7), "six\n");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
