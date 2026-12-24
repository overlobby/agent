//! The agent inside another program: the desktop app (crates/app) runs it on
//! a thread and shows its local page in a window. The window only uses
//! [`app_link`], so the same app also shows an agent running as a service
//! (`crate::service`), and could draw its own screens from the local API.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::Context;

use crate::cli::{self, RunArgs, Start};
use crate::config::Config;
use crate::paths::{ensure_private_dir, Paths};

/// The log file starts over past this size; one older file is kept.
const MAX_LOG: u64 = 5 << 20;

/// A running agent. Dropping it stops the agent without waiting.
pub struct Agent {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    ended: mpsc::Receiver<String>,
}

impl Agent {
    /// Starts the agent with this user's config. Problems after this point
    /// are reported by [`Agent::ended`].
    pub fn start() -> anyhow::Result<Self> {
        Self::start_in(Paths::user(), None)
    }

    /// Starts the agent on these files. `pipe_user`: see `runtime::Setup`.
    pub(crate) fn start_in(paths: Paths, pipe_user: Option<String>) -> anyhow::Result<Self> {
        let cfg = Config::load(&paths.config)?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (tx, ended) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("overlobby-agent".into())
            .spawn(move || {
                let start = Start {
                    stop: Some(stopped),
                    without_pops: true,
                    pipe_user,
                };
                let why = match cli::run(RunArgs::default(), paths, cfg, start) {
                    Ok(()) => "The host app stopped.".to_string(),
                    Err(e) => {
                        tracing::error!("the agent stopped: {e:#}");
                        format!("{e:#}")
                    }
                };
                let _ = tx.send(why);
            })?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
            ended,
        })
    }

    /// Why the agent ended, if it did.
    pub fn ended(&self) -> Option<String> {
        match self.ended.try_recv() {
            Ok(why) => Some(why),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some("The host app stopped unexpectedly.".into())
            }
        }
    }

    /// Stops the agent, waiting a moment so it can say goodbye to its PoPs.
    pub fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        let Some(t) = self.thread.take() else { return };
        for _ in 0..50 {
            if t.is_finished() {
                let _ = t.join();
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The installed service, for the desktop app.
pub mod service {
    use crate::names::BOOST_SERVICE;
    use crate::platform::windows::service::{is_installed, start_service, stop_service};
    pub use crate::platform::windows::service::{may_control, start, state, state_and_pid, stop, State};

    /// Starts everything that [`quit`] stopped.
    pub fn open() -> anyhow::Result<()> {
        // Hosting games does not need boost routing.
        if is_installed(BOOST_SERVICE) {
            if let Err(e) = start_service(BOOST_SERVICE) {
                tracing::warn!("boost routing: {e:#}");
            }
        }
        start()
    }

    /// Stops the agent, boost routing and the updater, until [`open`] or the
    /// next start of Windows.
    pub fn quit() -> anyhow::Result<()> {
        let agent = stop();
        if is_installed(BOOST_SERVICE) {
            stop_service(BOOST_SERVICE)?;
        }
        agent
    }

    pub fn log_file() -> std::path::PathBuf {
        super::log_file_in(&crate::paths::Paths::service())
    }
}

/// A one-time link to the running agent's local page, for this user.
pub fn app_link() -> anyhow::Result<String> {
    crate::local::open::one_time_link(&Paths::defaults())
}

/// The parts of a link that [`app_link`] could have made.
pub use crate::local::open::parse_link;
/// The desktop app allows its user alone to reach it, as the agent does.
pub use crate::platform::windows::security;

/// Where the desktop app may keep its own files (window data, logs).
pub fn data_dir() -> PathBuf {
    let p = Paths::user();
    p.state.parent().map(PathBuf::from).unwrap_or(p.state)
}

/// Opens an `http(s)` address in the user's browser.
pub fn open_url(url: &str) -> bool {
    crate::platform::windows::open_url(url)
}

pub fn log_file() -> PathBuf {
    log_file_in(&Paths::user())
}

pub(crate) fn log_file_in(paths: &Paths) -> PathBuf {
    paths.logs().join("overlobby.log")
}

/// Writes the log to [`log_file`]: a windowed program has no console.
pub fn log_to_file() -> anyhow::Result<()> {
    log_to(&Paths::user())
}

/// A log file that starts over when it gets long.
struct Log {
    path: PathBuf,
    file: std::fs::File,
    len: u64,
}

impl Log {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let len = file.metadata()?.len();
        Ok(Self { path, file, len })
    }
}

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.len > MAX_LOG {
            let _ = std::fs::rename(&self.path, crate::recentlog::old_file(&self.path));
            match Self::open(self.path.clone()) {
                Ok(new) => *self = new,
                Err(_) => self.len = 0,
            }
        }
        let n = self.file.write(b)?;
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn log_to(paths: &Paths) -> anyhow::Result<()> {
    ensure_private_dir(&paths.logs())?;
    log_into(paths, log_file_in(paths))
}

/// Writes the log to `path`, as verbose as the config says.
pub(crate) fn log_into(paths: &Paths, path: PathBuf) -> anyhow::Result<()> {
    let file = Log::open(path.clone()).with_context(|| format!("cannot write {}", path.display()))?;
    let level = Config::load(&paths.config)
        .map(|c| c.log_level)
        .unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt()
        .with_env_filter(cli::log_filter(&level))
        .with_ansi(false)
        .with_target(false)
        .with_writer(std::sync::Mutex::new(file))
        .try_init()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    crate::recentlog::in_file(&path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_long_log_starts_over() {
        let d = std::env::temp_dir().join(format!("overlobby-log-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("x.log");
        let mut l = Log::open(path.clone()).unwrap();
        l.write_all(b"old").unwrap();
        l.len = MAX_LOG + 1;
        l.write_all(b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read(d.join("x.old.log")).unwrap(), b"old");
        drop(l);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
