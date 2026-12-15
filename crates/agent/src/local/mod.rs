//! The local app: a web page served by the running agent on 127.0.0.1
//! only, opened with `overlobby open`. It shows the same state as `overlobby
//! status` in plain words, runs the claim flow and the doctor checks, and
//! keeps a short activity log.
//!
//! - `server`: the HTTP server and its security checks.
//! - `views`: the JSON documents (API version 1, `/local/v1/...`).
//! - `claimflow`: `overlobby claim`, run from the app.
//! - `events`: the activity log.
//! - `games`: the games it knows, and which run here.
//! - `assets`: the app's files, embedded at build time.
//! - `open`: the `overlobby open` command.
//! - `port`: changing the port a game uses here.
//! - `bugreport`: what "Report a bug" sends.
//!
//! Access: `overlobby open` (and the Windows app) asks the running agent for
//! a one-time link over its status socket or pipe, where only the agent
//! answers and only its own user (or root, or for the Windows service the
//! user who installed it) may ask. The link is
//! `http://127.0.0.1:<port>/#ticket=<ticket>`; the page trades the ticket for
//! a session token of its own and keeps that in sessionStorage. Tokens are
//! held in the agent's memory only and end with it (`server`), so the agent
//! puts no token in a file, a URL, a command line or a log (a browser may
//! keep its own sessionStorage on disk; the Windows app's window is
//! InPrivate). Where the one-time ticket goes on its way to the browser is
//! in `open`.

pub mod assets;
pub mod bugreport;
pub mod claimflow;
pub mod events;
pub mod games;
pub mod open;
pub mod port;
pub mod server;
pub mod views;

use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Context;
use tokio::net::TcpListener;

use crate::config::LocalUiConfig;
use crate::paths::Paths;

/// Ports tried after the configured one before any free port is used.
const FALLBACK_PORTS: u16 = 9;

pub fn random_hex() -> String {
    let mut b = [0u8; 32];
    overlobby_proto::rand::SecureRandom::fill(&mut overlobby_proto::rand::OsRandom, &mut b).expect("the system random source failed");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 64 lowercase hex digits, as [`random_hex`] makes.
pub(crate) fn valid_token(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Binds 127.0.0.1 on the configured port, the next few, or any free one.
pub fn bind(cfg: &LocalUiConfig) -> std::io::Result<std::net::TcpListener> {
    let mut last = None;
    for p in (0..=FALLBACK_PORTS).filter_map(|i| cfg.port.checked_add(i)) {
        match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, p)) {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = &last {
        tracing::info!("local app: ports {}-{} are taken ({e}); using any free port", cfg.port, cfg.port.saturating_add(FALLBACK_PORTS));
    }
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
}

pub struct Setup {
    pub cfg: LocalUiConfig,
    pub paths: Paths,
    pub game_host: Option<String>,
    pub api_url: Option<String>,
    pub update: crate::config::UpdateConfig,
    pub identity: overlobby_proto::keys::StaticKeypair,
    pub events: events::EventLog,
    pub source: Arc<dyn server::Source>,
    pub paired: Arc<std::sync::atomic::AtomicBool>,
    pub on_claimed: claimflow::OnClaimed,
}

/// The server, on a thread and a runtime of its own. Stops when dropped.
pub struct Running {
    pub port: u16,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Makes the one-time links the status socket or pipe hands out.
    pub ctx: Arc<server::Ctx>,
}

impl Running {
    /// Stops serving and closes the port.
    pub fn stop(self) {}
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Blocking work of the page at a time (doctor, bug report, saving a
/// setting); more waits its turn.
const BLOCKING_THREADS: usize = 2;

/// Starts the server and records the port.
///
/// It runs on a thread with its own single-threaded runtime, never on the
/// event loop's: a page that loads, or a local program that floods the port,
/// takes no time from the relay, and the file reads and locks behind the
/// answers wait only here. Live state still comes from the loop through
/// `Source`'s channel.
pub fn start(s: Setup) -> anyhow::Result<Running> {
    let listener = bind(&s.cfg).context("cannot listen on 127.0.0.1")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(BLOCKING_THREADS)
        .thread_name("overlobby-app-io")
        .build()
        .context("cannot start the app page's runtime")?;
    let listener = {
        let _in = rt.enter();
        TcpListener::from_std(listener)?
    };
    let stat = views::Static {
        device_name: claimflow_device_name(),
        fingerprint: crate::identity::fingerprint(&s.identity.public()),
        config_file: s.paths.config.display().to_string(),
        config_path: s.paths.config.clone(),
        // The Windows service may only read agent.toml (service.rs). On
        // Linux a read-only file is the host's own choice.
        saved_ports: cfg!(windows).then(|| s.paths.saved_ports()),
        port,
        game_host: s.game_host,
        dashboard_url: s.cfg.dashboard_url.clone(),
        boost: has_boost(&s.paths).then(|| s.paths.clone()),
        updates: crate::update::Watch::start(&s.paths, &s.update),
    };
    let claim = claimflow::ClaimFlow::new(s.paths.clone(), s.api_url, s.identity, s.events.clone(), s.paired, s.on_claimed);
    let doctor_paths = s.paths.clone();
    let ctx = server::Ctx::new(
        port,
        s.source,
        stat,
        s.events,
        claim,
        Arc::new(move || crate::doctor::checks(&doctor_paths, false)),
    );
    let ctx = Arc::new(ctx);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = ctx.clone();
    let thread = std::thread::Builder::new()
        .name("overlobby-app".into())
        .spawn(move || {
            rt.block_on(async move {
                tokio::select! {
                    () = server::serve(listener, served) => {}
                    _ = stopped => {}
                }
            });
            // A bug report or a check still under way is not waited for.
            rt.shutdown_background();
        })
        .context("cannot start the app page's thread")?;
    Ok(Running {
        port,
        stop: Some(stop),
        thread: Some(thread),
        ctx,
    })
}

/// Whether boost routing's service is here and reads the setting next to
/// these files.
#[cfg(windows)]
fn has_boost(paths: &Paths) -> bool {
    *paths == Paths::service() && crate::platform::windows::service::is_installed(crate::names::BOOST_SERVICE)
}

#[cfg(not(windows))]
fn has_boost(_: &Paths) -> bool {
    false
}

fn claimflow_device_name() -> String {
    crate::claim::device_name(&crate::claim::hostname())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let t = random_hex();
        assert!(valid_token(&t));
        assert_ne!(t, random_hex());
        assert!(!valid_token(&t.to_uppercase()));
        assert!(!valid_token(&t[1..]));
        assert!(!valid_token(&format!("{}g", &t[1..])));
    }

    #[test]
    fn port_fallback() {
        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let cfg = LocalUiConfig {
            port,
            ..Default::default()
        };
        let l = bind(&cfg).unwrap();
        let got = l.local_addr().unwrap();
        assert_ne!(got.port(), port);
        assert!(got.ip().is_loopback(), "loopback only");
    }
}
