//! Command line and the start-up sequence of `run`: privileges are dropped here, before the event loop and
//! before any thread exists.

use std::fs::File;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context};
use clap::{Args, Parser, Subcommand};
use overlobby_proto::keys::PublicKey;

use crate::config::Config;
use crate::identity::{self, ClaimRecord};
use crate::link::PopTarget;
use crate::linkmgr::{Candidate, LinkManager, Selection};
use crate::paths::{ensure_private_dir, Paths};
#[cfg(target_os = "linux")]
use crate::platform::linux::privileges;
use crate::runtime::Setup;
use crate::{claim, doctor, poplist, status};

#[derive(Parser)]
#[command(name = "overlobby", version, about = "Expose a game server through the Overlobby edge")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone, Default)]
pub struct Common {
    /// Config file [default: /etc/overlobby/agent.toml as root, else ~/.config/overlobby/agent.toml; %LOCALAPPDATA%\overlobby\agent.toml on Windows, %ProgramData% with the service]
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// State directory: identity key, caches [default: /var/lib/overlobby as root, else ~/.local/state/overlobby]
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Runtime directory: status socket, lock [default: /run/overlobby as root, else $XDG_RUNTIME_DIR/overlobby]
    #[arg(long, value_name = "DIR")]
    pub runtime_dir: Option<PathBuf>,
}

impl Common {
    fn paths(&self) -> Paths {
        Paths::with(self.config.as_deref(), self.state_dir.as_deref(), self.runtime_dir.as_deref())
    }
}

#[derive(Args, Default)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    common: Common,
    /// Developer: connect to this PoP (ADDR:PORT) instead of using the PoP list. Repeat in pairs with --pop-key; the first is preferred
    #[arg(long, value_name = "ADDR:PORT")]
    edge: Vec<String>,
    /// File with the base64 Noise public key of the PoP given by the matching --edge
    #[arg(long, value_name = "FILE")]
    pop_key: Vec<PathBuf>,
    /// PoP list file (signed; or unsigned JSON with --insecure-pop-list)
    #[arg(long, value_name = "FILE")]
    pop_list: Option<PathBuf>,
    /// Testing only: accept an unsigned PoP list
    #[arg(long)]
    insecure_pop_list: bool,
    /// File with a base64 Ed25519 key that may sign the PoP list (repeatable)
    #[arg(long, value_name = "FILE")]
    pop_list_key: Vec<PathBuf>,
    /// error, warn, info, debug or trace [default: from the config, else info]
    #[arg(long)]
    log_level: Option<String>,
    /// Log format: text or json
    #[arg(long, default_value = "text")]
    log_format: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent in the foreground
    Run(RunArgs),
    /// Show the running agent's status
    Status {
        #[command(flatten)]
        common: Common,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show who is playing, with each player's ping leg by leg
    Players {
        #[command(flatten)]
        common: Common,
        /// Print JSON (schema/players.v1.json)
        #[arg(long)]
        json: bool,
    },
    /// Show this agent's public key (created on first use)
    Key {
        #[command(flatten)]
        common: Common,
    },
    /// Connect this agent to your account
    Claim {
        #[command(flatten)]
        common: Common,
        /// Control-plane API URL [default: [api] url in the config, else $OVERLOBBY_API_URL, else Overlobby's]
        #[arg(long)]
        api: Option<String>,
        /// Name shown in the dashboard [default: this machine's host name]
        #[arg(long)]
        name: Option<String>,
        /// Claim again even if this agent was claimed before
        #[arg(long)]
        force: bool,
    },
    /// Open the Overlobby app (a page in your browser, served only to this computer)
    Open {
        #[command(flatten)]
        common: Common,
        /// Only print the link; do not start a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Check this machine for problems and explain them
    Doctor {
        #[command(flatten)]
        common: Common,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the licences of the software in this program
    Licences,
    /// Run Overlobby in the background, starting with Windows
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        action: crate::service::Action,
    },
    /// Run Overlobby in the background, starting with the computer, and keep it up to date
    #[cfg(target_os = "linux")]
    Service {
        #[command(subcommand)]
        action: crate::service::Action,
    },
    /// Install the newest version now, or choose whether that happens by itself
    #[cfg(target_os = "linux")]
    Update(crate::update::os::Args),
    /// Developer: boost routing for games on this computer, which the product has on Windows only
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    Boost {
        #[command(flatten)]
        common: Common,
        /// Signed PoP list, besides the one the agent keeps
        #[arg(long, value_name = "FILE")]
        pop_list: Option<PathBuf>,
        /// File with a base64 Ed25519 key that may sign the PoP list (repeatable)
        #[arg(long, value_name = "FILE")]
        pop_list_key: Vec<PathBuf>,
        #[arg(long, default_value = "boost0")]
        interface: String,
        /// Testing only: ask PoPs over plain HTTP on this port of their agent address
        #[arg(long, value_name = "PORT")]
        plain_port: Option<u16>,
    },
}

pub(crate) fn log_filter(level: &str) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    EnvFilter::try_from_env("OVERLOBBY_LOG").unwrap_or_else(|_| {
        // smoltcp and rustls are chatty at debug; keep them at warn unless
        // asked for explicitly.
        EnvFilter::new(format!("{level},smoltcp=warn,rustls=warn,ureq=warn"))
    })
}

fn init_logging(level: &str, json: bool) {
    let b = tracing_subscriber::fmt()
        .with_env_filter(log_filter(level))
        .with_writer(|| crate::recentlog::Stderr);
    if json {
        b.json().init();
    } else {
        b.with_ansi(false).with_target(false).init();
    }
}

pub fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run(a) => {
            #[cfg(windows)]
            if a.common.state_dir.is_none() && crate::platform::windows::service::installed() {
                bail!("Overlobby is installed as a service, which runs by itself. See `overlobby status` and `overlobby service`");
            }
            let paths = a.common.paths();
            let cfg = Config::load(&paths.config)?;
            let level = a.log_level.clone().unwrap_or_else(|| cfg.log_level.clone());
            init_logging(&level, a.log_format == "json");
            run(a, paths, cfg, Start::default())
        }
        Cmd::Status { common, json } => {
            let text = status::query(&common.paths().runtime)?;
            if json {
                println!("{}", text.trim_end());
            } else {
                let s: status::Status = serde_json::from_str(&text).context("the agent sent an unreadable status")?;
                print!("{}", status::render_text(&s));
            }
            Ok(())
        }
        Cmd::Players { common, json } => {
            let text = status::query_doc(&common.paths().runtime, "players")?;
            // An older agent answers every request with its status.
            let doc: crate::quality::PlayersDoc =
                serde_json::from_str(&text).map_err(|_| anyhow!("the running agent is too old to list players; restart it after updating"))?;
            if json {
                println!("{}", text.trim_end());
            } else {
                print!("{}", crate::quality::render_text(&doc));
            }
            Ok(())
        }
        Cmd::Licences => {
            use std::io::Write;
            // Fails when a pager closes early, which is fine.
            let _ = std::io::stdout().write_all(include_bytes!("../assets/third-party.txt"));
            Ok(())
        }
        Cmd::Key { common } => {
            let paths = common.paths();
            let id = identity::load_or_create(&paths)?;
            println!("{}", id.public().to_base64());
            println!("fingerprint {}", identity::fingerprint(&id.public()));
            if id.created {
                eprintln!("Created a new agent identity in {}", paths.identity().display());
            }
            Ok(())
        }
        Cmd::Claim { common, api, name, force } => {
            init_logging("warn", false);
            let paths = common.paths();
            let cfg = Config::load(&paths.config)?;
            if let Some(rec) = ClaimRecord::load(&paths) {
                if !force {
                    bail!(
                        "this agent is already claimed by {} (agent {}). Use --force to claim it again",
                        rec.account_label,
                        rec.agent_id
                    );
                }
            }
            let url = api.unwrap_or_else(|| cfg.api.resolve());
            if own_default_dir(&common) && Path::new("/var/lib/overlobby").exists() {
                eprintln!("Note: Overlobby already runs with sudo or as a service on this computer, with its own key. To claim that one, stop here (Ctrl-C) and run `sudo overlobby claim`.");
            }
            let id = identity::load_or_create(&paths)?;
            let name = name.unwrap_or_else(claim::hostname);
            let http = crate::api::UreqHttp::new(std::time::Duration::from_secs(20));
            let mut clock = claim::RealClock::new();
            let rec = claim::run(
                &http,
                &mut clock,
                &claim::Request {
                    api_url: &url,
                    identity: &id.keypair,
                    device_name: &name,
                },
                &mut std::io::stdout(),
            )?;
            rec.save(&paths)?;
            println!("Saved. An agent that is running notices by itself; otherwise start it with `overlobby run`.");
            #[cfg(unix)]
            if own_default_dir(&common) {
                println!("This is the key of agents run as this user. An agent run with sudo or as a service has its own: claim that one with `sudo overlobby claim`.");
            }
            Ok(())
        }
        Cmd::Doctor { common, json } => doctor::run(&common.paths(), json),
        Cmd::Open { common, no_browser } => crate::local::open::run(&common.paths(), no_browser),
        Cmd::Service { action } => crate::service::run(action),
        #[cfg(target_os = "linux")]
        Cmd::Update(a) => {
            init_logging("info", false);
            crate::update::os::run(a)
        }
        #[cfg(target_os = "linux")]
        Cmd::Boost { common, pop_list, pop_list_key, interface, plain_port } => {
            let paths = common.paths();
            let cfg = Config::load(&paths.config)?;
            init_logging(&cfg.log_level, false);
            let mut keys = cfg.poplist.trusted_keys.clone();
            for k in &pop_list_key {
                keys.push(read_key_file(k)?);
            }
            std::fs::create_dir_all(paths.boost())?;
            let o = crate::boost::Options {
                list_file: pop_list.or(cfg.poplist.file.clone()),
                trusted: poplist::trusted_keys(&keys)?,
                adapter: interface,
                tcp_memory: cfg.relay.tcp_buffer_mib << 20,
                plain_port,
                paths,
            };
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(async { crate::boost::run(o, crate::runtime::stop_signal()?).await })
        }
    }
}

/// Whether this command uses an ordinary user's default state directory,
/// which is not the one an agent started as root uses.
fn own_default_dir(common: &Common) -> bool {
    !crate::platform::is_root() && common.state_dir.is_none() && std::env::var_os("STATE_DIRECTORY").is_none()
}

/// The state directory of the user who ran sudo, if it holds a claim: they
/// ran `overlobby claim` without sudo, which claimed another key than ours.
#[cfg(not(target_os = "linux"))]
fn claimed_without_sudo(_: &Paths) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "linux")]
fn claimed_without_sudo(paths: &Paths) -> Option<PathBuf> {
    if !crate::platform::is_root() {
        return None;
    }
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok().filter(|u| *u != 0)?;
    let dir = privileges::home_of(uid)?.join(".local/state/overlobby");
    (dir != paths.state && dir.join("claim.toml").exists()).then_some(dir)
}

fn read_key_file(path: &Path) -> anyhow::Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.len() > 4096 {
        bail!("{} is too large to be a key file", path.display());
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text.split_whitespace().next().unwrap_or("").to_string())
}

fn direct_candidates(edges: &[String], keys: &[PathBuf]) -> anyhow::Result<Vec<Candidate>> {
    if edges.len() != keys.len() {
        bail!("--edge and --pop-key must be given in pairs ({} --edge, {} --pop-key)", edges.len(), keys.len());
    }
    let mut out = Vec::new();
    for (i, (e, k)) in edges.iter().zip(keys).enumerate() {
        let addr: SocketAddrV4 = e
            .parse()
            .or_else(|_| format!("{e}:{}", overlobby_proto::EDGE_PORT).parse())
            .map_err(|_| anyhow!("--edge {e} is not an IPv4 ADDR:PORT"))?;
        let key = PublicKey::from_base64(&read_key_file(k)?).map_err(|_| anyhow!("{} does not hold a base64 PoP public key", k.display()))?;
        out.push(Candidate {
            target: PopTarget {
                id: None,
                addr,
                key,
                name: format!("edge{}", i + 1),
            },
            site: String::new(),
            score: None,
        });
    }
    Ok(out)
}

fn lock(paths: &Paths) -> anyhow::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW);
    let f = o
        .open(paths.lock())
        .with_context(|| format!("cannot create {}", paths.lock().display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "another Overlobby agent is already running with runtime directory {}. Stop it first (or use `overlobby status`)",
            paths.runtime.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => Err(e).with_context(|| format!("cannot lock {}", paths.lock().display())),
    }
}

fn load_pop_list(a: &RunArgs, cfg: &Config, paths: &Paths, trusted: &[overlobby_proto::poplist::PopListVerifyingKey]) -> anyhow::Result<poplist::Loaded> {
    let mut cached = poplist::load_cache(paths, trusted);
    let file = a.pop_list.clone().or(cfg.poplist.file.clone());
    if let Some(f) = file {
        let bytes = match (poplist::read_file(&f), cached) {
            (Ok(b), c) => {
                cached = c;
                b
            }
            // The Windows service may not read a file the settings name in
            // the user's folder; players must still be able to join.
            (Err(e), Some((c, _))) if a.pop_list.is_none() => {
                tracing::warn!("{e:#}; using the cached list (serial {})", c.list.serial);
                return Ok(c);
            }
            (Err(e), _) => return Err(e),
        };
        let loaded = poplist::parse(&bytes, &f.display().to_string(), trusted, a.insecure_pop_list)?;
        if loaded.signed.is_some() {
            match &cached {
                Some((c, _)) if c.list.serial > loaded.list.serial => {
                    tracing::warn!(
                        "{} has serial {}, older than the cached list ({}); using the cached list",
                        f.display(),
                        loaded.list.serial,
                        c.list.serial
                    );
                    return Ok(cached.map(|(c, _)| c).unwrap_or(loaded));
                }
                Some((c, _)) if c.list.serial == loaded.list.serial => {}
                _ => {
                    let secs = crate::time::unix_ms(std::time::SystemTime::now()) / 1000;
                    if let Err(e) = poplist::store_cache(paths, &loaded, secs) {
                        tracing::warn!("cannot cache the PoP list: {e}");
                    }
                }
            }
        } else {
            tracing::warn!("using an UNSIGNED PoP list ({}); testing only", f.display());
        }
        return Ok(loaded);
    }
    if let Some(l) = poplist::builtin(trusted) {
        if cached.as_ref().is_none_or(|(c, _)| c.list.serial < l.list.serial) {
            // Boost routing reads the cached one.
            if let Err(e) = poplist::store_cache(paths, &l, crate::time::unix_ms(std::time::SystemTime::now()) / 1000) {
                tracing::warn!("cannot cache the PoP list: {e}");
            }
            return Ok(l);
        }
    }
    if let Some((c, fetched)) = cached {
        let age_days = (crate::time::unix_ms(std::time::SystemTime::now()) / 1000).saturating_sub(fetched) / 86_400;
        if age_days > 30 {
            tracing::warn!("the PoP list is {age_days} days old (no newer list was reachable); still using it");
        }
        return Ok(c);
    }
    bail!(
        "no PoP list: this agent does not know any PoP yet. Pass --pop-list FILE (or [poplist] file), or --edge ADDR:PORT --pop-key FILE for a single PoP"
    )
}

#[cfg(target_os = "linux")]
fn drop_privileges(paths: &Paths, sock_path: &Path) -> anyhow::Result<()> {
    if crate::platform::is_root() {
        let target = privileges::target();
        if let Some(t) = &target {
            // Only the socket is theirs. The directory stays root's, so they
            // cannot swap what root chowns here.
            privileges::chown(sock_path, t);
            let _ = privileges::own_dir(&paths.runtime, Some(t.gid));
            // The PoP-list and tunnel caches are rewritten after the drop.
            if let Err(e) = privileges::hand_over_dir(&paths.state, t) {
                tracing::warn!("cannot hand {} over to {}: {e}", paths.state.display(), t.name);
            }
            tracing::info!("dropping privileges to {} (uid {})", t.name, t.uid);
        } else {
            tracing::info!("no unprivileged user found; staying uid 0 without any capabilities");
        }
        privileges::drop_all(target.as_ref()).context("dropping privileges failed")?;
    }
    Ok(())
}

/// How `run` behaves when it is not the command line calling it.
#[derive(Default)]
pub(crate) struct Start {
    /// Stops the agent; see `runtime::Setup::stop`.
    pub stop: Option<tokio::sync::oneshot::Receiver<()>>,
    /// Start without a PoP list instead of refusing: the desktop app must
    /// still open so the host can pair this computer.
    pub without_pops: bool,
    /// See `runtime::Setup::pipe_user`.
    #[cfg(windows)]
    pub pipe_user: Option<String>,
}

pub(crate) fn run(a: RunArgs, paths: Paths, mut cfg: Config, start: Start) -> anyhow::Result<()> {
    ensure_private_dir(&paths.state).with_context(|| format!("cannot create the state directory {}", paths.state.display()))?;
    ensure_private_dir(&paths.runtime).with_context(|| format!("cannot create the runtime directory {}", paths.runtime.display()))?;
    #[cfg(target_os = "linux")]
    if crate::platform::is_root() {
        privileges::own_dir(&paths.runtime, None)
            .with_context(|| format!("cannot take over the runtime directory {}", paths.runtime.display()))?;
    }
    let _lock = lock(&paths)?;
    crate::local::port::apply_saved(&paths.saved_ports(), &mut cfg);
    #[cfg(target_os = "linux")]
    {
        let fds = crate::platform::linux::raise_fd_limit();
        // A UDP player takes two descriptors and a TCP connection one.
        let wanted = 2 * cfg.relay.max_udp_flows_per_tunnel as u64 + cfg.relay.max_tcp_per_tunnel as u64 + 64;
        if fds < wanted {
            tracing::warn!("this system allows only {fds} open files; with many players, new ones will fail (raise the limit to {wanted} or more)");
        }
    }

    let id = identity::load_or_create(&paths)?;
    let fp = identity::fingerprint(&id.public());
    if id.created {
        tracing::info!("created a new agent identity (fingerprint {fp}); connect it to your account with `overlobby claim`");
    }
    let claim = ClaimRecord::load(&paths);
    let (is_root, claimed_elsewhere) = (crate::platform::is_root(), claimed_without_sudo(&paths));
    match &claim {
        Some(c) => tracing::info!(fingerprint = %fp, "claimed by {} (agent {})", c.account_label, c.agent_id),
        None => tracing::info!(fingerprint = %fp, "not claimed"),
    }

    let mut trusted_text = cfg.poplist.trusted_keys.clone();
    for k in &a.pop_list_key {
        trusted_text.push(read_key_file(k)?);
    }
    let trusted = poplist::trusted_keys(&trusted_text)?;
    let mut warnings = Vec::new();
    let (selection, candidates, pop_list) = if !a.edge.is_empty() || !a.pop_key.is_empty() {
        (Selection::Direct, direct_candidates(&a.edge, &a.pop_key)?, None)
    } else {
        match load_pop_list(&a, &cfg, &paths, &trusted) {
            Ok(l) => {
                let c = l.candidates();
                if c.is_empty() {
                    bail!("the PoP list ({}) has no PoP that accepts links", l.source);
                }
                (Selection::Measured, c, Some(l))
            }
            Err(e) if start.without_pops => {
                tracing::warn!("starting without any PoP, so nobody can join yet: {e:#}");
                warnings.push(format!("no PoP to connect to: {e:#}"));
                (Selection::Measured, Vec::new(), None)
            }
            Err(e) => return Err(e),
        }
    };

    // The status socket is created while we may still be root, then handed
    // to the user we become.
    // (On Windows it is a named pipe, created by the event loop.)
    #[cfg(unix)]
    let sock_path = paths.socket();
    #[cfg(unix)]
    let listener = {
        let _ = std::fs::remove_file(&sock_path);
        std::os::unix::net::UnixListener::bind(&sock_path)
            .with_context(|| format!("cannot create {}", sock_path.display()))?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660));
    }

    // Drop privileges before the event loop (and its threads) start.
    #[cfg(target_os = "linux")]
    drop_privileges(&paths, &sock_path)?;

    if claim.is_none() {
        warnings.push(match claimed_elsewhere {
            Some(dir) => format!(
                "this agent is not claimed yet. `overlobby claim` was run without sudo, which claimed another key (in {}); run `sudo overlobby claim`, or start the agent with --state-dir {0}",
                dir.display()
            ),
            None if is_root => "this agent is not claimed yet; run `sudo overlobby claim`".to_string(),
            None => "this agent is not claimed yet; run `overlobby claim`".to_string(),
        });
        tracing::warn!("{}", warnings[0]);
    }
    let last_links = crate::lastlinks::load(&paths);
    let mut mgr = LinkManager::new(selection, candidates, 0);
    mgr.choose(0, crate::chosen::load(&paths));
    mgr.recall(&last_links);
    let setup = Setup {
        mgr,
        last_links,
        cfg,
        paths,
        identity: id.keypair,
        pop_list,
        trusted,
        claim,
        #[cfg(unix)]
        status_listener: listener,
        #[cfg(windows)]
        pipe_user: start.pipe_user,
        warnings,
        stop: start.stop,
    };
    crate::runtime::run(setup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_list_file_falls_back_to_the_cached_list() {
        let d = std::env::temp_dir().join(format!("overlobby-plfile-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let paths = Paths::with(Some(&d.join("a.toml")), Some(&d), Some(&d));
        let sk = overlobby_proto::poplist::PopListSigningKey::from_seed(&[5; 32]);
        let trusted = poplist::trusted_keys(&[sk.verifying_key().to_base64()]).unwrap();
        let mut cfg = Config::default();
        cfg.poplist.file = Some(d.join("missing"));
        let mut args = RunArgs::default();
        assert!(load_pop_list(&args, &cfg, &paths, &trusted).is_err(), "nothing cached");

        let bytes = poplist::tests::list(10).sign(&sk).unwrap().to_bytes();
        let l = poplist::parse(&bytes, "f", &trusted, false).unwrap();
        poplist::store_cache(&paths, &l, 42).unwrap();
        assert_eq!(load_pop_list(&args, &cfg, &paths, &trusted).unwrap().list.serial, 10);
        // A file given on the command line must be there.
        args.pop_list = Some(d.join("missing"));
        assert!(load_pop_list(&args, &cfg, &paths, &trusted).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
