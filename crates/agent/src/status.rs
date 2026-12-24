//! Local status: the running agent answers
//! on a Unix socket in the runtime directory (a named pipe on Windows) with
//! one JSON document.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::tunnels::TunnelView;

pub const FORMAT: u32 = 1;
/// How long an agent may take to answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Status {
    pub format: u32,
    pub agent_version: String,
    pub pid: u32,
    /// selecting, connecting, serving, isolated, unclaimed, suspended,
    /// update_required, stopping.
    pub state: String,
    pub account: Option<String>,
    pub uptime_s: u64,
    pub link_epoch: u64,
    pub failovers: u64,
    pub last_failover: Option<FailoverView>,
    pub links: Vec<LinkView>,
    /// PoPs on the list without a link, best first.
    #[serde(default)]
    pub others: Vec<OtherPop>,
    /// There is no PoP to connect to: no PoP list yet, or an empty one.
    #[serde(default)]
    pub no_pops: bool,
    pub tunnels: Vec<TunnelView>,
    pub players: usize,
    pub flows: usize,
    /// Seconds since the last player left, or since the start. The updater waits for it.
    #[serde(default)]
    pub idle_s: Option<u64>,
    pub inner_mtu: u16,
    /// There is a newer version, and what will come of it.
    #[serde(default)]
    pub update: Option<String>,
    pub pop_list: Option<PopListView>,
    pub counters: serde_json::Value,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FailoverView {
    pub from_pop: Option<u16>,
    pub to_pop: Option<u16>,
    /// Time from the last packet received on the old active link to the
    /// new active link being announced.
    pub gap_ms: u64,
    pub ago_s: u64,
}

/// A PoP the agent measures but holds no link to.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OtherPop {
    pub pop: Option<u16>,
    pub name: String,
    /// The last measurement, or this round's so far; `None`: no answer (yet).
    pub rtt_ms: Option<u32>,
    /// The first measurement is still running.
    pub measuring: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LinkView {
    pub pop: Option<u16>,
    pub name: String,
    pub addr: String,
    /// "active" or "standby".
    pub role: String,
    /// "up", "handshaking", "discovering", "backoff", "refused", ...
    pub state: String,
    pub rtt_ms: Option<f64>,
    /// RTT variation (RFC 6298) of the same keepalives.
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    pub loss_permille: u16,
    pub inner_mtu: u16,
    pub draining: bool,
    pub reflexive: Option<String>,
    pub up_for_s: Option<u64>,
    pub refusal: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PopListView {
    pub source: String,
    pub serial: u64,
    pub signed: bool,
}

/// Asks the running agent for one of its documents. A pipe has no timeouts of
/// its own, and an agent that hangs still looks connected, so another thread
/// does the asking.
#[cfg(windows)]
pub fn query_doc(runtime: &Path, request: &str) -> anyhow::Result<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (runtime, request) = (runtime.to_path_buf(), request.to_owned());
    std::thread::Builder::new().name("overlobby-ask".into()).spawn(move || {
        let _ = tx.send(ask(&runtime, &request));
    })?;
    rx.recv_timeout(ANSWER_LIMIT).unwrap_or_else(|_| anyhow::bail!("the agent does not answer"))
}

#[cfg(windows)]
fn ask(runtime: &Path, request: &str) -> anyhow::Result<String> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    let mut s = loop {
        let mut o = std::fs::OpenOptions::new();
        o.access_mode(crate::platform::windows::pipe::CLIENT_ACCESS);
        // Whoever serves the pipe learns nothing it could use as this user.
        o.security_qos_flags(0);
        match crate::platform::windows::pipe::open(runtime, &o) {
            Ok(s) => break s,
            // Another `overlobby status` is being answered right now.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
                "no running agent found for {} (start it with `overlobby run`, or pass the same --runtime-dir it uses)",
                runtime.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                anyhow::bail!("not allowed to ask the running agent; run this as the user who installed or started it, or as administrator")
            }
            Err(e) => anyhow::bail!("cannot reach the agent: {e}"),
        }
    };
    // Any user can create a pipe by a free name: while the service is down,
    // or before this user's agent starts.
    if runtime == crate::paths::Paths::service().runtime {
        let pid = crate::platform::windows::pipe::server_pid(&s)?;
        if crate::platform::windows::service::pid() != Some(pid) {
            anyhow::bail!("the Overlobby service is not running, but another program answers in its place (process {pid})");
        }
    } else if !crate::platform::windows::pipe::served_by_this_user(&s)? {
        anyhow::bail!("another user's program answers in place of Overlobby; restart Overlobby and try again");
    }
    s.write_all(format!("{request}\n").as_bytes())?;
    let mut out = Vec::new();
    s.take(4 << 20).read_to_end(&mut out)?;
    Ok(String::from_utf8(out)?)
}

/// Asks the running agent for its status JSON.
pub fn query(runtime: &Path) -> anyhow::Result<String> {
    query_doc(runtime, "status")
}

/// Asks the running agent for one of its documents: `status`, `players`
/// or `open` (a one-time link to its app).
#[cfg(unix)]
pub fn query_doc(runtime: &Path, request: &str) -> anyhow::Result<String> {
    let path = runtime.join("agent.sock");
    ask(runtime, request).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => anyhow::anyhow!(
            "no running agent found at {} (start it with `overlobby run`{}, or pass the same --runtime-dir it uses)",
            path.display(),
            if crate::platform::is_root() { "" } else { "; if it runs with sudo or as a service, use `sudo overlobby status`" }
        ),
        std::io::ErrorKind::PermissionDenied => {
            anyhow::anyhow!("not allowed to read {}; run this as the user the agent runs as, or with sudo", path.display())
        }
        _ => anyhow::anyhow!("cannot reach the agent at {}: {e}", path.display()),
    })
}

/// [`query_doc`] with the error as it came.
#[cfg(unix)]
pub fn ask(runtime: &Path, request: &str) -> std::io::Result<String> {
    let path = runtime.join("agent.sock");
    let mut s = std::os::unix::net::UnixStream::connect(&path)?;
    if !served_by_trusted_user(&s)? {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "another user's program answers in place of Overlobby"));
    }
    s.set_read_timeout(Some(ANSWER_LIMIT))?;
    s.set_write_timeout(Some(ANSWER_LIMIT))?;
    s.write_all(format!("{request}\n").as_bytes())?;
    let mut out = String::new();
    s.take(4 << 20).read_to_string(&mut out)?;
    Ok(out)
}

/// Whether the agent answering is this user's, or root's. Only they can
/// make the socket in a private runtime directory, but a directory given
/// with --runtime-dir may be anyone's. Root asks a service run as its own
/// user, so it trusts any.
#[cfg(target_os = "linux")]
fn served_by_trusted_user(s: &std::os::unix::net::UnixStream) -> std::io::Result<bool> {
    let (me, them) = (crate::platform::euid(), crate::local::open::peer_uid(s)?);
    Ok(me == 0 || them == me || them == 0)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn served_by_trusted_user(_: &std::os::unix::net::UnixStream) -> std::io::Result<bool> {
    Ok(true)
}

/// Whether the program asking on the status socket may open the app: the
/// agent's own user, or root (`sudo overlobby open` with the service). Other
/// members of the socket's group may only read the status.
#[cfg(unix)]
pub fn may_open(s: &tokio::net::UnixStream) -> bool {
    s.peer_cred().is_ok_and(|c| c.uid() == crate::platform::euid() || c.uid() == 0)
}

pub fn render_text(s: &Status) -> String {
    let mut o = String::new();
    o.push_str(&format!("overlobby {}: {}\n", s.agent_version, s.state));
    if let Some(a) = &s.account {
        o.push_str(&format!("Account: {a}\n"));
    }
    o.push_str("Links:\n");
    for l in &s.links {
        let rtt = l.rtt_ms.map(|r| format!("{r:.1} ms")).unwrap_or_else(|| "-".into());
        o.push_str(&format!(
            "  {:<8} pop {:<5} {:<12} {:<11} rtt {:<9} loss {:.1}% mtu {}{}\n",
            l.role,
            l.pop.map_or("?".into(), |p| p.to_string()),
            l.name,
            l.state,
            rtt,
            f64::from(l.loss_permille) / 10.0,
            l.inner_mtu,
            if l.draining { " (draining)" } else { "" }
        ));
    }
    if let Some(f) = &s.last_failover {
        o.push_str(&format!(
            "Last failover: pop {:?} -> {:?}, {} ms without the active link, {} s ago\n",
            f.from_pop, f.to_pop, f.gap_ms, f.ago_s
        ));
    }
    o.push_str("Tunnels:\n");
    if s.tunnels.is_empty() {
        o.push_str("  (none yet; they appear when a PoP sends this agent's tunnel list)\n");
    }
    for t in &s.tunnels {
        o.push_str(&format!(
            "  {:<6} {} {} -> {}{}\n",
            t.tunnel_id,
            t.proto,
            t.public.as_deref().unwrap_or("?"),
            t.local.as_deref().unwrap_or("not served"),
            t.note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default()
        ));
    }
    o.push_str(&format!("Players: {}  flows: {}\n", s.players, s.flows));
    if let Some(u) = &s.update {
        o.push_str(&format!("Update: {u}\n"));
    }
    for w in &s.warnings {
        o.push_str(&format!("Warning: {w}\n"));
    }
    o
}
