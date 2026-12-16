//! `overlobby doctor`: checks this machine and explains
//! each problem in plain words. Read-only: it changes nothing.

use std::net::TcpStream;
use std::time::Duration;

use overlobby_proto::control::Reachability;
use serde::Serialize;

use crate::config::{Config, LocalTarget};
use crate::identity::ClaimRecord;
use crate::local::port;
use crate::paths::Paths;

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    /// Stable id of the check: config, identity, claim, local target,
    /// agent.
    pub name: &'static str,
    /// "ok", "warn" or "fail".
    pub result: &'static str,
    pub detail: String,
    /// What is wrong, for the app, where `name` alone does not say it:
    /// not_answering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    /// The tunnel a "local target" check is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<u64>,
}

fn check(name: &'static str, result: &'static str, detail: impl Into<String>) -> Check {
    Check {
        name,
        result,
        detail: detail.into(),
        code: None,
        tunnel_id: None,
    }
}
fn ok(name: &'static str, detail: impl Into<String>) -> Check {
    check(name, "ok", detail)
}
fn warn(name: &'static str, detail: impl Into<String>) -> Check {
    check(name, "warn", detail)
}
fn fail(name: &'static str, detail: impl Into<String>) -> Check {
    check(name, "fail", detail)
}
fn coded(code: &'static str, mut c: Check) -> Check {
    c.code = Some(code);
    c
}
fn for_tunnel(mut c: Check, id: u64) -> Check {
    c.tunnel_id = Some(id);
    c
}

pub fn run(paths: &Paths, json: bool) -> anyhow::Result<()> {
    let checks = checks(paths, true);
    if json {
        println!("{}", serde_json::to_string_pretty(&checks)?);
    } else {
        for c in &checks {
            println!("[{:>4}] {:<16} {}", c.result, c.name, c.detail);
        }
    }
    Ok(())
}

/// Runs every check. `query_agent`: also ask the running agent for its
/// state (off when the agent itself runs the checks for the local app).
pub fn checks(paths: &Paths, query_agent: bool) -> Vec<Check> {
    let mut checks = Vec::new();
    let cfg = match Config::load(&paths.config) {
        Ok(mut c) => {
            port::apply_saved(&paths.saved_ports(), &mut c);
            checks.push(ok(
                "config",
                format!(
                    "{} ({} tunnels configured)",
                    paths.config.display(),
                    c.tunnels.len()
                ),
            ));
            c
        }
        Err(e) => {
            checks.push(fail("config", format!("{e:#}")));
            Config::default()
        }
    };
    match crate::identity::load(&paths.identity()) {
        Ok(kp) => checks.push(ok(
            "identity",
            format!("fingerprint {}", crate::identity::fingerprint(&kp.public())),
        )),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|i| i.kind() == std::io::ErrorKind::NotFound) =>
        {
            checks.push(warn(
                "identity",
                "no identity yet; `overlobby key` or `overlobby run` creates one",
            ))
        }
        Err(e) => checks.push(fail("identity", format!("{e:#}"))),
    }
    match ClaimRecord::load(paths) {
        Some(c) => checks.push(ok("claim", format!("claimed by {}", c.account_label))),
        None => checks.push(warn("claim", "not claimed; run `overlobby claim`")),
    }
    let mut targets: Vec<(u64, LocalTarget)> =
        cfg.tunnel_ids().into_iter().filter_map(|(id, t)| Some((id, LocalTarget::parse(t.local.as_deref()?).ok()?))).collect();
    let status = query_agent.then(|| crate::status::query(&paths.runtime));
    if let Some(host) = &cfg.game_host {
        if crate::tunnels::resolve(host).is_none() {
            checks.push(fail("local target", format!("cannot find `{host}`: start the game server, or correct OVERLOBBY_GAME_HOST")));
        }
        // The agent knows which games are there, and on which ports.
        let seen = status.as_ref().and_then(|s| serde_json::from_str::<crate::status::Status>(s.as_ref().ok()?).ok());
        for t in seen.map(|s| s.tunnels).unwrap_or_default().into_iter().filter(|t| !t.extra) {
            if targets.iter().all(|(id, _)| *id != t.tunnel_id) {
                targets.extend(t.local.and_then(|l| Some((t.tunnel_id, LocalTarget::parse(&l).ok()?))));
            }
        }
    }
    for (id, local) in targets {
        checks.push(for_tunnel(local_target(id, &local), id));
    }
    match status {
        None => {}
        Some(Ok(text)) => {
            let state = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| Some(v.get("state")?.as_str()?.to_string()))
                .unwrap_or_default();
            checks.push(ok("agent", format!("running: {state}")));
        }
        Some(Err(e)) => checks.push(warn("agent", format!("{e:#}"))),
    }
    checks
}

/// Whether a game server answers there.
fn local_target(id: u64, local: &LocalTarget) -> Check {
    let Some(ip) = crate::tunnels::resolve(&local.host) else {
        return fail("local target", format!("tunnel {id}: {} does not resolve", local.host));
    };
    let addr = std::net::SocketAddrV4::new(ip, local.port);
    if TcpStream::connect_timeout(&addr.into(), Duration::from_secs(2)).is_ok() {
        return ok("local target", format!("tunnel {id}: {addr} accepts TCP connections"));
    }
    let not_answering = |detail| coded("not_answering", warn("local target", detail));
    match crate::udpcheck::check(addr) {
        Reachability::Reachable => ok("local target", format!("tunnel {id}: a program uses {addr} for UDP, and nothing accepts TCP there")),
        Reachability::Unreachable => not_answering(format!("tunnel {id}: nothing uses {addr}, for TCP or UDP: start the game server")),
        _ => not_answering(format!("tunnel {id}: nothing accepts TCP on {addr}, and UDP can't be checked there; start the game server if it isn't running")),
    }
}
