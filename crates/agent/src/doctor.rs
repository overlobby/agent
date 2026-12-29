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
use crate::tunnels::TunnelView;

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
    // The agent knows which games are there, and on which ports.
    let seen = status
        .as_ref()
        .and_then(|s| serde_json::from_str::<crate::status::Status>(s.as_ref().ok()?).ok())
        .map(|s| s.tunnels)
        .unwrap_or_default();
    let host_missing = cfg.game_host.as_deref().filter(|host| crate::tunnels::resolve(host).is_none());
    if let Some(host) = host_missing {
        checks.push(fail("local target", format!("cannot find `{host}`: start the game server, or correct OVERLOBBY_GAME_HOST")));
    }
    let unserved = add_seen(&mut targets, &seen);
    for (id, local) in targets {
        checks.push(for_tunnel(local_target(&game(id, &seen), &local), id));
    }
    // Without the games' own computer none has a target: said once, above.
    if host_missing.is_none() {
        for (id, why) in unserved {
            checks.push(for_tunnel(warn("local target", format!("{}: {why}", game(id, &seen))), id));
        }
    }
    match status {
        None => {}
        Some(Ok(text)) => {
            let state = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| Some(v.get("state")?.as_str()?.to_string()))
                .unwrap_or_default();
            checks.push(agent_state(&state));
        }
        Some(Err(e)) => checks.push(warn("agent", format!("{e:#}"))),
    }
    checks
}

/// Adds the running agent's games that the settings file doesn't name, and
/// returns those it serves nowhere, with why.
fn add_seen(targets: &mut Vec<(u64, LocalTarget)>, seen: &[TunnelView]) -> Vec<(u64, String)> {
    let mut unserved: Vec<(u64, String)> = Vec::new();
    for t in seen.iter().filter(|t| !t.extra) {
        if targets.iter().any(|(id, _)| *id == t.tunnel_id) {
            continue;
        }
        if let Some(local) = t.local.as_deref().and_then(|l| LocalTarget::parse(l).ok()) {
            unserved.retain(|(id, _)| *id != t.tunnel_id);
            targets.push((t.tunnel_id, local));
        } else if let Some(why) = t.note.clone().filter(|_| unserved.iter().all(|(id, _)| *id != t.tunnel_id)) {
            unserved.push((t.tunnel_id, why));
        }
    }
    unserved
}

/// "Valheim (tunnel 7)", or the number alone while the agent doesn't say.
fn game(id: u64, seen: &[TunnelView]) -> String {
    let profile = seen.iter().find(|t| t.tunnel_id == id && !t.extra).and_then(|t| overlobby_profiles::builtin().get(&t.profile));
    profile.map_or_else(|| format!("tunnel {id}"), |p| format!("{} (tunnel {id})", p.name))
}

/// Only `serving` means that players can come in.
fn agent_state(state: &str) -> Check {
    let why = match state {
        "serving" => return ok("agent", "running: serving"),
        "selecting" | "connecting" => "still connecting; try again in a minute",
        "isolated" => "can't reach any location; check this computer's internet and firewall",
        "unclaimed" => "not paired; run `overlobby claim`",
        "suspended" => "the account is paused; sign in on the website to see why",
        "update_required" => "this version is too old; update it",
        other => return warn("agent", format!("running, but its state is unknown: {other}")),
    };
    warn("agent", format!("running, but not online: {why}"))
}

/// Whether a game server answers there.
fn local_target(game: &str, local: &LocalTarget) -> Check {
    let Some(ip) = crate::tunnels::resolve(&local.host) else {
        return fail("local target", format!("{game}: {} does not resolve", local.host));
    };
    let addr = std::net::SocketAddrV4::new(ip, local.port);
    if TcpStream::connect_timeout(&addr.into(), Duration::from_secs(2)).is_ok() {
        return ok("local target", format!("{game}: {addr} accepts TCP connections"));
    }
    let not_answering = |detail| coded("not_answering", warn("local target", detail));
    match crate::udpcheck::check(addr) {
        Reachability::Reachable => ok("local target", format!("{game}: a program uses {addr} for UDP, and nothing accepts TCP there")),
        Reachability::Unreachable => not_answering(format!("{game}: nothing uses {addr}, for TCP or UDP: start the game server")),
        _ => not_answering(format!("{game}: nothing accepts TCP on {addr}, and UDP can't be checked there; start the game server if it isn't running")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(tunnel_id: u64, profile: &str, local: Option<&str>, note: Option<&str>) -> TunnelView {
        TunnelView { tunnel_id, profile: profile.into(), local: local.map(Into::into), note: note.map(Into::into), ..Default::default() }
    }

    #[test]
    fn games_on_their_usual_port_are_checked_too() {
        let set = LocalTarget::parse("127.0.0.1:25566").unwrap();
        let mut targets = vec![(1, set.clone())];
        let seen = [
            view(1, "minecraft-java", Some("127.0.0.1:25565"), None),
            view(2, "valheim", None, Some("no pool address")),
            view(2, "valheim", Some("127.0.0.1:2456"), None),
            view(3, "generic-tcp", None, Some("no local target set")),
            TunnelView { extra: true, ..view(4, "simple-voice-chat", Some("127.0.0.1:24454"), None) },
        ];
        let unserved = add_seen(&mut targets, &seen);
        assert_eq!(targets, [(1, set), (2, LocalTarget::parse("127.0.0.1:2456").unwrap())]);
        assert_eq!(unserved, [(3, "no local target set".to_string())]);
        assert_eq!((game(2, &seen), game(9, &seen)), ("Valheim (tunnel 2)".into(), "tunnel 9".into()));
    }

    #[test]
    fn only_serving_is_ok() {
        assert_eq!(agent_state("serving").result, "ok");
        for s in ["selecting", "connecting", "isolated", "unclaimed", "suspended", "update_required", ""] {
            assert_eq!(agent_state(s).result, "warn", "{s}");
        }
    }
}
