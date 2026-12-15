//! The updater on Linux: root's `overlobby update --background`, from a
//! systemd timer that `overlobby service install` sets up.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context};

use super::{automatic, set_automatic, Agent, Outcome, Ready, Status, Updater};
use crate::config::Config;
use crate::paths::Paths;
use crate::service::{put_program, systemctl, write_units, PROGRAM, TIMER, UNIT};

#[derive(clap::Args)]
pub struct Args {
    /// Whether new versions install by themselves when nobody is playing: on or off
    #[arg(long, value_name = "ON|OFF", value_parser = ["on", "off"])]
    auto: Option<String>,
    /// What the timer runs: only when nobody plays, and if updates are automatic
    #[arg(long, hide = true)]
    background: bool,
}

/// The service that the timer belongs to.
fn service_paths() -> Paths {
    Paths { config: "/etc/overlobby/agent.toml".into(), state: "/var/lib/overlobby".into(), runtime: "/run/overlobby".into() }
}

pub fn has_updater(paths: &Paths) -> bool {
    paths.state == service_paths().state && Path::new(TIMER).exists()
}

pub fn run(a: Args) -> anyhow::Result<()> {
    if !crate::platform::is_root() {
        bail!("this needs root. Run it again with sudo");
    }
    let paths = service_paths();
    if !has_updater(&paths) {
        bail!("only the service updates itself. Run `sudo overlobby service install` first, or put the new program in place of this one");
    }
    let cfg = Config::load(&paths.config)?.update;
    if let Some(auto) = a.auto {
        set_automatic(&paths, auto == "on")?;
        println!("{}", if auto == "on" { "New versions install when nobody is playing." } else { "New versions wait for `sudo overlobby update`." });
        return Ok(());
    }
    std::fs::create_dir_all(paths.update()).with_context(|| format!("cannot create {}", paths.update().display()))?;
    // The agent reads what is in there.
    std::fs::set_permissions(paths.update(), std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    let lock = lock_file(&paths.update().join("lock"))?;
    if lock.try_lock().is_err() {
        bail!("an update is being installed already");
    }
    // After an update this is the new version, the units still the old one's.
    write_units()?;
    let auto = automatic(&paths, cfg.auto_apply);
    let u = Updater::new(paths.clone(), cfg);
    let done = u.tick(!a.background, || agent(&paths), |r| apply(&paths, r))?;
    if !a.background {
        match done {
            Some(v) => println!("Overlobby is now version {v}."),
            None if Status::read(&paths).is_some_and(|s| s.skipped.is_some() && s.skipped == s.latest) => {
                println!("The newest version did not work on this computer, so it stays on {}.", super::current());
            }
            None => println!("Version {} is the newest.{}", super::current(), if auto { "" } else { " New ones wait for this command." }),
        }
    }
    Ok(())
}

/// Only root may open it: whoever can open a file can lock it, and so hold
/// up every update.
fn lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path)?;
    // An older version made it readable.
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

fn agent(paths: &Paths) -> Agent {
    let state = Command::new("systemctl").args(["is-active", UNIT]).output();
    match state.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).as_deref() {
        Ok("active") => Agent::Running(crate::status::query(&paths.runtime).ok().and_then(|t| serde_json::from_str(&t).ok())),
        // Waiting for systemd to try again.
        Ok("activating" | "failed") => Agent::Broken,
        _ => Agent::Off,
    }
}

/// Puts the new program in place, and the old one back if it does not work.
fn apply(paths: &Paths, r: &Ready) -> anyhow::Result<Outcome> {
    let old = paths.update().join("previous");
    std::fs::copy(PROGRAM, &old).context("cannot keep the old version")?;
    put_program(&r.file)?;
    let started = systemctl(&["restart", UNIT]);
    if let Err(e) = &started {
        tracing::warn!("{e:#}");
    }
    if started.is_ok() && r.expect.wait(|| agent(paths)) {
        tracing::info!("version {} is running", r.expect.version);
        return Ok(Outcome::Done);
    }
    tracing::error!("version {} did not come online; putting the old one back", r.expect.version);
    put_program(&old)?;
    // It may have failed too often for systemd to start anything.
    let _ = systemctl(&["reset-failed", UNIT]);
    systemctl(&["restart", UNIT])?;
    Ok(Outcome::Undone)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_root_can_open_the_lock() {
        let p = std::env::temp_dir().join(format!("overlobby-lock-{}", std::process::id()));
        std::fs::write(&p, "").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let f = super::lock_file(&p).unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(&p).unwrap();
    }
}
