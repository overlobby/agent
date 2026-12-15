//! The agent as a systemd service: `overlobby service`.
//! The agent's unit runs as its own user without any rights; the updater's
//! runs as root, now and then (`crate::update`).

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context};
use clap::Subcommand;

use crate::paths::{write_atomic, Paths};

pub const PROGRAM: &str = "/usr/local/bin/overlobby";
pub const UNIT: &str = "overlobby.service";
pub const TIMER: &str = "/etc/systemd/system/overlobby-update.timer";
const USER: &str = "overlobby";
const UNITS: &[(&str, &str)] = &[
    (UNIT, include_str!("../dist/overlobby.service")),
    ("overlobby-update.service", include_str!("../dist/overlobby-update.service")),
    ("overlobby-update.timer", include_str!("../dist/overlobby-update.timer")),
    ("overlobby-update.path", include_str!("../dist/overlobby-update.path")),
];
/// What starts with the computer.
const ENABLED: &[&str] = &[UNIT, "overlobby-update.timer", "overlobby-update.path"];

#[derive(Subcommand)]
pub enum Action {
    /// Root: install this program as a service and start it, now and whenever the computer starts
    Install,
    /// Root: stop and remove the service and the program
    Uninstall {
        /// Also delete the settings and this computer's key
        #[arg(long)]
        purge: bool,
    },
}

pub fn run(a: Action) -> anyhow::Result<()> {
    if !crate::platform::is_root() {
        bail!("this needs root. Run it again with sudo");
    }
    if !Path::new("/run/systemd/system").exists() {
        bail!("this computer does not use systemd. Have its own service manager start `overlobby run`");
    }
    match a {
        Action::Install => install(),
        Action::Uninstall { purge } => uninstall(purge),
    }
}

pub fn systemctl(args: &[&str]) -> anyhow::Result<()> {
    let o = Command::new("systemctl").args(args).output().context("cannot run systemctl")?;
    if !o.status.success() {
        bail!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

/// Puts `from` in the program's place in one step: a running copy goes on.
/// Written next to it, so that it gets the folder's SELinux label.
pub fn put_program(from: &Path) -> anyhow::Result<()> {
    let bytes = std::fs::read(from).with_context(|| format!("cannot read {}", from.display()))?;
    write_atomic(Path::new(PROGRAM), &bytes, 0o755).with_context(|| format!("cannot write {PROGRAM}"))?;
    // Whatever the umask was.
    std::fs::set_permissions(PROGRAM, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    Ok(())
}

/// Brings the units up to this version's. They count from the next start.
pub fn write_units() -> anyhow::Result<()> {
    let mut changed = false;
    for (name, text) in UNITS {
        let path = Path::new("/etc/systemd/system").join(name);
        if std::fs::read(&path).is_ok_and(|t| t == text.as_bytes()) {
            continue;
        }
        write_atomic(&path, text.as_bytes(), 0o644).with_context(|| format!("cannot write {}", path.display()))?;
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        changed = true;
    }
    if changed {
        systemctl(&["daemon-reload"])?;
    }
    Ok(())
}

fn install() -> anyhow::Result<()> {
    let me = std::env::current_exe().context("cannot find this program's own file")?;
    if me != Path::new(PROGRAM) {
        std::fs::create_dir_all("/usr/local/bin")?;
        put_program(&me)?;
    }
    if !Command::new("id").arg(USER).output().is_ok_and(|o| o.status.success()) {
        let o = Command::new("useradd")
            .args(["--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", USER])
            .output()
            .context("cannot run useradd")?;
        if !o.status.success() {
            bail!("cannot create the user {USER}: {}", String::from_utf8_lossy(&o.stderr).trim());
        }
    }
    write_units()?;
    systemctl(&[&["enable"], ENABLED].concat())?;
    // The agent last: it looks whether there is an updater.
    systemctl(&["restart", "overlobby-update.timer", "overlobby-update.path"])?;
    systemctl(&["restart", UNIT]).context("the service was installed, but does not start. `journalctl -u overlobby` says why")?;
    println!("Overlobby is running, starts with this computer, and updates itself when nobody is playing.");
    if crate::identity::ClaimRecord::load(&Paths::defaults()).is_none() {
        println!("Connect it to your account: sudo overlobby claim");
    }
    Ok(())
}

fn uninstall(purge: bool) -> anyhow::Result<()> {
    for u in ENABLED {
        // Not there is fine.
        let _ = systemctl(&["disable", "--now", u]);
    }
    let gone = |p: &Path| match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("cannot delete {}", p.display())),
        _ => Ok(()),
    };
    for (name, _) in UNITS {
        gone(&Path::new("/etc/systemd/system").join(name))?;
    }
    gone(Path::new(PROGRAM))?;
    systemctl(&["daemon-reload"])?;
    let p = Paths::defaults();
    let _ = std::fs::remove_dir_all(p.update());
    if purge {
        for d in [Some(p.state.as_path()), p.config.parent()].into_iter().flatten().filter(|d| d.exists()) {
            std::fs::remove_dir_all(d).with_context(|| format!("cannot delete {}", d.display()))?;
        }
        let _ = Command::new("userdel").arg(USER).output();
        println!("Overlobby is removed, with its settings and key.");
    } else {
        println!("Overlobby is removed. Its settings and this computer's key stay in /etc/overlobby and /var/lib/overlobby; --purge deletes them too.");
    }
    Ok(())
}
