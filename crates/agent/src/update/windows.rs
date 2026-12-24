//! The updater on Windows: a thread in the service of boost routing, which
//! has the system's rights and runs unless the user quit Overlobby. The installer removes that
//! service on its way, so a copy of this program outside the installation
//! runs the installer, watches the result, and goes back if it does not work.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context};
use overlobby_proto::release::Version;
use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

use super::{current, Agent, Expect, Outcome, Ready, Status, Updater, FILE};
use crate::config::Config;
use crate::names;
use crate::paths::Paths;
use crate::platform::windows::service::{self as scm, State};
use crate::platform::windows::{security, sessions};

const LOOK_EVERY: Duration = Duration::from_secs(5);
/// Every this many looks, also without "Update now".
const FULL_LOOK: u32 = 12;

/// Windows Installer is busy with something else.
const ERROR_INSTALL_ALREADY_RUNNING: i32 = 1618;
/// It worked, and Windows wants to restart some time.
const RESTART_LATER: [i32; 2] = [3010, 1641];

pub fn has_updater(paths: &Paths) -> bool {
    *paths == Paths::service() && scm::is_installed(names::BOOST_SERVICE)
}

/// Runs for as long as the service does.
pub fn start(paths: Paths) {
    let _ = std::thread::Builder::new().name("updates".into()).spawn(move || {
        for n in 1u32.. {
            std::thread::sleep(LOOK_EVERY);
            // The request is the agent's: it is read, never removed.
            if n % FULL_LOOK != 0 && !super::pending(&paths) {
                continue;
            }
            if let Err(e) = look(&paths) {
                tracing::warn!("updates: {e:#}");
            }
        }
    });
}

/// Only the system and administrators may open it: whoever can open a file
/// can lock it, and so hold up every update.
fn lock(paths: &Paths) -> std::io::Result<std::fs::File> {
    let path = paths.update().join("lock");
    let f = std::fs::File::create(&path)?;
    security::Private::from_sddl("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")?.apply_to(&path)?;
    Ok(f)
}

fn look(paths: &Paths) -> anyhow::Result<()> {
    let lock = lock(paths)?;
    if lock.try_lock().is_err() {
        return Ok(());
    }
    let u = Updater::new(paths.clone(), Config::load(&paths.config)?.update);
    u.tick(false, || agent(paths), |r| hand_over(paths, r)).map(drop)
}

fn agent(paths: &Paths) -> Agent {
    match scm::state() {
        State::Stopped if scm::ended_well() => Agent::Off,
        State::Stopped => Agent::Broken,
        State::NotInstalled => Agent::Off,
        _ => Agent::Running(crate::status::query(&paths.runtime).ok().and_then(|t| serde_json::from_str(&t).ok())),
    }
}

fn hand_over(paths: &Paths, r: &Ready) -> anyhow::Result<Outcome> {
    let helper = paths.update().join("updater.exe");
    std::fs::copy(std::env::current_exe()?, &helper).context("cannot copy the updater")?;
    let mut c = Command::new(&helper);
    c.args(["service", "apply-update", "--to", &r.expect.version.to_string()]);
    if r.expect.serving {
        c.arg("--serving");
    }
    if r.asked {
        c.arg("--asked");
    }
    // Windows does not end it with the service.
    c.current_dir(paths.update()).creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    c.spawn().context("cannot start the updater")?;
    Ok(Outcome::Done)
}

/// `overlobby service apply-update`, in the copy that [`hand_over`] started.
pub fn apply(to: &str, serving: bool, asked: bool) -> anyhow::Result<()> {
    if !security::is_elevated() {
        bail!("only the service runs this");
    }
    let paths = Paths::service();
    let _ = crate::embed::log_into(&paths, paths.update().join("update.log"));
    std::panic::set_hook(Box::new(|p| tracing::error!("{p}")));
    let version: Version = to.parse()?;
    // Until the service lets go of it. Held to the end, so that the new
    // version's updater does not start anything meanwhile.
    let lock = lock(&paths)?;
    lock.lock()?;

    let apps = sessions::running(names::APP);
    let r = replace(&paths, Expect { version, serving });
    let mut st = Status::read(&paths).unwrap_or_default();
    st.installing = false;
    match &r {
        Ok(Outcome::Done) => tracing::info!("version {version} is running"),
        Ok(Outcome::Undone) => {
            tracing::error!("version {version} did not work; version {} is back", current());
            st.skip(version, crate::time::unix_s());
        }
        Err(e) => {
            tracing::error!("{e:#}");
            st.error = Some(format!("{e:#}"));
        }
    }
    st.write(&paths)?;
    for s in apps {
        // Who pressed the button was looking at the window.
        if let Err(e) = sessions::start(s, &installed(names::APP), if asked { "" } else { "--tray" }) {
            tracing::warn!("cannot open the app again: {e}");
        }
    }
    r.map(drop)
}

fn installed(program: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into())).join(names::FOLDER).join(program)
}

/// This program is the old version, so [`current`] is what to go back to.
fn replace(paths: &Paths, expect: Expect) -> anyhow::Result<Outcome> {
    let package = |v: Version| FILE.map(|f| paths.update().join(format!("{v}-{f}"))).context("no installer for this computer");
    let (new, old) = (package(expect.version)?, package(current())?);
    let old = Some(old).filter(|p| p.exists());
    match msiexec(paths, "/i", &new, &[])? {
        0 => {}
        c if RESTART_LATER.contains(&c) => {}
        ERROR_INSTALL_ALREADY_RUNNING => bail!("Windows is installing something else"),
        c => {
            // The installer has undone it, so this is only to be sure.
            tracing::error!("the installer failed with {c}; install.log says why");
            if scm::state() != State::Running {
                if let Some(old) = &old {
                    go_back(paths, old)?;
                }
            }
            return Ok(Outcome::Undone);
        }
    }
    if expect.wait(|| agent(paths)) {
        return Ok(Outcome::Done);
    }
    let Some(old) = old else {
        bail!("version {} does not come online, and there is no older one to go back to", expect.version);
    };
    tracing::error!("version {} does not come online; going back", expect.version);
    // An installer refuses to replace a newer version.
    let c = msiexec(paths, "/x", &new, &[])?;
    if c != 0 && !RESTART_LATER.contains(&c) {
        tracing::error!("removing version {} failed with {c}", expect.version);
    }
    go_back(paths, &old)?;
    Ok(Outcome::Undone)
}

fn go_back(paths: &Paths, old: &Path) -> anyhow::Result<()> {
    // To the installer this is a first installation, which switches boost
    // routing on unless told otherwise.
    let boost = if crate::boost::wanted(paths).on { "BOOST=on" } else { "BOOST=off" };
    // "keep" is not a choice the host can make, so whatever was saved stays.
    match msiexec(paths, "/i", old, &[boost, "UPDATES=keep"])? {
        0 => Ok(()),
        c if RESTART_LATER.contains(&c) => Ok(()),
        c => bail!("installing version {} again failed with {c}", current()),
    }
}

fn msiexec(paths: &Paths, what: &str, package: &Path, more: &[&str]) -> anyhow::Result<i32> {
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let s = Command::new(Path::new(&system).join(r"System32\msiexec.exe"))
        .arg(what)
        .arg(package)
        // No restore point: it takes minutes, and we go back by ourselves.
        .args(["/qn", "/norestart", "MSIFASTINSTALL=1", "/l*v"])
        .arg(paths.update().join("install.log"))
        .args(more)
        .status()
        .context("cannot run Windows Installer")?;
    s.code().context("Windows Installer was stopped")
}
