//! The agent as a Windows service: `overlobby service`.
//!
//! The service starts with Windows, before anyone signs in. It runs as its
//! own account, `NT SERVICE\<name>`, which Windows creates with the service
//! and which has no admin rights: layer 4 needs none. `install` therefore
//! prepares everything that needs them.
//!
//! Who may do what, besides administrators and the system:
//!
//! | | the service | the installing user |
//! |---|---|---|
//! | folder and `agent.toml` | read | read |
//! | `state\` (key, caches), `run\` | change | nothing |
//! | `logs\` | change | read |
//! | `boost\` (status and log of boost routing) | read | read |
//! | `update\` (downloads and log of the updater) | read | read |
//! | status pipe (`platform/windows/pipe.rs`) | serve | ask, open the app |
//! | both services | | start, stop |
//!
//! Boost routing needs a network adapter, and so the system
//! account. It is a service of its own, which keeps the agent without rights.
//! It runs whenever the agent may, also switched off: it reads from a file
//! whether it is wanted. The updater (`crate::update`) lives there too. The
//! installing user may stop it so that "Quit Overlobby" leaves nothing running.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context};
use clap::Subcommand;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::SetServiceObjectSecurity;

use crate::config::Config;
use crate::embed;
use crate::names;
use crate::paths::{write_atomic, Paths};
use crate::platform::windows::security::{self, Private};
use crate::platform::windows::service::{self as scm, State};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const STOP_LIMIT: Duration = Duration::from_secs(15);

#[derive(Subcommand)]
pub enum Action {
    /// Admin: install the service and start it, now and whenever Windows starts
    Install {
        /// SID of the user who may open the app, and start and stop the service [default: you]
        #[arg(long, value_name = "SID")]
        user: Option<String>,
        /// Folder of the agent whose pairing to take over, if the service has none [default: yours]
        #[arg(long, value_name = "DIR")]
        from: Option<PathBuf>,
        /// Boost routing, the fastest way to games hosted with Overlobby: on, off, or as it was (on, if it never was set)
        #[arg(long, value_enum, default_value = "keep")]
        boost: Choice,
        /// Install new versions when nobody is playing: on, off, or as it was (on, if it never was set)
        #[arg(long, value_enum, default_value = "keep")]
        updates: Choice,
    },
    /// Admin: stop and remove the service
    Uninstall {
        /// Also delete the settings, the log and this computer's key
        #[arg(long)]
        purge: bool,
    },
    /// Start the service
    Start,
    /// Stop the service: players cannot join until it runs again
    Stop,
    /// Show whether the service is installed and running
    Status,
    /// What Windows runs
    #[command(hide = true)]
    Run {
        #[arg(long, value_name = "SID")]
        user: Option<String>,
    },
    /// What Windows runs for boost routing
    #[command(hide = true)]
    RunBoost,
    /// What the updater runs (update/windows.rs)
    #[command(hide = true)]
    ApplyUpdate {
        #[arg(long)]
        to: String,
        #[arg(long)]
        serving: bool,
        #[arg(long)]
        asked: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Choice {
    On,
    Off,
    Keep,
}

pub fn run(a: Action) -> anyhow::Result<()> {
    match a {
        Action::Install { user, from, boost, updates } => {
            let r = install(user, from, boost, updates);
            if let Err(e) = &r {
                // An installer shows only that something failed.
                let _ = std::fs::write(std::env::temp_dir().join("overlobby-install.log"), format!("{e:#}\r\n"));
            }
            r
        }
        Action::Uninstall { purge } => uninstall(purge),
        Action::Start => {
            scm::start()?;
            scm::wait_for(names::SERVICE, State::Running, STOP_LIMIT)?;
            println!("Overlobby is running.");
            Ok(())
        }
        Action::Stop => {
            scm::stop()?;
            scm::wait_for(names::SERVICE, State::Stopped, STOP_LIMIT)?;
            println!("Overlobby is stopped. It starts again with Windows, or with `overlobby service start`.");
            Ok(())
        }
        Action::Status => {
            scm::check()?;
            println!(
                "{}",
                match scm::state() {
                    State::NotInstalled => "not installed",
                    State::Stopped => "stopped",
                    State::Changing => "starting or stopping",
                    State::Running => "running",
                    State::Unknown => "unknown",
                }
            );
            Ok(())
        }
        Action::Run { user } => host(user),
        Action::RunBoost => service_dispatcher::start(names::BOOST_SERVICE, ffi_boost).context("only Windows can start this"),
        Action::ApplyUpdate { to, serving, asked } => crate::update::os::apply(&to, serving, asked),
    }
}

fn need_admin() -> anyhow::Result<()> {
    if !security::is_elevated() {
        bail!("this needs admin rights. Right-click Terminal, choose \"Run as administrator\", and run it again there");
    }
    Ok(())
}

// ---------------------------------------------------------------- install

/// Only administrators can change what is in Program Files. Elsewhere a
/// program of the user could replace ours, and the service's account could
/// often not read it.
fn in_program_files(exe: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    std::env::var_os("ProgramFiles").is_some_and(|d| lower(exe).starts_with(lower(Path::new(&d))))
}

fn install(user: Option<String>, from: Option<PathBuf>, boost: Choice, updates: Choice) -> anyhow::Result<()> {
    need_admin()?;
    let exe = std::env::current_exe().context("cannot find this program's own file")?;
    if !in_program_files(&exe) {
        bail!(
            "put {} into C:\\Program Files\\{} first, and run `service install` from there",
            exe.display(),
            names::FOLDER
        );
    }
    let user = match user {
        Some(u) if security::is_sid(&u) => Some(u),
        Some(u) => bail!("{u} is not a SID (S-1-5-21-...)"),
        None => Some(security::user_sid()?),
    };
    // An update comes from the system, not from the user whose app this is.
    let user = user.filter(|s| s != SYSTEM).or_else(|| installed_by(&Paths::service()));
    let old = from.map_or_else(Paths::user, |d| Paths::under(&d));
    if std::fs::File::open(old.lock()).is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))) {
        bail!("Overlobby is running. Quit it from its icon next to the clock, then try again");
    }

    let mut args: Vec<OsString> = vec!["service".into(), "run".into()];
    if let Some(u) = &user {
        args.extend(["--user".into(), u.into()]);
    }
    let account = format!(r"NT SERVICE\{}", names::SERVICE);
    let info = ServiceInfo {
        name: names::SERVICE.into(),
        display_name: names::SERVICE_DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: args,
        dependencies: vec![],
        account_name: Some(account.clone().into()),
        account_password: None,
    };
    let is_new = !scm::installed();
    let service = if is_new {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
            .and_then(|m| m.create_service(&info, ServiceAccess::ALL_ACCESS))
            .context("cannot create the service")?
    } else {
        scm::stop()?;
        scm::wait_for(names::SERVICE, State::Stopped, STOP_LIMIT)?;
        let s = scm::open(names::SERVICE, ServiceAccess::ALL_ACCESS).context("cannot open the service")?;
        s.change_config(&info).context("cannot change the service")?;
        s
    };
    let r = set_up(&service, &account, user.as_deref(), &old);
    if r.is_err() && is_new {
        let _ = service.delete();
    }
    r?;
    if let Some(u) = &user {
        write_atomic(&Paths::service().installed_by(), u.as_bytes(), 0o600).context("cannot save who installed this")?;
    }
    if boost != Choice::Keep {
        let was = crate::boost::wanted(&Paths::service());
        crate::boost::set_wanted(&Paths::service(), crate::boost::Setting { on: boost == Choice::On, ..was }).context("cannot save the choice about boost routing")?;
    }
    if updates != Choice::Keep {
        crate::update::set_automatic(&Paths::service(), updates == Choice::On).context("cannot save the choice about updates")?;
    }
    // Hosting games does not need it, so it must not stand in the way.
    if let Err(e) = install_boost(&exe, user.as_deref()) {
        println!("Boost routing is not available: {e:#}");
    }
    scm::start()?;
    scm::wait_for(names::SERVICE, State::Running, STOP_LIMIT)?;
    // It counts as running before the agent has read its settings.
    std::thread::sleep(Duration::from_secs(2));
    let log = embed::log_file_in(&Paths::service());
    if scm::state() != State::Running {
        bail!("the service was installed, but it stops again. {} says why", log.display());
    }
    println!("Overlobby is running, and starts with Windows from now on. Its log is {}.", log.display());
    Ok(())
}

/// Who installed it before. Only an administrator can have written it.
fn installed_by(paths: &Paths) -> Option<String> {
    check_folder(&paths.state.with_file_name("")).ok()?;
    let sid = std::fs::read_to_string(paths.installed_by()).ok()?;
    security::is_sid(sid.trim()).then(|| sid.trim().to_owned())
}

/// The service of boost routing, if this copy came with its driver.
fn install_boost(exe: &Path, user: Option<&str>) -> anyhow::Result<()> {
    if !exe.with_file_name("wintun.dll").is_file() {
        bail!("wintun.dll is not next to {}", exe.display());
    }
    let info = ServiceInfo {
        name: names::BOOST_SERVICE.into(),
        display_name: names::BOOST_DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.into(),
        launch_arguments: vec!["service".into(), "run-boost".into()],
        dependencies: vec![],
        // The system's account.
        account_name: None,
        account_password: None,
    };
    let service = if scm::is_installed(names::BOOST_SERVICE) {
        scm::stop_service(names::BOOST_SERVICE)?;
        scm::wait_for(names::BOOST_SERVICE, State::Stopped, STOP_LIMIT)?;
        let s = scm::open(names::BOOST_SERVICE, ServiceAccess::ALL_ACCESS).context("cannot open the service")?;
        s.change_config(&info).context("cannot change the service")?;
        s
    } else {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
            .and_then(|m| m.create_service(&info, ServiceAccess::ALL_ACCESS))
            .context("cannot create the service")?
    };
    configure(&service, names::BOOST_DESCRIPTION, user)?;
    scm::start_service(names::BOOST_SERVICE)
}

/// Removes it with its driver; fine if it is not there.
fn uninstall_boost() -> anyhow::Result<()> {
    if !scm::is_installed(names::BOOST_SERVICE) {
        return Ok(());
    }
    scm::stop_service(names::BOOST_SERVICE)?;
    let stopped = scm::wait_for(names::BOOST_SERVICE, State::Stopped, STOP_LIMIT);
    scm::open(names::BOOST_SERVICE, ServiceAccess::DELETE)
        .and_then(|s| s.delete())
        .context("cannot remove the service")?;
    stopped?;
    crate::platform::boost::remove_driver().context("cannot remove the network driver")
}

/// What both services have in common. `user` may start and stop it.
fn configure(service: &Service, description: &str, user: Option<&str>) -> anyhow::Result<()> {
    service
        .set_description(description)
        .context("cannot describe the service")?;
    let restart = |s| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(s),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            // The last one repeats.
            actions: Some(vec![restart(5), restart(15), restart(60)]),
        })
        .and_then(|()| service.set_failure_actions_on_non_crash_failures(true))
        .context("cannot have Windows restart the service after a failure")?;
    let access = Private::from_sddl(&service_sddl(user)).context("cannot describe who may use the service")?;
    // SAFETY: a live service handle and a valid descriptor.
    if unsafe { SetServiceObjectSecurity(service.raw_handle(), DACL_SECURITY_INFORMATION, access.descriptor()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("cannot set who may use the service");
    }
    Ok(())
}

fn set_up(service: &Service, account: &str, user: Option<&str>, old: &Paths) -> anyhow::Result<()> {
    configure(service, names::SERVICE_DESCRIPTION, user)?;
    let account = security::account_sid(account).context("cannot find the service's account")?;
    let new = Paths::service();
    for (dir, sddl) in folders(&new, &account, user) {
        make_folder(&dir, &sddl)?;
    }
    if bring_over(old, &new)? {
        println!("This computer stays paired: its key and settings were copied from {}.", old.state.with_file_name("").display());
    }
    Ok(())
}

/// Windows' defaults, plus start and stop (RP, WP) for the installing user.
/// Nobody else may change what the service runs.
fn service_sddl(user: Option<&str>) -> String {
    let mut s = String::from("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)");
    if let Some(u) = user {
        s.push_str(&format!("(A;;CCLCSWRPWPLOCRRC;;;{u})"));
    }
    s
}

const READ: &str = "0x1200a9";
const CHANGE: &str = "0x1301bf";

/// The folders to make, outermost first, and who may use them.
fn folders(p: &Paths, account: &str, user: Option<&str>) -> Vec<(PathBuf, String)> {
    let admins = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    let user = |flags: &str| user.map(|u| format!("(A;{flags};{READ};;;{u})")).unwrap_or_default();
    let private = format!("{admins}(A;OICI;{CHANGE};;;{account})");
    let logs = p.logs();
    vec![
        // The user's entry covers the files directly in it, not the folders.
        (
            p.state.with_file_name(""),
            format!("{admins}(A;OICI;{READ};;;{account}){}", user("OINP")),
        ),
        (p.state.clone(), private.clone()),
        (p.runtime.clone(), private.clone()),
        (logs, format!("{private}{}", user("OICI"))),
        (p.boost(), format!("{admins}(A;OICI;{READ};;;{account}){}", user("OICI"))),
        // What is in there gets installed.
        (p.update(), format!("{admins}(A;OICI;{READ};;;{account}){}", user("OICI"))),
    ]
}

/// Creates a folder, or takes over one that an administrator made. Any user
/// may create folders in ProgramData, so one that was there first may hold
/// settings planted by somebody else.
fn make_folder(dir: &Path, sddl: &str) -> anyhow::Result<()> {
    let access = Private::from_sddl(sddl)?;
    security::create_dir(dir, &access).with_context(|| format!("cannot create {}", dir.display()))?;
    check_folder(dir)?;
    access
        .apply_to(dir)
        .with_context(|| format!("cannot set who may open {}", dir.display()))
}

/// Refuses a folder that is a link or belongs to an ordinary user.
fn check_folder(dir: &Path) -> anyhow::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    let meta = std::fs::symlink_metadata(dir).with_context(|| format!("cannot look at {}", dir.display()))?;
    let trusted = meta.file_attributes() & REPARSE_POINT == 0
        && security::owner(dir).is_ok_and(|o| o == SYSTEM || o == ADMINISTRATORS);
    if !trusted {
        bail!("{} was not made by an administrator. Delete it, then try again", dir.display());
    }
    Ok(())
}

/// More than any of the agent's own files.
const MAX_BROUGHT: u64 = 1 << 20;

/// Copies the key, pairing and settings of an agent that ran as the user,
/// unless the service already has a key. Returns whether it did.
fn bring_over(old: &Paths, new: &Paths) -> anyhow::Result<bool> {
    if new.identity().exists() || !old.identity().exists() {
        return Ok(false);
    }
    // Read once, checked, then written: the user can change these files at
    // any time, and this runs with more rights than they have.
    let mut files = Vec::new();
    // The key last: it marks the copy as complete.
    for (from, to) in [
        (old.config.clone(), new.config.clone()),
        (old.claim(), new.claim()),
        (old.pops(), new.pops()),
        (old.tunnels(), new.tunnels()),
        (old.identity(), new.identity()),
    ] {
        match std::fs::symlink_metadata(&from) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            r => r.with_context(|| format!("cannot read {}", from.display()))?,
        };
        let bytes = crate::update::read_bounded(&from, MAX_BROUGHT)
            .map(zeroize::Zeroizing::new)
            .with_context(|| format!("cannot read {}: it is too large, or not a plain file", from.display()))?;
        if from == old.config {
            // Refuses settings the service would not start with.
            Config::parse(std::str::from_utf8(&bytes).with_context(|| format!("{} is not text", from.display()))?, &from)?;
        }
        files.push((to, bytes));
    }
    for (to, bytes) in files {
        write_atomic(&to, &bytes, 0o600).with_context(|| format!("cannot write {}", to.display()))?;
    }
    Ok(true)
}

fn uninstall(purge: bool) -> anyhow::Result<()> {
    need_admin()?;
    if let Err(e) = uninstall_boost() {
        println!("Boost routing is not removed completely: {e:#}");
    }
    if scm::installed() {
        scm::stop()?;
        scm::wait_for(names::SERVICE, State::Stopped, STOP_LIMIT)?;
        scm::open(names::SERVICE, ServiceAccess::DELETE)
            .and_then(|s| s.delete())
            .context("cannot remove the service")?;
        println!("The Overlobby service is removed.");
    } else {
        println!("The Overlobby service is not installed.");
    }
    let dir = Paths::service().state.with_file_name("");
    if purge && dir.exists() {
        check_folder(&dir)?;
        std::fs::remove_dir_all(&dir).with_context(|| format!("cannot delete {}", dir.display()))?;
        println!("{} is deleted.", dir.display());
    } else if dir.exists() {
        println!("The settings and this computer's key stay in {}. To delete them, add --purge.", dir.display());
    }
    Ok(())
}

// ---------------------------------------------------------------- running

/// The installing user's SID, from the command line Windows starts us with.
static USER: OnceLock<Option<String>> = OnceLock::new();

define_windows_service!(ffi_main, service_main);

fn host(user: Option<String>) -> anyhow::Result<()> {
    if user.as_deref().is_some_and(|u| !security::is_sid(u)) {
        bail!("--user is not a SID");
    }
    let _ = USER.set(user);
    service_dispatcher::start(names::SERVICE, ffi_main)
        .context("only Windows can start this. Use `overlobby service start`, or `overlobby run` to run in this window")
}

fn service_main(_: Vec<OsString>) {
    if let Err(e) = serve() {
        tracing::error!("the service failed: {e:#}");
    }
}

fn status(state: ServiceState, failed: bool) -> ServiceStatus {
    let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        // Anything but 0 makes Windows restart the service.
        exit_code: if failed { ServiceExitCode::ServiceSpecific(1) } else { ServiceExitCode::Win32(0) },
        checkpoint: 0,
        wait_hint: if pending { Duration::from_secs(10) } else { Duration::ZERO },
        process_id: None,
    }
}

fn serve() -> anyhow::Result<()> {
    let (tx, stop) = mpsc::channel();
    let handle = service_control_handler::register(names::SERVICE, move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::StartPending, false))?;
    let paths = Paths::service();
    // Without a log there is nowhere to say so, but players can still join.
    let _ = embed::log_to(&paths);
    std::panic::set_hook(Box::new(|p| tracing::error!("{p}")));

    let failed = match embed::Agent::start_in(paths, USER.get().cloned().flatten()) {
        Ok(agent) => {
            handle.set_service_status(status(ServiceState::Running, false))?;
            loop {
                match stop.recv_timeout(Duration::from_secs(1)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        // It logged why.
                        if agent.ended().is_some() {
                            break true;
                        }
                    }
                    _ => {
                        handle.set_service_status(status(ServiceState::StopPending, false))?;
                        agent.stop();
                        break false;
                    }
                }
            }
        }
        Err(e) => {
            tracing::error!("cannot start: {e:#}");
            true
        }
    };
    handle.set_service_status(status(ServiceState::Stopped, failed))?;
    Ok(())
}

define_windows_service!(ffi_boost, boost_main);

fn boost_main(_: Vec<OsString>) {
    if let Err(e) = serve_boost() {
        tracing::error!("boost routing failed: {e:#}");
    }
}

fn serve_boost() -> anyhow::Result<()> {
    let (tx, stopped) = tokio::sync::oneshot::channel::<()>();
    let tx = std::sync::Mutex::new(Some(tx));
    let handle = service_control_handler::register(names::BOOST_SERVICE, move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // Dropping the sender is the signal.
            drop(tx.lock().unwrap_or_else(|p| p.into_inner()).take());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::Running, false))?;
    let paths = Paths::service();
    let _ = embed::log_into(&paths, paths.boost().join("boost.log"));
    std::panic::set_hook(Box::new(|p| tracing::error!("{p}")));
    crate::update::os::start(paths.clone());
    let stopping = async {
        let _ = stopped.await;
        let _ = handle.set_service_status(status(ServiceState::StopPending, false));
    };
    let r = run_boost(paths, stopping);
    if let Err(e) = &r {
        tracing::error!("boost routing cannot run: {e:#}");
    }
    handle.set_service_status(status(ServiceState::Stopped, r.is_err()))?;
    Ok(())
}

fn run_boost(paths: Paths, stop: impl std::future::Future<Output = ()>) -> anyhow::Result<()> {
    let cfg = Config::load(&paths.config)?;
    let o = crate::boost::Options {
        trusted: crate::poplist::trusted_keys(&cfg.poplist.trusted_keys)?,
        list_file: cfg.poplist.file.clone(),
        adapter: names::BOOST_ADAPTER.into(),
        tcp_memory: cfg.relay.tcp_buffer_mib << 20,
        plain_port: None,
        paths,
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(crate::boost::run(o, stop))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn access_lists_are_valid() {
        for user in [None, Some(ME)] {
            Private::from_sddl(&service_sddl(user)).unwrap();
            let f = folders(&Paths::service(), "S-1-5-80-1-2-3-4-5", user);
            for (dir, sddl) in &f {
                Private::from_sddl(sddl).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
            }
            // The key's folder is closed to the user.
            assert!(!f[1].1.contains(ME), "{}", f[1].1);
            // Nobody but the system writes where boost routing writes.
            assert!(!f[4].1.contains(CHANGE), "{}", f[4].1);
            assert!(!f[5].1.contains(CHANGE), "{}", f[5].1);
        }
    }

    #[test]
    fn only_programs_in_program_files_are_installed() {
        let pf = std::env::var("ProgramFiles").unwrap();
        assert!(in_program_files(Path::new(&format!(r"{}\overlobby\overlobby.exe", pf.to_uppercase()))));
        assert!(!in_program_files(Path::new(&format!(r"{pf}-not\overlobby.exe"))));
        assert!(!in_program_files(Path::new(r"C:\Users\x\Downloads\overlobby.exe")));
    }

    #[test]
    fn a_folder_made_by_a_user_is_refused() {
        if security::is_elevated() {
            return; // Administrators' own folders count as made by an administrator.
        }
        let d = std::env::temp_dir().join(format!("overlobby-planted-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(check_folder(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_pairing_is_copied_once() {
        let d = std::env::temp_dir().join(format!("overlobby-bring-{}", std::process::id()));
        let at = |n: &str| Paths::with(Some(&d.join(n).join("agent.toml")), Some(&d.join(n).join("state")), Some(&d.join(n).join("run")));
        let (old, new) = (at("old"), at("new"));
        for p in [&old, &new] {
            std::fs::create_dir_all(&p.state).unwrap();
        }
        assert!(!bring_over(&old, &new).unwrap(), "nothing to copy");
        std::fs::write(old.identity(), "key").unwrap();
        std::fs::write(old.claim(), "claim").unwrap();
        assert!(bring_over(&old, &new).unwrap());
        assert_eq!(std::fs::read_to_string(new.identity()).unwrap(), "key");
        assert_eq!(std::fs::read_to_string(new.claim()).unwrap(), "claim");
        std::fs::write(old.identity(), "other").unwrap();
        assert!(!bring_over(&old, &new).unwrap(), "the service keeps its own key");
        assert_eq!(std::fs::read_to_string(new.identity()).unwrap(), "key");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
