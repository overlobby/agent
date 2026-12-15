//! Our Windows services as the service manager sees them: whether they are
//! there, and starting and stopping them. The functions without a name are
//! about the agent's; boost routing's is [`names::BOOST_SERVICE`]. Installing and running it is `crate::service`.

use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use windows_service::service::{Service, ServiceAccess, ServiceExitCode, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE};

use crate::names;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    NotInstalled,
    Stopped,
    /// Starting or stopping.
    Changing,
    Running,
    /// The service manager would not say.
    Unknown,
}

fn code(e: &Error) -> Option<u32> {
    match e {
        Error::Winapi(e) => e.raw_os_error().map(|c| c as u32),
        _ => None,
    }
}

pub fn open(name: &str, access: ServiceAccess) -> Result<Service, Error> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(name, access)
}

/// The state, and the process when it runs.
fn query(name: &str) -> (State, Option<u32>) {
    match open(name, ServiceAccess::QUERY_STATUS).and_then(|s| s.query_status()) {
        Ok(s) => {
            let state = match s.current_state {
                ServiceState::Stopped => State::Stopped,
                ServiceState::Running => State::Running,
                _ => State::Changing,
            };
            (state, s.process_id)
        }
        Err(e) if code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => (State::NotInstalled, None),
        Err(_) => (State::Unknown, None),
    }
}

pub fn state_of(name: &str) -> State {
    query(name).0
}

pub fn state() -> State {
    state_of(names::SERVICE)
}

pub fn is_installed(name: &str) -> bool {
    !matches!(state_of(name), State::NotInstalled)
}

pub fn installed() -> bool {
    is_installed(names::SERVICE)
}

/// The process the service runs in.
pub fn pid() -> Option<u32> {
    query(names::SERVICE).1
}

/// The state, and the process while it runs: a new process is a restart.
pub fn state_and_pid() -> (State, Option<u32>) {
    query(names::SERVICE)
}

/// Whether this user may start and stop it: administrators and the user
/// who installed it. `false` also when it is not installed.
pub fn may_control() -> bool {
    open(names::SERVICE, ServiceAccess::START | ServiceAccess::STOP).is_ok()
}

/// Whether the service stopped because it was told to. Otherwise Windows
/// starts it again after a while.
pub fn ended_well() -> bool {
    open(names::SERVICE, ServiceAccess::QUERY_STATUS)
        .and_then(|s| s.query_status())
        .is_ok_and(|s| s.exit_code == ServiceExitCode::Win32(0))
}

fn explain(e: Error, what: &str) -> anyhow::Error {
    match code(&e) {
        Some(ERROR_ACCESS_DENIED) => anyhow::anyhow!("not allowed to {what}. Only administrators and the user who installed Overlobby can do that"),
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => anyhow::anyhow!("the Overlobby service is not installed"),
        _ => anyhow::Error::new(e).context(format!("cannot {what}")),
    }
}

/// Starts the service; fine if it runs already. Does not wait for it.
pub fn start() -> anyhow::Result<()> {
    start_service(names::SERVICE)
}

pub fn start_service(name: &str) -> anyhow::Result<()> {
    match open(name, ServiceAccess::START).and_then(|s| s.start::<&str>(&[])) {
        Err(e) if code(&e) != Some(ERROR_SERVICE_ALREADY_RUNNING) => Err(explain(e, "start the Overlobby service")),
        _ => Ok(()),
    }
}

/// Stops the service; fine if it is stopped already. Does not wait for it.
pub fn stop() -> anyhow::Result<()> {
    stop_service(names::SERVICE)
}

pub fn stop_service(name: &str) -> anyhow::Result<()> {
    match open(name, ServiceAccess::STOP).and_then(|s| s.stop()) {
        Err(e) if code(&e) != Some(ERROR_SERVICE_NOT_ACTIVE) => Err(explain(e, "stop the Overlobby service")),
        _ => Ok(()),
    }
}

/// Waits until the service is in this state.
pub fn wait_for(name: &str, want: State, limit: Duration) -> anyhow::Result<()> {
    let end = Instant::now() + limit;
    loop {
        let now = state_of(name);
        if now == want {
            return Ok(());
        }
        if Instant::now() >= end {
            bail!("the {name} service did not get to {want:?} in {} s; it is {now:?}", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether the service manager can be asked at all, for error messages.
pub fn check() -> anyhow::Result<()> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map(drop)
        .context("cannot reach the Windows service manager")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asking_needs_no_admin_rights() {
        check().unwrap();
        assert_ne!(state(), State::Unknown);
    }
}
