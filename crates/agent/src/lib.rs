//! Overlobby: the host agent. See README.md for usage and how it works.
//! `src/main.rs` is the `overlobby` command; `embed` runs the
//! same agent inside the desktop app (crates/app).

// Unsafe code only where the OS or a buffer's memory needs it: each module
// that has some is allowed it at its declaration below, with the reason.
#![deny(unsafe_code)]
// Nothing from the network, files or the app page may panic the agent.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("Overlobby runs on Linux and Windows; macOS support is planned");

mod api;
mod boost;
mod chosen;
mod claim;
mod cli;
mod config;
mod datapath;
mod doctor;
#[cfg(windows)]
pub mod embed;
mod guard;
mod identity;
mod lastlinks;
mod link;
mod linkmgr;
mod linkstats;
// open.rs: getsockopt(SO_PEERCRED), to see who serves the status socket.
// mod.rs: `expect` when the OS has no random numbers for the token; to go.
#[allow(unsafe_code, clippy::expect_used)]
mod local;
mod measure;
#[cfg(windows)]
mod names;
mod paths;
// System calls: sockets, privileges, memory, named pipes, access lists, Wintun.
#[allow(unsafe_code)]
mod platform;
mod playeraddrs;
mod playerlog;
mod poplist;
mod quality;
mod recentlog;
// buffers.rs and tcp.rs: TCP buffers in memory reserved but not yet used.
#[allow(unsafe_code)]
mod relay;
mod runtime;
mod saver;
// Access list of the Windows services (SetServiceObjectSecurity).
#[cfg(windows)]
#[allow(unsafe_code)]
mod service;
#[cfg(target_os = "linux")]
#[path = "service_linux.rs"]
mod service;
mod status;
mod time;
mod tunnels;
mod udpcheck;
// `current()`: `expect` on the crate's own version, which is always X.Y.Z; to go.
#[allow(clippy::expect_used)]
mod update;

/// The `overlobby` command line. Returns the process exit code.
pub fn cli_main() -> i32 {
    match cli::main() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("overlobby: {e:#}");
            1
        }
    }
}

/// Tells systemd about state changes when started as `Type=notify`.
#[cfg(target_os = "linux")]
pub(crate) fn sd_notify(msg: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Some(p) = path.to_str() else { return };
    let addr = match p.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name.as_bytes()),
        None => SocketAddr::from_pathname(p),
    };
    if let (Ok(addr), Ok(sock)) = (addr, UnixDatagram::unbound()) {
        let _ = sock.send_to_addr(msg.as_bytes(), &addr);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn sd_notify(_msg: &str) {}
