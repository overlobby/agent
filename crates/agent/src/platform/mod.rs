//! Operating-system specific code: Linux and Windows. Both export the same
//! `Current` platform and the small helpers below.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::{boost, euid, hostname, is_root, listening_ports, memory, os_description, probe_mtu, udp, Current};
#[cfg(windows)]
pub use windows::{boost, hostname, is_root, listening_ports, memory, os_description, probe_mtu, udp, Current};

/// A socket of the standard library or of tokio.
#[cfg(unix)]
pub use std::os::fd::AsRawFd as RawSocket;
#[cfg(windows)]
pub use std::os::windows::io::AsRawSocket as RawSocket;

/// What the relay needs to know about the operating system.
pub trait Platform {
    /// Whether distinct 127.x source addresses work without configuration
    /// (true on Linux and Windows).
    fn per_player_loopback(&self) -> bool;
}

/// A port some program on this computer receives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listening {
    pub tcp: bool,
    pub port: u16,
}
