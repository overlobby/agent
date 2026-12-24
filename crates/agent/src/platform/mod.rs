//! Operating-system specific code: Linux and Windows. Both export the same
//! small helpers.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::{boost, euid, hostname, is_root, listening_ports, memory, os_description, probe_mtu, udp};
#[cfg(windows)]
pub use windows::{boost, hostname, is_root, listening_ports, memory, os_description, probe_mtu, udp};

/// A socket of the standard library or of tokio.
#[cfg(unix)]
pub use std::os::fd::AsRawFd as RawSocket;
#[cfg(windows)]
pub use std::os::windows::io::AsRawSocket as RawSocket;

/// A port some program on this computer receives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listening {
    pub tcp: bool,
    pub port: u16,
}
