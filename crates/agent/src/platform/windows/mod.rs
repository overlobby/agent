//! Windows implementation. Admin rights are
//! needed only to install the service.

pub mod boost;
pub mod memory;
pub mod pipe;
pub mod security;
pub mod service;
pub mod sessions;
pub mod udp;


pub struct Current;

impl super::Platform for Current {
    /// Windows treats all of 127.0.0.0/8 as loopback and
    /// lets a socket bind any of it (checked by `per_player_loopback_works`).
    fn per_player_loopback(&self) -> bool {
        true
    }
}

/// One of the system's socket tables: the size of a row and where its port
/// is, in 32-bit words (iphlpapi.h). `None` when the system refuses.
fn port_table(tcp: bool, family: u16, row: usize, port_at: usize) -> Option<Vec<u16>> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    let mut buf: Vec<u32> = vec![0; 4096];
    // Sockets come and go between the calls, so the size may be short again.
    for _ in 0..5 {
        let mut size = u32::try_from(buf.len() * 4).ok()?;
        let p = buf.as_mut_ptr().cast();
        // SAFETY: `p` points to `size` writable bytes, aligned for the
        // tables, which hold only 32-bit and byte fields.
        let r = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    p,
                    &mut size,
                    0,
                    family.into(),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            } else {
                GetExtendedUdpTable(p, &mut size, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
            }
        };
        match r {
            NO_ERROR => {
                let (count, rows) = buf.split_first()?;
                let rows = rows.chunks_exact(row).take(*count as usize);
                // Network byte order, in the low 16 bits.
                return Some(
                    rows.filter_map(|r| r.get(port_at))
                        .map(|p| u16::from_be(*p as u16))
                        .collect(),
                );
            }
            ERROR_INSUFFICIENT_BUFFER => buf.resize(size as usize / 4 + 1024, 0),
            _ => return None,
        }
    }
    None
}

/// Ports with a listening TCP socket or a UDP socket.
pub fn listening_ports() -> Option<Vec<super::Listening>> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let mut out = Vec::new();
    // MIB_TCPROW_OWNER_PID: state, local address, local port, ...
    // MIB_TCP6ROW_OWNER_PID: local address (4), scope, local port, ...
    // MIB_UDPROW_OWNER_PID: local address, local port, pid.
    // MIB_UDP6ROW_OWNER_PID: local address (4), scope, local port, pid.
    for (tcp, family, row, port_at) in [
        (true, AF_INET, 6, 2),
        (true, AF_INET6, 14, 5),
        (false, AF_INET, 3, 1),
        (false, AF_INET6, 7, 5),
    ] {
        let ports = port_table(tcp, family, row, port_at);
        // IPv6 may be off.
        let Some(ports) = ports else {
            if family == AF_INET {
                return None;
            }
            continue;
        };
        out.extend(ports.into_iter().map(|port| super::Listening { tcp, port }));
    }
    Some(out)
}

/// Windows has no root user, and the agent never needs admin rights here.
pub fn is_root() -> bool {
    false
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

pub fn os_description() -> String {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
    // SAFETY: all-zero is valid for this plain struct; its size field is set
    // as RtlGetVersion requires.
    let mut v: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    v.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    // SAFETY: `v` is a valid, sized OSVERSIONINFOW.
    if unsafe { RtlGetVersion(&mut v) } == 0 {
        format!(
            "windows {}.{}.{}",
            v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber
        )
    } else {
        "windows".into()
    }
}

/// Sets "don't fragment" while still letting datagrams larger than the
/// known path MTU out, which MTU probing needs.
pub fn probe_mtu(s: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE,
    };
    let v: i32 = IP_PMTUDISC_PROBE;
    // SAFETY: setsockopt with a valid int option on a live socket.
    let r = unsafe {
        setsockopt(
            s.as_raw_socket() as _,
            IPPROTO_IP,
            IP_MTU_DISCOVER,
            (&raw const v).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if r != 0 {
        tracing::debug!(
            "cannot turn on MTU probing: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Opens a web address with the user's default browser.
pub fn open_url(url: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        // ShellExecute would also run programs.
        return false;
    }
    let (verb, url) = (security::wide("open"), security::wide(url));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as isize > 32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::{SocketAddrV4, UdpSocket};

    #[test]
    fn per_player_loopback_works() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        let player = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(127, 64, 1, 7), 0)).unwrap();
        player.send_to(b"hi", to).unwrap();
        let mut b = [0; 8];
        let (n, from) = server.recv_from(&mut b).unwrap();
        assert_eq!((&b[..n], from), (&b"hi"[..], player.local_addr().unwrap()));
        server.send_to(b"yo", from).unwrap();
        assert_eq!(player.recv_from(&mut b).unwrap(), (2, to));
    }

    #[test]
    fn describes_this_system() {
        assert!(
            os_description().starts_with("windows 1"),
            "{}",
            os_description()
        );
        assert!(!hostname().is_empty());
        assert!(!open_url("C:\\Windows\\System32\\calc.exe"));
    }
}
