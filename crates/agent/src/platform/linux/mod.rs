//! Linux implementation.

pub mod boost;
pub mod memory;
pub mod netlink;
pub mod privileges;
pub mod tun;
pub mod udp;

/// The Linux platform (one implementation per OS).
pub struct Current;

impl super::Platform for Current {
    fn per_player_loopback(&self) -> bool {
        true
    }
}

/// Ports with a listening TCP socket or a UDP socket, from /proc/net.
pub fn listening_ports() -> Option<Vec<super::Listening>> {
    let mut out = Vec::new();
    for (file, tcp) in [
        ("tcp", true),
        ("tcp6", true),
        ("udp", false),
        ("udp6", false),
    ] {
        // The IPv6 files are missing when IPv6 is off.
        let Ok(text) = std::fs::read_to_string(format!("/proc/net/{file}")) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let mut f = line.split_whitespace();
            let (Some(local), Some(state)) = (f.nth(1), f.nth(1)) else {
                continue;
            };
            // 0A listens. A UDP socket is 07 until it is connected to one
            // peer, as the agent's own are, one per player.
            if state != if tcp { "0A" } else { "07" } {
                continue;
            }
            if let Some(port) = local
                .rsplit_once(':')
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
            {
                out.push(super::Listening { tcp, port });
            }
        }
    }
    (!out.is_empty() || std::path::Path::new("/proc/net/tcp").exists()).then_some(out)
}

pub fn is_root() -> bool {
    euid() == 0
}

pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn os_description() -> String {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    format!("linux {}", release.trim())
}

/// Sets "don't fragment" while still letting datagrams larger than the
/// known path MTU out, which MTU probing needs.
pub fn probe_mtu(s: &std::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    let v: libc::c_int = libc::IP_PMTUDISC_PROBE;
    // SAFETY: setsockopt with a valid int option.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as u32,
        );
    }
}
/// Raises this process's limit on open files as far as the system lets us
/// (players take up to two each) and returns it.
pub fn raise_fd_limit() -> u64 {
    /// Two for each of the most flows the agent tracks, and to spare.
    const ENOUGH: libc::rlim_t = 262_144;
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid rlimit pointers.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return u64::MAX;
        }
        let want = l.rlim_max.min(ENOUGH);
        if l.rlim_cur < want {
            let raised = libc::rlimit { rlim_cur: want, ..l };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                l = raised;
            }
        }
    }
    l.rlim_cur
}
