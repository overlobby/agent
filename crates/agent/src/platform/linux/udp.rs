//! Receive buffer of the link sockets.

use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

/// What a link socket asks for, in `SO_RCVBUF` units (the kernel doubles it
/// to cover its own bookkeeping, and charges a full-size packet about 4.3 KiB
/// of that).
///
/// 512 KiB holds about 240 full packets; the usual system default holds 48,
/// which one burst of a fast upload overflows. It is not larger because game
/// packets wait in the same queue: with the agent's CPU saturated by an
/// upload, 512 KiB added 3 ms to them, 1 MiB 6 ms and 2 MiB 12 ms, and a
/// small machine is several times slower. The memory is only used while
/// packets wait.
pub const LINK_RECV_BUFFER: usize = 512 * 1024;

/// Asks for a receive buffer of `want` bytes and returns what the kernel
/// granted, which `net.core.rmem_max` may cap. Never shrinks the buffer
/// (`net.core.rmem_default` can be larger).
pub fn grow_recv_buffer(sock: &UdpSocket, want: usize) -> io::Result<usize> {
    let now = recv_buffer(sock)?;
    if now >= want {
        return Ok(now);
    }
    let v = libc::c_int::try_from(want).unwrap_or(libc::c_int::MAX);
    // SAFETY: setsockopt with a valid int option.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    recv_buffer(sock)
}

/// The receive buffer in the units `SO_RCVBUF` is set in (half of what the
/// kernel reports).
fn recv_buffer(sock: &UdpSocket) -> io::Result<usize> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: v and len are valid for writes of an int option.
    let r = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(v).unwrap_or(0) / 2)
}

/// The warning for a buffer much smaller (less than half) than wanted.
pub fn small_buffer_warning(granted: usize, want: usize) -> Option<String> {
    (granted < want / 2).then(|| {
        format!(
            "the system limits the agent's receive buffer to {} KiB ({} KiB wanted), so fast uploads to this server may lose packets and slow down. To fix it: sudo sysctl -w net.core.rmem_max={want} (put it in /etc/sysctl.d/ to keep it), then restart the agent",
            granted / 1024,
            want / 1024
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rmem_max() -> usize {
        std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn grows_within_the_system_limit() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let before = recv_buffer(&s).unwrap();
        let got = grow_recv_buffer(&s, LINK_RECV_BUFFER).unwrap();
        assert!(got >= LINK_RECV_BUFFER.min(rmem_max()), "{got}");
        assert!(got >= before);
    }

    #[test]
    fn a_capped_request_is_not_an_error_and_reports_the_grant() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let want = rmem_max() * 4;
        let got = grow_recv_buffer(&s, want).unwrap();
        assert_eq!(got, rmem_max());
        assert!(small_buffer_warning(got, want)
            .unwrap()
            .contains("net.core.rmem_max"));
    }

    #[test]
    fn never_shrinks() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let before = recv_buffer(&s).unwrap();
        assert_eq!(grow_recv_buffer(&s, 4096).unwrap(), before);
    }

    #[test]
    fn warns_only_when_much_smaller() {
        assert!(small_buffer_warning(LINK_RECV_BUFFER, LINK_RECV_BUFFER).is_none());
        assert!(small_buffer_warning(LINK_RECV_BUFFER / 2, LINK_RECV_BUFFER).is_none());
        // The stock Linux limit.
        let w = small_buffer_warning(212_992, LINK_RECV_BUFFER).unwrap();
        assert!(
            w.contains("208 KiB") && w.contains("512 KiB") && w.contains("rmem_max=524288"),
            "{w}"
        );
    }
}
