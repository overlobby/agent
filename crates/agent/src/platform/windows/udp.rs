//! Receive buffer of the link sockets.

use std::io;
use std::net::UdpSocket;
use std::os::windows::io::AsRawSocket;

use windows_sys::Win32::Networking::WinSock::{getsockopt, setsockopt, SOL_SOCKET, SO_RCVBUF};

/// What a link socket asks for, in bytes of packets; the Windows default is
/// 64 KiB. Not larger, because game packets wait in the same queue
/// (platform/linux/udp.rs).
pub const LINK_RECV_BUFFER: usize = 512 * 1024;

/// Asks for a receive buffer of `want` bytes and returns what the system
/// granted. Never shrinks the buffer.
pub fn grow_recv_buffer(sock: &UdpSocket, want: usize) -> io::Result<usize> {
    let now = recv_buffer(sock)?;
    if now >= want {
        return Ok(now);
    }
    let v = i32::try_from(want).unwrap_or(i32::MAX);
    // SAFETY: setsockopt with a valid int option on a live socket.
    let r = unsafe {
        setsockopt(
            sock.as_raw_socket() as _,
            SOL_SOCKET,
            SO_RCVBUF,
            (&raw const v).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    recv_buffer(sock)
}

fn recv_buffer(sock: &UdpSocket) -> io::Result<usize> {
    let mut v: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as i32;
    // SAFETY: v and len are valid for writes of an int option.
    let r = unsafe {
        getsockopt(
            sock.as_raw_socket() as _,
            SOL_SOCKET,
            SO_RCVBUF,
            (&raw mut v).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(v).unwrap_or(0))
}

/// The warning for a buffer much smaller (less than half) than wanted.
pub fn small_buffer_warning(granted: usize, want: usize) -> Option<String> {
    (granted < want / 2).then(|| {
        format!(
            "Windows limits the agent's receive buffer to {} KiB ({} KiB wanted), so fast uploads to this server may lose packets and slow down",
            granted / 1024,
            want / 1024
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_never_shrinks() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let got = grow_recv_buffer(&s, LINK_RECV_BUFFER).unwrap();
        assert!(got >= LINK_RECV_BUFFER, "{got}");
        assert_eq!(grow_recv_buffer(&s, 4096).unwrap(), got);
    }
}
