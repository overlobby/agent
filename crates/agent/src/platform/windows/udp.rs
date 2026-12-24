//! Receive buffer of the link sockets.

use std::io;
use std::net::UdpSocket;

use socket2::SockRef;

/// What a link socket asks for, in bytes of packets; the Windows default is
/// 64 KiB. Not larger, because game packets wait in the same queue
/// (platform/linux/udp.rs).
pub const LINK_RECV_BUFFER: usize = 512 * 1024;

/// Asks for a receive buffer of `want` bytes and returns what the system
/// granted. Never shrinks the buffer.
pub fn grow_recv_buffer(sock: &UdpSocket, want: usize) -> io::Result<usize> {
    let sock = SockRef::from(sock);
    if sock.recv_buffer_size()? < want {
        sock.set_recv_buffer_size(want)?;
    }
    sock.recv_buffer_size()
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
