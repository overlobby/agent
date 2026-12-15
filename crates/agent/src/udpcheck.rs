//! Whether a game server that only uses UDP runs. UDP has no connection to
//! try, and asking each game in its own protocol would need a query per game,
//! so this looks at which ports are open on this computer instead.
//!
//! Players see "offline" from this, so it says so only with proof: no program
//! has the port, and the system refuses a datagram sent to it. The second test
//! is for servers whose port is not in the list, such as one in WSL or behind
//! Docker's own forwarding. Nothing is sent to a server that is in the list.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use overlobby_proto::control::Reachability;

use crate::platform::{listening_ports, Listening};

/// The refusal comes from this computer, so at once.
const REFUSED_WITHIN: Duration = Duration::from_millis(200);

/// Blocking, for up to [`REFUSED_WITHIN`] per closed port.
pub fn check(target: SocketAddrV4) -> Reachability {
    check_all(&[target])[0]
}

/// The same for several servers, reading the list of open ports once.
pub fn check_all(targets: &[SocketAddrV4]) -> Vec<Reachability> {
    let open = listening_ports();
    targets.iter().map(|t| one(*t, open.as_deref())).collect()
}

fn one(target: SocketAddrV4, open: Option<&[Listening]>) -> Reachability {
    let Some(open) = open.filter(|_| on_this_computer(*target.ip())) else { return Reachability::Unknown };
    if open.contains(&Listening { tcp: false, port: target.port() }) {
        Reachability::Reachable
    } else if refused(target) {
        Reachability::Unreachable
    } else {
        Reachability::Unknown
    }
}

fn on_this_computer(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || UdpSocket::bind(SocketAddrV4::new(ip, 0)).is_ok()
}

/// An empty datagram to `target` comes back as "port unreachable".
fn refused(target: SocketAddrV4) -> bool {
    let ask = || {
        let s = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        s.connect(target)?;
        s.set_read_timeout(Some(REFUSED_WITHIN))?;
        s.send(&[])?;
        s.recv(&mut [0; 1])
    };
    // Windows says "connection reset" for it.
    ask().is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> (UdpSocket, SocketAddrV4) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let port = s.local_addr().unwrap().port();
        (s, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    #[test]
    fn a_server_that_starts_and_stops() {
        let (s, at) = server();
        assert_eq!(check(at), Reachability::Reachable);
        assert!(s.recv(&mut [0; 8]).is_err(), "nothing is sent to a running server");
        drop(s);
        assert_eq!(check(at), Reachability::Unreachable);
    }

    #[test]
    fn a_server_missing_from_the_list_is_not_called_off() {
        let (_s, at) = server();
        assert_eq!(one(at, Some(&[])), Reachability::Unknown);
        // TCP on the same port is another program.
        assert_eq!(one(at, Some(&[Listening { tcp: true, port: at.port() }])), Reachability::Unknown);
        assert_eq!(one(at, None), Reachability::Unknown);
    }

    #[test]
    fn another_computer_is_not_known() {
        let at = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 2456);
        assert_eq!(one(at, Some(&[Listening { tcp: false, port: 2456 }])), Reachability::Unknown);
    }
}
