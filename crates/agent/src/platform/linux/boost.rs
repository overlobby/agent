//! Boost routing's adapter on Linux, for development and the tests; the
//! product has it on Windows only. Needs CAP_NET_ADMIN.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::{netlink, tun};

pub struct Adapter {
    fd: Arc<OwnedFd>,
    index: u32,
    nl: netlink::Netlink,
    reader: tokio::task::JoinHandle<()>,
}

impl Adapter {
    /// Creates the adapter; packets sent into it arrive on `to`.
    pub fn open(name: &str, addr: Ipv4Addr, mtu: u16, to: mpsc::Sender<Vec<u8>>) -> io::Result<Self> {
        let fd = Arc::new(tun::open(name)?);
        tun::set_mtu_up(name, mtu)?;
        let index = netlink::if_index(name).ok_or_else(io::Error::last_os_error)?;
        let mut nl = netlink::Netlink::open()?;
        nl.add_addr(index, addr, 32)?;
        // SAFETY: the descriptor stays open and the same while `read` holds it.
        let read = unsafe { AsyncFd::register(fd.clone()) }?;
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; usize::from(mtu)];
            loop {
                let Ok(mut ready) = read.readable().await else { return };
                match ready.try_io(|fd| tun::read(fd.get_ref(), &mut buf)) {
                    Ok(Ok(n)) => {
                        if to.send(buf[..n].to_vec()).await.is_err() {
                            return;
                        }
                    }
                    Ok(Err(_)) => return,
                    Err(_) => {}
                }
            }
        });
        Ok(Self { fd, index, nl, reader })
    }

    pub fn send(&self, pkt: &[u8]) {
        // A full queue drops the packet, as a network would.
        let _ = tun::write(&self.fd, pkt);
    }

    pub fn add_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        self.nl.host_route(self.index, to, true)
    }

    pub fn remove_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        self.nl.host_route(self.index, to, false)
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // The interface and its routes go with the last descriptor.
        self.reader.abort();
    }
}

/// The interface that traffic to `to` leaves by, and from which address.
pub fn route(to: Ipv4Addr) -> Option<(u32, Ipv4Addr)> {
    let (source, index) = netlink::Netlink::open().ok()?.route_get(to).ok()?;
    Some((index?, source?))
}

/// Makes a socket send by this interface whatever the routes say; 0 goes back
/// to the routes.
pub fn bind_interface<S: AsRawFd>(s: &S, index: u32) -> io::Result<()> {
    let v = index as libc::c_int;
    // SAFETY: setsockopt with a valid int option on a live socket.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            (&raw const v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
