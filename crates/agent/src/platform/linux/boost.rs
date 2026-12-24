//! Boost routing's adapter on Linux, for development and the tests; the
//! product has it on Windows only. Needs CAP_NET_ADMIN and iproute2.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Command;
use std::sync::Arc;

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::tun;

pub struct Adapter {
    fd: Arc<OwnedFd>,
    name: String,
    reader: tokio::task::JoinHandle<()>,
}

impl Adapter {
    /// Creates the adapter; packets sent into it arrive on `to`.
    pub fn open(name: &str, addr: Ipv4Addr, mtu: u16, to: mpsc::Sender<Vec<u8>>) -> io::Result<Self> {
        let fd = Arc::new(tun::open(name)?);
        ip(&format!("address add {addr}/32 dev {name}"))?;
        ip(&format!("link set {name} mtu {mtu} up"))?;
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
        Ok(Self { fd, name: name.into(), reader })
    }

    pub fn send(&self, pkt: &[u8]) {
        // A full queue drops the packet, as a network would.
        let _ = tun::write(&self.fd, pkt);
    }

    pub fn add_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        ip(&format!("route add {to}/32 dev {}", self.name)).map(drop)
    }

    pub fn remove_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        ip(&format!("route del {to}/32 dev {}", self.name)).map(drop)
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
    let answer = ip(&format!("route get {to}")).ok()?;
    let after = |key| answer.split_whitespace().skip_while(|w| *w != key).nth(1);
    let name = std::ffi::CString::new(after("dev")?).ok()?;
    // SAFETY: a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    Some((Some(index).filter(|i| *i != 0)?, after("src")?.parse().ok()?))
}

/// Runs `ip` with these arguments and returns what it prints.
fn ip(args: &str) -> io::Result<String> {
    let out = Command::new("ip").args(args.split(' ')).output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("ip {args}: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
