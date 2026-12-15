//! Ports that many games share: Minecraft Java's 25565. Only
//! the hostname in the player's first packet says which game it is, so these
//! connections are accepted here first, on loopback, and go on once it came.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use overlobby_profiles::minecraft::{parse_handshake, Parsed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::relay::proxy;
use crate::boost::lookup::{Lookup, Way};

/// The player's first packet comes at once, or the game speaks another way.
const HELLO_LIMIT: Duration = Duration::from_secs(2);
const ASK_LIMIT: Duration = Duration::from_millis(1500);
const CONNECT_LIMIT: Duration = Duration::from_secs(5);
/// More than any handshake.
const HELLO_MAX: usize = 4096;

/// Serves until aborted.
pub async fn serve(listener: TcpListener, lookup: Arc<Lookup>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let lookup = lookup.clone();
                tokio::spawn(async move {
                    if let Err(e) = relay(s, &lookup).await {
                        tracing::debug!("a connection to a shared port ended: {e}");
                    }
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn relay(mut game: TcpStream, lookup: &Arc<Lookup>) -> std::io::Result<()> {
    let _ = game.set_nodelay(true);
    let mut head = [0u8; proxy::V4_LEN];
    tokio::time::timeout(HELLO_LIMIT, game.read_exact(&mut head)).await??;
    // Anyone on this computer can connect here, so only to our addresses.
    let to = proxy::destination(&head)
        .filter(|to| lookup.net().owner(*to.ip()).is_some())
        .ok_or(std::io::ErrorKind::InvalidData)?;

    let mut hello = Vec::new();
    let label = tokio::time::timeout(HELLO_LIMIT, async {
        loop {
            match parse_handshake(&hello) {
                Ok(Parsed::Handshake(h)) => return label(&h.normalized_hostname()),
                Ok(Parsed::Incomplete) if hello.len() < HELLO_MAX => {}
                _ => return None,
            }
            if game.read_buf(&mut hello).await.unwrap_or(0) == 0 {
                return None;
            }
        }
    })
    .await
    .ok()
    .flatten();

    let way = match label {
        Some(l) => tokio::time::timeout(ASK_LIMIT, lookup.by_label(*to.ip(), &l)).await.ok().flatten(),
        None => None,
    };
    let mut entered = None;
    let addr = match way {
        Some(Way::To { addr, trip }) => {
            tracing::info!(pop = trip.choice.pop, saved_ms = trip.choice.saved_ms, "a player's connection to {to} enters at {addr}");
            lookup.tell(trip.choice.pop);
            entered = Some(lookup.entered(trip));
            addr
        }
        _ => *to.ip(),
    };
    let mut out = connect(SocketAddrV4::new(addr, to.port()), lookup).await?;
    out.write_all(&hello).await?;
    tokio::io::copy_bidirectional(&mut game, &mut out).await?;
    drop(entered);
    Ok(())
}

async fn connect(to: SocketAddrV4, lookup: &Lookup) -> std::io::Result<TcpStream> {
    let s = TcpSocket::new_v4()?;
    s.bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
    super::bind_outside(&s, lookup.outside.load(Ordering::Relaxed))?;
    let s = tokio::time::timeout(CONNECT_LIMIT, s.connect(to.into())).await??;
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// The first part of a hostname, if it can be one of ours.
fn label(host: &str) -> Option<String> {
    let (l, rest) = host.split_once('.')?;
    let fine = !l.is_empty()
        && l.len() <= 63
        && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && host.parse::<Ipv4Addr>().is_err();
    (fine && !rest.is_empty()).then(|| l.to_string())
}

#[cfg(test)]
mod tests {
    use super::label;

    #[test]
    fn labels() {
        assert_eq!(label("cozy-otter.play.example.gg").as_deref(), Some("cozy-otter"));
        for bad in ["198.51.100.1", "localhost", "", ".x", "a/b.example", "a%2f.example", "x."] {
            assert_eq!(label(bad), None, "{bad}");
        }
    }
}
