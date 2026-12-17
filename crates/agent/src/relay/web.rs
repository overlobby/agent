//! The web page of a game: a browser's HTTPS ends at a PoP, which passes the
//! HTTP on to us in an encrypted stream ([`overlobby_proto::stream`]) inside an
//! ordinary player connection. It ends here, and the website on this computer
//! gets the HTTP.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use overlobby_proto::keys::{PublicKey, StaticSecret};
use overlobby_proto::rand::OsRandom;
use overlobby_proto::stream::{self, Opener, Sealer, INIT_LEN, REPLY_LEN};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

/// Our key, and those of the PoPs, which alone may open a stream.
pub struct Keys {
    secret: StaticSecret,
    pops: RwLock<HashSet<PublicKey>>,
}

impl Keys {
    pub fn new(secret: StaticSecret) -> Self {
        Self { secret, pops: RwLock::default() }
    }

    pub fn set_pops(&self, pops: HashSet<PublicKey>) {
        *self.pops.write().unwrap_or_else(|e| e.into_inner()) = pops;
    }

    fn accept(&self, init: &[u8; INIT_LEN], tunnel: u64) -> Option<([u8; REPLY_LEN], Sealer, Opener)> {
        let pops = self.pops.read().unwrap_or_else(|e| e.into_inner());
        stream::accept(&self.secret, init, tunnel, |k| pops.contains(k), &mut OsRandom).ok()
    }
}

/// The connection's ends in the TCP stack.
pub struct Pipes {
    pub to_local: mpsc::Receiver<Vec<u8>>,
    /// Set while `to_local` is full.
    pub full: Arc<AtomicBool>,
    pub to_player: mpsc::Sender<Vec<u8>>,
    pub notify: Arc<Notify>,
}

/// Starts the writer and the reader of a connection to the website.
pub fn spawn(
    keys: Arc<Keys>,
    tunnel: u64,
    mut rd: OwnedReadHalf,
    mut wr: OwnedWriteHalf,
    pipes: Pipes,
    read_size: Arc<AtomicUsize>,
) -> Vec<JoinHandle<()>> {
    let Pipes { mut to_local, full, to_player, notify } = pipes;
    let (ready, sealer) = oneshot::channel::<([u8; REPLY_LEN], Sealer)>();
    let woken = notify.clone();
    let writer = tokio::spawn(async move {
        let mut ready = Some(ready);
        let mut opener: Option<Opener> = None;
        let mut init = Vec::with_capacity(INIT_LEN);
        while let Some(chunk) = to_local.recv().await {
            if full.swap(false, Ordering::Relaxed) {
                woken.notify_one();
            }
            let mut chunk = &chunk[..];
            let opener = match &mut opener {
                Some(o) => o,
                None => {
                    let (now, rest) = chunk.split_at(chunk.len().min(INIT_LEN - init.len()));
                    init.extend_from_slice(now);
                    let Some(init) = init.first_chunk::<INIT_LEN>() else { continue };
                    let Some((reply, sealer, o)) = keys.accept(init, tunnel) else {
                        tracing::debug!(tunnel, "refused a web page's stream");
                        return;
                    };
                    if ready.take().is_none_or(|r| r.send((reply, sealer)).is_err()) {
                        return;
                    }
                    chunk = rest;
                    opener.insert(o)
                }
            };
            let mut plain = Vec::new();
            if opener.open(chunk, &mut plain).is_err() || wr.write_all(&plain).await.is_err() {
                return;
            }
            if opener.ended() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    let reader = tokio::spawn(async move {
        // Without a sealer the stream was refused, and the connection ends.
        if let Ok((reply, mut sealer)) = sealer.await {
            let mut sent = to_player.send(reply.into()).await.is_ok();
            notify.notify_one();
            let mut buf = Vec::new();
            while sent {
                buf.clear();
                buf.reserve(read_size.load(Ordering::Relaxed));
                let mut out = Vec::new();
                let more = matches!(rd.read_buf(&mut buf).await, Ok(1..));
                let sealed = if more { sealer.seal(&buf, &mut out) } else { sealer.finish(&mut out) };
                sent = sealed.is_ok() && to_player.send(out).await.is_ok() && more;
                notify.notify_one();
            }
        }
        drop(to_player);
        notify.notify_one();
    });
    vec![writer, reader]
}

#[cfg(test)]
mod tests {
    use super::*;
    use overlobby_proto::stream::Opening;
    use tokio::net::{TcpListener, TcpStream};

    const TUNNEL: u64 = 7;

    struct Pop {
        to_agent: Option<mpsc::Sender<Vec<u8>>>,
        from_agent: mpsc::Receiver<Vec<u8>>,
        site: TcpStream,
    }

    /// A connection of `pop` to a website, where only `known` is a PoP.
    async fn connect(agent: &StaticSecret, known: &StaticSecret) -> Pop {
        let keys = Keys::new(agent.clone());
        keys.set_pops(HashSet::from([known.public_key()]));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (local, site) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (rd, wr) = local.unwrap().into_split();
        let (to_agent, to_local) = mpsc::channel(64);
        let (to_player, from_agent) = mpsc::channel(64);
        let pipes = Pipes { to_local, full: Arc::default(), to_player, notify: Arc::default() };
        spawn(Arc::new(keys), TUNNEL, rd, wr, pipes, Arc::new(AtomicUsize::new(4096)));
        Pop { to_agent: Some(to_agent), from_agent, site: site.unwrap().0 }
    }

    fn secrets() -> (StaticSecret, StaticSecret) {
        (StaticSecret::from_bytes([1; 32]), StaticSecret::from_bytes([2; 32]))
    }

    #[tokio::test]
    async fn a_pop_talks_to_the_website() {
        let (agent, pop) = secrets();
        let mut c = connect(&agent, &pop).await;
        let (opening, init) = Opening::start(&pop, &agent.public_key(), TUNNEL, &mut OsRandom).unwrap();
        let tx = c.to_agent.as_ref().unwrap();
        tx.send(init[..50].to_vec()).await.unwrap();
        tx.send(init[50..].to_vec()).await.unwrap();
        let reply = c.from_agent.recv().await.unwrap();
        let (mut sealer, mut opener) = opening.finish(reply[..].try_into().unwrap()).unwrap();

        let mut sealed = Vec::new();
        sealer.seal(b"GET / HTTP/1.1\r\n\r\n", &mut sealed).unwrap();
        for c in sealed.chunks(7) {
            tx.send(c.to_vec()).await.unwrap();
        }
        let mut got = [0; 18];
        c.site.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"GET / HTTP/1.1\r\n\r\n");

        let page = vec![7u8; 100_000];
        c.site.write_all(&page).await.unwrap();
        c.site.shutdown().await.unwrap();
        let mut plain = Vec::new();
        while let Some(chunk) = c.from_agent.recv().await {
            opener.open(&chunk, &mut plain).unwrap();
        }
        assert!(plain == page && opener.ended());

        // The browser's end is passed on as well.
        let mut end = Vec::new();
        sealer.finish(&mut end).unwrap();
        tx.send(end).await.unwrap();
        assert_eq!(c.site.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn nobody_else_does() {
        let (agent, pop) = secrets();
        let stranger = StaticSecret::from_bytes([3; 32]);
        for (from, tunnel) in [(&stranger, TUNNEL), (&pop, TUNNEL + 1)] {
            let mut c = connect(&agent, &pop).await;
            let (_, init) = Opening::start(from, &agent.public_key(), tunnel, &mut OsRandom).unwrap();
            c.to_agent.as_ref().unwrap().send(init.to_vec()).await.unwrap();
            assert_eq!(c.from_agent.recv().await, None, "closed without an answer");
            assert_eq!(c.site.read(&mut [0; 8]).await.unwrap(), 0, "and the website got nothing");
        }
        // Plain HTTP is not a stream either.
        let mut c = connect(&agent, &pop).await;
        c.to_agent.as_ref().unwrap().send(vec![b'G'; 200]).await.unwrap();
        assert_eq!(c.from_agent.recv().await, None);
    }
}
