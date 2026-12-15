//! Asks a local server whether it is a Minecraft Bedrock one: a Bedrock
//! server answers `GET /v1/join`, over HTTP or HTTPS. Blocking; run it on a
//! blocking thread.

use std::io::{Read, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::{Server, Verdict};
use crate::relay::proxy;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// A Bedrock server answers at once. Most others say nothing at all, and the
/// first player waits this long for that.
const ANSWER_TIMEOUT: Duration = Duration::from_millis(1_000);
const REQUEST: &[u8] = b"GET /v1/join HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
/// Enough of an answer for its headers.
const MAX_ANSWER: usize = 8 * 1024;

pub fn ask(server: &Server) -> Verdict {
    let plain = match connect(server) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => return Verdict::Busy,
        Err(_) => return Verdict::Down,
    };
    let (tx, rx) = mpsc::channel();
    let (copy, server) = (tx.clone(), *server);
    std::thread::spawn(move || {
        let _ = copy.send(http(plain));
    });
    std::thread::spawn(move || {
        let _ = tx.send(connect(&server).ok().and_then(https));
    });
    // Either answer settles it: a port speaks HTTP or HTTPS, or neither.
    let end = Instant::now() + ANSWER_TIMEOUT + Duration::from_millis(200);
    while let Ok(answer) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        match answer {
            Some(true) => return Verdict::Bedrock,
            Some(false) => return Verdict::Other,
            None => {}
        }
    }
    Verdict::Other
}

fn connect(server: &Server) -> std::io::Result<TcpStream> {
    let addr = server.addr;
    let to = if addr.ip().is_unspecified() { SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, addr.port()) } else { addr };
    let mut s = TcpStream::connect_timeout(&to.into(), CONNECT_TIMEOUT)?;
    s.write_all(proxy::own_connection(server.proxy))?;
    Ok(s)
}

/// Reads with one deadline for the whole answer, however slowly it comes.
struct Timed {
    s: TcpStream,
    end: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.s.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

fn timed(s: TcpStream) -> Timed {
    let _ = s.set_write_timeout(Some(ANSWER_TIMEOUT));
    Timed { s, end: Instant::now() + ANSWER_TIMEOUT }
}

fn http(s: TcpStream) -> Option<bool> {
    exchange(timed(s))
}

fn https(s: TcpStream) -> Option<bool> {
    // As in `api.rs`; and nothing secret travels here.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").ok()?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    exchange(rustls::StreamOwned::new(conn, timed(s)))
}

/// Sends the request. `None`: no HTTP answer.
fn exchange(mut s: impl Read + Write) -> Option<bool> {
    s.write_all(REQUEST).ok()?;
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let end = got.windows(4).any(|w| w == b"\r\n\r\n");
        if end || got.len() >= MAX_ANSWER || !could_be_http(&got) {
            return is_bedrock(&got);
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return is_bedrock(&got),
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

fn could_be_http(got: &[u8]) -> bool {
    let n = got.len().min(7);
    got[..n] == b"HTTP/1."[..n]
}

/// Whether an answer to `GET /v1/join` is a Bedrock server's: any success,
/// except a web page, which some web servers send for every path. `None`: not
/// an HTTP answer.
fn is_bedrock(answer: &[u8]) -> Option<bool> {
    if !answer.starts_with(b"HTTP/1.") {
        return None;
    }
    let text = String::from_utf8_lossy(answer).to_ascii_lowercase();
    let mut lines = text.split("\r\n");
    let success = lines.next()?.split(' ').nth(1).is_some_and(|s| s.len() == 3 && s.starts_with('2'));
    let page = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .any(|(n, v)| n.trim() == "content-type" && v.trim().starts_with("text/html"));
    Some(success && !page)
}

/// The certificate doesn't matter: nothing secret is sent, and the server is
/// the host's own.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyProtocol;
    use std::net::TcpListener;

    fn server(l: &TcpListener, proxy: ProxyProtocol) -> Server {
        let std::net::SocketAddr::V4(addr) = l.local_addr().unwrap() else { unreachable!() };
        Server { addr, proxy, tunnel_id: 1 }
    }

    /// Answers every connection with `reply`, once something has arrived.
    fn serve(reply: &'static [u8], proxy: ProxyProtocol) -> Verdict {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = server(&l, proxy);
        std::thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let mut head = vec![0u8; proxy::own_connection(proxy).len()];
                std::thread::spawn(move || {
                    c.read_exact(&mut head).unwrap();
                    assert_eq!(head, proxy::own_connection(proxy));
                    let mut b = [0u8; 4];
                    let _ = c.read_exact(&mut b);
                    // As a Bedrock server does with TLS.
                    let _ = c.write_all(if b[..2] == [0x16, 0x03] { &[0x15, 3, 1, 0, 2, 2, 0x28] } else { reply });
                    std::thread::sleep(Duration::from_secs(3));
                });
            }
        });
        ask(&s)
    }

    #[test]
    fn tells_bedrock_from_the_rest() {
        let off = ProxyProtocol::Off;
        let t = Instant::now();
        assert_eq!(serve(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}", off), Verdict::Bedrock);
        assert_eq!(serve(b"HTTP/1.1 204 No Content\r\n\r\n", ProxyProtocol::V2), Verdict::Bedrock);
        assert_eq!(serve(b"HTTP/1.1 404 Not Found\r\n\r\n", off), Verdict::Other);
        assert_eq!(serve(b"HTTP/1.1 200 OK\r\nContent-type: Text/HTML\r\n\r\n", off), Verdict::Other);
        assert!(t.elapsed() < Duration::from_millis(900), "an HTTP answer ends it at once");
        assert_eq!(serve(b"SSH-2.0-x\r\n", off), Verdict::Other);
        assert_eq!(serve(b"", off), Verdict::Other);
    }

    #[test]
    fn nothing_there() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = server(&l, ProxyProtocol::Off);
        drop(l);
        assert_eq!(ask(&s), Verdict::Down);
    }
}
