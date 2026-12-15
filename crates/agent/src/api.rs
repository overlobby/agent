//! Minimal HTTPS client for what the agent fetches: the claim flow, PoP-list
//! downloads, updates, bug reports, the app's website check and boost
//! routing's lookups. None of it is needed to serve players after claiming.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{TlsConfig, TlsProvider};

/// Largest response body read.
pub const MAX_BODY: u64 = 1 << 20;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after: Option<u64>,
}

#[derive(Debug)]
pub enum HttpError {
    /// Network trouble: DNS, connect, TLS, timeout. Worth retrying.
    Transport(String),
    /// The URL itself is unusable.
    BadUrl(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "network error: {e}"),
            Self::BadUrl(e) => write!(f, "bad URL: {e}"),
        }
    }
}

impl std::error::Error for HttpError {}

pub trait Http {
    /// POSTs a JSON body.
    fn post_json(&self, url: &str, body: &[u8], bearer: Option<&str>) -> Result<Response, HttpError>;
    fn get(&self, url: &str, bearer: Option<&str>) -> Result<Response, HttpError>;
}

/// Checks a base URL: `https://`, or `http://` to a loopback host (local
/// development and tests). Returns it without a trailing slash.
pub fn check_base_url(url: &str) -> Result<String, HttpError> {
    let url = url.trim().trim_end_matches('/');
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"));
    // Everything up to the path is the authority. A user part (`@`), a
    // backslash or a fragment there would make the host something else than
    // it looks.
    let authority = rest.map(|r| r.split(['/', '?']).next().unwrap_or(""));
    if authority.is_some_and(|a| a.contains(['@', '\\', '#'])) {
        return Err(HttpError::BadUrl(format!("{url} is not a valid URL")));
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        let host = authority.unwrap_or("");
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        if !(host == "localhost" || host == "[::1]" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())) {
            return Err(HttpError::BadUrl(format!("{url} must start with https:// (plain http is allowed only to this machine)")));
        }
        r
    } else {
        return Err(HttpError::BadUrl(format!("{url} must start with https://")));
    };
    if rest.is_empty() || url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(HttpError::BadUrl(format!("{url} is not a valid URL")));
    }
    Ok(url.to_string())
}

/// Checks a link the agent shows people or opens: the approval page from the
/// control plane, the website derived from it, `[local_ui] dashboard_url`.
/// `None` means it must not be shown.
///
/// - `https://`, or `http://` to this computer only.
/// - Printable ASCII only (a real link is percent-encoded), so no control,
///   bidi or other invisible characters, and none of `"'<>`\{}|^`.
/// - No user part (`https://ours@evil.example/`), a plain host name, an
///   IPv4 address or `[::1]`, and a numeric port.
/// - With `api` (the control plane's base URL): on the API's own site. The
///   API at a loopback host: any loopback host (development: API on
///   localhost:3000, dashboard on localhost:5173). At an IP address: that
///   address. Otherwise the API's host without its first label, when at
///   least two remain, or else the API's host itself; the link's host must be
///   that or end in `.` and that. `api.overlobby.com` gives `overlobby.com`
///   and its subdomains.
pub fn check_link(url: &str, api: Option<&str>) -> Option<String> {
    if url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic() && !b"\"'<>`\\{}|^".contains(&b)) {
        return None;
    }
    let (https, rest) = match url.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("http://")?),
    };
    let host = link_host(rest)?;
    if !https && !is_loopback_host(&host) {
        return None;
    }
    if let Some(api) = api {
        let api = api.trim();
        let api_host = link_host(api.strip_prefix("https://").or_else(|| api.strip_prefix("http://"))?)?;
        if !same_site(&host, &api_host) {
            return None;
        }
    }
    Some(url.to_string())
}

/// The lowercase host of what follows `scheme://`, without the port; `None`
/// with a user part, a bad port or an odd host.
fn link_host(rest: &str) -> Option<String> {
    let authority = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
    let (host, port) = match authority.strip_prefix("[::1]") {
        Some(after) => ("[::1]", after.strip_prefix(':')),
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority.as_str(), None),
        },
    };
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let plain = host == "[::1]"
        || host.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    plain.then(|| host.to_string())
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "[::1]" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())
}

fn same_site(host: &str, api_host: &str) -> bool {
    if is_loopback_host(api_host) {
        return is_loopback_host(host);
    }
    if api_host.parse::<std::net::Ipv4Addr>().is_ok() {
        return host == api_host;
    }
    let site = match api_host.split_once('.') {
        Some((_, parent)) if parent.contains('.') => parent,
        _ => api_host,
    };
    host == site || host.strip_suffix(site).is_some_and(|sub| sub.ends_with('.'))
}

pub struct UreqHttp {
    agent: ureq::Agent,
}

impl UreqHttp {
    pub fn new(timeout: Duration) -> Self {
        // rustls deprecates its ring provider for lacking post-quantum key
        // exchange. Kept for a build without cmake or
        // nasm; what travels here is a claim code and an already-signed PoP
        // list, nothing that needs long-term confidentiality.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(timeout))
            // Two thirds of this goes to the first address, so a broken
            // IPv6 route costs seconds, not most of the whole request.
            .timeout_connect(Some(timeout.min(CONNECT_TIMEOUT)))
            .http_status_as_error(false)
            // A redirect could carry the poll secret elsewhere.
            .max_redirects(0)
            .user_agent(concat!("overlobby-agent/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Self { agent }
    }

    /// GETs a file of at most `max` bytes into `out`. Returns the HTTP status;
    /// nothing is written unless it is 200.
    pub fn download(&self, url: &str, max: u64, out: &mut dyn std::io::Write) -> Result<u16, HttpError> {
        let mut resp = self.agent.get(url).call().map_err(|e| HttpError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 200 {
            std::io::copy(&mut resp.body_mut().as_reader().take(max), out).map_err(|e| HttpError::Transport(e.to_string()))?;
        }
        Ok(status)
    }

    fn finish(resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Response, HttpError> {
        let mut resp = resp.map_err(|e| HttpError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_BODY)
            .read_to_end(&mut body)
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        Ok(Response {
            status,
            body,
            retry_after,
        })
    }
}

impl Http for UreqHttp {
    fn post_json(&self, url: &str, body: &[u8], bearer: Option<&str>) -> Result<Response, HttpError> {
        let mut req = self.agent.post(url).header("content-type", "application/json").header("accept", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        Self::finish(req.send(body))
    }

    fn get(&self, url: &str, bearer: Option<&str>) -> Result<Response, HttpError> {
        let mut req = self.agent.get(url);
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        Self::finish(req.call())
    }
}

/// The API's error body: `{"error":{"code","message","details"}}`.
pub fn error_code(body: &[u8]) -> Option<(String, serde_json::Value)> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let e = v.get("error")?;
    let code = e.get("code")?.as_str()?.chars().take(64).collect();
    Some((code, e.get("details").cloned().unwrap_or(serde_json::Value::Null)))
}

#[cfg(test)]
pub(crate) mod testserver {
    //! A tiny HTTP/1.1 server for tests: one scripted response per request.
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug)]
    pub struct Seen {
        pub method: String,
        pub path: String,
        pub authorization: Option<String>,
        pub body: Vec<u8>,
    }

    pub struct Server {
        pub url: String,
        pub seen: Arc<Mutex<Vec<Seen>>>,
    }

    /// One scripted reply: (status, extra headers, body).
    pub type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

    /// Answers each request, in order, with the next scripted reply.
    pub fn start(script: Vec<Reply>) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for (status, headers, body) in script {
                let Ok((stream, _)) = l.accept() else { return };
                let mut r = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut len = 0usize;
                let mut auth = None;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    let (k, v) = h.split_once(':').unwrap();
                    match k.to_ascii_lowercase().as_str() {
                        "content-length" => len = v.trim().parse().unwrap(),
                        "authorization" => auth = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
                let mut b = vec![0; len];
                r.read_exact(&mut b).unwrap();
                s2.lock().unwrap().push(Seen {
                    method,
                    path,
                    authorization: auth,
                    body: b,
                });
                let mut out = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n", body.len());
                for (k, v) in headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let mut w = stream;
                let _ = w.write_all(out.as_bytes());
                let _ = w.write_all(&body);
            }
        });
        Server { url, seen }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls() {
        assert_eq!(check_base_url("https://api.example.com/").unwrap(), "https://api.example.com");
        assert!(check_base_url("http://127.0.0.1:8080").is_ok());
        assert!(check_base_url("http://localhost:1").is_ok());
        assert!(check_base_url("http://api.example.com").is_err());
        assert!(check_base_url("ftp://x").is_err());
        assert!(check_base_url("https://").is_err());
    }

    #[test]
    fn links_must_be_on_our_site() {
        let prod = Some("https://api.overlobby.com");
        for ok in [
            "https://overlobby.com/claim?code=WDJB-MJHT",
            "https://www.overlobby.com/claim",
            "https://api.overlobby.com/x",
            "https://OVERLOBBY.com:443/claim#x",
        ] {
            assert_eq!(check_link(ok, prod).as_deref(), Some(ok), "{ok}");
        }
        for bad in [
            "",
            "https://evil.example/claim",
            "https://overlobby.com.evil.example/claim",
            "https://evilоverlobby.com/claim",
            "https://notoverlobby.com/claim",
            "http://overlobby.com/claim",
            "https://overlobby.com@evil.example/",
            "https://x:y@overlobby.com/",
            "https://overlobby.com/claim?code=\u{202e}moc.live",
            "https://overlobby.com/\u{200b}",
            "https://overlobby.com/ claim",
            "https://overlobby.com/\nx",
            "https://overlobby.com\\@evil.example/",
            "https://overlobby.com:x/",
            "https://overlobby..com/",
            "javascript:alert(1)//overlobby.com",
            "//overlobby.com/claim",
            "http://localhost:5173/claim",
        ] {
            assert_eq!(check_link(bad, prod), None, "{bad:?}");
        }
        // Development: everything on this computer.
        let dev = Some("http://localhost:3000");
        assert!(check_link("http://localhost:5173/claim", dev).is_some());
        assert!(check_link("http://127.0.0.1:5173/claim", dev).is_some());
        assert!(check_link("https://overlobby.com/claim", dev).is_none());
        // An API on a two-label host or an address is its own site.
        assert!(check_link("https://example.gg/claim", Some("https://example.gg")).is_some());
        assert!(check_link("https://other.gg/claim", Some("https://example.gg")).is_none());
        assert!(check_link("https://203.0.113.5/claim", Some("https://203.0.113.5:8443")).is_some());
        assert!(check_link("https://203.0.113.6/claim", Some("https://203.0.113.5")).is_none());
        // Without an API: any https site, or http to this computer.
        assert!(check_link("https://dashboard.example.gg", None).is_some());
        assert!(check_link("http://dashboard.example.gg", None).is_none());
        assert!(check_link("http://[::1]:5173/", None).is_some());
    }

    #[test]
    fn base_urls_with_a_disguised_host_are_refused() {
        for url in [
            "http://127.0.0.1:80@evil.example",
            "http://127.0.0.1:80@evil.example/x",
            "http://localhost@evil.example:443",
            "http://127.0.0.1\\@evil.example",
            "http://evil.example\\127.0.0.1",
            "http://evil.example#@127.0.0.1",
            "http://127.0.0.1#@evil.example",
            "https://api.example.com@evil.example",
            "https://user:pass@api.example.com",
            "https://api.example.com\\.evil.example",
            "https://api.example.com#x",
        ] {
            assert!(check_base_url(url).is_err(), "{url}");
        }
        // After the authority they are part of the path.
        assert!(check_base_url("https://api.example.com/a@b").is_ok());
        assert!(check_base_url("http://127.0.0.1:8080/x?y=@").is_ok());
    }

    #[test]
    fn real_client_against_test_server() {
        let srv = testserver::start(vec![(429, vec![("retry-after", "7".into())], b"{\"error\":{\"code\":\"slow_down\"}}".to_vec())]);
        let http = UreqHttp::new(Duration::from_secs(5));
        let r = http.post_json(&format!("{}/x", srv.url), b"{}", Some("tok")).unwrap();
        assert_eq!(r.status, 429);
        assert_eq!(r.retry_after, Some(7));
        assert_eq!(error_code(&r.body).unwrap().0, "slow_down");
        let seen = srv.seen.lock().unwrap();
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer tok"));
        assert_eq!(seen[0].method, "POST");
    }

    #[test]
    fn connection_refused_is_transport_error() {
        let http = UreqHttp::new(Duration::from_secs(2));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        assert!(matches!(http.get(&format!("http://{addr}/"), None), Err(HttpError::Transport(_))));
    }
}
