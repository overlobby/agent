//! Claiming: a
//! device-code flow. The agent registers its public key, shows a short code
//! and a URL, and polls until the owner approves or rejects it in the
//! dashboard, or the claim expires.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use overlobby_proto::keys::StaticKeypair;
use serde::Deserialize;

use crate::api::{error_code, Http, HttpError};
use crate::identity::{fingerprint, ClaimRecord};

/// Longest a claim is polled, whatever `expires_in` says.
pub const MAX_WAIT: Duration = Duration::from_secs(3600);
const MAX_INTERVAL: u64 = 60;

pub trait Clock {
    fn sleep(&mut self, d: Duration);
    fn elapsed(&self) -> Duration;
    fn wall_secs(&self) -> u64;
}

pub struct RealClock(std::time::Instant);

impl RealClock {
    pub fn new() -> Self {
        Self(std::time::Instant::now())
    }
}

impl Default for RealClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for RealClock {
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn wall_secs(&self) -> u64 {
        crate::time::unix_ms(std::time::SystemTime::now()) / 1000
    }
}

#[derive(Deserialize)]
struct Created {
    claim_id: String,
    poll_secret: String,
    /// The code to show, sealed for this agent's key (base64): the API gives
    /// it only to the holder of the private key.
    sealed_user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct Polled {
    status: String,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    account_label: Option<String>,
}

pub struct Request<'a> {
    pub api_url: &'a str,
    pub identity: &'a StaticKeypair,
    pub device_name: &'a str,
}

/// A device name the API accepts: letters, digits, space and `._()+-`, at
/// most 64 characters.
pub fn device_name(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_alphanumeric() || " ._()+-".contains(*c))
        .take(64)
        .collect();
    let s = s.trim().to_string();
    if s.is_empty() {
        "Overlobby agent".into()
    } else {
        s
    }
}

pub fn hostname() -> String {
    crate::platform::hostname()
}

/// Text from the API to show people: without control characters, nor the
/// invisible ones that reorder or hide what is shown (bidi, zero-width).
fn safe_text(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control() && !is_invisible(*c)).take(max).collect()
}

/// Unicode's format characters (category Cf) that matter in a line of text.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// `https://host[:port]` of a web address.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    (plain && (scheme == "https" || scheme == "http")).then(|| format!("{scheme}://{host}"))
}

/// A registered claim, waiting for approval. `poll_secret` stays in memory
/// only and is never printed, logged or sent to the local app.
pub struct Started {
    pub base: String,
    pub claim_id: String,
    poll_secret: String,
    pub user_code: String,
    pub verification_uri: String,
    /// The approval page with the code filled in.
    pub verification_uri_complete: String,
    /// How long the code stays valid, capped at [`MAX_WAIT`].
    pub wait: Duration,
    pub interval: u64,
}

/// The code in `sealed`, if it was sealed for this agent and looks like one.
fn open_code(identity: &StaticKeypair, sealed: &str) -> Option<String> {
    let code = overlobby_proto::sealed::open_base64(identity.secret(), sealed).ok()?;
    let plain = !code.is_empty() && code.len() <= 32 && code.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    plain.then(|| String::from_utf8_lossy(&code).into_owned())
}

/// `code` as the API sends it: base64, sealed for `key`.
#[cfg(test)]
pub(crate) fn sealed_code(key: &StaticKeypair, code: &str) -> String {
    overlobby_proto::sealed::seal_base64(&key.public(), code.as_bytes(), &mut overlobby_proto::rand::OsRandom).unwrap()
}

#[cfg(test)]
pub(crate) fn test_key(byte: u8) -> StaticKeypair {
    StaticKeypair::from_secret(overlobby_proto::keys::StaticSecret::from_bytes([byte; 32]))
}

/// Registers the public key and gets a code to show (step 1 of the flow).
pub fn start(http: &dyn Http, req: &Request<'_>) -> anyhow::Result<Started> {
    let base = crate::api::check_base_url(req.api_url)?;
    let body = serde_json::json!({
        "public_key": req.identity.public().to_base64(),
        "device_name": device_name(req.device_name),
        "os": std::env::consts::OS,
        "agent_version": env!("CARGO_PKG_VERSION"),
    });
    let body = serde_json::to_vec(&body)?;
    let resp = http
        .post_json(&format!("{base}/agent/v1/claims"), &body, None)
        .map_err(|e| anyhow!("cannot reach {base}: {e}. Check your internet connection and the API URL"))?;
    match resp.status {
        200 | 201 => {}
        409 => bail!(
            "this agent's key is already claimed by an account. Start it with `overlobby run`; to move it to another account, remove it in the dashboard first"
        ),
        429 => bail!("the API asks to slow down; wait a minute and try again"),
        s => {
            let detail = error_code(&resp.body).map(|(c, _)| c).unwrap_or_default();
            bail!("the API refused the claim request (HTTP {s} {detail})");
        }
    }
    let c: Created = serde_json::from_slice(&resp.body).context("the API sent an unexpected claim response")?;
    if c.claim_id.is_empty() || c.claim_id.len() > 64 || !c.claim_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        bail!("the API sent an unexpected claim id");
    }
    // Printed, shown in the app and opened from it: only a page on the
    // API's own site (`api::check_link`).
    let verification_uri = crate::api::check_link(&c.verification_uri, Some(&base)).ok_or_else(|| anyhow!("the API sent an approval page that is not on its own site"))?;
    let user_code = open_code(req.identity, &c.sealed_user_code).ok_or_else(|| anyhow!("the API sent a code that is not for this agent"))?;
    let verification_uri_complete = format!("{verification_uri}?code={user_code}");
    Ok(Started {
        base,
        claim_id: c.claim_id,
        poll_secret: c.poll_secret,
        user_code,
        verification_uri,
        verification_uri_complete,
        wait: Duration::from_secs(c.expires_in.max(1)).min(MAX_WAIT),
        interval: c.interval.clamp(1, MAX_INTERVAL),
    })
}

/// Runs the whole flow. Progress goes to `out`; the result is the record to
/// save.
pub fn run(http: &dyn Http, clock: &mut dyn Clock, req: &Request<'_>, out: &mut dyn Write) -> anyhow::Result<ClaimRecord> {
    let c = start(http, req)?;
    let fp = fingerprint(&req.identity.public());
    writeln!(out, "To connect this agent to your account:")?;
    writeln!(out, "  1. Open {}", c.verification_uri)?;
    writeln!(out, "  2. Enter the code {}", c.user_code)?;
    writeln!(out, "  (or open {} directly)", c.verification_uri_complete)?;
    writeln!(out, "  Check that the dashboard shows this key fingerprint: {fp}")?;
    writeln!(out, "Waiting for approval (the code expires in {} minutes)...", c.wait.as_secs().div_ceil(60))?;
    out.flush()?;
    wait(http, clock, &c, out, &AtomicBool::new(false))
}

/// Polls until the claim is approved, rejected or expired, or `cancel` is
/// set (step 2 of the flow).
pub fn wait(http: &dyn Http, clock: &mut dyn Clock, c: &Started, out: &mut dyn Write, cancel: &AtomicBool) -> anyhow::Result<ClaimRecord> {
    let start = clock.elapsed();
    // What the API asks for, and what it is after errors.
    let (mut asked, mut interval) = (c.interval, c.interval);
    let mut net_failures = 0u32;
    let url = format!("{}/agent/v1/claims/{}", c.base, c.claim_id);
    loop {
        // The last question comes after the code expired, so no approval is
        // missed.
        if clock.elapsed().saturating_sub(start) >= c.wait {
            bail!("the code expired before it was approved. Run `overlobby claim` again for a new code");
        }
        clock.sleep(Duration::from_secs(interval));
        if cancel.load(Ordering::Relaxed) {
            bail!(Cancelled);
        }
        match http.get(&url, Some(&c.poll_secret)) {
            Err(HttpError::BadUrl(e)) => bail!("bad API URL: {e}"),
            Err(HttpError::Transport(e)) => {
                net_failures += 1;
                if net_failures == 1 || net_failures.is_multiple_of(10) {
                    writeln!(out, "Cannot reach the API ({e}); still trying...")?;
                }
                // Back off on network trouble without exceeding the cap.
                interval = (interval * 2).min(MAX_INTERVAL);
                continue;
            }
            Ok(r) => {
                net_failures = 0;
                match r.status {
                    200 => {
                        let p: Polled = serde_json::from_slice(&r.body).context("the API sent an unexpected claim status")?;
                        match p.status.as_str() {
                            "pending" => interval = asked,
                            "approved" => {
                                let agent_id = p.agent_id.map(|s| safe_text(&s, 64)).unwrap_or_default();
                                let account = p.account_label.map(|s| safe_text(&s, 128)).unwrap_or_default();
                                writeln!(out, "Approved. This agent now belongs to {account}.")?;
                                return Ok(ClaimRecord {
                                    agent_id,
                                    account_label: account,
                                    claimed_at: clock.wall_secs(),
                                    api_url: c.base.clone(),
                                    website: origin(&c.verification_uri),
                                });
                            }
                            "rejected" => bail!(Rejected),
                            other => bail!("the API sent an unknown claim status `{}`", safe_text(other, 32)),
                        }
                    }
                    429 => {
                        let suggested = error_code(&r.body)
                            .and_then(|(_, d)| d.get("interval").and_then(|v| v.as_u64()))
                            .or(r.retry_after)
                            .unwrap_or(interval + 5);
                        interval = suggested.max(interval + 1).min(MAX_INTERVAL);
                        asked = interval;
                    }
                    410 => bail!("the code expired before it was approved. Run `overlobby claim` again for a new code"),
                    404 => bail!("the API no longer knows this claim (it expired or was replaced). Run `overlobby claim` again"),
                    s if s >= 500 => {
                        interval = (interval * 2).min(MAX_INTERVAL);
                    }
                    s => bail!("the API refused the status check (HTTP {s})"),
                }
            }
        }
    }
}

/// A short, stable code for a failed claim, for the local app (which words
/// it for people): rejected, cancelled, expired, no_internet,
/// already_claimed, busy, bad_api_url, or other.
pub fn classify(e: &anyhow::Error) -> &'static str {
    if e.downcast_ref::<Rejected>().is_some() {
        return "rejected";
    }
    if e.downcast_ref::<Cancelled>().is_some() {
        return "cancelled";
    }
    if e.downcast_ref::<HttpError>().is_some_and(|h| matches!(h, HttpError::BadUrl(_))) {
        return "bad_api_url";
    }
    let m = e.to_string();
    if m.contains("expired") || m.contains("no longer knows this claim") {
        "expired"
    } else if m.starts_with("cannot reach") {
        "no_internet"
    } else if m.contains("already claimed") {
        "already_claimed"
    } else if m.contains("slow down") {
        "busy"
    } else if m.contains("must start with https") || m.contains("bad API URL") || m.contains("not a valid URL") {
        "bad_api_url"
    } else {
        "other"
    }
}

/// The owner rejected the claim in the dashboard.
#[derive(Debug)]
pub struct Rejected;

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the claim was rejected in the dashboard. If that was a mistake, run `overlobby claim` again")
    }
}

impl std::error::Error for Rejected {}

/// The wait was stopped through `cancel`.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the claim was cancelled")
    }
}

impl std::error::Error for Cancelled {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testserver;
    use crate::api::UreqHttp;

    struct FakeClock {
        t: Duration,
        sleeps: Vec<u64>,
    }
    impl Clock for FakeClock {
        fn sleep(&mut self, d: Duration) {
            self.sleeps.push(d.as_secs());
            self.t += d;
        }
        fn elapsed(&self) -> Duration {
            self.t
        }
        fn wall_secs(&self) -> u64 {
            1_700_000_000
        }
    }

    fn created(expires: u64, interval: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "claim_id": "AbCdEfGhIjKlMnOpQrStUv",
            "poll_secret": "very-secret-poll-token",
            "sealed_user_code": sealed_code(&test_key(9), "WDJB-MJHT"),
            "verification_uri": "http://localhost:5173/claim",
            "expires_in": expires,
            "interval": interval,
        }))
        .unwrap()
    }

    fn status(s: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"status": s, "agent_id": "agt_1", "account_label": "alex@example.com"})).unwrap()
    }

    fn run_script(script: Vec<testserver::Reply>) -> (anyhow::Result<ClaimRecord>, String, FakeClock, testserver::Server) {
        let srv = testserver::start(script);
        let http = UreqHttp::new(Duration::from_secs(5));
        let mut clock = FakeClock {
            t: Duration::ZERO,
            sleeps: vec![],
        };
        let key = test_key(9);
        let mut out = Vec::new();
        let r = run(
            &http,
            &mut clock,
            &Request {
                api_url: &srv.url,
                identity: &key,
                device_name: "alex's PC!",
            },
            &mut out,
        );
        (r, String::from_utf8(out).unwrap(), clock, srv)
    }

    #[test]
    fn website_origin() {
        assert_eq!(
            origin("https://dash.example.gg/claim?code=A").as_deref(),
            Some("https://dash.example.gg")
        );
        assert_eq!(
            origin("http://localhost:5173/claim").as_deref(),
            Some("http://localhost:5173")
        );
        for bad in [
            "",
            "dash.example.gg",
            "javascript://x/",
            "https:///claim",
            "https://a@b/",
        ] {
            assert_eq!(origin(bad), None, "{bad}");
        }
    }

    #[test]
    fn approved_after_pending_and_slow_down() {
        let slow = serde_json::to_vec(&serde_json::json!({"error": {"code": "slow_down", "message": "x", "details": {"interval": 10}}})).unwrap();
        let (r, out, clock, srv) = run_script(vec![
            (201, vec![], created(600, 5)),
            (200, vec![], status("pending")),
            (429, vec![("retry-after", "10".into())], slow),
            (200, vec![], status("approved")),
        ]);
        let rec = r.unwrap();
        assert_eq!(rec.agent_id, "agt_1");
        assert_eq!(rec.account_label, "alex@example.com");
        assert!(out.contains("http://localhost:5173/claim?code=WDJB-MJHT"));
        assert!(!out.contains("very-secret"), "poll secret must not be printed");
        assert_eq!(clock.sleeps, vec![5, 5, 10]);
        let seen = srv.seen.lock().unwrap();
        let reg: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(seen[0].path, "/agent/v1/claims");
        assert_eq!(reg["public_key"], test_key(9).public().to_base64());
        assert_eq!(reg["device_name"], "alexs PC");
        assert_eq!(seen[1].path, "/agent/v1/claims/AbCdEfGhIjKlMnOpQrStUv");
        assert_eq!(seen[1].authorization.as_deref(), Some("Bearer very-secret-poll-token"));
    }

    #[test]
    fn approval_pages_must_be_on_the_api_site() {
        let page = |uri: &str, code: String| {
            serde_json::to_vec(&serde_json::json!({
                "claim_id": "Abc", "poll_secret": "s", "sealed_user_code": code, "verification_uri": uri,
                "expires_in": 600, "interval": 1,
            }))
            .unwrap()
        };
        let http = UreqHttp::new(Duration::from_secs(5));
        let key = test_key(9);
        let start_with = |body: Vec<u8>| {
            let srv = testserver::start(vec![(201, vec![], body)]);
            let r = start(&http, &Request { api_url: &srv.url, identity: &key, device_name: "x" });
            r.map(|c| (c.user_code, c.verification_uri, c.verification_uri_complete))
        };
        // The test API is on 127.0.0.1, so its site is this computer.
        let good = "http://localhost:5173/claim";
        let (code, uri, complete) = start_with(page(good, sealed_code(&key, "WDJB-MJHT"))).unwrap();
        assert_eq!((code.as_str(), uri.as_str(), complete.as_str()), ("WDJB-MJHT", good, "http://localhost:5173/claim?code=WDJB-MJHT"));
        // For another agent, not a code, or not sealed at all.
        for bad in [sealed_code(&test_key(8), "WDJB-MJHT"), sealed_code(&key, "WDJB\u{202e}-MJHT"), "WDJB-MJHT".into()] {
            let e = start_with(page(good, bad)).err().unwrap();
            assert!(e.to_string().contains("not for this agent"), "{e}");
        }
        for bad in ["https://evil.example/claim", "http://127.0.0.1:1@evil.example/", "javascript:alert(1)", "http://localhost/\u{202e}x"] {
            let e = start_with(page(bad, sealed_code(&key, "WDJB-MJHT"))).err().unwrap();
            assert!(e.to_string().contains("not on its own site"), "{bad}: {e}");
        }
    }

    #[test]
    fn rejected() {
        let (r, ..) = run_script(vec![(201, vec![], created(600, 1)), (200, vec![], status("rejected"))]);
        let e = r.unwrap_err();
        assert!(e.to_string().contains("rejected"));
        assert_eq!(classify(&e), "rejected");
    }

    #[test]
    fn errors_are_classified() {
        let (r, ..) = run_script(vec![(201, vec![], created(600, 1)), (410, vec![], b"{}".to_vec())]);
        assert_eq!(classify(&r.unwrap_err()), "expired");
        let (r, ..) = run_script(vec![(409, vec![], b"{}".to_vec())]);
        assert_eq!(classify(&r.unwrap_err()), "already_claimed");
        let (r, ..) = run_script(vec![(429, vec![], b"{}".to_vec())]);
        assert_eq!(classify(&r.unwrap_err()), "busy");
        let http = UreqHttp::new(Duration::from_secs(2));
        let key = test_key(9);
        let req = |u: &'static str| Request {
            api_url: u,
            identity: &key,
            device_name: "x",
        };
        assert_eq!(classify(&start(&http, &req("http://api.example.com")).err().unwrap()), "bad_api_url");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url: &'static str = Box::leak(format!("http://{}", l.local_addr().unwrap()).into_boxed_str());
        drop(l);
        assert_eq!(classify(&start(&http, &req(url)).err().unwrap()), "no_internet");
        let started = Started {
            base: "http://127.0.0.1:1".into(),
            claim_id: "x".into(),
            poll_secret: "s".into(),
            user_code: "c".into(),
            verification_uri: "u".into(),
            verification_uri_complete: "u".into(),
            wait: Duration::from_secs(600),
            interval: 1,
        };
        let mut clock = FakeClock { t: Duration::ZERO, sleeps: vec![] };
        let e = wait(&http, &mut clock, &started, &mut Vec::new(), &AtomicBool::new(true)).unwrap_err();
        assert_eq!(classify(&e), "cancelled");
    }

    #[test]
    fn expired_by_server_and_by_time() {
        let (r, ..) = run_script(vec![(201, vec![], created(600, 1)), (410, vec![], b"{}".to_vec())]);
        assert!(r.unwrap_err().to_string().contains("expired"));
        let (r, _, clock, _) = run_script(vec![
            (201, vec![], created(3, 1)),
            (200, vec![], status("pending")),
            (200, vec![], status("pending")),
            (200, vec![], status("pending")),
        ]);
        assert!(r.unwrap_err().to_string().contains("expired"));
        assert_eq!(clock.sleeps, vec![1, 1, 1]);
    }

    #[test]
    fn a_late_approval_and_errors_on_the_way_do_not_lose_it() {
        let (r, _, clock, _) = run_script(vec![
            (201, vec![], created(12, 5)),
            (500, vec![], vec![]),
            (200, vec![], status("approved")),
        ]);
        assert!(r.is_ok(), "approved just before the code expired");
        assert_eq!(clock.sleeps, vec![5, 10]);
        let (r, _, clock, _) = run_script(vec![
            (201, vec![], created(600, 5)),
            (500, vec![], vec![]),
            (200, vec![], status("pending")),
            (200, vec![], status("approved")),
        ]);
        assert!(r.is_ok());
        assert_eq!(clock.sleeps, vec![5, 10, 5], "back to the usual pace");
    }

    #[test]
    fn already_claimed_and_bad_request() {
        let (r, ..) = run_script(vec![(409, vec![], b"{\"error\":{\"code\":\"conflict\"}}".to_vec())]);
        assert!(r.unwrap_err().to_string().contains("already claimed"));
        let (r, ..) = run_script(vec![(400, vec![], b"{\"error\":{\"code\":\"invalid_request\"}}".to_vec())]);
        assert!(r.unwrap_err().to_string().contains("invalid_request"));
        let (r, ..) = run_script(vec![(201, vec![], b"not json".to_vec())]);
        assert!(r.is_err());
    }

    #[test]
    fn device_names() {
        assert_eq!(device_name("my-server.local"), "my-server.local");
        assert_eq!(device_name("\u{1b}[31m"), "31m");
        assert_eq!(device_name(""), "Overlobby agent");
        assert_eq!(device_name(&"x".repeat(100)).len(), 64);
    }
}
