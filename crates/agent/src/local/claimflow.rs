//! The claim flow as the local app runs it: the same device-code flow as
//! `overlobby claim` (crate::claim), started from the app and run on a
//! background thread so the app can show the code while it waits.
//!
//! The poll secret never leaves crate::claim; this module exposes only the
//! code, the approval link, and the outcome.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use overlobby_proto::keys::PublicKey;
use serde::Serialize;

use crate::claim;
use crate::identity::ClaimRecord;
use crate::local::events::{kind, EventLog, Level};
use crate::paths::Paths;

#[derive(Clone, Debug, Serialize)]
pub struct ClaimView {
    /// idle, starting, waiting, approved, failed, cancelled.
    pub state: &'static str,
    /// The code to type on the approval page.
    pub code: Option<String>,
    /// The approval page with the code filled in (or without, if the API
    /// gave no such link).
    pub approval_url: Option<String>,
    /// The approval page without the code.
    pub approval_page: Option<String>,
    pub expires_in_s: Option<u64>,
    /// This PC's key fingerprint, shown by the dashboard when approving.
    pub fingerprint: String,
    /// The account this PC now belongs to, after approval.
    pub account: Option<String>,
    pub error: Option<ClaimError>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClaimError {
    /// no_api_url, rejected, expired, no_internet, already_claimed, busy,
    /// bad_api_url, save_failed, other.
    pub code: &'static str,
    /// Technical detail, for "show details" and support.
    pub detail: String,
}

struct State {
    phase: &'static str,
    code: Option<String>,
    approval_url: Option<String>,
    approval_page: Option<String>,
    expires_at: Option<Instant>,
    account: Option<String>,
    error: Option<ClaimError>,
    cancel: Arc<AtomicBool>,
}

impl State {
    /// The code is no use any more.
    fn clear_code(&mut self) {
        self.code = None;
        self.approval_url = None;
        self.approval_page = None;
        self.expires_at = None;
    }

    fn failed(&mut self, code: &'static str, detail: String) {
        self.phase = "failed";
        self.clear_code();
        self.error = Some(ClaimError { code, detail });
    }
}

/// Called with the saved record once a claim is approved.
pub type OnClaimed = Arc<dyn Fn(ClaimRecord) + Send + Sync>;

pub struct ClaimFlow {
    state: Arc<Mutex<State>>,
    paths: Paths,
    api_url: Option<String>,
    pub(super) public_key: PublicKey,
    fingerprint: String,
    events: EventLog,
    paired: Arc<AtomicBool>,
    on_claimed: OnClaimed,
}

/// A clock whose sleeps end early when the flow is cancelled.
struct CancellableClock {
    start: Instant,
    cancel: Arc<AtomicBool>,
}

impl claim::Clock for CancellableClock {
    fn sleep(&mut self, d: Duration) {
        let end = Instant::now() + d;
        while !self.cancel.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= end {
                break;
            }
            std::thread::sleep((end - now).min(Duration::from_millis(200)));
        }
    }
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    fn wall_secs(&self) -> u64 {
        crate::time::unix_ms(std::time::SystemTime::now()) / 1000
    }
}

pub enum StartError {
    AlreadySetUp,
}

impl ClaimFlow {
    /// `paired`: whether the agent belongs to an account, as far as it knows.
    /// A saved claim alone does not say so: the host may have removed this
    /// computer on the website since.
    pub fn new(
        paths: Paths,
        api_url: Option<String>,
        public_key: PublicKey,
        events: EventLog,
        paired: Arc<AtomicBool>,
        on_claimed: OnClaimed,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                phase: "idle",
                code: None,
                approval_url: None,
                approval_page: None,
                expires_at: None,
                account: None,
                error: None,
                cancel: Arc::new(AtomicBool::new(false)),
            })),
            paths,
            api_url,
            fingerprint: crate::identity::fingerprint(&public_key),
            public_key,
            events,
            paired,
            on_claimed,
        }
    }

    /// Where this computer's control plane is: the one it is paired with, else
    /// the one it would pair with.
    pub fn api_url(&self) -> Option<String> {
        ClaimRecord::load(&self.paths).map(|r| r.api_url).filter(|u| !u.is_empty()).or_else(|| self.api_url.clone())
    }

    /// The website's origin, once this computer is linked to an account, if
    /// it is on the site of the API it was claimed with (`api::check_link`).
    pub fn website(&self) -> Option<String> {
        let r = ClaimRecord::load(&self.paths)?;
        let api = Some(r.api_url).filter(|u| !u.is_empty()).or_else(|| self.api_url.clone())?;
        crate::api::check_link(&r.website?, Some(&api))
    }

    pub fn view(&self) -> ClaimView {
        let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        ClaimView {
            state: s.phase,
            code: s.code.clone(),
            approval_url: s.approval_url.clone(),
            approval_page: s.approval_page.clone(),
            expires_in_s: s.expires_at.map(|t| t.saturating_duration_since(Instant::now()).as_secs()),
            fingerprint: self.fingerprint.clone(),
            account: s.account.clone(),
            error: s.error.clone(),
        }
    }

    /// Starts a claim, unless one is already running (then this is a no-op).
    pub fn start(&self, device_name: Option<String>) -> Result<ClaimView, StartError> {
        if self.paired.load(Ordering::Relaxed) {
            return Err(StartError::AlreadySetUp);
        }
        let cancel = {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(s.phase, "starting" | "waiting") {
                drop(s);
                return Ok(self.view());
            }
            // Whatever the state belonged to has nothing left to do.
            s.cancel.store(true, Ordering::Relaxed);
            let cancel = Arc::new(AtomicBool::new(false));
            *s = State {
                phase: "starting",
                code: None,
                approval_url: None,
                approval_page: None,
                expires_at: None,
                account: None,
                error: None,
                cancel: cancel.clone(),
            };
            cancel
        };
        let Some(api_url) = self.api_url.clone() else {
            self.fail(
                "no_api_url",
                format!("no API URL: set [api] url in {} or OVERLOBBY_API_URL", self.paths.config.display()),
            );
            return Ok(self.view());
        };
        let state = self.state.clone();
        let paths = self.paths.clone();
        let key = self.public_key;
        let events = self.events.clone();
        let on_claimed = self.on_claimed.clone();
        let name = claim::device_name(&device_name.unwrap_or_else(claim::hostname));
        events.push(kind::SETUP_STARTED, Level::Info, "Setup started", serde_json::Value::Null);
        let spawned = std::thread::Builder::new()
            .name("overlobby-claim".into())
            .spawn(move || {
                let http = crate::api::UreqHttp::new(Duration::from_secs(20));
                let req = claim::Request {
                    api_url: &api_url,
                    public_key: &key,
                    device_name: &name,
                };
                // The state is this attempt's only while it holds this
                // attempt's flag, and nobody has set that flag: after a
                // cancel, or once a newer attempt replaced it, it writes
                // nothing.
                let own = |s: &State| Arc::ptr_eq(&s.cancel, &cancel) && !cancel.load(Ordering::Relaxed);
                let result = claim::start(&http, &req).and_then(|started| {
                    {
                        let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
                        if !own(&s) {
                            return Err(anyhow::Error::new(claim::Cancelled));
                        }
                        s.phase = "waiting";
                        s.code = Some(started.user_code.clone());
                        s.approval_page = Some(started.verification_uri.clone());
                        s.approval_url = Some(started.verification_uri_complete.clone().unwrap_or_else(|| started.verification_uri.clone()));
                        s.expires_at = Some(Instant::now() + started.wait);
                    }
                    let mut clock = CancellableClock {
                        start: Instant::now(),
                        cancel: cancel.clone(),
                    };
                    claim::wait(&http, &mut clock, &started, &mut std::io::sink(), &cancel)
                });
                match result {
                    Ok(rec) => {
                        // The account took this computer, whatever the page
                        // did since: keep that. Not under the lock, which
                        // every look at the page takes.
                        let saved = rec.save(&paths);
                        let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
                        let mine = own(&s);
                        if let Err(e) = saved {
                            if mine {
                                s.failed("save_failed", format!("{e:#}"));
                            }
                            drop(s);
                            events.push(kind::SETUP_FAILED, Level::Problem, "Setup could not be saved", serde_json::json!({"code": "save_failed"}));
                            return;
                        }
                        if mine {
                            s.phase = "approved";
                            s.account = Some(rec.account_label.clone());
                            s.clear_code();
                        }
                        drop(s);
                        events.push(kind::SETUP_DONE, Level::Good, "Setup finished", serde_json::json!({"account": rec.account_label}));
                        on_claimed(rec);
                    }
                    Err(e) => {
                        let code = claim::classify(&e);
                        let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
                        if code == "cancelled" || !own(&s) {
                            // `cancel()` already recorded this, and `s` may
                            // belong to the next attempt by now.
                            return;
                        }
                        s.failed(code, format!("{e:#}"));
                        drop(s);
                        events.push(kind::SETUP_FAILED, Level::Problem, "Setup did not finish", serde_json::json!({ "code": code }));
                    }
                }
            });
        if let Err(e) = spawned {
            self.fail("other", format!("cannot start the setup thread: {e}"));
        }
        Ok(self.view())
    }

    fn fail(&self, code: &'static str, detail: String) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).failed(code, detail);
        self.events.push(kind::SETUP_FAILED, Level::Problem, "Setup did not start", serde_json::json!({ "code": code }));
    }

    pub fn cancel(&self) -> ClaimView {
        {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(s.phase, "starting" | "waiting") {
                s.cancel.store(true, Ordering::Relaxed);
                s.phase = "cancelled";
                s.clear_code();
            }
        }
        self.view()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testserver;

    fn paths(name: &str) -> Paths {
        let d = std::env::temp_dir().join(format!("overlobby-claimflow-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Paths {
            config: d.join("agent.toml"),
            state: d.join("state"),
            runtime: d.join("run"),
        }
    }

    fn created() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "claim_id": "Abc123",
            "poll_secret": "poll-secret-never-shown",
            "user_code": "WDJB-MJHT",
            "verification_uri": "http://localhost:5173/claim",
            "verification_uri_complete": "http://localhost:5173/claim?code=WDJB-MJHT",
            "expires_in": 600,
            "interval": 1,
        }))
        .unwrap()
    }

    fn wait_for(f: &ClaimFlow, phase: &str) -> ClaimView {
        for _ in 0..100 {
            let v = f.view();
            if v.state == phase {
                return v;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("claim never reached {phase}: {:?}", f.view());
    }

    fn wait_paired(paired: &AtomicBool) {
        for _ in 0..100 {
            if paired.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("not paired");
    }

    #[test]
    fn approved_saves_and_notifies() {
        let srv = testserver::start(vec![
            (201, vec![], created()),
            (200, vec![], br#"{"status":"approved","agent_id":"agt_1","account_label":"alex@example.com"}"#.to_vec()),
        ]);
        let p = paths("ok");
        let got = Arc::new(Mutex::new(None));
        let g2 = got.clone();
        let paired = Arc::new(AtomicBool::new(false));
        let p2 = paired.clone();
        let events = EventLog::new();
        let f = ClaimFlow::new(
            p.clone(),
            Some(srv.url.clone()),
            PublicKey::from_bytes([3; 32]),
            events.clone(),
            paired.clone(),
            Arc::new(move |r| {
                *g2.lock().unwrap() = Some(r);
                p2.store(true, Ordering::Relaxed);
            }),
        );
        let v = f.start(Some("Alex PC".into())).ok().unwrap();
        assert_eq!(v.state, "starting");
        let v = wait_for(&f, "approved");
        assert_eq!(v.account.as_deref(), Some("alex@example.com"));
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("poll-secret"), "{json}");
        assert_eq!(ClaimRecord::load(&p).unwrap().agent_id, "agt_1");
        assert_eq!(got.lock().unwrap().as_ref().unwrap().account_label, "alex@example.com");
        let kinds: Vec<_> = events.since(0, 10).0.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![kind::SETUP_STARTED, kind::SETUP_DONE]);
        wait_paired(&paired);
        assert!(matches!(f.start(None), Err(StartError::AlreadySetUp)));
        // Removed on the website: it can be paired again.
        paired.store(false, Ordering::Relaxed);
        assert_eq!(f.start(None).ok().unwrap().state, "starting");
    }

    #[test]
    fn shows_code_then_cancels() {
        let mut script = vec![(201, vec![], created())];
        for _ in 0..20 {
            script.push((200, vec![], br#"{"status":"pending"}"#.to_vec()));
        }
        let srv = testserver::start(script);
        let f = ClaimFlow::new(paths("cancel"), Some(srv.url.clone()), PublicKey::from_bytes([4; 32]), EventLog::new(), Arc::default(), Arc::new(|_| {}));
        f.start(None).ok().unwrap();
        let v = wait_for(&f, "waiting");
        assert_eq!(v.code.as_deref(), Some("WDJB-MJHT"));
        assert_eq!(v.approval_url.as_deref(), Some("http://localhost:5173/claim?code=WDJB-MJHT"));
        assert!(v.expires_in_s.unwrap() > 500);
        // A second start while waiting keeps the same code.
        assert_eq!(f.start(None).ok().unwrap().code.as_deref(), Some("WDJB-MJHT"));
        assert_eq!(f.cancel().state, "cancelled");
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(f.view().state, "cancelled");
    }

    /// An attempt cancelled while its request is under way answers late, when
    /// the next attempt may already show its code.
    #[test]
    fn a_cancelled_attempt_leaves_the_next_one_alone() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let code = |n: u8| String::from_utf8(created()).unwrap().replace("WDJB-MJHT", &format!("CODE-000{n}"));
        let accept = move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 4096]);
            // The whole request, up to the end of its JSON body.
            while !req.ends_with(b"}") {
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&b[..n]);
            }
            s
        };
        let reply = |mut s: std::net::TcpStream, status: &str, body: &str| {
            write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        };
        let f = ClaimFlow::new(paths("race"), Some(url), PublicKey::from_bytes([6; 32]), EventLog::new(), Arc::default(), Arc::new(|_| {}));
        for late in ["201 Created", "500 Internal Server Error"] {
            f.start(None).ok().unwrap();
            let first = accept();
            f.cancel();
            f.start(None).ok().unwrap();
            let second = accept();
            reply(second, "201 Created", &code(2));
            wait_for(&f, "waiting");
            reply(first, late, &code(1));
            std::thread::sleep(Duration::from_millis(300));
            let v = f.view();
            assert_eq!((v.state, v.code.as_deref()), ("waiting", Some("CODE-0002")), "after a late {late}");
            f.cancel();
        }
    }

    /// An attempt cancelled while it asks whether the code was approved may
    /// hear "approved", and then fail to save: the attempt that replaced it
    /// keeps its own state.
    #[test]
    fn a_cancelled_attempt_approved_late_writes_nothing_of_the_next() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let code = |n: u8| String::from_utf8(created()).unwrap().replace("WDJB-MJHT", &format!("CODE-000{n}"));
        // A whole request: its head, then as much body as it says.
        let accept = move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 4096]);
            loop {
                let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text.split("content-length:").nth(1).and_then(|r| r.split("\r\n").next()?.trim().parse().ok()).unwrap_or(0);
                    if req.len() >= end + 4 + len {
                        return s;
                    }
                }
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&b[..n]);
            }
        };
        let reply = |mut s: std::net::TcpStream, body: &str| {
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        };
        let p = paths("late-approval");
        // Nothing can be saved: the state folder is a file.
        std::fs::create_dir_all(p.state.parent().unwrap()).unwrap();
        std::fs::write(&p.state, "").unwrap();
        let events = EventLog::new();
        let f = ClaimFlow::new(p, Some(url), PublicKey::from_bytes([7; 32]), events.clone(), Arc::default(), Arc::new(|_| {}));
        f.start(None).ok().unwrap();
        reply(accept(), &code(1));
        wait_for(&f, "waiting");
        // Its first question, held while the host cancels and starts again.
        let asked = accept();
        f.cancel();
        f.start(None).ok().unwrap();
        reply(accept(), &code(2));
        let v = wait_for(&f, "waiting");
        assert_eq!(v.code.as_deref(), Some("CODE-0002"));
        reply(asked, r#"{"status":"approved","agent_id":"agt_1","account_label":"alex@example.com"}"#);
        for _ in 0..50 {
            if events.since(0, 10).0.iter().any(|e| e.kind == kind::SETUP_FAILED) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(events.since(0, 10).0.iter().any(|e| e.kind == kind::SETUP_FAILED), "the late approval was handled");
        let v = f.view();
        assert_eq!((v.state, v.code.as_deref(), v.error.is_none()), ("waiting", Some("CODE-0002"), true));
        f.cancel();
    }

    /// A failed attempt shows no code that no longer works.
    #[test]
    fn a_failure_clears_the_code() {
        let srv = testserver::start(vec![(201, vec![], created()), (410, vec![], b"{}".to_vec())]);
        let f = ClaimFlow::new(paths("expired"), Some(srv.url.clone()), PublicKey::from_bytes([8; 32]), EventLog::new(), Arc::default(), Arc::new(|_| {}));
        f.start(None).ok().unwrap();
        let v = wait_for(&f, "failed");
        assert_eq!(v.error.as_ref().map(|e| e.code), Some("expired"));
        assert_eq!((v.code, v.approval_url, v.approval_page, v.expires_in_s), (None, None, None, None));
    }

    /// Starting again stops whatever attempt the state still belonged to.
    #[test]
    fn start_cancels_what_it_replaces() {
        let f = ClaimFlow::new(paths("replace"), None, PublicKey::from_bytes([5; 32]), EventLog::new(), Arc::default(), Arc::new(|_| {}));
        let old = Arc::new(AtomicBool::new(false));
        {
            let mut s = f.state.lock().unwrap();
            s.phase = "failed";
            s.cancel = old.clone();
        }
        f.start(None).ok().unwrap();
        assert!(old.load(Ordering::Relaxed));
    }

    #[test]
    fn no_api_url_fails_clearly() {
        let f = ClaimFlow::new(paths("nourl"), None, PublicKey::from_bytes([5; 32]), EventLog::new(), Arc::default(), Arc::new(|_| {}));
        let v = f.start(None).ok().unwrap();
        assert_eq!(v.state, "failed");
        assert_eq!(v.error.unwrap().code, "no_api_url");
    }
}
