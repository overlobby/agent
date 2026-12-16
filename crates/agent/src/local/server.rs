//! The loopback HTTP server behind the local app.
//!
//! Every request passes [`gate`] first:
//!
//! - The peer must be a loopback address (the socket is bound to
//!   127.0.0.1 only; this is a second check).
//! - `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (on port 80
//!   also without the port, as browsers send it). A web page that points its
//!   own domain at 127.0.0.1 (DNS rebinding) sends its own host name and is
//!   refused.
//! - API calls (`/local/...`) need `Authorization: Bearer <token>`, compared
//!   in constant time. The only exception is `POST /local/v1/session`, which
//!   trades a one-time ticket from `overlobby open` for a token of its own.
//!   Tokens live in this process's memory only: at most [`MAX_SESSIONS`],
//!   each until it goes unused for [`SESSION_IDLE`], and none survives a
//!   restart. A page that kept polling after one, perhaps a program that took
//!   the port in the meantime, holds nothing that still works.
//! - An `Origin` or `Sec-Fetch-Site` header that shows another site is
//!   refused. Calls that change something (any method but GET and HEAD)
//!   must carry an allowed `Origin` and a JSON content type.
//! - No CORS headers are ever sent, and OPTIONS is refused, so a browser
//!   never lets another site read an answer.
//! - Every answer carries a strict Content-Security-Policy and the other
//!   hardening headers in [`secure`].

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::config::{LocalTarget, ProxySetting};
use crate::doctor::Check;
use crate::local::assets;
use crate::local::bugreport::{self, SendError};
use crate::local::claimflow::{ClaimFlow, StartError};
use crate::local::events::{kind, EventLog, Level};
use crate::local::port::{self, SaveError};
use crate::local::views::{self, Snapshot, Static};
use crate::playerlog::HistoryV1;

pub type Resp = Response<Full<Bytes>>;
pub type SnapshotFuture = Pin<Box<dyn Future<Output = Option<Snapshot>> + Send>>;
pub type ChosenFuture = Pin<Box<dyn Future<Output = Option<Result<(), ChooseError>>> + Send>>;
pub type DoneFuture = Pin<Box<dyn Future<Output = bool> + Send>>;

/// `None` when the agent is stopping.
pub type HistoryFuture = Pin<Box<dyn Future<Output = Option<HistoryV1>> + Send>>;

/// Where live state comes from: the agent's event loop, or a fixed value
/// in tests.
pub trait Source: Send + Sync + 'static {
    fn snapshot(&self) -> SnapshotFuture;
    /// Sends a tunnel's players to another local target from now on. False
    /// when the agent is stopping.
    fn set_local(&self, id: u64, target: LocalTarget) -> DoneFuture;
    /// Changes which PROXY protocol header a tunnel's game server gets.
    fn set_proxy(&self, id: u64, to: ProxySetting) -> DoneFuture;
    /// Changes the local port of one of a tunnel's extra ports.
    fn set_extra(&self, id: u64, profile: String, port: u16) -> DoneFuture;
    /// Who played on a tunnel (the last `limit` visits).
    fn history(&self, id: u64, limit: usize) -> HistoryFuture;
    /// Saves and uses the host's locations, or ours again for `None`. The
    /// answer is `None` when the agent is stopping.
    fn choose_locations(&self, to: Option<Wanted>) -> ChosenFuture;
}

/// The locations a host asks for, by id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub primary: u16,
    /// `None`: ours to pick.
    pub backup: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChooseError {
    /// Not a location this computer may use.
    Unknown,
    /// The backup would fail together with the primary.
    SamePlace,
    NotSaved,
}

pub type Doctor = Arc<dyn Fn() -> Vec<Check> + Send + Sync>;

pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const MAX_BODY: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_TICKETS: usize = 16;
pub const TICKET_TTL: Duration = Duration::from_secs(600);
/// Open pages (tabs, the Windows app's window) at a time; the one unused
/// longest makes way.
pub const MAX_SESSIONS: usize = 16;
/// A page polls every few seconds while it is shown and not at all in a
/// background tab, so a day without a call is a page that is gone.
pub const SESSION_IDLE: Duration = Duration::from_secs(24 * 3600);
/// How long a request's body may take to arrive.
const BODY_TIMEOUT: Duration = if cfg!(test) { Duration::from_secs(1) } else { Duration::from_secs(10) };
/// How long a request's headers may take, and a kept-alive connection may
/// wait for the next request.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest a connection is kept, however busy. The page polls every 2
/// seconds, so it opens a new one about once a minute.
const CONN_LIFETIME: Duration = if cfg!(test) { Duration::from_secs(2) } else { Duration::from_secs(60) };
/// Then this long to finish the answer under way, whether or not the client
/// reads it.
const CONN_GRACE: Duration = if cfg!(test) { Duration::from_secs(1) } else { Duration::from_secs(10) };

pub struct Ctx {
    pub port: u16,
    tickets: Mutex<Vec<(String, Instant)>>,
    /// Session tokens, with when each was last used.
    sessions: Mutex<Vec<(String, Instant)>>,
    source: Arc<dyn Source>,
    stat: Static,
    events: EventLog,
    claim: ClaimFlow,
    doctor: Doctor,
    doctor_busy: tokio::sync::Mutex<()>,
    website_busy: tokio::sync::Mutex<()>,
    /// One change of the settings file at a time.
    saving: tokio::sync::Mutex<()>,
    /// One bug report at a time.
    reporting: tokio::sync::Mutex<()>,
}

impl Ctx {
    pub fn updates(&self) -> &crate::update::Watch {
        &self.stat.updates
    }

    pub fn new(port: u16, source: Arc<dyn Source>, stat: Static, events: EventLog, claim: ClaimFlow, doctor: Doctor) -> Self {
        Self {
            port,
            tickets: Mutex::new(Vec::new()),
            sessions: Mutex::new(Vec::new()),
            source,
            stat,
            events,
            claim,
            doctor,
            doctor_busy: tokio::sync::Mutex::new(()),
            website_busy: tokio::sync::Mutex::new(()),
            saving: tokio::sync::Mutex::new(()),
            reporting: tokio::sync::Mutex::new(()),
        }
    }

    /// The `Host` values this page answers to. Browsers leave out a default
    /// port, so on port 80 the bare names count as well.
    fn hosts(&self) -> Vec<String> {
        let mut v = vec![format!("127.0.0.1:{}", self.port), format!("localhost:{}", self.port)];
        if self.port == 80 {
            v.extend(["127.0.0.1".to_string(), "localhost".to_string()]);
        }
        v
    }

    fn origins(&self) -> Vec<String> {
        self.hosts().into_iter().map(|h| format!("http://{h}")).collect()
    }

    /// Whether `given` is a live session's token; using it keeps it alive.
    fn token_ok(&self, given: &str) -> bool {
        let mut v = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        v.retain(|(_, used)| now.duration_since(*used) < SESSION_IDLE);
        match find(&v, given) {
            Some(i) => {
                v[i].1 = now;
                true
            }
            None => false,
        }
    }

    /// A token for a new session.
    fn new_session(&self) -> String {
        let t = super::random_hex();
        let mut v = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        v.retain(|(_, used)| now.duration_since(*used) < SESSION_IDLE);
        if v.len() >= MAX_SESSIONS {
            if let Some(i) = v.iter().enumerate().min_by_key(|(_, (_, used))| *used).map(|(i, _)| i) {
                v.remove(i);
            }
        }
        v.push((t.clone(), now));
        t
    }

    fn new_ticket(&self) -> String {
        let t = super::random_hex();
        let mut v = self.tickets.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        v.retain(|(_, at)| now.duration_since(*at) < TICKET_TTL);
        if v.len() >= MAX_TICKETS {
            v.remove(0);
        }
        v.push((t.clone(), now));
        t
    }

    /// A link that opens the app once. Only for who may use the app: the
    /// status pipe's users on Windows, the agent's own user (or root) on the
    /// status socket elsewhere.
    pub fn new_link(&self) -> String {
        super::open::link(self.port, &self.new_ticket())
    }

    /// Uses up a ticket: true once per ticket, within its lifetime.
    fn take_ticket(&self, given: &str) -> bool {
        let mut v = self.tickets.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        v.retain(|(_, at)| now.duration_since(*at) < TICKET_TTL);
        match find(&v, given) {
            Some(i) => {
                v.remove(i);
                true
            }
            None => false,
        }
    }
}

/// Where `given` is among the secrets. Compares against every one, so the
/// time taken does not depend on which one matched.
fn find(secrets: &[(String, Instant)], given: &str) -> Option<usize> {
    let mut found = None;
    for (i, (t, _)) in secrets.iter().enumerate() {
        if t.len() == given.len() && bool::from(t.as_bytes().ct_eq(given.as_bytes())) {
            found = Some(i);
        }
    }
    found
}

// ----------------------------------------------------------------- answers

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: ErrorInner<'a>,
}

#[derive(Serialize)]
struct ErrorInner<'a> {
    code: &'a str,
    message: &'a str,
}

fn json<T: Serialize>(status: StatusCode, v: &T) -> Resp {
    let body = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn error(status: StatusCode, code: &str, message: &str) -> Resp {
    json(status, &ErrorBody { error: ErrorInner { code, message } })
}

/// Adds the hardening headers every answer carries.
fn secure(mut r: Resp) -> Resp {
    let h = r.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=()");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    r
}

// -------------------------------------------------------------------- gate

/// What a request may do after the checks.
#[derive(Debug, PartialEq, Eq)]
pub enum Access {
    /// A file of the app.
    Static,
    /// An API call with a valid token.
    Api,
    /// `POST /local/v1/session`: allowed origin, no token yet.
    Session,
}

fn header_str(h: &HeaderMap, name: HeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The security checks, separate from routing so they can be tested one by
/// one. `Err` is the refusal to send.
pub fn gate(ctx: &Ctx, method: &Method, uri: &hyper::Uri, headers: &HeaderMap, peer: IpAddr) -> Result<Access, Resp> {
    if !peer.is_loopback() {
        return Err(error(StatusCode::FORBIDDEN, "not_local", "Only this computer may use this page."));
    }
    // Absolute-form request targets carry their own authority; refuse them
    // rather than decide which of the two names counts.
    if uri.authority().is_some() {
        return Err(error(StatusCode::BAD_REQUEST, "bad_request", "Use a normal request path."));
    }
    let host_ok = headers.get_all(header::HOST).iter().count() == 1
        && header_str(headers, header::HOST).is_some_and(|h| ctx.hosts().iter().any(|a| a.eq_ignore_ascii_case(h)));
    if !host_ok {
        return Err(error(
            StatusCode::MISDIRECTED_REQUEST,
            "wrong_host",
            "Open this page as http://127.0.0.1 with overlobby open.",
        ));
    }
    let path = uri.path();
    if !path.starts_with("/local/") {
        return match *method {
            Method::GET | Method::HEAD => Ok(Access::Static),
            _ => Err(error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Not allowed here.")),
        };
    }
    if *method == Method::OPTIONS {
        // No CORS preflight is ever approved.
        return Err(error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Not allowed here."));
    }
    let origins = ctx.origins();
    let origin = header_str(headers, header::ORIGIN);
    if headers.get(header::ORIGIN).is_some() && !origin.is_some_and(|o| origins.iter().any(|a| a.eq_ignore_ascii_case(o))) {
        return Err(error(StatusCode::FORBIDDEN, "cross_origin", "Requests from other websites are not allowed."));
    }
    if let Some(site) = header_str(headers, HeaderName::from_static("sec-fetch-site")) {
        if site != "same-origin" && site != "none" {
            return Err(error(StatusCode::FORBIDDEN, "cross_origin", "Requests from other websites are not allowed."));
        }
    }
    let changes = !matches!(*method, Method::GET | Method::HEAD);
    if changes {
        if origin.is_none() {
            return Err(error(StatusCode::FORBIDDEN, "origin_required", "This request must come from the Overlobby page."));
        }
        let ct = header_str(headers, header::CONTENT_TYPE).unwrap_or("");
        if !ct.to_ascii_lowercase().starts_with("application/json") {
            return Err(error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "json_required", "Send JSON."));
        }
    }
    if path == "/local/v1/session" && *method == Method::POST {
        return Ok(Access::Session);
    }
    let token = header_str(headers, header::AUTHORIZATION).and_then(|a| a.strip_prefix("Bearer "));
    match token {
        Some(t) if ctx.token_ok(t.trim()) => Ok(Access::Api),
        _ => Err(error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "This page needs a fresh link. Run overlobby open to get one.",
        )),
    }
}

// ----------------------------------------------------------------- routing

fn query_u64(uri: &hyper::Uri, key: &str) -> Option<u64> {
    uri.query()?.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
}

async fn read_json(body: Incoming) -> Result<serde_json::Value, Resp> {
    // A body that never arrives must not hold one of the few connections.
    let bytes = tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, MAX_BODY).collect())
        .await
        .map_err(|_| error(StatusCode::REQUEST_TIMEOUT, "too_slow", "The request took too long."))?
        .map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "The request is too large."))?
        .to_bytes();
    if bytes.is_empty() {
        return Ok(serde_json::Value::Object(Default::default()));
    }
    serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "bad_json", "The request is not valid JSON."))
}

#[derive(Serialize)]
struct DoctorV1 {
    ran_at_unix_ms: u64,
    checks: Vec<Check>,
}

#[derive(Serialize)]
struct EventsV1 {
    events: Vec<crate::local::events::Event>,
    /// Pass as `after` next time to get only newer events: the last one
    /// returned when `limit` cut the list, else the newest.
    last_seq: u64,
}

async fn snapshot(ctx: &Ctx) -> Result<Snapshot, Resp> {
    ctx.source
        .snapshot()
        .await
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "stopping", "Overlobby is stopping."))
}

fn not_saved(ctx: &Ctx, id: u64, e: SaveError) -> Resp {
    match e {
        SaveError::Broken(e) => {
            tracing::warn!("the settings of tunnel {id} were not changed: {e}");
            error(StatusCode::CONFLICT, "settings_broken", "The settings file has a mistake.")
        }
        SaveError::Io(e) => {
            tracing::warn!("the settings of tunnel {id} were not changed: cannot write {}: {e}", ctx.stat.config_file);
            error(StatusCode::CONFLICT, "save_failed", "The settings file could not be changed.")
        }
    }
}

/// The hostname label of a tunnel's endpoints ("" from an older PoP).
fn label<'a>(here: &[&'a crate::tunnels::TunnelView]) -> &'a str {
    here.iter().map(|t| t.label.as_str()).find(|l| !l.is_empty()).unwrap_or("")
}

/// `POST /local/v1/servers/proxy-protocol`: `{"id": "1042", "tcp": "v2"}` or
/// `{"id": "1042", "udp": "v2"}`.
async fn set_proxy(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let id = v.get("id").and_then(|i| i.as_str()).and_then(|i| i.parse::<u64>().ok());
    let snap = match snapshot(ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let here: Vec<_> = snap.status.tunnels.iter().filter(|t| Some(t.tunnel_id) == id).collect();
    let (Some(id), false) = (id, here.is_empty()) else {
        return error(StatusCode::NOT_FOUND, "unknown_server", "This server is not on this computer.");
    };
    let to = ["tcp", "udp"].into_iter().find(|t| v.get(*t).is_some()).filter(|t| here.iter().any(|e| e.proto == *t && !e.extra));
    let to = to.and_then(|t| serde_json::from_value::<ProxySetting>(serde_json::json!({ t: v[t] })).ok());
    let Some(to) = to else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_proxy_protocol", "This server cannot use that PROXY protocol version.");
    };
    let _one_at_a_time = ctx.saving.lock().await;
    let (file, saved) = (ctx.stat.config_path.clone(), ctx.stat.saved_ports.clone());
    match tokio::task::spawn_blocking(move || port::save_proxy(&file, saved.as_deref(), id, to)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return not_saved(ctx, id, e),
        Err(_) => return error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed", "The settings file could not be changed."),
    }
    if !ctx.source.set_proxy(id, to).await {
        return error(StatusCode::SERVICE_UNAVAILABLE, "stopping", "Overlobby is stopping.");
    }
    let (name, version) = (label(&here), to.key_value().1);
    ctx.events.push(
        kind::PROXY_CHANGED,
        Level::Info,
        format!("PROXY protocol for server {} is now {version}", if name.is_empty() { id.to_string() } else { name.to_string() }),
        serde_json::json!({ "id": id.to_string(), "name": name, "version": version }),
    );
    json(StatusCode::OK, &serde_json::json!({ "id": id.to_string(), "proxy_protocol": to }))
}

/// `POST /local/v1/servers/port`: `{"id": "1042", "port": 25566}`, and with
/// `"extra": "simple-voice-chat"` the port of that extra.
async fn set_port(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let id = v.get("id").and_then(|i| i.as_str()).and_then(|i| i.parse::<u64>().ok());
    let port = v.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    let snap = match snapshot(ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let here: Vec<_> = snap.status.tunnels.iter().filter(|t| Some(t.tunnel_id) == id).collect();
    let (Some(id), false) = (id, here.is_empty()) else {
        return error(StatusCode::NOT_FOUND, "unknown_server", "This server is not on this computer.");
    };
    let extra = match v.get("extra") {
        None => None,
        Some(e) => match e.as_str().filter(|e| here.iter().any(|t| t.extra && t.profile == *e)) {
            Some(e) => Some(e.to_string()),
            None => return error(StatusCode::NOT_FOUND, "unknown_extra", "This server does not have that extra port."),
        },
    };
    let count = if extra.is_some() { 1 } else { crate::tunnels::port_span(&here) };
    let Some(last) = port.checked_add(count - 1).filter(|_| port != 0) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_port", "Choose a port between 1 and 65535.");
    };
    // Players have no business on this page, even though it would refuse them.
    if (port..=last).contains(&ctx.port) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "own_port", "Overlobby itself uses this port.");
    }
    let _one_at_a_time = ctx.saving.lock().await;
    let (file, saved_ports) = (ctx.stat.config_path.clone(), ctx.stat.saved_ports.clone());
    if let (Some(extra), Some(to)) = (extra, std::num::NonZeroU16::new(port)) {
        let profile = extra.clone();
        match tokio::task::spawn_blocking(move || port::save_extra(&file, saved_ports.as_deref(), id, &profile, to)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return not_saved(ctx, id, e),
            Err(_) => return error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed", "The settings file could not be changed."),
        }
        if !ctx.source.set_extra(id, extra.clone(), port).await {
            return stopping();
        }
        let name = label(&here);
        let shown = overlobby_profiles::builtin().get(&extra).map_or(extra.as_str(), |p| p.name.as_str());
        ctx.events.push(
            kind::PORT_CHANGED,
            Level::Info,
            format!("{shown} of server {} now uses port {port}", if name.is_empty() { id.to_string() } else { name.to_string() }),
            serde_json::json!({ "id": id.to_string(), "name": name, "port": port, "extra": extra }),
        );
        return json(StatusCode::OK, &serde_json::json!({ "id": id.to_string(), "extra": extra, "port": port }));
    }
    let pin = crate::tunnels::Pin::of(&here);
    let game_host = ctx.stat.game_host.clone();
    let target = match tokio::task::spawn_blocking(move || port::save(&file, saved_ports.as_deref(), game_host.as_deref(), id, port, pin)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return not_saved(ctx, id, e),
        Err(_) => return error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed", "The settings file could not be changed."),
    };
    if !ctx.source.set_local(id, target.clone()).await {
        return error(StatusCode::SERVICE_UNAVAILABLE, "stopping", "Overlobby is stopping.");
    }
    let name = label(&here);
    ctx.events.push(
        kind::PORT_CHANGED,
        Level::Info,
        format!("Server {} now uses port {port}", if name.is_empty() { id.to_string() } else { name.to_string() }),
        serde_json::json!({ "id": id.to_string(), "name": name, "port": port }),
    );
    json(StatusCode::OK, &serde_json::json!({ "id": id.to_string(), "local_target": target.to_string() }))
}

fn stopping() -> Resp {
    error(StatusCode::SERVICE_UNAVAILABLE, "stopping", "Overlobby is stopping.")
}

/// `POST /local/v1/boost`: `{"on": false}`, `{"location": 5}` or both. A
/// location of null: the best one for each game.
async fn set_boost(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(paths) = ctx.stat.boost.clone() else {
        return error(StatusCode::NOT_FOUND, "no_boost", "This computer does not have boost routing.");
    };
    let (on, location) = (v.get("on"), v.get("location"));
    let id = location.and_then(|l| l.as_u64()).and_then(|l| u16::try_from(l).ok());
    if (on.is_none() && location.is_none()) || on.is_some_and(|o| !o.is_boolean()) || location.is_some_and(|l| !l.is_null() && id.is_none()) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_request", "Say whether it is on, or which location to use.");
    }
    let (on, chosen) = (on.and_then(|o| o.as_bool()), location.is_some());
    let _one_at_a_time = ctx.saving.lock().await;
    let r = tokio::task::spawn_blocking(move || {
        if id.is_some_and(|id| !views::boost(&paths).places.iter().any(|p| p.id == id)) {
            return Ok(None);
        }
        let was = crate::boost::wanted(&paths);
        let new = crate::boost::Setting { on: on.unwrap_or(was.on), location: if chosen { id } else { was.location } };
        crate::boost::set_wanted(&paths, new).map(|()| Some(views::boost(&paths)))
    });
    match r.await.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
        Ok(Some(b)) => json(StatusCode::OK, &b),
        Ok(None) => error(StatusCode::NOT_FOUND, "unknown_location", "This location cannot be used."),
        Err(e) => {
            tracing::warn!("the choice about boost routing was not saved: {e}");
            error(StatusCode::CONFLICT, "save_failed", "The choice could not be saved.")
        }
    }
}

/// `POST /local/v1/update`: `{"auto": false}`, `{"install": true}` or `{"check": true}`.
async fn set_update(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auto = v.get("auto").and_then(|o| o.as_bool());
    let says = |k: &str| v.get(k).and_then(|o| o.as_bool()) == Some(true);
    let check = says("check");
    if auto.is_none() && !check && !says("install") {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_request", "Say what to change.");
    }
    let updates = ctx.stat.updates.clone();
    let _one_at_a_time = ctx.saving.lock().await;
    let r = tokio::task::spawn_blocking(move || match auto {
        Some(on) => updates.set_automatic(on),
        None if check => updates.check(),
        None => updates.install(),
    }
    .map(|()| updates.view()))
    .await;
    match r.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
        Ok(u) => json(StatusCode::OK, &u),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::NotFound) => {
            error(StatusCode::NOT_FOUND, "no_update", "There is nothing to install here.")
        }
        Err(e) => {
            tracing::warn!("the choice about updates was not saved: {e}");
            error(StatusCode::CONFLICT, "save_failed", "The choice could not be saved.")
        }
    }
}

/// `POST /local/v1/locations`: `{"automatic": true}`, or
/// `{"automatic": false, "primary": 1, "backup": 2}` with ids from
/// `connections`. Without a backup we pick one.
async fn set_locations(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let id = |key: &str| match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(i) => i.as_u64().and_then(|i| u16::try_from(i).ok()).map(Some).ok_or(()),
    };
    let wanted = match (v.get("automatic").and_then(|a| a.as_bool()), id("primary"), id("backup")) {
        (Some(true), ..) => None,
        (Some(false), Ok(Some(primary)), Ok(backup)) => Some(Wanted { primary, backup }),
        _ => return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_request", "Say which locations to use."),
    };
    let _one_at_a_time = ctx.saving.lock().await;
    match ctx.source.choose_locations(wanted).await {
        Some(Ok(())) => json(
            StatusCode::OK,
            &views::ChoiceV1 {
                automatic: wanted.is_none(),
                primary: wanted.map(|w| w.primary),
                backup: wanted.and_then(|w| w.backup),
            },
        ),
        Some(Err(ChooseError::Unknown)) => error(StatusCode::NOT_FOUND, "unknown_location", "This location cannot be used."),
        Some(Err(ChooseError::SamePlace)) => {
            error(StatusCode::UNPROCESSABLE_ENTITY, "same_place", "The backup must be in another place than the main location.")
        }
        Some(Err(ChooseError::NotSaved)) => error(StatusCode::CONFLICT, "save_failed", "The choice could not be saved."),
        None => error(StatusCode::SERVICE_UNAVAILABLE, "stopping", "Overlobby is stopping."),
    }
}

/// `POST /local/v1/bug-report`: `{"message": "...", "page": "/connection"}`.
/// The agent may be in trouble, so what it cannot find out is left out.
async fn bug_report(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let text = |key: &str| v.get(key).and_then(|t| t.as_str()).unwrap_or("").trim().to_string();
    let (message, page) = (text("message"), text("page"));
    if message.is_empty() || message.encode_utf16().count() > bugreport::MAX_MESSAGE {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "bad_message", "Say what went wrong, in at most 2000 characters.");
    }
    let _one_at_a_time = ctx.reporting.lock().await;
    let snapshot = tokio::time::timeout(Duration::from_secs(5), ctx.source.snapshot()).await.ok().flatten();
    let doctor = ctx.doctor.clone();
    let checks = tokio::task::spawn_blocking(move || doctor()).await.unwrap_or_default();
    let claim = ctx.claim.view();
    let (stat, key, api_url) = (ctx.stat.clone(), ctx.claim.identity.public(), ctx.claim.api_url());
    let (events, _) = ctx.events.since(0, crate::local::events::CAPACITY);
    let sent = tokio::task::spawn_blocking(move || {
        let report = bugreport::Report {
            message: &message,
            page: &page,
            public_key: key.to_base64(),
            snapshot: snapshot.as_ref(),
            stat: &stat,
            // Not the pairing code, which still works.
            claim: serde_json::json!({ "state": claim.state, "error": claim.error }),
            events,
            checks,
        };
        let http = crate::api::UreqHttp::new(Duration::from_secs(30));
        bugreport::send(&http, api_url.as_deref(), &bugreport::build(&report))
    });
    match sent.await {
        Ok(Ok(id)) => {
            tracing::info!("bug report {id} sent from the app");
            json(StatusCode::CREATED, &serde_json::json!({ "id": id }))
        }
        Ok(Err(e)) => {
            tracing::warn!("the bug report was not sent: {e:?}");
            match e {
                SendError::NoApiUrl => error(StatusCode::CONFLICT, "no_api_url", "The host app does not know our servers' address."),
                SendError::Unreachable(_) => error(StatusCode::BAD_GATEWAY, "no_internet", "Our servers cannot be reached."),
                SendError::Busy => error(StatusCode::BAD_GATEWAY, "busy", "Too many reports."),
                SendError::Refused(_) => error(StatusCode::BAD_GATEWAY, "refused", "Our servers did not take the report."),
            }
        }
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "report_failed", "The report could not be made."),
    }
}

/// `GET /local/v1/website`: whether our website answers this computer. Asked
/// only while no location can be reached: then it tells a network that blocks
/// us from one without internet.
async fn website(ctx: &Ctx) -> Resp {
    let Some(base) = ctx.claim.api_url().and_then(|u| crate::api::check_base_url(&u).ok()) else {
        return error(StatusCode::CONFLICT, "no_api_url", "The host app does not know our servers' address.");
    };
    let _one_at_a_time = ctx.website_busy.lock().await;
    let asked = tokio::task::spawn_blocking(move || {
        use crate::api::Http;
        crate::api::UreqHttp::new(Duration::from_secs(5)).get(&format!("{base}/healthz"), None)
    });
    let reachable = matches!(asked.await, Ok(Ok(r)) if r.status == 200);
    json(StatusCode::OK, &serde_json::json!({ "reachable": reachable }))
}

async fn api(ctx: &Ctx, method: &Method, uri: &hyper::Uri, body: Incoming) -> Resp {
    let path = uri.path();
    match (method.clone(), path) {
        (Method::GET | Method::HEAD, "/local/v1/status") => match snapshot(ctx).await {
            Ok(s) => json(StatusCode::OK, &views::status(&s, &ctx.stat)),
            Err(r) => r,
        },
        (Method::GET | Method::HEAD, "/local/v1/servers") => match snapshot(ctx).await {
            Ok(s) => json(StatusCode::OK, &views::servers(&s)),
            Err(r) => r,
        },
        (Method::GET | Method::HEAD, "/local/v1/connections") => match snapshot(ctx).await {
            Ok(s) => json(StatusCode::OK, &views::connections(&s)),
            Err(r) => r,
        },
        (Method::GET | Method::HEAD, "/local/v1/games") => {
            let (website, game_host) = (ctx.claim.website(), ctx.stat.game_host.clone());
            match tokio::task::spawn_blocking(move || crate::local::games::games(website, game_host.as_deref())).await {
                Ok(g) => json(StatusCode::OK, &g),
                Err(_) => error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "games_failed",
                    "The list of games could not be read.",
                ),
            }
        }
        (Method::GET | Method::HEAD, "/local/v1/events") => {
            let after = query_u64(uri, "after").unwrap_or(0);
            let limit = query_u64(uri, "limit").unwrap_or(200).min(200) as usize;
            let (events, last_seq) = ctx.events.since(after, limit);
            json(StatusCode::OK, &EventsV1 { events, last_seq })
        }
        (Method::GET | Method::HEAD, "/local/v1/website") => website(ctx).await,
        (Method::GET | Method::HEAD, "/local/v1/doctor") => {
            let _one_at_a_time = ctx.doctor_busy.lock().await;
            let d = ctx.doctor.clone();
            match tokio::task::spawn_blocking(move || d()).await {
                Ok(checks) => json(
                    StatusCode::OK,
                    &DoctorV1 {
                        ran_at_unix_ms: crate::time::unix_ms(std::time::SystemTime::now()),
                        checks,
                    },
                ),
                Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "doctor_failed", "The checks could not run."),
            }
        }
        (Method::GET | Method::HEAD, "/local/v1/claim") => json(StatusCode::OK, &ctx.claim.view()),
        (Method::POST, "/local/v1/claim") => {
            let v = match read_json(body).await {
                Ok(v) => v,
                Err(r) => return r,
            };
            let name = v.get("device_name").and_then(|n| n.as_str()).map(String::from);
            match ctx.claim.start(name) {
                Ok(view) => json(StatusCode::ACCEPTED, &view),
                Err(StartError::AlreadySetUp) => error(StatusCode::CONFLICT, "already_set_up", "This PC is already set up."),
            }
        }
        (Method::GET | Method::HEAD, "/local/v1/servers/players") => {
            let limit = query_u64(uri, "limit").unwrap_or(50).min(200) as usize;
            match ctx.source.history(query_u64(uri, "id").unwrap_or(0), limit).await {
                Some(h) => json(StatusCode::OK, &h),
                None => stopping(),
            }
        }
        (Method::POST, "/local/v1/servers/port") => set_port(ctx, body).await,
        (Method::POST, "/local/v1/servers/proxy-protocol") => set_proxy(ctx, body).await,
        (Method::POST, "/local/v1/boost") => set_boost(ctx, body).await,
        (Method::POST, "/local/v1/update") => set_update(ctx, body).await,
        (Method::POST, "/local/v1/locations") => set_locations(ctx, body).await,
        (Method::POST, "/local/v1/bug-report") => bug_report(ctx, body).await,
        (Method::POST, "/local/v1/claim/cancel") => json(StatusCode::OK, &ctx.claim.cancel()),
        (_, "/local/v1/status" | "/local/v1/servers" | "/local/v1/connections" | "/local/v1/games" | "/local/v1/events" | "/local/v1/doctor" | "/local/v1/website")
        | (_, "/local/v1/claim" | "/local/v1/claim/cancel")
        | (_, "/local/v1/servers/players")
        | (_, "/local/v1/servers/port" | "/local/v1/servers/proxy-protocol" | "/local/v1/boost" | "/local/v1/update" | "/local/v1/bug-report" | "/local/v1/locations") => {
            error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Not allowed here.")
        }
        _ => error(StatusCode::NOT_FOUND, "not_found", "No such thing."),
    }
}

async fn session(ctx: &Ctx, body: Incoming) -> Resp {
    let v = match read_json(body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ticket = v.get("ticket").and_then(|t| t.as_str()).unwrap_or("");
    if ctx.take_ticket(ticket) {
        json(StatusCode::OK, &serde_json::json!({ "token": ctx.new_session() }))
    } else {
        error(
            StatusCode::UNAUTHORIZED,
            "ticket_used",
            "This link was already used or is too old. Run overlobby open to get a new one.",
        )
    }
}

fn file(method: &Method, path: &str) -> Resp {
    let Some(a) = assets::get(path) else {
        return error(StatusCode::NOT_FOUND, "not_found", "No such page.");
    };
    let body = if *method == Method::HEAD { Bytes::new() } else { Bytes::from_static(a.body) };
    let mut r = Response::new(Full::new(body));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(a.content_type));
    if a.immutable {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    }
    r
}

pub async fn handle(ctx: Arc<Ctx>, req: Request<Incoming>, peer: SocketAddr) -> Resp {
    let (parts, body) = req.into_parts();
    let r = match gate(&ctx, &parts.method, &parts.uri, &parts.headers, peer.ip()) {
        Err(r) => r,
        Ok(Access::Static) => file(&parts.method, parts.uri.path()),
        Ok(Access::Session) => session(&ctx, body).await,
        Ok(Access::Api) => api(&ctx, &parts.method, &parts.uri, body).await,
    };
    secure(r)
}

/// Serves until the listener fails or the task is aborted.
pub async fn serve(listener: TcpListener, ctx: Arc<Ctx>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("local app: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| {
                let ctx = ctx.clone();
                async move { Ok::<_, Infallible>(handle(ctx, req, peer).await) }
            });
            let mut b = http1::Builder::new();
            // Also the idle limit: hyper starts this clock whenever it waits
            // for the next request on a kept-alive connection.
            b.timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(32 * 1024)
                .keep_alive(true);
            let conn = b.serve_connection(TokioIo::new(stream), svc);
            tokio::pin!(conn);
            // A client that keeps asking, or asks and never reads the
            // answers, would otherwise keep its slot for good: after
            // CONN_LIFETIME the answer under way is finished and the
            // connection closed, and after CONN_GRACE more it is cut.
            tokio::select! {
                _ = conn.as_mut() => return,
                () = tokio::time::sleep(CONN_LIFETIME) => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(CONN_GRACE, conn).await;
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};


    use crate::paths::Paths;

    pub const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[derive(Default)]
    struct Fixed(Snapshot, Arc<Mutex<Vec<(u64, String)>>>);
    impl Source for Fixed {
        fn snapshot(&self) -> SnapshotFuture {
            let s = self.0.clone();
            Box::pin(async move { Some(s) })
        }
        fn set_local(&self, id: u64, target: LocalTarget) -> DoneFuture {
            self.1.lock().unwrap().push((id, target.to_string()));
            Box::pin(async { true })
        }
        fn set_proxy(&self, id: u64, to: ProxySetting) -> DoneFuture {
            let (key, value) = to.key_value();
            self.1.lock().unwrap().push((id, format!("{key}={value}")));
            Box::pin(async { true })
        }
        fn set_extra(&self, id: u64, profile: String, port: u16) -> DoneFuture {
            self.1.lock().unwrap().push((id, format!("{profile}={port}")));
            Box::pin(async { true })
        }
        fn history(&self, id: u64, limit: usize) -> HistoryFuture {
            Box::pin(async move { Some(HistoryV1 { days: id, total: limit, ..Default::default() }) })
        }
        fn choose_locations(&self, to: Option<Wanted>) -> ChosenFuture {
            let r = match to {
                Some(w) if w.primary > 2 => Err(ChooseError::Unknown),
                Some(w) if w.backup == Some(w.primary) => Err(ChooseError::SamePlace),
                _ => Ok(()),
            };
            self.1.lock().unwrap().push((0, format!("{to:?}")));
            Box::pin(async move { Some(r) })
        }
    }

    fn paths() -> Paths {
        let d = std::env::temp_dir().join(format!("overlobby-local-srv-{}", std::process::id()));
        Paths {
            config: d.join("agent.toml"),
            state: d.join("state"),
            runtime: d.join("run"),
        }
    }

    fn snapshot() -> Snapshot {
        let mut s = Snapshot::default();
        s.status.state = "serving".into();
        s.status.agent_version = "0.0.0".into();
        s
    }

    /// A server context with one session, whose token is [`TOKEN`].
    fn ctx(port: u16) -> Ctx {
        let events = EventLog::new();
        let c = Ctx::new(
            port,
            Arc::new(Fixed(snapshot(), Default::default())),
            Static {
                device_name: "alex-pc".into(),
                port,
                ..Default::default()
            },
            events.clone(),
            ClaimFlow::new(paths(), None, crate::claim::test_key(1), events, Arc::default(), Arc::new(|_| {})),
            Arc::new(Vec::new),
        );
        c.sessions.lock().unwrap().push((TOKEN.into(), Instant::now()));
        c
    }

    /// Starts a real server on an ephemeral loopback port.
    async fn start() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(serve(l, Arc::new(ctx(port))));
        port
    }

    /// Sends raw HTTP/1.1 and returns (status, headers text, body).
    fn raw(port: u16, request: &str) -> (u16, String, String) {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        (status, head.to_ascii_lowercase(), body.to_string())
    }

    fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
        raw(port, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{extra}\r\n"))
    }

    fn post(port: u16, path: &str, extra: &str, body: &str) -> (u16, String, String) {
        raw(
            port,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n{body}",
                body.len()
            ),
        )
    }

    fn auth() -> String {
        format!("Authorization: Bearer {TOKEN}\r\n")
    }

    async fn run<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    #[tokio::test]
    async fn static_page_loads_with_strict_headers() {
        let port = start().await;
        let (st, head, body) = run(move || get(port, "/", "")).await;
        assert_eq!(st, 200);
        assert!(body.contains("<html"), "{body}");
        assert!(head.contains("content-security-policy: default-src 'none'; script-src 'self'"), "{head}");
        for h in [
            "x-frame-options: deny",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "cache-control: no-store",
        ] {
            assert!(head.contains(h), "missing {h}: {head}");
        }
        assert!(!head.contains("access-control-"), "no CORS headers ever: {head}");
        // App routes get the page; unknown files do not.
        assert_eq!(run(move || get(port, "/connection", "")).await.0, 200);
        assert_eq!(run(move || get(port, "/missing.js", "")).await.0, 404);
    }

    #[tokio::test]
    async fn hostile_host_headers_are_refused() {
        let port = start().await;
        for host in ["evil.example", "evil.example:80", &format!("attacker.test:{port}"), "127.0.0.1", "127.0.0.1:1", ""] {
            let req = format!("GET /local/v1/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{}\r\n", auth());
            let (st, _, body) = run(move || raw(port, &req)).await;
            assert_eq!(st, 421, "Host {host:?} must be refused: {body}");
            assert!(body.contains("wrong_host"));
            // The static page too: a rebinding page must not even load it.
            let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            assert_eq!(run(move || raw(port, &req)).await.0, 421);
        }
        // Two Host headers.
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example\r\nConnection: close\r\n\r\n");
        assert_ne!(run(move || raw(port, &req)).await.0, 200);
        // Absolute-form target naming another host.
        let req = format!("GET http://evil.example/local/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{}\r\n", auth());
        assert_eq!(run(move || raw(port, &req)).await.0, 400);
        // localhost is fine, in any case.
        let req = format!("GET /local/v1/status HTTP/1.1\r\nHost: LocalHost:{port}\r\nConnection: close\r\n{}\r\n", auth());
        assert_eq!(run(move || raw(port, &req)).await.0, 200);
    }

    #[tokio::test]
    async fn api_needs_the_token() {
        let port = start().await;
        let (st, _, body) = run(move || get(port, "/local/v1/status", "")).await;
        assert_eq!(st, 401, "{body}");
        assert!(!body.contains(TOKEN));
        let wrong = format!("Authorization: Bearer {}\r\n", "f".repeat(64));
        assert_eq!(run(move || get(port, "/local/v1/status", &wrong)).await.0, 401);
        let short = format!("Authorization: Bearer {}\r\n", &TOKEN[..63]);
        assert_eq!(run(move || get(port, "/local/v1/status", &short)).await.0, 401);
        let basic = format!("Authorization: Basic {TOKEN}\r\n");
        assert_eq!(run(move || get(port, "/local/v1/status", &basic)).await.0, 401);
        // The token in the query string is not accepted.
        assert_eq!(
            run(move || get(port, &format!("/local/v1/status?token={TOKEN}"), ""))
                .await
                .0,
            401
        );
        for path in [
            "/local/v1/servers",
            "/local/v1/connections",
            "/local/v1/games",
            "/local/v1/events",
            "/local/v1/doctor",
            "/local/v1/claim",
        ] {
            assert_eq!(run(move || get(port, path, "")).await.0, 401, "{path}");
        }
        let (st, head, body) = run(move || get(port, "/local/v1/status", &auth())).await;
        assert_eq!(st, 200, "{body}");
        assert!(head.contains("application/json") && head.contains("cache-control: no-store"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["state"], "not_set_up");
        assert_eq!(v["this_pc"]["name"], "alex-pc");
        assert!(!body.contains(TOKEN), "the token is never echoed");
    }

    #[tokio::test]
    async fn cross_origin_requests_are_refused() {
        let port = start().await;
        let a = auth();
        // Cross-origin POST, even with the token (a stolen token used from a web page).
        let h = format!("{a}Origin: https://evil.example\r\nContent-Type: application/json\r\n");
        let (st, head, body) = run(move || post(port, "/local/v1/claim", &h, "{}")).await;
        assert_eq!(st, 403, "{body}");
        assert!(!head.contains("access-control-"));
        // POST without Origin.
        let h = format!("{a}Content-Type: application/json\r\n");
        assert_eq!(run(move || post(port, "/local/v1/claim", &h, "{}")).await.0, 403);
        // A "simple" cross-site form post: no JSON content type.
        let h = format!("{a}Origin: http://127.0.0.1:{port}\r\nContent-Type: text/plain\r\n");
        assert_eq!(run(move || post(port, "/local/v1/claim", &h, "{}")).await.0, 415);
        // Cross-site GET with the token (Sec-Fetch-Site / Origin).
        let h = format!("{a}Sec-Fetch-Site: cross-site\r\n");
        assert_eq!(run(move || get(port, "/local/v1/status", &h)).await.0, 403);
        let h = format!("{a}Origin: http://localhost.evil.example:{port}\r\n");
        assert_eq!(run(move || get(port, "/local/v1/status", &h)).await.0, 403);
        let h = format!("{a}Origin: null\r\n");
        assert_eq!(run(move || get(port, "/local/v1/status", &h)).await.0, 403);
        // Preflight is never approved.
        let req = format!(
            "OPTIONS /local/v1/claim HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n"
        );
        let (st, head, _) = run(move || raw(port, &req)).await;
        assert_eq!(st, 405);
        assert!(!head.contains("access-control-"));
        // The same POST from our own page works.
        let h = format!("{a}Origin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n");
        let (st, _, body) = run(move || post(port, "/local/v1/claim", &h, "{}")).await;
        assert_eq!(st, 202, "{body}");
        assert!(body.contains("no_api_url"), "{body}");
    }

    /// The ticket in a link the agent made.
    fn ticket(c: &Ctx) -> String {
        let l = c.new_link();
        super::super::open::parse_link(&l).unwrap().1.to_string()
    }

    #[tokio::test]
    async fn tickets_are_single_use_and_give_sessions_of_their_own() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let c = Arc::new(ctx(port));
        tokio::spawn(serve(l, c.clone()));
        let origin = format!("Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n");
        let exchange = |headers: String, ticket: String| run(move || post(port, "/local/v1/session", &headers, &format!("{{\"ticket\":\"{ticket}\"}}")));
        let status = |token: String| run(move || get(port, "/local/v1/status", &format!("Authorization: Bearer {token}\r\n")));
        let token_of = |body: &str| serde_json::from_str::<serde_json::Value>(body).unwrap()["token"].as_str().unwrap().to_string();

        // Tickets come from the agent itself, not from the API.
        let h = format!("{}{origin}", auth());
        assert_eq!(run(move || post(port, "/local/v1/tickets", &h, "{}")).await.0, 404);

        let t = ticket(&c);
        // The exchange needs our Origin.
        let evil = "Origin: https://evil.example\r\nContent-Type: application/json\r\n".to_string();
        assert_eq!(exchange(evil, t.clone()).await.0, 403);
        let (st, _, body) = exchange(origin.clone(), t.clone()).await;
        assert_eq!(st, 200, "{body}");
        let first = token_of(&body);
        assert!(crate::local::valid_token(&first) && first != TOKEN && first != t);
        assert_eq!(exchange(origin.clone(), t).await.0, 401, "a ticket works once");
        assert_eq!(exchange(origin.clone(), String::new()).await.0, 401);
        assert_eq!(status(first.clone()).await.0, 200);

        // Each page has its own session.
        let (_, _, body) = exchange(origin.clone(), ticket(&c)).await;
        let second = token_of(&body);
        assert_ne!(first, second);
        assert_eq!(status(second).await.0, 200);
        assert_eq!(status(first.clone()).await.0, 200);

        // A restarted agent knows none of them.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let again = l.local_addr().unwrap().port();
        tokio::spawn(serve(l, Arc::new(Ctx { sessions: Mutex::new(Vec::new()), ..ctx(again) })));
        let req = format!("GET /local/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{again}\r\nAuthorization: Bearer {first}\r\nConnection: close\r\n\r\n");
        assert_eq!(run(move || raw(again, &req)).await.0, 401);
    }

    #[test]
    fn sessions_are_bounded_and_end_when_unused() {
        let c = ctx(1);
        let tokens: Vec<String> = (0..MAX_SESSIONS).map(|_| c.new_session()).collect();
        assert_eq!(c.sessions.lock().unwrap().len(), MAX_SESSIONS);
        // TOKEN was used longest ago, so it makes way, and only it.
        assert!(!c.token_ok(TOKEN));
        assert!(tokens.iter().all(|t| c.token_ok(t)));
        // Using one keeps it; the one unused longest goes next.
        assert!(c.token_ok(&tokens[0]));
        c.new_session();
        assert!(c.token_ok(&tokens[0]) && !c.token_ok(&tokens[1]));
        // A day without use ends a session.
        let old = Instant::now().checked_sub(SESSION_IDLE + Duration::from_secs(1)).unwrap();
        c.sessions.lock().unwrap().iter_mut().for_each(|s| s.1 = old);
        assert!(!c.token_ok(&tokens[0]));
        assert!(c.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_body_that_never_comes_ends_the_request() {
        let port = start().await;
        let (st, _, body) = run(move || {
            let h = format!("{}Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n", auth());
            // Says 10 bytes, sends none.
            raw(port, &format!("POST /local/v1/claim HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: 10\r\n{h}\r\n"))
        })
        .await;
        assert_eq!(st, 408, "{body}");
    }

    /// A connection that keeps asking, or asks and never reads, gives its
    /// slot back.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_connection_keeps_its_slot() {
        let port = start().await;
        let most = CONN_LIFETIME + CONN_GRACE + Duration::from_secs(3);
        // Busy: a request every 300 ms, each answered.
        let busy = run(move || {
            let t = Instant::now();
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 64 << 10];
            loop {
                if s.write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).is_err() {
                    break;
                }
                // Enough to have the answer, or the end.
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => std::thread::sleep(Duration::from_millis(300)),
                }
                assert!(t.elapsed() < Duration::from_secs(30));
            }
            t.elapsed()
        });
        // Never reads: asks until its answers fill every buffer.
        let deaf = run(move || {
            let t = Instant::now();
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let chunk = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").repeat(1000);
            while s.write_all(chunk.as_bytes()).is_ok() {
                assert!(t.elapsed() < Duration::from_secs(30), "never cut");
            }
            t.elapsed()
        });
        let (busy, deaf) = (busy.await, deaf.await);
        assert!(busy >= CONN_LIFETIME && busy < most, "{busy:?}");
        assert!(deaf < most, "{deaf:?}");
    }

    /// The server needs no runtime of the caller's, and stops with its handle.
    #[test]
    fn runs_on_a_thread_of_its_own() {
        let events = EventLog::new();
        let running = crate::local::start(crate::local::Setup {
            cfg: crate::config::LocalUiConfig { port: 0, ..Default::default() },
            paths: paths(),
            game_host: None,
            api_url: None,
            update: crate::config::UpdateConfig::default(),
            identity: crate::claim::test_key(1),
            events,
            source: Arc::new(Fixed(snapshot(), Default::default())),
            paired: Arc::default(),
            on_claimed: Arc::new(|_| {}),
        })
        .unwrap();
        let port = running.port;
        assert_eq!(get(port, "/", "").0, 200);
        let t = ticket(&running.ctx);
        let origin = format!("Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n");
        let (st, _, body) = post(port, "/local/v1/session", &origin, &format!("{{\"ticket\":\"{t}\"}}"));
        assert_eq!(st, 200, "{body}");
        let token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["token"].as_str().unwrap().to_string();
        // Live state comes from the source, answered on the server's runtime.
        let (st, _, body) = get(port, "/local/v1/status", &format!("Authorization: Bearer {token}\r\n"));
        assert_eq!(st, 200, "{body}");
        running.stop();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err(), "the port is closed");
    }

    #[tokio::test]
    async fn a_bug_report_is_sent() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let api = crate::api::testserver::start(vec![(201, vec![], b"{\"id\":7}".to_vec())]);
        let mut c = ctx(port);
        c.claim = ClaimFlow::new(paths(), Some(api.url.clone()), crate::claim::test_key(1), c.events.clone(), Arc::default(), Arc::new(|_| {}));
        tokio::spawn(serve(l, Arc::new(c)));
        let own = format!("Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n");
        let send = |h: String, body: String| run(move || post(port, "/local/v1/bug-report", &h, &body));
        let good = format!("{}{own}", auth());
        assert_eq!(send(own, r#"{"message":"x"}"#.into()).await.0, 401);
        for bad in ["{}".to_string(), r#"{"message":"  "}"#.into(), format!(r#"{{"message":"{}"}}"#, "x".repeat(2001))] {
            assert_eq!(send(good.clone(), bad).await.0, 422);
        }
        let (st, _, body) = send(good.clone(), r#"{"message":"It broke","page":"/connection"}"#.into()).await;
        assert_eq!((st, body.as_str()), (201, r#"{"id":7}"#));
        let seen = api.seen.lock().unwrap()[0].body.clone();
        let v: serde_json::Value = serde_json::from_slice(&seen).unwrap();
        assert_eq!((v["message"].as_str(), v["page"].as_str()), (Some("It broke"), Some("/connection")));
        assert_eq!(v["data"]["app"]["this_pc"]["name"], "alex-pc");
        assert!(!String::from_utf8(seen).unwrap().contains(TOKEN));
        // Nobody answers there any more.
        let (st, _, body) = send(good, r#"{"message":"It broke"}"#.into()).await;
        assert_eq!(st, 502);
        assert!(body.contains("no_internet"), "{body}");
    }

    #[tokio::test]
    async fn a_port_is_saved_then_used() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("overlobby-set-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("agent.toml");
        let mut s = snapshot();
        s.status.tunnels = vec![crate::tunnels::TunnelView {
            tunnel_id: 7,
            proto: "udp".into(),
            public: Some("198.51.100.1:30001".into()),
            port_count: 4,
            hostname_routed: false,
            label: "cozy-otter".into(),
            domain: "example.gg".into(),
            profile: "generic-udp".into(),
            mesh: false,
            proxy_v2_hint: false,
            proxy: Default::default(),
            extra: false,
            local: None,
            note: Some("no local target set".into()),
        }];
        let voice = crate::tunnels::TunnelView { profile: "generic-tcp".into(), proto: "tcp".into(), port_count: 1, extra: true, ..s.status.tunnels[0].clone() };
        s.status.tunnels.push(voice);
        let set = Arc::new(Mutex::new(Vec::new()));
        let mut c = ctx(port);
        c.source = Arc::new(Fixed(s, set.clone()));
        c.stat.config_path = file.clone();
        let events = c.events.clone();
        tokio::spawn(serve(l, Arc::new(c)));
        let own = format!("Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n");
        let send = |h: String, body: String| run(move || post(port, "/local/v1/servers/port", &h, &body));
        let good = format!("{}{own}", auth());
        let body = r#"{"id":"7","port":25566}"#.to_string();

        // The token and our own origin are needed, as for every change.
        assert_eq!(send(own.clone(), body.clone()).await.0, 401);
        let evil = format!("{}Origin: https://evil.example\r\nContent-Type: application/json\r\n", auth());
        assert_eq!(send(evil, body.clone()).await.0, 403);
        // Only servers that are here, and only a port: a host is not taken.
        for (b, status, code) in [
            (r#"{"id":"8","port":25566}"#.to_string(), 404, "unknown_server"),
            (r#"{"port":25566}"#.to_string(), 404, "unknown_server"),
            (r#"{"id":"7","port":0}"#.to_string(), 422, "bad_port"),
            (r#"{"id":"7","port":65536}"#.to_string(), 422, "bad_port"),
            (r#"{"id":"7","port":"192.168.1.1:22"}"#.to_string(), 422, "bad_port"),
            // Four ports do not fit above 65532.
            (r#"{"id":"7","port":65533}"#.to_string(), 422, "bad_port"),
            (format!(r#"{{"id":"7","port":{}}}"#, port - 1), 422, "own_port"),
            (format!(r#"{{"id":"7","extra":"generic-tcp","port":{port}}}"#), 422, "own_port"),
            (r#"{"id":"7","extra":"generic-tcp","port":0}"#.to_string(), 422, "bad_port"),
            // Only an extra the website gave it.
            (r#"{"id":"7","extra":"generic-udp","port":1}"#.to_string(), 404, "unknown_extra"),
            (r#"{"id":"7","extra":7,"port":1}"#.to_string(), 404, "unknown_extra"),
        ] {
            let (st, _, got) = send(good.clone(), b.clone()).await;
            assert_eq!(st, status, "{b}: {got}");
            assert!(got.contains(code), "{b}: {got}");
        }
        assert!(set.lock().unwrap().is_empty() && !file.exists(), "nothing changed so far");

        let (st, _, got) = send(good.clone(), body.clone()).await;
        assert_eq!((st, got.as_str()), (200, r#"{"id":"7","local_target":"127.0.0.1:25566"}"#));
        assert_eq!(*set.lock().unwrap(), vec![(7, "127.0.0.1:25566".to_string())]);
        assert!(std::fs::read_to_string(&file).unwrap().contains("127.0.0.1:25566"));
        assert_eq!(events.since(0, 10).0.last().unwrap().kind, "port_changed");

        // An extra port of it has a local port of its own.
        let (st, _, got) = send(good.clone(), r#"{"id":"7","extra":"generic-tcp","port":65535}"#.into()).await;
        assert_eq!((st, got.as_str()), (200, r#"{"extra":"generic-tcp","id":"7","port":65535}"#));
        assert_eq!(set.lock().unwrap().pop(), Some((7, "generic-tcp=65535".to_string())));
        assert!(std::fs::read_to_string(&file).unwrap().contains("extra_ports = { generic-tcp = 65535 }"));

        // PROXY protocol: only a transport the server has, in a version it can use.
        let proxy = |h: String, body: &str| {
            let body = body.to_string();
            run(move || post(port, "/local/v1/servers/proxy-protocol", &h, &body))
        };
        assert_eq!(proxy(own.clone(), r#"{"id":"7","udp":"v2"}"#).await.0, 401);
        for (b, status, code) in [
            (r#"{"id":"8","udp":"v2"}"#, 404, "unknown_server"),
            (r#"{"id":"7","tcp":"v2"}"#, 422, "bad_proxy_protocol"),
            (r#"{"id":"7","udp":"v1"}"#, 422, "bad_proxy_protocol"),
            (r#"{"id":"7"}"#, 422, "bad_proxy_protocol"),
        ] {
            let (st, _, got) = proxy(good.clone(), b).await;
            assert_eq!(st, status, "{b}: {got}");
            assert!(got.contains(code), "{b}: {got}");
        }
        assert_eq!(set.lock().unwrap().len(), 1);
        let (st, _, got) = proxy(good.clone(), r#"{"id":"7","udp":"v2"}"#).await;
        assert_eq!((st, got.as_str()), (200, r#"{"id":"7","proxy_protocol":{"udp":"v2"}}"#));
        assert_eq!(set.lock().unwrap().pop(), Some((7, "proxy_protocol_udp=v2".to_string())));
        assert!(std::fs::read_to_string(&file).unwrap().contains("proxy_protocol_udp = \"v2\""));
        assert_eq!(events.since(0, 10).0.last().unwrap().kind, "proxy_changed");

        let a = auth();
        assert!(run(move || get(port, "/local/v1/servers/players?id=7&limit=3", &a)).await.2.starts_with(r#"{"days":7,"total":3,"#));

        // A file it cannot change: the running agent keeps the old port too.
        std::fs::write(&file, "log_level = nonsense").unwrap();
        let (st, _, got) = send(good, body).await;
        assert_eq!(st, 409, "{got}");
        assert!(got.contains("settings_broken") && set.lock().unwrap().len() == 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn asks_the_website_only_where_it_knows_it() {
        let port = start().await;
        let (st, _, body) = run(move || get(port, "/local/v1/website", &auth())).await;
        assert_eq!(st, 409, "{body}");
        assert_eq!(run(move || get(port, "/local/v1/website", "")).await.0, 401);
    }

    #[tokio::test]
    async fn unknown_path_and_wrong_method() {
        let port = start().await;
        let (st, _, body) = run(move || get(port, "/local/v1/doctor", &auth())).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(run(move || get(port, "/local/v1/nope", &auth())).await.0, 404);
        let h = format!("{}Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n", auth());
        assert_eq!(run(move || post(port, "/local/v1/status", &h, "{}")).await.0, 405);
    }

    #[tokio::test]
    async fn oversized_body_is_refused() {
        let port = start().await;
        let h = format!("{}Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n", auth());
        let big = format!("{{\"device_name\":\"{}\"}}", "x".repeat(MAX_BODY));
        assert_eq!(run(move || post(port, "/local/v1/claim", &h, &big)).await.0, 413);
    }

    #[test]
    fn non_loopback_peer_is_refused() {
        let c = ctx(1);
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:1"));
        let uri: hyper::Uri = "/".parse().unwrap();
        assert!(gate(&c, &Method::GET, &uri, &h, "192.168.1.5".parse().unwrap()).is_err());
        assert_eq!(gate(&c, &Method::GET, &uri, &h, "127.0.0.1".parse().unwrap()).ok(), Some(Access::Static));
    }

    /// Browsers leave `:80` out of Host and Origin.
    #[test]
    fn port_80_answers_without_the_port() {
        let ask = |port: u16, host: &'static str, origin: Option<&'static str>| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_static(host));
            if let Some(o) = origin {
                h.insert(header::ORIGIN, HeaderValue::from_static(o));
            }
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {TOKEN}")).unwrap());
            let uri: hyper::Uri = "/local/v1/status".parse().unwrap();
            gate(&ctx(port), &Method::GET, &uri, &h, "127.0.0.1".parse().unwrap()).ok()
        };
        for host in ["127.0.0.1", "localhost", "127.0.0.1:80", "LOCALHOST"] {
            assert_eq!(ask(80, host, None), Some(Access::Api), "{host}");
        }
        assert_eq!(ask(80, "127.0.0.1", Some("http://127.0.0.1")), Some(Access::Api));
        assert_eq!(ask(80, "localhost", Some("http://localhost:80")), Some(Access::Api));
        assert_eq!(ask(80, "evil.example", None), None);
        assert_eq!(ask(80, "127.0.0.1", Some("http://evil.example")), None);
        // On any other port the port is needed.
        assert_eq!(ask(8080, "127.0.0.1", None), None);
        assert_eq!(ask(8080, "127.0.0.1:8080", Some("http://127.0.0.1")), None);
    }

    #[test]
    fn token_compare() {
        let c = ctx(1);
        assert!(c.token_ok(TOKEN));
        assert!(!c.token_ok(""));
        assert!(!c.token_ok(&TOKEN[1..]));
        assert!(!c.token_ok(&format!("{TOKEN}0")));
    }

    #[tokio::test]
    async fn locations_are_chosen_by_id() {
        let port = start().await;
        for (body, status, says) in [
            (r#"{"automatic":false,"primary":1,"backup":2}"#, 200, r#"{"automatic":false,"primary":1,"backup":2}"#),
            (r#"{"automatic":false,"primary":1}"#, 200, r#""backup":null"#),
            (r#"{"automatic":true}"#, 200, r#"{"automatic":true,"primary":null,"backup":null}"#),
            (r#"{"automatic":false,"primary":9}"#, 404, "unknown_location"),
            (r#"{"automatic":false,"primary":1,"backup":1}"#, 422, "same_place"),
            (r#"{"automatic":false}"#, 422, "bad_request"),
            (r#"{"automatic":false,"primary":70000}"#, 422, "bad_request"),
            (r#"{"automatic":false,"primary":1,"backup":"x"}"#, 422, "bad_request"),
            (r#"{"primary":1}"#, 422, "bad_request"),
        ] {
            let h = format!("{}Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n", auth());
            let (st, _, got) = run(move || post(port, "/local/v1/locations", &h, body)).await;
            assert_eq!(st, status, "{body}: {got}");
            assert!(got.contains(says), "{body}: {got}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn boost_routing_is_switched_where_it_exists() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let d = std::env::temp_dir().join(format!("overlobby-local-boost-{}", std::process::id()));
        let p = Paths { config: d.join("agent.toml"), state: d.join("state"), runtime: d.join("run") };
        std::fs::create_dir_all(&p.state).unwrap();
        let mut c = ctx(port);
        c.stat.boost = Some(p.clone());
        tokio::spawn(serve(l, Arc::new(c)));
        let call = |port: u16, first: &str, body: &str| {
            raw(port, &format!("{first} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()))
        };
        let (status, _, body) = call(port, "POST /local/v1/boost", r#"{"on":false}"#);
        assert_eq!((status, body.contains(r#""state":"off""#)), (200, true), "{body}");
        assert!(!crate::boost::wanted(&p).on);
        assert!(call(port, "GET /local/v1/status", "").2.contains(r#""boost":{"on":false"#));
        for bad in ["{}", r#"{"on":1}"#, r#"{"location":"fra"}"#, r#"{"location":-1}"#, r#"{"location":70000}"#] {
            assert_eq!(call(port, "POST /local/v1/boost", bad).0, 422, "{bad}");
        }

        // A location: one that is there, kept when it is switched, and given back.
        std::fs::create_dir_all(p.boost()).unwrap();
        std::fs::write(p.boost().join("status.json"), r#"{"state":"on","places":[{"id":5,"name":"fra1","ping_ms":18}]}"#).unwrap();
        assert_eq!(call(port, "POST /local/v1/boost", r#"{"on":true}"#).0, 200);
        assert_eq!(call(port, "POST /local/v1/boost", r#"{"location":6}"#).0, 404);
        let (status, _, body) = call(port, "POST /local/v1/boost", r#"{"location":5}"#);
        assert_eq!((status, body.contains(r#""chosen":5"#)), (200, true), "{body}");
        call(port, "POST /local/v1/boost", r#"{"on":false}"#);
        assert_eq!(crate::boost::wanted(&p), crate::boost::Setting { on: false, location: Some(5) });
        assert!(call(port, "POST /local/v1/boost", r#"{"on":true,"location":null}"#).2.contains(r#""chosen":null"#));
        std::fs::remove_dir_all(&d).unwrap();

        let without = start().await;
        assert_eq!(call(without, "POST /local/v1/boost", r#"{"on":false}"#).0, 404);
        assert!(call(without, "GET /local/v1/status", "").2.contains(r#""boost":null"#));
    }
}
