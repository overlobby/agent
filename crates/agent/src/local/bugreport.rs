//! "Report a bug" in the app: what the person wrote, with this agent's state,
//! settings and recent log, sent to the control plane
//! (`POST /agent/v1/bug-reports`). Only ever
//! sent when they press the button.
//!
//! IP addresses stay in, players' too where the log names them (at debug
//! level): without them a connection problem cannot be followed. The dialog
//! says so. Only the name of the user's folder is taken out.
//!
//! The API takes at most 1 MiB, so every part is bounded and the whole is
//! measured once built: what is over comes out of the logs, oldest lines
//! first.

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::{Http, HttpError};
use crate::doctor::Check;
use crate::local::events::Event;
use crate::local::views::{self, Snapshot, Static};
use crate::recentlog;

/// Longest message, in UTF-16 units as the page and the API count it.
pub const MAX_MESSAGE: usize = 2000;
/// Most of boost routing's log.
const MAX_BOOST_LOG: usize = 64 << 10;
/// Past this the players' details are left out, then whole parts of the
/// state; the API takes 1 MiB in all.
const MAX_DATA: usize = 512 << 10;
/// Most of each settings file read.
const MAX_FILE: usize = 64 << 10;
/// The most sent: the API's 1 MiB, less room to spare.
const MAX_REPORT: usize = (1 << 20) - (16 << 10);
/// The parts of the state given up first when it is too large.
const DROP_ORDER: [&str; 9] = ["events", "servers", "connections", "agent", "app", "checks", "saved_ports", "settings_file", "claim"];
const LEFT_OUT: &str = "left out: too large";

#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    NoApiUrl,
    /// The API cannot be reached.
    Unreachable(String),
    /// Too many reports.
    Busy,
    Refused(u16),
}

pub struct Report<'a> {
    pub message: &'a str,
    /// The screen it was sent from.
    pub page: &'a str,
    pub public_key: String,
    /// None: the agent's event loop did not answer, itself worth knowing.
    pub snapshot: Option<&'a Snapshot>,
    pub stat: &'a Static,
    pub claim: Value,
    pub events: Vec<Event>,
    pub checks: Vec<Check>,
}

#[derive(Serialize)]
struct Log {
    name: &'static str,
    text: String,
}

#[derive(Deserialize)]
struct Created {
    id: u64,
}

/// Builds the request body. Reads the settings and the logs. It always
/// fits in [`MAX_REPORT`].
pub fn build(r: &Report<'_>) -> Value {
    let logs = || {
        let mut logs = vec![Log { name: "overlobby.log", text: recentlog::own() }];
        if let Some(boost) = &r.stat.boost {
            logs.push(Log { name: "boost.log", text: recentlog::file(&boost.boost().join("boost.log"), MAX_BOOST_LOG) });
        }
        logs
    };
    assemble(r, logs())
}

fn assemble(r: &Report<'_>, mut logs: Vec<Log>) -> Value {
    let mut data = hide_in(json!({
        "app": r.snapshot.map(|s| views::status(s, r.stat)),
        "agent": r.snapshot.map(|s| &s.status),
        "servers": r.snapshot.map(views::servers),
        "connections": r.snapshot.map(views::connections),
        "claim": r.claim,
        "checks": r.checks,
        "events": r.events,
        "settings_file": read_start(&r.stat.config_path),
        "saved_ports": r.stat.saved_ports.as_deref().and_then(read_start),
    }));
    if json_len(&data) > MAX_DATA {
        for s in data["servers"]["servers"].as_array_mut().into_iter().flatten() {
            s["players"] = json!("left out: too many");
        }
    }
    for key in DROP_ORDER {
        if json_len(&data) <= MAX_DATA {
            break;
        }
        data[key] = json!(LEFT_OUT);
    }
    for l in &mut logs {
        l.text = hide_user_folder(&l.text);
    }
    let body = |data: &Value, logs: &[Log]| {
        json!({
            "public_key": r.public_key,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "os": crate::platform::os_description().chars().take(128).collect::<String>(),
            "page": r.page.chars().take(100).collect::<String>(),
            "message": r.message.chars().take(MAX_MESSAGE).collect::<String>(),
            "data": data,
            "logs": logs,
        })
    };
    let mut out = body(&data, &logs);
    let mut round = 0;
    loop {
        let over = json_len(&out).saturating_sub(MAX_REPORT);
        if over == 0 {
            return out;
        }
        match logs.iter_mut().filter(|l| !l.text.is_empty()).max_by_key(|l| l.text.len()) {
            Some(longest) => {
                // Escapes make the JSON longer than the text: cut by that
                // ratio, so no more goes than needed. After a few rounds
                // cut `over` bytes, each of which saves at least one in the
                // JSON, so this ends.
                let raw = longest.text.len();
                let n = if round < 4 { (over as u128 * raw as u128).div_ceil(json_len(longest.text.as_str()) as u128) as usize } else { over };
                drop_oldest(&mut longest.text, n);
            }
            None if data != json!(LEFT_OUT) => data = json!(LEFT_OUT),
            None => return out,
        }
        out = body(&data, &logs);
        round += 1;
    }
}

fn json_len<T: Serialize + ?Sized>(v: &T) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

/// The first [`MAX_FILE`] bytes of a file.
fn read_start(path: &Path) -> Option<String> {
    let mut b = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_FILE as u64 + 1).read_to_end(&mut b).ok()?;
    let cut = b.len() > MAX_FILE;
    b.truncate(MAX_FILE);
    let mut s = String::from_utf8_lossy(&b).into_owned();
    if cut {
        s.push_str("\n(the rest of the file is left out)");
    }
    Some(s)
}

/// Takes at least `n` bytes off the start of a log, up to the end of a line.
fn drop_oldest(text: &mut String, n: usize) {
    match text.as_bytes().get(n..).and_then(|rest| rest.iter().position(|b| *b == b'\n')) {
        Some(i) => drop(text.drain(..n + i + 1)),
        None => text.clear(),
    }
}

/// Sends it and returns its number.
pub fn send(http: &dyn Http, api_url: Option<&str>, body: &Value) -> Result<u64, SendError> {
    let base = api_url.and_then(|u| crate::api::check_base_url(u).ok()).ok_or(SendError::NoApiUrl)?;
    match http.post_json(&format!("{base}/agent/v1/bug-reports"), body.to_string().as_bytes(), None) {
        Ok(r) if r.status == 201 => serde_json::from_slice::<Created>(&r.body).map(|c| c.id).map_err(|_| SendError::Refused(r.status)),
        Ok(r) if r.status == 429 => Err(SendError::Busy),
        Ok(r) => Err(SendError::Refused(r.status)),
        Err(HttpError::Transport(e)) => Err(SendError::Unreachable(e)),
        Err(HttpError::BadUrl(_)) => Err(SendError::NoApiUrl),
    }
}

fn hide_in(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(hide_user_folder(&s)),
        Value::Array(a) => a.into_iter().map(hide_in).collect(),
        Value::Object(o) => o.into_iter().map(|(k, v)| (k, hide_in(v))).collect(),
        other => other,
    }
}

/// `C:\Users\Alex\…`, `c:/users/alex/…`, `/Users/alex/…` and `/home/alex/…`
/// name the person. `Users` is matched in any case and after either slash,
/// as Windows and macOS read paths; `/home/` only as Linux writes it.
fn hide_user_folder(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut copied, mut i) = (String::with_capacity(s.len()), 0, 0);
    while i < b.len() {
        let Some(after) = user_parent(b, i) else {
            i += 1;
            continue;
        };
        // Debug output writes `\\` twice.
        let start = after + b[after..].iter().take_while(|c| matches!(c, b'\\' | b'/')).count();
        let len = b[start..].iter().position(|c| matches!(c, b'\\' | b'/' | b'"' | b'\'' | b'\n')).unwrap_or(b.len() - start);
        if len > 0 {
            // Every boundary is at an ASCII byte or an end, so on a char.
            out.push_str(&s[copied..start]);
            out.push_str("(user)");
            copied = start + len;
        }
        i = start + len.max(1);
    }
    out.push_str(&s[copied..]);
    out
}

/// Where the folder name starts if a user folder's parent begins at `i`:
/// a slash or backslash (perhaps doubled), then `users` in any case or
/// `home`, then a slash or backslash.
fn user_parent(b: &[u8], i: usize) -> Option<usize> {
    let sep = *b.get(i)?;
    if sep != b'\\' && sep != b'/' {
        return None;
    }
    let j = i + 1 + usize::from(sep == b'\\' && b.get(i + 1) == Some(&b'\\'));
    let word = |w: &[u8], any_case: bool| {
        b.get(j..j + w.len()).is_some_and(|got| if any_case { got.eq_ignore_ascii_case(w) } else { got == w })
            && matches!(b.get(j + w.len()), Some(b'\\' | b'/'))
    };
    if word(b"users", true) {
        Some(j + 5)
    } else if sep == b'/' && word(b"home", false) {
        Some(j + 4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testserver;
    use crate::api::UreqHttp;

    #[test]
    fn the_users_folder_is_hidden() {
        assert_eq!(hide_user_folder("C:\\Users\\Alex B\\AppData and \"C:\\\\Users\\\\Alex\\\\x\""), "C:\\Users\\(user)\\AppData and \"C:\\\\Users\\\\(user)\\\\x\"");
        assert_eq!(hide_user_folder("/home/alex/.config /home/alex/.local"), "/home/(user)/.config /home/(user)/.local");
        assert_eq!(hide_user_folder("/home/alex"), "/home/(user)");
        // Windows paths in any case and with either slash; macOS's too.
        for (path, hidden) in [
            ("c:\\users\\alex\\x", "c:\\users\\(user)\\x"),
            ("C:\\USERS\\Alex", "C:\\USERS\\(user)"),
            ("C:/Users/Alex/AppData", "C:/Users/(user)/AppData"),
            ("c:/users/alex", "c:/users/(user)"),
            ("/users/alex/Library", "/users/(user)/Library"),
            ("é \\Users\\Zoë\\x é", "é \\Users\\(user)\\x é"),
        ] {
            assert_eq!(hide_user_folder(path), hidden, "{path}");
        }
        for same in ["/HOME/alex", "C:\\Usersx\\alex", "C:\\Users", "\\users\\\\", "nothing here"] {
            assert_eq!(hide_user_folder(same), same);
        }
    }

    #[test]
    fn always_fits_under_the_api_limit() {
        let d = std::env::temp_dir().join(format!("overlobby-bugreport-big-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let config = d.join("agent.toml");
        // Control characters take six bytes each in JSON.
        std::fs::write(&config, "\u{1}".repeat(3 << 20)).unwrap();
        let stat = Static { config_path: config.clone(), ..Default::default() };
        let events: Vec<Event> = (0..200)
            .map(|i| Event {
                seq: i,
                at_unix_ms: 0,
                kind: "online",
                level: crate::local::events::Level::Info,
                text: "\u{1}".repeat(4000),
                data: Value::Null,
            })
            .collect();
        let report = Report {
            message: &"\"".repeat(MAX_MESSAGE),
            page: "/",
            public_key: "key".into(),
            snapshot: None,
            stat: &stat,
            claim: Value::Null,
            events,
            checks: Vec::new(),
        };
        let line = |i: usize| format!("line {i} \u{1b}[2m\"quoted\"\\\n");
        let log: String = (0..60_000).map(line).collect();
        let boost: String = (0..2_000).map(line).collect();
        let body = assemble(
            &report,
            vec![Log { name: "overlobby.log", text: log }, Log { name: "boost.log", text: boost.clone() }],
        );
        std::fs::remove_dir_all(&d).unwrap();
        assert!(json_len(&body) <= MAX_REPORT, "{}", json_len(&body));
        assert!(json_len(&body["data"]) <= MAX_DATA);
        assert_eq!(body["data"]["events"], LEFT_OUT);
        // The newest lines stay, whole; the shorter log is untouched.
        let kept = body["logs"][0]["text"].as_str().unwrap();
        assert!(kept.ends_with(&line(59_999)) && kept.starts_with("line "), "{}", &kept[..40]);
        assert!(kept.len() > 100_000, "only what was over is cut: {}", kept.len());
        assert_eq!(body["logs"][1]["text"], boost);
        // A settings file is read only so far.
        assert_eq!(read_start(Path::new("/nonexistent")), None);
    }

    #[test]
    fn built_and_sent() {
        let d = std::env::temp_dir().join(format!("overlobby-bugreport-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let config = d.join("agent.toml");
        std::fs::write(&config, "log_level = \"info\" # in /home/alex/server\n").unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.status.warnings = vec!["203.0.113.5 was refused".into()];
        let stat = Static { config_path: config.clone(), ..Default::default() };
        let report = Report {
            message: "It broke",
            page: "/settings",
            public_key: "key".into(),
            snapshot: Some(&snapshot),
            stat: &stat,
            claim: Value::Null,
            events: Vec::new(),
            checks: Vec::new(),
        };
        let body = build(&report);
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(body["data"]["agent"]["warnings"][0], "203.0.113.5 was refused", "addresses stay");
        assert_eq!(body["data"]["settings_file"], "log_level = \"info\" # in /home/(user)/server\n");
        assert_eq!(body["logs"][0]["name"], "overlobby.log");

        let srv = testserver::start(vec![
            (201, vec![], b"{\"id\":42}".to_vec()),
            (429, vec![], b"{}".to_vec()),
            (500, vec![], b"{}".to_vec()),
        ]);
        let http = UreqHttp::new(std::time::Duration::from_secs(5));
        assert_eq!(send(&http, Some(&srv.url), &body), Ok(42));
        assert_eq!(send(&http, Some(&srv.url), &body), Err(SendError::Busy));
        assert_eq!(send(&http, Some(&srv.url), &body), Err(SendError::Refused(500)));
        assert_eq!(send(&http, None, &body), Err(SendError::NoApiUrl));
        let seen = srv.seen.lock().unwrap();
        assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("POST", "/agent/v1/bug-reports"));
        assert_eq!(serde_json::from_slice::<Value>(&seen[0].body).unwrap(), body);
    }
}
