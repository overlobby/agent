//! Updates. A release is a folder on a plain web server with
//! a signed file that names its version, sizes and hashes
//! (`overlobby_proto::release`); `<channel>.signed` is a copy of the current
//! one's.
//!
//! The agent has no rights to replace itself and gets none. An updater with
//! those rights does it: on Windows a thread of boost routing's service, on
//! Linux a systemd timer. It trusts the signature, and takes from the agent
//! only what decides *when*: the setting, "update now", and how long nobody
//! has played. An agent without an updater (Docker, `overlobby run`) only
//! looks, and says that there is a new version.
//!
//! The agent's folder is the agent's: the updater only reads there, a few
//! bytes and never through a link, and writes and deletes nothing. It keeps
//! which request it answered in its own folder.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub mod os;
#[cfg(windows)]
#[path = "windows.rs"]
pub mod os;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{bail, Context};
use overlobby_proto::release::{Release, ReleaseKey, Version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::api::{check_base_url, Http, UreqHttp};
use crate::config::UpdateConfig;
use crate::paths::{write_atomic, Paths};
use crate::status::Status as AgentStatus;

/// Who may sign releases: the key in use and the spare. Who holds one can run
/// code on every host's computer.
const KEYS: &[&str] = &["koJwOqN+g7v8SsYGxsjW8u5OdqXISWG+kl031TZs9bI=", "irdbKoSLk7HctFD4y3Ke4z62hgWsK7B9EbM8VKvGI/k="];

/// What this computer installs.
const FILE: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("overlobby-linux-x86_64")
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    Some("overlobby-linux-aarch64")
} else if cfg!(all(windows, target_arch = "x86_64")) {
    Some("overlobby-windows-x86_64.msi")
} else {
    None
};

const CHECK_EVERY_S: u64 = 6 * 3600;
const RETRY_S: u64 = 30 * 60;
/// In the request file, instead of a version to install.
const CHECK: &str = "check";
/// A version that did not come online here is tried again by itself after
/// this long, then after twice as long, up to 8 days.
const SKIP_S: u64 = 24 * 3600;
/// Nobody has played for this long.
const IDLE_S: u64 = 600;
const MAX_FILE: u64 = 200 << 20;
/// The slowest download that counts as working.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(20 * 60);
/// How long a new version may take to come online.
const HEALTH_LIMIT: Duration = Duration::from_secs(120);

pub fn current() -> Version {
    env!("CARGO_PKG_VERSION").parse().expect("release.sh sets X.Y.Z")
}

fn now_s() -> u64 {
    crate::time::unix_ms(std::time::SystemTime::now()) / 1000
}

/// The text of our own small files.
const SMALL: u64 = 4096;

/// [`read_bounded`], for text.
pub(crate) fn read_text(path: &Path, limit: u64) -> Option<String> {
    read_bounded(path, limit).and_then(|b| String::from_utf8(b).ok())
}

/// Reads at most `limit` bytes of a file that another account may have
/// written, and nothing at all if it is larger, or not a plain file.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    // Nothing planted there may hold up the updater or lead it elsewhere.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut o, FILE_FLAG_OPEN_REPARSE_POINT);
        // The folder itself may have become a junction.
        let dir = std::fs::symlink_metadata(path.parent()?).ok()?;
        if is_reparse_point(&dir) {
            return None;
        }
    }
    let f = o.open(path).ok()?;
    let m = f.metadata().ok()?;
    #[cfg(windows)]
    {
        if is_reparse_point(&m) {
            return None;
        }
    }
    if !m.is_file() || m.len() > limit {
        return None;
    }
    let mut b = Vec::new();
    f.take(limit + 1).read_to_end(&mut b).ok()?;
    (b.len() as u64 <= limit).then_some(b)
}

/// A link or a junction.
#[cfg(windows)]
pub(crate) fn is_reparse_point(m: &std::fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::os::windows::fs::MetadataExt::file_attributes(m) & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// --------------------------------------------------------------- the host

#[derive(Serialize, Deserialize)]
struct Setting {
    auto: bool,
}

/// Whether updates install by themselves.
pub fn automatic(paths: &Paths, default: bool) -> bool {
    read_text(&paths.update_setting(), SMALL).and_then(|t| toml::from_str::<Setting>(&t).ok()).map_or(default, |s| s.auto)
}

pub fn set_automatic(paths: &Paths, auto: bool) -> std::io::Result<()> {
    let text = toml::to_string(&Setting { auto }).map_err(std::io::Error::other)?;
    write_atomic(&paths.update_setting(), text.as_bytes(), 0o600)
}

/// What the host asked for with a button (`update-now` in the agent's
/// folder): `<version> <id>` or `check <id>`. The updater keeps the id of the
/// last one it answered in its own folder, and leaves the file alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wish {
    /// `None`: "Check for updates".
    version: Option<Version>,
    id: u64,
}

impl Wish {
    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split_ascii_whitespace();
        let (what, id, None) = (words.next()?, words.next()?, words.next()) else { return None };
        let version = if what == CHECK { None } else { Some(what.parse().ok()?) };
        Some(Self { version, id: id.parse().ok()? })
    }

    fn read(paths: &Paths) -> Option<Self> {
        Self::parse(&read_text(&paths.update_request(), SMALL)?)
    }

    /// The one the updater has not answered yet.
    fn pending(paths: &Paths, st: &Status) -> Option<Self> {
        Self::read(paths).filter(|w| st.answered != Some(w.id))
    }

    fn write(paths: &Paths, version: Option<Version>) -> std::io::Result<()> {
        // Another than the last one, also within the same millisecond.
        let last = Self::read(paths).map_or(0, |w| w.id);
        let id = (crate::time::unix_ms(std::time::SystemTime::now())).max(last.wrapping_add(1));
        let what = version.map_or_else(|| CHECK.to_owned(), |v| v.to_string());
        write_atomic(&paths.update_request(), format!("{what} {id}").as_bytes(), 0o600)
    }
}

/// "Update now": the updater takes it from here.
pub fn request(paths: &Paths, version: Version) -> std::io::Result<()> {
    Wish::write(paths, Some(version))
}

/// "Check for updates": the updater looks now, and says when it has.
pub fn request_check(paths: &Paths) -> std::io::Result<()> {
    Wish::write(paths, None)
}

/// Whether the host asked for something that the updater has not answered.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn pending(paths: &Paths) -> bool {
    Wish::pending(paths, &Status::read(paths).unwrap_or_default()).is_some()
}

// ------------------------------------------------------------ the updater

/// What the updater last found and did (`status.json` in its folder).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    /// The release on offer.
    pub latest: Option<String>,
    pub installing: bool,
    /// The last try did not work; tried again by itself.
    pub error: Option<String>,
    /// This version did not work here. It was undone, and is tried again
    /// only when the host asks, or by itself after a while (`SKIP_S`).
    pub skipped: Option<String>,
    /// When it was undone, and how many times in a row.
    skipped_at: u64,
    skips: u32,
    /// The id of the last request ([`Wish`]) that the updater took.
    answered: Option<u64>,
    next_check: u64,
    next_try: u64,
}

impl Status {
    pub fn read(paths: &Paths) -> Option<Self> {
        serde_json::from_str(&read_text(&paths.update().join("status.json"), SMALL)?).ok()
    }

    pub fn write(&self, paths: &Paths) -> std::io::Result<()> {
        write_atomic(&paths.update().join("status.json"), &serde_json::to_vec(self)?, 0o644)
    }

    /// A newer version, also one that failed here.
    fn newer(&self, than: Version) -> Option<Version> {
        self.latest.as_deref()?.parse().ok().filter(|v| *v > than)
    }

    /// Whether `v` failed here so recently that it waits for the host.
    fn holds_back(&self, v: Version, now: u64) -> bool {
        let wait = SKIP_S << self.skips.saturating_sub(1).min(3);
        // Also after the clock was set back.
        self.skipped.as_deref() == Some(&v.to_string()) && self.skipped_at <= now && now < self.skipped_at.saturating_add(wait)
    }

    /// `v` did not come online here.
    pub fn skip(&mut self, v: Version, now: u64) {
        self.skips = if self.skipped.as_deref() == Some(&v.to_string()) { self.skips.saturating_add(1) } else { 1 };
        self.skipped = Some(v.to_string());
        self.skipped_at = now;
    }
}

/// The agent, as far as an update cares.
pub enum Agent {
    /// The host switched it off. An update would switch it on.
    Off,
    /// It keeps failing, which an update may well fix.
    Broken,
    /// `None`: it does not answer.
    Running(Option<Box<AgentStatus>>),
}

impl Agent {
    fn lets_go(&self, asked: bool) -> bool {
        match self {
            Self::Off => asked,
            Self::Broken => true,
            Self::Running(s) => asked || s.as_ref().and_then(|s| s.idle_s).is_some_and(|i| i >= IDLE_S),
        }
    }
}

fn is_serving(s: &AgentStatus) -> bool {
    s.state == "serving"
}

/// What a new version has to do to stay.
#[derive(Clone, Copy, Debug)]
pub struct Expect {
    pub version: Version,
    /// The old one was online, so this one has to be.
    pub serving: bool,
}

impl Expect {
    fn met(&self, a: &Agent) -> bool {
        matches!(a, Agent::Running(Some(s)) if s.agent_version == self.version.to_string() && (!self.serving || is_serving(s)))
    }

    /// Waits for the new version to do it.
    pub fn wait(&self, ask: impl Fn() -> Agent) -> bool {
        let end = std::time::Instant::now() + HEALTH_LIMIT;
        loop {
            if self.met(&ask()) {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// A release that is downloaded and checked.
pub struct Ready {
    #[cfg_attr(windows, allow(dead_code))]
    pub file: PathBuf,
    pub expect: Expect,
    /// "Update now", so the host is looking.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub asked: bool,
}

/// What happened to it.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It runs, or something else finishes the work and writes the status.
    Done,
    /// The old version is back.
    Undone,
}

pub struct Updater {
    paths: Paths,
    cfg: UpdateConfig,
    keys: Vec<ReleaseKey>,
}

impl Updater {
    pub fn new(paths: Paths, cfg: UpdateConfig) -> Self {
        let keys = KEYS.iter().filter_map(|k| ReleaseKey::from_base64(k).ok()).collect();
        Self { paths, cfg, keys }
    }

    /// `None`: there is no such release (any more).
    fn release(&self, path: &str) -> anyhow::Result<Option<Release>> {
        let url = format!("{}/{path}", check_base_url(&self.cfg.url)?);
        let r = UreqHttp::new(Duration::from_secs(30)).get(&url, None).with_context(|| url.clone())?;
        match r.status {
            200 => Ok(Some(Release::verify(&r.body, &self.keys).with_context(|| url)?)),
            404 => Ok(None),
            s => bail!("{url}: HTTP {s}"),
        }
    }

    /// The release on offer.
    pub fn latest(&self) -> anyhow::Result<Option<Release>> {
        self.release(&format!("{}.signed", self.cfg.channel))
    }

    /// Downloads this computer's file of a release, unless it is here already.
    fn fetch(&self, r: &Release) -> anyhow::Result<PathBuf> {
        let name = FILE.context("there are no updates for this kind of computer")?;
        let want = r.file(name).filter(|f| f.size <= MAX_FILE).with_context(|| format!("release {} has no {name}", r.version))?;
        let dir = self.paths.update();
        let path = dir.join(format!("{}-{name}", r.version));
        if let Ok(f) = std::fs::File::open(&path) {
            if hash(f)? == (want.size, want.sha256) {
                return Ok(path);
            }
        }
        let part = dir.join("download");
        let _ = std::fs::remove_file(&part);
        let url = format!("{}/{}/{name}", check_base_url(&self.cfg.url)?, r.version);
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&part).with_context(|| format!("cannot write {}", part.display()))?;
        let got = UreqHttp::new(DOWNLOAD_LIMIT).download(&url, want.size + 1, &mut out).with_context(|| url.clone())?;
        if got != 200 {
            bail!("{url}: HTTP {got}");
        }
        out.flush()?;
        out.sync_all()?;
        drop(out);
        if hash(std::fs::File::open(&part)?)? != (want.size, want.sha256) {
            let _ = std::fs::remove_file(&part);
            bail!("{url} is not the file that was signed");
        }
        std::fs::rename(&part, &path)?;
        Ok(path)
    }

    /// One look: asks for news when it is time, and installs when it may.
    /// `asked`: the host said now. Returns what was installed.
    pub fn tick(&self, asked: bool, agent: impl Fn() -> Agent, apply: impl FnOnce(&Ready) -> anyhow::Result<Outcome>) -> anyhow::Result<Option<Version>> {
        let mut st = Status::read(&self.paths).unwrap_or_default();
        // Taken once: pressing the button again asks again.
        let wish = Wish::pending(&self.paths, &st);
        let check = wish.is_some_and(|w| w.version.is_none());
        if let Some(w) = wish {
            st.answered = Some(w.id);
            // A check is answered with its result, below: the app waits for that.
            if !check {
                st.write(&self.paths)?;
            }
        }
        let now = now_s();
        // Also after the clock was set back.
        if asked || check || now >= st.next_check || st.next_check > now + CHECK_EVERY_S {
            let r = self.latest();
            st.next_check = now + if r.is_ok() { CHECK_EVERY_S } else { RETRY_S };
            if let Ok(r) = &r {
                st.latest = r.as_ref().map(|r| r.version.to_string());
                st.error = None;
            } else if let (Err(e), true) = (&r, wish.is_some()) {
                st.error = Some(format!("{e:#}"));
            }
            st.installing = false;
            st.write(&self.paths)?;
            r?;
        }
        let Some(v) = st.newer(current()) else { return Ok(None) };
        let asked = asked || wish.is_some_and(|w| w.version == Some(v));
        if !asked && st.holds_back(v, now) {
            return Ok(None);
        }
        let may = || asked || automatic(&self.paths, self.cfg.auto_apply) && agent().lets_go(false);
        if !asked && now < st.next_try && st.next_try <= now + RETRY_S || !may() {
            return Ok(None);
        }

        let set = |st: &mut Status, installing: bool, error: Option<String>| {
            st.installing = installing;
            st.error = error;
            st.write(&self.paths)
        };
        st.next_try = now + RETRY_S;
        set(&mut st, true, None)?;
        let r = self.install(v, asked, &agent, &may, apply);
        match &r {
            Ok(Some(Outcome::Undone)) => {
                st.skip(v, now);
                set(&mut st, false, None)?;
                bail!("version {v} did not come online here; the old version is back");
            }
            // On Windows the work goes on, and its status with it.
            Ok(Some(Outcome::Done)) if cfg!(windows) => {}
            Ok(_) => set(&mut st, false, None)?,
            Err(e) => set(&mut st, false, Some(format!("{e:#}")))?,
        }
        Ok(r?.map(|_| v))
    }

    fn install(
        &self,
        v: Version,
        asked: bool,
        agent: &impl Fn() -> Agent,
        may: &impl Fn() -> bool,
        apply: impl FnOnce(&Ready) -> anyhow::Result<Outcome>,
    ) -> anyhow::Result<Option<Outcome>> {
        // Asked again: it may have been withdrawn since.
        let Some(r) = self.latest()?.filter(|r| r.version == v) else {
            return Ok(None);
        };
        let file = self.fetch(&r)?;
        self.clean(&file);
        #[cfg(windows)]
        self.fetch_current();
        // The download took a while.
        if !may() {
            return Ok(None);
        }
        let serving = matches!(agent(), Agent::Running(Some(s)) if is_serving(&s));
        tracing::info!("updating to {v}");
        apply(&Ready { file, expect: Expect { version: v, serving }, asked }).map(Some)
    }

    /// The installer of the version that runs now, to go back to. Without it
    /// an update still goes ahead: the installer itself undoes what fails.
    #[cfg(windows)]
    fn fetch_current(&self) {
        let r = self.release(&format!("{}/release.signed", current())).and_then(|r| match r {
            Some(r) if r.version == current() => self.fetch(&r).map(drop),
            _ => bail!("it is not published"),
        });
        if let Err(e) = r {
            tracing::warn!("cannot get version {} to go back to: {e:#}", current());
        }
    }

    /// Removes older downloads, except this version's own.
    fn clean(&self, keep: &Path) {
        let mine = format!("{}-", current());
        for e in std::fs::read_dir(self.paths.update()).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path() != keep && FILE.is_some_and(|f| name.ends_with(f)) && !name.starts_with(&mine) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

fn hash(mut f: std::fs::File) -> std::io::Result<(u64, [u8; 32])> {
    let (mut h, mut n, mut buf) = (Sha256::new(), 0, vec![0u8; 1 << 16]);
    loop {
        match f.read(&mut buf)? {
            0 => return Ok((n, h.finalize().into())),
            k => {
                h.update(&buf[..k]);
                n += k as u64;
            }
        }
    }
}

// ----------------------------------------------------------- what the app shows

#[derive(Debug, PartialEq, Serialize)]
pub struct View {
    /// This computer installs updates; otherwise it only hears about them.
    pub can_install: bool,
    /// They install by themselves.
    pub auto: bool,
    /// A newer version, also one that was undone (see `undone`), which
    /// "Update now" tries again; null: none that we know of.
    pub ready: Option<String>,
    pub installing: bool,
    /// "Check for updates" was pressed, and there is no result yet.
    pub checking: bool,
    /// The last try failed, for support. Tried again by itself.
    /// Without a `ready` version, it was the check.
    pub error: Option<String>,
    /// This version did not work here and was undone.
    pub undone: Option<String>,
}

/// The agent's side.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// `None`: no updater here.
    paths: Option<Paths>,
    auto_default: bool,
    /// What an agent without an updater found itself.
    found: Arc<Mutex<Option<Version>>>,
}

impl Watch {
    pub fn start(paths: &Paths, cfg: &UpdateConfig) -> Self {
        let w = Self { paths: Some(paths.clone()).filter(os::has_updater), auto_default: cfg.auto_apply, found: Arc::default() };
        if w.paths.is_none() && FILE.is_some() {
            let (u, found) = (Updater::new(paths.clone(), cfg.clone()), Arc::downgrade(&w.found));
            let _ = std::thread::Builder::new().name("updates".into()).spawn(move || look_out(&u, &found));
        }
        w
    }

    pub fn view(&self) -> View {
        let found = || self.found.lock().unwrap_or_else(|p| p.into_inner()).filter(|v| *v > current()).map(|v| v.to_string());
        let Some(p) = &self.paths else {
            return View { can_install: false, auto: false, ready: found(), installing: false, checking: false, error: None, undone: None };
        };
        let s = Status::read(p).unwrap_or_default();
        let ready = s.newer(current());
        let wish = Wish::pending(p, &s);
        let checking = wish.is_some_and(|w| w.version.is_none());
        View {
            can_install: true,
            auto: automatic(p, self.auto_default),
            // Between the button and the updater's next look.
            installing: ready.is_some() && (s.installing || wish.is_some() && !checking),
            checking,
            error: s.error,
            undone: s.skipped.filter(|v| s.latest.as_ref() == Some(v) && v.parse().is_ok_and(|v: Version| v > current())),
            ready: ready.map(|v| v.to_string()),
        }
    }

    /// The line about a newer version in `overlobby status`.
    pub fn note(&self) -> Option<String> {
        let v = self.view();
        let what = match (v.can_install, v.auto && v.undone.is_none()) {
            (false, _) => "see https://overlobby.com/download/",
            (true, true) => "it installs when nobody is playing",
            (true, false) => "install it with `overlobby update`",
        };
        Some(format!("version {} is out; {what}", v.ready?))
    }

    pub fn set_automatic(&self, auto: bool) -> std::io::Result<()> {
        set_automatic(self.paths.as_ref().ok_or(std::io::ErrorKind::Unsupported)?, auto)
    }

    /// "Update now".
    pub fn install(&self) -> std::io::Result<()> {
        let p = self.paths.as_ref().ok_or(std::io::ErrorKind::Unsupported)?;
        let v = Status::read(p).and_then(|s| s.newer(current())).ok_or(std::io::ErrorKind::NotFound)?;
        request(p, v)
    }

    /// "Check for updates".
    pub fn check(&self) -> std::io::Result<()> {
        request_check(self.paths.as_ref().ok_or(std::io::ErrorKind::Unsupported)?)
    }
}

fn look_out(u: &Updater, found: &Weak<Mutex<Option<Version>>>) {
    // Not while everything starts.
    let mut wait = 60;
    loop {
        for _ in 0..wait / 60 {
            std::thread::sleep(Duration::from_secs(60));
            if found.strong_count() == 0 {
                return;
            }
        }
        wait = match u.latest() {
            Ok(r) => {
                if let Some(f) = found.upgrade() {
                    let v = r.map(|r| r.version);
                    let before = std::mem::replace(&mut *f.lock().unwrap_or_else(|p| p.into_inner()), v);
                    if let Some(v) = v.filter(|v| before != Some(*v) && *v > current()) {
                        tracing::info!("version {v} is out; see https://overlobby.com/download/");
                    }
                }
                CHECK_EVERY_S
            }
            Err(e) => {
                tracing::debug!("cannot look for updates: {e:#}");
                RETRY_S
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testserver;
    use overlobby_proto::rand::OsRandom;
    use overlobby_proto::release::{File, ReleaseSigningKey};

    struct T {
        u: Updater,
        key: ReleaseSigningKey,
        dir: PathBuf,
    }

    impl Drop for T {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const NEW: &[u8] = b"the new program";

    fn setup(name: &str) -> T {
        let dir = std::env::temp_dir().join(format!("overlobby-update-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::with(Some(&dir.join("agent.toml")), Some(&dir.join("state")), Some(&dir.join("run")));
        std::fs::create_dir_all(&paths.state).unwrap();
        std::fs::create_dir_all(paths.update()).unwrap();
        let key = ReleaseSigningKey::generate(&mut OsRandom).unwrap();
        let mut u = Updater::new(paths, UpdateConfig::default());
        u.keys = vec![key.public()];
        T { u, key, dir }
    }

    impl T {
        fn signed(&self, v: Version, body: &[u8]) -> testserver::Reply {
            let f = File { name: FILE.unwrap().into(), size: body.len() as u64, sha256: Sha256::digest(body).into() };
            (200, vec![], Release { version: v, files: vec![f] }.sign(&self.key).unwrap().into_bytes())
        }
        fn serve(&mut self, replies: Vec<testserver::Reply>) -> testserver::Server {
            let s = testserver::start(replies);
            self.u.cfg.url = s.url.clone();
            s
        }
        #[cfg(unix)]
        fn status(&self) -> Status {
            Status::read(&self.u.paths).unwrap()
        }
        /// As if the last check and try were long ago.
        #[cfg(unix)]
        fn later(&self) {
            Status { next_check: 0, next_try: 0, ..self.status() }.write(&self.u.paths).unwrap();
        }
    }

    fn newer() -> Version {
        let v = current();
        Version(v.0, v.1, v.2 + 1)
    }

    fn agent(idle_s: u64) -> Agent {
        Agent::Running(Some(Box::new(AgentStatus { idle_s: Some(idle_s), state: "serving".into(), ..Default::default() })))
    }

    fn never(_: &Ready) -> anyhow::Result<Outcome> {
        panic!("installed")
    }

    // The old version's own installer is asked for too on Windows.
    #[cfg(unix)]
    #[test]
    fn installs_once_nobody_played_for_a_while() {
        let mut t = setup("idle");
        let offer = t.signed(newer(), NEW);
        let _s = t.serve(vec![offer.clone(), offer, (200, vec![], NEW.to_vec())]);
        assert_eq!(t.u.tick(false, || agent(0), never).unwrap(), None);
        assert_eq!(t.status().latest, Some(newer().to_string()));
        assert_eq!(t.u.tick(false, || agent(IDLE_S - 1), never).unwrap(), None);
        // Not asked again so soon: the server has no answer left for that.
        let done = t.u.tick(false, || agent(IDLE_S), |r| {
            assert_eq!(std::fs::read(&r.file).unwrap(), NEW);
            assert!(r.expect.serving && r.expect.version == newer() && !r.asked);
            assert!(t.status().installing);
            Ok(Outcome::Done)
        });
        assert_eq!(done.unwrap(), Some(newer()));
        assert!(!t.status().installing);
    }

    #[test]
    fn switched_off_it_waits_for_the_button() {
        let mut t = setup("button");
        let offer = t.signed(newer(), NEW);
        let _s = t.serve(vec![offer.clone(), offer, (200, vec![], NEW.to_vec()), (404, vec![], vec![])]);
        set_automatic(&t.u.paths, false).unwrap();
        assert_eq!(t.u.tick(false, || agent(9999), never).unwrap(), None);
        // For a version that is not on offer it means nothing.
        request(&t.u.paths, Version(99, 0, 0)).unwrap();
        assert_eq!(t.u.tick(false, || agent(9999), never).unwrap(), None);
        request(&t.u.paths, newer()).unwrap();
        assert_eq!(t.u.tick(false, || agent(0), |r| Ok(if r.asked { Outcome::Done } else { Outcome::Undone })).unwrap(), Some(newer()));
        // Answered, and the agent's file left alone.
        assert!(t.u.paths.update_request().exists() && !pending(&t.u.paths));
    }

    #[test]
    fn requests_are_parsed_strictly() {
        assert_eq!(Wish::parse("check 7"), Some(Wish { version: None, id: 7 }));
        assert_eq!(Wish::parse("1.2.3 8\n"), Some(Wish { version: Some(Version(1, 2, 3)), id: 8 }));
        for bad in ["check", "1.2.3", "check 7 8", "x 7", "check -1", ""] {
            assert_eq!(Wish::parse(bad), None, "{bad}");
        }
    }

    /// The updater writes and removes nothing in the agent's folder, and
    /// does not follow what is planted there.
    #[cfg(unix)]
    #[test]
    fn the_agents_folder_is_only_read() {
        use std::os::unix::fs::PermissionsExt;
        let mut t = setup("readonly");
        let offer = t.signed(newer(), NEW);
        let _s = t.serve(vec![offer.clone(), offer, (200, vec![], NEW.to_vec())]);
        set_automatic(&t.u.paths, false).unwrap();
        let w = Watch { paths: Some(t.u.paths.clone()), ..Default::default() };
        w.check().unwrap();
        let state = t.u.paths.state.clone();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = t.u.tick(false, || agent(0), never);
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(r.unwrap(), None);
        let v = w.view();
        assert!(!v.checking && v.ready == Some(newer().to_string()));
        // A link or a folder in its place is no request.
        let req = t.u.paths.update_request();
        let elsewhere = t.dir.join("elsewhere");
        std::fs::write(&elsewhere, format!("{} 99", newer())).unwrap();
        std::fs::remove_file(&req).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &req).unwrap();
        assert!(Wish::read(&t.u.paths).is_none() && !pending(&t.u.paths));
        std::fs::remove_file(&req).unwrap();
        std::fs::create_dir(&req).unwrap();
        assert!(Wish::read(&t.u.paths).is_none());
        std::fs::remove_dir(&req).unwrap();
        // Nor is a big file.
        std::fs::write(&req, format!("check {}", "1".repeat(5000))).unwrap();
        assert!(Wish::read(&t.u.paths).is_none());
    }

    #[test]
    fn a_check_looks_at_once_and_says_what_it_found() {
        let mut t = setup("check");
        let offer = t.signed(newer(), NEW);
        let _s = t.serve(vec![(404, vec![], vec![]), (500, vec![], vec![]), offer]);
        set_automatic(&t.u.paths, false).unwrap();
        let w = Watch { paths: Some(t.u.paths.clone()), ..Default::default() };
        assert_eq!(t.u.tick(false, || agent(0), never).unwrap(), None);
        // Long before the next check is due.
        w.check().unwrap();
        assert!(w.view().checking && !w.view().installing);
        assert!(t.u.tick(false, || agent(0), never).is_err());
        assert!(!w.view().checking && w.view().error.is_some() && w.view().ready.is_none());
        w.check().unwrap();
        assert_eq!(t.u.tick(false, || agent(0), never).unwrap(), None);
        let v = w.view();
        assert!(!v.checking && !v.installing && v.error.is_none() && v.ready == Some(newer().to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn a_version_that_failed_is_not_tried_again() {
        let mut t = setup("undone");
        let (bad, next) = (t.signed(newer(), NEW), t.signed(Version(newer().0, newer().1, newer().2 + 1), NEW));
        let file = (200, vec![], NEW.to_vec());
        let _s = t.serve(vec![bad.clone(), bad.clone(), file.clone(), bad, next.clone(), next, file]);
        assert!(t.u.tick(false, || agent(IDLE_S), |_| Ok(Outcome::Undone)).is_err());
        assert_eq!(t.status().skipped, Some(newer().to_string()));
        t.later();
        assert_eq!(t.u.tick(false, || agent(IDLE_S), never).unwrap(), None);
        // The one after it is.
        t.later();
        assert!(t.u.tick(false, || agent(IDLE_S), |_| Ok(Outcome::Done)).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_version_is_tried_again_later_or_when_asked() {
        let mut t = setup("retry");
        let bad = t.signed(newer(), NEW);
        let file = (200, vec![], NEW.to_vec());
        // The download is kept, so only the first try asks for it.
        let _s = t.serve(vec![
            bad.clone(),
            bad.clone(),
            file,
            // Asked for with the button.
            bad.clone(),
            bad.clone(),
            // Days later, by itself.
            bad.clone(),
            bad,
        ]);
        assert!(t.u.tick(false, || agent(IDLE_S), |_| Ok(Outcome::Undone)).is_err());
        let w = Watch { paths: Some(t.u.paths.clone()), ..Default::default() };
        let v = w.view();
        assert_eq!((v.ready.clone(), v.undone.clone()), (Some(newer().to_string()), Some(newer().to_string())));
        t.later();
        w.install().unwrap();
        assert!(t.u.tick(false, || agent(0), |r| {
            assert!(r.asked);
            Ok(Outcome::Undone)
        })
        .is_err());
        let st = t.status();
        assert_eq!((st.skipped.clone(), st.skips), (Some(newer().to_string()), 2));
        // Twice: it waits two days now.
        Status { next_check: 0, next_try: 0, skipped_at: now_s() - SKIP_S - 1, ..st.clone() }.write(&t.u.paths).unwrap();
        assert!(t.status().holds_back(newer(), now_s()));
        Status { next_check: 0, next_try: 0, skipped_at: now_s() - 2 * SKIP_S - 1, ..st }.write(&t.u.paths).unwrap();
        assert_eq!(t.u.tick(false, || agent(IDLE_S), |_| Ok(Outcome::Done)).unwrap(), Some(newer()));
    }

    #[test]
    fn a_skip_holds_for_a_while() {
        let mut st = Status::default();
        let v = newer();
        st.skip(v, 1000);
        assert!(st.holds_back(v, 1000) && st.holds_back(v, 1000 + SKIP_S - 1) && !st.holds_back(v, 1000 + SKIP_S));
        assert!(!st.holds_back(Version(v.0, v.1, v.2 + 1), 1000), "only that version");
        assert!(!st.holds_back(v, 999), "the clock was set back");
        for _ in 0..10 {
            st.skip(v, 1000);
        }
        assert!(st.holds_back(v, 1000 + 8 * SKIP_S - 1) && !st.holds_back(v, 1000 + 8 * SKIP_S));
        st.skip(Version(v.0, v.1, v.2 + 1), 1000);
        assert_eq!(st.skips, 1);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_what_is_not_ours_or_not_newer() {
        let mut t = setup("refuse");
        let other = ReleaseSigningKey::generate(&mut OsRandom).unwrap();
        let forged = Release { version: newer(), files: vec![] }.sign(&other).unwrap().into_bytes();
        let older = t.signed(current(), NEW);
        let offer = t.signed(newer(), NEW);
        let _s = t.serve(vec![
            (200, vec![], forged),
            older,
            offer.clone(),
            offer.clone(),
            (200, vec![], b"the new progrom".to_vec()),
            offer.clone(),
            // Withdrawn between the look and the download.
            (404, vec![], vec![]),
        ]);
        let tick = || {
            let r = t.u.tick(false, || agent(IDLE_S), never);
            t.later();
            r
        };
        assert!(format!("{:#}", tick().unwrap_err()).contains("not signed"));
        assert_eq!(tick().unwrap(), None);
        assert!(format!("{:#}", tick().unwrap_err()).contains("not the file that was signed"));
        assert!(t.status().error.is_some());
        assert_eq!(tick().unwrap(), None);
    }

    #[test]
    fn when_it_may() {
        assert!(!Agent::Off.lets_go(false), "would bring the games online again");
        assert!(Agent::Broken.lets_go(false));
        assert!(!Agent::Running(None).lets_go(false) && Agent::Running(None).lets_go(true));
        let e = Expect { version: current(), serving: true };
        let with = |v: Version, state: &str| Agent::Running(Some(Box::new(AgentStatus { agent_version: v.to_string(), state: state.into(), ..Default::default() })));
        assert!(e.met(&with(current(), "serving")));
        assert!(!e.met(&with(newer(), "serving")) && !e.met(&with(current(), "isolated")) && !e.met(&Agent::Broken));
        assert!(Expect { serving: false, ..e }.met(&with(current(), "isolated")));
    }

    #[test]
    fn our_keys_are_keys() {
        assert_eq!(Updater::new(Paths::defaults(), UpdateConfig::default()).keys.len(), KEYS.len());
    }

    #[test]
    fn the_status_line_says_what_will_come_of_a_new_version() {
        let t = setup("note");
        let w = Watch { found: Arc::new(Mutex::new(Some(current()))), ..Default::default() };
        assert_eq!(w.note(), None);
        *w.found.lock().unwrap() = Some(newer());
        assert_eq!(w.note().unwrap(), format!("version {} is out; see https://overlobby.com/download/", newer()));
        let w = Watch { paths: Some(t.u.paths.clone()), auto_default: true, ..Default::default() };
        assert_eq!(w.note(), None);
        Status { latest: Some(newer().to_string()), ..Default::default() }.write(&t.u.paths).unwrap();
        assert!(w.note().unwrap().ends_with("it installs when nobody is playing"));
        set_automatic(&t.u.paths, false).unwrap();
        assert!(w.note().unwrap().ends_with("install it with `overlobby update`"));
    }
}
