//! `overlobby open`: opens the local app in the browser.
//!
//! Asks the running agent for two one-time links over its status socket (a
//! named pipe on Windows), where only the agent answers and only its own
//! user or root may ask; opens the browser with one and prints the other.
//! Links work once and for ten minutes.
//!
//! On Linux the browser gets the path of a private file that leads
//! to the link, not the link itself, because other users can read a
//! program's command line. The file stays until a later `overlobby open`
//! finds its ticket dead (unused tickets end after ten minutes), so a slow
//! browser still finds it and nobody waits for it. On Windows the browser is
//! started through the shell with the link itself (`platform::windows::
//! open_url` takes only web addresses), so there the ticket is on the
//! browser's command line until the page has traded it.
//!
//! Whether the page really opened cannot be known: a Snap or Flatpak browser
//! may not read the file, for one. So the link to paste is always printed,
//! and nothing claims the browser opened it.

#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use anyhow::anyhow;
use anyhow::bail;

#[cfg(unix)]
use crate::config::Config;
use crate::paths::Paths;

#[cfg(unix)]
fn not_running(paths: &Paths) -> anyhow::Error {
    anyhow!(
        "Overlobby is not running, so its app cannot open. Start it with `overlobby run` (or start the Overlobby service), then run `overlobby open` again.\n(Looked in {}; if Overlobby runs with another --runtime-dir, pass the same one here{}.)",
        paths.runtime.display(),
        if crate::platform::is_root() { "" } else { ", and if it runs with sudo or as a service, use `sudo overlobby open`" }
    )
}

#[cfg(windows)]
use crate::platform::windows::open_url as launch;

/// The user at the other end of a Unix socket.
#[cfg(target_os = "linux")]
pub(crate) fn peer_uid(s: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: a live socket, and a buffer of the size given.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Writes a page that leads the browser to `url`: readable by this user
/// only, in `dir`, this user's private runtime directory.
#[cfg(unix)]
fn redirect_file(dir: &Path, url: &str) -> std::io::Result<PathBuf> {
    crate::paths::ensure_private_dir(dir)?;
    sweep(dir);
    let path = dir.join(format!("open-{}.html", &super::random_hex()[..16]));
    let page = format!(
        "<!doctype html><meta charset=utf-8><meta name=referrer content=no-referrer><meta http-equiv=refresh content=\"0;url={url}\"><title>Overlobby</title><a href=\"{url}\">Open Overlobby</a>"
    );
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW);
    o.open(&path)?.write_all(page.as_bytes())?;
    Ok(path)
}

/// Removes the pages of earlier runs whose tickets can no longer be used.
#[cfg(unix)]
fn sweep(dir: &Path) {
    let old = |e: &std::fs::DirEntry| e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a > super::server::TICKET_TTL));
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("open-") && name.ends_with(".html") && old(&e) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Hands `url` to the usual programs, through a private file; quiet on
/// failure. The file is left for the browser, which may start slowly, and
/// for [`sweep`].
#[cfg(unix)]
fn launch(url: &str) -> bool {
    let Ok(file) = redirect_file(&Paths::defaults().runtime, url) else { return false };
    if launch_path(&file) {
        return true;
    }
    let _ = std::fs::remove_file(&file);
    false
}

#[cfg(unix)]
fn launch_path(file: &Path) -> bool {
    let mut tries: Vec<String> = Vec::new();
    if let Ok(b) = std::env::var("BROWSER") {
        tries.extend(b.split(':').filter(|s| !s.is_empty()).map(String::from));
    }
    tries.extend(["xdg-open", "wslview", "sensible-browser", "x-www-browser"].map(String::from));
    for prog in tries {
        let child = Command::new(&prog).arg(file).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        if let Ok(mut c) = child {
            // xdg-open and friends hand over to the browser and exit.
            for _ in 0..50 {
                match c.try_wait() {
                    Ok(Some(st)) => {
                        if st.success() {
                            return true;
                        }
                        break;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                    Err(_) => break,
                }
            }
            if matches!(c.try_wait(), Ok(None)) {
                // Still running after 5 s: a browser started in the foreground.
                return true;
            }
        }
    }
    false
}

pub(super) fn link(port: u16, ticket: &str) -> String {
    format!("http://127.0.0.1:{port}/#ticket={ticket}")
}

/// The port and ticket of a link made by [`link`], and nothing else: exactly
/// `http://127.0.0.1:<port>/#ticket=<64 lowercase hex>`. Whatever opens the
/// link trusts that origin, so a user part, another host or a path is refused.
pub fn parse_link(l: &str) -> Option<(u16, &str)> {
    let (port, ticket) = l.strip_prefix("http://127.0.0.1:")?.split_once("/#ticket=")?;
    let ok_port = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0');
    let port: u16 = port.parse().ok().filter(|_| ok_port)?;
    super::valid_token(ticket).then_some((port, ticket))
}

/// A one-time link to the running agent's app, asked for over the status
/// pipe or socket: the service's files are closed to the user, and only the
/// agent itself answers there.
#[cfg(windows)]
pub fn one_time_link(paths: &Paths) -> anyhow::Result<String> {
    checked_link(paths, &crate::status::query_doc(&paths.runtime, "open")?)
}

#[cfg(unix)]
pub fn one_time_link(paths: &Paths) -> anyhow::Result<String> {
    let cfg = Config::load(&paths.config)?;
    if !cfg.local_ui.enabled {
        bail!(
            "the app page is turned off in {}. Set `enabled = true` under [local_ui] (or remove that line), restart Overlobby, then run `overlobby open` again",
            paths.config.display()
        );
    }
    let answer = crate::status::ask(&paths.runtime, "open").map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => not_running(paths),
        std::io::ErrorKind::PermissionDenied => anyhow!(
            "not allowed to ask the running Overlobby ({e}). Run `sudo overlobby open`, or run it as the user Overlobby runs as"
        ),
        _ => anyhow!("cannot reach the running Overlobby: {e}"),
    })?;
    checked_link(paths, &answer)
}

/// The agent's answer to `open` from someone who may only read its status.
pub const REFUSED: &str = "refused";

fn checked_link(paths: &Paths, answer: &str) -> anyhow::Result<String> {
    let l = answer.trim();
    if l == REFUSED {
        bail!("only the user Overlobby runs as may open its app. Run `sudo overlobby open`, or run it as that user");
    }
    if l.is_empty() {
        bail!("the app page is turned off in {}, or could not start", paths.config.display());
    }
    // Built again from its parts, so what is used is exactly what was checked.
    let Some((port, ticket)) = parse_link(l) else {
        bail!("the running Overlobby sent an unexpected answer. Restart it and try again");
    };
    Ok(link(port, ticket))
}

pub fn run(paths: &Paths, no_browser: bool) -> anyhow::Result<()> {
    let for_browser = one_time_link(paths)?;
    let for_terminal = one_time_link(paths)?;
    let as_root = crate::platform::is_root();
    let handed = !no_browser && !as_root && launch(&for_browser);
    println!("{}", message(no_browser, as_root, handed, &for_terminal));
    Ok(())
}

/// What `overlobby open` prints. Handing the link over says nothing about
/// whether a page opened, so the link to paste always comes, on a line of
/// its own.
fn message(no_browser: bool, as_root: bool, handed: bool, link: &str) -> String {
    let first = if handed {
        "Sent the Overlobby app to your browser. If no Overlobby page opened, paste this link into your browser:"
    } else if no_browser {
        "Paste this link into your browser:"
    } else if as_root {
        "Not opening a browser as root. Paste this link into your browser:"
    } else {
        "Could not start a browser. Paste this link into your browser:"
    };
    format!("{first}\n\n  {link}\n\nIt works once, for 10 minutes.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_browser_gets_a_private_file_not_the_link() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = std::env::temp_dir().join(format!("overlobby-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let url = link(47844, &"ab".repeat(32));
        let f = redirect_file(&d, &url).unwrap();
        let meta = std::fs::metadata(&f).unwrap();
        assert_eq!((meta.mode() & 0o777, std::fs::metadata(&d).unwrap().permissions().mode() & 0o777), (0o600, 0o700));
        assert!(!f.to_string_lossy().contains("ticket"));
        assert!(std::fs::read_to_string(&f).unwrap().contains(&format!("url={url}\"")));
        // One whose ticket may still work stays for a slow browser; one
        // whose ticket is dead goes.
        let age = |p: &Path, secs: u64| {
            std::fs::File::options().write(true).open(p).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(secs)).unwrap();
        };
        let (old, slow) = (d.join("open-old.html"), d.join("open-slow.html"));
        std::fs::write(&old, "").unwrap();
        std::fs::write(&slow, "").unwrap();
        age(&old, super::super::server::TICKET_TTL.as_secs() + 60);
        age(&slow, 120);
        redirect_file(&d, &url).unwrap();
        assert!(f.exists() && slow.exists() && !old.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The link to paste is always there, and handing it to a browser is not
    /// called opening the page.
    #[test]
    fn the_message_never_claims_the_page_opened() {
        let l = link(47844, &"ab".repeat(32));
        for (no_browser, root, handed) in [(false, false, true), (false, false, false), (true, false, false), (false, true, false)] {
            let m = message(no_browser, root, handed, &l);
            assert!(m.contains(&format!("\n\n  {l}\n\n")), "{m}");
            assert!(m.contains("Paste this link") || m.contains("paste this link"), "{m}");
            assert!(!m.to_lowercase().contains("opening the"), "{m}");
        }
        assert!(message(false, false, true, &l).starts_with("Sent the Overlobby app to your browser. If no Overlobby page opened"));
    }

    #[test]
    fn only_exact_links_are_used() {
        let t = "0123456789abcdef".repeat(4);
        let good = link(47844, &t);
        assert_eq!(parse_link(&good), Some((47844, t.as_str())));
        assert_eq!(parse_link(&link(1, &t)), Some((1, t.as_str())));
        for bad in [
            format!("http://127.0.0.1:1@evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844@evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844.evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844/x#ticket={t}"),
            format!("http://127.0.0.1:47844/#ticket={t}&x"),
            format!("http://127.0.0.1:47844/#ticket={}", t.to_uppercase()),
            format!("http://127.0.0.1:47844/#ticket={}", &t[1..]),
            format!("http://127.0.0.1:65536/#ticket={t}"),
            format!("http://127.0.0.1:0/#ticket={t}"),
            format!("http://127.0.0.1:047844/#ticket={t}"),
            format!("http://127.0.0.1:+1/#ticket={t}"),
            format!("http://127.0.0.1:/#ticket={t}"),
            format!("http://localhost:47844/#ticket={t}"),
            format!("https://127.0.0.1:47844/#ticket={t}"),
            format!("http://127.0.0.1:47844/?#ticket={t}"),
            "{\"format\":1}".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_link(&bad), None, "{bad}");
        }
        let p = Paths { config: "/nonexistent/agent.toml".into(), state: "/nonexistent".into(), runtime: "/nonexistent".into() };
        assert_eq!(checked_link(&p, &format!("{good}\n")).unwrap(), good);
        assert!(checked_link(&p, "http://127.0.0.1:1@evil.example/").is_err());
        assert!(checked_link(&p, "\n").is_err());
        assert!(checked_link(&p, "refused\n").unwrap_err().to_string().contains("sudo overlobby open"));
    }
}
