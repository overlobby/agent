//! The app's window: the agent's local page in the system's WebView2.
//!
//! It exists only while it is open, so a closed window costs no memory. It
//! may show the agent's own page and nothing else; links to anywhere else
//! open in the user's browser, through the app (see [`Page::Open`]).
//!
//! The WebView is InPrivate: nothing the page holds (its session token in
//! sessionStorage, the one-time link in its history) is written to disk.
//! The page's own settings in localStorage (`overlobby.*`, such as the
//! theme in apps/client/src/theme.ts) are kept by the app instead
//! ([`Kept`]), so they outlive the window.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use tao::dpi::LogicalSize;
use tao::event_loop::EventLoopWindowTarget;
use tao::platform::windows::{IconExtWindows, WindowExtWindows};
use tao::window::{Icon, Theme, Window, WindowBuilder, WindowId};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use wry::{
    NewWindowResponse, PermissionResponse, ScrollBarStyle, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows,
};

/// The sidebar's colour in the dark theme (`--frame` in apps/client/src/styles.css).
const BACKGROUND: (u8, u8, u8, u8) = (0x0f, 0x0e, 0x15, 0xff);

/// The title bar in both themes, as 0x00BBGGRR: the sidebar's colour, so the
/// two read as one surface, and its text.
const FRAME_DARK: (u32, u32) = (0x0015_0e0f, 0x00d4_b8bd);
const FRAME_LIGHT: (u32, u32) = (0x00f0_e8ea, 0x005f_4247);

/// Tells us which theme the page is showing, now and when it changes, so the
/// title bar can match it.
const REPORT_THEME: &str = r#"
addEventListener('DOMContentLoaded', () => {
  const root = document.documentElement
  const device = matchMedia('(prefers-color-scheme: dark)')
  let last
  const report = () => {
    const t = root.dataset.theme
    const dark = t === 'system' ? device.matches : t !== 'light'
    if (dark !== last) window.ipc.postMessage(dark ? 'dark' : 'light')
    last = dark
  }
  new MutationObserver(report).observe(root, { attributes: true, attributeFilter: ['data-theme'] })
  device.addEventListener('change', report)
  report()
})
"#;

/// Tells us when the page loses the agent: it no longer takes the page's
/// token (it restarted, or the session ran out), or it does not answer at
/// all (it stopped). The app then gets a new link itself, which also finds
/// the agent's port again. Runs before the page's own scripts.
const REPORT_EXPIRED: &str = r#"
(() => {
  const fetch = window.fetch.bind(window)
  window.fetch = async (...args) => {
    let res
    try {
      res = await fetch(...args)
    } catch (e) {
      // The page's own time limit is not a missing agent.
      if (!(e instanceof DOMException && e.name === 'AbortError')) window.ipc.postMessage('gone')
      throw e
    }
    if (res.status === 401) window.ipc.postMessage('expired')
    return res
  }
})()
"#;

/// Puts the kept settings into localStorage before the page reads them, and
/// tells us of each change. `__KEPT__` is replaced by [`Kept::script`].
const KEEP: &str = r#"
(() => {
  let store
  try {
    store = window.localStorage
    for (const [k, v] of __KEPT__) if (store.getItem(k) === null) store.setItem(k, v)
  } catch {
    return
  }
  const ours = (k) => typeof k === 'string' && k.startsWith('overlobby.')
  const set = Storage.prototype.setItem
  const remove = Storage.prototype.removeItem
  Storage.prototype.setItem = function (k, v) {
    set.call(this, k, v)
    if (this === store && ours(k)) window.ipc.postMessage('keep:' + k + '\n' + String(v))
  }
  Storage.prototype.removeItem = function (k) {
    remove.call(this, k)
    if (this === store && ours(k)) window.ipc.postMessage('forget:' + k)
  }
})()
"#;

/// What the page tells the app, or asks of it.
pub enum Page {
    /// It shows its dark (true) or light theme.
    Dark(bool),
    /// The agent refused its token.
    Expired,
    /// The agent did not answer at all.
    Gone,
    /// It stored a setting; see [`Kept`].
    Keep(String, String),
    Forget(String),
    /// A link to somewhere other than the agent's page, for the browser.
    Open(String),
}

pub struct AppWindow {
    // Dropped before the window that holds it.
    view: WebView,
    window: Window,
    /// `http://127.0.0.1:PORT/` of the agent while its page is shown.
    origin: Arc<Mutex<Option<String>>>,
    _context: WebContext,
}

impl AppWindow {
    /// Opens the window with a "starting" message; [`Self::load`] follows.
    /// `kept`: the page's settings, from [`Kept::script`]. `on_page` hears
    /// from the page, inside WebView2's callbacks: it must only pass it on.
    pub fn open<T>(
        target: &EventLoopWindowTarget<T>,
        data: &Path,
        kept: &str,
        on_page: impl Fn(Page) + 'static,
    ) -> anyhow::Result<Self> {
        let window = WindowBuilder::new()
            .with_title("Overlobby")
            .with_inner_size(LogicalSize::new(960.0, 640.0))
            .with_min_inner_size(LogicalSize::new(480.0, 400.0))
            .with_background_color(BACKGROUND)
            // Until the page reports its own theme.
            .with_theme(Some(Theme::Dark))
            .with_window_icon(Icon::from_resource(1, None).ok())
            .build(target)?;
        let origin: Arc<Mutex<Option<String>>> = Arc::default();
        let allowed = origin.clone();
        let on_page: Rc<dyn Fn(Page)> = Rc::new(on_page);
        let (on_nav, on_new) = (on_page.clone(), on_page.clone());
        // WebView2 still needs a folder of its own, though InPrivate keeps no
        // browsing data in it.
        let mut context = WebContext::new(Some(data.join("webview")));
        let view = WebViewBuilder::new_with_web_context(&mut context)
            .with_incognito(true)
            .with_background_color(BACKGROUND)
            .with_html(message("Starting…", "This takes a moment."))
            .with_initialization_script_for_main_only(KEEP.replace("__KEPT__", kept), true)
            .with_initialization_script_for_main_only(REPORT_THEME, true)
            .with_initialization_script_for_main_only(REPORT_EXPIRED, true)
            .with_ipc_handler(move |m| {
                if let Some(p) = parse(m.body()) {
                    on_page(p);
                }
            })
            // Thin, and hidden until needed, like the rest of Windows 11.
            .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
            .with_devtools(false)
            .with_browser_accelerator_keys(false)
            .with_default_context_menus(false)
            // The page needs no camera, location, notifications or files.
            .with_permission_handler(|_| PermissionResponse::Deny)
            .with_download_started_handler(|_, _| false)
            .with_navigation_handler(move |url| {
                let origin = allowed.lock().unwrap_or_else(|p| p.into_inner());
                if may_show(&url, origin.as_deref()) {
                    return true;
                }
                on_nav(Page::Open(url));
                false
            })
            .with_new_window_req_handler(move |url, _| {
                on_new(Page::Open(url));
                NewWindowResponse::Deny
            })
            .build(&window)?;
        let this = Self {
            view,
            window,
            origin,
            _context: context,
        };
        this.set_dark(true);
        Ok(this)
    }

    pub fn id(&self) -> WindowId {
        self.window.id()
    }

    pub fn set_dark(&self, dark: bool) {
        self.window
            .set_theme(Some(if dark { Theme::Dark } else { Theme::Light }));
        let (frame, text) = if dark { FRAME_DARK } else { FRAME_LIGHT };
        for (attribute, colour) in [
            (DWMWA_CAPTION_COLOR, frame),
            (DWMWA_BORDER_COLOR, frame),
            (DWMWA_TEXT_COLOR, text),
        ] {
            // Windows 10 doesn't know these and refuses; it keeps its own dark or light title bar.
            // SAFETY: the window is ours and alive, and the value is the u32 whose size is given.
            unsafe {
                DwmSetWindowAttribute(
                    self.window.hwnd() as _,
                    attribute as u32,
                    (&raw const colour).cast(),
                    4,
                )
            };
        }
    }

    pub fn focus(&self) {
        self.window.set_minimized(false);
        self.window.set_focus();
    }

    /// Whether the user is in this window now. Not tao's `is_focused`, which
    /// is false while the page inside has the keyboard.
    pub fn in_front(&self) -> bool {
        // SAFETY: no arguments; the handle is only compared.
        let front = unsafe { GetForegroundWindow() };
        front as isize == self.window.hwnd()
    }

    /// Whether the agent's page is shown, or on its way.
    pub fn loaded(&self) -> bool {
        self.origin
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    /// Shows the agent's page. `link` works once, and must be exactly what
    /// the agent makes: its origin is the only one the window will show.
    pub fn load(&self, link: &str) {
        let Some(origin) = origin_of(link) else {
            tracing::error!("not showing an unexpected app link");
            self.say(
                "Overlobby can’t open",
                "Another program answered in its place. Quit Overlobby from its icon next to the clock, then open it again.",
            );
            return;
        };
        *self.origin.lock().unwrap_or_else(|p| p.into_inner()) = Some(origin);
        if let Err(e) = self.view.load_url(link) {
            tracing::error!("cannot show the app page: {e}");
        }
    }

    /// Shows a plain message instead of the page. From now on nothing from
    /// the agent's last address is shown, until [`Self::load`] gives a new one:
    /// another program may have that port by now.
    pub fn say(&self, title: &str, detail: &str) {
        *self.origin.lock().unwrap_or_else(|p| p.into_inner()) = None;
        if let Err(e) = self.view.load_html(&message(title, detail)) {
            tracing::error!("cannot show a message: {e}");
        }
    }

    /// The message shown while the page is on its way.
    pub fn wait(&self) {
        self.say("Starting…", "This takes a moment.");
    }
}

fn parse(m: &str) -> Option<Page> {
    Some(match m {
        "dark" => Page::Dark(true),
        "light" => Page::Dark(false),
        "expired" => Page::Expired,
        "gone" => Page::Gone,
        _ => {
            if let Some(rest) = m.strip_prefix("keep:") {
                let (k, v) = rest.split_once('\n')?;
                Page::Keep(k.to_owned(), v.to_owned())
            } else {
                Page::Forget(m.strip_prefix("forget:")?.to_owned())
            }
        }
    })
}

/// Settings the page keeps in localStorage, which InPrivate would lose with
/// the window: kept by the app in `window-settings.txt` in its data folder,
/// one `key<TAB>value` a line. Nothing secret: the page keeps its token in
/// sessionStorage, which is not kept.
pub struct Kept {
    path: PathBuf,
    items: BTreeMap<String, String>,
}

/// Enough for the few settings the page has.
const KEPT_MAX: usize = 32;
const KEPT_VALUE_MAX: usize = 4096;

fn may_keep(k: &str, v: &str) -> bool {
    k.starts_with("overlobby.")
        && k.len() <= 64
        && k.bytes().all(|b| b.is_ascii_graphic())
        && v.len() <= KEPT_VALUE_MAX
        && !v.contains(['\n', '\r', '\t'])
}

impl Kept {
    pub fn load(data: &Path) -> Self {
        let path = data.join("window-settings.txt");
        let items = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter(|(k, v)| may_keep(k, v))
            .take(KEPT_MAX)
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Self { path, items }
    }

    /// `None` keeps nothing.
    pub fn set(&mut self, key: String, value: Option<String>) {
        let changed = match value {
            Some(v) if may_keep(&key, &v) => {
                (self.items.len() < KEPT_MAX || self.items.contains_key(&key))
                    && self.items.insert(key, v.clone()).as_ref() != Some(&v)
            }
            Some(_) => false,
            None => self.items.remove(&key).is_some(),
        };
        if changed {
            self.save();
        }
    }

    fn save(&self) {
        let text: String = self
            .items
            .iter()
            .map(|(k, v)| format!("{k}\t{v}\n"))
            .collect();
        let tmp = self.path.with_extension("tmp");
        let r = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            tracing::warn!("cannot keep the window's settings: {e}");
        }
    }

    /// The settings as a JavaScript array of `[key, value]` pairs.
    pub fn script(&self) -> String {
        let pairs: Vec<String> = self
            .items
            .iter()
            .map(|(k, v)| format!("[{},{}]", js_string(k), js_string(v)))
            .collect();
        format!("[{}]", pairs.join(","))
    }
}

/// `s` as a JavaScript string literal.
fn js_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The origin of a link to the agent's page, `http://127.0.0.1:<port>/`, if
/// the link is exactly `http://127.0.0.1:<port>/#ticket=<64 lowercase hex>`.
fn origin_of(link: &str) -> Option<String> {
    let (port, ticket) = link
        .strip_prefix("http://127.0.0.1:")?
        .split_once("/#ticket=")?;
    let port_ok = !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit());
    let ticket_ok = ticket.len() == 64
        && ticket
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let port: u16 = port.parse().ok().filter(|_| port_ok && ticket_ok)?;
    Some(format!("http://127.0.0.1:{port}/"))
}

/// The agent's page, or our own messages (which load as about:/data: pages).
fn may_show(url: &str, origin: Option<&str>) -> bool {
    url == "about:blank"
        || url.starts_with("data:text/html")
        || origin.is_some_and(|o| url.starts_with(o))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn message(title: &str, detail: &str) -> String {
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><title>Overlobby</title><style>\
         body{{margin:0;min-height:100vh;display:grid;place-content:center;gap:12px;padding:32px;box-sizing:border-box;\
         background:#0f0e15;color:#f4f2fb;font:14px/1.5 'Segoe UI',sans-serif;text-align:center}}\
         h1{{margin:0;font-size:22px;font-weight:600}}p{{margin:0;max-width:60ch;color:#bdb8d4;white-space:pre-wrap;overflow-wrap:anywhere}}\
         </style><main role=status><h1>{}</h1><p>{}</p></main></html>",
        escape(title),
        escape(detail)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_agents_page_is_shown() {
        let o = Some("http://127.0.0.1:47844/");
        assert!(may_show("http://127.0.0.1:47844/#ticket=ab", o));
        assert!(may_show("http://127.0.0.1:47844/connection", o));
        assert!(may_show("about:blank", None));
        for other in [
            "http://127.0.0.1:4784/",
            "http://127.0.0.1:47844.example.com/",
            "https://example.com/",
            "file:///C:/Windows/",
        ] {
            assert!(!may_show(other, o), "{other}");
        }
        assert!(!may_show("http://127.0.0.1:47844/", None));
    }

    #[test]
    fn only_exact_links_give_an_origin() {
        let t = "0123456789abcdef".repeat(4);
        assert_eq!(
            origin_of(&format!("http://127.0.0.1:47844/#ticket={t}")).as_deref(),
            Some("http://127.0.0.1:47844/")
        );
        for bad in [
            format!("http://127.0.0.1:1@evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844@evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844.evil.example/#ticket={t}"),
            format!("http://127.0.0.1:47844/x#ticket={t}"),
            format!("http://127.0.0.1:47844/#ticket={t}x"),
            format!("http://127.0.0.1:47844/#ticket={}", t.to_uppercase()),
            format!("http://127.0.0.1:47844/#ticket={}", &t[1..]),
            format!("http://127.0.0.1:65536/#ticket={t}"),
            format!("http://127.0.0.1:047844/#ticket={t}"),
            format!("http://127.0.0.1:/#ticket={t}"),
            format!("http://localhost:47844/#ticket={t}"),
            format!("https://127.0.0.1:47844/#ticket={t}"),
            format!(" http://127.0.0.1:47844/#ticket={t}"),
        ] {
            assert_eq!(origin_of(&bad), None, "{bad}");
        }
    }

    #[test]
    fn page_messages() {
        assert!(matches!(parse("keep:overlobby.theme\nlight"), Some(Page::Keep(k, v)) if k == "overlobby.theme" && v == "light"));
        assert!(matches!(parse("forget:overlobby.theme"), Some(Page::Forget(k)) if k == "overlobby.theme"));
        assert!(matches!(parse("gone"), Some(Page::Gone)));
        assert!(parse("keep:no-value").is_none());
        assert!(parse("other").is_none());
    }

    #[test]
    fn settings_are_kept_safely() {
        assert!(may_keep("overlobby.theme", "dark"));
        assert!(!may_keep("other", "dark"));
        assert!(!may_keep("overlobby.x", "a\nb"));
        assert!(!may_keep("overlobby.x", &"a".repeat(KEPT_VALUE_MAX + 1)));
        assert_eq!(js_string("a\"b\\c\u{2028}\u{1}"), r#""a\"b\\c\u2028\u0001""#);
        let dir = std::env::temp_dir().join(format!("overlobby-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut k = Kept::load(&dir);
        k.set("overlobby.theme".into(), Some("light".into()));
        k.set("overlobby.bad".into(), Some("a\tb".into()));
        assert_eq!(Kept::load(&dir).script(), r#"[["overlobby.theme","light"]]"#);
        k.set("overlobby.theme".into(), None);
        assert_eq!(Kept::load(&dir).script(), "[]");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn messages_are_escaped() {
        assert!(message("a", "<script>x</script>").contains("&lt;script&gt;"));
    }
}
