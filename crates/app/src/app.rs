//! The event loop: the agent on its own thread or in the service, the tray
//! icon, the window.
//!
//! The window trusts the agent's page only at the address of the last link
//! the agent itself gave (through its pipe, whose server is checked). When
//! the agent may have gone (the service stops or restarts, or the page gets
//! no answer or is refused), the window shows a message of ours at once and
//! asks for a new link: another program may have the old port by then.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use overlobby_agent::embed::service::{self, State};
use overlobby_agent::embed::{self, Agent};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::single;
use crate::window::{AppWindow, Kept, Page};

const OPEN: &str = "open";
const QUIT: &str = "quit";
const SWITCH: &str = "switch";
/// How often the agent is checked.
const TICK: Duration = Duration::from_secs(1);
/// How long a starting agent may take to serve its page.
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// How soon after one new link the page may get another, so a page that
/// keeps being refused does not ask in a loop. A later one waits, it is not
/// dropped.
const RELINK_EVERY: Duration = Duration::from_secs(10);
/// At most one link opened in the browser this often.
const OPEN_EVERY: Duration = Duration::from_secs(1);

enum Msg {
    /// Open the window, or bring it to the front.
    Show,
    Quit,
    /// Stop the service, or start it when it is stopped.
    Switch,
    /// The answer to link request number `.0`: a one-time link to the
    /// agent's page, or why there is none.
    Link(u64, Result<String, String>),
    Page(Page),
}

struct App {
    agent: Option<Agent>,
    /// Why there is no agent, when it could not start or stopped.
    problem: Option<String>,
    window: Option<AppWindow>,
    tray: Option<TrayIcon>,
    /// The menu item that stops or starts the service; `None` without one,
    /// or for a user who may not.
    switch: Option<MenuItem>,
    /// The agent runs in the service.
    in_service: bool,
    /// This user may start and stop the service: administrators and the
    /// user who installed it. Only they may open its page, too.
    control: bool,
    /// What the service did when last looked at, and its process.
    service: State,
    service_pid: Option<u32>,
    proxy: EventLoopProxy<Msg>,
    /// The number of the newest link request. Answers to older ones, and
    /// requests made before the page last changed, are dropped.
    asked: Arc<AtomicU64>,
    /// When the page last got a new link because it lost the agent.
    relinked: Option<Instant>,
    /// When the next new link is due, if one had to wait.
    relink_due: Option<Instant>,
    /// When a link was last opened in the browser.
    opened: Option<Instant>,
    /// The page's settings, kept across windows.
    kept: Kept,
}

/// Tells the user about a problem that leaves no window to show it in.
fn alert(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (text, title) = (wide(text), wide("Overlobby"));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    };
}

pub fn main() {
    // A windowed program has nowhere to print a panic.
    std::panic::set_hook(Box::new(|p| tracing::error!("{p}")));
    // Not `args()`, which panics on an argument that is not Unicode.
    let in_tray = std::env::args_os().any(|a| a == "--tray");
    let first = match single::acquire(!in_tray) {
        single::Start::First(f) => f,
        single::Start::Second => return,
        single::Start::Blocked => {
            alert("Overlobby can’t start: another program is using its name. Restart this PC, then try again.");
            return;
        }
    };
    if let Err(e) = embed::log_to_file() {
        alert(&format!("Overlobby can't write its log: {e:#}"));
    }

    let events = EventLoopBuilder::<Msg>::with_user_event().build();
    let proxy = events.create_proxy();
    let send = |proxy: &EventLoopProxy<Msg>, m: Msg| {
        let _ = proxy.send_event(m);
    };
    let p = proxy.clone();
    first.on_show(move || send(&p, Msg::Show));
    let p = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| match e.id.0.as_str() {
        OPEN => send(&p, Msg::Show),
        QUIT => send(&p, Msg::Quit),
        SWITCH => send(&p, Msg::Switch),
        _ => {}
    })));
    let p = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |e| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = e
        {
            send(&p, Msg::Show);
        }
    }));

    let mut app = App {
        agent: None,
        problem: None,
        window: None,
        tray: None,
        switch: None,
        in_service: false,
        control: false,
        service: State::NotInstalled,
        service_pid: None,
        proxy,
        asked: Arc::default(),
        relinked: None,
        relink_due: None,
        opened: None,
        kept: Kept::load(&embed::data_dir()),
    };
    events.run(move |event, target, flow| {
        *flow = ControlFlow::WaitUntil(Instant::now() + TICK);
        match event {
            Event::NewEvents(StartCause::Init) => {
                app.start_agent(in_tray);
                match tray(app.in_service && app.control, app.service) {
                    Ok((icon, switch)) => {
                        app.tray = Some(icon);
                        app.switch = switch;
                    }
                    Err(e) => tracing::error!("no tray icon: {e:#}"),
                }
                // Without an icon only the window shows that it runs.
                if !in_tray || app.tray.is_none() {
                    app.show(target);
                }
            }
            Event::NewEvents(_) => app.check_agent(),
            Event::UserEvent(Msg::Show) => app.show(target),
            Event::UserEvent(Msg::Switch) => app.switch_service(),
            Event::UserEvent(Msg::Link(n, r)) => app.link(n, r),
            Event::UserEvent(Msg::Page(p)) => app.page(p),
            Event::UserEvent(Msg::Quit) => {
                app.quit();
                if app.in_service && app.control {
                    if let Err(e) = service::quit() {
                        tracing::error!("{e:#}");
                        alert(&format!("Overlobby is still running in the background: {e:#}."));
                    }
                }
                *flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } if app.window.as_ref().is_some_and(|w| w.id() == window_id) => {
                app.window = None;
                app.forget_links();
                // Without a tray icon nothing could reopen or quit it.
                if app.tray.is_none() {
                    app.quit();
                    *flow = ControlFlow::Exit;
                }
            }
            _ => {}
        }
    });
}

/// The menu item's text, and whether it can be used now.
fn switch_label(s: State) -> (&'static str, bool) {
    match s {
        State::Stopped => ("Bring games online", true),
        State::Running => ("Take games offline", true),
        _ => ("One moment…", false),
    }
}

/// `switch`: offer to stop and start the service, which is now `service`.
fn tray(switch: bool, service: State) -> anyhow::Result<(TrayIcon, Option<MenuItem>)> {
    let menu = Menu::new();
    menu.append_items(&[
        &MenuItem::with_id(OPEN, "Open Overlobby", true, None),
        &PredefinedMenuItem::separator(),
    ])?;
    let switch = if !switch {
        None
    } else {
        let (text, on) = switch_label(service);
        let switch = MenuItem::with_id(SWITCH, text, on, None);
        menu.append(&switch)?;
        Some(switch)
    };
    menu.append(&MenuItem::with_id(QUIT, "Quit Overlobby", true, None))?;
    let icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip("Overlobby")
        .with_icon(Icon::from_resource(1, None)?)
        .build()?;
    Ok((icon, switch))
}

impl App {
    /// `in_tray`: Windows started us, not the user.
    fn start_agent(&mut self, in_tray: bool) {
        self.service = service::state();
        if self.service != State::NotInstalled {
            self.in_service = true;
            self.control = service::may_control();
            // It starts with Windows, so it is stopped only after "Quit
            // Overlobby" or "Take games offline". Opening the app undoes both.
            if !in_tray && self.control {
                // It may still be stopping.
                let end = Instant::now() + Duration::from_secs(5);
                while self.service == State::Changing && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(100));
                    self.service = service::state();
                }
                if self.service == State::Stopped {
                    if let Err(e) = service::open() {
                        tracing::error!("{e:#}");
                    }
                }
            }
            (self.service, self.service_pid) = service::state_and_pid();
            tracing::info!("showing the service ({:?})", self.service);
            return;
        }
        // An agent started another way (`overlobby run`) is shown, not doubled.
        if embed::app_link().is_ok() {
            tracing::info!("showing the agent that is already running");
            return;
        }
        match Agent::start() {
            Ok(a) => self.agent = Some(a),
            Err(e) => self.problem = Some(format!("{e:#}")),
        }
    }

    fn check_agent(&mut self) {
        if self.in_service {
            let (now, pid) = service::state_and_pid();
            if now != self.service {
                if let Some(switch) = &self.switch {
                    let (text, on) = switch_label(now);
                    switch.set_text(text);
                    switch.set_enabled(on);
                }
            }
            // Stopped, starting, or a new process: the old page goes.
            if (now, pid) != (self.service, self.service_pid) {
                self.service = now;
                self.service_pid = pid;
                self.show_service();
            }
        }
        if self.relink_due.is_some_and(|t| Instant::now() >= t) {
            self.relink_due = None;
            self.relink();
        }
        let Some(why) = self.agent.as_ref().and_then(Agent::ended) else {
            return;
        };
        self.agent = None;
        self.forget_links();
        if let Some(w) = &self.window {
            say_stopped(w, &why);
        }
        self.problem = Some(why);
    }

    fn switch_service(&mut self) {
        let r = if service::state() == State::Stopped {
            service::start()
        } else {
            service::stop()
        };
        if let Err(e) = r {
            tracing::error!("{e:#}");
            alert(&format!("{e:#}."));
        }
    }

    fn show<T>(&mut self, target: &EventLoopWindowTarget<T>) {
        if let Some(w) = &self.window {
            w.focus();
            return;
        }
        let proxy = self.proxy.clone();
        let on_page = move |p| {
            let _ = proxy.send_event(Msg::Page(p));
        };
        let w = match AppWindow::open(target, &embed::data_dir(), &self.kept.script(), on_page) {
            Ok(w) => w,
            Err(e) => {
                tracing::error!("cannot open the window: {e:#}");
                alert(&format!(
                    "Overlobby can't open its window. It needs Microsoft Edge WebView2, which comes with Windows 11. \
                     Get it from https://go.microsoft.com/fwlink/p/?LinkId=2124703, then try again.\n\nDetails: {e:#}"
                ));
                return;
            }
        };
        self.window = Some(w);
        self.relinked = None;
        match &self.problem {
            Some(why) => {
                if let Some(w) = &self.window {
                    say_stopped(w, why);
                }
            }
            None if self.in_service => self.show_service(),
            None => self.ask_for_link(),
        }
    }

    /// Shows what the service is doing, or its page once it runs.
    fn show_service(&mut self) {
        if self.window.is_none() {
            return;
        }
        self.forget_links();
        let Some(w) = &self.window else { return };
        match self.service {
            // Unknown: the service manager would not say; the pipe may still.
            State::Running | State::Unknown => {
                w.wait();
                self.ask_for_link();
            }
            State::Stopped if self.control => w.say(
                "Your games are offline",
                "Players can’t join. To bring your games online, right-click the Overlobby icon next to the clock.",
            ),
            State::Stopped => w.say("Your games are offline", "Players can’t join. Restart this PC to bring them online."),
            State::Changing => w.say("One moment…", ""),
            State::NotInstalled => w.say("Overlobby isn’t installed", "Install it again, then open it."),
        }
    }

    /// Drops every link on its way, and any new link waiting to be asked for.
    fn forget_links(&mut self) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.relink_due = None;
    }

    /// Waits for the agent's page off the event loop, which must not block.
    /// Only the newest request counts.
    fn ask_for_link(&self) {
        let n = self.asked.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let asked = self.asked.clone();
        let proxy = self.proxy.clone();
        let spawned = std::thread::Builder::new().name("overlobby-link".into()).spawn(move || {
            let end = Instant::now() + START_TIMEOUT;
            let r = loop {
                // A newer request, or the page changed: nobody wants this one.
                if asked.load(Ordering::SeqCst) != n {
                    return;
                }
                match embed::app_link() {
                    Ok(l) => break Ok(l),
                    Err(e) if Instant::now() >= end => break Err(format!("{e:#}")),
                    Err(_) => std::thread::sleep(Duration::from_millis(150)),
                }
            };
            let _ = proxy.send_event(Msg::Link(n, r));
        });
        if let Err(e) = spawned {
            tracing::error!("cannot wait for the app page: {e}");
        }
    }

    fn page(&mut self, p: Page) {
        match p {
            Page::Dark(dark) => {
                if let Some(w) = &self.window {
                    w.set_dark(dark);
                }
            }
            Page::Expired | Page::Gone => {
                // Only from the agent's page; a late one from a page already
                // replaced changes nothing.
                let Some(w) = self.window.as_ref().filter(|w| w.loaded()) else { return };
                // The service's own state says when it stops or restarts.
                if self.in_service && self.service != State::Running {
                    return;
                }
                w.wait();
                self.forget_links();
                self.relink();
            }
            Page::Keep(k, v) => self.kept.set(k, Some(v)),
            Page::Forget(k) => self.kept.set(k, None),
            Page::Open(url) => self.open_url(&url),
        }
    }

    /// Opens a link from the window in the browser: only while the user is
    /// in the window, and not more than once a second, so a page cannot
    /// open the browser by itself or over and over.
    fn open_url(&mut self, url: &str) {
        if !self.window.as_ref().is_some_and(AppWindow::in_front) {
            tracing::info!("not opening a link while the window is not in front");
            return;
        }
        if self.opened.is_some_and(|t| t.elapsed() < OPEN_EVERY) {
            return;
        }
        self.opened = Some(Instant::now());
        if !embed::open_url(url) {
            tracing::warn!("cannot open a link in the browser");
        }
    }

    /// Gives the page a new link after it lost the agent, or schedules it
    /// for when [`RELINK_EVERY`] has passed.
    fn relink(&mut self) {
        if self.window.is_none() || self.problem.is_some() {
            return;
        }
        if let Some(t) = self.relinked.filter(|t| t.elapsed() < RELINK_EVERY) {
            self.relink_due = Some(t + RELINK_EVERY);
            return;
        }
        self.relinked = Some(Instant::now());
        tracing::info!("the app page lost the host app; getting a new link");
        self.ask_for_link();
    }

    fn link(&mut self, n: u64, r: Result<String, String>) {
        if n != self.asked.load(Ordering::SeqCst) {
            return;
        }
        let Some(w) = &self.window else { return };
        match r {
            Ok(link) => w.load(&link),
            // Already explained in the window.
            Err(_) if self.problem.is_some() => {}
            Err(why) if self.in_service && self.control => w.say(
                "Overlobby doesn’t answer",
                &format!(
                    "Take your games offline and bring them online again: right-click the Overlobby icon next to the clock.\n\nDetails: {why}\nLog: {}",
                    service::log_file().display()
                ),
            ),
            Err(why) if self.in_service => w.say(
                "Overlobby can’t open here",
                &format!("Only the person who installed it on this PC can open it.\n\nDetails: {why}"),
            ),
            Err(why) => {
                // An agent run another way may come back: keep looking.
                say_stopped(w, &why);
                self.relink_due = Some(Instant::now() + RELINK_EVERY);
            }
        }
    }

    /// Ends this program's own part; a service goes on.
    fn quit(&mut self) {
        // Remove what the user sees first; the agent may take a moment.
        self.window = None;
        self.tray = None;
        self.forget_links();
        if let Some(a) = self.agent.take() {
            a.stop();
        }
    }
}

fn say_stopped(w: &AppWindow, why: &str) {
    w.say(
        "Overlobby can’t run",
        &format!("Quit it from its icon next to the clock, then open it again.\n\nDetails: {why}\nLog: {}", embed::log_file().display()),
    );
}
