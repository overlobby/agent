//! Overlobby for Windows: double-click it and it runs the host agent, shows
//! its status in a window and sits in the tray. Closing the window leaves
//! the agent running; "Quit Overlobby" in the tray menu stops it.
//!
//! With the service installed (`overlobby service install`) the agent runs
//! there instead, and this is only the window and the tray icon. `--tray`
//! starts without the window, for starting with Windows.
//!
//! - `app`: the event loop tying the agent, the tray icon and the window together.
//! - `window`: the window's contents (WebView2 showing the agent's local
//!   page). The only part to replace for a fully native interface.
//! - `single`: one running copy; starting it again shows the first one's window.
#![cfg_attr(windows, windows_subsystem = "windows")]
// Nothing from the agent, the window or Windows may panic the app.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod single;
#[cfg(windows)]
mod window;

#[cfg(windows)]
fn main() {
    app::main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "The Overlobby desktop app runs on Windows. On Linux, use `overlobby run` and `overlobby open`."
    );
    std::process::exit(1);
}
