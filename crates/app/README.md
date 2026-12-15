# Overlobby for Windows

`overlobby-app.exe` is the host agent with a window and a tray icon, in one
file. Double-click it: the agent starts, and the window shows its status and
setup. Closing the window leaves the agent running; click the tray icon to
open it again, or right-click it and choose "Quit Overlobby" to stop it.
Starting the program a second time shows the first one's window.

With the service installed (`overlobby service install`,
[crates/agent](../agent/README.md))
the agent runs there instead, starting with Windows, and this program is only
the window and the tray icon. The tray menu also takes the games offline or
brings them online. "Quit Overlobby" stops the services too, so nothing is left
running; opening the app or restarting Windows starts them again.
`--tray` starts it without the window.

The app needs no admin rights, and its agent changes none of the computer's
network settings. The installer needs admin rights once: it also installs the
agent's service and boost routing, which runs as the system account, and the
updater. What each part may do, and what leaves the computer, is in
[crates/agent](../agent/README.md#what-it-does-on-your-computer). The window
is WebView2, which Windows 11 includes; no browser engine ships with the app,
and no browser is opened except for links to our website.

Settings, the key and the log are in `%LOCALAPPDATA%\overlobby`: `agent.toml`,
`state\` and `logs\overlobby.log`. The service has its own in
`%ProgramData%\overlobby`. The window is InPrivate, so its session ends with
it; the page's own settings (the theme) are kept in `window-settings.txt`, and
WebView2 keeps its program files in `webview\`.

## How it fits together

| File | Job |
|---|---|
| `src/app.rs` | Event loop: the agent on its own thread, the tray icon, the window |
| `src/window.rs` | The window's contents. A native interface would replace only this file |
| `src/single.rs` | One running copy per user and sign-in session |
| `res/` | Icon, manifest, version details |

The agent runs through `overlobby_agent::embed`, which starts it without a
PoP list if there is none yet, so that a new host can open the app and pair.
The window gets its page through a one-time link, exactly as `overlobby open`
does ([crates/agent](../agent/README.md), "The app page").

## Installer

`overlobby-windows-x86_64.msi` holds both programs and `wintun.dll`, the
driver of boost routing's adapter as its authors signed it. It installs them
into `C:\Program Files\Overlobby`, adds that folder to the system `PATH`,
runs `overlobby service install`, adds a Start menu entry, and starts the app
with `--tray` for everyone who signs in. Uninstalling runs
`overlobby service uninstall`.

## Building the programs alone

Build the screens first, or the window says they were not included:

```sh
pnpm --filter @overlobby/client build
cargo build --release -p overlobby-app -p overlobby-agent --target x86_64-pc-windows-msvc
```

On Windows this needs Rust and the Visual Studio Build Tools. From Linux or
WSL it also works with `clang-cl`, `lld-link`, `llvm-lib` and `llvm-rc` on
PATH plus the MSVC and Windows SDK headers and libraries. Add
`-Ctarget-feature=+crt-static` to `RUSTFLAGS` so the program does not need
the Visual C++ runtime installed.

## Open

- Code signing is not done. Until then Windows warns about a downloaded installer, and
  Smart App Control, where it is on, blocks it.
