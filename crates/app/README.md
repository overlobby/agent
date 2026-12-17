# Overlobby for Windows

`overlobby-app.exe` is the [host agent](../agent/README.md) with a tray icon and a
WebView2 window that shows the [screens](../../apps/client/README.md). It needs no
admin rights. With the service installed, the agent runs there and this is only the
window and the icon. "Quit Overlobby" stops the services too, so nothing is left
running.

Without the service, settings, key and log are in `%LOCALAPPDATA%\overlobby`. The
window is InPrivate, so its session ends with it. A native interface would replace
only `src/window.rs`.

## Building the programs alone

For the installer, see [deploy/windows](../../deploy/windows/README.md).

```sh
pnpm --filter @overlobby/client build
cargo build --release -p overlobby-app -p overlobby-agent --target x86_64-pc-windows-msvc
```

This needs the Visual Studio Build Tools. From Linux or WSL, copy the settings in
`deploy/windows/build.sh`. Add `-Ctarget-feature=+crt-static` to `RUSTFLAGS`, or the
program needs the Visual C++ runtime. Windows warns about unsigned builds, and Smart
App Control, where it is on, blocks them.
