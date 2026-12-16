# The Windows installer

`build.sh OUT` builds `overlobby.exe`, `overlobby-app.exe` and
`overlobby-windows-x86_64.msi` in Docker, without a Windows machine.
`scripts/release.sh build` runs it for a release. It signs nothing: we sign both
programs, run `build.sh --package OUT` to put them in a new installer, and sign that.

It needs Microsoft's C++ and Windows SDK files from an installed Visual
Studio Build Tools. On WSL they are found on drive C; elsewhere set
`MSVC_DIR` and `WINSDK_DIR` (see the top of `build.sh`). They are mounted,
never copied into the image.

## What the installer does

A first install shows one window, with a checkbox for boost routing,
ticked, and one for automatic updates, also ticked. An upgrade asks nothing and keeps the choices. Windows asks for admin
rights, then:

1. It closes a running `overlobby-app.exe`.
2. It puts both programs and `wintun.dll` (the network driver of boost routing,
   unchanged from wintun.net; the Dockerfile has its checksum) in `%ProgramFiles%\overlobby`, with a Start menu entry,
   a `PATH` entry, and the tray icon in everyone's sign-in programs.
3. It runs `overlobby service install`, which takes over the pairing of an app
   the user ran before, and starts the service and the one for boost routing.
4. It opens the app: the window after a first install, only the tray icon
   after an upgrade. A silent or basic-UI install opens nothing.

If the service cannot be installed, everything is undone, and an upgrade puts
the old version back. The reason is in
`C:\Windows\SystemTemp\overlobby-install.log` (`C:\Windows\Temp` on older
Windows).

Uninstalling keeps `%ProgramData%\overlobby`, which has the key, so installing
again keeps the computer paired. `overlobby service uninstall --purge`, run as
administrator before uninstalling, deletes it too.

Silent: `msiexec /i overlobby-windows-x86_64.msi /qn`, and `BOOST=off` to leave
boost routing off, `UPDATES=off` to leave automatic updates off. With a log:
`/l*v install.log`.

## Changing it

`overlobby.wxs` is WiX 3 source, built with `wixl` (msitools), which supports
only part of WiX and ignores some mistakes. Look at the result with
`msiinfo export FILE.msi InstallExecuteSequence` (and `CustomAction`,
`Environment`, `File`), and test on Windows: install, upgrade, an upgrade
that fails, uninstall. Upgrade by hand too, with the old version running: only then
do the installer's own windows show.

Never change `UpgradeCode`, not even when the product is renamed: new
versions find the old one by it.
