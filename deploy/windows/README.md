# The Windows installer

`build.sh OUT` builds both programs and `overlobby-windows-x86_64.msi` in Docker,
without a Windows machine. Its header says what it needs. It signs nothing: sign
both programs, run `build.sh --package OUT` to put them in a new installer, and sign
that.

An upgrade asks nothing and keeps the choices. If the service cannot be installed,
everything is undone; `C:\Windows\SystemTemp\overlobby-install.log` says why.
Uninstalling keeps `%ProgramData%\overlobby`, which has the key;
`overlobby service uninstall --purge`, run before it, deletes that too.

Silent: `msiexec /i overlobby-windows-x86_64.msi /qn`, with `BOOST=off` or
`UPDATES=off` to switch one off.

`overlobby.wxs` is built with `wixl`, which supports only part of WiX and ignores
some mistakes. Look at the result with
`msiinfo export FILE.msi InstallExecuteSequence`, and test on Windows: install,
upgrade with the old version running, an upgrade that fails, uninstall.

Never change `UpgradeCode`: new versions find the old one by it.
