# Security

## Reporting a vulnerability

Email security@overlobby.com. Please do not open a public issue.

Include what is affected, the version (`overlobby --version`) and the steps
to reproduce it. We acknowledge every
report and tell you what we will do about it.

## In scope

- The host app: the `overlobby` agent (`crates/agent`), the Windows app
  (`crates/app`) and its screens (`apps/client`), including the local page on
  127.0.0.1 and the Windows services it installs.
- The wire protocol between the host app and our locations
  (`crates/proto`): the handshake, the per-packet MAC, replay protection and
  the signed location list.
- The updater: release signatures and how a release is downloaded, checked
  and installed.

Our servers and websites are not in this repository. Report problems with
them to the same address.
