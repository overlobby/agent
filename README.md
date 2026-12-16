# Overlobby

Host a game server from your own computer, without opening ports on your
router. [overlobby.com](https://overlobby.com)

This is everything Overlobby runs on your computer. Players install nothing:
they connect to one of our locations, which passes the game's traffic to this
program, and this program passes it to your game server.

| Where | What |
|---|---|
| [`crates/agent`](crates/agent/README.md) | The host app: the `overlobby` command and service. Its README says what it changes on your computer, and what it doesn't |
| [`crates/app`](crates/app/README.md) | The Windows app: the same program with a window and a tray icon |
| [`apps/client`](apps/client/README.md) | The screens, shown by the app and on `127.0.0.1` |
| [`crates/proto`](crates/proto/README.md) | The protocol between the host app and our locations |
| `crates/profiles`, [`profiles`](profiles) | What each game needs, one file per game |
| [`deploy/agent`](deploy/agent/README.md) | The Docker image |
| [`deploy/windows`](deploy/windows/README.md) | The Windows installer |

Our servers and websites are not here.

## Build it

Needs stable Rust, Node and pnpm. The screens go into the program, so build
them first.

```sh
pnpm install && pnpm build
cargo build --release          # target/release/overlobby
scripts/check.sh               # every check
```

## Check a download

GitHub builds every release from its tag here
([how](.github/workflows/release.yml)) and attests it. With GitHub's
[`gh`](https://cli.github.com), from version 0.1.7 on:

```sh
gh attestation verify overlobby-linux-x86_64 --repo overlobby/agent
```

It names the commit the file was built from. The same works for
`overlobby-linux-aarch64` (64-bit ARM, such as a Raspberry Pi).

From 0.1.8 on, the Windows installer and its programs are signed instead
(Properties, Digital Signatures). We check GitHub's attestation, then sign, which
changes the files, so `gh` no longer recognises them.

## Help and security

Questions: [overlobby.com/help](https://overlobby.com/help/). A vulnerability: see
[SECURITY.md](SECURITY.md), not a public issue.

## Licence

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you prefer. The Overlobby
name and logo are not included. Names of games belong to their owners.
