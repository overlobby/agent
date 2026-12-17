# CLAUDE.md

Everything Overlobby runs on a host's computer. See `README.md` for what is
where, and each part's README before working on it. This repository is public.

- The host app never changes the host's network settings. Boost routing on
  Windows adds one adapter and removes it again.
- `crates/proto` and the link, session and data-path logic of `crates/agent`
  take time and bytes in and return bytes. Sockets, clocks and system calls
  stay in `runtime.rs` and `platform/`.
- `crates/proto` without default features stays `no_std` and allocation-free.
- `crates/proto` is the exact wire format. After a change:
  `OVERLOBBY_UPDATE_FIXTURES=1 cargo test -p overlobby-proto --test fixtures`.
- `/local/v1`: change `crates/agent/src/local/views.rs`,
  `apps/client/src/api/types.ts` and `apps/client/mock` together. Fields are
  only ever added.
- Words on the screens are in `apps/client/src/words.ts`: "game", "this PC",
  "location", never "tunnel", "agent" or "PoP".
- Pictures of games are our own drawings, never a publisher's art.

```sh
cargo test -p overlobby-agent                     # or -p overlobby-proto
crates/agent/tests/run.sh [netns]                 # also the network tests, without root
pnpm --filter @overlobby/client dev               # the screens, with a mock agent
pnpm --filter @overlobby/client test
scripts/check.sh                                  # everything but the browser tests
scripts/release.sh version|build                  # see its header
```
