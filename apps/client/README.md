# @overlobby/client

The window of the Overlobby program on the host's PC. It has five sections:
Overview (who is playing, how many games, boost and the location in use),
Games (what address friends join with, and what stops them), Connection
(the location in use and its backup, with the rest behind "Show all", or the main and backup location the host picks,
problems found, recent activity), Boost (for
playing: the switch, the way the open game takes on a map, its ping and
traffic; only where its service is installed) and
Settings, which the computer at the bottom of the sidebar opens. Games
opens a game's own page (whether players can join and the one thing to do if
not, `src/fix.ts`; who is playing, with their ping and its last 10
minutes, who played in the last 7 days, by IP, and who of them is banned, how players join, where it runs). Games are added on the website:
Games links there, and points out one that looks like it runs here. Until the
computer is paired with an account, pairing fills the whole window.
A static React + Vite app. The agent (`crates/agent`) embeds `dist/` at build
time and serves it on `http://127.0.0.1:47844/`; `overlobby open` opens it.
The local API and its security rules are described in
`crates/agent/README.md` ("The app page").

There is no fake data in the app. `mock/` is a stand-in for the agent's
local API, with the same rules (Host, token, Origin, tickets that work once,
tokens that can expire, body size and JSON, methods, error codes) and headers,
used only by `pnpm dev`, the unit tests and the browser tests.
`scripts/check-dist.mjs` fails the build if any of it ends up in `dist/`.

"Report a bug" is in Settings and on the pairing screens
(`components/ReportBug.tsx`). The agent adds its log and state, and the
dialog lists what that is: keep the list true when
`crates/agent/src/local/bugreport.rs` changes.

## Running locally

```sh
pnpm --filter @overlobby/client dev      # http://localhost:5181/#ticket=ffff…(64 f)
```

The dev server prints the full link, which works once, like the agent's
(a reloaded tab keeps its token); `curl -XPOST localhost:5181/__mock/ticket`
gives another. It answers the local API itself from
`mock/`, starting "not set up"; setup approves itself after a few seconds.
Change the scenario with
`curl -XPOST localhost:5181/__mock/scenario -d '{"scenario":"online"}'`
(online, not_set_up, connecting, offline, no_servers, problems, wrong_port,
waiting_for_network, testing, no_locations, live_route, backup_route,
worldwide). `/__mock/busy` makes it answer 503 `stopping` (running, but not
answering in time), `/__mock/hang` answers nothing, `/__mock/stop` drops
every request, and `/__mock/start` ends all three; `/__mock/expire` ends the
sessions (see `mock/api.ts`).

`live_route` and `backup_route` are test data, with made-up numbers, for
players' pings (`servers[].players`). The real
agent gets them from the PoPs' player reports; the real-agent
browser test has the fake PoP report a player.

The graphs there are `locations[].history`, the agent's own readings of the
last ten minutes (every 5 seconds; lost since it started). Packet loss is over
the last minute, and unknown until enough was sent. Traffic is what players
use right now, not how fast the connection could go.

Against the real agent: build the app, rebuild Overlobby so it embeds it, run
it, then `overlobby open`:

```sh
pnpm --filter @overlobby/client build
cargo build -p overlobby-agent
target/debug/overlobby run …
target/debug/overlobby open
```

`node mock/server.ts --port 47990 --scenario online --dev` serves the built
`dist/` with the mock API and the agent's headers, without Vite.

## Location names and flags

The host app gets only a name for each location, so `src/places.ts` turns
`lon1` into London (`lon2` into London 2) and picks its flag (`circle-flags`,
MIT, bundled). Add a city there before we open in it; until then its raw name
shows, with a globe icon. Windows draws no emoji flags, hence the images.

## Tests

| Script | What it runs |
| --- | --- |
| `typecheck` | `tsc -b` over the app, tests, mock and browser specs |
| `test` | Vitest + Testing Library: the API client (tickets, token, stopped agent), words (no jargon; every doctor check and event kind from the Rust source has words; the CSP matches the agent's), every screen in every scenario |
| `test:browser` | builds, then Playwright + axe against the mock server: every screen and state at 1280 and 390 px (and 360 px, 200 % text, light theme), keyboard-only use, visible focus, reduced motion, no console errors or CSP violations |
| `test:agent` | builds the app, builds Overlobby and the fake PoP (`CARGO_TARGET_DIR`, default `target/clientui`), then runs the real binary without admin rights and drives its embedded app in Chromium: real status and servers, `overlobby open` links that work once, another website blocked from the API, setup through to Online against a stand-in claim API, and the agent stopping and coming back |

Screenshots go to `$CLIENT_SHOTS_DIR` (default
`node_modules/.tmp/client-shots`). Install Chromium once with
`pnpm exec playwright install chromium`.

## Writing for it

Words are in `src/words.ts`, for a 12-year-old: "game", "this PC", "our
location", "ping". Not "agent", "PoP", "tunnel",
"mesh" or "RTT"; `src/words.test.ts` and `src/App.test.tsx` check.
Buttons are verbs. Errors say what happened and what to do.

It is a desktop app, not a page (Windows shows it in its own window,
`crates/app`), so it doesn't use the website's components: it has its own
small stylesheet, `src/styles.css`, with the system's font, dense rows and one
pane that scrolls. Icons, colours and the few shared controls are in `src/ui`.
The pictures of games are our own drawings, never the games' art. `--frame` is also
the colour of the Windows title bar: change it in `crates/app/src/window.rs`
too. Nothing loads from other sites (the agent's CSP forbids it).
