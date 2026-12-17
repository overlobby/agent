# Overlobby host agent

`overlobby` runs next to your game server, for example on a home PC or a cheap
VPS. It connects out to the Overlobby edge, so players reach your server
through the edge's public address. Your router needs no port forwarding, and
the edge works even behind CGNAT. The game server sees a lasting address per
player, so bans, rate limits and logs keep working.

Linux and Windows are supported; macOS is planned. Most Windows hosts want the
desktop app instead of this command: see [crates/app](../app/README.md).

---

## What it does on your computer

| Process | Rights | What it does |
|---|---|---|
| The agent: `overlobby run`, the Windows app, or the `overlobby` service | None. As a systemd service, the `overlobby` user without capabilities; as a Windows service, the account `NT SERVICE\overlobby` | Relays players to your game servers through ordinary sockets and serves the app page on 127.0.0.1. Reads its settings file, and changes it only when you change a port or PROXY protocol in the app. Otherwise writes only its own folders: state (key, caches, the player files below), runtime (status socket or pipe, lock) and, on Windows, `logs\`. |
| Boost routing (Windows only): the `overlobby-boost` service | The system account | Creates one network adapter, "Overlobby boost routing" (Wintun, address 10.255.79.1), and routes into it only the addresses players connect to, as named in the signed location list. |
| The updater: `overlobby-update.service` on Linux, a thread of `overlobby-boost` on Windows | root, or the system account | Downloads and installs new versions of Overlobby. |

**Installing.** On Linux, `sudo overlobby service install` copies the
program to `/usr/local/bin`, creates the `overlobby` user and writes the
systemd units in `dist/`. On Windows the installer needs admin rights once. It
installs both services, puts `wintun.dll` (the adapter's driver, signed by its
authors) next to the program, adds the program's folder to the system `PATH`
and a Start menu entry, and starts the app in the tray for everyone who signs
in.

**Boost routing** ([details](#boost-routing-windows)):

- It routes one address at a time (a /32 route): the pool addresses of the
  locations in the signed list that are not retired. The list is signed, so
  the agent's account, which may write the file, cannot add an address.
  Everything else goes as before. The agent's own links are bound to the
  real network interface, so they go around the adapter.
- To turn it off, use the switch in the app, or `service install --boost off`.
  Each route goes once the connections using it end, then the adapter goes.
  The service keeps running and reads the setting every 2 seconds.
- "Quit Overlobby" in the tray stops the service; the adapter and its routes
  go first. `overlobby service uninstall`, which the uninstaller runs, removes
  the service and the Wintun driver, unless another program still has a
  Wintun adapter.

**The updater** ([details](#updates)):

- It installs a file only if its size and SHA-256 are in a release file
  signed with Ed25519 by one of the two keys built into the program (`KEYS`
  in `src/update/mod.rs`), and only a version newer than the one running.
- On Linux a systemd timer starts it every 10 minutes; it asks the server
  every 6 hours. systemd lets it write only to `/usr/local/bin`, `/var/lib`
  and `/etc/systemd/system`. If the new version is not online within 2
  minutes, it puts the old one back.
- On Windows it runs the downloaded installer, from a copy of itself outside
  the installation, and goes back to the old version if the new one does not
  work.
- To stop automatic installs, switch off "Auto-update" in the app, run
  `sudo overlobby update --auto off` on Linux, or pass `--updates off` to
  `service install` on Windows. It still asks every 6 hours whether there is a
  new version, and the app shows it; nothing is installed until you ask.

## What leaves your computer

Every connection the program makes. Web requests use HTTPS, carry the
header `User-Agent: overlobby-agent/<version>` and follow no redirects. The
settings named in the table can point them at other servers.

| To | When | What is sent |
|---|---|---|
| Our locations, UDP 7844 | While it runs | `Ping` with a random number, to each location in the list, to find the nearest. A Noise handshake with this agent's public key, its version and the link's role. Keepalives with the link's round trip, loss and MTU. Every 30 seconds, and when something changes, a status report: the agent's version, the OS and its version (`linux <kernel release>` or `windows <major.minor.build>`), and for each game whether its server answers, how long a TCP connect to it took, and the last failover; which mods with a port of their own run next to a game here (today only Simple Voice Chat, seen by its usual port being in use), and which extra ports have answered someone. Then the players' traffic, both ways. After the handshake, messages are authenticated per packet but not encrypted. |
| `https://<location>/v1/poplist`, and `[poplist] mirrors` | 1 minute after start, then every 6 hours | A plain GET. The reply counts only if its signature checks out and it is newer. |
| `https://dl.overlobby.com/poplist.signed` | Only while no location can be reached: after 30 seconds, then after 2 minutes, 4, 8, up to every 30 | The same GET. If our locations have moved, this is how the agent finds the new ones. |
| `https://dl.overlobby.com` (`[update] url`) | The updater: every 6 hours, and when you press a button. An agent without an updater (Docker, `overlobby run`, the app without the service): 1 minute after start, then every 6 hours | GETs of the signed release file, and of the new version's file when it installs one. |
| `https://api.overlobby.com/agent/v1/claims` (`[api] url`) | Only while pairing: `overlobby claim`, or the pairing screen | This agent's public key, a device name (`--name` or the one typed in the app, or else the computer's name), `linux` or `windows`, and the agent's version. Then it asks every few seconds whether the code was approved. |
| `https://api.overlobby.com/agent/v1/bug-reports` | Only when you press "Report a bug" | See [below](#the-app-page-overlobby-open): your message and the screen it was sent from; the agent's state (links, locations, servers, and for each server how many players are on, each with a random id and their ping; and, where players get an address of their own on this computer, their IP addresses); the activity log; whether it is paired, without the code; the doctor's checks; `agent.toml` and the ports saved by the app (the first 64 KiB of each); the last 192 KiB of the log, and on a computer with boost routing the last 64 KiB of `boost.log`; and the agent's public key, version and OS. IP addresses in these stay in, players' too. The name of your user folder is taken out. Under 1 MiB in all: the oldest log lines make way. |
| `https://api.overlobby.com/healthz` | Only while the app page shows that no location can be reached | Nothing; the answer tells a blocked network from no internet. |
| Our locations, from boost routing (Windows) | Pings every 10 minutes, and when a game connects if the last are over a minute old; a question per game connection to one of our addresses | `Ping` to UDP 7844. `GET https://<location>/v1/endpoint/<pool>/<tcp or udp>/<port>`, or `/v1/status/<name>` for a Minecraft server name, asked of the one or two nearest locations: which game is being joined. `GET /v1/boost` to the location it goes to, at most every 30 seconds: that you use boost routing. The game's own traffic then goes to the location that is fastest for it. |
| Your game servers (each tunnel's `local` address) | Every 30 seconds, and before the first player of a TCP server | A TCP connect, to see that it answers. To a TCP server, `GET /v1/join` once in a while, to see whether it is a Minecraft Bedrock server. To a UDP port that no program on this computer has open, one datagram, to see whether the system refuses it. `overlobby doctor` makes the same TCP connect. |

The system's resolver is asked for the names above, and every 30 seconds for
host names in `local`. That is all: there is no analytics, crash reporting
or other telemetry. Every web request goes through the one HTTP client in
`src/api.rs`, and the app page's Content-Security-Policy lets it talk only to
the agent.

**Kept on this computer about players.**

| File in the state folder | What | How long |
|---|---|---|
| `player-history.txt` | Who played on each game: their IP, and from when to when | 7 days |
| `player-addresses.txt` | The IP of each player a game server answered, and the 127.x address the game saw | 30 days after they last played, or sooner once 65,536 newer players have come |

Neither file is sent anywhere. The log may name players' addresses too; on
Windows it is `logs\overlobby.log`, which starts over at 5 MiB and keeps one
older file.

## Using it

### Quick start

```sh
overlobby claim     # prints a code; approve it in the dashboard
overlobby run       # or as a service, see below
overlobby status
```

Use `sudo` for none of them or for all three. Started as you, `overlobby`
keeps its key in `~/.local/state/overlobby`; started as root or as a service,
in `/var/lib/overlobby`. Those are two different agents, and claiming one does
not claim the other.

`claim` creates the agent's key on first use and shows a short code. Approve
the code in the dashboard to link this agent to your account. The secret part
of the key never leaves the machine: it is not printed, logged, or put on any
command line.

### Which address the game sees

Each player gets a `127.64.x.y` address of their own, which survives restarts,
so a ban in the game hits the right player. A server that reads PROXY protocol
can have the player's real address instead (`proxy_protocol` below). When the
game server is on another computer or in another container, there is no 127.x
address, and without PROXY protocol all players share this computer's.

The agent process needs no admin rights and changes none of the computer's
network settings: it adds no network interface, route or firewall rule.
Started as root, it becomes the user who ran `sudo`, or the `overlobby` user,
before it handles any network traffic. Where neither exists (a container), it
stays uid 0 without any capability. Two other parts of an install do run with
full rights, boost routing on Windows and the updater: see
[What it does on your computer](#what-it-does-on-your-computer).

### Running as a service (systemd)

```sh
sudo ./overlobby service install
sudo overlobby claim
sudo overlobby status
```

`install` copies the program to `/usr/local/bin`, creates the `overlobby`
user, writes the units in `dist/` to `/etc/systemd/system` and starts them:
`overlobby.service`, which runs as that user with no privileges, and the
updater, which runs as root ([Updates](#updates)). The status socket is
readable only by root and by that user. Put yourself in the `overlobby` group
to run `overlobby status` without `sudo`. `service uninstall` removes the
program and the units and keeps the settings and the key; `--purge` deletes
them too.

### Running as a service (Windows)

The service starts with Windows, before anyone signs in. The Windows
installer sets it up. By hand: put
`overlobby.exe` into `C:\Program Files\overlobby`, then run this in a terminal
opened as administrator:

```powershell
& "C:\Program Files\overlobby\overlobby.exe" service install
```

- It runs as its own account without admin rights. Windows restarts it after a
  failure.
- If this computer was already paired, it stays paired: the key and settings
  are copied from `%LOCALAPPDATA%\overlobby`. Quit a running agent first.
- The service's files are in `%ProgramData%\overlobby`, its log in `logs\`
  there. You can read `agent.toml` and the log; changing settings needs admin
  rights, and a restart (`service stop`, `service start`). Ports and PROXY
  protocol that you change in the app need neither: the service keeps them in
  `state\ports.toml`. Each counts until that setting in `agent.toml` changes,
  which then wins. The service cannot read your user folder: if `[poplist]
  file` points there, it uses the last list it saved.
- You can use `service start`, `service stop`, `status`, `players` and `open`
  without admin rights. Other users of the computer cannot.
- With `wintun.dll` next to the program (the installer puts it there),
  `install` also sets up boost routing, see below. `--boost on` or `off` sets
  the choice; without it, it stays as it was.
- `service uninstall` removes it and keeps the files; `--purge` deletes them
  too.

### Boost routing (Windows)

For players: games on this computer reach servers hosted with us through our
fastest location. Only the addresses in the signed PoP list are
routed into a virtual adapter; everything else is untouched. It is a service
of its own, `overlobby-boost`, because an adapter needs the system account. It
runs until the user quits Overlobby, and has no adapter while the switch in
the app is off.

| File under `%ProgramData%\overlobby` | |
|---|---|
| `state\boost.toml` | `on = true` or `false`, written by the app. Missing: on. `location = 5`: the id of the location to enter at. Missing: the best one for each game. |
| `boost\status.json` | What it is doing, for the app: the open game's way and its last 10 minutes, and our locations' pings |
| `boost\boost.log` | Its log, with the location and the ping saved for each connection |

On Linux there is only `overlobby boost`, for development and
`tests/boost.rs`.

### Updates

On by default, once nobody has played for 10 minutes; "Auto-update" in the
app's settings switches it off. The services update
themselves; an agent in Docker or started by hand only says that there is a
new version, in the app, its log and `overlobby status`. The dashboard says it
too, for Linux computers that are still behind a day after a release: it
compares the version each agent reports with the newest release.

| File | |
|---|---|
| `update.toml` in the state directory | `auto = true` or `false`, written by the app. Missing: `[update] auto_apply` in `agent.toml`, which is on. |
| `update-now` there | What the host asked for with a button: a version to install, or `check`, each with a number. The updater only reads it, and notes the number it has answered in its own `status.json` |
| `status.json` in the updater's folder | What it found and did, for the app |

The updater's folder is `/var/lib/overlobby-update` or
`%ProgramData%\overlobby\update`, and only root or the system writes there.
Its log is `journalctl -u overlobby-update`; on Windows `boost\boost.log`,
then `update\update.log` and the installer's `update\install.log`.

`[update] url` takes another server, for tests. Only releases signed by a key
in `KEYS` (`src/update/mod.rs`) count, so a test of the whole thing needs a
build with a key of your own there.

### Commands

| Command | What it does |
|---|---|
| `overlobby run` | Runs the agent in the foreground. Stops cleanly on Ctrl-C or SIGTERM. |
| `overlobby status [--json]` | Shows the links, round-trip times, tunnels and last failover of the running agent. |
| `overlobby players [--json]` | Shows who is playing on each server, with each player's ping leg by leg: player to the location they join through, between locations, the location to this computer, and this computer to the game. Works with the control plane down. `--json` follows `schema/players.v1.json`. |
| `overlobby key` | Prints the public key on line 1 and `fingerprint xxxx-xxxx-xxxx-xxxx` on line 2. Creates the key if it is missing. |
| `overlobby claim [--api URL] [--name NAME] [--force]` | Connects this agent to your account. |
| `overlobby open [--no-browser]` | Opens the app page of the running agent in your browser (see below). |
| `overlobby doctor [--json]` | Checks config, key, account and local targets, and explains every problem it finds. |
| `overlobby service install\|uninstall\|start\|stop\|status` | Runs Overlobby in the background (see above). Linux: `install` and `uninstall` only, as root. |
| `overlobby update [--auto on\|off]` | Linux service, as root: installs the newest version now, or chooses whether that happens by itself. |
| `overlobby licences` | Shows the licences of the software in the program. `scripts/licences.py` writes them. |

Every command accepts these options:

- `--config FILE`. Default: `/etc/overlobby/agent.toml` as root, otherwise
  `~/.config/overlobby/agent.toml`, or `$CONFIGURATION_DIRECTORY/agent.toml`
  under systemd.
- `--state-dir DIR`. Holds the identity key and caches. Default:
  `/var/lib/overlobby`, `~/.local/state/overlobby`, or `$STATE_DIRECTORY`.
- `--runtime-dir DIR`. Holds the status socket and the lock. Default:
  `/run/overlobby`, `$XDG_RUNTIME_DIR/overlobby`, or `$RUNTIME_DIRECTORY`.

`run` also accepts:

- `--log-level`. You can also set the `OVERLOBBY_LOG` environment variable,
  using tracing filter syntax.
- `--log-format text|json`
- `--pop-list FILE`
- `--pop-list-key FILE` (repeatable)
- `--insecure-pop-list`. Testing only.
- `--edge ADDR:PORT --pop-key FILE`. For developers. Repeat these as pairs;
  the first edge is preferred.

### Config file

The file is TOML. Every key is optional, and an unknown key is an error, so
typos do not go unnoticed.

```toml
log_level = "info"

[[tunnel]]
id = "1234"              # the tunnel number shown in the dashboard
local = "127.0.0.1:25565"
proxy_protocol = "off"   # "v1" or "v2": send a PROXY header on each TCP connection
# proxy_protocol_udp = "v2"  # the same on every UDP datagram, v2 only; 28 bytes each
# udp_idle_secs = 120    # forget a quiet UDP player after this long
# extra_ports = { simple-voice-chat = 24455 }  # where its extra ports lead on the same
                         # computer, by profile. Without one: the mod's usual port.
# tcp_ports = 1          # how many TCP and UDP ports players may reach, counted
# udp_ports = 0          # from `local`'s. The app writes both when you set a port.
                         # With neither line: 64 of each. With one: none of the other.

[relay]
# udp_idle_secs = 120
# max_udp_flows_per_tunnel = 1024   # when full, a player the game never answered makes way
# max_tcp_per_tunnel = 512          # when full, a connection still shaking hands makes way
# tcp_buffer_mib = 72    # most memory for all players' TCP buffers together
# max_tcp_per_player = 64  # per player address; raise it if all players come through one proxy
# max_udp_per_player = 64  # the same for UDP flows

[api]
# url = "https://api.overlobby.com"

[update]
# auto_apply = true      # the switch in the app wins over this
# channel = "stable"
# url = "https://dl.overlobby.com"

[poplist]
# file = "/etc/overlobby/pops.bin"
# trusted_keys = ["<base64 Ed25519>"]
# mirrors = ["https://example.net/poplist"]

[local_ui]
# enabled = true         # the app page on 127.0.0.1
# port = 47844           # then 47845..47853, then any free port
# dashboard_url = "https://dashboard.example.gg"  # the app links to it; unset: no link
```

What happens to a tunnel depends on whether it has a `[[tunnel]]` block:

- **Without a `[[tunnel]]` block**, a tunnel is served on its game's usual
  ports on this machine, or on the one in `OVERLOBBY_GAME_HOST`, whatever its public ports are. For example, a
  Terraria tunnel on public port 44020 goes to `127.0.0.1:7777`. Games that
  only work on their public port numbers (`matching_ports` in the profile:
  Satisfactory, Arma 3, Project Zomboid) and the custom ones need a block.
- **With a `[[tunnel]]` block**, `local` sets where the traffic goes. It may
  be on another machine, which then sees this computer's address for every
  player, unless it reads PROXY protocol. A host name (`game:25565`) is looked
  up again every 30 seconds, and sooner when the server does not answer.
- **Several ports.** `local` is for the tunnel's lowest public port, TCP or
  UDP. The others count up from it by the same distance, at most 64. Without a
  `[[tunnel]]` block, only ports the game's profile has are served.
- **Minecraft: Bedrock.** Players join over TCP and play over UDP, both on the
  port in `local`. The server takes UDP only on the computer's network
  address, so the agent sends it there when `local` is 127.0.0.1.

`OVERLOBBY_GAME_HOST=minecraft` in the environment makes the agent look for
games on that host instead of this computer, each at the same port as without
it. It is for Docker, where the game is in another container.

- It takes one host name or IPv4 address, without a port. Anything else stops
  the agent at start with a message. Empty is the same as unset.
- `local` in a `[[tunnel]]` block wins. A port set in the app is on this host.
- The name is looked up again like one in `local`. Until it resolves, the game
  counts as not running.
- Only the environment sets it, so neither the website nor the app page can
  point the agent at something else on the host's network.
- As with any other machine in `local`, the game sees this agent's address for
  every player, and the Bedrock check below holds there too.

A Bedrock server on any other TCP tunnel gets no players. It would tell them
to connect to this computer directly, at its own address, and a tunnel must
never reveal the host's home address. So the agent asks every TCP server whether it is a Bedrock one before it lets the
first player in, and again from time to time (`src/guard.rs`). `overlobby`
shows the tunnel as a Bedrock server and says what to do.

### The app page (`overlobby open`)

While `overlobby run` is running it serves the host app (`apps/client`) on
`http://127.0.0.1:47844/`, on this computer only. `overlobby open` hands it to
your browser and always prints a link you can paste. Each link works once,
for ten minutes.

How access works:

- `open` asks the running agent for a link, over its status socket (its
  named pipe on Windows). The agent answers only its own user or root, so a
  system service needs `overlobby open` run as that user (or with `sudo`).
  No file holds a token.
- The link has a single-use ticket in the URL fragment (`#ticket=...`), which
  browsers never send to servers or put in logs. On Linux and macOS the
  browser is given a private file that leads to the link (in the runtime
  folder, readable only by you), so the ticket is not on a command line; a
  later `overlobby open` deletes the file once its ticket has expired. On
  Windows the browser is started with the link itself, so there the ticket
  is on the browser's command line until the page has used it.
- `open` cannot tell whether a page opened (a Snap or Flatpak browser cannot
  read the private file, for one), so it always prints the link to paste.
- The page swaps the ticket for a token of its own (`POST
  /local/v1/session`), keeps it in `sessionStorage` and removes the fragment.
  Every API call needs it as `Authorization: Bearer`. Tokens live only in the
  agent's memory: at most 16 pages at a time, each until it goes a day
  unused, and none after a restart. The page then asks for a new link; the
  Windows app gets one by itself.
- The server only binds 127.0.0.1, refuses any `Host` other than
  `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding; on port 80 also
  without `:80`, as browsers send it), never sends CORS
  headers, requires a same-origin `Origin` and `application/json` on every
  state-changing request, compares tokens in constant time, caps bodies at 16
  KiB, keeps at most 64 connections, each for at most a minute (10 seconds
  idle, 10 more to finish an answer), and serves everything with a strict CSP (no inline script, no
  third-party requests), `X-Frame-Options: DENY` and `no-store`.
- Nothing secret is returned: no private keys, no claim poll secret, no
  control-plane tokens.

The JSON API is under `/local/v1/`. Its documents are in `src/local/views.rs`.
The page polls every 2 seconds (no SSE, so the token never goes in a URL).

| Request | |
|---|---|
| `GET status`, `servers`, `games`, `doctor` | `servers[].players` has each player's ping, or null while no PoP reports players. |
| `GET connections` | Each linked location has a `history`: ping, loss and traffic every 5 seconds for the last 10 minutes, in memory only (`src/linkstats.rs`). |
| `GET events?after=&limit=` | Recent activity, oldest first. `last_seq` is the `after` for the next call: the last event returned when `limit` cut the list, so nothing is skipped. |
| `GET website` | Whether our website answers, which tells a network that blocks us from no internet. |
| `GET claim`, `POST claim`, `POST claim/cancel` | Pairing. |
| `GET servers/players?id=1042&limit=50` | Who played there in the last 7 days: real IP, from when to when, the last seen first, and whether they are banned. Connections under 10 seconds are left out: they are server lists asking for the status. Kept in `state/player-history.txt` (`src/playerlog.rs`), never sent anywhere, and not in bug reports. |
| `POST servers/port` `{"id": "1042", "port": 25566}` | Changes the port a server uses here, or with `"extra": "simple-voice-chat"` where that extra port leads: the settings file first, then the running agent. It takes no host, so the page can never point a tunnel at the rest of the network. The Windows service saves it in `state\ports.toml` instead. Where the file is not the agent's to change (a container, a Linux system service), it changes nothing and the page shows the lines to add by hand. |
| `POST servers/proxy-protocol` `{"id": "1042", "tcp": "v2"}`, or `"udp"` | Changes the PROXY header a server gets, saved in the same places. It applies to new TCP connections and to the next UDP datagram, without a restart. |
| `POST locations` `{"automatic": false, "primary": 1, "backup": 2}`, or `{"automatic": true}` | Sets which locations the agent links to, saved in `<state>/locations.toml`. `backup` may be null: the agent then picks it. Ids and the current `choice` are in `connections`; with `--edge`, `choice` is null and there is nothing to choose. Other locations fill in while a chosen one cannot be used (`src/linkmgr.rs`). |
| `POST boost` `{"on": false}`, `{"location": 5}` | Switches boost routing, or picks the location it uses: an `id` from `boost.places` in `status`, or null for the best one. 404 without its service, and `boost` in `status` is null. |
| `POST update` `{"auto": false}`, `{"install": true}` or `{"check": true}` | Where there is an updater. |
| `POST bug-report` `{"message": "…", "page": "/connection"}` | See below. |

A bug report goes to the control plane only when the person presses the
button, paired or not. What it holds is in [What leaves your
computer](#what-leaves-your-computer). IP addresses stay in, players' too,
because a connection problem cannot be followed without them; only the
user's folder name is taken out
(`src/local/bugreport.rs`). The log is read from its file on Windows;
elsewhere the agent keeps the end of it in memory (`src/recentlog.rs`).

Players are banned, or let in to a game that only lets in some, only on
the website. Both come with the tunnel list: the relay cuts off anyone
else and refuses them, so it works for every game and changes nothing on the
computer.

**Building it into the binary.** `build.rs` embeds `apps/client/dist` when it
exists; `cargo build` never needs Node. Without it the page says the app was
not included. Release order:

```sh
pnpm install
pnpm --filter @overlobby/client build
cargo build --release -p overlobby-agent
```

`OVERLOBBY_CLIENT_DIST=DIR` embeds another build output;
`OVERLOBBY_CLIENT_DIST=none` leaves the app out.

### When something is wrong

- **Run `overlobby doctor` first.** It names each problem it finds and says
  how to fix it.
- **"the system limits the agent's receive buffer"** in the log means Linux
  gave the agent less buffer than it asked for, so fast uploads to your server
  may be slower. The agent still works. To fix it, run the `sysctl` command in
  the message and restart the agent.
- **Who is 127.64.0.7?** `state/player-addresses.txt` lists every player's
  real IP and the 127.x address the game sees. `overlobby status --json` has
  the same for those who are on now. Delete the file while the agent is
  stopped to start again; bans on 127.x addresses then mean nothing.
- **"refusing new TCP players"** in the log means all of `[relay] tcp_buffer_mib`
  is in use. Raise it if the machine has memory to spare.

---

## Developing it

### Layout

```
src/main.rs            the `overlobby` command; everything else is in the library
src/lib.rs             modules, entry point
src/embed.rs           runs the agent inside the desktop app (crates/app, Windows)
src/service.rs         the Windows services: install, uninstall, run
src/service_linux.rs   the same for systemd
src/update/            updates: what may be installed and when; windows.rs and linux.rs do it
src/boost/             boost routing for players: engine, choice of PoP, shared Minecraft port
src/names.rs           the product name as Windows keeps it
src/cli.rs             clap commands, start-up order, privilege drop
src/config.rs          agent.toml
src/playeraddrs.rs     each player's 127.x address, kept across restarts
src/playerlog.rs       who played on each tunnel in the last 7 days
src/saver.rs           writes state files on a thread of its own
src/paths.rs           config/state/runtime directories, atomic private writes
src/identity.rs        Noise static key (0600, never printed), claim record
src/api.rs, claim.rs   HTTPS client (ureq + rustls/ring) and device-code claim flow
src/poplist.rs         signed PoP list: verify, cache, rollback rule, refresh
src/link.rs            one link to one PoP (sans-IO): handshake, keepalives, MTU probing
src/quality.rs         per-player ping from the PoPs' reports, legs joined to links and health checks (sans-IO)
src/measure.rs         RTT pings used to pick PoPs
src/lastlinks.rs       the PoPs in use, saved so that the next start connects to them at once
src/chosen.rs          the PoPs the host chose, if they did not leave it to the agent
src/linkstats.rs       ten minutes of round trip, loss and traffic per link, for the host app (sans-IO)
src/linkmgr.rs         two warm links, active/standby, failover, epochs (sans-IO)
src/tunnels.rs         tunnel list from the PoP + local targets -> routing table
src/datapath/          IPv4 parsing and building, the flow table
src/relay/             the relay (layer 4): UDP via per-player 127.x sockets, TCP via smoltcp
                       (buffers.rs: send and receive buffers under one memory cap)
src/guard.rs, guard/   keeps Minecraft Bedrock servers off other TCP tunnels
src/udpcheck.rs        whether a game server that only uses UDP runs
src/relay/proxy.rs     PROXY protocol v1 and v2 headers
src/platform/linux/    dropping privileges, link receive buffer, reserved memory;
                       rtnetlink and TUN for `overlobby boost`
src/platform/windows/  access lists, the status named pipe, process and shell helpers,
                       link receive buffer, reserved memory
src/recentlog.rs       the end of our own log, for bug reports
src/runtime.rs         the single-threaded tokio event loop tying it all together
src/status.rs          status JSON over a Unix socket or named pipe, text rendering
src/doctor.rs          `overlobby doctor`
src/local/             the app page: loopback HTTP server, API views, claim flow, events, `overlobby open`
build.rs               embeds apps/client/dist (optional)
assets/poplist.signed  the PoP list a fresh install starts with
schema/                JSON schema of `overlobby players --json`
tests/cli.rs           command-line behaviour
tests/netns.rs         end-to-end tests in network namespaces
tests/boost.rs         the same for boost routing
tests/support/fake_pop.rs  fake PoP (cargo example `fake-pop`)
tests/run.sh           unit tests + clippy + netns tests
dist/                  systemd units of the agent and the updater
```

The protocol logic in `link.rs`, `linkmgr.rs` and `datapath/` is sans-IO: it
takes a time and some bytes and returns bytes to send. That lets unit tests
drive it with a fake clock. All system calls live in `runtime.rs` and
`platform/`.

From this repository, the crate depends only on `overlobby-proto` and
`overlobby-profiles`, so it can be published on its own.

### Tests

```sh
crates/agent/tests/run.sh          # everything
crates/agent/tests/run.sh netns    # only the namespace tests
```

`run.sh` uses `target/agent` as the cargo target directory. The namespace
tests need `unshare -Urnm`, `ip` and `nft`, but no root. Each test re-runs
itself inside a new user, network and mount namespace. If namespaces are not
available, the tests print `SKIPPED` and `run.sh` exits with status 2.

`pnpm --filter @overlobby/client test:agent` runs the app page against the
real binary and the fake PoP (see [apps/client](../../apps/client/README.md)).

### What the agent expects from the edge

`tests/support/fake_pop.rs` is the executable version of this list. Everything
is built from `overlobby-proto`.

1. **Measurement, unauthenticated.** The agent sends `Ping{nonce}` to each
   candidate PoP. The PoP answers `Pong{nonce, pop_id, draining}`. The two
   links go to the best PoPs in different sites (`site` in the PoP list);
   one site is used twice only while no other answers.
2. **Handshake.** The agent sends a Noise IK `HandshakeInit`, using
   `AgentInitiator` with the PoP's static key, its role (active/standby) and
   the link epoch. The PoP checks it with `read_agent_init` and replies with
   `IncomingAgent::accept(AgentWelcome)`. The welcome carries:
   - a `SessionGrant` (id and key)
   - `keepalive` = `KeepaliveTiming::DEFAULT` (250 ms active, dead after 750
     ms)
   - `config_version`
   - `reflexive`, the agent's address as the PoP sees it
3. **Control, lane 0, after the handshake.** Every message carries the session
   MAC. The agent sends everything (control and data) on lane 0; the PoP's XDP
   program replies on lane 0 and its daemon on lane 1, and the agent keeps one
   replay window per lane. Anything else, such as its own packets sent back to
   it, is dropped before it can move a window or count as a sign of life.
   Handshake replies that fail authentication (forged or corrupted) are
   ignored and the attempt goes on until its timeout.
   - `Keepalive{active, link_epoch, rtt_us, loss_permille, inner_mtu,
     agent_time_us, rttvar_us}` is answered with `KeepaliveAck{agent_time_us,
     draining, unconfirmed, reflexive, config_version}`. `rttvar_us` (TLV 2)
     is the RFC 6298 RTT variation of the same samples as `rtt_us`, absent
     until the first ack.
   - When the agent sees a `config_version` it does not have yet, it sends
     `SessionInfoRequest{page}`. The PoP answers each page with `SessionInfo`,
     built by `control::paginate_session_info(version, endpoints, pools,
     1200)`. Each `EndpointRecord` gives tunnel id, protocol, port, count,
     alias port, flags (`ENDPOINT_HOSTNAME_ROUTED`, `ENDPOINT_MESH`,
     `ENDPOINT_PROXY_V2`), profile and label; the agent finds a packet's
     endpoint with `TunnelList::lookup` (a hostname-routed endpoint matches
     only its alias port, and nothing when the alias is 0). The PoP also
     pushes the first pages unasked when a session is confirmed and whenever
     the list changes. The agent asks for missing pages 8 at a time and, while
     a list is incomplete, each page that arrives asks for the next one, so a
     long list arrives at the round-trip rate; the 1 s retry recovers lost
     pages. Pools are the public addresses per PoP.
   - `MtuProbe{probe_id, size}` is padded to `size` and is answered with
     `MtuProbeAck` only if it arrived whole.
   - The agent sends `StatusReport{os, tunnels, last_failover}` on the active
     link. It sends one as soon as that link is up, then every 30 s, and again
     right away when the tunnel list changes or the active link moves. Each
     tunnel's `local_rtt_us` is how long the health check's TCP connect to the
     game server took (0: not measured, not measurable, or older than 90 s);
     `last_failover` (TLV 7) is `{from_pop, to_pop, gap_ms, ago_s}`.
   - **Player reports.** Every 2 s, a PoP that carries
     players to this agent (it is their *via* PoP) sends `PlayerReport`
     (control type 0x0F) on lane 1, split into at most 8 parts of 31 samples.
     The agent accepts a sample only if its `via_pop` is the PoP whose link
     carried it and only for a flow it has (same protocol, player address and
     public address); others are counted and dropped. A complete report
     replaces that PoP's previous one; a sample not refreshed within 6 s is
     dropped. Nothing about players goes to the control plane from the agent.
   - Either side may send `Close(reason)`. On `Close(Draining)` or
     `draining=true`, the agent moves the active role elsewhere.
4. **Data, both ways.** Data packets are envelope v1 with `pop = 0`.
   - The PoP sends `Kind::ToAgent` on lane 0, carrying the player's whole IPv4
     packet, with the destination set to the public pool address and port.
   - The agent replies with `Kind::FromAgent`, carrying the reply with the
     source set to the public pool address and port. The reply goes out on the
     link the flow came in on.
5. **The PoP must accept the following:**
   - **NAT rebinding:** a valid MAC from a new source address. The PoP updates
     the peer address.
   - **A new handshake from the same agent key, at any time:** for example
     after the agent restarts or a link times out. The PoP grants a new
     session and may forget the old one.
   - **An active flag with a higher epoch:** this means "this link is now
     active". The epoch is `max(old + 1, unix_ms)`.
6. **The PoP list.**
   - It is fetched from `[poplist] mirrors`, then from `https://<pop
     https_host>/v1/poplist`. Only a newer serial is accepted.
   - While no PoP can be reached it is fetched from the mirrors and
     `https://dl.overlobby.com/poplist.signed` instead (not with keys of your
     own), so an old install survives all PoPs moving.
   - The body is the signed binary list (`GSPL`), either raw or as base64.
     `GSPL` is the format's fixed 4-byte magic (`overlobby_proto::poplist::MAGIC`),
     a wire constant that does not follow the product's name.
   - Signatures are checked with `[poplist] trusted_keys` and
     `--pop-list-key`, besides our own key.
   - A fresh install starts with the list built into the program
     (`assets/poplist.signed`), unless keys were added.

### Decision: smoltcp for TCP

The relay has to accept TCP connections addressed to any public address and
port. It then relays each one to a local socket, adding a PROXY header if the
host turned it on. We chose smoltcp 0.14 rather than writing our own TCP or
using a userspace stack with a bigger footprint. The MSS is at most 1240.

- **Features we need:** window scaling, fast retransmit, `socket-tcp-cubic`
  (the default is no congestion control), `set_any_ip(true)`, which accepts
  any destination address, and `pause_synack`: we hold the SYN-ACK until the
  local connect succeeds, so an offline server looks like a refused connection
  to the player rather than an accept followed by a reset.
- **Limits, and how we handle them:**
  - SACK is receive-only. This is acceptable for game traffic.
  - The minimum RTO is 1000 ms (Linux uses 200 ms). This only matters on lossy
    links.
  - The out-of-order assembler holds 4 segments by default. We raise it to 32
    with a feature.
  - There is no listen backlog, and a listening socket takes a SYN from
    anyone. We create one socket per incoming SYN, after an `acceptable()`
    check against the tunnel table and limits. It listens only while its own
    SYN goes through the stack and is closed if it is listening afterwards,
    so a socket never serves another player.
  - `SocketSet` is iterated linearly. This is bounded by `max_tcp_per_tunnel`.
  - It asks to be polled at once while a SYN-ACK is held back, so the event
    loop waits 10 ms instead.
  - Interface capabilities, including the MTU, are fixed when the interface is
    created. So the agent clamps MSS itself, on incoming SYNs and outgoing
    SYN-ACKs.
- **Lost acknowledgements at a full receive buffer.** smoltcp 0.14 drops a
  segment outside its receive window together with the acknowledgement in it,
  and rounds that window down. With both directions busy, a connection could
  hang for good. `Stack::rescue_ack` (`relay/tcp.rs`) passes such
  acknowledgements on. Its unit test fails once smoltcp has fixed this; the
  workaround can then go.
- **Settings we use:** Nagle off, keepalive 20 s (a PoP forgets a flow after
  60 s without a packet from the player), timeout 180 s. Buffers are described
  in [Buffers and memory](#buffers-and-memory). A player has 10 s to finish
  the handshake.
- **UDP has no fragmentation.** A game server's UDP reply over 1,472 bytes is
  dropped and counted as `too_big`: the PoP drops fragments in either mode.

### Buffers and memory

**Link receive buffer.** Each link socket asks for 512 KiB
(`platform/linux/udp.rs`), which needs no privilege. `net.core.rmem_max` may
cap it: stock Linux grants 208 KiB. The agent then works with what it got, and
logs one warning per run if that is less than half of what it asked for. Game
packets wait in the same queue as bulk traffic, so a larger buffer would delay
them on a busy machine.

**TCP buffers** (`relay/buffers.rs`). A connection moves at most one
buffer per round trip.

| Direction | Size | Speed at 20 ms |
|---|---|---|
| Game server to player | starts at 16 KiB; a busy connection grows to 512 KiB (128 or 64 KiB when memory is short) and shrinks again when quiet | about 200 Mbit/s |
| Player to game server | fixed when the connection opens: 256 KiB for about the first 12, then 80 KiB | about 80 and 24 Mbit/s |

- **The cap.** All connections together reserve at most `[relay] tcp_buffer_mib`
  (72 MiB), across all tunnels, counting the data on its way to and from the
  local socket. `status --json` shows `tcp_buffer_bytes` and
  `tcp_buffer_cap_bytes`.
- **What fits.** At least 512 idle connections, or about 135 that all download
  flat out at the same moment, 80 of them with the largest buffer. One growth
  takes at most 1/32 of the free memory, which keeps room for new players.
- **When it is full**, new connections are dropped (`tcp_memory_full`) and
  open ones carry on. A connection that cannot grow waits for its buffer to
  empty, so it is slower but still correct.
- **How it grows.** smoltcp cannot resize a live buffer. The agent gives it
  512 KiB of address space that takes no memory until written, and limits how
  far into it it writes. This relies on smoltcp going back to the start of a
  send buffer that has emptied; a unit test checks that on every upgrade.

**Sharing the CPU with game packets.** The TCP stack runs once per batch of
input rather than per packet, and sends at most about 64 packets before the
agent reads input again.

### Platform trait

`platform::Platform` holds what the relay needs from the OS: whether
per-player loopback addresses work. `platform::Current` is the implementation
for Linux or Windows; macOS will add its own.
