# Overlobby host agent

`overlobby` runs next to your game server. It connects out to our locations, and
players reach your server through a location's public address. Your router needs
no port forwarding, and it works behind CGNAT.

It runs on Linux and Windows. On Windows most people want the desktop app:
[crates/app](../app/README.md).

## What it does on your computer

| Process | Rights | What it does |
|---|---|---|
| The agent: `overlobby run`, the Windows app, or the `overlobby` service | None. The service runs as the user `overlobby` without capabilities (Linux) or as `NT SERVICE\overlobby` (Windows) | Passes players on to your game servers through ordinary sockets, and serves the app page on 127.0.0.1. Writes only its own folders, and its settings file when you change a port or PROXY protocol in the app. |
| Boost routing (Windows only): the `overlobby-boost` service | The system account | Creates one network adapter, "Overlobby boost routing" (Wintun, 10.255.79.1), and routes into it only the addresses players connect to. |
| The updater: `overlobby-update.service` on Linux, a thread of `overlobby-boost` on Windows | root, or the system account | Downloads and installs new versions of Overlobby. |

The agent adds no network interface, route or firewall rule. Started as root, it
gives up every privilege before it handles network traffic.

**Boost routing** routes one address at a time (/32), only those in the signed
location list. The agent may write that file, but not sign it, so it cannot add an
address.

**The updater** installs a file only if it is in a release file signed by one of
the two keys built into the program (`KEYS` in `src/update/mod.rs`), and only a
newer version. If that does not work within 2 minutes, the old one comes back.

## What leaves your computer

Every connection the program makes. Web requests use HTTPS, carry
`User-Agent: overlobby-agent/<version>` and follow no redirects. The settings
named in the table can point them at other servers.

| To | When | What is sent |
|---|---|---|
| Our locations, UDP 7844 | While it runs | To each location: `Ping` with a random number, to find the nearest. To the two it uses: a handshake with this agent's public key and version, keepalives with the link's round trip, loss and MTU, and a status report every 30 seconds and after a change. The report has the agent's version, the OS and its version, the last failover, and for each game whether its server answers and how fast; also which add-ons we know (such as Simple Voice Chat) have their usual port open here, and which add-on ports have answered someone. Then the players' traffic, both ways. All of it is authenticated per packet but not encrypted, except a game's web page, which is. |
| `https://<location>/v1/poplist`, and `[poplist] mirrors` | 1 minute after start, then every 6 hours | A plain GET. The answer counts only if it is signed and newer. |
| `https://dl.overlobby.com/poplist.signed` | Only while no location can be reached: after 30 seconds, then at growing gaps up to 30 minutes | The same GET. This is how the agent finds our locations if they have moved. |
| `https://dl.overlobby.com` (`[update] url`) | Every 6 hours, and when you press a button | GETs of the signed release file, and of the new version when it installs one. |
| `https://api.overlobby.com/agent/v1/claims` (`[api] url`) | Only while pairing | This agent's public key and version, a device name (yours, or the computer's name) and `linux` or `windows`. Then it asks every few seconds whether the code was approved. |
| `https://api.overlobby.com/agent/v1/bug-reports` | Only when you press "Report a bug" | Your message and the screen it was sent from; the agent's state (links, locations, servers, and the players on them with their ping and, where they get an address of their own here, their IP); recent activity; the doctor's checks; `agent.toml` and the ports saved by the app; the last 192 KiB of the log and 64 KiB of `boost.log`; the agent's public key, version and OS. IP addresses stay in, players' too, because a connection problem cannot be followed without them. The name of your user folder is taken out. Under 1 MiB in all. |
| `https://api.overlobby.com/healthz` | Only while the app page shows that no location can be reached | Nothing. The answer tells a blocked network from no internet. |
| Our locations, from boost routing (Windows) | Pings every 10 minutes and when a game connects; questions for each game connection to one of our addresses | `Ping` to UDP 7844. `GET /v1/endpoint/<pool>/<tcp or udp>/<port>`, or `/v1/status/<name>` for a Minecraft server name: which game is being joined. `GET /v1/boost`, at most every 30 seconds: that you use boost routing. The game's own traffic then goes to the fastest location. |
| Your game servers (each tunnel's `local` address) | Every 30 seconds, and before the first player of a TCP server | A TCP connect, to see that it answers. To a TCP server now and then `GET /v1/join`, to see whether it is a Minecraft Bedrock server. To a UDP port that no program here has open, one empty datagram. |

The system's resolver is asked for these names, and every 30 seconds for host
names in `local`. There is no analytics, crash reporting or other telemetry.
Every web request goes through the one HTTP client in `src/api.rs`.

**Kept on this computer about players**, and sent nowhere:

| File in the state folder | What | How long |
|---|---|---|
| `player-history.txt` | Who played on each game: their IP, and from when to when | 7 days |
| `player-addresses.txt` | The IP of each player a game server answered, and the 127.x address the game saw | 30 days after they last played, or sooner once 65,536 newer players have come |

The log may name players' addresses too. On Windows it is `logs\overlobby.log`,
which starts over at 5 MiB and keeps one older file.

## Using it

```sh
overlobby claim     # prints a code; approve it in the dashboard
overlobby run       # or: sudo ./overlobby service install
overlobby status
overlobby doctor    # when something is wrong
```

`overlobby help` has the other commands and options. Use `sudo` for none of them
or for all: started as you, `overlobby` keeps its key in
`~/.local/state/overlobby`; as root or as a service, in `/var/lib/overlobby`.
Those are two different agents, and each is claimed by itself.

- **Which address the game sees.** Each player gets a `127.64.x.y` address of
  their own, which survives restarts, so a ban in the game hits the right player.
  When the game server is on another computer or in another container, all players
  share this computer's address. A server that reads PROXY protocol can have the
  real one.
- **Linux service.** Join the `overlobby` group to run `overlobby status` without
  `sudo`.
- **Windows service.** The [installer](../../deploy/windows/README.md) sets it up.
  By hand: `overlobby.exe service install` as administrator, with the program in
  `C:\Program Files\overlobby` and `wintun.dll` next to it for boost routing. The
  files are in `%ProgramData%\overlobby`. Ports set in the app go to
  `state\ports.toml`, and each counts until that setting in `agent.toml` changes.
  The service cannot read your user folder.
- **Uninstalling.** `service uninstall` keeps the settings and the key; `--purge`
  deletes them too.

### Updates

On by default, once nobody has played for 10 minutes. To stop automatic installs,
switch off "Auto-update" in the app, run `sudo overlobby update --auto off` on
Linux, or pass `--updates off` to `service install` on Windows. An agent in Docker
or started by hand only says that there is a new version.

Logs: `journalctl -u overlobby-update`; on Windows `boost\boost.log`,
`update\update.log` and `update\install.log`. Testing an update with `[update] url`
needs a build with a key of your own in `KEYS`.

### Config file

TOML. Every key is optional, and an unknown key is an error, so typos do not go
unnoticed.

```toml
log_level = "info"

[[tunnel]]
id = "1234"              # the tunnel number shown in the dashboard
local = "127.0.0.1:25565"
proxy_protocol = "off"   # "v1" or "v2": send a PROXY header on each TCP connection
# proxy_protocol_udp = "v2"  # the same on every UDP datagram, v2 only; 28 bytes each
# udp_idle_secs = 120    # forget a quiet UDP player after this long
# extra_ports = { simple-voice-chat = 24455 }  # where its add-ons' ports lead on the same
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
# url = "https://api.overlobby.com"   # or OVERLOBBY_API_URL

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

- **Without a `[[tunnel]]` block**, a tunnel is served on its game's usual ports
  on this computer. Games that only work on their public port numbers
  (Satisfactory, Arma 3, Project Zomboid) and the custom ones need a block.
- **`local`** may be on another computer, by name or address. It is for the
  tunnel's lowest public port; the others count up from it by the same distance.
- **A Minecraft Bedrock server** gets no players on any other TCP tunnel than a
  Bedrock one. It would tell them to connect to this computer directly, and a
  tunnel must never reveal the host's home address (`src/guard.rs`).
- **`OVERLOBBY_GAME_HOST=minecraft`** in the environment makes the agent look for
  games without a block on that host, such as another container. It takes one name
  or IPv4 address without a port. Only the environment sets it, so neither the
  website nor the app page can point the agent at something else on your network.

### The app page (`overlobby open`)

`overlobby run` serves the [screens](../../apps/client/README.md) and their API
(`/local/v1`) on `http://127.0.0.1:47844/`, on this computer only. `overlobby open`
gives a link that works once. The access rules are at the top of
`src/local/server.rs`, the documents in `src/local/views.rs`. The API takes a port
for a game, never a host, so the page can never point a tunnel at the rest of the
network.

`build.rs` embeds `apps/client/dist` when it exists, so build the client first;
without it the page says the app was not included. `OVERLOBBY_CLIENT_DIST=DIR`
embeds another build output, and `none` leaves it out.

## Developing it

Each module says what it does in its first lines. The protocol logic is sans-IO: it
takes a time and some bytes and returns bytes. System calls are in `runtime.rs` and
`platform/`.

### Tests

```sh
crates/agent/tests/run.sh          # unit tests, clippy and the namespace tests
crates/agent/tests/run.sh netns    # only the namespace tests
```

The namespace tests need `unshare -Urnm`, `ip` and `nft`, but no root. Without
them they print `SKIPPED` and `run.sh` exits with status 2.

### What the agent expects from the edge

The messages are in [crates/proto](../proto/README.md), and
`tests/support/fake_pop.rs` is the executable version. What is easy to break:

- The agent keeps one replay window per lane (0: the PoP's XDP program, 1: its
  daemon) and drops anything else before it can count as a sign of life.
- It takes a player's ping only from the PoP that carries that player to it, and
  only for a flow it has.
- The PoP must accept a valid MAC from a new source address (NAT rebinding), and a
  new handshake from the same key at any time.

### Decision: smoltcp for TCP

The relay has to accept TCP connections to any public address and port without
privileges, and hold the SYN-ACK until the local connect succeeds, so that an
offline server looks like a refused connection. smoltcp does both. Its gotchas:

- A listening socket takes a SYN from anyone. So there is one socket per SYN, and
  it listens only while its own SYN goes through the stack. Otherwise a socket
  could serve another player under the first one's address.
- smoltcp 0.14 drops a segment outside its receive window together with the
  acknowledgement in it, which can hang a busy connection for good.
  `Stack::rescue_ack` passes those on. Its unit test fails once smoltcp has fixed
  this; the workaround can then go.
- The release recovers badly from packet loss, so we build with a changed copy:
  `crates/smoltcp`.
- Keepalive is 20 s because a PoP forgets a flow after 60 s without a packet from
  the player.
- It cannot resize a live buffer. How ours grow anyway: `relay/buffers.rs`. The
  default `tcp_buffer_mib` of 72 fits at least 512 idle connections, or about 135
  that all download flat out.
