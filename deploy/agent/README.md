# The host agent in Docker

```sh
docker build -f deploy/agent/Dockerfile -t overlobby-agent .   # from the repo root
```

Build `apps/client` first, or the app page says it was not included. Add
`--platform linux/arm64` (or `amd64`) for the other processor.

[`compose.example.yml`](compose.example.yml) runs it next to a stand-in game server;
its header has the steps. Config (`agent.toml`) and state are in the `/data` volume.
Keep it: without it the agent has a new identity and must be claimed again.

- **Finding the game.** `OVERLOBBY_GAME_HOST` is the game server's service name
  ([Config file](../../crates/agent/README.md#config-file)). The name may appear
  later, so there is no need for `depends_on`.
- **Several game containers, or a network other than ours:** mount an
  [`agent.toml`](agent.example.toml).
- **Player addresses.** The game sees the agent container's address for every
  player, unless it reads PROXY protocol. To give each player a `127.64.x.y`
  address, set `network_mode: "service:overlobby"` on the game server and leave out
  `OVERLOBBY_GAME_HOST`.
