# deploy/agent: the host agent in Docker

The agent (`overlobby`, crates/agent) as a container next to a game server: `overlobby run` is the entrypoint,
config and state live in the `/data` volume, and the identity key is created
there on first start. Hosts that are not using Docker install the binary and
`crates/agent/dist/overlobby.service` instead (crates/agent/README.md).

| File | What |
|---|---|
| `Dockerfile` | Multi-stage. Builds a static musl `overlobby` with `rust:1-alpine`; the runtime is `alpine:3` with `tini`. The build context is the repo root. |
| `Dockerfile.dockerignore` | Keeps the context to `Cargo.toml`, `Cargo.lock`, `crates/`, `profiles/` and a built `apps/client/dist/` (BuildKit reads it next to the Dockerfile). |
| `compose.example.yml` | The agent plus a stand-in game server (a TCP echo on 25565). |
| `agent.example.toml` | A `/data/agent.toml`, only for several game containers, other ports or another network. |
| `tests/run.sh` | Builds the image and runs the compose example far enough to show the agent starting, making its key and running unclaimed, cut off from the live PoPs. |

## Build

```sh
docker build -f deploy/agent/Dockerfile -t overlobby-agent .   # from the repo root
```

The agent can embed a local web app (`apps/client/dist`, crates/agent
build.rs; release order: `pnpm --filter @overlobby/client build`, then the
cargo build). The image includes the app when `apps/client/dist` exists at
build time; otherwise it serves the "app not included" page.

It builds for the computer's own processor. For the other one, x86-64 or 64-bit
ARM, add `--platform linux/amd64` or `--platform linux/arm64`: the program is
cross-compiled, and only the last few steps run under emulation.

The binary for hosts without Docker comes from the same Dockerfile (target
`binary`). `scripts/release.sh build` makes it, with the app, from a clean
export of a commit.

## Paths in the container

| Path | Holds | From |
|---|---|---|
| `/data/agent.toml` | config (unknown keys are an error) | `CONFIGURATION_DIRECTORY=/data` |
| `/data/state/` | identity key (0600), claim record, PoP-list cache | `STATE_DIRECTORY=/data/state` |
| `/run/overlobby/` | status socket, lock | `RUNTIME_DIRECTORY=/run/overlobby` |

Keep the `/data` volume: losing it loses the agent's identity, and the agent
must then be claimed again.

## How it runs

The image runs as user `overlobby` (uid 7844) with no
capabilities and no devices. `OVERLOBBY_GAME_HOST` is the service name of the
game server: the agent finds every game there, at its usual port
(crates/agent/README.md, "Config file"). The name may appear later or get a new
address, so the two need no `depends_on`. For several game containers, mount an
`agent.toml` with a `[[tunnel]]` block each (`local = "game:25565"`), or run one
agent each.
The game sees the agent container's address for every player, or the real one
with PROXY protocol (`proxy_protocol = "v2"`), if it supports that. To give
each player a `127.64.x.y` address of their own, put both containers in one
network namespace: `network_mode: "service:overlobby"` on the game server, and
no `OVERLOBBY_GAME_HOST`.

## Getting it serving

1. **Claim** it (once; stored in the volume):
   `docker compose -f deploy/agent/compose.example.yml run --rm overlobby claim --api https://api.example.com`
   prints a code; approve it in the dashboard. Leave out `--api` for our own.
   (`OVERLOBBY_API_URL`, or `[api] url` in `agent.toml`, saves it.)
2. **PoP list**: nothing to do for our network, whose list and key are built in.
   For another one, copy its signed list into the volume and set `[poplist] file`
   and `trusted_keys` in `agent.toml`; `mirrors` keeps it fresh afterwards.
3. Create the tunnel in the dashboard, then `docker compose ... up -d`.
4. `docker compose ... exec overlobby overlobby status` and `... overlobby doctor`.
