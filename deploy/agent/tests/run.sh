#!/usr/bin/env bash
# Container test for deploy/agent: builds the image from the repo root with
# compose.example.yml and runs the example far enough to show that the agent
# starts as an unprivileged user, creates its identity in the /data volume,
# keeps it across restarts, and keeps running with the built-in PoP list while
# it is not claimed; that `doctor` says so; and that the stand-in game server
# answers. The network has no way out (compose.test.yml), so the agent never
# reaches the live PoPs. Removes its containers, volume and image afterwards.
#
#   deploy/agent/tests/run.sh          (KEEP=1 leaves everything running)
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
agent_dir="$(cd "$here/.." && pwd)"
KEEP="${KEEP:-0}"
project=overlobby-agent-test
dc() { docker compose -p "$project" -f "$agent_dir/compose.example.yml" -f "$here/compose.test.yml" "$@"; }

passes=0
failures=0
say() { printf '\n=== %s\n' "$*"; }
ok() { passes=$((passes + 1)); printf '  PASS  %s\n' "$*"; }
bad() { failures=$((failures + 1)); printf '  FAIL  %s\n' "$*"; }
check() {
  local desc="$1"
  shift
  if "$@"; then ok "$desc"; else bad "$desc"; fi
}
is_eq() { [ "$1" = "$2" ] || { echo "    got '$1', want '$2'"; return 1; }; }
has() { grep -qF -- "$2" <<<"$1" || { echo "    '$2' not in:"; tail -8 <<<"$1" | while IFS= read -r l; do printf '      %s\n' "$l"; done; return 1; }; }

cleanup() {
  [ "$KEEP" = 1 ] && { echo "KEEP=1: docker compose -p $project ..."; return; }
  dc down -v --remove-orphans >/dev/null 2>&1
  docker rmi overlobby-agent:local >/dev/null 2>&1
}
trap cleanup EXIT

say "Build (repo root context, deploy/agent/Dockerfile)"
if ! dc build >/tmp/overlobby-agent-build.$$.log 2>&1; then
  bad "image build"
  tail -30 /tmp/overlobby-agent-build.$$.log
  exit 1
fi
rm -f /tmp/overlobby-agent-build.$$.log
ok "image built"
size="$(docker image inspect overlobby-agent:local --format '{{.Size}}')"
check "runtime image is small (< 40 MB; is $((size / 1000000)) MB)" test "$size" -lt 40000000
# Static (static-pie): copied out of the musl image it must run in a glibc
# image with no musl loader.
bin_dir="$(mktemp -d)"
docker run --rm --entrypoint cat overlobby-agent:local /usr/local/bin/overlobby >"$bin_dir/overlobby" && chmod 0755 "$bin_dir/overlobby"
check "binary is static (runs in a glibc image without musl)" has \
  "$(docker run --rm -v "$bin_dir:/x:ro" busybox:glibc /x/overlobby --version 2>&1)" "overlobby "
rm -rf "$bin_dir"

say "Compose up"
check "compose up" dc up -d
sleep 5
logs="$(dc logs overlobby 2>&1)"
check "agent created its key in the volume" has "$logs" "created a new agent identity"
check "agent says it is not claimed" has "$logs" "not claimed yet"
check "agent starts with the built-in PoP list" has "$logs" "agent started"
check "agent keeps running" is_eq \
  "$(docker inspect --format '{{.State.Running}} {{.RestartCount}}' "$(dc ps -aq overlobby)")" "true 0"
pid_user="$(docker run --rm -v "${project}_overlobby-data:/data" --entrypoint sh overlobby-agent:local -c 'stat -c %U /data/state/* | sort -u | head -1')"
check "state files owned by the unprivileged overlobby user" is_eq "$pid_user" overlobby
key1="$(dc run --rm --no-deps overlobby key 2>/dev/null | head -1)"
check "overlobby key prints the public key" test -n "$key1"
caps="$(dc run --rm --no-deps --entrypoint sh overlobby -c 'id -u; grep CapEff /proc/self/status' 2>/dev/null | tr -s '\t\n' '  ')"
check "runs as uid 7844 with no capabilities" is_eq "$caps" "7844 CapEff: 0000000000000000 "

doctor="$(dc run --rm --no-deps overlobby doctor 2>&1)"
check "doctor reports the agent is not claimed" grep -qiE 'not claimed|claim' <<<"$doctor"
check "doctor finds the game server by its service name" test -z "$(grep 'cannot find' <<<"$doctor")"
check "a game host with a port stops the agent, and it says why" has \
  "$(dc run --rm --no-deps -e OVERLOBBY_GAME_HOST=game:25565 overlobby run 2>&1)" "without a port"
printf '%s\n' "$doctor" | sed 's/^/    | /' | head -30

say "Restart keeps the identity"
check "restart" dc restart overlobby
sleep 3
key2="$(dc run --rm --no-deps overlobby key 2>/dev/null | head -1)"
check "same key after restart" is_eq "$key2" "$key1"

say "Stand-in game server"
check "echo service answers on game:25565 from the compose network" is_eq \
  "$(dc run --rm --no-deps --entrypoint sh overlobby -c 'printf "ping\n" | nc -w 2 game 25565' 2>/dev/null)" ping

say "Result: $passes passed, $failures failed"
[ "$failures" -eq 0 ]
