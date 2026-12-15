#!/usr/bin/env bash
# Runs every check for the host agent: unit tests, CLI tests, clippy and the
# network-namespace integration tests (fake PoPs).
#
#   crates/agent/tests/run.sh            all checks
#   crates/agent/tests/run.sh netns      only the integration tests
#
# The integration tests need `unshare -Urnm` (unprivileged user namespaces),
# iproute2 and nft. Where those are missing they print SKIPPED and pass; this
# script turns that into a visible warning.
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$root"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target/agent}"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

step() { printf '\n== %s\n' "$*"; }

need() {
    command -v "$1" >/dev/null || { echo "warning: $1 not found; the integration tests will be skipped" >&2; }
}

if [[ "${1:-all}" != netns ]]; then
    step "unit and CLI tests"
    cargo test -p overlobby-agent --lib --test cli
    step "clippy"
    cargo clippy -p overlobby-agent --all-targets -- -D warnings
fi

step "network-namespace integration tests"
need unshare; need ip; need nft
cargo build -p overlobby-agent --example fake-pop
cargo test -p overlobby-agent --test netns --test boost -- --test-threads=1 --nocapture 2>&1 | tee "$log"
if grep -q '^SKIPPED' "$log"; then
    echo "warning: some integration tests were skipped (see SKIPPED lines above)" >&2
    exit 2
fi
step "all agent checks passed"
