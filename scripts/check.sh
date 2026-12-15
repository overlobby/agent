#!/usr/bin/env bash
# Every check of the host app on Linux. Exit: 0 all passed, 1 something
# failed, 2 passed but some network tests could not run here.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
step() { printf '\n== %s\n' "$*"; }

step "the app's screens"
pnpm install --frozen-lockfile
pnpm typecheck
pnpm build
pnpm --filter @overlobby/client test
step "licences"
scripts/licences.py --check
step "Rust"
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --no-fail-fast
step "scripts"
shellcheck scripts/*.sh deploy/windows/*.sh deploy/agent/tests/*.sh crates/agent/tests/*.sh
# Without user namespaces the network tests pass without running.
unshare -Urnm true || { echo "SKIPPED: the network tests need unshare -Urnm"; exit 2; }
