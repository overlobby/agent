#!/usr/bin/env bash
# Makes release binaries of the host app. The ones we publish are made by
# .github/workflows/release.yml, which runs this when a version tag is pushed.
#
#   scripts/release.sh version 0.2.0    set the version of every crate
#   scripts/release.sh build [commit]   build that commit (default HEAD)
#
# `build` works from a clean export of the commit, so uncommitted changes
# never reach a release. Output, in target/releases/<version>/:
#   overlobby-linux-x86_64        the agent: static, with the local app page
#   overlobby.service             its systemd unit
#   overlobby-windows-x86_64.msi  Windows installer: the agent, service and app
#   BUILD-INFO, SHA256SUMS
# and the Docker image overlobby/overlobby:<version>, with the same agent.
# Nothing is signed, tagged or uploaded: we do that with keys that are not here.
#
# Needs Docker with BuildKit, pnpm, and Microsoft's C++ and Windows SDK files
# for the installer (see deploy/windows/build.sh).
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
die() { echo "release.sh: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }
# The version in [workspace.package], read from stdin.
read_version() { sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p'; }

image=overlobby/overlobby # on Docker Hub

cmd_version() {
    local new="${1:-}" old
    # Plain X.Y.Z without leading zeros: the updater has to order versions.
    [[ $new =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "usage: release.sh version X.Y.Z"
    old="$(read_version <Cargo.toml)"
    [[ $new != "$old" && "$(printf '%s\n' "$old" "$new" | sort -V | tail -1)" == "$new" ]] ||
        die "$new is not newer than $old"
    sed -i '/^\[workspace\.package\]/,/^\[/s/^version = ".*"$/version = "'"$new"'"/' Cargo.toml
    # Only our own crates' entries in Cargo.lock change.
    cargo update --workspace --offline --quiet
    echo "$old -> $new. Commit Cargo.toml and Cargo.lock."
}

# Builds deploy/agent/Dockerfile from the clean export in $src.
agent_image() {
    local -a build=(docker build -f "$src/deploy/agent/Dockerfile" "$@" "$src")
    # On WSL2 Docker Desktop's credential helper can fail ("exec format
    # error"). The images are public, so retry without it.
    "${build[@]}" || {
        echo "retrying with an empty Docker config"
        mkdir -p "$repo/target/release-build/docker-config"
        DOCKER_CONFIG="$repo/target/release-build/docker-config" "${build[@]}"
    }
}

# The image's host agent has to be the one in directory $2.
check_image() {
    [[ "$(docker run --rm --entrypoint cat "$image:$1" /usr/local/bin/overlobby | sha256sum)" == "$(sha256sum <"$2/overlobby-linux-x86_64")" ]] ||
        die "$image:$1 is missing or does not have this build's host agent"
}

cmd_build() {
    local commit version src out tmp tagged asset exe
    commit="$(git rev-parse --verify --quiet "${1:-HEAD}^{commit}")" || die "no such commit: ${1:-HEAD}"
    version="$(git show "$commit:Cargo.toml" | read_version)"
    [[ -n $version && $version != 0.0.0 ]] || die "commit has no version; run: scripts/release.sh version X.Y.Z"
    tagged="$(git rev-parse --verify --quiet "v$version^{commit}" || true)"
    [[ -z $tagged || $tagged == "$commit" ]] || die "v$version is already tagged on another commit; set a new version"
    out="$repo/target/releases/$version"
    [[ ! -e $out ]] || die "$out exists. Delete it only if $version was never given to anyone"
    [[ $(uname -m) == x86_64 ]] || die "builds x86_64 binaries on x86_64 only"
    [[ -z $(git status --porcelain) ]] || echo "note: uncommitted changes are not in this build"

    step "$version from ${commit:0:12}"
    src="$repo/target/release-build/src"
    rm -rf "$src"
    mkdir -p "$src" "$repo/target/releases"
    # -m: with the commit's times, cargo would keep what a newer tree left in its cache.
    git archive "$commit" | tar -x -m -C "$src"
    tmp="$(mktemp -d "$repo/target/releases/.build-XXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" EXIT

    step "local app page"
    (cd "$src" && pnpm install --frozen-lockfile --filter @overlobby/client && pnpm --filter @overlobby/client build)

    step "host agent (static, in Docker)"
    agent_image --target binary --output "type=local,dest=$tmp"
    mv "$tmp/overlobby" "$tmp/overlobby-linux-x86_64"
    agent_image -t "$image:$version"
    cp "$src/crates/agent/dist/overlobby.service" "$tmp/"

    step "Windows installer (in Docker)"
    "$src/deploy/windows/build.sh" "$repo/target/release-build/windows" "$src"
    cp "$repo/target/release-build/windows/overlobby-windows-x86_64.msi" "$tmp/"

    step "checks"
    [[ "$("$tmp/overlobby-linux-x86_64" --version)" == *" $version"* ]] || die "agent does not report $version"
    check_image "$version" "$tmp"
    [[ "$(readelf -lW "$tmp/overlobby-linux-x86_64")" != *INTERP* ]] || die "agent is not static"
    # build.rs falls back to a placeholder page without failing.
    asset="$(grep -oE 'assets/[A-Za-z0-9_.-]+\.js' "$src/apps/client/dist/index.html" | head -1)" ||
        die "no script found in the local app's index.html"
    grep -qaF "$asset" "$tmp/overlobby-linux-x86_64" || die "agent has no local app page in it"
    for exe in overlobby.exe overlobby-app.exe; do
        grep -qaF "$asset" "$repo/target/release-build/windows/$exe" || die "$exe has no local app page in it"
    done
    {
        echo "version: $version"
        echo "commit: $commit"
        echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"$tmp/BUILD-INFO"
    (cd "$tmp" && chmod 0755 overlobby-*-x86_64 && chmod 0644 overlobby.service ./*.msi BUILD-INFO &&
        sha256sum -- * >../.sums && mv ../.sums SHA256SUMS && chmod 0644 SHA256SUMS)
    chmod 0755 "$tmp"
    mv "$tmp" "$out"
    trap - EXIT

    step "$out"
    cat "$out/SHA256SUMS"
}

case "${1:-}" in
    version) shift; cmd_version "$@" ;;
    build) shift; cmd_build "$@" ;;
    *) sed -n '2,19s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac
