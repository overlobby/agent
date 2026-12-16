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
#   overlobby-linux-aarch64       the same for 64-bit ARM, such as a Raspberry Pi
#   overlobby.service             its systemd unit
#   overlobby-windows-x86_64.msi  Windows installer: the agent, service and app
#   BUILD-INFO, SHA256SUMS
# and the Docker images overlobby/overlobby:<version>-amd64 and -arm64, with the
# same agents. Publishing joins the two under one name.
# Nothing is signed, tagged or uploaded: we do that with keys that are not here.
#
# Needs Docker with BuildKit that can run ARM programs (Docker Desktop can; on
# Ubuntu: apt install qemu-user-static), pnpm, and Microsoft's C++ and Windows SDK files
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

# Docker's name for a processor, from the one in our files' names.
docker_arch() { case "$1" in x86_64) echo amd64 ;; aarch64) echo arm64 ;; esac; }

# The image for processor $2 has to hold the host agent in directory $3, and it has to start.
check_agent() { # version, processor, directory
    local arch tag
    arch="$(docker_arch "$2")"
    tag="$image:$1-$arch"
    [[ "$(docker image inspect --format '{{.Architecture}}' "$tag")" == "$arch" ]] || die "$tag is not for $arch"
    [[ "$(docker run --rm --platform "linux/$arch" --entrypoint cat "$tag" /usr/local/bin/overlobby | sha256sum)" == "$(sha256sum <"$3/overlobby-linux-$2")" ]] ||
        die "$tag is missing or does not have this build's host agent"
    [[ "$(docker run --rm --platform "linux/$arch" "$tag" --version)" == *" $1"* ]] || die "the $2 agent does not report $1"
}

cmd_build() {
    local commit version src out tmp tagged asset exe cpu arch
    commit="$(git rev-parse --verify --quiet "${1:-HEAD}^{commit}")" || die "no such commit: ${1:-HEAD}"
    version="$(git show "$commit:Cargo.toml" | read_version)"
    [[ -n $version && $version != 0.0.0 ]] || die "commit has no version; run: scripts/release.sh version X.Y.Z"
    tagged="$(git rev-parse --verify --quiet "v$version^{commit}" || true)"
    [[ -z $tagged || $tagged == "$commit" ]] || die "v$version is already tagged on another commit; set a new version"
    out="$repo/target/releases/$version"
    [[ ! -e $out ]] || die "$out exists. Delete it only if $version was never given to anyone"
    [[ $(uname -m) == x86_64 ]] || die "builds x86_64 binaries on x86_64 only"
    [[ "$(docker run --rm --platform linux/arm64 alpine:3 uname -m)" == aarch64 ]] || die "Docker cannot run ARM programs here"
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
    for cpu in x86_64 aarch64; do
        arch="$(docker_arch "$cpu")"
        agent_image --platform "linux/$arch" --target binary --output "type=local,dest=$tmp"
        mv "$tmp/overlobby" "$tmp/overlobby-linux-$cpu"
        agent_image --platform "linux/$arch" --provenance=false -t "$image:$version-$arch"
    done
    cp "$src/crates/agent/dist/overlobby.service" "$tmp/"

    step "Windows installer (in Docker)"
    "$src/deploy/windows/build.sh" "$repo/target/release-build/windows" "$src"
    cp "$repo/target/release-build/windows/overlobby-windows-x86_64.msi" "$tmp/"

    step "checks"
    # build.rs falls back to a placeholder page without failing.
    asset="$(grep -oE 'assets/[A-Za-z0-9_.-]+\.js' "$src/apps/client/dist/index.html" | head -1)" ||
        die "no script found in the local app's index.html"
    for cpu in x86_64 aarch64; do
        check_agent "$version" "$cpu" "$tmp"
        [[ "$(readelf -lW "$tmp/overlobby-linux-$cpu")" != *INTERP* ]] || die "the $cpu agent is not static"
        grep -qaF "$asset" "$tmp/overlobby-linux-$cpu" || die "the $cpu agent has no local app page in it"
    done
    for exe in overlobby.exe overlobby-app.exe; do
        grep -qaF "$asset" "$repo/target/release-build/windows/$exe" || die "$exe has no local app page in it"
    done
    {
        echo "version: $version"
        echo "commit: $commit"
        echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"$tmp/BUILD-INFO"
    (cd "$tmp" && chmod 0755 overlobby-linux-* && chmod 0644 overlobby.service ./*.msi BUILD-INFO &&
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
    *) sed -n '2,22s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac
