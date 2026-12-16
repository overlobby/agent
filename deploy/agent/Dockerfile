# syntax=docker/dockerfile:1
# overlobby host agent image: `overlobby run` as the
# entrypoint, config and state in the /data volume, identity created on first
# start. No capabilities.
#
# Build context is the repo root (Cargo workspace):
#   docker build -f deploy/agent/Dockerfile -t overlobby-agent .
# Dockerfile.dockerignore (next to this file) keeps the context to the
# workspace manifests, crates/ and profiles/.

# Fixed, so that nobody else decides what our programs are made with.
ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b
ARG RUNTIME_IMAGE=alpine:3

# Always runs on the computer that builds, and makes the program for either kind
# of processor: compiling under emulation would take an hour.
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS build
# ring needs a C compiler. crt-static gives a fully static binary,
# also usable outside this image; the toolchain's musl host target
# would otherwise link against the musl loader. --target keeps the flag off
# proc-macros, which must stay dynamic. For the other processor, clang compiles
# ring (which then needs no C library) and Rust's own linker and musl do the rest.
RUN apk add --no-cache musl-dev clang llvm
ARG TARGETARCH
WORKDIR /src
COPY . .
# The cached target compares file times, and apps/client/dist can be older than
# the last image build: touching build.rs makes it look for the app's files again.
RUN --mount=type=cache,id=overlobby-agent-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=overlobby-agent-target,target=/src/target \
    touch crates/agent/build.rs \
 && case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "no host app for $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && flags="-C target-feature=+crt-static" \
 && if [ "$target" != "$(rustc -vV | sed -n 's/^host: //p')" ]; then \
        rustup target add "$target" \
     && flags="$flags -C linker=rust-lld -C link-self-contained=yes" \
     && export TARGET_CC=clang TARGET_AR=llvm-ar; \
    fi \
 && RUSTFLAGS="$flags" cargo build --release --locked -p overlobby-agent --target "$target" \
 && install -D -m 0755 "target/$target/release/overlobby" /out/overlobby

# Only the binary, for hosts without Docker: scripts/release.sh builds this
# with `--target binary --output type=local,dest=DIR`.
FROM scratch AS binary
COPY --from=build /out/overlobby /overlobby

FROM ${RUNTIME_IMAGE}
# tini forwards SIGTERM.
RUN apk add --no-cache tini \
 && addgroup -S -g 7844 overlobby \
 && adduser -S -D -H -u 7844 -G overlobby -s /sbin/nologin overlobby \
 && install -d -o overlobby -g overlobby -m 0750 /data /data/state /run/overlobby
COPY --from=build /out/overlobby /usr/local/bin/overlobby
# The agent reads these like systemd's directories: config at
# /data/agent.toml, key and caches in /data/state, status socket in
# /run/overlobby (`docker exec <c> overlobby status`).
ENV CONFIGURATION_DIRECTORY=/data \
    STATE_DIRECTORY=/data/state \
    RUNTIME_DIRECTORY=/run/overlobby
VOLUME ["/data"]
USER overlobby
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/overlobby"]
CMD ["run"]
