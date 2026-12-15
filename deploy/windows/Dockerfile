# syntax=docker/dockerfile:1
# Builds the Windows programs and the installer on Linux; used by build.sh.
# Microsoft's headers and libraries are not in the image: build.sh mounts them.
# Fixed, so that nobody else decides what our programs are made with.
FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang lld llvm wixl msitools unzip \
 && rm -rf /var/lib/apt/lists/* \
 # Debian leaves out the names that behave like Microsoft's tools.
 && ln -s clang /usr/lib/llvm-19/bin/clang-cl \
 && rustup target add x86_64-pc-windows-msvc
# The network driver of boost routing. Its licence allows passing it
# on unchanged, next to a program that uses it only through wintun.h.
RUN curl -fsSL -o /tmp/wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip \
 && echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  /tmp/wintun.zip" | sha256sum -c \
 && unzip -q /tmp/wintun.zip -d /opt && rm /tmp/wintun.zip
ENV PATH=/usr/lib/llvm-19/bin:$PATH
