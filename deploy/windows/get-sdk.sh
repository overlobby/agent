#!/usr/bin/env bash
# Downloads Microsoft's C++ and Windows SDK files from Microsoft, for build.sh
# on a machine without Visual Studio:
#
#   deploy/windows/get-sdk.sh DIR
#
# Prints the MSVC_DIR and WINSDK_DIR to set. Microsoft's licence applies to
# them: https://go.microsoft.com/fwlink/?LinkId=2086102
set -euo pipefail
(($# == 1)) || { echo "usage: get-sdk.sh DIR" >&2; exit 1; }
mkdir -p "$1"
cd "$1"
xwin="xwin-0.10.0-x86_64-unknown-linux-musl"
crt=14.44.17.14 sdk=10.0.26100
curl -fsSL -o xwin.tar.gz "https://github.com/Jake-Shadle/xwin/releases/download/0.10.0/$xwin.tar.gz"
echo "d870eb4b2f390878af6da1ccd3cf321d22fcb72720984853b4be732ae597fc88  xwin.tar.gz" | sha256sum -c >&2
tar xzf xwin.tar.gz "$xwin/xwin"
"$xwin/xwin" --accept-license --crt-version "$crt" --sdk-version "$sdk" --cache-dir cache \
    splat --use-winsysroot-style --preserve-ms-arch-notation --output ms >&2
rm -rf cache
echo "MSVC_DIR=$PWD/ms/VC/Tools/MSVC/$crt"
echo "WINSDK_DIR=$PWD/ms/Windows Kits/10"
