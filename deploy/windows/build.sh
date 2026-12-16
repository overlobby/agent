#!/usr/bin/env bash
# Builds the Windows programs and the installer, in Docker:
#
#   deploy/windows/build.sh OUT [SRC]              SRC: a source tree (default: this one)
#   deploy/windows/build.sh --package OUT [SRC]    only the installer, from the programs in OUT
#
# Writes overlobby.exe, overlobby-app.exe and overlobby-windows-x86_64.msi to OUT.
# Nothing is signed: sign the programs, run --package to put them in a new
# installer, and sign that. Build the screens first
# (pnpm --filter @overlobby/client build), or the app says they are missing.
#
# Needs Microsoft's C++ and Windows SDK files from an installed Visual Studio
# Build Tools; on WSL they are found on drive C. get-sdk.sh downloads them
# for other machines. Or set MSVC_DIR (the
# folder with include/ and lib/x64/) and WINSDK_DIR (with Include/<version>/
# and Lib/<version>/).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
die() { echo "deploy/windows/build.sh: $*" >&2; exit 1; }
target=x86_64-pc-windows-msvc

# In the container: /src, /out, /cache, /msvc, /inc and /lib-sdk are mounted.
compile() {
    export CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target HOME=/cache
    export CC_x86_64_pc_windows_msvc=clang-cl AR_x86_64_pc_windows_msvc=llvm-lib
    export CFLAGS_x86_64_pc_windows_msvc="--target=$target -Wno-unused-command-line-argument /imsvc/msvc/include /imsvc/inc/ucrt /imsvc/inc/um /imsvc/inc/shared"
    export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=lld-link
    # crt-static: the programs need no Visual C++ runtime.
    export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-Ctarget-feature=+crt-static -Lnative=/msvc/lib/x64 -Lnative=/lib-sdk/um/x64 -Lnative=/lib-sdk/ucrt/x64"
    cd /src
    cargo build --release --locked -p overlobby-agent -p overlobby-app --target "$target"
    cp "/cache/target/$target/release/overlobby.exe" "/cache/target/$target/release/overlobby-app.exe" /out/
}

# In the container: /src and /out are enough.
package() {
    cd /src
    local version
    version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)"
    wixl --ext ui --arch x64 -D "Version=$version" -D Programs=/out -D Icon=/src/crates/app/res/app.ico -D Wintun=/opt/wintun \
        -o /out/overlobby-windows-x86_64.msi /src/deploy/windows/overlobby.wxs
    msibuild /out/overlobby-windows-x86_64.msi -q "UPDATE \`Property\` SET \`Value\` = 'BOOST;UPDATES;WIX_DOWNGRADE_DETECTED;WIX_SAME_VERSION_UPGRADE_DETECTED;WIX_UPGRADE_DETECTED' WHERE \`Property\` = 'SecureCustomProperties'"
    # wixl reports little, so look at what it made.
    mkdir -p /tmp/msi
    msiextract -C /tmp/msi /out/overlobby-windows-x86_64.msi >/dev/null
    local msi=/out/overlobby-windows-x86_64.msi f
    # The place of an action in the installation.
    at() { msiinfo export "$msi" InstallExecuteSequence | tr -d '\r' | awk -F'\t' -v a="$1" '$1 == a { print $3 }'; }
    (($(at InstallInitialize) < $(at RemoveExistingProducts) && $(at RemoveExistingProducts) < $(at ProcessComponents))) ||
        die "the installer removes the old version at the wrong time"
    [[ "$(msiinfo export "$msi" Environment)" == *"=-*PATH"* ]] || die "uninstalling would leave the PATH entry"
    for f in overlobby.exe overlobby-app.exe; do
        cmp "/out/$f" "$(find /tmp/msi -name "$f")" || die "the installer has another $f"
    done
    cmp /opt/wintun/bin/amd64/wintun.dll "$(find /tmp/msi -name wintun.dll)" || die "the installer has another wintun.dll"
    msiinfo export "$msi" InstallExecuteSequence | tr -d '\r' | grep -qP '^InstallService\tNOT Installed\t' ||
        die "a repair, which any user can start, would set up the service again"
    # The choices about boost routing and updates must reach the action that needs them.
    (($(at BoostOn) < $(at InstallService))) || die "the installer decides about boost routing too late"
    (($(at UpdatesKeep) < $(at UpdatesOff) && $(at UpdatesOn) < $(at InstallService))) || die "the installer decides about updates too late"
    [[ "$(msiinfo export "$msi" CustomAction)" == *"--updates [UpdatesChoice]"* ]] || die "the checkbox for updates would be ignored"
    [[ "$(msiinfo export "$msi" Property)" == *SecureCustomProperties*BOOST\;UPDATES\;*WIX_UPGRADE_DETECTED* &&
        "$(msiinfo export "$msi" ControlEvent)" == *"[BOOST]"*on*"NOT BOOSTBOX"* ]] || die "the checkbox for boost routing would be ignored"
    ui() { msiinfo export "$msi" InstallUISequence | tr -d '\r' | awk -F'\t' -v a="$1" '$1 == a { print $3 }'; }
    (($(ui FindRelatedProducts) < $(ui SetupDlg) && $(ui SetupDlg) < $(ui WorkingDlg) && $(ui WorkingDlg) < $(ui ExecuteAction))) ||
        die "the installer's windows are in the wrong order"
    # A window Windows asks for and we lack, or a tab order through buttons it takes away, is an error box.
    msiinfo export "$msi" Dialog | grep -qP '^FilesInUse\t' || die "the installer has no window for files in use"
    msiinfo export "$msi" Control | tr -d '\r' | awk -F'\t' '$1 == "ProblemDlg" && $11 != "" { exit 1 }' ||
        die "the error window would fail with 2814"
    msiinfo export "$msi" Property | tr -d '\r' | grep -qP '^MSIRESTARTMANAGERCONTROL\tDisable$' ||
        die "an upgrade would ask about our own services"
}
case "${1:-}" in
    --inside) compile; package; exit ;;
    --inside-package) package; exit ;;
esac

only_package=
if [[ ${1:-} == --package ]]; then
    only_package=1
    shift
fi
(($# == 1 || $# == 2)) || die "usage: build.sh [--package] OUT [SRC]"
mkdir -p "$1"
out="$(cd "$1" && pwd)"
src="$(cd "${2:-$here/../..}" && pwd)"

cache="$here/../../target/windows"
mkdir -p "$cache"
cache="$(cd "$cache" && pwd)"
build=(docker build -q -t overlobby-windows-build "$here")
"${build[@]}" >/dev/null || {
    # On WSL2 Docker Desktop's credential helper can fail ("exec format
    # error"). The images are public, so retry without it.
    echo "retrying with an empty Docker config" >&2
    mkdir -p "$cache/docker-config"
    export DOCKER_CONFIG="$cache/docker-config"
    "${build[@]}" >/dev/null
}
# This script, not the one in SRC, which may be older.
run=(docker run --rm --init --user "$(id -u):$(id -g)" -v "$here/build.sh:/build.sh:ro" -v "$src:/src:ro" -v "$out:/out")
if [[ -n $only_package ]]; then
    [[ -f $out/overlobby.exe && -f $out/overlobby-app.exe ]] || die "$out does not have both programs"
    "${run[@]}" overlobby-windows-build bash /build.sh --inside-package
    ls -l "$out"
    exit
fi

# The newest version of each, by name.
newest() { printf '%s\n' "$@" | sort -V | tail -1; }
msvc="${MSVC_DIR:-$(newest "/mnt/c/Program Files"*"/Microsoft Visual Studio/"*/*/VC/Tools/MSVC/*)}"
sdk="${WINSDK_DIR:-/mnt/c/Program Files (x86)/Windows Kits/10}"
[[ -d $msvc/lib/x64 ]] || die "no Microsoft C++ libraries in $msvc (set MSVC_DIR)"
lib="$(newest "$sdk/Lib/"*)"
inc="$sdk/Include/${lib##*/}"
[[ -d $lib/um/x64 && -d $inc/um ]] || die "no Windows SDK in $sdk (set WINSDK_DIR)"
[[ -f $src/apps/client/dist/index.html ]] || echo "note: $src has no built screens; the app will say so" >&2

"${run[@]}" -v "$cache:/cache" \
    -v "$msvc:/msvc:ro" -v "$inc:/inc:ro" -v "$lib:/lib-sdk:ro" \
    overlobby-windows-build bash /build.sh --inside
ls -l "$out"
