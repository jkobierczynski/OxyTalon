#!/usr/bin/env bash
# Build the release binaries so that the same commit and tools give the same
# bytes, wherever the checkout is. Used by .github/workflows/release-build.yml
# and by anybody who wants to reproduce a release (docs/RELEASES.md).
#
#   scripts/release/build.sh CLI_TARGET DESKTOP_TARGET
#
# Leaves target/CLI_TARGET/release/oxytalon and
# target/DESKTOP_TARGET/release/oxytalon-desktop (.exe on Windows).
set -euo pipefail

CLI_TARGET=$1 DESKTOP_TARGET=$2
cd "$(dirname "$0")/../.."

native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
SOURCE=$(native "$(pwd -P)")
CARGO=$(native "${CARGO_HOME:-$HOME/.cargo}")
SYSROOT=$(rustc --print sysroot)
RUSTC_COMMIT=$(rustc -vV | sed -n 's/^commit-hash: //p')

# Where the sources lie must not show: panic messages name source files.
# Rustc uses the last rule that fits.
SEP=$'\x1f'
flags="--remap-path-prefix=$SOURCE=/oxytalon"
flags+="$SEP--remap-path-prefix=$CARGO=/cargo"
flags+="$SEP--remap-path-prefix=$SYSROOT/lib/rustlib/src/rust=/rustc/$RUSTC_COMMIT"
case "$CLI_TARGET" in
  *-windows-msvc)
    # A hash of the contents instead of the time in the executable's header.
    flags+="$SEP-Clink-arg=/Brepro" ;;
  *)
    # The C parts (SQLite, ring) the same way.
    maps="-ffile-prefix-map=$SOURCE=/oxytalon -ffile-prefix-map=$CARGO=/cargo"
    export CFLAGS="${CFLAGS:+$CFLAGS }$maps" CXXFLAGS="${CXXFLAGS:+$CXXFLAGS }$maps" ;;
esac
export CARGO_ENCODED_RUSTFLAGS=$flags
unset RUSTFLAGS
export CARGO_INCREMENTAL=0
# For tools that would write a date: the commit's.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export ZERO_AR_DATE=1

set -x
if [ "$CLI_TARGET" = "$DESKTOP_TARGET" ]; then
  cargo build --release --locked --target "$CLI_TARGET" -p oxytalon -p oxytalon-desktop
else
  cargo build --release --locked --target "$CLI_TARGET" -p oxytalon
  cargo build --release --locked --target "$DESKTOP_TARGET" -p oxytalon-desktop
fi
