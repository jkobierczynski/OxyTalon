#!/usr/bin/env bash
# Put the Windows programs that sign-on-pc.ps1 signed into the release archive,
# if they are the ones that were built with nothing but a signature added.
#
#   scripts/release/take-signed.sh VERSION BUILT.zip SIGNED_PROGRAMS.zip OUT_DIR
#
# Who signed them is for smoke.sh to say, on Windows.
set -euo pipefail
VERSION=$1 BUILT=$2 PROGRAMS=$3 OUT=$4
HERE=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 -I "$HERE/programs.py" take "$BUILT" "$PROGRAMS" "$work"
SIGNED=1 THIRD_PARTY="$work/THIRD-PARTY-LICENSES.txt" "$HERE/package.sh" \
  "$VERSION" windows-x86_64 "$work/oxytalon.exe" "$work/oxytalon-desktop.exe" "$OUT"
python3 -I "$HERE/programs.py" same "$BUILT" "$OUT/oxytalon-$VERSION-windows-x86_64.zip"
