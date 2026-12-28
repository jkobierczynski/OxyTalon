#!/usr/bin/env bash
# Sign the executables in a Windows release archive and package them again.
# Runs on any system with Java: the key stays with the certificate's provider.
#
#   scripts/release/sign-windows.sh VERSION ARCHIVE.zip OUT_DIR
#
# JSIGN_JAR                 jsign (https://ebourg.github.io/jsign/)
# WINDOWS_SIGN_STORETYPE    CERTUMCLOUD (SimplySign), TRUSTEDSIGNING, ESIGNER, ...
# WINDOWS_SIGN_KEYSTORE     its --keystore, where the type has one
# WINDOWS_SIGN_ALIAS        which certificate, where there are several
# WINDOWS_SIGN_TSAURL       timestamp server (default: Certum's)
# WINDOWS_SIGN_STOREPASS    secret: its --storepass
# WINDOWS_SIGN_KEYPASS      secret: its --keypass, where the type has one
# docs/RELEASES.md has the values for each provider.
set -euo pipefail

VERSION=$1 ARCHIVE=$2 OUT=$3
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${WINDOWS_SIGN_STOREPASS:-}" ]; then
  echo "WINDOWS_SIGN_STORETYPE is set but the secret WINDOWS_SIGN_STOREPASS is not" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q "$ARCHIVE" -d "$work"
top="$work/oxytalon-$VERSION-windows-x86_64"

# `env:` keeps the secrets off the command line. A timestamp keeps the
# signature valid after the certificate has expired.
args=(--storetype "$WINDOWS_SIGN_STORETYPE" --storepass env:WINDOWS_SIGN_STOREPASS
  --alg SHA-256 --tsmode RFC3161 --tsretries 5 --tsretrywait 10
  --tsaurl "${WINDOWS_SIGN_TSAURL:-http://time.certum.pl}"
  --name OxyTalon --url https://github.com/jkobierczynski/OxyTalon)
if [ -n "${WINDOWS_SIGN_KEYSTORE:-}" ]; then args+=(--keystore "$WINDOWS_SIGN_KEYSTORE"); fi
if [ -n "${WINDOWS_SIGN_ALIAS:-}" ]; then args+=(--alias "$WINDOWS_SIGN_ALIAS"); fi
if [ -n "${WINDOWS_SIGN_KEYPASS:-}" ]; then args+=(--keypass env:WINDOWS_SIGN_KEYPASS); fi
java -jar "$JSIGN_JAR" "${args[@]}" "$top/oxytalon.exe" "$top/oxytalon-desktop.exe"

SIGNED=1 THIRD_PARTY="$top/THIRD-PARTY-LICENSES.txt" "$HERE/package.sh" \
  "$VERSION" windows-x86_64 "$top/oxytalon.exe" "$top/oxytalon-desktop.exe" "$OUT"
