#!/usr/bin/env bash
# Sign the binaries of a macOS release archive with a Developer ID, have Apple
# notarize them and package them again. macOS only.
#
#   scripts/release/sign-macos.sh VERSION PLATFORM ARCHIVE.tar.gz OUT_DIR
#
# MACOS_SIGN_IDENTITY               "Developer ID Application: NAME (TEAMID)"
# NOTARY_KEY_ID, NOTARY_ISSUER_ID   the App Store Connect API key's ids
# MACOS_SIGN_CERTIFICATE            secret: certificate and key (.p12), base64
# MACOS_SIGN_CERTIFICATE_PASSWORD   secret: the .p12's password
# MACOS_NOTARY_KEY                  secret: the API key (.p8), as text
# REHEARSAL=1                       try it with a certificate that Apple does not
#                                   know: nothing is notarized (rehearse-signing.yml)
set -euo pipefail

VERSION=$1 PLATFORM=$2 ARCHIVE=$3 OUT=$4
HERE=$(cd "$(dirname "$0")" && pwd)
needed=(MACOS_SIGN_CERTIFICATE MACOS_SIGN_CERTIFICATE_PASSWORD)
staple=
if [ -z "${REHEARSAL:-}" ]; then
  needed+=(NOTARY_KEY_ID NOTARY_ISSUER_ID MACOS_NOTARY_KEY)
  staple="$HERE/notarize.sh"
fi
for name in "${needed[@]}"; do
  if [ -z "${!name:-}" ]; then
    echo "MACOS_SIGN_IDENTITY is set but $name is not" >&2
    exit 1
  fi
done
umask 077
work=$(mktemp -d)
keychain="$work/signing.keychain-db"
trap 'security delete-keychain "$keychain" 2>/dev/null || true; rm -rf "$work"' EXIT
tar -C "$work" -xzf "$ARCHIVE"
top="$work/oxytalon-$VERSION-$PLATFORM"

# A keychain of its own, gone afterwards.
password=$(openssl rand -hex 24)
printf '%s' "$MACOS_SIGN_CERTIFICATE" | base64 --decode > "$work/certificate.p12"
printf '%s\n' "${MACOS_NOTARY_KEY:-}" > "$work/notary.p8"
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 7200 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$work/certificate.p12" -k "$keychain" -f pkcs12 \
  -P "$MACOS_SIGN_CERTIFICATE_PASSWORD" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
# shellcheck disable=SC2046  # one keychain per word
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

export NOTARY_KEY_FILE="$work/notary.p8" MACOS_SIGN_IDENTITY
SIGNED=1 STAPLE="$staple" THIRD_PARTY="$top/THIRD-PARTY-LICENSES.txt" "$HERE/package.sh" \
  "$VERSION" "$PLATFORM" "$top/oxytalon" "$top/OxyTalon.app/Contents/MacOS/oxytalon-desktop" "$OUT"
