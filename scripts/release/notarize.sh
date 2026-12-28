#!/usr/bin/env bash
# Have Apple notarize a staged macOS release (package.sh runs this as STAPLE),
# and attach the ticket to the app so that it opens offline too.
#
#   scripts/release/notarize.sh STAGE_DIR
#
# Needs an App Store Connect API key: NOTARY_KEY_FILE (.p8), NOTARY_KEY_ID,
# NOTARY_ISSUER_ID.
set -euo pipefail

STAGE=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
login=(--key "$NOTARY_KEY_FILE" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")

ditto -c -k --keepParent "$STAGE" "$work/upload.zip"
xcrun notarytool submit "$work/upload.zip" "${login[@]}" --wait --timeout 60m \
  --output-format json > "$work/answer.json" || true
cat "$work/answer.json" >&2
field() { plutil -extract "$1" raw -o - "$work/answer.json" 2>/dev/null || true; }
if [ "$(field status)" != Accepted ]; then
  id=$(field id)
  if [ -n "$id" ]; then xcrun notarytool log "$id" "${login[@]}" >&2 || true; fi
  echo "Apple did not notarize the release" >&2
  exit 1
fi
xcrun stapler staple "$STAGE/OxyTalon.app" >&2
