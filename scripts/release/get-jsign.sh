#!/usr/bin/env bash
# Download jsign, a pinned release, to FILE.
#
#   scripts/release/get-jsign.sh FILE
set -euo pipefail
JSIGN=7.7
SHA256=61045bff112a523422fc0a8aa90b45c3606666608ad07b180809adc25dea4db1
curl -fsSL --retry 3 -o "$1" "https://github.com/ebourg/jsign/releases/download/$JSIGN/jsign-$JSIGN.jar"
echo "$SHA256  $1" | sha256sum -c
