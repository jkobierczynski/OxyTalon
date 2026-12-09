#!/usr/bin/env bash
# Build this TypeScript extension into an installable OxyTalon bundle under
# dist/. Needs Node (>=18) and npm; it installs jco and componentize-js on
# first run. Install the result with:  oxytalon ext install dist/ts-transcoder
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

name="ts-transcoder"            # must match `id` in oxytalon-extension.toml
world="guest"                   # the world in wit/guest.wit
out="dist/$name"

if [ ! -d node_modules ]; then
  echo ">> installing dev dependencies (jco, componentize-js)"
  npm install
fi

# Assemble the WIT package: the canonical interfaces plus this template's
# trimmed world, in one directory so jco resolves them together. Copying the
# canonical file keeps a single source of truth (no committed duplicate).
build_wit="$(mktemp -d)"
trap 'rm -rf "$build_wit"' EXIT
cp "$here/../../wit/extension.wit" "$build_wit/extension.wit"
cp "$here/wit/guest.wit" "$build_wit/guest.wit"

mkdir -p "$out"
echo ">> componentizing src/extension.ts -> $out/extension.wasm"
# --disable all strips the JS runtime's WASI imports, so the component imports
# nothing and the OxyTalon host (which links no WASI) will load it.
npx jco componentize src/extension.ts \
  --wit "$build_wit" \
  --world-name "$world" \
  --disable all \
  -o "$out/extension.wasm"

cp "$here/oxytalon-extension.toml" "$out/oxytalon-extension.toml"
echo ">> done -> $out ($(wc -c < "$out/extension.wasm") bytes)"
