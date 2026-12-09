#!/usr/bin/env bash
# Build every example extension to an installable bundle under dist/.
#
# Each bundle is a directory holding the manifest (oxytalon-extension.toml)
# and the component (<name>.wasm, as the manifest's `component` names it),
# ready for `oxytalon ext install extensions/dist/<name>`.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DIST="$ROOT/dist"
TARGET="wasm32-wasip2"

# example crate -> bundle name (the manifest's component is <name>.wasm)
declare -A EXAMPLES=(
  [oxytalon-ext-jwt]=jwt
)

# Make sure the component target is installed (idempotent). Skip the attempt
# when rustup is not the toolchain manager.
if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    echo ">> adding target $TARGET"
    rustup target add "$TARGET"
  fi
fi

rm -rf "$DIST"
for crate in "${!EXAMPLES[@]}"; do
  name="${EXAMPLES[$crate]}"
  echo ">> building $crate -> dist/$name"
  cargo build -p "$crate" --release --target "$TARGET"
  artifact="$ROOT/target/$TARGET/release/${crate//-/_}.wasm"
  src_dir="$ROOT/examples/$name"
  mkdir -p "$DIST/$name"
  cp "$artifact" "$DIST/$name/$name.wasm"
  cp "$src_dir/oxytalon-extension.toml" "$DIST/$name/"
  echo "   $(wc -c < "$DIST/$name/$name.wasm") bytes"
done
echo "done -> $DIST"
