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
  [oxytalon-ext-payloads]=payloads
  [oxytalon-ext-csrf]=csrf-poc
  [oxytalon-ext-session-cookie]=session-cookie
  [oxytalon-ext-minimizer]=minimizer
  [oxytalon-ext-modern-stack]=modern-stack
  [oxytalon-ext-content-type]=content-type
  [oxytalon-ext-wsdl]=wsdl
  [oxytalon-ext-bypass403]=bypass403
  [oxytalon-ext-csp-auditor]=csp-auditor
  [oxytalon-ext-iis-shortname]=iis-shortname
)

# Make sure the component target is installed for the toolchain cargo will
# actually use (idempotent). The toolchain is pinned in rust-toolchain.toml;
# we add the target to that one by name, because `rustup target add` without
# --toolchain can resolve to a different (default) toolchain on some setups.
if command -v rustup >/dev/null 2>&1; then
  TOOLCHAIN=""
  if [ -f "$ROOT/../rust-toolchain.toml" ]; then
    TOOLCHAIN=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/../rust-toolchain.toml" | head -1)
  fi
  if [ -n "$TOOLCHAIN" ]; then
    if ! rustup target list --toolchain "$TOOLCHAIN" --installed 2>/dev/null | grep -qx "$TARGET"; then
      echo ">> adding target $TARGET to toolchain $TOOLCHAIN"
      rustup target add --toolchain "$TOOLCHAIN" "$TARGET"
    fi
  elif ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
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
