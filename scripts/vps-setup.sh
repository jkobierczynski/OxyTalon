#!/usr/bin/env bash
# Set up an OxyTalon development checkout on a Debian or Ubuntu server (for
# example a Hostinger VPS). Safe to run again. Run it as the user who will do
# the development, not as root; it uses sudo only for apt.
#
#   curl -fsSL https://raw.githubusercontent.com/jkobierczynski/OxyTalon/main/scripts/vps-setup.sh | bash
#
# It installs build tools and rustup for this user, clones the repository to
# ~/OxyTalon (or $OXYTALON_DIR), builds it and runs the tests. It does not
# touch other services, open ports or change firewall rules.
set -euo pipefail

DIR="${OXYTALON_DIR:-$HOME/OxyTalon}"
REPO="${OXYTALON_REPO:-https://github.com/jkobierczynski/OxyTalon.git}"

if [ "$(id -u)" = 0 ]; then
  echo "Run this as your normal user, not root." >&2
  exit 1
fi

echo "== build tools"
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential pkg-config git curl ca-certificates

echo "== rust"
if ! command -v rustup >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/rustup" ]; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
fi
# shellcheck disable=SC1091
. "$HOME/.cargo/env"

echo "== source in $DIR"
if [ -d "$DIR/.git" ]; then
  git -C "$DIR" pull --ff-only
else
  git clone "$REPO" "$DIR"
fi
cd "$DIR"

echo "== build and test (the first build takes a few minutes)"
# Keep memory use modest on a small VPS that runs other things.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo build
cargo test

echo
echo "Done. Try:"
echo "  cd $DIR && export OXYTALON_PROJECT=/tmp/oxy-demo"
echo "  cargo run -- init && cargo run -- status && cargo run -- stop"
