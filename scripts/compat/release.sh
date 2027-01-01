#!/usr/bin/env bash
# Keep what the version in Cargo.toml promises and writes, so that later
# versions are held to it (docs/RELEASES.md, "Compatibility"). Run it in the
# pull request that prepares a release, after the version is set, and commit
# what it changes in compat/.
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build -p oxytalon
# First without blessing: a break must not slip into the list.
cargo test -p oxytalon --bin oxytalon contract
OXYTALON_BLESS=1 cargo test -p oxytalon --bin oxytalon contract
python3 scripts/compat/project.py "${CARGO_TARGET_DIR:-target}/debug/oxytalon"
cargo test -p oxytalon-core --test all compat::
git status --short compat
