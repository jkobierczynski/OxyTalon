#!/usr/bin/env bash
# Try a build of today with the programs that were released, each as the
# other's server: the first release of this major version and the newest two.
#
#     scripts/compat/released.sh PATH/TO/oxytalon
#
# Linux x86_64; needs the GitHub CLI.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
today="$(realpath "$1")"
repo="${GITHUB_REPOSITORY:-jkobierczynski/OxyTalon}"
major="$("$today" --version | sed -E 's/^[^ ]+ ([0-9]+)\..*/\1/')"

# On its own line: a list that cannot be read is an error, not "no release".
all="$(gh api "repos/$repo/releases?per_page=100" \
  --jq '.[] | select((.draft or .prerelease) | not) | .tag_name')"
tags="$(grep -E "^v$major\.[0-9]+\.[0-9]+$" <<<"$all" | sort -V || true)"
if [ -z "$tags" ]; then
  echo "no release of version $major yet"
  exit 0
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for tag in $({ head -n 1 <<<"$tags"; tail -n 2 <<<"$tags"; } | sort -Vu); do
  name="oxytalon-${tag#v}-linux-x86_64"
  curl -fsSL --retry 3 -o "$work/$name.tar.gz" \
    "https://github.com/$repo/releases/download/$tag/$name.tar.gz"
  tar -xzf "$work/$name.tar.gz" -C "$work"
  old="$work/$name/oxytalon"
  echo "== the command line and MCP server of $tag with today's server"
  python3 "$here/mixed.py" "$today" "$old"
  echo "== today's command line and MCP server with the server of $tag"
  python3 "$here/mixed.py" "$old" "$today"
done
