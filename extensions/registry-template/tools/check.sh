#!/usr/bin/env bash
# Check the bundles against the index as it was in the commit before.
set -euo pipefail

INDEX=oxytalon-registry.index
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

args=()
if git cat-file -e "HEAD^1:$INDEX" 2>/dev/null; then
  git show "HEAD^1:$INDEX" > "$TMP/previous"
  args=(--previous "$TMP/previous")
fi

status=0
oxytalon --json ext registry check . ${args[@]+"${args[@]}"} > "$TMP/json" || status=$?
jq -r 'if .ok then .data.text else "FAILED: " + .error.message end' "$TMP/json" > "$TMP/out"
cat "$TMP/out"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  # Indented, so that nothing a bundle says of itself is read as Markdown.
  { echo "### Bundles"; echo; sed 's/^/    /' "$TMP/out"; } >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
