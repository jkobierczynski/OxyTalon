#!/usr/bin/env bash
# Verify the files of an OxyTalon release: that they are what SHA256SUMS lists,
# and that GitHub's signed attestations say this repository's release workflow
# built them, on GitHub's own machines, from the tagged commit. Then that the
# programs in the archives are the ones that were built, also where a code
# signature was added later (programs.py; needs Python 3.10 or newer).
#
#   scripts/release/verify.sh TAG [DIR]
#
# DIR holds the downloaded files (default: the current directory). Without all
# of them, those that are there are checked. With the files of
# `gh release download TAG --repo jkobierczynski/OxyTalon`, everything is.
# Needs the GitHub CLI (gh 2.67 or newer), signed in or with GH_TOKEN.
#
# OXYTALON_REF and OXYTALON_COMMIT name another source than the tag; the
# release workflow uses them to check a build before it is published.
set -euo pipefail

TAG=$1
HERE=$(cd "$(dirname "$0")" && pwd)
cd "${2:-.}"
REPO=jkobierczynski/OxyTalon
WORKFLOW="$REPO/.github/workflows/release.yml"
REF=${OXYTALON_REF:-refs/tags/$TAG}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
problem() { echo "FAILED  $*" >&2; failed=1; }

if [ ! -f SHA256SUMS ]; then
  echo "SHA256SUMS is not here: download it from the release too" >&2
  exit 2
fi
sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

commit=${OXYTALON_COMMIT:-}
if [ -z "$commit" ]; then
  # ^{} is the commit an annotated tag points to; it comes last.
  commit=$(git ls-remote "https://github.com/$REPO" "$REF" "$REF^{}" | tail -n1 | cut -f1)
fi
if ! [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "no commit found for $REF" >&2
  exit 2
fi
echo "Release $TAG, commit $commit"

attested() {
  gh attestation verify "$1" --repo "$REPO" --signer-workflow "$WORKFLOW" \
    --source-ref "$REF" --source-digest "$commit" --deny-self-hosted-runners "${@:2}"
}

# The list itself. Up to 0.9.1 only the archives were attested.
if attested SHA256SUMS >"$work/log" 2>&1; then
  echo "ok      SHA256SUMS: provenance"
elif grep -q '\.cdx\.json$' SHA256SUMS; then
  cat "$work/log" >&2
  problem "SHA256SUMS: provenance"
fi

checked=0
while read -r want name; do
  name=${name#\*}
  case "$name" in */* | '' | .*) problem "SHA256SUMS lists a strange name: $name"; continue ;; esac
  if [ ! -f "$name" ]; then echo "absent  $name"; continue; fi
  checked=$((checked + 1))
  if [ "$(sum "$name")" != "$want" ]; then problem "$name: not the file SHA256SUMS lists"; continue; fi
  if ! attested "$name" >"$work/log" 2>&1; then
    cat "$work/log" >&2
    problem "$name: provenance"
    continue
  fi
  echo "ok      $name: checksum, provenance"
  # The SBOM of an archive is attested for that archive: same content as the file.
  case "$name" in *.tar.gz) sbom=${name%.tar.gz}.cdx.json ;; *.zip) sbom=${name%.zip}.cdx.json ;; *) continue ;; esac
  if [ -f "$sbom" ]; then
    if attested "$name" --predicate-type https://cyclonedx.org/bom --format json \
        --jq '.[].verificationResult.statement.predicate' >"$work/predicates" 2>"$work/log" \
      && jq -se --slurpfile file "$sbom" 'any(. == $file[0])' "$work/predicates" >/dev/null; then
      echo "ok      $sbom: attested for this archive"
    else
      cat "$work/log" >&2
      problem "$sbom: not attested for $name"
    fi
  fi
done < SHA256SUMS

# Files that are not in the list prove nothing.
for f in oxytalon-* BUILDINFO.json; do
  if [ -f "$f" ] && ! awk -v f="$f" '{ sub(/^\*/, "", $2) } $2 == f { ok = 1 } END { exit !ok }' SHA256SUMS; then
    problem "$f: not in SHA256SUMS"
  fi
done
# Only a BUILDINFO.json that holds itself says anything about the programs.
if [ -f BUILDINFO.json ] && [ "$failed" -eq 0 ]; then
  if python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    python3 -I "$HERE/programs.py" check BUILDINFO.json . || failed=1
  else
    echo "absent  Python 3.10 or newer: the programs were not compared with BUILDINFO.json"
  fi
fi
if [ "$checked" -eq 0 ]; then echo "none of the listed files is here" >&2; exit 2; fi
if [ "$failed" -ne 0 ]; then echo "Do not use this download." >&2; exit 1; fi
echo "Verified: $checked files."
