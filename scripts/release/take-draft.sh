#!/usr/bin/env bash
# Take a draft release whose Windows programs were signed on the maintainer's
# PC (sign-on-pc.ps1), so that release.yml can finish it.
#
#   scripts/release/take-draft.sh TAG COMMIT BUILT_DIR SIGNED_DIR
#
# BUILT_DIR gets the files of the draft as the workflow built them, each with
# its attestation verified; SIGNED_DIR the Windows archive with the signed
# programs in it. Needs gh with a token that may see drafts.
set -euo pipefail
TAG=$1 COMMIT=$2 BUILT=$3 SIGNED=$4
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=jkobierczynski/OxyTalon
VERSION=${TAG#v}
ASSET=windows-signed-on-pc.zip

if [ "$(gh release view "$TAG" --repo "$REPO" --json isDraft --jq .isDraft)" != true ]; then
  echo "$TAG is not a draft: a published release stays as it is" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$TAG" --repo "$REPO" --dir "$work"
if [ ! -f "$work/$ASSET" ]; then
  echo "the draft has no $ASSET: run scripts/release/sign-on-pc.ps1 -Version $VERSION first" >&2
  exit 1
fi
mkdir -p "$BUILT"
# SHA256SUMS is made again. It is not asked about here, so that this also works
# on a draft that an earlier try has changed only half.
for f in BUILDINFO.json oxytalon-"$VERSION"-{linux-x86_64,linux-aarch64,macos-aarch64,macos-x86_64,windows-x86_64}.cdx.json \
  oxytalon-"$VERSION"-{linux-x86_64,linux-aarch64,macos-aarch64,macos-x86_64}.tar.gz "oxytalon-$VERSION-windows-x86_64.zip"; do
  [ -f "$work/$f" ] || { echo "$f is missing from the draft" >&2; exit 1; }
  gh attestation verify "$work/$f" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" --deny-self-hosted-runners >/dev/null
  echo "ok      $f: provenance"
  mv "$work/$f" "$BUILT/"
done
"$HERE/take-signed.sh" "$VERSION" "$BUILT/oxytalon-$VERSION-windows-x86_64.zip" "$work/$ASSET" "$SIGNED"
