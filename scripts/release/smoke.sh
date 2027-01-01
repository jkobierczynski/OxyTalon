#!/usr/bin/env bash
# Smoke-test a release archive on the platform it is for: unpack it, run the
# binaries, start and stop a daemon, and run a WebAssembly extension (compiled
# code in memory is what a hardened macOS binary may not do by default).
#
#   scripts/release/smoke.sh VERSION PLATFORM ARCHIVE [signed|rehearsal]
#
# With `signed` the code signatures must be ones the system trusts, by who is
# named in signers.json (or by SIGNER). `rehearsal` is the same without Apple's
# notarization, which only a real certificate gets.
set -euo pipefail

VERSION=$1 PLATFORM=$2 ARCHIVE=$3 SIGNED=${4:-}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
project="$WORK/project"
run=(env) exe=
cleanup() {
  "${run[@]}" "$cli" --json --project "$project" stop >/dev/null 2>&1 || true
  rm -rf "$WORK" || true
}

case "$PLATFORM" in
  windows-*) 7z x -bso0 "-o$WORK" "$ARCHIVE" ;;
  *) tar -C "$WORK" -xzf "$ARCHIVE" ;;
esac
top="$WORK/oxytalon-$VERSION-$PLATFORM"
extension="$HERE/smoke-extension"
case "$PLATFORM" in
  macos-x86_64)
    # The x86_64 binaries run under Rosetta 2 on an arm64 machine.
    if [ "$(uname -m)" = arm64 ]; then
      arch -x86_64 /usr/bin/true 2>/dev/null \
        || sudo softwareupdate --install-rosetta --agree-to-license
      run=(env arch -x86_64)
    fi ;;
  windows-*)
    exe=.exe
    project=$(cygpath -w "$project") extension=$(cygpath -w "$extension") ;;
esac
cli="$top/oxytalon$exe"
desktop="$top/oxytalon-desktop$exe"
app="$top/OxyTalon.app"
case "$PLATFORM" in macos-*) desktop="$app/Contents/MacOS/oxytalon-desktop" ;; esac
trap cleanup EXIT

if [ -n "$SIGNED" ]; then
  SIGNER=${SIGNER:-$("$(command -v python3 || command -v python)" "$HERE/programs.py" signer "$PLATFORM" | tr -d '\r')}
  if [ -z "$SIGNER" ]; then
    echo "::warning::signers.json does not say who signs for $PLATFORM: only that somebody did is checked"
  fi
fi

echo "## $PLATFORM (${RUNNER_OS:-$(uname -s)} ${RUNNER_ARCH:-$(uname -m)}, ${ImageOS:-})"
for f in "$cli" "$desktop"; do
  if command -v file >/dev/null; then file -b "$f"; fi
done
case "$PLATFORM" in
  linux-*) echo "ldd oxytalon-desktop:"; ldd "$desktop" ;;
  macos-*)
    otool -L "$desktop"
    codesign -dv "$app" 2>&1 | grep -E '^(Identifier|Signature|Format|TeamIdentifier|CodeDirectory)' || true
    for f in "$app" "$cli"; do codesign --verify --deep --strict --verbose=2 "$f"; done
    if [ -n "$SIGNED" ]; then
      for f in "$app" "$desktop" "$app/Contents/MacOS/oxytalon" "$cli"; do
        who=$(codesign -dvv "$f" 2>&1 | sed -n 's/^Authority=//p' | head -n1)
        echo "${f#"$top"/}: signed by ${who:-nobody}"
        if [ -z "$who" ] || [ "$who" != "${SIGNER:-$who}" ]; then
          echo "expected ${SIGNER:-a signature}" >&2
          exit 1
        fi
      done
    fi
    if [ "$SIGNED" = signed ]; then
      xcrun stapler validate "$app"
      spctl --assess --type execute --verbose=2 "$app"
      # A bare binary cannot carry its ticket: ask Apple's service for it.
      codesign --verify --strict --check-notarization -R=notarized --verbose=2 "$cli"
    fi ;;
  windows-*)
    if [ -n "$SIGNED" ]; then
      for f in "$cli" "$desktop"; do
        FILE=$(cygpath -w "$f") SIGNER=$SIGNER powershell -NoProfile -Command '
          $s = Get-AuthenticodeSignature -LiteralPath $env:FILE
          "{0}: {1}, {2}" -f (Split-Path -Leaf $env:FILE), $s.Status, $s.SignerCertificate.Subject
          if ($s.Status -ne "Valid" -or -not $s.TimeStamperCertificate) { exit 1 }
          $who = $s.SignerCertificate.GetNameInfo("SimpleName", $false)
          if ($env:SIGNER -and $who -ne $env:SIGNER) { "expected $env:SIGNER"; exit 1 }'
      done
    fi ;;
esac

set -x
"${run[@]}" "$cli" --version
"${run[@]}" "$cli" --help | sed -n 1,3p
desktop_version=$("${run[@]}" "$desktop" --version)
"${run[@]}" "$desktop" --help
# The daemon works: control channel only (Unix socket or named pipe); no
# proxy, no ports.
"${run[@]}" "$cli" --json --project "$project" init
"${run[@]}" "$cli" --json --project "$project" status
"${run[@]}" "$cli" --json --project "$project" modules loadable --allow-unsigned >/dev/null
"${run[@]}" "$cli" --json --project "$project" ext install "$extension" >/dev/null
"${run[@]}" "$cli" --json --project "$project" ext enable smoke >/dev/null
payloads=$("${run[@]}" "$cli" --json --project "$project" ext generate smoke)
"${run[@]}" "$cli" --json --project "$project" stop
set +x
echo "$desktop_version"
case "$desktop_version" in
  "oxytalon-desktop ${VERSION%%-*}"*) ;;
  *) echo "the desktop app is not version ${VERSION%%-*}" >&2; exit 1 ;;
esac
echo "$payloads"
case $(printf '%s' "$payloads" | tr -d ' \n\r') in
  *'"abc","xy"'*) echo "The WebAssembly extension ran." ;;
  *) echo "the WebAssembly extension did not answer" >&2; exit 1 ;;
esac
