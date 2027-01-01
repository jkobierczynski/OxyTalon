#!/usr/bin/env bash
# Package one platform's release archive. Used by .github/workflows/release.yml;
# runs locally too (Linux, macOS, Git Bash on Windows).
#
#   scripts/release/package.sh VERSION PLATFORM CLI_BIN DESKTOP_BIN OUT_DIR
#
# PLATFORM is linux-x86_64, linux-aarch64, macos-aarch64, macos-x86_64 or
# windows-x86_64. CLI_BIN and DESKTOP_BIN are the built binaries. Writes
# OUT_DIR/oxytalon-VERSION-PLATFORM.tar.gz (.zip on Windows) and prints its path.
# The same input gives the same archive (archive.py; the date is
# SOURCE_DATE_EPOCH, by default the commit's).
#
# THIRD_PARTY   the licence texts of the crates (third_party.py), to include
# SIGNED=1      the binaries are code-signed: README.txt then says so. On macOS
#               this script signs, with the Developer ID MACOS_SIGN_IDENTITY, and
#               STAPLE is a command run with the staged directory before packing
#               (notarize.sh).
set -euo pipefail

VERSION=$1 PLATFORM=$2 CLI=$3 DESKTOP=$4 OUT=$5
SIGNED=${SIGNED:-} IDENTITY=${MACOS_SIGN_IDENTITY:--}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NAME="oxytalon-$VERSION-$PLATFORM"
case "$PLATFORM" in windows-*) EXT=zip ;; *) EXT=tar.gz ;; esac
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}
REPO_URL="https://github.com/jkobierczynski/OxyTalon"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE" "$OUT"
OUT=$(cd "$OUT" && pwd)

case "$PLATFORM" in
  windows-*)
    cp "$CLI" "$STAGE/oxytalon.exe"
    cp "$DESKTOP" "$STAGE/oxytalon-desktop.exe"
    ;;
  macos-*)
    cp "$CLI" "$STAGE/oxytalon"
    # A minimal app bundle. The CLI goes inside too: the app starts the
    # daemon with the `oxytalon` next to its own executable.
    APP="$STAGE/OxyTalon.app/Contents"
    mkdir -p "$APP/MacOS" "$APP/Resources"
    # Finder and Dock icon (rendered by scripts/desktop/render-logo.sh).
    cp "$ROOT/crates/desktop/assets/OxyTalon.icns" "$APP/Resources/OxyTalon.icns"
    cp "$DESKTOP" "$APP/MacOS/oxytalon-desktop"
    cp "$CLI" "$APP/MacOS/oxytalon"
    cat > "$APP/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>OxyTalon</string>
  <key>CFBundleDisplayName</key><string>OxyTalon</string>
  <key>CFBundleIdentifier</key><string>io.github.jkobierczynski.oxytalon</string>
  <key>CFBundleExecutable</key><string>oxytalon-desktop</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>OxyTalon</string>
  <key>CFBundleShortVersionString</key><string>${VERSION%%-*}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
    # Without a certificate an ad-hoc signature ("-"): it keeps the bundle's
    # seal consistent after adding Info.plist, but Gatekeeper still asks on
    # first launch (README.txt). Both ways with the hardened runtime, which
    # notarization demands, so that every build tests it. Inside out: the
    # daemon in the app is code of its own.
    if command -v codesign >/dev/null; then
      sign=(codesign --force --sign "$IDENTITY" --options runtime
        --entitlements "$ROOT/scripts/release/macos-entitlements.plist")
      if [ "$IDENTITY" != - ]; then sign+=(--timestamp); fi
      "${sign[@]}" --identifier io.github.jkobierczynski.oxytalon.cli "$APP/MacOS/oxytalon"
      "${sign[@]}" "$STAGE/OxyTalon.app"
      "${sign[@]}" --identifier io.github.jkobierczynski.oxytalon.cli "$STAGE/oxytalon"
    fi
    if [ -n "${STAPLE:-}" ]; then "$STAPLE" "$STAGE"; fi
    ;;
  *)
    cp "$CLI" "$STAGE/oxytalon"
    cp "$DESKTOP" "$STAGE/oxytalon-desktop"
    ;;
esac

for f in LICENSE-MIT LICENSE-APACHE NOTICE; do
  if [ -f "$ROOT/$f" ]; then cp "$ROOT/$f" "$STAGE/"; fi
done
if [ -n "${THIRD_PARTY:-}" ]; then cp "$THIRD_PARTY" "$STAGE/THIRD-PARTY-LICENSES.txt"; fi

PUBLISHER=
if [ -n "$SIGNED" ]; then
  PUBLISHER=$("$(command -v python3 || command -v python)" "$ROOT/scripts/release/programs.py" signer "$PLATFORM" | tr -d '\r')
fi
# What the system says at the first launch.
case "$PLATFORM${SIGNED:+-signed}" in
  macos-*-signed)
    LAUNCH="The app and the client are signed with a Developer ID and notarized by Apple.
macOS asks once whether to open a download from the internet." ;;
  macos-*)
    LAUNCH="The binaries are not signed with a Developer ID or notarized. If you
downloaded the archive with a browser, macOS blocks them on first launch.
Either remove the quarantine flag once:
  xattr -dr com.apple.quarantine oxytalon OxyTalon.app
or try to open the app, then allow it under System Settings > Privacy &
Security > Open Anyway (on macOS 14 and older: right-click > Open)." ;;
  windows-*-signed)
    LAUNCH="The executables are code-signed. A new version can still make Windows
SmartScreen show \"Windows protected your PC\" until enough people have run it:
click More info, check the publisher${PUBLISHER:+ ($PUBLISHER)}, then Run anyway." ;;
  windows-*)
    LAUNCH="The executables are not code-signed. Windows SmartScreen may show
\"Windows protected your PC\" on first launch: click More info > Run anyway.
To clear the download mark in PowerShell instead:
  Get-ChildItem .\\*.exe | Unblock-File" ;;
esac

case "$PLATFORM" in
  linux-*)
    PLATFORM_NOTES="Files:
  oxytalon           daemon and command-line client (static musl binary, no
                     runtime dependencies; also suits a VPS)
  oxytalon-desktop   desktop app (glibc 2.35 or newer)

The desktop app loads its display libraries at run time. Debian/Ubuntu:
  sudo apt install libgl1 libegl1 libxkbcommon-x11-0 libxcursor1 libxrandr2 \\
                   libxi6 libwayland-client0 libwayland-egl1
Fedora: mesa-libGL mesa-libEGL libxkbcommon-x11 libXcursor libXrandr libXi
        libwayland-client libwayland-egl
Most desktop installations already have them.

First steps:
  ./oxytalon --version
  ./oxytalon --project ~/engagements/acme init
  ./oxytalon-desktop --project ~/engagements/acme
Put both binaries in the same directory (for example ~/.local/bin): the
desktop app starts the daemon with the oxytalon next to it."
    ;;
  macos-*)
    PLATFORM_NOTES="Files:
  oxytalon        daemon and command-line client
  OxyTalon.app    desktop app (holds its own copy of oxytalon)

$LAUNCH

First steps:
  ./oxytalon --version
  ./oxytalon --project ~/engagements/acme init
  open OxyTalon.app        (or drag it to Applications)"
    ;;
  windows-*)
    PLATFORM_NOTES="Files:
  oxytalon.exe           daemon and command-line client
  oxytalon-desktop.exe   desktop app (no console window)

$LAUNCH

First steps (PowerShell):
  .\\oxytalon.exe --version
  .\\oxytalon.exe --project \$HOME\\engagements\\acme init
  .\\oxytalon-desktop.exe --project \$HOME\\engagements\\acme
Keep both .exe files in the same folder: the desktop app starts the daemon
with the oxytalon.exe next to it."
    ;;
esac

cat > "$STAGE/README.txt" <<EOF
OxyTalon $VERSION ($PLATFORM)
Web security testing platform: one daemon, a CLI, a desktop app and an MCP
server for AI agents, all clients of the same API.

$PLATFORM_NOTES

Check where the download comes from. One command with the GitHub CLI
(https://cli.github.com) proves that this project's release workflow built it
from the source code of version $VERSION:
  gh attestation verify $NAME.$EXT --repo jkobierczynski/OxyTalon --signer-workflow jkobierczynski/OxyTalon/.github/workflows/release.yml --source-ref refs/tags/v$VERSION
A checksum shows only that the download is complete. Compare with SHA256SUMS:
  sha256sum -c SHA256SUMS --ignore-missing      (Linux)
  shasum -a 256 -c SHA256SUMS --ignore-missing  (macOS)
  Get-FileHash $NAME.$EXT -Algorithm SHA256      (Windows; compare by eye)
More ways to check: $REPO_URL/blob/main/docs/RELEASES.md#check-a-download
What is inside, as an SBOM (CycloneDX): $NAME.cdx.json in the same release.

Documentation: $REPO_URL#readme
Use OxyTalon only against systems you are authorised to test.

Licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).
Third-party licences: THIRD-PARTY-LICENSES.txt. Notices for code and data taken
from other projects (ZAP scan rules, Retire.js database): NOTICE.
EOF

ARCHIVE="$OUT/$NAME.$EXT"
"$(command -v python3 || command -v python)" "$ROOT/scripts/release/archive.py" "$STAGE" "$ARCHIVE"
test -s "$ARCHIVE"
echo "$ARCHIVE"
