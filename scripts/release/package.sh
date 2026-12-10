#!/usr/bin/env bash
# Package one platform's release archive. Used by .github/workflows/release.yml;
# runs locally too (Linux, macOS, Git Bash on Windows).
#
#   scripts/release/package.sh VERSION PLATFORM CLI_BIN DESKTOP_BIN OUT_DIR
#
# PLATFORM is linux-x86_64, linux-aarch64, macos-aarch64, macos-x86_64 or
# windows-x86_64. CLI_BIN and DESKTOP_BIN are the built binaries. Writes
# OUT_DIR/oxytalon-VERSION-PLATFORM.tar.gz (.zip on Windows) and prints its path.
set -euo pipefail

VERSION=$1 PLATFORM=$2 CLI=$3 DESKTOP=$4 OUT=$5
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NAME="oxytalon-$VERSION-$PLATFORM"
case "$PLATFORM" in windows-*) EXT=zip ;; *) EXT=tar.gz ;; esac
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
    # Ad-hoc signature (no certificate): keeps the bundle's seal consistent
    # after adding Info.plist. Not a Developer ID signature: Gatekeeper still
    # asks on first launch (README.txt).
    if command -v codesign >/dev/null; then
      codesign --force --deep --sign - "$STAGE/OxyTalon.app"
      codesign --force --sign - "$STAGE/oxytalon"
    fi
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

The binaries are not signed with a Developer ID or notarized. If you
downloaded the archive with a browser, macOS blocks them on first launch.
Either remove the quarantine flag once:
  xattr -dr com.apple.quarantine oxytalon OxyTalon.app
or try to open the app, then allow it under System Settings > Privacy &
Security > Open Anyway (on macOS 14 and older: right-click > Open).

First steps:
  ./oxytalon --version
  ./oxytalon --project ~/engagements/acme init
  open OxyTalon.app        (or drag it to Applications)"
    ;;
  windows-*)
    PLATFORM_NOTES="Files:
  oxytalon.exe           daemon and command-line client
  oxytalon-desktop.exe   desktop app (no console window)

The executables are not code-signed. Windows SmartScreen may show
\"Windows protected your PC\" on first launch: click More info > Run anyway.
To clear the download mark in PowerShell instead:
  Get-ChildItem .\\*.exe | Unblock-File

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

Verify the download against SHA256SUMS from the same release:
  sha256sum -c SHA256SUMS --ignore-missing      (Linux)
  shasum -a 256 -c SHA256SUMS --ignore-missing  (macOS)
  Get-FileHash $NAME.$EXT -Algorithm SHA256      (Windows; compare by eye)
and its build provenance (GitHub CLI):
  gh attestation verify $NAME.$EXT --repo jkobierczynski/OxyTalon

Documentation: $REPO_URL#readme
Use OxyTalon only against systems you are authorised to test.

Licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).
Third-party licences: THIRD-PARTY-LICENSES.txt. Notices for code and data taken
from other projects (ZAP scan rules, Retire.js database): NOTICE.
EOF

# Same modes whatever the umask: binaries 0755, everything else 0644.
chmod -R u=rwX,go=rX "$STAGE"

ARCHIVE="$OUT/$NAME.$EXT"
case "$PLATFORM" in
  windows-*)
    # Git Bash converts the path arguments to Windows paths for 7-Zip.
    (cd "$WORK" && 7z a -tzip -mx=9 "$ARCHIVE" "$NAME" >/dev/null)
    ;;
  *)
    tar -C "$WORK" -czf "$ARCHIVE" "$NAME"
    ;;
esac
test -s "$ARCHIVE"
echo "$ARCHIVE"
