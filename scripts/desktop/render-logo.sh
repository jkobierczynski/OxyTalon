#!/usr/bin/env bash
# Renders the desktop app's icon from docs/oxytalon-logo.svg: the falcon in
# near-white with a navy eye on a rounded bright blue tile. Run it again after the
# logo changes and commit the results; the build renders no SVG (no SVG crate
# in the tree).
#   crates/desktop/assets/icon-256.png    window and taskbar icon (run time)
#   crates/desktop/assets/icon.ico        Windows .exe icon, 16 to 256 px
#                                         (embedded by crates/desktop/build.rs)
#   crates/desktop/assets/OxyTalon.icns   macOS app bundle icon, 16 to 1024 px
#                                         (copied by scripts/release/package.sh)
#
# Needs Node with Playwright's Chromium and ImageMagick (`convert`).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/crates/desktop/assets"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The falcon is the top 900 units of the 2403 x 1371 view box; the wordmark
# starts below it. Path 1 (navy) is the falcon and "Oxy", path 2 (blue) the
# eye and "Talon".
svg="$root/docs/oxytalon-logo.svg"
sed -e 's/viewBox="0 0 2403 1371"/viewBox="0 0 2403 900"/' \
    -e 's/fill="#16213e"/fill="#ffffff"/' -e 's/fill="#1f8fe8"/fill="none"/' \
    "$svg" > "$work/body.svg"
sed -e 's/viewBox="0 0 2403 1371"/viewBox="0 0 2403 900"/' \
    -e 's/fill="#16213e"/fill="none"/' -e 's/fill="#1f8fe8"/fill="#0b1f4d"/' \
    "$svg" > "$work/eye.svg"

cat > "$work/shot.js" <<'JS'
const { chromium } = require('playwright');
(async () => {
  const dir = process.argv[2];
  const b = await chromium.launch();
  for (const n of ['body', 'eye']) {
    const p = await b.newPage({ viewport: { width: 2403, height: 900 } });
    await p.goto(`file://${dir}/${n}.svg`);
    await p.screenshot({ path: `${dir}/${n}-big.png`, omitBackground: true });
    await p.close();
  }
  await b.close();
})();
JS
node "$work/shot.js" "$work"

# One crop for both, so the eye stays in place: the falcon's own bounds.
geom=$(convert "$work/body-big.png" -trim -format '%wx%h%X%Y' info:)
convert "$work/body-big.png" -crop "$geom" +repage -fill '#f7faff' -colorize 100 \
  \( "$work/eye-big.png" -crop "$geom" +repage \) -composite -resize 880x "$work/bird.png"
# The tile: bright enough to stand out on a dark title bar or taskbar, dark
# enough for the falcon to read at 16 px.
convert -size 1024x1024 gradient:'#3d8bfd-#1a56db' \
  \( -size 1024x1024 xc:none -fill white \
     -draw 'roundrectangle 0,0 1023,1023 200,200' \) \
  -alpha off -compose CopyOpacity -composite -compose Over \
  "$work/bird.png" -gravity center -composite "$work/tile.png"
png() { # SIZE OUT
  convert "$work/tile.png" -resize "$1x$1" -depth 8 \
    -define png:exclude-chunks=date,time -strip "$2"
}
png 256 "$out/icon-256.png"
for n in 16 24 32 48 64 128 512 1024; do png "$n" "$work/icon-$n.png"; done
# ico: one PNG per size (Windows Vista and later read PNG icon images).
python3 -I - "$work" "$out/icon-256.png" "$out/icon.ico" <<'PY'
import struct, sys
work, png256, dest = sys.argv[1:]
sizes = [16, 24, 32, 48, 64, 128, 256]
data = [open(png256 if n == 256 else f"{work}/icon-{n}.png", "rb").read() for n in sizes]
head = struct.pack("<HHH", 0, 1, len(sizes))
offset = len(head) + 16 * len(sizes)
for n, d in zip(sizes, data):
    head += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(d), offset)
    offset += len(d)
open(dest, "wb").write(head + b"".join(data))
PY
# icns: big-endian 'icns' + length, then one PNG per (type, size) entry.
python3 -I - "$work" "$out/icon-256.png" "$out/OxyTalon.icns" <<'PY'
import struct, sys
work, png256, dest = sys.argv[1:]
def png(n):
    return open(png256 if n == 256 else f"{work}/icon-{n}.png", "rb").read()
types = [(b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128),
         (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024), (b"ic11", 32),
         (b"ic12", 64), (b"ic13", 256), (b"ic14", 512)]
body = b"".join(t + struct.pack(">I", 8 + len(png(n))) + png(n) for t, n in types)
open(dest, "wb").write(b"icns" + struct.pack(">I", 8 + len(body)) + body)
PY
echo "wrote $out/icon-256.png, icon.ico, OxyTalon.icns"
