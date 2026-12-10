#!/usr/bin/env bash
# Renders the desktop app's logo images in crates/desktop/assets/ from
# docs/oxytalon-logo.svg. Run it again after the logo changes and commit the
# PNGs; the build does not render SVG (no SVG crate in the tree).
#
# Needs Node with Playwright's Chromium and ImageMagick (`convert`).
#   logo-mark-body.png  the falcon alone, white on transparent, 128 px high
#                       (the app tints it with the theme's text colour)
#   logo-mark-eye.png   its eye, in the logo's blue, same size and position
#   icon-256.png        window icon: the falcon in light grey with the blue
#                       eye on a rounded navy tile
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
    -e 's/fill="#16213e"/fill="none"/' \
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
for n in body eye; do
  convert "$work/$n-big.png" -crop "$geom" +repage -resize x128 \
    -define png:exclude-chunks=date,time -strip "$out/logo-mark-$n.png"
done

convert "$work/body-big.png" -crop "$geom" +repage -fill '#e6edf3' -colorize 100 \
  \( "$work/eye-big.png" -crop "$geom" +repage \) -composite -resize 880x "$work/bird.png"
convert -size 1024x1024 xc:none -fill '#16213e' \
  -draw 'roundrectangle 0,0 1023,1023 200,200' \
  "$work/bird.png" -gravity center -composite -resize 256x256 -depth 8 \
  -define png:exclude-chunks=date,time -strip "$out/icon-256.png"
echo "wrote $out/logo-mark-body.png, logo-mark-eye.png, icon-256.png"
