# Desktop toolkit trial: egui vs iced

Phase 2 asked us to choose the desktop toolkit by building the two hardest views in each candidate (design doc, "Desktop application" and the open question "Desktop toolkit"). This report compares two prototypes:

- [`egui-trial`](egui-trial/src/main.rs): eframe/egui 0.38
- [`iced-trial`](iced-trial/src/main.rs): iced 0.14

Both use the same data from [`trial-data`](trial-data/src):

- a `RowSource` trait that fetches pages by offset;
- a synthetic daemon with 1,000,000 flows, 4 ms simulated latency per page, and sorting and filtering done on the "server" side;
- the same sample requests: CRLF, bare LF with odd spacing, and a binary body;
- the same two responses for the diff;
- the same mapping between bytes and text, line diff and benchmark script.

Each prototype is its own Cargo workspace. Nothing under `crates/`, the root `Cargo.toml` or CI changed.

## Recommendation

**Use egui (eframe).** Fall back to iced, not to a webview.

1. **Accessibility is the one gap we cannot close ourselves.** egui gives screen readers a real AccessKit tree. Over AT-SPI we saw the buttons, the labels and the editor with its full text as its value. iced 0.14 exposes only the window. Adding accessibility to iced would mean forking the toolkit. In egui, the remaining work is ours: giving our custom-painted rows and the hex view a role and a name.
2. **The exact-bytes editor needs control over painting, and egui gives it.** egui returns the laid-out text (the galley) of its text editor. That let us draw a line-end marker after every LF and paint the hex view's selection back into the editor with a real background. iced's `text_editor` is closed to the app: the highlighter can set only text colour and font. We could not draw LF markers at all. The mirrored selection works only as coloured text, with no background. The product will probably end up with its own byte-buffer editor widget. That is a few hundred lines on egui's painter, and a full `Widget` implementation in iced.
3. **egui fails visibly; iced failed silently.** In egui, a glyph that no font has shows as a box, and egui 0.38 searches the system fonts by itself. In iced, a missing glyph is drawn as nothing at all. In a tool whose job is to show every byte, an invisible `␍` is a correctness bug. We had to name the font explicitly to fix it.
4. **Less code and fewer concepts.** egui needed 748 lines against iced's 869, with equal features. `ScrollArea::show_rows` is a built-in virtual list. iced has none, so we built one from spacer widgets and `on_scroll`.

What egui costs us, so that the choice is made with this in view:

- **Rendering is about 5× more expensive without a GPU.** In this GPU-less sandbox (Mesa llvmpipe), egui runs about 40 ms per frame (25 fps) and iced about 8 ms. egui's own CPU time is only 1.5 ms per frame; the rest is the software rasteriser running egui-wgpu's draw. On a real GPU both are far under a 16 ms frame. On a tester's VM without 3D acceleration, egui at 25 fps is usable but not smooth, and iced is smooth. It also has a CPU renderer to fall back on.
- **egui-winit rewrites CRLF to LF when you paste** (`egui-winit/src/lib.rs:1150`), before the app sees the text. For a raw request editor we must handle Ctrl+V ourselves. `arboard` is already in the egui dependency tree, so it would only need approval as a direct dependency. iced keeps the CR.

**Fallback: iced.** It built both views completely, with better rendering cost, smaller binaries and a better fit for async gRPC streams (`Task`/`Subscription`). We would switch if we cannot fix egui's GPU-less rendering cost or its paste behaviour, or once iced ships accessibility. A webview, the fallback in the design doc, is no longer needed: both native toolkits handled the raw-bytes editor.

## Screenshots

These are window captures of the release builds on a virtual X display with Mesa software rendering. In the editor screenshots, rows 0x60–0x77 were selected by dragging in the hex view, and that selection is mirrored into the text editor.

| | egui | iced |
| --- | --- | --- |
| History: 1M rows sorted by status ▼, one row selected | ![egui history](screenshots/egui-history.png) | ![iced history](screenshots/iced-history.png) |
| Editor: bare-LF request, hex selection mirrored into the text, response diff | ![egui editor](screenshots/egui-editor.png) | ![iced editor](screenshots/iced-editor.png) |
| Editor: binary body (PNG bytes as Braille, controls as pictures) | ![egui binary](screenshots/egui-editor-binary.png) | ![iced binary](screenshots/iced-editor-binary.png) |

## Measurements

**Test machine:** Linux sandbox with 4 vCPU and 7 GB RAM, no GPU, Xvfb 1440×900. Both apps rendered with wgpu on Vulkan over Mesa llvmpipe, which is each toolkit's default choice. The window was 1400×860.

**Script:** [`measure.sh`](measure.sh). Raw output is in [`results/`](results), including a per-frame CSV from the second run of each toolkit. Release builds use `CARGO_BUILD_JOBS=2`.

| | egui 0.38 | iced 0.14 |
| --- | --- | --- |
| Clean release build | **246 s** | **189 s** |
| Release binary (stripped) | 27.3 MB (20.2 MB) | 21.8 MB (15.7 MB) |
| Crates in the tree (Linux) | 276 | 237 |
| Idle RSS, history / editor view | 141 / 126 MB | 124 / 151 MB |
| Peak RSS during the scroll benchmark | 167–176 MB | 172–192 MB |
| Process CPU during the benchmark | 307% of one core | 211% of one core |
| Prototype code (non-blank, non-comment) | 748 lines | 869 lines |
| Shared `trial-data` (both) | 888 lines | 888 lines |

Most of the RSS is the Mesa driver. iced on its CPU renderer (tiny-skia) uses 29 MB.

### Frame time while scrolling the 1M-row table

Frame time is the interval between presented frames, logged by each app. Median of three runs; per-run lines are in `results/*-bench-*.txt`. The script is the same in both apps (`trial_data::stats::bench_offset`):

- **steady:** 6 s at 3,000 px/s;
- **jump:** 6 s jumping to a random spot every 250 ms, like a scrollbar drag;
- **idle:** 2 s;
- **resize:** 4 s with the window width swinging 1000↔1400 px.

| Phase | egui mean / p95 / p99 / max (ms) | iced mean / p95 / p99 / max (ms) |
| --- | --- | --- |
| steady | 39.6 / 43.4 / 48.9 / 58.3 (25 fps) | 8.0 / 9.5 / 10.4 / 24.1 (124 fps) |
| jump | 39.8 / 42.8 / 43.9 / 47.3 | 7.6 / 8.9 / 9.6 / 11.0 |
| time until rows appear after a jump (p50 / max) | 40 / 44 ms (one frame) | 6 / 16 ms |
| idle | 41.3 / 42.7 / 43.2 / 43.4 | 7.6 / 8.9 / 9.7 / 10.1 |
| window resize | 38.6 / 43.0 / 44.7 / 48.7 | 7.2 / 8.7 / 9.6 / 10.1 |

Observations:

- **No hitches in either app.** p99 stays within about 1.2× the mean in both. While scrolling steadily, rows were never missing: the page cache prefetches one page on each side. After a jump, rows filled in within one or two frames. Sorting or filtering all 1M rows takes 130–230 ms in a release build (`cargo test --release -- --ignored timing` in `trial-data`). It runs on a background thread; the UI stays live and shows "loading…". The filter applies on Enter, because each query is a full scan on the daemon.
- **Why egui is 5× slower here** ([`results/render-investigation.txt`](results/render-investigation.txt)):
  - egui's UI code takes 0.27 ms per frame, and eframe's whole CPU side (UI, tessellation and submit) takes 1.5 ms.
  - Turning off vsync or dithering changed nothing, and GL instead of Vulkan was slightly slower.
  - So the cost is llvmpipe executing egui-wgpu's draw. We did not find the cause within this trial. It does not matter on a GPU, and it does matter on a GPU-less VM.
- **f32 precision:** 1M rows × 24 px is 24M px of scroll height, which f32 resolves to 2 px. That is fine for 1M rows. At about 10M rows, either toolkit would need a scrollbar that maps to rows rather than pixels.

### Editor with a 256 KiB body

`--bench-editor` loads a 256 KiB JSON request and types one key per frame at character 200. Each keystroke goes through the same decode and re-encode path as a real edit. Output is in `results/*-typing.txt`.

| | egui | iced |
| --- | --- | --- |
| idle frame, 256 KiB loaded | 37.9 ms (renderer-bound) | 18.3 ms |
| one keystroke per frame | 38.1 ms. UI code 2.9 ms; whole CPU side 4.2 ms | 20.0 ms |
| RSS | 197 MB | 239 MB |

Both handle a large body without stalling. iced's first version of the hex canvas drew all 16,000 rows and ran at 166 ms per frame. iced has no virtualised canvas or list, so the app must clip to the scroll viewport itself. egui's `show_rows` does this for free.

## The exact-bytes editor

**How bytes are shown.** Both prototypes map one byte to one character ([`trial-data/src/bytes.rs`](trial-data/src/bytes.rs)), so a character index is a byte offset:

- printable ASCII and LF stay as they are;
- other C0 controls become Unicode control pictures: `␍` for CR, `␉` for TAB, `␀`, and so on; DEL becomes `␡`;
- bytes 0x80–0xFF become Braille patterns whose dots spell the byte's bits.

A real CR or TAB, from a paste or the Tab key, decodes to its byte. Any other typed character becomes its UTF-8 bytes.

After every edit, the app re-encodes the text into this canonical form and fixes up the cursor. A round-trip test covers all 256 byte values. Through the UI we:

1. edited a hex nibble (`0d` → `41`);
2. typed Tab, a letter and Enter;
3. pasted `P1\r\nP2\x01`;
4. used "Write bytes" and compared the file with `od -c`.

Neither toolkit edits bytes natively: both text widgets work on UTF-8 strings. That mapping layer is the one unavoidable "hack". It is small, shared and testable.

| | egui | iced |
| --- | --- | --- |
| Shows CR, TAB and non-printables | Yes. The layouter colours the markers; glyphs come from the system font fallback (Symbola here) | Only after naming a font explicitly. A missing glyph is drawn as nothing, not as a box |
| Shows LF | Yes. We paint `↵` after each line end using the editor's laid-out text | No hook. A bare-LF line just lacks the `␍` marker |
| CR, LF, TAB preserved through typing | Yes. Tab needs `code_editor()` mode | Yes. Tab needs a custom `key_binding` |
| Paste keeps CR | **No.** egui-winit turns CRLF into LF before the app sees it | Yes. cosmic-text even records CRLF, CR and LFCR line endings per line |
| Selection from the hex view into the editor | Selection is drawn only while focused, so we paint it ourselves with a background | Selection is drawn only while focused, and there is no paint hook. We mirror it as text colour through the highlighter |
| Selection from the editor into the hex view | `cursor_range` from the editor's output | `Content::cursor()`. Positions are (line, byte column), so we wrote conversion helpers |
| Hex view | Custom painter: click, drag, nibble typing, arrow keys | `Canvas` program: same features |
| Diff, with changed lines and changed characters highlighted | Laid-out text with background sections | `rich_text` spans with background. Markers need a span with an explicit font |

## Text input, accessibility, theming, packaging

**Selection and clipboard.** Both editors support mouse, word and line selection, Shift+arrows, and copy, cut and paste through the system clipboard: egui via `arboard`, iced via `window_clipboard`. A copy gives the marker form of the text (`␍`). The product needs "copy as raw bytes", which is easy in both.

**IME.** Both pass winit's input-method events to their text widgets: `Event::Ime` in egui's `TextEdit`, and the `InputMethod` support added in iced 0.14. We did not test IME, because no input method can run in this sandbox. Treat it as unverified for both. It matters little for raw HTTP, but it matters for notes and comments.

**Accessibility, as tested over AT-SPI:**

- **egui:** AccessKit is on by default. The tree held named buttons, labels and the text editor with its value. Custom-painted rows and the hex view appear as unnamed nodes; making them useful means adding `widget_info` calls.
- **iced 0.14:** a single `window` node and nothing else. The toolkit has no AccessKit integration.

**Theming:**

- **egui:** `Visuals` and `Style` structs give full control, with built-in dark and light themes that follow the system theme. Apps tend to look like egui unless restyled.
- **iced:** a `Theme` with palettes (Dark, Light, Nord, Dracula…), a style closure per widget (we used them for the table rows), and light/dark detection on Linux. More "designed" defaults; restyling one widget means writing its style function.

**Windows and macOS packaging.** We did not build on either platform here; this is from the dependency trees and docs.

- **Shared stack:** both are pure Rust on winit and wgpu. wgpu uses DX12 or Vulkan on Windows and Metal on macOS. Neither needs a runtime installer.
- **Build steps:** a Windows release needs `#![windows_subsystem = "windows"]` and a signed MSI, for example via `cargo-wix`. macOS needs an `.app` with `Info.plist`, a universal binary via `lipo`, and notarisation with a Developer ID. Neither toolkit ships packaging tools.
- **Machines without a GPU:**
  - iced has tiny-skia as an automatic runtime fallback when wgpu fails. It adds no extra libraries, and it used 29 MB RSS but 47 ms per frame here.
  - egui can use OpenGL (glow) only if built with that feature, and it did not help on llvmpipe.
  - On Windows VMs, wgpu's WARP software adapter may help either toolkit (not verified).
- **Licences:** egui is MIT OR Apache-2.0, the same as OxyTalon. iced is MIT. Both are fine.

## Lines of code and what was hard

| | egui-trial | iced-trial |
| --- | --- | --- |
| Total / non-blank, non-comment lines | 786 / 748 | 933 / 869 |
| Benchmark plumbing included in the totals | ~60 | ~70 |

Both counts include the history table, page fetching, the editor, the hex view, the diff and the shell. The shared `trial-data` crate is not counted: 888 lines for rows, the paged source, samples, the byte mapping, the diff and stats.

**Hard in egui:**

- egui-winit drops CR on paste, and the app cannot undo it.
- The editor hides its selection when unfocused, so we painted it ourselves.
- Drag detection starts after a threshold, so the hex selection has to anchor at `press_origin`.
- Summing per-frame drag deltas over-shot when resizing columns, so we compute width from the press origin instead.
- egui 0.38 renamed and deprecated many APIs (`App::ui`, `Panel`, `Id::new`), and examples online lag behind.
- The 5× rendering cost on llvmpipe is unexplained.

**Hard in iced:**

- `text_editor` is closed to the app: no layout access, no LF markers, and a mirrored selection only as text colour.
- Glyphs silently disappear when no font in cosmic-text's fallback list has them.
- Tab is not bound by default.
- Cursor positions are (line, byte column).
- There is no virtual list; we built one from spacers plus `on_scroll`.
- Column resizing needs a global pointer subscription.
- The canvas must be clipped to the viewport by hand.
- Plumbing every interaction through `Message` adds code.

On the plus side for iced, fetching pages over async `Task`s was the cleanest part of either prototype, and it maps directly onto tonic streams.

## Reproduce

```
sudo apt-get install -y libx11-dev libxkbcommon-dev libwayland-dev mesa-vulkan-drivers libgl1-mesa-dri xvfb fonts-symbola
cd prototypes/egui-trial && cargo run --release                 # or: -- --view editor
cd prototypes/iced-trial && cargo run --release
DISPLAY=:99 prototypes/measure.sh                                # builds, sizes, memory, scroll benchmark
target/release/<kit>-trial --bench-editor                        # 256 KiB editor test
```

Without a symbol font such as Symbola or Noto Sans Symbols 2, control pictures show as boxes in egui and as nothing in iced. The product should bundle a monospace font that has control pictures.
