# Handoff: IIS 8.3 short-name enumerator extension

**Repo:** `jkobierczynski/OxyTalon`, branch from current `main`, one PR into `main`.
**Read first:** `AGENTS.md` (rules that must not be broken), `extensions/README.md`
(the SDK workspace) and `docs/EXTENSION_SDK.md` (the walk-through). The four
worked examples under `extensions/examples/` are the template to copy.
**Status:** new extension. OxyTalon has no short-name capability today; this
adds one as a loadable example extension using the scope-checked `http-send`
capability. If the `modern-stack` example (its `probe-supabase` /
`probe-firebase` risk-`send` commands) has merged by the time you build this,
copy its http-send command loop — it is the same pattern.

This is a recon/discovery tool for authorized web-application assessments: it
helps find files and directories that exist on an IIS server but are linked
nowhere, so a content crawl never reaches them. It reads no file contents and
changes nothing on the target. It is the same kind of standard assessment
capability as the ported ZAP recon rules already in `crates/active` and the
peer Caido "IIS Tilde" extension.

## Background: what the technique is

On NTFS, Windows keeps a legacy **8.3 "short name"** alias for every long file
and directory name (for example `backup_2019.aspx` also answers to something
like `BACKUP~1.ASP`). A long-documented IIS behaviour (first described
publicly by Soroush Dalili around 2010–2014) lets an unauthenticated client
tell, **from the HTTP response alone**, whether a short-name alias with a given
prefix exists under a directory, by putting a tilde (`~`) and a wildcard in the
request path. The server answers differently for a prefix that matches an
existing 8.3 name than for one that does not.

By extending the prefix one character at a time and watching which responses
say "a name with this prefix exists", a client recovers the 8.3 names (up to a
6-character base, a `~<digit>` discriminator, and up to a 3-character
extension) of files and directories that are present but unlinked — classically
old backups, config files, and admin pages. Those 8.3 names are leads: they
narrow a follow-up full-name search enormously.

It is **information disclosure / reconnaissance only**. It tells you a name
exists and its truncated form. It does not read the file, authenticate, or
alter anything server-side. Several open-source scanners implement it
(`IIS-ShortName-Scanner`, `shortscan`); it is a routine item on an IIS
assessment checklist.

Because detection depends on comparing many adaptive responses from the **live
target**, it cannot be a passive check — it must send calibrated requests. That
is why the extension needs the `http-send` capability.

## Goal

Ship a loadable extension `iis-shortname` that, against a target already in the
engagement scope:

1. **Calibrates** the target: works out whether short-name enumeration is
   possible here and what the "exists" vs "not found" response signatures are
   (they vary by IIS version, .NET handler and config), with a handful of
   requests.
2. **Enumerates** the 8.3 short names under one directory: the base names, the
   `~<digit>` discriminators, and the extensions, returning the recovered
   aliases and the requests that proved each one.

Keep it two crates, exactly like the other examples (pure logic crate +
`cdylib` component), so the enumeration logic is tested on the host and the
WebAssembly wrapper only does I/O.

## The two crates

```
extensions/examples/
  iis-shortname-core/     pure enumeration logic, unit-tested on the host (no I/O)
    Cargo.toml
    src/lib.rs
    src/tests.rs
  iis-shortname/          the component (uses the SDK + iis-shortname-core)
    Cargo.toml
    oxytalon-extension.toml
    src/lib.rs
```

Model the two `Cargo.toml`s on `session-cookie-core` / `session-cookie`
(verbatim but for the names): `publish = false`, `edition = "2024"`,
`rust-version = "1.97"`, `license = "MIT OR Apache-2.0"`. The component is
`crate-type = ["cdylib"]` and depends on `oxytalon-extension-sdk` (path) and
`iis-shortname-core` (path). The core crate depends on the SDK only for its
`json` helpers (as `session-cookie-core` does) — or on nothing, if you keep the
core's own API in plain Rust types and do the JSON at the component edge. **No
new third-party dependency** (AGENTS.md).

### `iis-shortname-core` — the pure logic (no I/O, host-tested)

This crate holds a stepper, the same shape as `crates/active`'s rules and
`crates/miner`'s `Search`: it decides which request to send next and
interprets each response, but never sends anything itself. The caller (the
component) owns the socket.

Suggested API:

```rust
/// How the caller addresses the target. The path a probe wants is appended
/// to `dir`.
pub struct Probe {
    /// The request-target path+query to request, e.g. "/app/a*~1*/\0.aspx".
    pub path: String,
    /// GET by default; some IIS setups only leak on OPTIONS — calibration
    /// decides, so the step says which.
    pub method: Method,
    /// Why this probe is sent (calibration baseline, a character guess, an
    /// extension guess, a ~N check). For the result/evidence.
    pub reason: Reason,
}

/// What the caller observed for a probe. The core never sees raw sockets.
pub struct Observed {
    pub status: u16,
    pub sub_status: Option<u16>, // IIS sub-status from the body/headers, when present
    pub content_length: Option<u64>,
    pub body_marker: Option<BodyMarker>, // e.g. a recognised IIS error page class
}

pub enum Step {
    Send(Probe),
    Done,
}

/// Phase 1: decide whether the target is enumerable and learn the signatures.
pub struct Calibrator { /* ... */ }
impl Calibrator {
    pub fn new(base_url: &str, dir: &str) -> Self;
    pub fn step(&mut self) -> Step;
    pub fn record(&mut self, observed: &Observed);
    /// None until finished; then enumerable? + the signatures to reuse.
    pub fn report(&self) -> Option<CalibrationReport>;
}

/// Phase 2: recover the 8.3 names under `dir`, using the calibration.
pub struct Enumerator { /* ... */ }
impl Enumerator {
    pub fn new(base_url: &str, dir: &str, cal: &CalibrationReport, opts: &Options) -> Self;
    pub fn step(&mut self) -> Step;
    pub fn record(&mut self, observed: &Observed);
    pub fn report(&self) -> Report; // recovered names + stats + whether it hit the cap
}

pub struct Options {
    pub charset: Charset,     // default: A–Z, 0–9 and the DOS-safe punctuation
    pub max_probes: usize,    // a hard ceiling the stepper respects
    // extensions to try, whether to enumerate ~2.., etc.
}

pub struct ShortName {
    pub base: String,         // up to 6 chars
    pub discriminator: u8,    // the N in ~N
    pub extension: String,    // up to 3 chars, may be empty
    pub is_dir: bool,
    pub evidence_probe: usize, // index into the probes sent, for the report
}
```

The algorithm the stepper implements is the standard public one:

1. **Calibration.** Send one request whose path uses a short-name pattern that
   *must* match something generic and one that *cannot* match, and compare the
   responses. If and only if they differ in a stable way (status, IIS
   sub-status, content length, or a recognised error-page class) is the target
   enumerable; record that difference as the "exists" vs "not-found" signature.
   Try GET first, then the alternate method, because some configurations only
   leak on one.
2. **Base name, character by character.** For each position (up to 6), try each
   character in the charset in a probe of the form "prefix + candidate +
   wildcard + `~1` + wildcard + a fixed invalid suffix". When a candidate gives
   the "exists" signature, fix it and move to the next position. A prefix that
   terminates before 6 characters is a complete base.
3. **Discriminator.** For a found base, probe `~1`, `~2`, … until one stops
   matching, to catch several files sharing a 6-char prefix.
4. **Extension.** Repeat the character search for the up-to-3-char extension;
   an empty extension (a directory) is a valid result.
5. **Report** the recovered `ShortName`s and, for each, the probe index that
   proved it (for the evidence/flow link).

Bound everything: respect `Options::max_probes`, cap the charset, cap the base
and extension lengths, and stop cleanly when the cap is reached (the report
says it was capped). The stepper must be deterministic given the same observed
responses — that is what makes the host test possible.

### `iis-shortname` — the component

A thin wrapper, like `csrf-poc/src/lib.rs`:

- `#![no_std]`, `runtime!()`, `wit_bindgen::generate!` exporting
  `command` and `ui` (copy the `inline:` world block from an example and change
  the package name).
- `impl …::command::Guest for Ext`: `run(name, params)` dispatches:
  - `"check"` → build a `Calibrator`, loop `step()`/`record()` driving the
    host's `http_send::send(url, raw)` for each `Probe`, return the
    `CalibrationReport` as JSON.
  - `"enumerate"` → `check` first (or take a calibration passed in), then drive
    an `Enumerator` the same way; return the recovered names as JSON.
  If `modern-stack`'s `probe-*` commands exist, their send loop is the model.
- The loop that turns a `Probe` into bytes: assemble a minimal HTTP/1.1 request
  (`"{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"`), call
  `http_send::send`, and map the `http-response` (status, head, body) into an
  `Observed` (parse the IIS sub-status out of the head/body if present).
- `impl …::ui::Guest`: a tool view with a URL field, a directory field, a
  charset/method/limit control, a **Check** button (runs `check`) and an
  **Enumerate** button (runs `enumerate`), showing the recovered names. Copy
  the shape from `csrf-poc`'s builder view. Optionally a message-tab view
  `when = "resp.head~\"server: microsoft-iis\""` that offers to enumerate the
  flow's directory.

### `oxytalon-extension.toml`

```toml
id = "iis-shortname"
name = "IIS short-name enumerator"
version = "0.1.0"
description = "Recover 8.3 short-name aliases of unlinked files and directories on IIS (the tilde disclosure), to find backups and hidden pages during an authorized assessment."
api = "0.1"
component = "iis-shortname.wasm"
categories = ["recon", "manual-tools"]
# It sends calibrated requests to the target, so it needs http-send. Every
# send goes through the engine's scope-checked connector; it keeps no state.
capabilities = ["http-send"]
provides = ["command", "ui"]

[[command]]
name = "check"
description = "Calibrate against the target and report whether short-name enumeration is possible, and the response signatures used."
risk = "send"
max_sends = 8
params = { type = "object", properties = { url = { type = "string" } }, required = ["url"] }

[[command]]
name = "enumerate"
description = "Recover the 8.3 short names under one directory of the target."
risk = "send"
max_sends = 1000
params = { type = "object", properties = { url = { type = "string" }, dir = { type = "string" }, charset = { type = "string" }, method = { type = "string" }, max_requests = { type = "integer" } }, required = ["url"] }

[[view]]
name = "workbench"
title = "IIS short names"
kind = "tool"
description = "Check an IIS target and enumerate its 8.3 short names."
```

## Scope and safety (these are not optional)

- **Every send is scope-checked by the engine.** The `http-send` import routes
  through the same connector as replay; an out-of-scope `url` is refused before
  any byte leaves, and each send is recorded as a flow of component
  `ext:iis-shortname`. The extension gets no network of its own. Do not try to
  work around a refusal; a refused send means the target is not in scope.
- **The `send` risk needs approval.** Under the `ask` agent policy each run is
  approved like any other sending action, and it is audited
  (`extension.command`). That is the intended control; keep the command risk
  `send`.
- **`max_sends` is capped at 1000 per run** (`crates/ext/src/manifest.rs`
  `MAX_SENDS`). A full enumeration of a deep tree can exceed that, so design
  `enumerate` to do **one directory level per run** and let the user (or a
  follow-up run) descend. Respect `Options::max_probes` / the `max_requests`
  param so a run stays well under the ceiling, and have the report say when it
  stopped at the cap.
- Keep the request rate sane; the host does not rate-limit a command's sends
  for you the way it does an active scan's probes.

## Build and wiring

- Add the two crates to the `extensions/` workspace members
  (`extensions/Cargo.toml`).
- Add a line to `extensions/scripts/build.sh`'s `EXAMPLES` map:
  `[oxytalon-ext-iis-shortname]=iis-shortname` (the component crate name →
  bundle name). The script copies `oxytalon-extension.toml` and the `.wasm`
  into `dist/iis-shortname/`.
- Add the bundle to the host loader test `crates/ext/tests/examples.rs`
  (main workspace): load `dist/iis-shortname`, assert its shape (imports
  `http-send`; exports `command`, `ui`) and that `check` returns a sensible
  result against a fake IIS responder. It skips when `dist/` is empty unless
  `OXYTALON_REQUIRE_EXAMPLES=1` (CI sets it, after building the bundles).
- Mention it in `extensions/README.md`'s example list and, if you like, in
  `docs/FEATURES.md`.

## Tests (required before the PR)

1. **`iis-shortname-core/src/tests.rs` — the heart of it, on the host.** Write a
   small in-memory fake IIS that, given a set of files/dirs, answers a `Probe`
   the way a vulnerable IIS would (the "exists" signature when the probe's
   prefix matches an 8.3 name it holds, "not found" otherwise), plus a
   **non-vulnerable twin** that answers uniformly. Then:
   - Calibration reports *enumerable* against the vulnerable fake and *not*
     against the twin.
   - Enumeration recovers the exact 8.3 names you planted (base, `~N`,
     extension, directory-vs-file), and nothing against the twin.
   - A file sharing a 6-char prefix with another is found via the `~2`
     discriminator.
   - The charset and `max_probes` bounds hold; a tiny cap stops cleanly and the
     report says it was capped.
   - Determinism: the same planted tree gives the same probe sequence.
   This mirrors `crates/active`'s `FakeProbe` vulnerable-app + safe-twin pattern
   and `session-cookie-core`'s host tests.
2. **`crates/ext/tests/examples.rs`** — the built component loads, has the right
   shape, and `check`/`enumerate` run through the real host against the fake
   responder (drive the host's `Services`/sender the way the other example
   tests do).

## Commands

```
# in the extensions/ workspace
cargo test -p iis-shortname-core
bash scripts/build.sh                 # builds dist/iis-shortname
# in the main workspace
OXYTALON_REQUIRE_EXAMPLES=1 cargo test -p oxytalon-ext --test examples
cargo fmt --all                       # run LAST
cargo clippy --all-targets -- -D warnings
```

CI runs fmt, clippy and tests on Linux, macOS and Windows (`.github/workflows/
extensions.yml` builds the bundles and runs the loader test). Linux green is
enough to call it ready.

## Out of scope

- Following recovered 8.3 names into a full-name brute force — that is a second,
  separate step (feed the recovered prefixes to Discovery or the Fuzzer). This
  extension stops at the 8.3 names.
- Reading file contents, auth, or anything that changes server state.
- A new third-party dependency.
- Descending the whole tree in one run (the `max_sends` cap makes one directory
  per run the right unit).

## Alternative shape (note, not the ask)

If a full-tree, many-hundred-request enumeration under the scanner's own
request budget and rate limiter is wanted later, the same `iis-shortname-core`
logic could instead back an **active rule** (the `probe` capability,
`[[rule]]` + `active-rule` export): probes then run under the active scan's
budget/rate/kill-switch rather than a command's 1000-send ceiling, and findings
land in the Findings store. The pure core crate is reusable as-is; only the
component wrapper changes. The command shape above is the simpler first cut and
matches the existing examples, so build that first.
