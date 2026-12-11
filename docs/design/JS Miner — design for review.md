# JS Miner — design for review

Dec 11, 2026 · @Jurgen Kobierczynski

## Summary

JS Miner becomes a built-in module `jsminer` with a pure crate `oxytalon-jsminer`: it reads every in-scope JavaScript asset the proxy captures and keeps the endpoints, parameter names, hosts, secrets, source maps and client-side weaknesses it finds. It needs no new dependency.

- **Passive by default.** Analysis runs in the passive worker on traffic already captured, so it sends nothing. Each distinct script (by body hash) is analysed once, however many flows carry it.
- **One sending part.** Fetching source maps that a script points to but the browser never loaded is an explicit job, scope-checked and under agent approval, like the `oauth_redirect` job.
- **Feeds the other tools.** Learned parameter names go to Param Miner, endpoints can seed Discovery, Replay and the active scanner.
- **Every interface.** API, CLI, MCP and a desktop view, as for Param Miner, the Highlighter and the Auth workbench.

Not in scope: vulnerable library versions (the Retire.js port in the passive scanner already does that) and running JavaScript (no engine, no headless browser).

## What OxyTalon already does with JavaScript

Four places touch JavaScript today, each with a regex over the raw text; JS Miner replaces none of them in the first PRs and reuses two.

| Where | What it does | JS Miner's relation |
| --- | --- | --- |
| `crates/discover/src/routes.rs` | Pulls route-like paths out of JS, HTML and JSON answers to probe next | Discovery can also take JS Miner's endpoints as seeds |
| `crates/miner/src/harvest.rs` | Learns query names and JSON-like keys from JS bodies (`JSON_KEY` regex) | JS Miner adds names from `fetch`/`axios` bodies, `URLSearchParams`, `FormData` |
| `crates/scan/src/redact.rs`, `checks/secrets.rs` | Secret patterns (AWS, Stripe, GitHub, Slack, private keys, JWT) and redaction | Reused as is; JS Miner adds JS-specific kinds |
| Highlighter defaults `source-map`, `js-path` | Colour rows and list values | Unchanged; JS Miner understands the map instead of just matching it |
| ZAP Retire.js port | Known-vulnerable library versions | Not duplicated |

The passive worker cuts bodies at 1 MiB, which truncates most modern bundles, so JS Miner reads its own larger cut (see open question 4).

## Architecture

A pure crate does the analysis, the engine feeds it from the passive worker and stores results in two new tables; the pipeline runs in a straight line.

1. **Capture.** `scan_flow` sees an in-scope flow with origin `proxy` while `jsminer` is on. It qualifies when the response is JavaScript (`javascript`/`ecmascript` content type, or `.js`/`.mjs`/`.cjs` with a text type), HTML with inline `<script>` blocks, or a source map (`.map`, or JSON with `"mappings"` and `"sources"`).
2. **Dedup.** The decoded body's SHA-256 is looked up in `js_assets`. A known hash only gains the flow as another place it was seen; nothing is re-analysed.
3. **Analyse.** `oxytalon_jsminer::analyze(&Asset) -> Report` (no I/O): a small in-crate lexer splits the script into string literals, template literals, comments, regex literals and identifiers with byte offsets, so extractors look at real strings and call sites instead of raw text. Bounded: cut at the asset limit, at most 20 000 items, a time-free step budget.
4. **Source maps.** A map found in traffic, inline (`data:` URI) or fetched by the job is parsed with `serde_json`; each `sourcesContent` file is analysed as its own asset (kind `source`, linked to the map), which brings back comments and readable names.
5. **Store.** Items go to `js_items`; findings to the findings table with source `jsminer`. Learned parameter names also go to `miner_words` while `discover` is on.

**Storage, migration 28** (not audited, derived from flows like extracts):

- `js_assets`: hash, kind (script, inline, map, source), first URL, host, size, analysed size, first flow, flows seen, map URL and map state (none, referenced, captured, fetched, missing), parent map.
- `js_items`: asset hash, kind, value, line and column, a short context snippet, extra JSON (method, confidence, sink name); unique per asset, kind and value; at most 500 000 rows.

**Module.** Builtin `jsminer` ("JS Miner"), view `js-miner` (order about 180), context actions `jsminer.analyze_flow` (flows) and `jsminer.node` (site node). Its entry points call `require_module("jsminer")`. Rescans (`scan passive --rescan --restart`) analyse older flows after it is switched on.

## What it extracts and checks

Seven item kinds are kept for every asset; only five kinds of result also raise a finding, because sinks alone are too noisy to report.

| Kind | What is found | Finding (source `jsminer`) |
| --- | --- | --- |
| `endpoint` | Absolute URLs, relative and root paths, API routes from `fetch`, `axios`, `XMLHttpRequest.open`, `$.ajax`, `navigator.sendBeacon`, `new WebSocket`/`EventSource`, router tables; templates normalised (`/api/users/${id}` becomes `/api/users/{id}`), with the HTTP method when the call names one | none |
| `param` | Query names in URLs, keys of objects passed as request bodies or `params`, `URLSearchParams`/`FormData` `append`/`set`, GraphQL variables | none |
| `host` | Hostnames and subdomains, internal names and private IPs, cloud storage buckets | Info for private hosts and buckets |
| `graphql` | Operation names, queries and mutations in `gql` tags or strings | none |
| `secret` | The `oxytalon-scan` patterns plus JS-specific kinds: Firebase config, Google/Maps keys, Algolia admin keys, Sentry DSN, Mapbox, Twilio, SendGrid, hard-coded `Authorization`/bearer values, `apiKey`/`secret`/`password` assignments with high entropy | `jsminer/secret/<kind>`, Medium or High, evidence redacted |
| `sourcemap` | `//# sourceMappingURL`, `SourceMap`/`X-SourceMap` headers, inline maps; the original file list | `jsminer/source-map-exposed` (Low) when a map is reachable; Medium when its `sourcesContent` holds source |
| `weakness` | DOM XSS sinks (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval`, `Function`, string `setTimeout`, `location` assignment, jQuery `html()`/`append`, `dangerouslySetInnerHTML`, `v-html`), sources (`location.hash/search`, `document.referrer`, `window.name`, `postMessage` data), `message` handlers without an origin check, `postMessage(..., "*")`, tokens kept in `localStorage`, `__proto__`/`constructor.prototype` merges, debug flags and dev URLs | `jsminer/dom-xss` (Medium, tentative) only when a source reaches a sink in the same expression or assignment; `jsminer/postmessage-origin` (Medium); `jsminer/token-storage` (Low) |

All checks are heuristics over the token stream, not data-flow analysis; confidence is `tentative` unless the pattern is unambiguous. Each item keeps line, column and a short snippet so the desktop can show it in context.

## Surfaces

One set of RPCs serves every client; only the source-map fetch sends, so it is the only agent action that needs approval.

| Capability | API | CLI | MCP | Desktop |
| --- | --- | --- | --- | --- |
| List analysed assets | `ListJsAssets` | `js assets` | `js_assets_list` | Assets table |
| One asset with its items | `GetJsAsset` | `js show HASH` | `js_asset_get` | Asset detail, code with items marked |
| Items across assets (filter kind, host, asset, text) | `ListJsItems` | `js items [--kind] [--out FILE]` | `js_items_list` | Items board, a tab per kind |
| Analyse a flow, a file or pasted code without storing | `AnalyzeJs` | `js analyze FILE\|-\|--flow ID` | `js_analyze` | "Analyse JS" on History flows |
| Fetch referenced source maps (job `js_map_fetch`) | `StartJsMapFetch` (`dry_run`) | `js maps fetch [--host] [--dry-run]` | `js_maps_fetch` (approval) | "Fetch source maps" button |
| Re-analyse stored flows | `RescanPassive` (existing) | `js apply` |  | "Apply to history" |

**The fetch job.** For assets whose map is referenced but not captured, it GETs the map URL, and optionally the `<script>.map` guess, through the scope-checked connector with the usual rate, budget, cancel and kill-switch guards. Every probe is a flow (component `jsminer`); a map that comes back is analysed like a captured one. Agents: `Action::JsMapFetch` (class Send, module `jsminer`, cost = maps to fetch), audit `jsmap.fetch.start`.

**Desktop view `js-miner`.** Assets on the left (host, URL, size, items, map state), items on the right by kind, with copy, "Send to Replay" (a GET built from the endpoint), "Open in Discovery" and "Active scan" for endpoints. A source-map asset shows its file tree and opens each original file read-only with its items marked.

## Dependencies and licences

No new crate is needed. The crate uses `regex`, `serde`, `serde_json`, `sha2` and `base64` (all in the workspace) plus `oxytalon-scan` for the secret patterns and redaction. The lexer and the base64-VLQ decoder for source-map positions are written in-crate.

**A full JavaScript parser is the one dependency worth a decision.** `oxc_parser` (MIT) would give a real AST and better source-to-sink matching, but brings about 15 crates and a large compile. I recommend the in-crate lexer now and revisiting `oxc` only if the heuristics prove too noisy (open question 6).

**Prior art.** Nothing is copied; ideas only, and any pattern taken from an MIT project keeps its notice and goes in `NOTICE`:

| Project | Licence | Use |
| --- | --- | --- |
| BishopFox jsluice | MIT (to confirm in the PR) | Ideas for URL and secret extraction from string literals |
| LinkFinder | MIT (to confirm in the PR) | Endpoint shapes for test cases |
| gitleaks rule set | MIT (to confirm in the PR) | Secret patterns, ported with notice where used |
| Burp "JS Miner" extension, SecretFinder | Not confirmed permissive | Not looked at in code; names of features only |

## PR plan

Five PRs into `main`, each reviewed and merged by you, no auto-merge; each builds on the one before.

1. **J1, the crate.** `crates/jsminer`, pure: lexer, the seven extractors, the new secret kinds, source-map parsing (JSON, inline `data:` maps, VLQ positions), bounds. Tests on hand-written fixtures: a minified bundle, a webpack chunk with a map, React/Vue/Angular router tables, lookalikes that must stay quiet (escaped output, a `innerHTML` fed a constant, an `origin`-checked handler).
2. **J2, engine and storage.** Module `jsminer` registered, migration 28 (`js_assets`, `js_items`), the `scan_flow` hook with hash dedup and inline scripts, findings with source `jsminer`, names into `miner_words`, rescan support. Core tests over a lab origin serving a bundle, its map and an out-of-scope script that must not be read.
3. **J3, reads: API, CLI, MCP.** `ListJsAssets`, `GetJsAsset`, `ListJsItems`, `AnalyzeJs`; `oxytalon js`; the four read-only MCP tools; `findings list --source jsminer`.
4. **J4, the source-map fetch job.** `js_map_fetch` job, `Action::JsMapFetch` under approval, `StartJsMapFetch`, CLI and MCP; tests for scope refusal, nothing sent before approval, budget, a fetched map analysed.
5. **J5, desktop.** The `js-miner` view, the source-map file browser, "Analyse JS" on History and the site map, send-to Replay, Discovery and active scan.

AGENTS.md and project memory are updated in every PR, as with the Auth workbench.

## Open questions

Six decisions are yours; each has my recommendation, and J1 can start on the recommended answers.

1. **Module default.** On by default, like the Highlighter, since the module itself only reads captured traffic? *Recommend: on.*
2. **Source maps that were not loaded.** Fetch them only when someone starts the job, or also add a person-only setting `jsminer.auto_maps` (off by default) that fetches them in the background like `miner.auto`? *Recommend: job only now, the setting later if you want it.*
3. **Secret values.** Keep values in full in `js_items` and over MCP (as you chose for the Highlighter), redacted only in findings and reports? *Recommend: yes, same as the Highlighter.*
4. **Size limit.** Analyse up to 8 MiB of a decoded script (the passive scanner's limit is 1 MiB) and record a note for anything bigger? *Recommend: 8 MiB.*
5. **Feeding other tools automatically.** Put JS-learned parameter names into Param Miner's word list, and let Discovery take JS endpoints as seeds with an option (`--from-js`)? *Recommend: names automatically, endpoints by option.*
6. **Parser.** In-crate lexer now, with `oxc_parser` as a later decision only if noise is a problem? *Recommend: in-crate, no new dependency.*
