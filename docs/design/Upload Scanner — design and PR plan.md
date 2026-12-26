# Upload Scanner — design and PR plan

Dec 25, 2026 · @Jurgen Kobierczynski · for Jurgen

## Goal

The Burp **Upload Scanner** BApp. Point OxyTalon at a file-upload endpoint and systematically test whether its filters can be bypassed to plant active or executable content, and confirm server-side execution out of band. Today OxyTalon has one lightweight active rule (`active/file-upload`, ZAP 40041) that uploads harmless html/svg/txt markers and reports if they are *served back* as active content (stored XSS). That is useful but it does not try to bypass extension or content-type filters, does not detect server-side code execution, and has no filename path-traversal. The Upload Scanner is the thorough, configurable, OAST-driven tool a tester points at one endpoint to see which trick gets through.

## What already exists (so this targets the gap, not a rebuild)

- `crates/active/src/rules/session/file_upload.rs` — a Page-scope active rule. Swaps the multipart file part with 4 markers (html, svg, txt, `jpg.html`), locates where the file is served (response links/`Location`, the base dir, 6 common folders), flags **active content served back** (High, stored XSS) + **files left** (Info). Intrusive, off unless opted in.
- Multipart machinery to reuse: `multipart_parts()`, `replace_file_part()`, and the rule’s `candidates()`/`resolve()`/`renders_active()`/`find_served()` locate logic.
- OAST to reuse: `RuleOast` wraps the engine’s `Arc<dyn oxytalon_oast::Oast>` backend with `register_as`/`poll` plus a late-callback watch list; the self-hosted DNS+HTTP listener catches callbacks.
- **The gap** — the Upload Scanner’s reason to exist: (1) a filter-bypass matrix (extensions, content-type, double extension, trailing chars, null byte, case, magic-byte/polyglot); (2) server-side **execution** confirmed out of band, not merely “served back”; (3) filename **path traversal**; (4) upload-borne **XXE/SSRF** (SVG/XML, optional office docs; upload-from-URL fields); (5) a results view of which variant got through.

## Design

A new built-in module `upload` (“Upload Scanner”) with an `upload_scan` job, in the shape of `smuggle` and `dom`. **Off by default** — intrusive, it leaves files on the server.

**Targets**, like active/smuggle: flows / subtree / raw. The job auto-detects the multipart file part(s). For each enabled **technique** it builds variant uploads and, per variant: upload → locate (shared helper) → retrieve → judge.

**Techniques** (a table; the catalogue grows by adding a row):

- **served-active** — the existing marker set, so the module is a strict superset of the rule (confirms stored XSS when the file renders as html/svg).
- **extension-bypass** — a *harmless* script that only fetches the OAST URL, uploaded under many name forms: `shell.php`, `.phtml/.php5/.pht`, double `shell.php.jpg` / `shell.jpg.php`, trailing `.php.` / `.php%20` / `.php::$DATA`, null `shell.php%00.jpg`, case `shell.PhP`; and JSP/ASP/ASPX equivalents. **Execution is confirmed only by an OAST callback keyed to that variant** — never guessed from the response.
- **content-type-bypass** — same name, spoofed `Content-Type` or magic-byte prefix (`GIF89a;`) to slip past a sniffing filter.
- **filename-traversal** — `../` and encoded forms in the filename; the file is then located at the traversed path to show it escaped the upload directory.
- **xxe-upload / svg-oast** — SVG/XML (and, if approved, DOCX/XLSX) carrying an external entity or `<image href>` pointing at the OAST URL; a callback confirms server-side XML/SVG processing (XXE/SSRF).
- **ssrf-url** — when the form carries a URL field, point it at the OAST URL.

**Confirmation & tiers.** Served-active is High (stored XSS), as today. An **OAST-confirmed** execution/XXE/SSRF is High and `confirmed` tier — the callback, correlated by probe id with a late-callback sweep, is the proof. A traversal landing is Medium/High. A variant merely accepted, with no callback and no active serving, is at most a Low “upload accepted, filter weak” note. This keeps the hard rule: a bypass that got a file in is **not** proven execution.

**Reuse, no parallel machinery.**

- Sending through the job’s own `RuleOast` over the engine OAST backend, with the same scope / request-budget / rate / per-host cap / kill-switch / cancel send path the active and smuggle jobs use.
- `replace_file_part` (extended to allow a raw filename, including traversal) and `multipart_parts`.
- The locate logic lifted out of the rule into a shared helper both the rule and the module call.
- Findings, verification tiers, reports, the Dashboard job and Findings-per-job, all unchanged.

**Findings source** `upload` (a new `SOURCE_UPLOAD`, a free column, no migration — like smuggle/dom/auth). Check ids `upload/served-active`, `upload/code-execution`, `upload/filter-bypass`, `upload/filename-traversal`, `upload/xxe`, `upload/ssrf`.

**OAST needed for execution/XXE/SSRF.** With no OAST configured those techniques are skipped with a note (as the active rules that need OAST already do); served-active, “accepted” and traversal-landing still work offline.

## Noise control & benchmark

- Baseline the upload once; a variant counts as accepted only on 2xx/3xx.
- Execution/XXE/SSRF is confirmed **only** by an OAST callback carrying the variant’s unique id — no response-guessing; served-active requires the file to actually come back rendered.
- A case in `crates/core/tests/scanner_quality.rs`: a lab upload endpoint that (a) serves html back, (b) executes a `.phtml`, (c) a strict twin that rejects everything — with `docs/SCANNER_QUALITY.md` as the gate, like every rule.

## Decisions for Jurgen

1. **Module vs. enriching the existing rule.** I propose a dedicated `upload` module + `upload_scan` job (own toggle, own results, configurable techniques, OAST-confirmed RCE), keeping `active/file-upload` for ordinary active scans (the two share the locate helper). The alternative is to fold everything into the one active rule — lighter, no new surface, but no configurability and no results view. **I recommend the module.** OK?
2. **Execution payloads.** To confirm server-side execution I upload a *harmless* one-liner per language (PHP/JSP/ASP/ASPX/Python/Perl) whose only act is to fetch the OAST URL — it proves code ran and carries no shell or exploit. Agree that is within scope (find & demonstrate, no exploitation tooling)?
3. **Default off, intrusive, opt-in** — like the active scanner’s intrusive rules and the smuggle module: `DEFAULT_OFF`, every scan through the agent-approval path. Good?
4. **Office-document XXE (DOCX/XLSX).** Needs a tiny stored-only zip container — `flate2` is already approved, so no new dependency. Include it in v1, or leave it to a later PR?
5. **First-PR scope.** U1 = the pure technique/variant logic + the shared locate helper, unit-tested, no engine wiring; then the job, then the clients, then desktop — the smuggle/dom shape. OK?

## PR plan

| PR | What | Where |
| --- | --- | --- |
| **U1** | Pure crate `oxytalon-upload`: the technique table, variant builders (name / content-type / body / traversal), the execution payloads, the locate logic (shared with the existing rule), the judging stepper. Unit tests against a fake upload server + strict twin. No engine wiring. | new `crates/upload` |
| **U2** | The `upload_scan` job: module `upload` (DEFAULT\_OFF, `SOURCE_UPLOAD`), target resolution, `RuleOast` reuse, send/budget/rate/scope, findings + verification tiers, late-callback sweep, the benchmark case. Agent `Action::UploadScanStart` (Send). | `crates/core` |
| **U3** | API `StartUploadScan` + `ListUploadTechniques`; CLI `oxytalon upload scan\|status\|results\|cancel\|techniques`; MCP `upload_scan_start` + `upload_techniques_list`. | api / cli / mcp |
| **U4** | Desktop: an `upload` view, “Upload scan…” context action on History flows and Site map nodes, a dialog (techniques, OAST note), the job in the Dashboard, findings in Findings. | `crates/desktop` |

No new dependencies for U1–U4 (decision 4 would still only use the already-approved `flate2`). Branches + PRs, you merge. If the decisions look right, I’ll start U1.
