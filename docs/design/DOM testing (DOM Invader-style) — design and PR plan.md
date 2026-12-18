# DOM testing (DOM Invader-style) — design and PR plan

Dec 18, 2026 · @Jurgen Kobierczynski

## Goal

OxyTalon gets a DOM testing module that finds DOM XSS, client-side open redirects, prototype pollution and postMessage bugs **by running the page**, and confirms each one by making it execute harmlessly in a headless browser it controls. This is what Burp’s DOM Invader does. Static analysis cannot do it, because it cannot see where a value really ends up at run time.

DOM Invader does four things, and the module covers all four:

1. **Sources to sinks.** It puts a unique canary into every place a page reads input from (query, fragment, path, `window.name`, `document.referrer`, web storage, cookies, postMessage). It hooks the dangerous sinks (`innerHTML`, `document.write`, `eval`, `location`, `src`/`href`, jQuery and others) and reports each sink the canary reaches, with the stack trace and the surrounding text.
2. **Exploitability.** It checks which characters survive on the way to the sink (\`< > " ' \`\`), then sends a payload that suits the sink's context and sees whether it runs.
3. **postMessage.** It logs every message the page sends and receives, checks whether handlers verify the origin, and replays messages with a canary or payload from a forged origin.
4. **Prototype pollution.** It tries `__proto__` and `constructor.prototype` sources in the URL and JSON, sees whether `Object.prototype` gets polluted, then scans for gadgets: properties the code reads from the prototype that reach a sink.

## What OxyTalon already has

Most of the hard parts are already built, so the module is mostly an instrumentation script plus a job.

| Piece | Where | What DOM testing reuses |
| --- | --- | --- |
| Headless Chromium over the DevTools Protocol | `crates/cdp` | Launching, pages, `Runtime.evaluate`, events. Adds `Page.addScriptToEvaluateOnNewDocument` and `Runtime.addBinding` calls. |
| Private scoped proxy listener per job | `crates/core/src/browser_crawl.rs` | The same listener, `Gate` (budget, rate) and sink, so every request is scope-checked and recorded as a flow. |
| Browser crawler states and paths | `crates/crawl/src/spa` | Pages to test: a crawl’s states can be replayed and then tested. |
| JS Miner sink and source detection | `crates/jsminer/src/weakness.rs` | Static hints (`jsminer/dom-xss`, `postmessage-origin`) pick pages worth testing first. A dynamic result confirms or refutes them. |
| Verification engine | `crates/verify`, `scan_verify.rs` | A payload that really runs gives a **confirmed** tier with a stored proof. Retest re-runs it. |
| Session profiles | `crates/session` | Logged-in testing, through the proxy listener as the crawler does. |

## Design

The module is one instrumentation script, injected before any page script, plus a native callback the page uses to hand observations back to the driver. Nothing leaves the browser: the script seeds tracers, watches sinks, and reports over a DevTools binding to the headless browser OxyTalon controls.

### The instrumentation script

Injected with `Page.addScriptToEvaluateOnNewDocument`, so it runs first on every document and frame. It registers a native binding (say `oxReport`) with `Runtime.addBinding`, which the page calls to report a hit; the driver receives it as a DevTools event, never as network traffic. The script installs the source tracers and the sink wrappers below, then calls through to the real APIs, so the page behaves exactly as it would unhooked.

### What it seeds — sources

A source is any place the page reads input an attacker can influence. The script writes a unique tracer, written here as `«canary»`, into each one. A tracer is an opaque random string the application never produces; it carries no markup and no code, so planting it changes nothing a user sees and sets off no bug. It is only a label. Each source gets its own tracer, so a later sink hit names the source it came from.

Source categories:

- **URL-derived** — the fragment (`#…`), the query string, path segments.
- **Browser-provided** — `document.referrer`, `window.name`.
- **Stored** — `localStorage`, `sessionStorage`, cookies.
- **Messaged** — the `data` of a `postMessage`.

### What it watches — sinks

A sink is an API that turns a string into markup, code or navigation. The script wraps each one so that, when a tracer `«canary»` appears in an argument, it records the sink, the source whose tracer arrived, the position of the tracer in the argument, and the call stack — then calls the real API. The wrappers only observe; they change no behaviour.

Sink categories:

- **Markup** — `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`.
- **Code** — `eval`, the `Function` constructor, the string forms of `setTimeout`/`setInterval`.
- **Navigation** — `location` and `location.href`/`assign`/`replace`, an anchor’s `href`, a script or iframe `src`.
- **Library** — jQuery `$()`/`.html()` and the equivalents of whatever framework the page uses.

Each record is a source-to-sink observation: a tracer planted in one source arrived at one sink, at this offset, down this stack. That map is the finding’s backbone; it is not yet a demonstration.

### Confirming a hit

A reached sink is not always exploitable: the page may escape the value, or the sink may be harmless in its context. To tell them apart the module asks two questions, both in the controlled browser.

First, **which characters survive**. The script plants, as the tracer’s value, a short run of the delimiter characters that matter for that sink’s context (for a markup sink the angle brackets and quotes; for a navigation sink the scheme delimiters), and reads back which of them arrive at the sink intact. Characters that are escaped or stripped cannot be used; the ones that survive define what the context allows.

Second, **does a context-appropriate marker run**. Given the surviving characters, the module plants a confirmation marker — written here as `«proof-marker»` — built for that sink and context. The marker’s only effect is to call the driver’s binding; it shows nothing and changes nothing. If the binding fires, the value reached a place where attacker-controlled input executes, and the finding is confirmed. The proof is the binding firing, observed by the driver, not any visible effect. The confirmation markers are templates in a table the operator can extend; the shipped defaults do nothing but call the binding.

### Prototype pollution

The script seeds the property names `__proto__` and `constructor.prototype` through URL and JSON sources, then checks whether `Object.prototype` has gained a marker property — the signal that the page merged attacker input into a shared prototype. When it has, the module scans for gadgets: properties the page later reads off the prototype that flow into one of the sinks above, which is what turns pollution into execution.

### postMessage

The script records every message the page sends and receives, and whether each `message` handler reads `event.origin` before acting. It then replays, through the driver, a message carrying a tracer `«canary»` (and, where a handler trusts any origin, a `«proof-marker»`) from an origin the handler should reject, to see whether the handler acts on it and whether the tracer flows on to a sink.

## Engine job, findings, verification, safety

The module is a built-in module `dom` that requires `crawl.browser`, off by default (it runs pages). Its work is a job of kind `dom_scan`, driven from `crates/core/src/dom.rs`, and it reuses the browser crawler’s machinery rather than opening any new path to a target.

### The job

`DomScanSpec` names its targets — URLs, or the states of a finished browser crawl (each state’s action path is replayed, then the instrumented page is tested) — plus the usual bounds: `max_requests`, `rate`, per-page action and quiet timeouts, a session profile, and which source and sink categories to cover. `preview_dom_scan` names the browser found and the pages it would test; `start_dom_scan` creates the job (audit `dom_scan.start`).

Like `browser_crawl`, each job starts **its own private loopback proxy listener** on `127.0.0.1:0` over the engine’s connector, with the same `Gate` (budget and rate) and sink, so every request the instrumented page makes is scope-checked on the resolved address and recorded as a flow (component `dom`). A headless browser from `crates/cdp` runs each page through that listener, trusting only the project’s leaf key. The driver installs the instrumentation script, navigates, waits for the page to settle, then collects the source-to-sink records and runs the confirmation step for each reached sink.

### Findings

Findings have source `dom`, raised through the verification engine so each carries a tier:

- `dom/xss` — a source reaches a markup or code sink.
- `dom/open-redirect` — a source reaches a navigation sink.
- `dom/prototype-pollution` — `Object.prototype` is polluted from a source; a gadget to a sink raises its severity.
- `dom/postmessage-origin` — a handler acts without checking the origin; a tracer that flows on to a sink raises its severity.

The finding’s path is the page URL, its parameter the source, its payload the confirmation marker that ran, and its evidence the source, sink, argument offset and stack from the record.

### Verification

The module fits the existing tiers without inventing a new oracle. A source-to-sink reach that was **not** confirmed to execute is `likely` or `tentative`: the map is real but the context may be safe. A hit whose `«proof-marker»` fired — the driver’s binding was called — is `confirmed`, with a stored proof that records the navigation, the source, the surviving characters and the marker. Retest replays that navigation in a fresh headless browser and confirms the binding fires again; if it no longer does, the finding is recorded as not reproduced (the tier is kept, as retest does elsewhere).

### Safety

Everything happens in the headless browser OxyTalon controls, never in a user’s browser and never against a third party:

- The tracer carries no markup and no code, so seeding sources sets off nothing.
- The confirmation marker’s only effect is to call the driver’s binding; it displays nothing, stores nothing, and sends nothing. The proof is the binding firing, observed in-process.
- Every request the page makes goes through the job’s scope-checked listener and counts against the budget; an out-of-scope load is refused and never reaches the target.
- The driver never follows a navigation to an attacker origin and runs no state-changing action; the postMessage replay is delivered in-browser by the driver, not sent over the network.
- The confirmation markers are a table of templates the operator supplies and extends; the shipped defaults do nothing but call the binding, so the module carries no weaponised strings.

## Clients

The one capability, exposed by every client as the project rules require.

- **API** — `StartDomScan` (with `dry_run` for a preview) returning a `Job`, the targets a oneof of URLs or a crawl’s states like the other scan jobs; `GetDomSettings`/`SetDomSettings` for the confirmation-marker table and the default category set. Status, results and cancel are the shared job RPCs, findings the shared `ListFindings` with `source = dom`.
- **CLI** — `oxytalon dom scan URL... [--from-crawl JOB] [--sources LIST] [--sinks LIST] [--rate --max-requests --timeout-ms --session-profile --dry-run --no-wait]`, `dom markers list|add|rm` for the confirmation table, and the findings and job commands as they stand.
- **MCP** — `dom_scan_start` (a Send-class job tool, `dry_run`); the confirmation table is read-only to agents (`dom_settings`), since changing it is a person’s decision. Results and cancel are the shared job tools.
- **Desktop** — a `dom` view (its own module tab) showing the source-to-sink map per page, the confirmation result and tier per hit, the postMessage log, and a **DOM scan…** action on History flows and Site-map nodes; the started job appears in the Fuzzer’s job list and findings in Findings with the stored proof.

## Decisions (settled 2026-12-19)

1. **A module of its own.** `dom` requires `crawl.browser`, so it shares the crawler’s listener and browser but has its own switch, view and findings; a URL can be tested without a full crawl.
2. **Confirmation markers — the middle path.** Ship a small set of common, widely-applicable break-outs as safe defaults (plain HTML context, direct-eval sinks, `javascript:` navigation) and leave the exotic ones (SVG, mutation-XSS, framework idioms) to an operator table the tester extends per engagement. Best out-of-box recall for the ordinary cases, and no exotic payload arsenal in the source tree. Detection is unaffected either way — the source-to-sink map and the characters-survive probe do not depend on the marker set; a context whose break-out is not in the table is still found and listed, just not auto-confirmed until a marker is added.
3. **Off by default.** `DEFAULT_OFF`, enabled with its requirement `crawl.browser`, like the active scanner and the browser crawler — it runs pages.
4. **First-cut order.** DOM XSS (markup and code sinks) and client-side open redirect first, then prototype pollution, then postMessage — a PR each, so every one lands a working slice.
5. **Probe budget.** The characters-survive and confirmation loads fold into `max_requests` and a per-page cap, as the other jobs do, so a scan never runs away.

## PR plan

Six PRs, each landing a working slice, the same shape as the Backslash and crawler work.

| PR | Scope | Lands |
| --- | --- | --- |
| D1 | The instrumentation script and a pure harness | `crates/dom` (or `crates/crawl/src/dom`): the source tracers, sink wrappers and the record format, with unit tests driving a simulated DOM — no engine wiring. |
| D2 | DOM XSS, end to end | The `dom` module and `dom_scan` job over the crawler’s listener and `crates/cdp` browser; `dom/xss` findings with the characters-survive probe and the confirmation marker; the verification tier and proof. A benchmark case in `scanner_quality.rs`. |
| D3 | Client-side open redirect | Navigation sinks and `dom/open-redirect`; benchmark case. |
| D4 | API, CLI, MCP, desktop | `StartDomScan`, the CLI `dom` commands, the MCP job tool, and the desktop `dom` view and context actions. |
| D5 | Prototype pollution | Seeding `__proto__`/`constructor.prototype`, the pollution check and the gadget-to-sink scan; `dom/prototype-pollution`; benchmark case. |
| D6 | postMessage | The message log, the origin-check analysis and the forged-origin replay; `dom/postmessage-origin`; benchmark case. |

Each PR runs `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and the tests, blesses `docs/CHECKS.md` and `docs/SCANNER_QUALITY.md` where it adds a rule or a case, and goes up for your review and merge on `claude/project-thread-23uoh3`.
