# Roadmap

Last revised 2026-12-05, after an outside comparison with GulpSuite, Brainproxy, Burp Suite and Caido.

## Position

OxyTalon is **a policy-governed web security testing platform**. One daemon owns the state. GUI, CLI and MCP clients, human or AI, work against the same scope, budgets, approvals and audit trail. We are not cloning Burp feature by feature. A capability ships only when it goes through the same enforcement plane: scope-checked connector, agent policy and audit.

## Where we stand (checked against the code, not the README)

The outside review was based on documentation, and parts of it were out of date:

| Review said | Actually |
|---|---|
| Active scanner: 4 built-in checks | **61 rules** (SQLi incl. 6 time-based DBMS variants, NoSQL, LDAP, XPath, SSTI, cmd injection, XXE, SSRF, stored XSS, JWT, GraphQL, CORS, host header, …). The README was stale; fixed together with this roadmap. |
| Intruder: limited | All four Burp attack modes (sniper, battering ram, pitchfork, cluster bomb), plus race mode. |
| OAST: initial SSRF only | interactsh + self-hosted HTTP listener, SSRF and out-of-band XXE rules, late-callback sweep. |
| Access control: foundation | Comparison across session profiles shipped (#49). |

The real gaps the review named are confirmed:

- **WebSockets are relayed but not captured**: there is no history, inspection, editing or replay (`proxy/src/server.rs`: "relay without capture").
- ~~**No crawler.**~~ *Done: C1 static crawler (`oxytalon crawl`), see phase 4.*
- **No Postman or GraphQL import.** OpenAPI 3, Swagger 2 and HAR import is done.
- **No DNS OAST listener** (there is a TODO in `oast/src/listener.rs`).
- **No extension system.** WASM is designed (`docs/design.md`) but not built.
- **No scan-to-scan comparison or retest.**

## Order and why

The review ordered the work as WebSockets → crawler → API → scanner → access matrix → DNS OAST → plugins. We keep WebSockets first and change the rest:

1. **The access-control matrix moves up to #2.** The foundation is a week old, the extension is cheap, it is our clearest differentiator (identities × policy), and it covers the largest Web Security Academy topic.
2. **API import comes before the crawler.** It is cheaper and deterministic. It builds the "seed flows" pipeline (operations become unsent requests that feed active and access scans) that the crawler reuses later.
3. **Request smuggling gets its own slot** in scanner depth. It is a large Academy topic and a real-world class that our raw-bytes replay can already express.
4. **The DNS OAST listener moves to the back.** It needs a domain delegated to the VPS, and Academy labs only allow Burp Collaborator anyway.

## Phases

Each item is one or two pull requests, done in-thread. Each comes with an end-to-end test against a local origin and docs.

### 1. WebSockets as a first-class workflow
No new dependencies: the frame codec is ours, and permessage-deflate uses `flate2`, which we already have.
- **W1 Capture and history.** Parse frames on the upgraded tunnel instead of blind relay. Handle fragmentation reassembly, permessage-deflate, ping/pong and close. Store messages linked to the handshake flow (direction, opcode, text or binary, timestamps). Add `oxytalon ws list/show`, MCP read tools and a desktop WebSockets view. Add malformed-frame regression tests. *Done.*
- **W2 Intercept.** Hold, edit, drop and forward messages in each direction, reusing the intercept queue and its agent approval. *Done.*
- **W2b Match and replace.** WebSocket match-and-replace rules (literal or regex, to_server/to_client, optional handshake flow-query filter) rewrite relayed messages before they are forwarded: the record keeps the original bytes and names the rule in the hook note; a replaced message goes out uncompressed and taints the direction's compression context. Surfaces: proto (`WsMatchReplaceRule*`, `WsMatchReplaceChanged`), core, `oxytalon wsrules`, MCP (`ws_rules_list`, `ws_rule_add`, `ws_rule_set_enabled`, `ws_rule_remove`) and the desktop Proxy view's "WebSocket match and replace" table. The desktop's Intercept view is renamed Proxy (Burp layout: Intercept queue, HTTP match and replace, WebSocket match and replace). *Done.*
- **W3 Replay and fuzz.** Open a new connection by recreating the handshake through a session profile, send or edit messages, and fuzz one message with the existing payload sets. All of it goes through the scope-checked connector. *Done (`ws send`, desktop composer, MCP `ws_send`; fuzzing: `fuzz start --ws`, MCP `fuzz_start` with `ws`, desktop Fuzzer's WebSocket mode — each payload on a new connection after the client's earlier messages, the result counts the server's replies).*
- Also: passive checks on handshakes (missing Origin check, plaintext `ws://`, token in URL).

### 2. Identity matrix (extends access-control comparison)
- **MCP tool and desktop dialog** for `access run`. The feature currently ships with CLI and gRPC only. *Done: MCP `access_run`, `access_horizontal` and `access_vertical` (synchronous, report + findings with a follow-up hint), desktop **Access check…** on History flows with an Identity replay / Horizontal IDOR / Vertical checks dialog and the verdict **matrix view** (rows: what was replayed, columns: identities, each cell verdict · status · similarity; `same resource` red, `enforced` green, `different` amber).*
- **Matrix view:** flows × identities with verdicts, including a built-in "unauthenticated" identity. *The built-in identity and the matrix view are done: the Access dialog's matrix shows every comparison of the last scan (identity replay, horizontal swaps per slot, vertical route and method variants) with the built-in `unauthenticated` identity as a normal column. The built-in identity is done: `access run --profile unauthenticated` (MCP, desktop and gRPC likewise — it is just a profile name) replays each request with no session and its `Cookie` and `Authorization` headers stripped; the matrix view itself is next.*
- **Horizontal IDOR:** discover object ids in each identity's own traffic (path segments, query, JSON), then swap them across identities and compare. *Done: `oxytalon access horizontal FLOW --swap PROFILE=FLOW[,FLOW…]` and API `RunHorizontalScan` — the request's id slots are discovered (path segments, query parameters and JSON fields shaped like ids), each is swapped for the other identity's id from its own flows, replayed under that identity, and compared to the baseline (`access/horizontal-idor` findings).*
- **Vertical checks:** method and verb swaps, and admin routes replayed as a lower role. Evidence records which identity sent each request. *Done: `oxytalon access vertical FLOW --profile P… [--methods M,…]` and API `RunVerticalScan` — the route is replayed as each lower identity as-is, then with each other verb (GET, POST, PUT, PATCH, DELETE by default); a served reply raises `access/vertical-escalation`.*
- Later: JWT, OAuth and OIDC-aware sessions, refresh tokens, request signing (HMAC, SigV4).

### 3. API-first testing
- **Import into seed flows:** HAR, OpenAPI 3 and Swagger 2 (JSON or YAML via our existing YAML parser), Postman collections with environments, and GraphQL introspection. Each operation becomes a stored, unsent request with example values from its schema, tagged with its source operation. *Done for all of HAR, OpenAPI 3, Swagger 2, Postman (`oxytalon import` with `--env` for a Postman environment file, MCP `api_import` with `env_path`, desktop Imports tab with an Environment field) and GraphQL introspection (`oxytalon import FILE --base-url http://host/graphql`: every query and mutation root field of the introspection result becomes a stored POST with a generated document — scalar/enum leaves three levels deep, example arguments from required input types; mutations are opt-in through `--include-unsafe`, subscriptions are skipped).*
- **Feed scans:** active, access and template scans accept an import as their target. Findings point back to the operation and parameter.
- **Safety:** PUT, PATCH, DELETE and GraphQL mutations are opt-in. Plans are previewed with request estimates, as active scans are today.

### 4. Crawler
- **C1 Static crawler:** links, forms, `robots.txt` and `sitemap.xml`, through a session profile. Depth, request, time and host limits. URL canonicalisation and dedup. Every request goes through the scope-checked connector. A reviewable crawl plan, then a "discovered / visited / excluded" report. The output is seed flows, as in phase 3. *Done: `oxytalon crawl start SEEDS…` with `--dry-run` preview, `--max-depth`, `--max-pages`, `--per-host`, `--cross-host`, `--host`, `--no-forms`, `--submit-forms`, `--ignore-robots`, `--rate`, `--max-duration` and `--session-profile`; `crawl status`, `crawl results`, `crawl cancel`; API `StartCrawl`. A crawl is a Send-class job (progress, pause, cancel, request estimate on dry-run) in the new `oxytalon-crawl` crate (a pure no-I/O crate that decides what to fetch; the engine fetches through the scope-checked connector). Pages become seed flows. Desktop: a **Crawler** tab (form, preview, live page list, pause/resume/cancel, Active scan… and Show in History over the pages) and **Crawl from here…** on Site map nodes.*
- **C2 SPA crawler:** drive the managed Chromium over CDP (CDP is a WebSocket, so it reuses the phase 1 codec). Click-through, route capture and form filling.

### 5. Scanner depth and verification
- **Sequencer (token randomness):** capture session ids, reset and CSRF tokens by re-sending a request, then character- and bit-level tests, FIPS 140-2, compression, counters, timestamps and duplicates. *Done: `oxytalon sequencer capture` (cookie, header or body regex; `--samples`, `--rate`, `--concurrency`, `--keep-cookies`, `--dry-run`, `--session-profile`), `sequencer analyze` (a job's tokens, or a file with no project), `sequencer tokens`, `status`, `cancel`; API `StartSequencerCapture` and `AnalyzeTokens`; MCP `sequencer_capture` and `sequencer_analyze`. A capture is a Send-class job; weak tokens raise a finding (source `sequencer`, CWE-330). The analysis lives in the new no-I/O `oxytalon-sequencer` crate. Desktop: a **Sequencer** tab (Send to Sequencer from History with cookie suggestions, live capture, report with rating meter, issues, per-position and per-bit charts, FIPS table; pasted tokens too).*
- **Comparer (response differential analysis):** byte, word and structural (JSON, XML, HTML) comparison with dynamic values ignored, across flows and across identities and authorization levels; status, header, body, timing and structure differences highlighted. *Done: the no-I/O `oxytalon-compare` crate (Myers word diff, JSON and markup paths, masking of timestamps, UUIDs, JWTs, epochs, hex ids, tokens, CSRF tokens, dynamic keys and headers, plus custom patterns, keys and headers; verdict identical, equivalent or different with the aspects that differ); `oxytalon compare flows`, `compare identities` (`--identity`, `--unauthenticated`, `--baseline-profile`, `--repeat` with median timing), `compare files` (no project); API `CompareFlows` and `CompareIdentities` (a Send-class action, audited `compare.identities`, the budget counts every send); MCP `compare_flows` (read-only) and `compare_identities`. Desktop: a **Comparer** tab (Send to Comparer from History, identities picker, report with verdicts, word diff inline or side by side, structure paths, headers, bytes).*
- **Intruder parity, one piece at a time:** *Done: response clustering and anomaly detection (`oxytalon fuzz clusters`, API `ClusterJobResults`, MCP `job_clusters`, desktop **Group by kind**): responses grouped by status and masked word similarity, each kind compared with the baseline through the Comparer, slow responses flagged.* Next: retries and rate-limit handling (429, `Retry-After`, backoff); then the payload engine (generators, more processors and encoders, recursive transformations) shared by fuzzing, the CLI and MCP.
- **Collaborator (OAST workbench):** OAST as a testing tool of its own: mint payloads (URL, DNS name, e-mail) tied to flows, jobs and findings, see every DNS, HTTP and SMTP callback, correlate late callbacks with the attempt that sent them, self-hosted or interactsh. *Done: payloads and callbacks stored in the project (migration 17), a watcher that polls watched payloads every 2 s and publishes each callback, a restarted self-hosted listener re-adopting its payloads; active scans record every payload with job, rule, request and insertion point, link it to the finding it confirmed, and hand checks still waiting after the end-of-scan sweep to the watcher, so a late callback raises the finding (this also fixed sweep findings being dropped for lack of a stored attack flow). `oxytalon oast new`, `payloads`, `show`, `interactions [--follow]`; API `OastNewPayload`, `OastGetPayload`, `OastListPayloads`, `OastListInteractions` and an `oast_interaction` event; MCP `oast_new_payload`, `oast_payloads`, `oast_interactions`. Desktop: a **Collaborator** tab (provider setup, payload forms with copy, live payloads and callbacks with raw text) and **OAST payload for #N…** in History.* Next: a DNS listener for self-hosted (needs a delegated domain).
- **Request smuggling:** CL.TE, TE.CL, TE.TE obfuscation and H2 downgrade, using timing and differential-response detection. Intrusive, opt-in.
- **More out-of-band rules:** OOB command, SQL and template injection, and the ~430 Nuclei templates that need interactsh.
- **Other classes:** OAuth and OIDC misconfigurations, active CSRF verification, cache poisoning and cache deception.
- **Verification tiers:** a confirmed, likely or informational label alongside confidence. Proof flows must reproduce on re-send.

### 6. Findings over time
- Scan-to-scan diff (new, fixed, reopened, still present). *Done: `oxytalon findings diff --was JOB --now JOB`, MCP `findings_diff`, desktop Findings view's "Diff two scans" — a scan's window runs from its start to its finish, classification is by re-observation (a re-seen finding marked fixed is reopened by the store itself), read-only over any job that raised findings.*
- **Organizer (structured investigation):** save requests, responses, findings and test results; collections, tags, notes and statuses; links to endpoints, identities, findings and vulnerabilities; compare items and export collections. *Done: items, collections, tags, a note log and links stored in the project (migration 18), saving idempotent per flow, finding or job result with the endpoint (and a finding's own id and check) linked automatically; `oxytalon organizer save`, `list`, `show`, `edit`, `tag`, `note`, `link`, `rm`, `overview`, `collection new|list|edit|add|remove|rm`, `compare` (the Comparer on items) and `export` (Markdown or JSON, bodies decoded and cut); API `Organizer*` RPCs and an `organizer_changed` event; MCP `organizer_save`, `organizer_update`, `organizer_collection`, `organizer_delete` (held under ask), `organizer_list`, `organizer_get`, `organizer_overview`, `organizer_compare`, `organizer_export`.* The desktop **Organizer** view (collections, filters, item editing, compare marked, export) with Save to Organizer in History, Findings, the Fuzzer and the Logger is done too.
- **Logger (traffic observability):** one timeline across the proxy, scanners, workflows and MCP; filter by origin, identity, test, endpoint and result; which component generated each request; trace request → response → analysis → finding. *Done: every flow records its component, job, identity and test (migration 19, back-filled from job results, replay sends, macros and imports); query fields `component`, `job`, `identity`, `test`; a timeline read from flows, findings, OAST interactions, jobs and the audit log, filtered and cursor-paged both ways; traces of a flow (hooks, macros, job result, findings, OAST, Organizer items, actions) and of a finding; `oxytalon logger timeline`, `tail` and `trace`; API `LoggerTimeline`, `LoggerTrace`; MCP `logger_timeline`, `logger_trace`; the desktop **Logger** view (timeline with filters and Follow, trace panel, Trace in Logger from History and Findings).*
- **History ergonomics:** columns from the request and response content, follow only at the end of the list, and per-row actions. *Done: flows keep a page title, highlight and comment (migration 20), listings carry the response's `Server`, `Location` and cookie names plus what sent the flow; query fields `highlight`, `comment`, `title`; `oxytalon flows mark`, API `MarkFlows`, MCP `flows_mark` (audited `flows.mark`). Desktop History: a column chooser on the header (27 columns, remembered), follow at the live end with a "N new" jump, and Copy URL, Copy as curl (bash), Copy raw, Save raw to file, Highlight (nine colours or a picker) and comments on a row.* Next: multi-select for bulk actions, copy as Python or PowerShell, filter by this host or path from a row.
- **Retest a finding**, by replaying its evidence flows and re-running its rule.
- A CI baseline mode: fail only on new findings, with SARIF output.

### 7. Extensions
- WASM plugins (wasmtime, component model, as designed) for passive checks, active rules, payload generators and processors. Every plugin call goes through the same scope, budget, approval and audit path. wasmtime is a new dependency and needs approval first.

### Deferred
DNS OAST listener (blocked on a delegated domain), HTTP/3 and QUIC, a visual workflow editor, team or multi-user engagements, PDF or Word reports, CVSS 4.0, and Burp extension compatibility (won't do).
