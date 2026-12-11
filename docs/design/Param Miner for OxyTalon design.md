# Param Miner for OxyTalon: design

Dec 9, 2026 · @Jurgen Kobierczynski

Param Miner should be a built-in job, `param_mine`, in a new pure crate `oxytalon-miner`, under the existing **discovery** module (off by default). It reuses what discovery already does for query parameters (controls, batches, bisection, reflection) and grows it to headers, cookies, form and JSON bodies, learned wordlists, cache-key analysis and a hand-off to the active scanner. It needs no new dependencies and no new I/O path: every probe goes through the connector like the fuzzer's.

Decisions I need from you before building:

1. **Built-in, not a WASM extension** (see Where it lives). The extension API cannot yet read flows, and one rule instance per extension would run endpoints one at a time.
2. **Module:** part of `discover` (my recommendation), or a module of its own, `paramminer`, also off by default.
3. **Cache poisoning probes go to the shared cache.** Confirming poisoning means a poisoned entry lands in the target's real cache for a few seconds. I propose: always a unique cache buster, never on the bare URL, and the probe marked intrusive so it needs the opt-in.
4. **Wordlist:** write our own built-in list (about 1,500 names) from public specs and the harvested names, not copied from Arjun (AGPL-3.0) or Param Miner (licence marked "other"). SecLists (MIT) is allowed with a NOTICE entry if you prefer it.

## Goal and scope

Param Miner finds inputs an endpoint accepts but normal traffic never shows, and says how it knows. It works on endpoints already in History or the site map, so the person chooses the attack surface.

| Location | How a name is tried | Example of a find |
| --- | --- | --- |
| Query | `name=<canary>` added to the URL | `?debug=1` turns on stack traces |
| Form body | added to an `application/x-www-form-urlencoded` body | `role=admin` accepted on sign-up |
| JSON body | added as a key at the top level and in each object the request already has | `"isAdmin": true` in a profile update |
| Header | `Name: <canary>` | `X-Forwarded-Host` reflected into links |
| Cookie | `name=<canary>` added to `Cookie` | `beta=1` switches the UI |
| Cache key | each input found, checked against the cache | unkeyed `X-Forwarded-Host` poisons the cached page |

Out of scope: guessing paths and files (discovery's content search already does that), brute-forcing values, and any exploitation beyond showing that the input changes the response or the cached page.

## Where it lives

Built in. The extension API could carry it later, but today it would lose the parts that make Param Miner good.

| Need | Built-in job | WASM extension today |
| --- | --- | --- |
| Learn names from every recorded flow | reads the store directly | no flows import (an M5b gap) |
| Many endpoints at once | job concurrency, per-host cap | one rule instance per extension, units run one at a time |
| Thousands of requests per endpoint | job budget (default 5,000, max 100,000) | `max_requests` capped at 1,000 per unit |
| Response diffing | `oxytalon-compare` masker and comparer | would be re-implemented in the guest |
| Cache analysis (timing, `Age`, repeat requests) | same probe path, timings kept | possible, but needs the above |

Shape, following the house pattern:

- `crates/miner` (`oxytalon-miner`): pure, no I/O, like `oxytalon-discover`. It decides what to send and judges what came back. Deps: `oxytalon-compare`, `oxytalon-model`, `serde`, `serde_json`, `regex` (all in the workspace).
- `crates/core/src/miner.rs`: the job worker. Sends with `oxytalon_replay::send` (or `session_send` with a profile) through the connector, records flows with component `miner`.
- Discovery's query-parameter search moves onto the miner crate, so there is one implementation.
- The SDK work stays with the plugin thread. A small extension example ("add names to the miner's list") can come later once flows are importable.

## Wordlists and learning from traffic

Every mining run tries names from three sources, in this order: names harvested on the same host, names harvested elsewhere in the engagement, then the built-in list. Harvested names go first because they are the most likely to hit.

**Harvesting.** The passive scan worker already sees every recorded flow, decoded. A harvester step there collects names, with a count and the first flow id:

- request: query and form names, JSON keys (each nested key, and its dotted path), cookie names, header names;
- response: `Set-Cookie` names, JSON keys, HTML `name=` and `id=` of inputs, `data-*` attributes, JavaScript object keys and `URLSearchParams`/`fetch` argument names, response header names (`X-Foo` often has a request twin).

They land in a new table, `miner_words` (host, location, name, count, first flow; store migration, append-only like the rest). Values are never stored, only names, so no secrets end up in the list. A cap of 20,000 names per host and 100,000 per project keeps it bounded; the least-seen go first when full. `oxytalon miner words rebuild` re-harvests stored flows in batches, like `flows reindex`.

**Built-in list.** About 1,500 names, split by location (query/body, headers, cookies), written for OxyTalon from framework docs and common debug and proxy headers. Today's `params.txt` (157 names) is the seed.

**Variants.** Per name, cheap variants are added when the endpoint's own names use that style: `camelCase`, `snake_case`, `kebab-case`, and array forms (`name[]`, `name[0]`) for PHP and Rails style endpoints.

**SecLists and other installed lists** (asked for by Jurgen on 2026-12-09). OxyTalon never ships SecLists. It finds a copy already on the daemon's machine and uses it for the miner and for content discovery.

- Search order: `$SECLISTS`, then the setting `wordlists.dirs` (person-only, like `templates.dirs`), then the usual places: `/usr/share/seclists` (Kali, Debian), `/usr/share/wordlists/seclists` (Kali symlink), `/opt/SecLists`, `/opt/seclists`, `~/SecLists`, `~/seclists`, `~/tools/SecLists`, and `%USERPROFILE%\SecLists` on Windows. A root counts when it has `Discovery/Web-Content/`.
- Lists are found by name under the root, with fallbacks, since SecLists renames files (`directory-list-2.3-medium.txt` became `DirBuster-2007_directory-list-2.3-medium.txt`). Params: `burp-parameter-names.txt`; headers: the HTTP header-name lists under `Discovery/Web-Content`; discovery: `common.txt`, `raft-*-directories.txt`, `raft-*-files.txt`.
- Size choice per run: `small` (built-in only), `medium` (built-in plus SecLists' common and raft-medium lists, the default when found), `large` (raft-large and DirBuster), or a named file. The estimate shows the list sizes before anything is sent.
- Agents may pick `small`/`medium`/`large` but may not name paths (as with template directories). `oxytalon wordlists` shows which roots and files were found.
- This goes into P2, beside harvesting, so discovery gets it at the same time.

## Discovery and differential analysis

Each endpoint is mined per location with the same loop, which discovery already runs for query names today.

1. **Baseline.** Send the request unchanged 3 times. Learn which parts vary on their own (dates, tokens, ids, ordering) with the `oxytalon-compare` masker, and the normal status, length range, header set and timing.
2. **Controls.** Send 2 requests with random names. If they differ from the baseline after masking, the endpoint is unstable for that location and is skipped, with the reason in the report.
3. **Batches.** Send as many names per request as the location allows: query up to the URL length the baseline accepted (start at 8 KiB total), headers up to 50 per request, cookies up to 4 KiB, form and JSON bodies up to 64 KiB. Each name gets its own random canary value.
4. **Judge.** A batch is interesting when, after masking: the status differs, a header appears or disappears, the body differs by more than the controls did, a canary is reflected (body or headers), or the timing is out of the baseline range in two repeats.
5. **Bisect.** An interesting batch is split in halves until single names remain (log2 of the batch, so 40 names cost about 6 more requests).
6. **Confirm.** Each single name is sent twice more, with two other values. It is kept only when the change repeats and does not appear with a random name.

What a find records: location, name, the signal (status, header, body, reflection, timing), the evidence flow, and a one-line reason ("`debug` changes the status from 200 to 500").

**Value probes.** Some inputs change nothing with a random value but do with a meaningful one. For each name, the confirm step also tries a short fixed set: `1`, `true`, `0`, `[]`, `{}`, a URL on the target's own host. That set stays small on purpose: value guessing is the fuzzer's job.

**Many endpoints.** A run takes a set of endpoints (History flows, a site-map subtree, or every endpoint on a host). Endpoints run in parallel under the job's concurrency and per-host cap. A name found on one endpoint moves to the front of the list for the others on the same host, which is how frameworks repeat themselves.

## Cache poisoning and cache-key analysis

The cache step runs only on endpoints that are cached, and only with the cache option on. It answers one question per input: can a request with this input change what the cache serves to others?

1. **Is there a cache?** From headers already recorded (`Age`, `X-Cache`, `CF-Cache-Status`, `X-Served-By`, `Via`, `Cache-Control`) and two identical requests (the second a hit: `Age` grows, a hit marker, or clearly faster).
2. **Find a cache buster.** Try, in order: an unused query parameter, a query on a static-looking path, `Accept-Encoding`, `Origin`, a `Vary`-listed header. A buster works when it gives a miss each time it changes. No buster found means no poisoning probes on that endpoint.
3. **Keyed or unkeyed.** For each input found (and the usual suspects: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Host`, ...): request with buster B and the canary, then request with B without the input. If the second response shows the canary, or the change the input caused, the input is **unkeyed** and the page is poisonable.
4. **Key quirks.** Check what the cache normalises: parameters it drops (`utm_*` and others), parameter cloaking (`;` and `&` handled differently by cache and origin), a body on a GET (fat GET), path case and trailing-slash handling, port in `Host`.

Every poisoning probe carries its own buster, so a poisoned entry is only ever at a URL nobody else asks for, and it expires with the cache's TTL. The bare URL is never poisoned. Findings: `miner/unkeyed-input` (High when the canary reaches the body or a redirect, Medium for headers only), `miner/cache-key-normalisation` (Info), and the existing `web_cache_deception` rule stays as it is.

## Integration

**Active scanner.** Found inputs become insertion points. The miner stores each endpoint's finds (table `miner_inputs`: endpoint key = host, method, path; location; name; signal; flow). `oxytalon-active`'s `points()` gets an additive `PointOptions::extra` list, and `prepare_active` fills it from `miner_inputs` for each target. So an active scan after mining attacks `debug` and `X-Forwarded-Host` even though the flow never had them. A run can also chain: **Mine, then scan** starts an active scan on the endpoints with finds when mining ends (the active scan's own approval and budget apply).

**Findings.** Each find is a finding with source `miner`: `miner/hidden-param` (Info; Low when it changes the status or reflects), `miner/hidden-header`, `miner/hidden-cookie`, plus the cache findings above. Dedup is host, path, location and name. Reports show the signal and the evidence flow.

**Surfaces (one API, every client):**

- API: `StartMine` (`dry_run` for the estimate), `ListMinedInputs`, `MinerWords` (list, rebuild); job control through the existing `GetJob`, `ControlJob`, `ListJobResults`.
- CLI: `oxytalon mine start|status|results|cancel|inputs|words`.
- MCP: `mine_start` (approval), `mined_inputs_list` (read-only).
- Desktop: **Mine params...** on History flows and Site map nodes, the job in the job list, finds in Findings, and a column in the site-map node detail listing mined inputs.
- Fuzzer: **Insert mined names** puts the endpoint's finds in a payload set.

## Scope, safety and agents

- **One outbound path.** Every probe goes through `oxytalon_replay::send` and the connector, scope checked on the resolved IP per request, as for fuzz and active jobs. A header such as `Host` or `X-Forwarded-Host` can carry a name, but the connection target never changes; `Host` itself is not mined unless the person names it.
- **Never on unsafe methods by default.** Mining runs on GET, HEAD and OPTIONS endpoints. POST, PUT, PATCH and DELETE endpoints need the intrusive opt-in, since each batch replays the request (a sign-up mined 60 times creates 60 accounts).
- **Limits.** Job defaults as for discovery: 4 in flight, 10 requests/s, 5,000 requests, per-host cap; 429 and 503 waited out and the rate halved. An endpoint stops after 300 requests or when it turns unstable.
- **Cache probes** always use a buster (see above) and need the cache option, which is off by default.
- **Module gate.** `StartMine`, `MinerWords rebuild` and the cache option call `require_module("discover")`. Harvesting is passive and runs while `scanner.passive` is on, so word lists build up even while discovery is off.
- **Agents.** `Action::MineStart`, class Send, cost = the estimate; the approval shows endpoints, locations, list sizes, and `OPT-IN to intrusive (...)` first when unsafe methods or cache probes are on. The kill switch and budget stop it mid-run like other jobs.
- **Audit.** `mine.start` (with the request list hash), `job.pause|resume|cancel|finish`, `miner.words.rebuild`. Flows are tagged component `miner`, findings are not audited (as elsewhere).
- **Redaction.** Canaries are random, so nothing secret goes out. Evidence excerpts go through `redact_secrets` like other findings.

## Automatic pipeline

The whole chain can run on its own, from captured traffic to the active scanner (asked for by Jurgen on 2026-12-09). Each stage is a part this plan already builds; the automatic mode connects them.

| Stage | What does it | PR |
| --- | --- | --- |
| Captured HTTP traffic | proxy, crawler, replay: flows in History and the site map | exists |
| Parameter and header extraction | harvester in the passive worker: names per host into `miner_words`; inputs already used, per endpoint, into `miner_inputs` (source `traffic`) | P2 |
| Candidate generation | per endpoint: names from the same host, then the engagement, then SecLists and the built-in lists, with style variants | P2 |
| Differential testing | `oxytalon-miner` searches, run by the `param_mine` job | P1, P3 |
| New attack surface inventory | `miner_inputs` rows with source `mined`, the signal and the evidence flow | P3 |
| Feed into active scanner | `PointOptions::extra` from `miner_inputs`; **Mine, then scan** | P5 |

**Automatic mode.** A project setting, `miner.auto`, off by default and person-only (agents cannot turn it on, because it sends traffic nobody asked for request by request). When on:

- Every new in-scope endpoint (a method and route the site map has not seen before, GET/HEAD unless unsafe methods are opted in) joins a queue.
- One long-running `param_mine` job works the queue under its own limits (default 2 in flight, 5 requests/s, 20,000 requests a day, 300 per endpoint). It pauses with the kill switch, when the discovery module is off, and when the daily budget is spent.
- An endpoint is mined again only after `miner.auto.remine_days` (default 7) or when its harvested word list has grown by a set amount.
- With `miner.auto.scan` on, endpoints with new inputs go to an active scan with the default policy and its own budget.
- Turning it on, off or changing its limits is audited (`miner.auto.set`). Every request it sends is a flow with component `miner` and test `auto`.

**Inventory tied to the site map and History.** A new **Attack surface** view lists each endpoint with its inputs: known from traffic or found by mining, location, signal, last seen and links to the evidence flow in History. Filters: host, site-map subtree, location, source, "not yet scanned". In the Site map each node shows a count of mined inputs and opens the view filtered to it. API `ListMinedInputs` serves both, so CLI (`oxytalon mine inputs`) and MCP (`mined_inputs_list`) show the same inventory.

The auto queue lands in P3, the scanner feed in P5, and the Attack surface view and site-map counts in P6.

## Build plan

Six PRs, each reviewable on its own, each with its tests and AGENTS.md/ROADMAP.md updates. You merge; no auto-merge.

| # | PR | Contents | Tests |
| --- | --- | --- | --- |
| P1 | Miner core | `crates/miner`: locations, batching, bisection, judging, value probes; discovery's param search moved onto it | `FakeProbe`-style unit tests: a lab with hidden query, header, cookie and JSON inputs, an unstable page, a page that reflects everything |
| P2 | Harvesting | `miner_words` migration, harvester in the passive worker, `rebuild`, built-in list | store tests (caps, dedup, no values kept), harvest from recorded flows |
| P3 | Job and API | `param_mine` job, `StartMine`, `ListMinedInputs`, findings, CLI, MCP | `crates/core/tests/miner.rs`: a vulnerable origin and a safe twin on random ports; scope (denied host gets nothing); budget, cancel, agent approval with nothing sent before it |
| P4 | Cache analysis | detection, buster, keyed/unkeyed, key quirks | a small caching proxy in the test (in-process, keyed on path + query, unkeyed `X-Forwarded-Host`), and a twin that keys correctly |
| P5 | Active scanner | `PointOptions::extra`, `miner_inputs` feeding `prepare_active`, **Mine, then scan** | an active rule finds XSS in a header only the miner found |
| P6 | Desktop | Mine params dialog, site-map column, Fuzzer insert, screenshots | `client_layer.rs` |

Decided by Jurgen on 2026-12-09:

- Harvested word lists stay per project. Export (`miner words export`) comes later as a small PR.
- JSON mining adds keys only to objects the request already has. No top-level wrapper style.

## Sources

- Licences: [Arjun](https://awesome.ecosyste.ms/projects/github.com%2Fs0md3v%2Farjun) (AGPL-3.0), [Param Miner](https://awesome.ecosyste.ms/api/v1/projects/github.com%2FPortSwigger%2Fparam-miner) ("other"), [SecLists](https://github.com/danielmiessler/SecLists) (MIT).
- Code read: `crates/discover/src/lib.rs` (current parameter search), `crates/active/src/points.rs`, `crates/core/src/active.rs`, `crates/scan/src/checks/cache.rs`.
