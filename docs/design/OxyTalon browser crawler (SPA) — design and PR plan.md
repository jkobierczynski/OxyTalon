# OxyTalon browser crawler (SPA): design and PR plan

Dec 14, 2026 · @Jurgen Kobierczynski · for Jurgen's review

## Summary

A crawler that drives a headless Chromium over the DevTools Protocol (CDP), runs the application's JavaScript, clicks through it, fills and submits forms, and records every request the page makes. It is roadmap item **C2 SPA crawler** and runs as an ordinary OxyTalon job, so scope, the agent approval policy, request budgets, the kill switch, audit and flow ids all apply exactly as they do for the static crawler. **No new crates are needed.**

The key choice: the browser's traffic goes through a **private proxy listener the job opens for itself**. That listener is where scope and the request budget are enforced, so nothing the page's scripts do can get around them, and every request the crawl causes becomes a normal flow tagged with the job.

## What exists today (survey)

- **Static crawler** (`crates/crawl`, `crates/core/src/crawl.rs`, module `crawl`): a pure stepper (links, forms, robots, sitemaps) the engine drives through the connector; Send-class job with dry run, rate, depth, page and time caps, session profile; desktop Crawler tab. Its URL canonicalisation and host rules are reusable.
- **Managed browser** (`crates/browser`): finds Chrome/Chromium/Edge/Brave, makes marked throwaway profiles, trusts only the project's leaf key, proxies through OxyTalon. It is **client-side** (depends on `oxytalon-api`), so the engine cannot use it as is. No CDP code exists anywhere.
- **Render tab** (`browser::snapshot`): headless `--screenshot` runs, also client-side.
- **Session profiles** (`crates/session`, `core/src/session.rs`): RFC 6265 jar, macros (before, every N, on-match retry), tracked hosts whose proxied `Set-Cookie`s update the jar.
- **JS Miner**: endpoints and routes found in bundles (useful extra seeds).
- **Proxy**: per-listener config, flows via the engine's `Sink`, scope checked per request.

## Design

### Where it runs

In the **daemon**, like every other job. A crawl keeps going when the desktop closes, works the same from CLI, MCP and desktop, and works with a remote daemon (the browser then runs on the remote host, next to its proxy). The daemon host needs a Chromium-family browser, found the same way the managed browser finds one (`$OXYTALON_BROWSER`, standard paths).

### Talking to the browser

`--remote-debugging-pipe`: CDP as NUL-separated JSON over two pipes. **No DevTools TCP port is opened**, so no other local process or user can drive the crawl's browser or read its session cookies. Only `serde_json` is needed (no WebSocket client).

- Unix: Chromium expects the pipes on fds 3 and 4. Std `Command` cannot place them there without `unsafe` (`pre_exec`), so the browser is started through `/bin/sh -c 'exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>/dev/null'`, which moves our stdin/stdout pipes to fds 3/4. No `unsafe`.
- Windows: through `oxytalon_winsec` (the approved home for Win32 code), passing the two pipe handles in the explicit handle list. To verify on the Windows CI runner in PR B1. **Fallback** if that does not work: a DevTools port on loopback with a random browser id, spoken to with the WebSocket codec already in `oxytalon-http` (still no new crate, but weaker local isolation; I would ask you before taking it).

### Scope and budget at a private listener

Each job starts an internal proxy listener on `127.0.0.1:0` (not in the listener table, not shown as a user listener) and points the browser at it with the leaf-key trust the managed browser uses. That listener:

- checks scope per request as every listener does; refused hosts get a 403 and nothing is sent;
- **counts requests against the job's `max_requests`** and answers past the cap without contacting the target, then the job stops;
- applies the job's **rate** (requests wait at the listener, so the browser is slowed, not the target hit);
- records every request as a flow with origin = the job's actor, component `crawler`, test = the step that caused it, so all of it shows in History, feeds passive scanning, the Highlighter, JS Miner and Param Miner's learned names.

In addition, CDP blocks images, fonts and media by default (`load_assets: false`) to save budget, and download and non-http(s) navigations are refused.

### How it crawls

A **state** is what the user sees after a sequence of actions: the canonical URL (with the SPA route, including `#/` routes) plus a structural fingerprint of the DOM (tags, forms and clickable elements, not text), so a list with new data is not a new state but a new screen is.

Per state, a small collector script (injected in an isolated world the page cannot see) returns:

- links, router links (`href="#/..."`, `routerLink`, `data-href`), buttons, menu items, elements with click handlers, `role=button|menuitem|tab`;
- forms and their fields (type, name, required, options);
- route changes (`pushState`, `replaceState`, `hashchange`) seen since the last step.

The pure crawl logic (B2) picks the next action breadth first by interaction depth. The engine runs **one action at a time and waits for the network to go quiet**, so every flow during that wait belongs to that action. That gives exact correlation without adding headers to the page's requests (an added header would trigger CORS preflights and change what is tested).

**Forms** are filled with values by field type and name (email, number, date, phone, URL, select first option, checkbox on), plus values you configure per name. GET forms are submitted; POST forms only with `submit_forms` (as in the static crawler).

**Safe by default.** Elements whose text, id, name or URL looks destructive or session-ending are not clicked unless allowed: logout/sign out, delete/remove, deactivate, cancel subscription, reset, pay/purchase/checkout, unsubscribe. The list is a setting, and skipped elements are listed in the report so you can allow them.

**XHR and fetch.** Every request comes in twice: as a flow (exact bytes, via the listener) and as a CDP `Network.requestWillBeSent` event (resource type, initiator script and line). They are joined by method, URL and order within the step. The report lists the **API endpoints** (XHR, fetch, WebSocket, EventSource, beacons), with parameters, separate from page loads.

**Dynamically generated endpoints.** Endpoints first seen only through script-built requests are marked `dynamic`, with the initiating script. Optionally (`js_seeds`), routes and endpoints JS Miner found in the crawled bundles are visited as extra seeds.

### Authenticated crawling

With a session profile (`session`):

1. the profile's `before` macro runs first (as for replay);
2. its jar is written into the browser (`Storage.setCookies`) and its injected headers set for in-scope hosts;
3. the browser's own `Set-Cookie`s update the jar through the listener (the tracked-hosts mechanism);
4. **logged-out detection**: the profile's on-match condition, a redirect to a configured login URL, or a configured text. On it, the macro runs again, the cookies are re-seeded, and the action is retried once. Login forms the crawler meets are never submitted with real credentials unless you configure them.

Optionally a recorded **login path** (see below) can be the login instead of a macro, for logins that need JavaScript.

### Reproducible interaction paths

Every state stores how it was reached: a path of steps `navigate(url)`, `click(selector, text)`, `fill(selector, value)`, `select`, `submit`, `back`, each with the flow ids it caused. Selectors are stable (id, name, `data-testid`, then a short CSS path) with the visible text as a cross-check. Paths are job results, so they persist with the job. **`crawl path replay`** re-runs one in a fresh browser (a small job of its own, same scope, budget and approval) and reports where it diverged. This also gives the reproduction steps for a finding.

### Agents, approval, audit

- `Action::BrowserCrawlStart`, class Send, cost = `max_requests` (the hard cap at the listener, so the approval is honest); `Action::CrawlPathReplay`, cost = its own cap.
- Dry run returns the plan (seeds, limits, safety list, session) with nothing sent and no browser started.
- Kill switch, cancel and the agent stop end the browser at once. Audit: `browser_crawl.start`, `crawl.path.replay`, `job.finish`; summary counts states, actions, requests sent and refused, endpoints, dynamic endpoints, skipped dangerous elements.

### Module

Part of the existing `crawl` module as a second crawl mode, with a switch of its own: new module **`crawl.browser`** ("Browser crawler") requiring `crawl`, **off by default** like the active scanner and discovery, because it clicks things. Tell me if you prefer it on.

### Limits (defaults)

`max_requests` 2000, `max_states` 300, `max_depth` 5 actions from a seed, `max_actions_per_state` 40, `rate` 5 requests/s, `max_duration` 30 min, `same_host` on, `load_assets` off, `submit_forms` off, step quiet time 500 ms (max 10 s per step).

## PR plan

1. **B1 CDP and a daemon-side headless browser.** New crate `oxytalon-cdp` (no new deps): browser discovery, marked profiles and args moved here out of `oxytalon-browser` (which re-exports them), the pipe transport, a typed subset of CDP (Target, Page, Runtime, Network, Fetch, DOM, Input, Storage) and launch/shutdown. Tests with a real headless browser (they skip without one, CI requires it), including Windows.
2. **B2 crawl logic, pure.** `oxytalon-crawl::spa`: states, fingerprints, the collector script, action choice, safety rules, form values, paths, budgets, report. Unit tests on fake DOM snapshots.
3. **B3 engine job.** `browser_crawl` job: private listener with budget and rate, step loop, flow correlation, endpoints, session handling and re-login, agents and audit, module `crawl.browser`. Tests against a local SPA lab (hash and history routes, a menu, XHR and fetch, a form, a login, a logout button that must not be clicked, an out-of-scope fetch that must not leave).
4. **B4 API, CLI, MCP.** `StartBrowserCrawl` (dry run), results, paths, `ReplayCrawlPath`; `oxytalon crawl browser start|status|results|paths|replay`; MCP tools.
5. **B5 desktop.** Crawler tab gets a Browser mode: state tree, endpoints table, path viewer with each step's flows, Replay path.
6. **B6 (optional) JS seeds.** JS Miner's routes and endpoints as extra seeds.

## Questions for you

1. Module `crawl.browser` off by default, like the active scanner? (My recommendation: yes.)
2. Is the default "do not click" list right, or do you want it stricter (e.g. no POST at all, even via fetch, unless allowed)?
3. OK to move browser discovery and profiles out of `oxytalon-browser` into `oxytalon-cdp`, so client and daemon share one copy?
