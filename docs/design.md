# Rust Web Security Proxy — Architecture Design

Dec 1, 2026 · @Jurgen Kobierczynski

## Summary

This is a design for a web security testing platform in Rust, in the class of Burp Suite, Caido and OWASP ZAP. It is named **OxyTalon**.

The core bet: **one long-running daemon owns all state and exposes one typed API; the CLI, a desktop application and the AI layer are three equal clients of that API.** Nothing a human can do in the desktop app is unavailable to a script or an agent, and nothing an agent does bypasses the controls a human sees.

brainproxy is the closest existing project, and it is further along than its star count suggests. It already has a proxy, replay, fuzzer, ZAP-derived scanner, Nuclei support, out-of-band callbacks, an MCP server and a strict scope model. OxyTalon should not try to beat it on feature count. It differs in five structural ways:

|  | brainproxy | OxyTalon |
| --- | --- | --- |
| Process model | One-shot CLI commands over a shared capture database | Daemon with a live event bus |
| Human UI | Desktop app (macOS, Linux, Windows) | Desktop app as a thin client of the daemon, local or remote |
| Network API | None described; MCP over stdio only | gRPC API, MCP over stdio and HTTP |
| AI | Driven by an external agent (Braintruder) | External agents via MCP, plus a built-in agent with human approval gates |
| Extensibility | Declarative YAML checks, Nuclei, signed feed | The same, plus sandboxed WebAssembly plugins |

The honest alternative to building OxyTalon is contributing a daemon mode and remote attach for its existing desktop app to brainproxy (Apache 2.0). That trade-off is covered under Open questions.

## Goals and non-goals

**Goals**

- Intercepting proxy for HTTP/1.1, HTTP/2 and WebSocket, with byte-exact capture and replay.
- The manual-testing loop of Burp and Caido: history, scope, intercept, replay, fuzzing, match-and-replace, search.
- The automation loop of ZAP: passive and active scanning, crawling, headless runs in CI, machine-readable reports.
- Three first-class operators: a person at a terminal, a person at a desktop application, and an AI agent. All three get the same capabilities and the same limits.
- Runs as a laptop tool, a headless box on a jump host, or a container in a pipeline, from the same binary.
- Scope and approval controls strong enough that an agent can be left running against a real engagement.

**Non-goals**

- A browser-based UI. The human interface is a desktop application, so that proxy settings, certificate trust or interception problems in a browser can never cut the tester off from the tool that controls the proxy.
- Parity with the Burp extension ecosystem. Plugins target a new, smaller interface.
- A hosted multi-tenant service. Multi-user means a small team sharing one engagement, not SaaS.
- Exploitation frameworks, C2 or post-exploitation tooling. The tool finds and demonstrates web vulnerabilities; it stops there.

**Where it sits relative to the three reference tools**

| Tool | Implementation | Strength to keep | Weakness to avoid |
| --- | --- | --- | --- |
| Burp Suite | Java desktop app | Depth of manual tooling, extension API | Heavy JVM footprint; automation and headless use are secondary |
| Caido | Rust backend, web front end, client/server | Light daemon, remote instances, query language, workflows | Core is closed source; scanner is less mature |
| ZAP | Java desktop app with daemon mode | Open rule set, automation, CI use | Dated UI; JVM footprint; manual workflow is weaker |

OxyTalon takes Caido's process model, ZAP's open scan rules and automation habits, and Burp's manual-tool depth as the target, then adds an AI interface designed in from the start.

## Architecture overview

```
   oxytalon CLI        desktop app        AI layer (MCP, built-in agent)
        \                   |                    /
         \---------- gRPC API (one schema) -----/
                             |
                      policy and approvals
                             |
   +----------------------- daemon -------------------------+
   | proxy | replay | fuzz | scan | crawl | plugins | agent |
   | job manager + event bus | store (SQLite + blobs) | audit|
   +-----------------------------+--------------------------+
                                 |
              one scope-checked outbound connector
                                 |
                              targets
```

The daemon is the only process that touches the project store or opens connections to a target. The CLI, the desktop app and the AI layer hold no state of their own; each is a client of the same API, and each call passes the same policy layer before it reaches a tool. All outbound traffic, whichever tool or operator caused it, leaves through one connector that checks scope after DNS resolution.

Three deployment shapes fall out of this without extra code:

- **Local:** the CLI starts the daemon on demand and talks to it over a Unix socket (a named pipe on Windows); the desktop app attaches to the same socket.
- **Remote:** the daemon runs on a jump host or VPS; testers and agents connect over TLS with tokens.
- **One-shot:** the same core runs inside the CLI process for a single command and exits, for CI and containers.

**Control plane and data plane are separate.** The data plane is the traffic under test: browser to proxy listener to target. The control plane is how an operator drives the tool: a gRPC channel over a Unix socket or named pipe locally, or a direct TLS connection to a remote daemon. The control channel is never HTTP on localhost, ignores system proxy settings and PAC files, and does not depend on the tool's own CA being trusted. A broken upstream proxy, a held request in the intercept queue, a bad certificate or a browser pointed at the wrong port can stall the traffic under test, but none of them can stall the interface used to fix it.

## Core components

**Proxy engine.** Listeners for explicit proxy (HTTP CONNECT, SOCKS5), transparent mode (by Host header or SNI) and reverse-proxy mode. TLS interception uses a per-project CA and leaf certificates minted on demand and cached. Each connection becomes a *flow*: a request, a response, timing, TLS metadata and a tag for which operator caused it.

The engine keeps two views of every message: the raw bytes as seen on the wire, and a parsed structure. Replay and fuzzing send the raw bytes. This rules out using a standard HTTP library for the outbound HTTP/1.1 path, because those libraries normalise headers and reject malformed input, and request smuggling, header-injection and parser-differential tests depend on sending exactly what the tester wrote. HTTP/1.1 gets a small tolerant codec of its own; HTTP/2 uses a frame-level library so single-packet race attacks and pseudo-header tricks are possible.

**Hook pipeline.** Every flow passes through ordered stages: scope check, match-and-replace rules, intercept queue, plugin hooks, passive scanner, storage. Stages are async and can pass, modify, hold or drop a message. The intercept queue is a stage like any other, so a held request can be released from the desktop app, the CLI or an agent.

**Storage.** One SQLite database per project in WAL mode holds flow metadata, findings, scope, settings and the audit log. Bodies go in a content-addressed blob store (hash-named, compressed), so repeated responses are stored once and the database stays small enough to query quickly. A full-text index covers headers and text bodies. A project is a directory; copying it moves the engagement.

**Query language.** A small filter language over flows (`host:api.example.com AND status>=500 AND resp.body~"stack trace"`) compiles to SQL plus blob scans. The same language drives the history view, CLI filters, scan targeting and agent tool calls, so a filter built in one place works in the others.

**Scope engine.** Scope is a set of allow and deny rules on host, port, path and resolved IP. It is checked at connect time after DNS resolution, not on the URL string, which closes DNS-rebinding and redirect escapes. Details are under Safety.

**Replay.** Named sessions holding a request and its send history. Supports raw edit, HTTP/2, WebSocket re-handshake, and diffing any two responses.

**Fuzzer.** Marked insertion points, payload sources (lists, generators, pipes from other commands), processors (encode, hash, case), and a rate-limited worker pool. Race mode sends N requests on one HTTP/2 connection with the final frames released together.

*Built (phase 4, first version):* `crates/fuzz` holds the pure parts (insertion points marked or automatic, the four attack types computed per request index so the total is known up front, payload lists and number ranges, processors, grep, a token-bucket rate limiter); `crates/replay/src/race.rs` holds race mode, with HTTP/1.x last-byte sync and HTTP/2 single-packet sync (an I/O gate under `h2` holds every stream's final DATA frame and releases them in one write). Generators from other commands and hashing processors are not built yet.

**Scanner.** Passive rules run on every flow in the pipeline. Active rules run as jobs against chosen flows or insertion points. Rules come from three sources: built-in Rust rules, declarative YAML checks (including Nuclei-format templates), and plugins. An out-of-band callback listener (HTTP, DNS) supports blind checks.

*Built (phase 5, OAST core):* `crates/oast` defines `trait Oast { register() -> Probe, poll(&Probe) -> Vec<Interaction>, provider(), kind(), close() }` with two backends: an interactsh client (one RSA-2048 registration per session; each probe is a fresh nonce under its correlation id; polls are decrypted with RSA-OAEP-SHA256 and AES-256-CFB and routed per probe) and a self-hosted HTTP listener (id in the host name with a wildcard domain, else in the path; per-probe ring buffers; and, with a delegated zone, an authoritative DNS server on UDP and TCP sharing the same probe table, added 2026-12-15). The project's provider is stored in its own table (migration 13, token in a separate column, never returned or audited) and is `off` until a person sets it (`oast.configure`). The engine holds `oast: Mutex<Option<OastSession>>`, started on first use by `Engine::oast()` (which returns `None` when off, so rules skip out-of-band checks) and closed on reconfiguration and shutdown. Traffic to an interactsh server deliberately bypasses the scope-checked connector: the OAST server is infrastructure the tester chose, not a target; the listener only receives. A public interactsh server is an informed choice, not a gated one: status output notes that callback data then passes through a third-party server. Rules and the skipped Nuclei interactsh templates are the follow-up.

**Crawler.** An HTTP crawler for links, forms, robots and sitemaps, and an optional headless-browser crawler over the Chrome DevTools Protocol for JavaScript-heavy applications. API definitions (OpenAPI, Postman, GraphQL introspection) import as seed requests.

**Session handling.** Login profiles, token extraction, automatic re-authentication, and identity sets so a request can be replayed as each role to test access control.

*Built (phase 5, first part):* session profiles (`crates/session` pure, `crates/core/src/session.rs`): an RFC 6265 cookie jar, variables, extraction rules (regex, form input, meta, JSON path, header, cookie), byte-exact injection rules and `{{name}}` placeholders, and macros (requests copied from flows or replay sessions) run before every request, every N requests, or after a matching response with one retry. Used by Replay, the Fuzzer and races (`--session-profile`); macro requests are scope-checked, recorded as flows and linked to their main request; an agent's send with a profile is one approval that shows the macro requests, and its budget counts them. Identity sets (replaying a request as each role) are not built yet.

**Workflows.** Small directed graphs of steps (decode, transform, send, branch, raise finding), stored as data. They run as passive hooks, as fuzzer processors or on demand. This is the no-code extension point.

*Built (W1, on demand):* `crates/workflow` is pure (format, checks, interpreter; sends go out through its `Host` trait), `crates/core/src/workflows.rs` stores definitions (migration 22) and runs them through the connector like replay. The format and limits are in docs/WORKFLOWS.md. *Built (W2):* workflows without send steps also run offline (`oxytalon_workflow::run_offline`) as passive hooks on every scanned flow and as fuzzer payload processors.

**Plugins.** WebAssembly components run in an embedded runtime with no ambient access: a plugin gets only the capabilities its manifest declares (read flows, modify flows, send in-scope requests, add findings, register a UI panel). Any language that compiles to a WebAssembly component can be used. A faulty or hostile plugin cannot read the file system or reach hosts outside scope.

**Job manager and event bus.** Scans, fuzz runs and crawls are jobs with state, progress and cancel. Every state change is published on an in-process event bus, which the API layer forwards to subscribers. This is what lets a desktop window, a terminal `tail` and an agent all watch the same scan live.

*Built (phase 4):* fuzz and race jobs run in the engine's job manager (`crates/core/src/jobs.rs`), persisted in the `jobs` and `job_results` tables (results link to flows and hold metadata only). States are queued, running, paused, done, cancelled, failed and interrupted (a daemon that stops or restarts marks its live jobs interrupted; they are not resumed). Changes are `JobUpdated` events. An agent's job is one approval whose cost is its planned request count.

## Interfaces

All three interfaces are generated from, or written against, one API schema. A capability is added to the schema once and appears in all three.

**The API.** gRPC for typed calls and server streams. There is no HTTP listener for a user interface. It listens on a Unix socket (named pipe on Windows) by default; a TCP listener with TLS and tokens is opt-in for remote use.

**CLI (`oxytalon`).**

- Every command is non-interactive, takes flags or environment variables, and prints a JSON envelope when stdout is not a terminal. Exit codes distinguish success, error, not found and out of scope.
- The CLI is a thin client. If no daemon is running for the project, it starts one (a computer runs one at a time, `crates/api/src/host.rs`), and `--oneshot` runs an embedded core and exits, for CI.
- Streaming commands (`oxytalon flows tail`, `oxytalon jobs watch`) subscribe to the event bus.
- Unix-style composition: `oxytalon flows query 'status:500' --raw | oxytalon fuzz --stdin ...`.
- An optional terminal UI (`oxytalon tui`) for history and intercept over SSH.

**Desktop application.** A native application for Linux, macOS and Windows that is a gRPC client of the daemon and contains no engine logic. Views: history, site map, intercept, replay, fuzzer, scanner and findings, WebSockets, workflows, agent console, audit log, settings. Live updates arrive as gRPC server streams.

It is deliberately not a web page. A browser-hosted control UI shares a failure domain with the traffic being tested: the browser's proxy configuration, PAC file, certificate store, extensions or a stalled intercept queue can block the page that controls the proxy. The desktop app talks to the daemon over a local socket and is unaffected by any of that.

The app starts a local daemon on launch if none is running, or attaches to a remote one over TLS with a token (or over an SSH-forwarded socket), so a daemon on a jump host inside the client network can still be driven from a laptop and two testers can share one project.

For the traffic under test, the app launches a *managed browser*: a Chromium instance with a throwaway profile, preconfigured with the proxy address and the project CA. The tester's everyday browser and system proxy settings are never modified. It is made to be quiet, not hardened; for a target that may attack the browser itself, `--isolated` puts a second operating-system sandbox around it (Linux only) and starts nothing where it cannot.

**AI.** Two modes over the same tool surface:

1. **MCP server.** `oxytalon mcp` exposes the API as Model Context Protocol tools, over stdio for local agents and over HTTP for remote ones. Tools carry read-only and destructive annotations, results are bounded with explicit truncation markers, and long jobs report progress. Any MCP-capable agent can drive the tool.
2. **Built-in agent.** An agent loop inside the daemon, with a pluggable model provider (hosted APIs or a local model endpoint). It is used from the desktop app's agent console or `oxytalon agent run "..."`. It keeps a per-project notebook of hypotheses, evidence and findings so work survives restarts and is reviewable.

Three things make the AI interface more than a wrapper:

- **Context shaping.** Agents do not get raw history. Tools return summaries first (site map, parameter inventory, response clusters) and full messages only on request, with large bodies reduced to structure plus the matching excerpt.
- **Attribution.** Every flow records its origin: browser, CLI user, named agent session, scanner job. History can be filtered by origin, and a report can say which findings an agent raised and what evidence it used.
- **Approval gates.** Tool calls are classed by risk. Reads run freely. Sends inside scope run within a rate and request budget. State-changing methods, authentication changes and anything flagged destructive wait in an approval queue that a human clears from the desktop app or CLI. The policy is per project and per agent session.

## Safety and security model

A tool that sends attack traffic on behalf of an AI agent needs its limits enforced in the core, below every interface.

**Scope is enforced at the socket.** One outbound connector is used by the proxy, replay, fuzzer, scanner, crawler, plugins and agent. It resolves the name, checks the resolved address against scope, then connects to that address. Loopback, private and link-local ranges (including cloud metadata addresses) are denied unless listed. Upstream proxies and host overrides cannot widen scope.

**Three scope layers, narrowest wins.**

1. *System scope*: an optional administrator-owned file that no flag, environment variable or API call can override. If it is present but unreadable, all traffic is refused. This is for hosted runners and shared jump hosts.
2. *Engagement scope*: set when a project is opened for testing and locked from then on. Widening it requires a new engagement record, which is logged.
3. *Working scope*: the tester's day-to-day filter inside the engagement scope, freely editable.

The first two layers follow brainproxy's model, which is the strongest part of its design and worth adopting directly.

**People and roles.** One daemon holds one project, and a small team can share it on a server. Each person has an operating system account there; from elsewhere they sign in over SSH. The project lists the accounts it lets in, each with a name and a role: viewer (read), tester (read, send, scan and edit), lead (also scope, people, settings, stored secrets and agents), or agent (MCP only, under the approval policy and budgets). The operating system tells the daemon which account calls, so who somebody is and what they may do never comes from the caller. One table (`crates/api/src/roles.rs`) names the lowest role for every API call; it is checked before the call runs, and a call that is not in it is refused. The daemon's own account needs no entry: its socket is closed to others by file permission (on Windows by the named pipe's security descriptor). There is no token and no network port for people. Whoever controls the daemon's account, or is administrator of the server, can read and change everything in the project.

**Agent limits.** Per session: request budget, rate limit, wall-clock limit, allowed tool classes, and the approval policy described under Interfaces. A kill switch stops all agent jobs and holds the queue.

**Prompt injection.** Responses from the target are attacker-controlled text that an agent will read. Every tool result therefore says that it is data and not instructions, shows characters nobody sees as codes, and names text that reads as orders to an AI (a warning only: other words pass it). No tool result can change scope, policy or approval state. What a misled agent could carry out is limited too: a host name neither the scope nor the project knows is not looked up without approval, and a file is imported without approval only from a folder a person opened. The gates do not depend on the model behaving well.

**Audit log.** An append-only, hash-chained table records every state-changing API call with actor, origin, arguments and result. It is the engagement record: who sent what, when, and on whose approval.

**Secrets.** What a project stores (proxy passwords, client keys, the CA's keys, session credentials and tokens, session profiles with their cookies, variables and macros, the OAST token, extension secrets) is encrypted with a key per project, which is wrapped with a key in the operating system's keychain or, where there is none, in an owner-only key file outside the project (`crates/core/src/keys.rs`, `crates/core/src/keychain.rs`, `crates/store/src/vault.rs`); without that key the secrets are locked, never stored unencrypted. No call gives a value back, `oxytalon secrets` lists them by name and forgets them, and a deleted one is overwritten. See [the design](design/Secret%20protection%20at%20rest%20%E2%80%94%20design%20and%20PR%20plan.md). Captured credentials in history can be redacted on export.

**Encrypted projects.** A new project is encrypted as a whole unless `init --no-encrypt` is used, and `oxytalon encrypt` does it for one that exists: the database with SQLite3 Multiple Ciphers (`crates/sqlite`), bodies with AES-256-GCM, under a data key that is wrapped like the key of the secrets. `project.db` is then a small readable file with the wrapped key, the data is in `data.db`. See [the design](design/Encrypted%20projects%20and%20backups%20%E2%80%94%20design%20and%20PR%20plan.md).

**Plugins and checks.** Plugins are sandboxed as described above. Check feeds are signature-verified before install and pinned to a version.

## Crate layout and technology choices

A Cargo workspace. The rule: `core` crates know nothing about any interface, and interface crates contain no logic.

| Crate | Responsibility |
| --- | --- |
| `oxytalon-model` | Flow, finding, scope and job types; API schema; error types |
| `oxytalon-net` | Scope-checked connector, DNS, TLS, upstream proxies |
| `oxytalon-http` | Tolerant HTTP/1.1 codec, HTTP/2 framing, WebSocket, raw and parsed views |
| `oxytalon-proxy` | Listeners, CA and certificate minting, hook pipeline (stage interface; scope is checked around it, not in it) |
| `oxytalon-store` | SQLite schema and migrations, blob store, full-text index, query language |
| `oxytalon-replay`, `-fuzz`, `-scan`, `-crawl`, `-auth` | One crate per tool, each a library over `net`, `http` and `store` |
| `oxytalon-oast` | Out-of-band callbacks: interactsh client and self-hosted listener behind one trait (talks to OAST servers, never to targets) |
| `oxytalon-workflow` | Workflow graph model and interpreter |
| `oxytalon-plugin` | WebAssembly host, capability manifest, plugin interface definition |
| `oxytalon-core` | Wires the above together: job manager, event bus, policy, audit log, hook stages (match-and-replace, intercept queue) |
| `oxytalon-api` | gRPC services, event streams, auth |
| `oxytalon-mcp` | MCP tool definitions mapped onto the API |
| `oxytalon-agent` | Built-in agent loop, provider adapters, context shaping, notebook |
| `oxytalon-cli` | Command-line client and terminal UI |
| `oxytalon-desktop` | Desktop application: a gRPC client with no engine logic (replaces the earlier `web/`) |
| `oxytalon` | The binary: daemon, CLI and one-shot modes |

**Technology candidates**

| Concern | Choice | Why |
| --- | --- | --- |
| Async runtime | tokio | The ecosystem below assumes it |
| HTTP/2 | `h2` at frame level | Needed for race and pseudo-header control |
| HTTP/1.1 outbound | Own codec | Libraries normalise and reject malformed input |
| TLS | rustls, `rcgen` for certificates | Memory-safe; no OpenSSL build dependency; static musl builds stay simple |
| Storage | SQLite (WAL) plus blob files | Single-file project, no server, good enough for millions of flows |
| API | tonic (gRPC); axum only for the MCP HTTP transport | Typed calls and streams for every client, over a local socket or TLS |
| CLI | clap; ratatui for the terminal UI | Standard, well maintained |
| Plugins | wasmtime, component model | Capability sandbox; language-neutral |
| MCP | Hand-written JSON-RPC 2.0 on serde_json (`crates/mcp`) | The tool surface is small (stdio framing, discovery, tool calls, progress, cancellation); writing it keeps the dependency tree small and lets the server track protocol revisions (2026-07-28 and the earlier `initialize` era) directly. Revisit if HTTP transport or OAuth makes an SDK worth it. |
| Browser crawl | Chrome DevTools Protocol client | Drives any Chromium build; optional at runtime |
| Desktop GUI | egui (via eframe), no webview. Decided 3 December 2026 after prototyping; iced is the fallback | One toolchain, and no browser engine whose proxy or certificate handling could interfere. egui exposes laid-out text (line-ending markers, hex-selection mirroring in the exact-bytes editor), an accessibility tree, and visible replacement glyphs. Costs: about 25 fps on machines without GPU acceleration, and its own paste handling to keep CR bytes |

Crate versions and maintenance status should be checked at the start of implementation; this list is a starting point, not a lock file.

**Build targets.** One static binary per platform (Linux x86\_64 and arm64 with musl, macOS, Windows), a packaged desktop app for each, and a small non-root container image for the daemon.

## Comparison with brainproxy

**What brainproxy is.** According to its README (read 1 December 2026), [brainproxy](https://github.com/r4nd0mth1ngs/brainproxy) is a Rust web security toolkit that describes itself as "fast, AI-first". Its main operator is Braintruder, an AI pentesting platform that drives it through a Kali runner. Every feature is a non-interactive CLI command with a JSON envelope; a desktop app for macOS, Linux and Windows uses the same engine; `brainproxy mcp serve` exposes every command as an MCP tool over stdio. It is Apache 2.0, with scan rules ported from OWASP ZAP. The repository showed 188 commits and 8 stars, and the README references releases up to 0.3.9.

**What it already does well.** Feature coverage is broad: intercepting proxy with HTTP/2 and WebSocket, replay, fuzzer, single-packet race attacks, 53 passive and 48 active rules, Nuclei templates, HTTP and browser crawling, API import, login profiles, access-control replay, out-of-band callbacks, and reports in HTML, SARIF, Markdown and JSON. Its scope model (mandatory, checked after DNS resolution, write-once, with a root-owned system file that nothing overrides) is stricter than Burp, Caido or ZAP offer by default. OxyTalon should copy that model and the CLI conventions, and should not claim a feature advantage it does not have.

**The differences, and why they matter**

| Area | brainproxy (as documented) | OxyTalon | Why it matters |
| --- | --- | --- | --- |
| Process model | Separate CLI invocations and a GUI share a capture database; settings reach a running proxy within about a second | One daemon owns state; clients subscribe to an event bus | Live collaboration between a human and an agent needs push, not polling. A held request, a scan's progress or an approval prompt must appear everywhere at once. It also gives one place to enforce budgets and ordering across concurrent operators. |
| Human interface | Installed desktop app; code-signed on Windows from 1.2.0 on, not on macOS | Desktop app that is only a client of the daemon | Both are desktop apps, so this difference is now small. What remains: as documented, brainproxy's app is built on the engine and bundles the CLI, so it works on the machine it runs on. OxyTalon's app can attach to a daemon on a jump host or VPS, and two testers can share one engagement. Its control channel is a local socket or a direct TLS connection and never passes through a browser or the system proxy. |
| Network API | None described beyond stdio MCP | gRPC API with tokens and roles | Integrations (CI, ticketing, a team dashboard, a remote agent) need a stable network contract. Without one, every integration shells out to the CLI on the same host. |
| MCP transport | stdio | stdio and HTTP | stdio requires the agent and the tool on the same machine. HTTP lets the agent run elsewhere, which matters when the tool sits inside a client network and the model does not. |
| AI operator | External (Braintruder); the tool is the hands | External via MCP, plus a built-in agent with pluggable providers, including local models | A built-in agent makes the tool useful without a separate platform, and local-model support matters on engagements where target data may not leave the network. |
| Human-in-the-loop | Destructive actions excluded by default and enabled by flags, decided up front | Runtime approval queue: risky calls pause for a human | Flags are all-or-nothing for a run. A queue lets an agent proceed on safe work and ask for the one DELETE it needs, which is how a supervised junior tester works. |
| Attribution and audit | Not described | Per-flow origin and a hash-chained audit log | When an agent and a human share an engagement, the client will ask who sent a given request. This is also the evidence trail for a report. |
| Agent context | Bounded output with truncation flags | The same, plus summary-first tools and a persistent notebook | Truncation prevents overflow but does not help an agent decide what to look at. Summaries and stored hypotheses make long engagements tractable and reviewable. |
| Extensibility | Local YAML checks, Nuclei templates, signed feed | The same, plus sandboxed WebAssembly plugins and workflows | Declarative checks cannot express stateful logic, custom encodings or new UI. Burp's ecosystem shows that a programmable interface is what makes a proxy last; sandboxing avoids Burp's problem of extensions running with full privileges. |
| Search | Read-only SQL interface | Flow query language used across all interfaces, with SQL as an escape hatch | SQL is powerful but exposes the schema as an interface and is awkward for quick filtering. A small language is easier for humans and safer to hand to an agent. |
| Scope changes | Engagement scope is write-once | Locked engagement scope plus an editable working scope inside it | Write-once is right for the outer boundary. Testers still need to narrow focus during a day's work without starting a new engagement. |

**Where brainproxy is ahead, and will stay ahead for a while**

- It exists, with a working desktop app on three platforms, a ported ZAP rule set, a signed check feed and a release history. OxyTalon's scanner and desktop app start at zero.
- One-shot commands with no daemon are simpler to reason about, to sandbox and to run in a throwaway container. The daemon adds lifecycle, upgrade and authentication problems that brainproxy does not have.
- A stdio-only, no-listener design has a smaller attack surface than a tool with a network API.

**Reading of the gap.** brainproxy is built as hands for an external AI platform, with a GUI for inspection. OxyTalon is designed as a shared workbench where a human and an agent work on the same engagement at the same time, possibly from different machines. If that shared, remote, supervised mode is not needed, brainproxy already covers the brief and building OxyTalon is hard to justify.

## Roadmap and open questions

Phases are ordered by dependency, not dated. Each ends with something usable.

| Phase | Delivers | Proves |
| --- | --- | --- |
| 0. Spine | Model, store, scope-checked connector, daemon, API skeleton, CLI client | The daemon and one-API structure holds; scope cannot be bypassed |
| 1. Proxy | HTTP/1.1 and HTTP/2 interception, CA, history, query language, `flows tail` | Byte-exact capture; throughput and memory targets |
| 2. Manual tools | Intercept, replay, match-and-replace, desktop app for history, intercept and replay | A tester can do a basic assessment in the desktop app |
| 3. AI surface | MCP server, tool annotations, attribution, approval queue, audit log | An external agent can work an engagement under supervision (stdio MCP, attribution, policy, approvals and kill switch done; HTTP transport open) |
| 4. Automation | Fuzzer, race mode, passive rules, YAML and Nuclei checks, reports, one-shot CI mode | Usable in a pipeline (fuzzer and race mode, `--oneshot`, passive checks (ZAP ports), findings and Markdown/HTML/JSON/SARIF reports done; Nuclei-format HTTP templates done as `template_scan` jobs, see docs/TEMPLATES.md; OxyTalon's own YAML check format and a CI baseline mode open) |
| 5. Depth | Active scanner, crawlers, session handling, access-control replay, callbacks | Parity with the automation core of ZAP (done, 2026-12-12: session handling; active scanner with 68 rules ported from ZAP, see docs/CHECKS.md; OAST with interactsh and a self-hosted HTTP listener and out-of-band rules; static crawler and content discovery; access-control replay with horizontal and vertical checks; request smuggling; Param Miner; Auth workbench; DNS OAST listener (2026-12-15). Open: SPA crawler) |
| 6. Platform | WebAssembly plugins, workflows, built-in agent, roles and remote access | The shared-workbench claim (done: per-project modules, workflows, the WebAssembly extension host with SDK and examples, remote access over ssh. Open: built-in agent, roles and tokens, the TLS-and-token listener) |

Putting the AI surface at phase 3, before the scanner, is deliberate: it is the differentiator, and it forces the approval and audit design to be right while the tool is still small.

**Open questions**

- [ ] **Build or contribute?** brainproxy is Apache 2.0 and already has the engine and rules. A daemon mode, HTTP MCP transport and remote attach for its desktop app could be proposed upstream or built as a fork. A new project is justified only if the raw-bytes engine, plugin sandbox and approval model cannot be retrofitted. This should be decided by reading brainproxy's `crates/` layout, not its README.
- [x] **Licence.** Decided 3 December 2026: MIT OR Apache-2.0 (dual). Apache-2.0 code from ZAP and brainproxy can come in with its notices, and brainproxy or anyone else can take OxyTalon code back.
- [ ] **TLS fingerprinting.** Some targets block clients by TLS fingerprint. rustls gives limited control over the ClientHello; matching a browser fingerprint may need a second TLS backend behind a feature flag.
- [ ] **HTTP/3.** Out of scope for the first phases. The flow model should not assume TCP so it can be added.
- [x] **Desktop toolkit.** Decided 3 December 2026: egui, with iced as the fallback. Both candidates built the two hardest views (a 1M-row history table and an exact-bytes editor with hex and diff); see `prototypes/REPORT.md` and its screenshots. egui won on the exact-bytes editor, accessibility and visible missing glyphs; iced renders faster in software and builds smaller binaries. A webview fallback is no longer needed.
- [x] **Remote daemon, first step.** Decided 3 December 2026: the daemon also has to be able to run on a VPS, driven from a Windows, Linux or macOS laptop. The first remote path is SSH, not a new listener: the client runs `ssh -W <remote run/daemon.sock> <host>` and speaks gRPC over ssh's standard input and output. Tested on `windows-latest` with the `ssh.exe` that ships with Windows: `-W` to a remote Unix socket works; `-L` works only with a local TCP port (Windows OpenSSH cannot listen on a local Unix socket, and has no named-pipe forwarding), and a loopback TCP port is open to every local user, so `-L` would need a token check. `ssh -W` opens no port, reuses SSH keys and host verification, and is a third listener/connector pair in `crates/api/src/transport.rs`. The proxy port is forwarded with `ssh -L` as usual. The TLS-and-token listener above stays the plan for shared and agent use. Clients are already written for it: the desktop app reaches the daemon only through one endpoint type, starts a daemon only for a local project, and never reads the project directory (the CA comes from the `CaCertificate` RPC). With a remote daemon, traffic leaves from the VPS's address and the system scope file is the VPS's. Implemented 3 December 2026 (`oxytalon --remote ssh://[user@]host[:port]/path`, the desktop app's remote endpoint, `proxy forward`, the managed browser through its own forward; README "Remote daemon"). Found while testing: OpenSSH clients before 9.4 (Debian 12's 9.2, Ubuntu 22.04's 8.9) accept `-W` with a socket path but forward nothing, so for them the client runs a small `oxytalon bridge` on the remote host that joins ssh's standard input and output to the socket. Remote calls are recorded as `user:NAME@remote`.
- [ ] **Built-in agent scope.** A thin loop over the MCP tools, or a planner with sub-agents? Start thin; the notebook and approval queue are the parts that need to be in the core.
- [ ] **Scanner rules.** Port ZAP rules independently, share brainproxy's port, or rely on Nuclei-format checks first and write active rules only where templates cannot express the test. Status (4 December 2026): the ZAP passive rules are ported (by way of brainproxy), and Nuclei-format HTTP templates run natively (`crates/checks`, adapted from brainproxy; serde-saphyr approved for YAML). Templates outside the supported subset are skipped with a reason. Active rules run as `active_scan` jobs (`crates/active`, ported from ZAP's ascanrules by way of brainproxy). Status (12 December 2026): 68 active rules are ported, and the rules ZAP has that are not are listed with their reasons in `zap-sync.json` and docs/CHECKS.md. Extensions can add active rules of their own. In practice this question is settled: ZAP ports for both passive and active rules, Nuclei templates for what they express.

## Sources

- [brainproxy repository and README](https://github.com/r4nd0mth1ngs/brainproxy), read 1 December 2026. All statements about brainproxy come from this page; its source code was not reviewed.
- Descriptions of Burp Suite, Caido and ZAP are from general knowledge of those tools and were not re-verified for this document.
