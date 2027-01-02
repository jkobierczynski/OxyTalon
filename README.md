<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/oxytalon-logo-dark.svg">
    <img src="docs/oxytalon-logo.svg" alt="OxyTalon" width="420">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/jkobierczynski/OxyTalon/releases"><img src="https://img.shields.io/github/v/release/jkobierczynski/OxyTalon?style=for-the-badge&label=release&color=2b6cb0" alt="Latest release"></a>
  <a href="https://github.com/jkobierczynski/OxyTalon/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/jkobierczynski/OxyTalon/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/Rust-1.97-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.97"></a>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-555?style=for-the-badge" alt="Linux | macOS | Windows">
  <a href="#licence"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue?style=for-the-badge" alt="MIT OR Apache-2.0"></a>
  <a href="docs/FEATURES.md#ai-agents-mcp"><img src="https://img.shields.io/badge/MCP-ready-8a2be2?style=for-the-badge" alt="MCP ready"></a>
</p>

<p align="center">
  <b>A web security testing platform in Rust, in the class of Burp Suite, Caido and OWASP ZAP,<br>built so people and AI agents work under the same scope, limits and audit trail.</b>
</p>

<p align="center">
  <a href="docs/FEATURES.md">Features</a> ·
  <a href="https://jkobierczynski.github.io/OxyTalon/">Documentation</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="docs/design.md">Design</a>
</p>

## Why OxyTalon

- **One daemon, one API, three equal clients.** A long-running daemon owns all state and exposes one typed gRPC API. The CLI, the desktop app and the MCP server are all clients of it: nothing a person can do is unavailable to a script or an agent.
- **Scope at the socket.** Every outbound connection goes through one connector that checks scope on the resolved IP address, below every interface. No tool, rule, extension or agent can send around it.
- **Agents under supervision.** AI agents get an approval queue that shows the exact bytes, per-agent budgets, a kill switch and attribution in an append-only, hash-chained audit log.
- **Byte-exact.** Requests and responses are kept and replayed as they were on the wire, with decoded views alongside, never instead.
- **Self-contained.** A static CLI and a native desktop app for Linux, macOS and Windows. No JVM, no Electron, no cloud service.

## Screenshots

[![History with highlights, extracted values and the Inspector](docs/screenshots/desktop/history-highlights.png)](docs/screenshots/desktop/history-highlights.png)

<p align="center"><i>History: rows coloured by the Highlighter, the values each flow gave away, and the Inspector listing parameters, cookies and headers.</i></p>

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/sitemap.png"><img src="docs/screenshots/desktop/sitemap.png" alt="Site map"></a>
<br><b>Site map</b>. Hosts and paths coloured by scope; scan a subtree from here.
</td>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/findings-list.png"><img src="docs/screenshots/desktop/findings-list.png" alt="Findings"></a>
<br><b>Findings</b>. Passive and active results with evidence, remediation and triage status.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/replay-diff.png"><img src="docs/screenshots/desktop/replay-diff.png" alt="Replay and diff"></a>
<br><b>Replay and diff</b>. Exact-bytes editor, resend, and an A/B diff of any two responses.
</td>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/fuzzer-results.png"><img src="docs/screenshots/desktop/fuzzer-results.png" alt="Intruder"></a>
<br><b>Intruder</b>. Four attack types, live results with what differs from the baseline, and the exact request and response of each.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/agent-pending.png"><img src="docs/screenshots/desktop/agent-pending.png" alt="Agent approvals"></a>
<br><b>Agent approvals</b>. An AI agent's request held with its exact bytes until a person decides.
</td>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/highlighter.png"><img src="docs/screenshots/desktop/highlighter.png" alt="Highlighter & Extractor"></a>
<br><b>Highlighter & Extractor</b>. Regex rules colour History and collect secrets, emails and endpoints.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/transform.png"><img src="docs/screenshots/desktop/transform.png" alt="Transform tags"></a>
<br><b>Transform tags</b>. Nested encoding tags expanded at send time, with a live preview.
</td>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/dashboard.png"><img src="docs/screenshots/desktop/dashboard.png" alt="Dashboard"></a>
<br><b>Dashboard</b>. Everything OxyTalon sends, by people and agents, in one filtered list, findings at a glance, and shared rate and concurrency pools.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/project-recovery-key.png"><img src="docs/screenshots/desktop/project-recovery-key.png" alt="Encrypted projects"></a>
<br><b>Encrypted projects</b>. New projects are encrypted on disk. Make a recovery key and a backup from the Project view.
</td>
<td width="50%" valign="top">
<a href="docs/screenshots/desktop/project-unlock.png"><img src="docs/screenshots/desktop/project-unlock.png" alt="Unlocking a project"></a>
<br><b>Unlocking a project</b>. A project under a passphrase shows nothing until you give it, or the recovery key.
</td>
</tr>
</table>

Every view has screenshots in [docs/screenshots/desktop/](docs/screenshots/desktop/).

## What's inside

Each module links to its section in **[docs/FEATURES.md](docs/FEATURES.md)**, which has the full details and commands.

### 🛰️ Proxy and traffic

| Module | What it does |
| --- | --- |
| [**Proxy & History**](docs/FEATURES.md#flows) | HTTP proxy, CONNECT with TLS interception and SOCKS5 on one port; HTTP/1.1 and HTTP/2; every exchange stored byte-exact and searchable with a query language. |
| [**Intercept**](docs/FEATURES.md#intercept) | Hold, edit, forward or drop requests, responses and WebSocket messages, with rule tables deciding what is held. |
| [**Match & replace**](docs/FEATURES.md#match-and-replace) | Rewrite rules on heads, headers, bodies and parameters, with presets; decoded bodies handled. |
| [**Proxy settings**](docs/FEATURES.md#proxy-settings) | Named listeners, CA import/export, logging filters, response modification, HTTP version forcing, upstream proxies, TLS pass-through, client certificates, PwnFox container colours. |
| [**WebSockets**](docs/FEATURES.md#websockets) | Captured, intercepted, rewritten, resent and fuzzed. |
| [**Site map**](docs/FEATURES.md#site-map) | Hosts and paths built from traffic, coloured by scope. |
| [**Isolated browser**](docs/FEATURES.md#isolated-browser) | The managed browser inside a sandbox without your files or network, for targets that may attack the browser (Linux). |
| [**Managed browser**](docs/FEATURES.md#managed-browser) | A throwaway Chromium profile wired to the proxy, trusting only the project's leaf key. Shows which code sent each request, risky page code as it runs, and an open page's storage and console; pauses a page before a request leaves. |

### 🛠️ Manual testing

| Module | What it does |
| --- | --- |
| [**Replay**](docs/FEATURES.md#replay) | Byte-exact resend with versions, redirects, connection reuse and diffs; sessions in collections, past sends apart from the draft, a payload library in the right-click menu. |
| [**Decoder**](docs/FEATURES.md#decoder) | URL, base64, hex, HTML, JS (beautifier included), compression, JWT and SHA-2 chains, with smart decode. |
| [**Transform tags**](docs/FEATURES.md#transform-tags) | 70 Hackvertor-style tags (`<@base64>…</@base64>`) expanded in Replay, Fuzzer and race sends. |
| [**Comparer**](docs/FEATURES.md#comparer-response-differential-analysis) | Word and structure diffs with dynamic values masked, across flows and identities. |
| [**Sequencer**](docs/FEATURES.md#sequencer-token-randomness) | Token capture and randomness analysis (bit-level tests, FIPS 140-2). |
| [**Session handling**](docs/FEATURES.md#session-handling-csrf-tokens-cookie-jar-macros) | Cookie jar, macros, CSRF tokens, bearer/API-key/OAuth 2 credentials, HMAC and AWS SigV4 signing, and a session check that logs in again. |
| [**Auth workbench**](docs/FEATURES.md#auth-workbench-jwt-oauth-20-oidc-saml) | JWT attacks, OAuth/OIDC and PKCE checks, SAML signature verification and XSW, `redirect_uri` bypass scan. |

### 🎯 Scanning and attacks

| Module | What it does |
| --- | --- |
| [**Intruder (fuzzer) & race**](docs/FEATURES.md#fuzzer-and-race-mode) | Sniper, battering ram, pitchfork, cluster bomb in attack tabs; generated payloads, per-set processors, grep payloads, recursive grep, redirects; rate-limit retries and `fuzz continue`; response clustering; last-byte and HTTP/2 single-packet races; attacks scripted in JavaScript (Turbo Intruder style). |
| [**Dashboard & resource pools**](docs/FEATURES.md#fuzzer-and-race-mode) | Everything OxyTalon sends in one filtered list (jobs and single sends, by people and agents), findings at a glance, and named concurrency and rate budgets shared between jobs. |
| [**Active scanner**](docs/FEATURES.md#active-scanning) | 69 rules (SQLi, XSS, SSTI, XXE, SSRF, command injection, JWT, CORS, a payload-free backslash differential rule, …) with policies, intrusive opt-in and verification of every finding; scans behind a login and logs in again mid-scan; tells a WAF's answer from the target's. [Measured accuracy](docs/SCANNER_APPS.md). |
| [**Templates**](docs/FEATURES.md#templates-nuclei-format) | Nuclei-format HTTP templates from directories you choose, also behind a login. |
| [**Upload scanner**](docs/FEATURES.md#upload-scanner) | What a server does with an uploaded file: served active, stored outside its folder, executed, XXE, SSRF; confirmed only by a callback. |
| [**Request smuggling**](docs/FEATURES.md#request-smuggling) | 25 techniques: CL.TE, TE.CL, TE.TE obfuscations, CL.0, 0.CL, client-side desync, HTTP/2 downgrade. |
| [**DOM security**](docs/FEATURES.md#dom-security) | DOM XSS, client-side open redirect, prototype pollution and postMessage handlers, confirmed in a headless browser with harmless markers. |
| [**Access control**](docs/FEATURES.md#access-control-comparison) | Replay as other identities: horizontal IDOR and vertical escalation, with a verdict matrix. |
| [**Collaborator (OAST)**](docs/FEATURES.md#out-of-band-testing-oast) | interactsh or self-hosted callbacks tied to the request that caused them. |
| [**Collaborator Everywhere**](docs/FEATURES.md#collaborator-everywhere) | Inject an OAST payload into trust headers of proxied traffic and tie any callback back to the flow and header, catching blind SSRF in the background. |

### 🔭 Discovery and attack surface

| Module | What it does |
| --- | --- |
| [**Crawler**](docs/FEATURES.md#crawler) | Links, forms, `robots.txt` and sitemaps; a headless-browser crawler for JavaScript applications that clicks through screens and logs in again mid-crawl. |
| [**Content discovery**](docs/FEATURES.md#content-discovery) | Wordlist discovery of files, backups, routes and parameters, with false-positive clustering. |
| [**Param Miner**](docs/FEATURES.md#param-miner-hidden-inputs) | Hidden query, body, JSON, header and cookie inputs; names learned from traffic; cache-key (poisoning) analysis. |
| [**API import**](docs/FEATURES.md#api-import-openapi-swagger-har-postman-graphql) | OpenAPI, Swagger, HAR, Postman, GraphQL and gRPC (`.proto`) as ready-to-scan requests. |
| [**API security workbench**](docs/FEATURES.md#api-security-workbench) | Stored API models (imported or inferred from traffic), coverage and conformance, undocumented endpoints, an authorization matrix (BOLA, BFLA, missing authentication), GraphQL and gRPC testing. |
| [**JS Miner**](docs/FEATURES.md#js-miner) | Endpoints, parameters, secrets, DOM XSS sinks and source maps from every script seen; bundles split into modules, obfuscated strings decoded. |
| [**Components and CVEs**](docs/FEATURES.md#components-and-cves) | Names the libraries, frameworks and server software in traffic and lists the published advisories of their versions; a version match is never a confirmed vulnerability, a check that works is. |

### 📋 Findings and evidence

| Module | What it does |
| --- | --- |
| [**Passive checks & reports**](docs/FEATURES.md#passive-checks-findings-and-reports) | 71 passive checks (ZAP ports and OxyTalon's own), deduplicated findings, scan-to-scan diff, HTML, Markdown, JSON and SARIF reports. |
| [**Verification & retest**](docs/FEATURES.md#verification-suppression-and-retest) | Every finding tiered confirmed, likely, tentative or refuted; suppression rules; retest jobs; proofs to reproduce by hand; reports by tier. |
| [**Highlighter & Extractor**](docs/FEATURES.md#highlighter--extractor) | Regex rules colour History and keep the values they match. |
| [**Notes**](docs/FEATURES.md#notes) | A notebook in folders whose notes link to requests, Replay sessions and findings, and show beside them; pasted screenshots and code snippets, Markdown export. |
| [**Organizer**](docs/FEATURES.md#organizer-structured-investigation) | Collections, tags, notes and links for evidence; export to Markdown or JSON. |
| [**Logger**](docs/FEATURES.md#logger-traffic-observability) | One live timeline for the whole team: everything the daemon did, every call of an AI agent and the server's own log, with a trace from request to finding. |
| [**Project search**](docs/FEATURES.md#project-search) | One search over traffic, findings, workflows, jobs and more: lists of every comment, script, link or parameter, references to a URL, CSV export, saved searches and alerts. |

### 🤖 AI agents

| Module | What it does |
| --- | --- |
| [**MCP server**](docs/FEATURES.md#ai-agents-mcp) | 221 tools for Claude Code, Codex, Cursor or any MCP client, with bounded results. |
| [**Agent policy**](docs/FEATURES.md#approvals-and-agent-policy) | Ask or auto mode, approval queue with exact bytes, hourly budgets, kill switch; every action attributed and audited; text from targets marked as untrusted, and a passphrase lock for agents that share your account. |
| [**Accounts for agents**](docs/FEATURES.md#ai-agents-mcp) | An agent with a shell gets an account of its own on Linux, macOS or Windows: it reaches the project over MCP only, and its network is closed except for the hosts you list. |

### 👥 Teams and secrets

| Module | What it does |
| --- | --- |
| [**People of a team**](docs/FEATURES.md#people-of-a-team) | Several people in one project, over SSH, each as viewer, tester or lead, with a proxy listener, an Intercept queue and AI agents of their own; nobody overwrites another's newer version. |
| [**Stored secrets**](docs/FEATURES.md#stored-secrets) | Passwords, tokens, session profiles and CA keys encrypted with a key in the system's keychain, a key file or under a passphrase; new projects are [encrypted as a whole](docs/FEATURES.md#encrypted-projects), with a recovery key and encrypted backups; exports hide credentials unless you include them. |

### 🧩 Modules and extensibility

| Module | What it does |
| --- | --- |
| [**Modules**](docs/FEATURES.md#modules) | Every feature switched per project; intrusive ones start off. |
| [**Workflows**](docs/FEATURES.md#workflows) | JSON step programs: send, extract, decode, branch, loop, raise findings, run tools and shell commands; a visual graph editor, a step debugger, a starter library of 42, and event-triggered background runs. |
| [**Stepper**](docs/WORKFLOWS.md#request-chains-stepper) | Chain requests: read a token from one answer, use it in the next; saved as a workflow. |
| [**External tools**](docs/FEATURES.md#external-tools) | Pipe a message or a selection through a command-line program and back (Piper style); off until you allow it, never for agents. |
| [**Console**](docs/FEATURES.md#workflows) | Stream a shell command's output live in the app or from a workflow step (person-only, off by default). |
| [**Playbooks**](docs/FEATURES.md#playbooks) | Chains of jobs (crawl, discovery, mining, scans, API tests, report) under one approval, with four built in. |
| [**Extensions & marketplace**](docs/FEATURES.md#extensions-webassembly) | Sandboxed WebAssembly components: checks, hooks, active rules, commands and views; signed bundles from a registry with a desktop marketplace; Rust SDK and eleven examples. |
| [**Desktop app**](docs/FEATURES.md#the-desktop-app) | egui app with dark and light themes, syntax colours, per-pane zoom, find bars, a selection menu, an Inspector and keyboard navigation everywhere; shortcuts, both menu bars and themes are yours to change. |
| [**Remote daemon**](docs/FEATURES.md#remote-daemon-hostingervps) | Run the daemon on a VPS and drive it over ssh from any client. |

## Install

Download the archive for your platform from [Releases](https://github.com/jkobierczynski/OxyTalon/releases), together with `SHA256SUMS`.

| Platform | Archive | Contents |
| --- | --- | --- |
| Linux x86_64 | `oxytalon-VERSION-linux-x86_64.tar.gz` | `oxytalon` (static, musl: no dependencies, also for a VPS), `oxytalon-desktop` (glibc 2.35+) |
| Linux arm64 | `oxytalon-VERSION-linux-aarch64.tar.gz` | the same for aarch64 |
| macOS Apple silicon | `oxytalon-VERSION-macos-aarch64.tar.gz` | `oxytalon`, `OxyTalon.app` (macOS 11+) |
| macOS Intel | `oxytalon-VERSION-macos-x86_64.tar.gz` | the same for x86_64 |
| Windows x86_64 | `oxytalon-VERSION-windows-x86_64.zip` | `oxytalon.exe`, `oxytalon-desktop.exe` (no console window) |

```
tar -xzf oxytalon-VERSION-linux-x86_64.tar.gz && cd oxytalon-VERSION-linux-x86_64
./oxytalon --project ~/engagements/acme init
./oxytalon-desktop --project ~/engagements/acme
```

Keep `oxytalon` and the desktop app together: the app starts the daemon with the `oxytalon` next to it (else the one on `PATH`).

<details>
<summary><b>Verifying the download, first launch on macOS and Windows, releases</b></summary>

**Verify** the download before you run it. This proves that this repository's release workflow built the file from the source of that version, on any system (with the [GitHub CLI](https://cli.github.com), signed in):

```
gh attestation verify oxytalon-VERSION-windows-x86_64.zip --repo jkobierczynski/OxyTalon --signer-workflow jkobierczynski/OxyTalon/.github/workflows/release.yml --source-ref refs/tags/vVERSION
```

`SHA256SUMS` shows that a download is complete (`sha256sum -c SHA256SUMS --ignore-missing`, on macOS `shasum -a 256 -c`). [Check a download](docs/RELEASES.md#check-a-download) has every check step by step: Windows, code signatures, and a whole release at once. Each release from 1.0.0 on also has an SBOM per archive (`.cdx.json`, CycloneDX) and a `BUILDINFO.json` to [reproduce the build](docs/RELEASES.md#reproduce-a-build).

`README.txt` in the archive says whether its programs are code-signed. Where they are not, the first launch asks:

- **macOS** (Gatekeeper): a downloaded app or binary is blocked with "cannot be opened" or "Apple could not verify ...". Either remove the quarantine flag once with `xattr -dr com.apple.quarantine oxytalon OxyTalon.app`, or try to open it, then go to System Settings > Privacy & Security and click **Open Anyway** (on macOS 14 and older, right-click the app and choose **Open**). Without a Developer ID the binaries carry an ad-hoc signature only.
- **Windows** (SmartScreen): "Windows protected your PC". Releases after 1.1.0 are signed, and **More info** must then name `Open Source Developer Jurgen Kobierczynski` as the publisher; the warning can stay until enough people have run a new version. Click **More info**, then **Run anyway**. Or clear the download mark first: `Get-ChildItem .\*.exe | Unblock-File`.
- **Linux**: nothing to confirm. The desktop app loads its display libraries at run time; a desktop installation has them. Otherwise, on Debian or Ubuntu: `sudo apt install libgl1 libegl1 libxkbcommon-x11-0 libxcursor1 libxrandr2 libxi6 libwayland-client0 libwayland-egl1`.

**Releases (maintainers).** Set the version in `Cargo.toml`, merge, push a tag `vVERSION` on `main`, then review and publish the draft release that the workflow creates. [docs/RELEASES.md](docs/RELEASES.md) explains the workflow, testing it without a release, and how to switch on code signing.

</details>

**Build from source:** Rust 1.97 (pinned in `rust-toolchain.toml`), no system `protoc` or OpenSSL needed. `cargo build --release` gives `target/release/oxytalon` and `target/release/oxytalon-desktop`. Platform notes are in [Windows notes](docs/FEATURES.md#windows-notes).

## Quick start

```
export OXYTALON_PROJECT=~/engagements/acme        # a project is a directory
oxytalon init
oxytalon engagement new --name acme --allow '*.acme.test' --deny admin.acme.test
oxytalon browser --url https://www.acme.test/     # a managed browser through the proxy
oxytalon flows query 'host:www.acme.test AND status>=500'
oxytalon modules enable scanner.active          # intrusive modules start off
oxytalon active scan --subtree www.acme.test --dry-run
oxytalon report --format html --out report.html
```

Connect an AI agent (any MCP client works the same way):

```
claude mcp add oxytalon -- oxytalon --project ~/engagements/acme mcp
```

If the AI can also run commands, give it [an account of its own](https://jkobierczynski.github.io/OxyTalon/agents.html#agent-account), so that it cannot approve its own actions. Where that is not possible, `oxytalon lock set` (or the desktop app's Agent view) puts [a passphrase](https://jkobierczynski.github.io/OxyTalon/agents.html#agent-lock) on what only you may do.

More in [Getting started](docs/FEATURES.md#getting-started) and the [documentation site](https://jkobierczynski.github.io/OxyTalon/).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in OxyTalon by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

Code taken from Apache-2.0 projects keeps its original licence notice and attribution in the files it lands in, and [NOTICE](NOTICE) lists them: the passive scan rules and data files are ported from OWASP ZAP's add-ons (zap-extensions, Apache-2.0) by way of brainproxy (Apache-2.0), and the vulnerable JavaScript library database is Retire.js's (Apache-2.0), and the template engine in `crates/checks` is adapted from brainproxy (Apache-2.0), and the active scan rules in `crates/active` are ported from ZAP's ascanrules by way of brainproxy (both Apache-2.0). The few nuclei-templates used as test fixtures are MIT (ProjectDiscovery) and keep their licence file and source commit. OxyTalon as a whole stays MIT OR Apache-2.0.

## Responsible use

OxyTalon sends attack traffic. Use it only against systems you are authorised to test. The scope engine exists to keep you, and any agent you run, inside that authorisation.
