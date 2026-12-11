# OxyTalon — Modular Plugin System Design

Dec 8, 2026 · @Jurgen Kobierczynski

## Summary

OxyTalon gets two kinds of modules: **built-in modules** (Rust, compiled in, switchable per project and per build) and **extensions** (WebAssembly components, installed at runtime, sandboxed by capability). The enforcement plane (connector, scope, policy, audit, store) is never a module.

- **Optional modules:** yes for the tool suites (active scanner, templates, crawler, discovery, sequencer, comparer, OAST, importers, managed browser), but as built-in modules behind one `Module` trait and Cargo features, not as dynamically loaded binaries. Rust has no stable ABI, and these modules need deep engine access. Rewriting them as WebAssembly would cost months and slow the scanner for no safety gain, since they are our own code.
- **Languages:** first-party modules are Rust. Extensions can be written in any language with a component toolchain today: Rust (stable), JavaScript/TypeScript, Python, Go (TinyGo), C/C++ and C# (pre-release). Java, Kotlin, Ruby and Swift cannot build components yet. No-code options stay: YAML and Nuclei checks, and workflows.
- **GUI impact:** the desktop's fixed list of 19 views becomes a registry filled from what the connected daemon reports. A remote daemon may have different modules, so the GUI asks rather than assumes. Context menus ("Send to …") and settings become registries too, and a new Extensions view manages installs and permissions.
- **Module GUI:** extensions run in the daemon, possibly on another machine, so they never draw pixels. They describe UI declaratively and the desktop renders it with egui: settings forms, their own tab, message-editor tabs (for example a JWT or protobuf view), context-menu actions, History columns and findings. Arbitrary HTML or custom drawing is out, consistent with the no-webview decision.

This design keeps the rules in `AGENTS.md`: one outbound path, one API, every state change audited, no new dependency without approval (wasmtime and wit-bindgen were approved on 8 December 2026).

## Goals and non-goals

**Goals**

- Third parties can add checks, payload generators, message views and small tools without forking OxyTalon.
- A faulty or hostile extension cannot crash the daemon, read files, reach out-of-scope hosts or skip approval and audit.
- Every extension capability shows up in the desktop app, the CLI and MCP alike, so the one-API rule still holds.
- Built-in tool suites can be switched off per project (less noise, smaller attack surface) and left out of a build (smaller CI binary).
- The module API is versioned from day one, so an extension built for 0.1 keeps loading in later 0.x releases where possible.

**Non-goals**

- Loading native `.so`, `.dll` or `.dylib` plugins.
- Running Burp (Java, Montoya API) or Caido extensions.
- Extensions that draw their own pixels, embed HTML or ship a webview.
- Extensions that replace the connector, scope engine, policy or audit log.
- A public extension marketplace. Installing from a file or URL with a pinned hash is enough for now.

## Extension points

Modules plug in at seven points. Each already exists inside the engine, so this mostly means giving each a stable, capability-checked interface.

| Extension point | Where it hooks in today | What a module can do | Capability needed |
| --- | --- | --- | --- |
| Traffic hook | `oxytalon_proxy::pipeline::Stage` (after match-and-replace, before intercept) | Observe, modify, hold or drop a request or response, WebSocket messages later | `flows.read`, `flows.modify` |
| Passive check | Passive scanner over every stored flow | Raise findings from a flow, with evidence ranges | `flows.read`, `findings.write` |
| Active rule | `crates/active` rule set, run as a job | Build attack requests per insertion point, judge responses, use OAST payloads | `send`, `findings.write`, `oast` |
| Payload generator and processor | Fuzzer payload sets and processors | Produce payloads or transform them (encode, hash, sign) | none |
| Command | A new API action, run as a job when it sends | A small tool of its own, e.g. a GraphQL batcher or a JWT forger | depends on what it calls |
| Importer and exporter | `crates/import`, report formats | Turn a file into seed flows, or findings into a report | `flows.write` |
| Event subscriber | Event bus and Logger timeline | React to new flows, findings, jobs or OAST callbacks | `events.read` |

Every send from a module goes through `oxytalon_net::Connector`, is recorded as a flow with component `ext:<id>` (or the built-in module's name), counts against the caller's budget and lands in the Logger timeline. A command called by an agent gets the risk class its manifest declares, so it hits the same approval queue as a built-in tool.

## Runtime tiers and languages

There are four ways to extend OxyTalon, from least to most powerful. Each has its own trust level.

| Tier | Runs where | Language | Trust | Use for |
| --- | --- | --- | --- | --- |
| Declarative checks | Daemon, existing template engine | YAML, Nuclei format | Data only | Most passive and simple active checks |
| Workflows | Daemon, workflow interpreter | No code (stored graphs) | Data only | Glue: decode, transform, send, branch, raise finding |
| Extensions | Daemon, wasmtime sandbox | Any language that builds a WebAssembly component | Untrusted; only granted capabilities | Stateful checks, custom encodings, message views, small tools |
| Built-in modules | Daemon, native code | Rust | Trusted, reviewed in this repository | Our own tool suites, where speed and deep engine access matter |

Scripts and bots outside the daemon (CI jobs, notebooks, a team dashboard) are clients, not modules. They use gRPC or MCP from any language, and the generated protobuf stubs are their SDK.

**Extension runtime.** wasmtime with the component model, WASI 0.2 and a WIT package `oxytalon:extension@0.1.0`. No WASI filesystem, sockets or environment are linked in, so a component has no ambient access at all. Each call runs with a memory cap (64 MiB by default), epoch-based time limits (50 ms for a traffic hook, longer for jobs) and fuel accounting. A trap or timeout makes the hook pass the message unchanged and logs it. After 5 faults in a minute the extension is suspended and the desktop shows why. Component instances are pooled, so a passive check over every flow does not pay instantiation per call.

**Language support** (from [wasi.dev/languages](https://wasi.dev/languages), read 8 December 2026):

| Language | Toolchain | State | Our support |
| --- | --- | --- | --- |
| Rust | `wasm32-wasip2` target, `wit-bindgen` | Stable (Tier 2) | First-class: SDK crate, templates, examples |
| JavaScript, TypeScript | `jco` / ComponentizeJS | Works for WASI 0.2 | Template and examples; larger binaries (bundled engine) |
| Python | `componentize-py` | Works for WASI 0.2 | Template and examples; large binaries, slower start |
| Go | TinyGo, `go-modules` | Works; upstream Go only builds WASI 0.1 modules | Template |
| C, C++ | `wasi-sdk` + `wasm-tools component new` | Works | Documented, no template |
| C# | `componentize-dotnet` | Pre-release | Documented as experimental |
| Java, Kotlin, Ruby, Swift, Zig | none for components yet | Planned or in progress | Not supported |

Recommendation: Rust for checks that run on every flow, TypeScript or Python for tools and views where start-up time matters less. WASI 0.3 (native async) is still landing outside Rust, so the 0.1 interface targets WASI 0.2 and uses explicit polling for long calls; a 0.2 interface can move to 0.3 later.

**Why not native plugins.** Rust has no stable ABI, so a `.so` must be built with the exact compiler and crate versions of the host. A native plugin also runs with full privileges, which is the Burp problem the design set out to avoid. Built-in modules get the speed of native code without either problem, because they are compiled with the host.

## Which current modules become optional

Ten of the 25 workspace crates should become optional built-in modules; the rest stay core. The line is simple: anything that enforces safety or that every other tool depends on stays core, and every tool suite a tester can live without on a given engagement becomes a module. None of them should be rewritten as an extension.

| Crate | Lines of Rust | Decision | Why |
| --- | --- | --- | --- |
| `model`, `net`, `store`, `core`, `api`, `http`, `proxy`, `winsec` | 61,600 | Core | Enforcement plane, storage and the wire. Never optional. |
| `replay`, `session`, `codec`, `fuzz` | 10,300 | Core | Manual loop that History, Intercept and every scanner build on |
| `mcp` | 6,800 | Core | An interface, not a tool; off unless started |
| `active` | 22,800 | Module `scanner.active` | Largest crate; intrusive; not wanted on passive-only engagements |
| `scan` (ZAP passive rules) | 20,500 | Module `scanner.passive` | Noise and CPU on every flow; some testers want only their own rules |
| `checks` (YAML, Nuclei) | 5,600 | Module `checks` | Template feeds are a separate trust decision |
| `oast` | 2,300 | Module `oast` | Opens a listener or talks to a third-party server |
| `crawl` | 1,400 | Module `crawl` | Self-contained job |
| `discover` | 2,100 | Module `discover` | Self-contained job, heavy traffic |
| `sequencer` | 1,800 | Module `sequencer` | Self-contained analysis |
| `compare` | 2,300 | Module `compare` | Self-contained analysis; used by fuzz clustering, so fuzz falls back to status grouping when it is off |
| `import` | 3,200 | Module `import` | Each format (HAR, OpenAPI, Postman, GraphQL) registers separately |
| `browser` | 1,700 | Module `browser` | Needs a local Chromium; useless on a headless jump host |

What "optional" means in practice:

1. **Build time.** Each module is a Cargo feature of the `oxytalon` binary, all on by default. A CI image can build with `--no-default-features --features checks,import` and ship a smaller binary with no listener code in it.
2. **Run time.** Each module can be enabled or disabled per project (`oxytalon modules list|enable|disable`, an audited `modules.set`). A disabled module registers no API actions, MCP tools, views or hooks. A new project starts with every module on except the active scanner, OAST and discovery, which a person enables during setup or later. The engagement record notes which modules were on, so a report can say the active scanner never ran.
3. **Code.** Each module implements one `Module` trait in `core`: `id()`, `version()`, `register(&mut Registry)` (actions, hooks, jobs, views, settings schema) and `shutdown()`. The engine wires modules through this registry instead of by name. Extensions register through the same registry via a WebAssembly adapter, so the GUI, CLI and MCP treat both kinds alike.

The benefit is real but moderate: cleaner boundaries, a smaller attack surface per engagement and smaller CI builds. The cost is one refactor of `core` and the API. It is worth doing **before** the WebAssembly host, because the registry is what the host plugs into.

## Manifest, versioning and permissions

An extension is a bundle: one `.wasm` component plus `oxytalon-extension.toml`. The daemon reads the manifest, shows the requested capabilities, and links only the host functions those capabilities grant.

```toml
[extension]
id = "jwt-tools"
version = "0.2.1"
api = "oxytalon:extension@0.1"   # semver range of the host interface
authors = ["…"]
license = "MIT"

[capabilities]
flows = "read"            # read | modify
findings = "write"
send = { budget = 200 }   # in-scope only, via the connector
storage = true            # per-project key-value, 10 MiB
secrets = ["jwt-wordlist-key"]   # named secrets a person grants

[[command]]
name = "forge"
risk = "send"             # read | send | destructive -> agent approval class
params = "schemas/forge.json"

[[view]]
kind = "message-tab"
title = "JWT"
when = 'req.header~"Bearer ey"'   # flow query language
```

The WIT package is split into small interfaces so a component imports only what it uses: `flows`, `findings`, `http-send`, `oast`, `storage`, `events`, `log`, and `ui` for views. The component exports whichever of `traffic-hook`, `passive-check`, `active-rule`, `payload-generator`, `command` and `view` it implements.

**Versioning.** The host interface follows semver. Within 0.x, a minor release may add functions and record fields; a component built for 0.1 keeps loading on a 0.2 host through an adapter until 1.0. The daemon refuses a bundle whose `api` range it cannot satisfy, with a clear error. Built-in modules are versioned with the workspace and need no range.

**Permissions.**

- Installing, enabling and granting capabilities are admin actions, audited as `extension.install`, `extension.enable` and `extension.grant`. An agent token can never install or grant; it can only call commands of enabled extensions, under its approval policy.
- An update that asks for a new capability is installed disabled until a person grants it.
- Bundles are pinned by SHA-256 in the project. Signature checking reuses the signed check feed's keys. Whether a module or bundle may be loaded at all is set per module by the project administrator, in a protected loadable list that also says whether unsigned bundles are allowed. Only an admin-role caller can change it (audited as modules.loadable); agent, operator and viewer tokens cannot, and the MCP server never runs with the admin role. Loading and unloading within that list stays a normal action.
- Extensions are per project. They are selected during project setup and can be loaded or unloaded at any time afterwards. Unloading keeps the extension's stored data, flows and findings, so loading it again continues where it stopped. Copying a project directory carries its extensions, grants and data with it.
- Target responses reach an extension as untrusted bytes. Nothing an extension returns can change scope, policy or approvals, which keeps the prompt-injection rule intact.

## Effect on the desktop GUI

The desktop app stays a thin egui client, but it stops hard-coding what the daemon can do. Today `View` in `crates/desktop/src/app.rs` is a fixed enum of 19 views, and the app links the `compare` and `sequencer` crates directly. Both assumptions break once modules are optional or the daemon is remote with a different build.

Changes, in the order they are needed:

1. **Capability handshake.** On connect, the app calls a new `GetModules` RPC: built-in modules and extensions, their versions, views, actions and settings schemas. A `modules_changed` event updates this live when someone enables or installs something.
2. **View registry.** The tab bar is built from that list. Built-in views keep their hand-written egui code but appear only when their module is on; extension views go through the declarative renderer described in the next section. Saved layouts skip views that are missing and keep them for when they return.
3. **Action registry.** "Send to Comparer", "Active scan…", "Crawl from here…" and similar menu items on History, Site map and Findings come from registered actions, filtered by a flow query, instead of fixed menu code.
4. **No engine logic in the client.** The Comparer and Sequencer views link their analysis crates for local work (pasted tokens, pasted text). Those calls move behind the API so the views work against any daemon: `AnalyzeTokens` exists already, and a text-compare RPC is new.
5. **Extensions view.** A new view under Project: installed extensions, version and source hash, requested versus granted capabilities, enable or disable, recent faults and log lines, and install from file.
6. **Origin everywhere.** History, Findings and the Logger already show the component that sent a flow; extension components show as `ext:<id>` with the extension's name, so a tester can filter out one noisy extension.

The CLI and MCP get the same registry for free: `oxytalon ext <id> <command> --param …` and one MCP tool per extension command, named `ext_<id>_<command>`, with its JSON schema taken from the manifest. The TUI shows extension views in a text-only rendering.

## GUI possibilities for modules

Extensions describe their UI as data and the desktop draws it. This follows from where they run: inside the daemon, which may be on a jump host while the GUI is on a laptop. The same description also renders in the TUI and can be summarised for an agent, so a GUI feature is never GUI-only.

**Contribution points**

| Contribution point | Where it appears | Example |
| --- | --- | --- |
| Settings page | Extensions view, from the manifest's JSON schema | Wordlist choice, thresholds, API keys as granted secrets |
| Message tab | Next to Raw, Pretty and Hex in History, Intercept and Replay, shown when its flow query matches | JWT decoder and editor, protobuf or gRPC-web view, SAML view, GraphQL pretty-print |
| Context action | Right-click on flows, Site map nodes, findings, selected text in an editor | "Forge JWT with none alg", "Decode as ViewState" |
| Tool tab | A tab of its own in the main tab bar | A small tool with a form, a results table and a detail pane |
| History column | Column chooser in History | Detected framework, token type, API operation |
| Decoder transform | Decoder view and fuzzer processors | Custom encoding chains |
| Finding detail | Findings view, below the evidence | Extra evidence rendering, remediation notes |
| Status item | Status bar | Counter or health of a background check |

**Widget set.** A view returns a tree of nodes from a fixed vocabulary, versioned with the API: text and headings, key-value list, table (sortable, selectable, paged from the daemon), form (text, number, choice, checkbox, file picked by the user), buttons bound to the extension's own commands, code and hex viewers, an editable message editor, tree, tabs and splits, progress bar, and simple charts (bar, line, histogram) like the Sequencer's. The desktop renders each node with the same egui components the built-in views use, so extensions look native and follow the theme.

**Interaction model.** A button or form submit calls one of the extension's commands through the API, so it is audited and goes through approval like any other call. The extension answers with a new tree or a patch, and the event bus pushes updates for live views such as a running job. Large data (tables over many rows, bodies) is paged by reference, never shipped whole.

**Not offered.** Free drawing, custom fonts, HTML, JavaScript in the client and webviews. These would either break the no-webview decision or put untrusted code in the GUI process. If a real need appears, a canvas node with vector primitives is the escape hatch to consider later.

**Built-in modules** keep full egui freedom: their views are Rust code in the desktop crate, shown or hidden by the registry. A first-party view can later move to the declarative format when that format can express it, which would also make it work in the TUI.

## Roadmap

Phases are ordered by dependency and replace phase 7 (Extensions) of `docs/ROADMAP.md`. Each ends with something usable and is one or two pull requests.

| Phase | Delivers | Proves |
| --- | --- | --- |
| M1. Registry | `Module` trait and registry in `core`; `GetModules` RPC and `modules_changed` event; `oxytalon modules`; desktop tab bar and context menus built from the registry | Nothing is hard-wired by name any more |
| M2. Built-ins as modules | The 10 crates above behind the trait, Cargo features, per-project enable and disable (audited), module choice in project setup with the agreed defaults; Comparer and Sequencer analysis behind the API | A build without the active scanner compiles, tests pass and the GUI hides its views |
| W. Workflows | Workflow graph model and interpreter (decode, transform, send, branch, raise finding), stored as data; run as passive hooks, fuzzer processors or on demand; editing in CLI, MCP and a desktop list-based editor | The no-code extension path works before any code extension exists |
| M3. Extension host | wasmtime host, WIT `oxytalon:extension@0.1.0`, manifest, capability grants, limits, protected unsigned setting, load and unload at runtime with data kept, Extensions view; passive checks and payload generators first | A hostile test extension cannot read files, reach out of scope or hang the proxy |
| M4. Traffic and active | Traffic hooks, active rules, commands with risk classes, CLI `oxytalon ext` and MCP tools per command; workflows can call extension commands | An agent can call an extension command under approval, with full attribution |
| M5. Extension UI | Declarative widget set, message tabs, context actions, tool tabs, settings pages; TUI rendering | A JWT extension in TypeScript gives a usable editor tab |
| M6. SDKs and examples | Rust SDK crate, TypeScript and Python templates, five example extensions, docs page | Someone outside the project can build an extension in an afternoon |

M1 and M2 have value on their own (smaller CI builds, per-engagement switches) even if the extension host is postponed.

## Decisions

Decided by Jurgen on 8 December 2026.

| Question | Decision |
| --- | --- |
| Dependencies | `wasmtime` and `wit-bindgen` are approved. |
| Per project or per user | Per project. Extensions are selected during project setup and can be loaded or unloaded at any time afterwards. Unloading keeps their data. |
| Unsigned bundles | The project administrator sets, per module and bundle, whether it may be loaded, including whether unsigned bundles are allowed. Agents and non-admin users cannot change this. |
| Default modules | Every built-in module is on in a new project except the active scanner, OAST and discovery, which a person enables. |
| Workflows | The workflow engine is built before the extension host. |
| Binary size | wasmtime's several MiB are acceptable; the host is on in the default build. |

## Sources

- OxyTalon repository at `main`, read 8 December 2026: `AGENTS.md`, `docs/design.md`, `docs/ROADMAP.md`, `Cargo.toml`, `crates/desktop`. Line counts are Rust lines per crate on that date.
- [WASI language support](https://wasi.dev/languages), read 8 December 2026 (stored copy).
