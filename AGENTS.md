# Working on OxyTalon

Instructions for coding agents (Hermes, Claude Code, Codex, ...) and people. Read [docs/design.md](docs/design.md) before a non-trivial change: it is the source of truth for architecture and phase order.

## Rules that must not be broken

- **One outbound path.** Every connection to a target goes through `oxytalon_net::Connector`. Never open a `TcpStream`, HTTP client or DNS lookup to a target anywhere else. This is the scope guarantee.
- **Scope is checked on the resolved IP**, never on a URL string. Do not add a code path that checks a name and then lets something else resolve it again.
- **Core knows nothing about interfaces; interfaces contain no logic.** `model`, `net`, `store`, `core` (and later tool crates) must not depend on `api`, the CLI, MCP or the desktop app. `api` and the binary only translate.
- **One API.** A new capability is added to `crates/api/proto/oxytalon/v1/oxytalon.proto` once, implemented in `core`, and exposed by every client. No CLI-only or GUI-only features.
- **Append-only records stay append-only.** Engagements and the audit log are protected by SQLite triggers. Never drop, bypass or weaken those triggers in a migration. Every state-changing call writes an audit entry.
- **Migrations are append-only.** Add a new entry to `MIGRATIONS` in `crates/store`; never edit one that has shipped.
- **No `unsafe`** (denied workspace-wide).
- **Licence is MIT OR Apache-2.0.** Never copy in code under GPL, LGPL, AGPL, MPL or other copyleft licences, and never add a dependency under one. Apache-2.0, MIT, BSD and ISC code is fine; keep its original notice and attribution in the file.
- **No new dependencies without the maintainer's approval.** Prefer the ones already in the workspace `Cargo.toml`. Approved for phase 1 (3 December 2026): `rustls`, `tokio-rustls` (ring backend), `rcgen`, `h2`, `lz4_flex`, `bytes`, and `http` (for h2's API). Approved for phase 2: `regex` (match-and-replace), and `eframe`/`egui` for the desktop app (`iced` only in `prototypes/`).
- **The control plane never uses HTTP on localhost** and never goes through a system proxy.
- **Scope of the project:** find and demonstrate web vulnerabilities. No exploitation frameworks, C2 or post-exploitation tooling.

## Commands

```
cargo build
cargo test                               # all tests, including the CLI end-to-end test
cargo fmt --all
cargo clippy --all-targets -- -D warnings
```

CI runs exactly these on Linux, macOS and Windows. Run them before you push.

Manual check: `export OXYTALON_PROJECT=/tmp/oxy && cargo run -- init && cargo run -- status`, then `cargo run -- stop`. The daemon log is `$OXYTALON_PROJECT/run/daemon.log`.

## Platforms

Linux, macOS and Windows are all supported and all in CI (`check (ubuntu-latest)`, `check (macos-latest)`, `check (windows-latest)`).

- Control channel: `crates/api/src/transport.rs`. Unix socket `run/daemon.sock` (0600); on Windows the named pipe `\\.\pipe\oxytalon-<16 hex of SHA-256(canonical project path)>` (`oxytalon_api::pipe_name`), created with `first_pipe_instance` and `reject_remote_clients`. Callers use `serve`, `serve_engine` and `connect` and never touch the transport. The transport is chosen only in that module, as a private listener/connector pair per platform. A later transport, such as a remote daemon, goes there without changing callers. The access-control notes for each platform are in that module. Never make the control channel reachable from the network.
- Windows has no file modes: `run/`, `ca/` and the CA key keep the ACL inherited from the project's parent directory. Do not assume owner-only files there.
- The CLI starts the daemon detached (`process_group(0)` on Unix, `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows). On Windows the daemon inherits the CLI's inheritable handles: in tests, send CLI output to files, not pipes (`crates/oxytalon/tests/cli.rs`).
- Tests: no hard-coded `/tmp` or `/` paths. Use `/tmp` only behind `cfg!(unix)` (it keeps Unix socket paths short), and wait for a daemon by connecting, not by checking for a socket file.
- `.gitattributes` checks every text file out as LF on every platform. Byte-exact HTTP fixtures belong in Rust byte strings with explicit `\r\n`. A fixture in its own file needs a `-text` rule.
- Windows-only code goes behind `#[cfg(windows)]`. Check it from Linux with `rustup target add x86_64-pc-windows-gnu` and `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` (needs `mingw-w64`). CI runs the tests.

## Conventions

- Rust 2024 edition, toolchain pinned in `rust-toolchain.toml`.
- Errors cross crate boundaries as `oxytalon_model::Error` with an `ErrorCode`; the code maps to the CLI exit code and the gRPC status the same way everywhere.
- CLI output: JSON envelope when stdout is not a terminal; streams are JSON lines.
- Tests live next to the code (`#[cfg(test)]`); the binary has an end-to-end test in `crates/oxytalon/tests/`. Every safety rule (scope, append-only, audit) needs a test that tries to break it.
- Short commits, one topic each. Work on a branch and open a pull request into `main`.

## Status

Phase 0 (Spine) is complete: model, store, scope engine, connector, daemon, gRPC API on a Unix socket (named pipe on Windows), CLI with daemon auto-start, `--oneshot` (same API, in-process engine), one engine per project (lock file `run/engine.lock`), system scope file re-read every 2 s, event bus, audit log.

Phase 1 (Proxy) is complete:

- `oxytalon-http`: lenient HTTP/1.x codec with raw and parsed views, anomaly reporting, RFC 9112 framing, byte-exact forwarding.
- `oxytalon-proxy`: per-project CA (`<project>/ca/`), TLS interception, one listener for HTTP forward proxy, CONNECT and SOCKS5, HTTP/2 to clients (h2 upstream or translated to HTTP/1.1). Scope is checked at connect and again per request or stream (`Connector::decide`). Started by the engine (`oxytalon proxy start`, loopback only unless `--allow-remote`).
- Flow history: `flows` table, FTS5 trigram index, content-addressed LZ4 blob store, the flow query language (`oxytalon_store::query`), `oxytalon flows query|show|tail`. Recorded flows are not written to the audit log.
- HTTP/2 flows: heads are rendered header blocks (`:method: GET`...), not HTTP/1.1 start lines, except streams translated to an HTTP/1.1 target, which hold the HTTP/1.1 bytes. Code that parses stored heads must check `http_version` and whether the head starts with `:`.

Known gaps to pick up: body search does not undo chunked or gzip/br encoding; no garbage collection of unreferenced blobs; HTTP/2 header order is grouped by name (h2 `HeaderMap`); HTTP/2 trailers are forwarded but not captured; no idle timeout on pooled upstream connections; no h2c and no CONNECT over HTTP/2.

Phase 2 (docs/design.md) is under way. Done: the hook pipeline, match-and-replace and the intercept queue.

- `oxytalon_proxy::pipeline`: the `Stage` trait (interest from the head, then pass, replace, hold or drop), installed by the engine (`Proxy::with_pipeline`). Requests are processed before they are sent and responses before they reach the client, on HTTP/1.1 and HTTP/2 (rendered head format, parsed back when changed; for a translated HTTP/1.1 target, response stages see the HTTP/2 response the client will get). Bodies stream unless a stage asks for them; then they are buffered up to `BODY_LIMIT` (10 MiB), and larger ones pass unprocessed with a `pipeline not_processed` note. Scope is not a stage: it is checked before the pipeline and again afterwards on the result and the current scope; a stage cannot redirect traffic.
- Flows carry `original_request` / `original_response` (as received, when a stage changed them) and `hooks` (what each stage did, with the actor for intercept decisions). Migration 3 adds their columns and the `match_replace_rules` table.
- `oxytalon_store::Query::matches_flow` evaluates the query language in memory (same parser and semantics as SQL; a test checks they agree). Hook filters use it on in-flight messages.
- `oxytalon-core` stages: match-and-replace (rules in the store, compiled on change, `regex::bytes`) then intercept (in memory, off at start, not persisted). Events `InterceptHeld`, `InterceptReleased`, `InterceptChanged`, `MatchReplaceChanged`. Audit: `intercept.set`, `intercept.forward`, `intercept.drop`, `match_replace.add|update|move|delete`, and `intercept.forward_edited` written when the edited flow is stored (it carries the flow id). Turning intercept off forwards everything held; a stopping daemon calls `Engine::drain_intercept` (forward all, wait up to 5 s) before closing the proxy.

Phase 2 gaps: the response stages of an HTTP/2 stream do not see its request body (only the head); trailers are not shown to stages; intercept and rules do not apply to WebSocket messages or to bodies over 10 MiB; held messages are lost if the proxy is stopped while they wait (`proxy stop` closes connections; daemon stop forwards them first); `--oneshot` cannot use intercept; an HTTP/1.1 client that disconnects while its request is held stays in the queue until released. Next: replay and the desktop app for history, intercept and replay.

Phase 2, replay (`oxytalon-replay`): named sessions (migration 4: `replay_sessions`, `replay_sends`) holding a target and raw request bytes; `oxytalon replay new|list|show|edit|rm|send` and `oxytalon diff`. HTTP/1.x sends are byte-exact (only opt-in `update_content_length` touches `Content-Length` values); HTTP/2 sends parse the rendered head and go through `h2`. Sends use the `Connector` (plus path, `Host`/`:authority` and SNI checks), are recorded as flows with the caller as origin, linked to the session, and audited as `replay.send` (refusals included). Replay gaps: no WebSocket re-handshake; HTTP/2 sends are not byte-exact (h2 lower-cases and groups headers, rejects connection-specific ones, no pseudo-header tricks); only the first response is read when the raw bytes hold pipelined requests; interim 1xx responses are not kept; request bodies cut at the capture limit are copied as cut (use `--update-content-length`); diff does not undo gzip/br; HTTP/2 trailers are not captured.

## Workflow on GitHub

`main` is protected: no force pushes, no deletion, and the CI checks (`check (ubuntu-latest)`, `check (macos-latest)`, and, once added to the branch rules, `check (windows-latest)`) must pass. All changes, from people and agents, go through a pull request: push a branch, `gh pr create`, then `gh pr merge --squash --auto`. It merges itself when CI is green. Do not use the admin bypass; it is the maintainer's escape hatch.
