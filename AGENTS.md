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
- **No new dependencies without the maintainer's approval.** Prefer the ones already in the workspace `Cargo.toml`. Approved for phase 1 (3 December 2026): `rustls`, `tokio-rustls` (ring backend), `rcgen`, `h2`, `lz4_flex`, `bytes`, and `http` (for h2's API).
- **The control plane never uses HTTP on localhost** and never goes through a system proxy.
- **Scope of the project:** find and demonstrate web vulnerabilities. No exploitation frameworks, C2 or post-exploitation tooling.

## Commands

```
cargo build
cargo test                               # all tests, including the CLI end-to-end test
cargo fmt --all
cargo clippy --all-targets -- -D warnings
```

CI runs exactly these on Linux and macOS. Run them before you push.

Manual check: `export OXYTALON_PROJECT=/tmp/oxy && cargo run -- init && cargo run -- status`, then `cargo run -- stop`. The daemon log is `$OXYTALON_PROJECT/run/daemon.log`.

## Conventions

- Rust 2024 edition, toolchain pinned in `rust-toolchain.toml`.
- Errors cross crate boundaries as `oxytalon_model::Error` with an `ErrorCode`; the code maps to the CLI exit code and the gRPC status the same way everywhere.
- CLI output: JSON envelope when stdout is not a terminal; streams are JSON lines.
- Tests live next to the code (`#[cfg(test)]`); the binary has an end-to-end test in `crates/oxytalon/tests/`. Every safety rule (scope, append-only, audit) needs a test that tries to break it.
- Short commits, one topic each. Work on a branch and open a pull request into `main`.

## Status

Phase 0 (Spine) is complete: model, store, scope engine, connector, daemon, gRPC API on a Unix socket, CLI with daemon auto-start, `--oneshot` (same API, in-process engine), one engine per project (lock file `run/engine.lock`), system scope file re-read every 2 s, event bus, audit log.

Phase 1 (see docs/design.md) is in progress.

- Done: flow storage (migration 2: `flows` table, FTS5 trigram index `flows_fts`), the content-addressed blob store (`<project>/blobs/`, SHA-256 names, LZ4 frames, atomic writes, verified reads), the flow query language (`oxytalon_store::query`, grammar in its module docs), `Engine::record_flow` / `query_flows` / `get_flow` and the `FlowRecorded` event, the `QueryFlows` and `GetFlow` RPCs (plus `SubscribeRequest.flow_query`), and `oxytalon flows query|show|tail`.
- In progress: `oxytalon-http` (tolerant HTTP/1.1 codec, raw and parsed views) and `oxytalon-proxy` (listeners, CA, certificate minting, hook pipeline). The proxy is the first producer of flows; until it lands, tests record flows through `Engine::record_flow`.
- Flow queries run on their own read-only SQLite connection, so a slow query never blocks recording. Recorded flows are not written to the audit log (they are records of traffic, each with its origin).
