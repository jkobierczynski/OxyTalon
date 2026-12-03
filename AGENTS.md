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
- **No new dependencies without the maintainer's approval.** Prefer the ones already in the workspace `Cargo.toml`.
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

## Phase 0 status and known gaps

Done: model, store, scope engine, connector, daemon, gRPC API on a Unix socket, CLI with daemon auto-start, event bus, audit log.

Open (good next tasks, in order):

1. A per-project lock file so two daemons can never start for one project at the same time (today the second fails on bind, but there is a race).
2. `--oneshot`: run the engine inside the CLI process for CI, no daemon.
3. Re-read the system scope file when it changes, not only at daemon start.
4. Then phase 1: `oxytalon-http` (tolerant HTTP/1.1 codec, raw and parsed views), `oxytalon-proxy` (listeners, CA, minting), flows and blob store, the flow query language, `flows tail`.
