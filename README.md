# OxyTalon

A web security testing platform in Rust, in the class of Burp Suite, Caido and OWASP ZAP.

One long-running daemon owns all state and exposes one typed gRPC API. The CLI, a desktop application and the AI layer are equal clients of that API: nothing a person can do is unavailable to a script or an agent, and nothing an agent does bypasses the limits a person sees. Scope is enforced at the socket, on the resolved address, below every interface.

The full design is in [docs/design.md](docs/design.md).

> **Status:** phase 1 ("Proxy") of the [roadmap](docs/design.md#roadmap-and-open-questions) is in progress: the intercepting proxy works (HTTP/1.1, CONNECT with TLS interception, SOCKS5); flow history and HTTP/2 are being added. What works today is the structure everything else builds on: project store, three-layer scope engine, scope-checked outbound connector, daemon, gRPC API over a Unix socket, CLI client with one-shot mode, event bus and a hash-chained audit log.

## Build

Rust 1.97 (pinned in `rust-toolchain.toml`; rustup installs it). No system `protoc` or OpenSSL is needed.

```
cargo build --release
cargo test
```

Linux and macOS for now. Windows (named pipe transport) comes later.

## Use

```
export OXYTALON_PROJECT=~/engagements/acme      # or pass --project
oxytalon init                                   # a project is a directory
oxytalon status                                 # starts the daemon if none is running
oxytalon engagement new --name acme --allow '*.acme.test' --deny admin.acme.test
oxytalon scope check https://www.acme.test/login   # per resolved address: allow or deny, and why
oxytalon scope set-working --allow api.acme.test   # narrow focus; can never widen the engagement
oxytalon proxy start                            # HTTP proxy, CONNECT and SOCKS5 on 127.0.0.1:8080
oxytalon ca export --out ca.pem                 # trust this CA in the browser or client you test with
curl -x http://127.0.0.1:8080 --cacert ca.pem https://www.acme.test/
oxytalon events tail                            # live events, one JSON object per line
oxytalon audit --verify                         # the engagement record, hash chain checked
oxytalon stop
```

For CI and containers, `--oneshot` runs the engine inside the CLI process for one command and exits, with the same API and the same checks: `oxytalon --oneshot scope check https://www.acme.test`. Only one engine (daemon or one-shot) can own a project at a time.

Every command prints a JSON envelope when stdout is not a terminal (or with `--json`): `{"ok":true,"data":...}` or `{"ok":false,"error":{"code":"...","message":"..."}}`. Exit codes: `0` success, `1` error, `2` invalid arguments, `3` not found, `4` out of scope.

### Scope

Three layers; a target must pass every layer that is present.

1. **System:** `/etc/oxytalon/scope.json`, owned by an administrator. No flag, environment variable or API call can move or override it. Present but unreadable means all traffic is refused.
   The daemon re-reads this file every 2 seconds, so an administrator's change applies without a restart.
2. **Engagement:** set when an engagement opens, then locked (SQLite triggers refuse edits). Widening it means opening a new engagement, which is logged.
3. **Working:** the tester's day-to-day focus inside the engagement. Freely editable.

Inside a layer, deny beats allow and anything not allowed is refused. Loopback, private, link-local (cloud metadata), CGNAT and similar ranges are refused unless an allow rule names them by `cidr`, so a host name that resolves (or rebinds) to `127.0.0.1` or `169.254.169.254` is refused. IPv4-mapped, NAT64 and 6to4 forms are judged by the IPv4 address inside.

Scope file format (`--scope-file`, `-` for stdin):

```json
{
  "allow": [
    { "host": "*.acme.test" },
    { "cidr": "10.20.0.0/16", "ports": ["443", "8000-8100"] }
  ],
  "deny": [
    { "host": "admin.acme.test" },
    { "host": "www.acme.test", "path": "/logout" }
  ]
}
```

## Layout

| Crate | Role |
| --- | --- |
| `crates/model` | Scope, origin and error types. No I/O. |
| `crates/net` | The one outbound connector: resolve, check scope per address, dial only checked addresses. |
| `crates/store` | Project directory: SQLite (WAL), migrations, engagement record, audit log. |
| `crates/core` | The engine: live scope, event bus, audit. Knows nothing about interfaces. |
| `crates/api` | gRPC schema (`proto/`), server on a Unix socket, client. Translation only. |
| `crates/oxytalon` | The binary: daemon and CLI. |

More crates arrive with each phase (`http`, `proxy`, `replay`, `fuzz`, `scan`, `mcp`, `agent`, `desktop`, ...). See [docs/design.md](docs/design.md#crate-layout-and-technology-choices).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in OxyTalon by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

Code taken from Apache-2.0 projects (for example scan rules from OWASP ZAP or brainproxy) keeps its original licence notice and attribution in the files it lands in.

## Responsible use

OxyTalon sends attack traffic. Use it only against systems you are authorised to test. The scope engine exists to keep you, and any agent you run, inside that authorisation.
