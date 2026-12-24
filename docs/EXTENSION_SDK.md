# Writing an OxyTalon extension in Rust

An OxyTalon extension is a WebAssembly **component**: a sandboxed module that
the daemon loads, runs with a fuel budget and no ambient authority, and calls
through the `oxytalon:extension@0.1.0` interface. It can add passive checks,
payload generators, commands, traffic hooks, active-scanner rules and UI tabs.
This page builds one end to end with the Rust SDK. The finished code is the
[JWT workbench example](../extensions/examples/jwt); you can have your own
first extension running in an afternoon.

The interface and the host are described in [design.md](design.md) and the
`crates/ext` section of [AGENTS.md](../AGENTS.md). The widget vocabulary for
UI views is in [EXTENSION_UI.md](EXTENSION_UI.md).

## What the SDK gives you

`oxytalon-extension-sdk` is the part that is the same for every extension, so
your crate is only its logic:

* **`runtime!()`** — a `no_std` global allocator (it reclaims when every
  allocation is freed, so a view that re-renders does not leak), the
  `cabi_realloc` hook and `memcmp` the component ABI needs, and a panic
  handler that traps. Because the extension is `no_std`, the component imports
  **nothing** it was not granted — no WASI, no clock, no randomness.
* **`wit_bindgen`** (re-exported) — you generate bindings for exactly the
  exports you implement.
* **`json`** — a small JSON value, parser, compact and pretty writer, for
  reading a render context or command parameters and building a reply.
* **`ui`** — builders for the host's widget vocabulary.

## Prerequisites

```sh
rustup target add wasm32-wasip2   # the component target
```

Use the toolchain pinned in `rust-toolchain.toml` (1.97). No other tools are
needed: the component linker that ships with the target turns the module into
a component with no WASI imports.

## 1. The crate

A component is a `cdylib`:

```toml
# Cargo.toml
[package]
name = "my-extension"
edition = "2024"

[lib]
crate-type = ["cdylib"]

[dependencies]
oxytalon-extension-sdk = { path = "../../sdk-rust" }
```

## 2. The code

```rust
#![no_std]
extern crate alloc;
use alloc::string::String;

oxytalon_extension_sdk::runtime!();
oxytalon_extension_sdk::wit_bindgen::generate!({
    // The generated code finds the runtime through the SDK's re-export,
    // so you need no direct wit-bindgen dependency.
    runtime_path: "oxytalon_extension_sdk::wit_bindgen::rt",
    path: "../../wit",
    // List only the exports you implement.
    inline: "
        package local:mine;
        world mine { export oxytalon:extension/command@0.1.0; }
    ",
    with: { "oxytalon:extension/command@0.1.0": generate },
});

use oxytalon_extension_sdk::json::{self, Json};

struct Ext;
impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "echo" => Ok(Json::obj(alloc::vec![("you_sent", p)]).to_string()),
            other => Err(alloc::format!("unknown command: {other}")),
        }
    }
}
export!(Ext);
```

That is the whole component. Add exports to the `world` and implement their
`Guest` traits to do more — a `passive-check`, a `ui` view, a `traffic-hook`,
and so on. The host links only the imports your manifest's capabilities grant;
ask for none and the component is pure compute.

## 3. The manifest

Beside the built `.wasm`, ship an `oxytalon-extension.toml`:

```toml
id = "mine"
name = "My extension"
version = "0.1.0"
description = "..."
api = "0.1"
component = "mine.wasm"
capabilities = []          # e.g. ["log", "storage", "http-send"]
provides = ["command"]
categories = ["auth"]      # optional, at most 5, for search in a registry

[[command]]
name = "echo"
description = "Echoes its parameters back."
risk = "read"              # read | change | send
params = { type = "object" }
```

The manifest declares every command, view, hook and rule, with the risk class
and parameters the host shows callers. A command of risk `send` is the only
way an extension reaches the network, and only up to its `max_sends` per run,
through the scope-checked connector.

If it cannot work without something else being there, say so:

```toml
[requires]
oxytalon = "0.8.0"          # the oldest version it works with
modules = ["jsminer"]       # built-in modules that must be on

[requires.extensions]
jwt = "1.2.0"               # this version or a later compatible one (1.x)
```

It then runs only while all of that is there. A requirement gives it no access:
it cannot call the extensions it names, and shares none of their permissions.
They must be listed in the same registry as yours.

### Settings

What a person has to fill in (an address, a limit, a key) goes in `[[setting]]`
tables, at most 40. OxyTalon draws the form, checks and stores the values:

```toml
[[setting]]
name = "max-payloads"
title = "Most payloads per run"
description = "Empty for no limit."
type = "integer"            # text | integer | switch | choice | list | secret
min = 1
max = 1000

[[setting]]
name = "api-key"
title = "API key"
type = "secret"
required = true             # shown as "needs a value" until it is filled in
```

`default` works for every type but `secret`. Also: `multiline` and `max_length`
for text, `options` for a choice.

Read a value through the `settings` interface, which is not a capability and
needs no grant (add `import oxytalon:extension/settings@0.1.0;` to the world):

```rust
let limit = settings::get("max-payloads"); // Some("25"), JSON, or None
```

It answers with what a person set, else the default, else nothing, and only for
the settings your own manifest declares. A change counts from the next call.
`required` does not stop the extension from running, so handle a missing value.
The component must import `settings` exactly when the manifest has `[[setting]]`
tables, or the bundle is refused.

A secret is given to your extension and to nobody else: no form, answer, log or
audit entry of OxyTalon shows it. Do not put it in a view, a log line or an
error yourself. It is deleted when the extension is removed and when a version
signed by another publisher replaces yours, so a person fills it in again.

## 4. Build and install

```sh
cargo build --release --target wasm32-wasip2
# the artifact is target/wasm32-wasip2/release/my_extension.wasm
```

Put the `.wasm` (named as `component` says) and the manifest in one directory
and install it:

```sh
oxytalon ext install path/to/bundle
oxytalon ext grant mine         # if it asks for capabilities
oxytalon ext enable mine
oxytalon ext run mine echo --params '{"hi":1}'
```

Installing an unsigned bundle needs the project to allow unsigned bundles
(`oxytalon modules loadable --allow-unsigned`). Use that for your own work in
progress, and sign what you give to others.

## 5. Sign it

A signature says that the holder of a key made exactly this bundle. A project
that trusts the key can install it without allowing unsigned bundles; every
capability still needs a person's grant.

```sh
oxytalon ext keygen --out my-key.pem     # once; prints the public key
oxytalon ext sign path/to/bundle --key my-key.pem --publisher "Your name"
oxytalon ext verify path/to/bundle       # checks it, shows key and fingerprint
```

None of these needs a project. `sign` writes `oxytalon-extension.sig` beside
the manifest; ship it with the bundle. Things to know:

* The signature covers the exact bytes of the manifest and the component.
  Sign last, and again after every change. A line-ending conversion (git's
  `autocrlf`, an editor) breaks it: mark the files `-text` in
  `.gitattributes` if you keep a signed bundle in a repository.
* The version must be `MAJOR.MINOR.PATCH`, so an update can be told from a
  downgrade. Give every release a new version.
* Keep the private key secret and backed up. Installed copies accept updates
  from the same key only: with a new key, every user has to accept a change
  of publisher and grant the permissions again.
* Publish your public key and its fingerprint somewhere people already trust,
  such as your website. The name in the signature is only your own claim.

Someone who wants to use your extension runs:

```sh
oxytalon ext review path/to/bundle       # signer, permissions, what it does
oxytalon ext publishers trust "Your name" ed25519:...
oxytalon ext install path/to/bundle
```

or, from a registry, `oxytalon ext get mine`, which reviews first.

`oxytalon ext publishers rm NAME` ends the trust: that publisher's extensions
stop in the project, and stay installed with their data. Data kept after `ext
rm` is given to a later extension with the same id, whoever signed it; use
`ext rm ID --purge` when you change publisher and the data matters.

## 6. List it in a registry

A registry is a directory of signed bundles with one signed index. Serve it
from any web server, or share it as a folder:

```
registry/
  oxytalon-registry.index        # written by the command below
  mine/0.1.0/oxytalon-extension.toml, mine.wasm, oxytalon-extension.sig
  mine/0.2.0/...
```

```sh
oxytalon ext keygen --out registry.pem                    # the registry's own key
oxytalon ext registry build registry --key registry.pem --name "My registry"
```

* `build` needs no project. It finds every signed bundle in the directory,
  checks each signature and refuses an unsigned one. Keep a version's files
  as they are once published; a fix is a new version.
* Run it again after every change, and before the index expires (90 days,
  `--valid-days`). Projects refuse an expired index, and one older than the
  index they have.
* `--withdraw 'mine@0.1.0=leaks tokens'` marks a version nobody should use.
  It stays listed with the reason and is no longer offered.
* The index is signed byte for byte, like a bundle: tell git not to convert
  line endings (`* -text` in the registry's `.gitattributes`).
* `oxytalon ext registry check registry` makes the same checks without the key
  and lists what the next index would change. With `--previous FILE`, the
  index before a proposed change, it also refuses an index that somebody else
  signed or that is not newer. `build` prints the same list.
* `--ratings FILE` lists what people think of the extensions, as counted
  somewhere else. The last counts are kept without it:

  ```json
  {"as_of_ms": 1797969971325, "extensions": {
    "mine": {"up": 12, "down": 1, "reviews": 3, "url": "https://github.com/o/r/discussions/4"}}}
  ```
* Keep the registry's key away from the web server. Whoever holds it can
  change what every project sees.

To list your extension in the public registry, open a pull request in
[oxytalon-extensions](https://github.com/jkobierczynski/oxytalon-extensions); its
[CONTRIBUTING.md](https://github.com/jkobierczynski/oxytalon-extensions/blob/main/CONTRIBUTING.md)
says how.

`extensions/registry-template` holds the files of a registry on GitHub:
submissions by pull request, checked without the key, and ratings through
Discussions. `KEEPING.md` in it says how to set it up.

## Views

A `ui` view describes its interface as a widget tree (JSON) that the clients
draw — egui in the desktop app, text in the CLI and MCP. Your `render(view,
context)` gets the view name and a JSON context (the form values, the last
command's result, and for a message tab the flow) and returns a tree built
with the `ui` helpers:

```rust
use oxytalon_extension_sdk::ui;
ui::column(alloc::vec![
    ui::heading("Hello"),
    ui::input("q", "Query", ""),
    ui::button("Run", "echo", None),   // runs your `echo` command
]).to_string()
```

Buttons run your own commands (audited and approved like any other call); the
result comes back to the next `render` in the context. See
[EXTENSION_UI.md](EXTENSION_UI.md) for the full vocabulary and the context
shape.

## The worked examples

[`examples/jwt`](../extensions/examples/jwt) is a JWT workbench: an **editor**
tool tab to decode a token, edit its header and claims, and re-issue it
(HS256 re-sign with a key you hold, or `alg: none` forge), and a **message**
tab that appears on any proxied flow whose `Authorization: Bearer` header
carries a JWT and shows its decoded claims. It needs no capabilities — the
base64url, SHA-256 and HMAC are in [`jwt-core`](../extensions/examples/jwt-core),
unit-tested on the host — so it imports nothing and sends nothing. It is about
250 lines of logic over the SDK.

![The JWT workbench tab in the desktop app](screenshots/desktop/jwt-workbench.png)

[`examples/payloads`](../extensions/examples/payloads) is a payload library,
the second example. It shows the surfaces the JWT workbench does not: a
**payload generator** (pick it on a Fuzzer insertion point with a `group` —
`xss`, `sqli`, `traversal`, or `custom` — and it emits that set, optionally
cut to `limit`), a **tool tab** to browse the built-in sets and build up a
`custom` list, and a **status item** showing how many custom payloads are
stored. The custom list lives in the project's per-extension `storage`, so it
is the first example to request a capability (`storage`); it still sends
nothing — the generator and `list` only read, `add`/`clear` only write
storage. Two **settings** give the group and the limit to use when the Fuzzer
names none. Its `[[payloads]]` manifest tables name the groups
(`xss`, `sqli`, `traversal`, `custom`), so they show up in the payload
library as `ext:payloads/<name>` — in the request editors' **Insert payload**
menu and as an Intruder **Library** source — each running the generator with
its own `params`. The groups and the storage format are pure logic in
[`payloads-core`](../extensions/examples/payloads-core), unit-tested on the
host.

[`examples/csrf-poc`](../extensions/examples/csrf-poc) is a CSRF
proof-of-concept generator, the third example. It adds a **builder tab** where
you paste a request and get the HTML a third-party page would use to make a
logged-in victim's browser replay it, and a **message tab** on state-changing
flows (`when = "method!=GET AND method!=HEAD"`; no spaces around an operator) that builds the PoC
for that request at once. It picks an auto-posting `<form>` when the request
allows one (GET, or POST with a form enctype) and a `fetch()` with
`credentials: "include"` otherwise, and warns about SameSite cookies,
anti-CSRF tokens and the CORS rules a cross-site fetch must clear. Like the JWT
workbench it needs no capabilities and sends nothing — its one command is risk
`read` and only builds markup. The request parsing and HTML building are pure
logic in [`csrf-core`](../extensions/examples/csrf-core), unit-tested on the
host.

[`examples/session-cookie`](../extensions/examples/session-cookie) is a
workbench for the signed session cookies of Flask, Django and Rails: it decodes
them, tries a list of weak secrets and signs changed ones again. It needs no
capabilities and sends nothing.

[`examples/minimizer`](../extensions/examples/minimizer) is a request
minimizer, and an example of an extension that **sends**. It sends a request
again without some of its headers, cookies and parameters, compares the
answers, and gives back the shortest request that still gets the same one: what
a report should show, and a better start for fuzzing. There is a **Minimizer
tab** to paste a request into and a **Minimize tab** on every captured flow.

It asks for the `http-send` capability, and its one command, `minimize`, has
risk `send` with `max_sends = 150`. That is all the access it has: the host
checks every request against the project's scope, records it as a flow
(`component=ext:minimizer`) and refuses the 151st, and an agent needs approval
for the whole run. On top of that it refuses methods other than `GET`, `HEAD`
and `OPTIONS` until you allow them, because each send may change data on the
target. Run it from the command line with:

```sh
oxytalon ext run minimizer minimize --params '{"url": "https://app.example/", "raw": "GET /list?id=7 HTTP/1.1\r\nHost: app.example\r\n\r\n"}'
```

Two things matter to a command that sends many requests. The fuel and the
memory limit are for the whole run, not per answer, so it looks at the first
256 KB of each answer and stops by itself before the fuel is used up. And the
SDK's allocator reuses memory only when everything, or the newest allocation,
has been freed, so it lets go of each answer before it allocates anything else.
The search and the comparison are pure logic in
[`minimizer-core`](../extensions/examples/minimizer-core), unit-tested on the
host against fake targets.

[`examples/modern-stack`](../extensions/examples/modern-stack) finds Supabase
projects, Firebase databases and Next.js Server Actions in traffic with a
passive check, and has two commands that send (`probe-supabase`,
`probe-firebase`) to see which tables and paths are publicly readable.

[`examples/content-type`](../extensions/examples/content-type) writes a
request's body in another format: JSON, XML, a URL-encoded form, multipart, or
the same bytes as `text/plain`, with the `Content-Type` and `Content-Length` to
match. An endpoint that also reads a format it was not meant to often checks it
less: XML where JSON was expected may allow external entities, and a form or
plain text can be sent cross-site. There is a **Content types tab** to paste a
request into, a **Convert body tab** on captured requests with a body, and it is
the example of **Decoder steps** (`[[transform]]`): in Replay send the request to
the Decoder, add **Body to JSON**, **Body to XML** or **Body to form**, and write
it back. It needs no capabilities and sends nothing.

XML attributes become members named `@name` and an element that repeats a list;
nested names in forms use brackets (`user[name]`, `tags[]`). A list with one
entry comes back from XML as a single value, and values from XML and forms are
text unless you ask for numbers and booleans (`typed`). A DTD is left out and
its entities are not expanded. The logic is in
[`content-type-core`](../extensions/examples/content-type-core), unit-tested on
the host.

[`examples/wsdl`](../extensions/examples/wsdl) turns a WSDL into ready SOAP
requests. Give its **WSDL tab** the address of one; it fetches it with the
documents it imports, lists the operations, and writes the request for the one
you pick, with example values that fit the schema. It can also write the
optional elements, and put `§` markers around every value for the Intruder.
Send it from the tab, or copy it to Replay. A captured response that holds a
WSDL gets a **WSDL tab** too.

![The WSDL request builder with a built SOAP request](screenshots/desktop/ext-wsdl.png)

```sh
oxytalon ext run wsdl fetch --params '{"wsdl_url": "https://app.example/shop.asmx?wsdl"}'
oxytalon ext run wsdl build --params '{"operation": "CreateOrder"}'
```

It reads WSDL 1.1 with SOAP 1.1 and 1.2 bindings, document and rpc style. What
a schema leaves open is said beside the request: a pattern the value must
match, a choice between elements, a type that is nowhere defined. Requests are
examples, so an operation that changes data will do so when you send it.

It shows how to work with input larger than the 64 KiB a command's parameters
may be: `fetch` keeps the documents in `storage`, and the other commands name
them by id. The fuel is for one command, so a WSDL and its imports may be
1 MiB together. WSDL 2.0 and HTTP GET/POST bindings are not read. The logic is
in [`wsdl-core`](../extensions/examples/wsdl-core), unit-tested on the host.

[`examples/bypass403`](../extensions/examples/bypass403) is a 403 bypasser,
another example that **sends**. When a server answers a request with 401 or
403, it re-sends it with a handful of small, published variations — a
different spelling of the request-line path (a trailing slash, an encoded
character, a path parameter), a header a reverse proxy might trust
(`X-Forwarded-For`, `X-Original-URL`), or a different method — and reports
which variation made the server answer differently. It is a quick check of
whether a path is really protected or only hidden behind a front-end rule that
matches the exact request a browser sends (broken access control). Paste a
request into its **403 bypasser tab**, or open the **Try bypass tab** on a
captured 4xx flow.

```sh
oxytalon ext run bypass403 bypass --params '{"url": "https://app.example/admin", "raw": "GET /admin HTTP/1.1\r\nHost: app.example\r\n\r\n"}'
```

Its one command has risk `send` with `max_sends` 100, so every variation goes
through the project's scope check and is recorded in History, and an agent
needs approval for the whole run. Methods that could change data on the target
(POST, PUT, PATCH, DELETE, TRACE), and a request whose own method is not GET,
HEAD or OPTIONS, are only tried with `allow_unsafe`. A variation that reaches a
2xx where the original was 4xx is flagged, but each one is a lead to confirm by
hand, not a finding. The logic is in
[`bypass403-core`](../extensions/examples/bypass403-core), unit-tested on the
host.

[`examples/csp-auditor`](../extensions/examples/csp-auditor) grades a page's
Content-Security-Policy, HSTS, framing, CORS, cookies and other security
headers from A+ to F, the way a browser reads them: `'unsafe-inline'` next to
a nonce does not count, nor do hosts next to `'strict-dynamic'`, and of
several policies only what all of them allow. Captured pages get a **Headers
tab** with what each header leaves open and stricter headers to start from.
History can show a **Header grade** column (right-click the header,
**Columns**). In the **CSP auditor tab** you paste headers or a policy, and see
the hosts seen with their worst page.

```sh
oxytalon ext run csp-auditor audit --params '{"headers": "Content-Security-Policy: script-src https://ajax.googleapis.com"}'
```

![A captured page's Headers tab, with the Header grade column above it](screenshots/desktop/ext-csp-auditor.png)

OxyTalon's own passive checks report missing and weak headers, so its passive
check raises only what they do not see: allowed hosts that serve JSONP, old
AngularJS or anybody's files, a nonce used on two pages or easy to guess, a
missing semicolon or misspelt directive, development hosts, and cookies whose
prefix makes browsers refuse them. A policy is usually the same on every page,
so each problem is raised once per host: `storage` keeps where. The list of
hosts is a selection, and an endpoint may be gone, so check a match by hand.
It is the example of a History column, and sends nothing. The logic is in
[`csp-auditor-core`](../extensions/examples/csp-auditor-core), unit-tested on
the host.

## Other languages

An extension is a plain WebAssembly component, so any language that compiles to
the component model and can produce one with **no WASI imports** works — the
host links no WASI and refuses any import that is not a granted capability.

[`extensions/templates/typescript`](../extensions/templates/typescript) is a
starter for TypeScript/JavaScript, built with
[`jco`](https://github.com/bytecodealliance/jco) + `componentize-js`. Its
`build.sh` passes `jco componentize --disable all`, which strips the JS
runtime's WASI imports; the result imports nothing and loads like the Rust
examples (it is ~12 MB, since the JS runtime is bundled). See its README.

Python via `componentize-py` is not currently supported: its components need a
`componentize-py:init` handshake and otherwise full WASI, which this host does
not provide. For hot or small checks, prefer the Rust SDK.
