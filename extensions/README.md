# OxyTalon extensions: SDK and examples

This is a **separate Cargo workspace** from OxyTalon itself. Its crates build
to WebAssembly components that the OxyTalon extension host loads. It is kept
apart because the examples target `wasm32-wasip2` and the SDK depends only on
`wit-bindgen`; the main workspace excludes this directory.

```
extensions/
  wit/extension.wit        the interface, copied from crates/ext/wit (a test guards drift)
  sdk-rust/                oxytalon-extension-sdk: the Rust SDK
  examples/
    jwt-core/              pure JWT logic, unit-tested on the host
    jwt/                   the JWT workbench component (uses the SDK + jwt-core)
    csrf-core/             pure CSRF proof-of-concept logic, unit-tested on the host
    csrf-poc/              the CSRF PoC generator component (uses the SDK + csrf-core)
    session-cookie-core/   pure Flask/Django/Rails session-cookie logic, unit-tested on the host
    session-cookie/        the session-cookie workbench component (uses the SDK + session-cookie-core)
    minimizer-core/        pure request-minimizing logic, unit-tested on the host
    minimizer/             the request minimizer component (sends; uses the SDK + minimizer-core)
    modern-stack-core/     pure Supabase/Firebase/Next.js detection + probe logic, unit-tested on the host
    modern-stack/          the modern-stack workbench component (uses the SDK + modern-stack-core)
    content-type-core/     pure JSON/XML/form/multipart body conversion, unit-tested on the host
    content-type/          the content-type converter component (uses the SDK + content-type-core)
    wsdl-core/             pure WSDL and XML Schema reading and SOAP writing, unit-tested on the host
    wsdl/                  the WSDL request builder component (sends; uses the SDK + wsdl-core)
    bypass403-core/        pure request-variation logic for the 403 bypasser, unit-tested on the host
    bypass403/             the 403 bypasser component (sends; uses the SDK + bypass403-core)
    csp-auditor-core/      pure Content-Security-Policy and security-header analysis, unit-tested on the host
    csp-auditor/           the CSP auditor component (uses the SDK + csp-auditor-core)
    iis-shortname-core/    pure IIS 8.3 short-name calibration and enumeration logic, unit-tested on the host
    iis-shortname/         the IIS short-name enumerator component (sends; uses the SDK + iis-shortname-core)
  registry-template/       the files of a registry kept on GitHub (see its KEEPING.md)
  vuln-feed-template/      the files of a signed vulnerability feed kept on GitHub (see its KEEPING.md)
  scripts/build.sh         builds every example into an installable bundle under dist/
```

## Build the examples

```sh
bash scripts/build.sh
```

The script adds the `wasm32-wasip2` target if it is missing (via `rustup`).

Each example ends up as a bundle in `dist/<name>/` holding its manifest and
component, ready to install:

```sh
oxytalon ext install extensions/dist/jwt
oxytalon ext enable jwt
```

The JWT workbench needs no capabilities, so there is nothing to grant. Open
the desktop app and its **JWT workbench** tab appears; any proxied request
with a bearer JWT gains a **JWT** tab on its flow.

## Write your own

See [docs/EXTENSION_SDK.md](../docs/EXTENSION_SDK.md) for a walk-through. In
short, an extension is a `#![no_std]` crate that:

1. calls `oxytalon_extension_sdk::runtime!()` once,
2. generates bindings for the exports it implements with the re-exported
   `wit_bindgen::generate!`,
3. implements the matching `Guest` traits, using [`json`] and [`ui`] from the
   SDK, and
4. ships an `oxytalon-extension.toml` manifest beside the built `.wasm`.

[`json`]: sdk-rust/src/json.rs
[`ui`]: sdk-rust/src/ui.rs

## Tests

* `cargo test -p oxytalon-extension-sdk -p jwt-core -p csrf-core -p session-cookie-core -p minimizer-core -p modern-stack-core -p wsdl-core -p content-type-core -p bypass403-core -p csp-auditor-core -p iis-shortname-core` —
  the SDK's JSON/UI helpers and the examples' logic, on the host.
* `crates/ext/tests/examples.rs` (in the main workspace) loads the built
  components through the real host and exercises them. It skips when
  `dist/` is empty; CI builds the bundles first and sets
  `OXYTALON_REQUIRE_EXAMPLES=1`.
