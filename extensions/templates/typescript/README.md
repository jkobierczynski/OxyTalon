# OxyTalon extension template — TypeScript

A starter for writing an OxyTalon extension in TypeScript (or plain
JavaScript). It builds to a WebAssembly component with
[`jco`](https://github.com/bytecodealliance/jco) +
[`componentize-js`](https://github.com/bytecodealliance/componentize-js) and
loads in the same extension host as the Rust examples.

The template is a small **transcoder**: two commands, `encode` and `decode`
(risk `read`), that convert text through base64, URL or hex, and a tool tab
(`transcoder`) that drives them. It needs no capabilities and sends nothing.

## Layout

| File | What it is |
| --- | --- |
| `src/extension.ts` | The guest. Each exported WIT interface is an exported object. |
| `oxytalon-extension.toml` | The manifest: id, commands, views, capabilities. |
| `wit/guest.wit` | A trimmed world that imports nothing and exports `command` + `ui`. |
| `build.sh` | Assembles the WIT and runs `jco componentize`. |
| `package.json` / `tsconfig.json` | Dev dependencies and type-checking. |

## Prerequisites

- Node.js 18+ and npm.
- Nothing else: `build.sh` installs `jco`, `componentize-js` and `typescript`
  into `node_modules/` on first run.

## Build and install

```sh
./build.sh
# -> dist/ts-transcoder/{oxytalon-extension.toml, extension.wasm}

# Installing an unsigned bundle needs the loadable list to allow unsigned
# extensions (set by the project admin), then:
oxytalon ext install dist/ts-transcoder --grant
oxytalon ext enable ts-transcoder
oxytalon ext run ts-transcoder encode --params '{"codec":"base64","text":"hi!"}'
```

Type-check without building: `npm run typecheck`.

## How it works, and how to extend it

- **Exports map to objects.** The world exports `command` and `ui`, so the
  module exports `command` and `ui` objects whose methods are the interface's
  functions. `run` and `render` take and return JSON *text*; the host parses
  and checks it.
- **Returning an error.** A WIT `result<string, string>` returns the ok string
  normally; to return the `err` variant, throw an `Error` whose `payload` field
  holds the error string (see `fail` in `src/extension.ts`). A plain
  `throw new Error(...)` with no `payload` traps instead.
- **The widget tree.** `ui.render` returns the host's fixed widget vocabulary
  as JSON — every node is `{ "type": "...", ... }`. See `docs/EXTENSION_UI.md`.
- **No WASI.** The host links no WASI and refuses any import that is not a
  granted capability. The JS runtime (StarlingMonkey) would normally import
  WASI, so `build.sh` passes `jco componentize --disable all`, which strips
  those imports. The component ends up importing nothing — pure compute still
  works (strings, `TextEncoder`, `atob`/`btoa`, JSON, ...), but there is no
  clock, no randomness and no I/O of its own.
- **Using a capability.** To use `storage`, `log`, `http-send` or `probe`, add
  its `import` line to `wit/guest.wit`, list it in the manifest's
  `capabilities`, and generate typed bindings with
  `npx jco types wit --world-name guest -o types` to see its signature. You
  will also need to re-enable the WASI feature that capability depends on (so
  not `--disable all`); check the component's imports afterwards with
  `npx jco wit dist/ts-transcoder/extension.wasm` — anything beyond your
  granted capabilities will be refused by the host.

## Note on size

A componentized JavaScript extension bundles the JS runtime, so the `.wasm` is
~12 MB (the Rust examples are ~80 KB). It still loads and runs; the host
compiles it once. For small, hot checks prefer the Rust SDK.
