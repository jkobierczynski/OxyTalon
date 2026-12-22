# Extension views

An extension runs inside the daemon, and the daemon may be on another machine than your screen, so an extension never draws anything itself. It describes each view as data, a tree of widgets in JSON. The desktop app draws that tree with its own egui widgets. The CLI and MCP print it as text. Every client shows the same thing, and an agent can read the view a person sees.

![An extension's tool view in the desktop app](screenshots/desktop/extension-view.png)

## Declaring views

The manifest gets `ui` in `provides`, and one `[[view]]` table per view:

```toml
provides = ["command", "ui"]

[[command]]
name = "decode"
risk = "read"

[[view]]
name = "editor"          # lowercase letters, digits, '-'
title = "JWT"            # the tab's title, at most 60 characters
kind = "tool"            # a tab of its own in the main tab bar
description = "Decode and edit JSON Web Tokens"

[[view]]
name = "token"
title = "JWT"
kind = "message"         # a tab on the flow detail, next to the request and response
when = "head:Authorization*"   # optional flow query; without it, every flow

[[view]]
name = "weak-alg"
title = "JWT"
kind = "finding"         # a tab on the Findings detail
when = "ext:jwt"         # optional check-id glob; without it, every finding

[[view]]
name = "settings"
title = "JWT settings"
kind = "settings"        # a config page in the extension's row of the Project view
```

A tool view is listed in the module registry as `ext:<extension>/<view>` (`oxytalon modules show ext:<id>`), and the desktop shows it as a tab after the built-in tabs while the extension is loaded. A message view shows as a tab on the History flow detail when its `when` matches the flow (checked at install). A finding view shows as a tab on the Findings detail when its `when` matches the finding's check id; `when` here is a glob where `*` matches any run of characters (e.g. `ext:jwt`, `active/*`), not a flow query. A settings view is a configuration page for the extension itself: the desktop draws it in the extension's own row of the Project → Extensions section (not the tab bar), and it takes neither a flow nor a finding, so it carries no `when`. For plain values (text, numbers, choices, secrets) declare `[[setting]]` tables instead: OxyTalon draws that form itself ([EXTENSION_SDK.md](EXTENSION_SDK.md#settings)). A settings view is for what a form cannot do; it persists through the extension's own `storage` and a command run from a button on the page, and reads it back on the next render.

## Rendering

The component exports `oxytalon:extension/ui@0.1.0`:

```wit
interface ui {
  render: func(view: string, context: string) -> result<string, string>;
}
```

`context` is JSON:

| Key | Holds |
| --- | --- |
| `ui` | The vocabulary version, `0.1`. |
| `view` | The view's name. |
| `form` | The current values of the view's inputs, by id. |
| `result` | After a button: `{"command", "ok", "output"}`, or `{"command", "ok": false, "error"}`. |
| `flow` | For a message view: `id`, `method`, `url`, `status`, `request` and `response` (`head`, `body` decoded and cut at 256 KiB, `body_cut`). |
| `finding` | For a finding view: the finding (`id`, `check_id`, `title`, `severity`, `host`, `url`, `param`, `source`, `evidence`, CWE/WASC, `occurrences`, …; evidence and payload are redacted). |

`render` returns the tree as JSON text. The host checks it before any client sees it. It refuses an unknown node type or field, a button for a command the manifest does not declare, an input id used twice, more than 2000 nodes, nesting deeper than 12 levels, more than 1000 rows in a table or key-value list, and text longer than 256 KiB in one node. A refused tree is an error shown in the view's place and written to the extension's log.

A render is a read. It can log and read the extension's storage, but it cannot send, and it is not audited. Agents may render views.

## Widgets

Every node has a `type`. Fields not marked optional are required, except an input's `label` and `value`, which default to empty.

| `type` | Fields | Shows |
| --- | --- | --- |
| `heading` | `text` | A heading. |
| `text` | `text`, `style` (optional: `normal`, `muted`, `strong`, `error`) | A line of text. |
| `kv` | `rows`: `[[key, value], ...]` | A key-value list. |
| `table` | `columns`: `[...]`, `rows`: `[[...], ...]` | A table. Every row has one cell per column; at most 32 columns. |
| `code` | `text` | Monospace text you can select but not edit. |
| `separator` | | A line. |
| `progress` | `value` (0 to 1), `label` (optional) | A progress bar. |
| `input` | `id`, `label`, `value`, `multiline` (optional) | A text field. |
| `editor` | `id`, `label`, `value` | An editable monospace message: a token, a request, a document. |
| `number` | `id`, `label`, `value` | A number field. |
| `choice` | `id`, `label`, `options`, `value` | One of `options` (1 to 100). |
| `checkbox` | `id`, `label`, `value` | A checkbox. |
| `button` | `label`, `command`, `params` (optional object) | Runs one of the extension's commands. |
| `row` | `children` | Children side by side, wrapping. |
| `column` | `children` | Children one under another. |
| `group` | `title`, `children` | A titled box. |
| `tabs` | `tabs`: `[{"title", "children"}, ...]` | Tabs (1 to 32). |

Input ids are 1 to 40 letters, digits, `-` and `_`.

## Buttons

A button runs the named command through the normal command path (`RunExtensionCommand`). The params are the button's `params` plus the current form values under `form`, so `params` may not use the key `form`. The run is audited as `extension.command`, and an agent's run follows the approval policy for the command's risk. The view is then rendered again with the command's result in `context.result`. The tree is the view's whole state: to keep what a person typed, put the `form` values from the context back into the inputs' `value`.

## Context actions

An extension can add a menu entry on a flow, a finding or a site-map node that runs one of its commands. Declare each in an `[[action]]` table (the manifest must provide `command`):

```toml
[[action]]
name = "scan-token"        # lowercase letters, digits, '-'
title = "Check this token" # the menu entry's label
command = "decode"         # a [[command]] name
target = "flows"           # flows, finding or site-node
description = "Decode and check the JWT in this request"
```

The action id is `ext:<extension>/<name>`. Triggering it runs the command through the normal command path (`RunExtensionCommand`, audited, approval for agents) with the target in its params, decided by `target`:

| `target` | params |
| --- | --- |
| `flows` | `{"flows": [id, …]}` — the selected flows |
| `finding` | `{"finding": id}` |
| `site-node` | `{"node": {"host", "path", "query"}}` — `query` is the flow query that selects the node |

The command reads what it needs from those params (it can fetch a flow's bytes by sending nothing, or raise nothing and just return a report). The command's output is shown to the person; it is text, since a command raises no findings of its own.

## Decoder transforms

An extension can add a transform step to the Decoder, alongside the built-in base64/url/jwt/… ops, backed by one of its commands. Declare each in a `[[transform]]` table (the manifest must provide `command`):

```toml
[[transform]]
name = "jwt-decode"        # lowercase letters, digits, '-'
title = "JWT decode"       # the step's label in the Decoder menu
command = "decode"         # a [[command]] name
description = "Decode the JWT in this step's input"
```

The transform id is `ext:<extension>/<name>`. In the desktop Decoder it shows under a **Transform ▾** menu; adding it inserts a step that runs the command through the daemon on the step's input, so its output feeds the next step like any built-in op. Bytes cross as base64: the command receives `{"input": "<base64 of the step's input bytes>"}` and returns `{"output": "<base64>"}` (bytes) or `{"text": "<utf-8>"}`. The run is audited as `extension.command` like any command. The pure `oxytalon-codec` crate and the `oxytalon decode` CLI stay fully offline — only the daemon-connected Decoder view offers extension transforms.

## History columns and status items

An extension can add a column to the History flow table, or a readout to the status bar, each filled by one of its commands. Declare them in `[[column]]` and `[[status]]` tables (the manifest must provide `command`):

```toml
[[column]]
name = "jwt-alg"           # lowercase letters, digits, '-'
title = "JWT alg"          # the column header
command = "column-alg"     # a [[command]] name, risk read
description = "The alg of a bearer JWT in the request"

[[status]]
name = "tokens"
title = "Tokens seen"
command = "token-count"    # a [[command]] name, risk read
```

The named command **must be risk `read`**: a cell is filled automatically (as the table scrolls, and a status item on a timer), so it never sends or changes state and never asks for approval. Filling a cell is not audited, like rendering a view.

- A History column's command is run once per visible flow, with the flow in its params — `{"flow": {id, method, url, status, request, response}}`, bodies decoded and cut, exactly as a message view's `flow` context. It returns `{"text": "<cell text>"}` (any other output is shown as its raw text); the host cuts it to one short line. The desktop caches the text per flow (flows are immutable), so each row is filled once; the cache is cleared when an extension changes.
- A status item's command is run with no arguments (`{}`) and returns `{"text": "<readout>"}` the same way. The desktop refreshes status items periodically.

## Clients

- Desktop: tool views are tabs, message views are tabs on the History flow detail, finding views are tabs on the Findings detail, and settings views are collapsing panels in the extension's row of the Project → Extensions section, each with **Refresh** and the last command's outcome above the tree. Start on a tool view with `oxytalon-desktop --view ext:<id>/<view>`. Context actions appear on the right-click menu of a flow (History) or a site-map node, and as buttons on the Findings detail; the command's result shows in a modal. Decoder transforms appear under the Decoder's **Transform ▾** menu. History columns are offered under the History header's right-click **Columns** menu (an "Extension columns" section) and show `…` until filled, `⚠` on an error (the message is in the extension's log); status items show in the status bar.
- CLI: `oxytalon ext view ID VIEW [--flow N | --finding N] [--form JSON] [--result JSON]` prints the tree as text, or the tree, form and text as JSON when stdout is not a terminal. `oxytalon ext flow-views FLOW` and `oxytalon ext finding-views FINDING` list the message and finding views that apply. `oxytalon ext cell ID NAME [--flow N]` fills a History column (`--flow`) or a status item and prints its text. `oxytalon ext show ID` lists the extension's actions, transforms, columns and status items; trigger an action with `oxytalon ext run ID COMMAND --params '{"flows": [N]}'`.
- MCP: `extension_view` (read-only, `flow` or `finding`) returns the text and the form values. `extensions_list` lists each extension's views, actions, transforms, columns and status items; run an action or transform with `extension_command` (or the per-command `ext_<id>_<command>` tool) passing the target or `{"input": "<base64>"}` in the params.
- API: `RenderExtensionView`, `ExtensionViewsForFlow`, `ExtensionViewsForFinding` and `FillExtensionCell` (a History column with a flow, or a status item without one). `ExtensionInfo.views`, `.actions`, `.transforms`, `.columns` and `.statuses` list them; the extension module's `ModuleInfo.actions` carry each action's command for the menus.

## Not offered

There is no free drawing, HTML, JavaScript, custom fonts or webview. Any of these would put untrusted code or markup in the GUI process.
