# Highlighter & Extractor: design

Dec 10, 2026 · @Jurgen Kobierczynski

## What it is

The Highlighter & Extractor runs a project's regex rules over every recorded flow, colours the History row when a rule matches, and keeps the matched values so they can be listed per flow, per host or across the project. It is OxyTalon's take on Burp's HaE extension, built as a passive module that never sends a request.

Manual highlights (`flows mark`) already exist and stay as they are: a colour a person set always wins over an automatic one.

One example: a rule `JWT` in group `Sensitive`, colour orange, regex `eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*` on any part. Every flow carrying a token turns orange in History, its Extracted column says `JWT`, and the Highlighter view lists each distinct token with the hosts and flows it was seen on.

## Rule model

A rule is a regex over one part of the exchange, with a colour and an optional capture group. Rules live in one project setting, edited as a list, and the project starts with a built-in default set.

| Field | Meaning |
| --- | --- |
| `id` | Stable short name, unique (`jwt`, `email`, `aws-key`) |
| `name`, `group` | Shown in the UI; groups like Sensitive, Fingerprint, Endpoint, Info |
| `part` | `any`, `request`, `request.head`, `request.body`, `response`, `response.head`, `response.body` |
| `regex` | Rust regex on bytes; `(?i)` for case-insensitive |
| `group_index` | Capture group to keep (0 = whole match) |
| `color` | One of the nine History colours, or none (extract only) |
| `when` | Optional flow query that limits it (`host~"api."`, `status=200`) |
| `enabled` | On or off |

When several rules match one flow, the strongest colour wins in the order red, orange, yellow, green, cyan, blue, pink, magenta, gray. Bodies are matched decoded (gzip, br, zstd undone), as the passive scanner sees them.

The default set is written for OxyTalon, not copied from HaE's `Rules.yml`: secrets (JWT, AWS and cloud keys, private keys, bearer tokens), emails, internal IPs, cloud storage URLs, JS endpoints and paths, error and stack traces, debug and upload parameters, and framework fingerprints. A `reset` puts the defaults back.

## Where it runs and storage

Matching runs on the passive worker, in `scan_flow`, right after a flow is stored and before the passive checks, so it never slows the proxy. It runs on every in-scope flow (proxy, replay, fuzzer, scanner), and a `scan passive --rescan` applies changed rules to older flows.

- **Pure crate `oxytalon-highlight`** (no I/O, deps `regex`, `serde`): rule types, validation and compile, `run(&rules, exchange) -> Vec<Hit>`. Unit-tested without a daemon.
- **Engine `crates/core/src/highlight.rs`**: rules as setting `highlight.rules`, compiled on change; `set_highlight_rules` audited `highlight.rules.set`; agents go through `Action::HighlightRulesSet` (class Change, so `ask` holds it).
- **Store migration 27**: column `flows.auto_highlight` (kept apart from the manual `highlight`) and table `flow_extracts` (flow, rule id, value, count; unique per flow, rule and value). Derived from flows, so not audited, like findings and miner words.
- **Module** `highlighter`, on by default (it only reads). Off: nothing is matched, stored values stay.
- **Query language**: `extract` (a rule id that matched, `extract=jwt`) and `highlight` also matching the automatic colour.

## Surfaces

Every capability goes through one API and shows up in all clients.

| Surface | What it gets |
| --- | --- |
| API | `GetHighlightRules`, `SetHighlightRules`, `ListExtracts` (by flow, rule, group, host; distinct values with counts and first/last flow); `FlowSummary.auto_highlight` and `extracts` (rule ids) |
| CLI | `oxytalon highlight rules list\|show\|add\|rm\|enable\|disable\|reset\|test`, `oxytalon extracts list [--rule --group --host --flow --unique] [--out FILE]` |
| MCP | `highlight_rules_list`, `extracts_list` (read-only), `highlight_rules_set` (approval) |
| Desktop History | Row colour falls back to the automatic one; an **Extracted** column (rule names); an **Extracted** tab in the flow detail listing each value with its rule and part |
| Desktop Highlighter view | Rules table (add, edit, test a regex against the selected flow, enable, reset) and a databoard: values grouped by rule and host, with copy and export |

`highlight rules test` and the desktop test button run a rule against one stored flow without saving it, so a regex can be tried before it colours the whole history.

## Safety rules and limits

The tool only reads stored flows, so scope and the Connector are untouched; it sends nothing and has no outbound path.

- At most 500 rules, regex source 4 KiB, compiled with a size limit so a bad pattern is refused at save, not at match time.
- Bodies matched up to 1 MiB decoded (as the passive checks); at most 200 distinct values per flow and 512 bytes per value, longer ones cut and marked.
- `flow_extracts` capped at 1 000 000 rows per project; past it, flows still get their colour and rule ids but no new values.
- Secret values are stored in full (they are already in the stored flow), and shown in full like the flow itself; reports redact them with `redact_secrets`.
- Rule changes are audited; agents need approval under `ask` to change rules.

## Build order and open questions

Two pull requests, each green on CI before the next:

1. **Core**: the pure crate with the default rules, migration 27, engine matching in `scan_flow`, module `highlighter`, query field `extract`, API, CLI, MCP, tests (rule unit tests; a core test with a local origin checking colours, values, manual-colour precedence, scope, audit and agent approval; CLI and MCP tests).
2. **Desktop**: History colour fallback, Extracted column and detail tab, the Highlighter view with rules editor and databoard, screenshots.

Questions for Jurgen, all answered yes on 2026-12-10 (HaE-style rules; full values over MCP; opt-in informational findings, source highlight):

- [x] Is HaE (automatic colours plus extracted values) the tool you meant, or Burp's manual highlighting plus custom History columns?
- [x] Should agents see extracted secret values in full through MCP? `flow_get` already shows them whole, so redaction there only trims noise.
- [x] Should a rule be able to raise an informational finding (source `highlight`) as well, or stay out of Findings?
