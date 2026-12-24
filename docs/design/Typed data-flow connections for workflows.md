# Typed data-flow connections for workflows

Dec 22, 2026 · @Jurgen Kobierczynski

Recommendation: add typed data ports to the workflow graph as a declarative layer that **lowers to the existing variable-and-template machinery**, rather than a new runtime data model. You get visual, type-checked wiring (endpoint list → scanner, findings → report, credentials → auth test) while variables stay the single source of truth, so the 32 starter workflows and every hand-edited JSON keep working. This is a workflow-engine change across the pure crate, `compile()` and every client, so it is design-doc sized: roughly three PRs.

## How data flows today

The graph’s edges are **control flow**: `next` pointers, `each` loop bodies, `branch` jumps. Data moves separately, through named variables:

- A step writes its result to a variable with `into` (and errors with `error`).
- A later step reads it through a template: `{{var}}`, `{{var|url}}`, or a JSON-path slice such as `{{crawl.endpoints.0.method}}`. A list value prints one item per line, so an `each` step walks it.

So the three things you named already work end to end today, just invisibly: a `job` step running `discover` writes endpoints into a variable, an `each` over them feeds an `active_scan` job step; a `findings` read step feeds a `finding`/report step; session-profile credentials reach a send through `{{var}}`. What is missing is not the capability — it is a **visual, typed, validated** way to express it. You wire a line instead of remembering a variable name and hand-writing a template, and the editor tells you when the two ends do not fit.

## Proposed design: ports that lower to variables

Each step op gets a static **port signature**: named, typed inputs and outputs. An output port is a named piece of a step’s result (its whole `into` value, or a JSON-path slice of it); an input port is a step parameter that can be fed from elsewhere.

A workflow gains `connections: [DataLink]`, where a `DataLink` joins one step’s output port to another step’s input port (`{from: {step, port}, to: {step, port}}`). This is the only new stored field; `pos` and `next` are untouched.

The decisive choice is **lowering, not a new runtime**. At `compile()` time each connection is rewritten into the machinery that already exists:

- the source step’s output port materializes as a hidden variable (`__port_<step>_<name>`), set via `into` or a JSON-path projection of it;
- the target port’s parameter template is set to `{{__port_...}}`.

The interpreter never learns about ports; it runs variables and templates as it does now. That keeps one data model, so a workflow authored in the graph and one hand-written in JSON behave identically, and the editor can round-trip either way. A parameter that is both wired and hand-set is a compile error, flagged on the node.

## Type model and validation

A small lattice with subtyping, so the editor can grey out ends that do not fit and `compile()` can refuse them. Scalars (`string`, `number`, `bool`), `json`, `list<T>`, and a few domain types that are really `json`/`list<json>` with a known shape:

| Type | Is really | Carries |
| --- | --- | --- |
| `url` | `string` | one target URL |
| `host` | `string` | a hostname |
| `endpoints` | `list<json>` | method + route + params |
| `findings` | `list<json>` | id, check, severity, url |
| `credential` | `json` | a token or header value |
| `flow` | `number` | a stored flow id |

Assignability is one-directional: `endpoints` is assignable to `list<json>` and to `json`, not the other way. A connection whose source type is not assignable to the sink type is refused at compile with the step and port named.

Fan-out is explicit. A `list<T>` output into a scalar `T` input needs an `each` node between them, so the loop is visible in the graph and the run trace, rather than implied. The editor can offer to insert that `each` when you draw such a link.

## Backward compatibility and scope

No `connections` means today’s behaviour exactly, so the 32 starters and every saved workflow keep running unchanged. Control-flow semantics are untouched, including the known rule that a step whose `if` fails goes to the next list step (so an `if` inside a loop exits it). Data edges are drawn distinctly from control edges — a different colour, dashed — so the two readings stay separate on the canvas.

Ports add **no new power**. Because they lower to variables and templates, a wire can only move data a hand-written template could already move. Every send still passes the workflow’s execution policy, the agent budget, and the scope check on the resolved IP. Wiring an `endpoints` output into a scanner does not let the scanner reach a host the policy forbids; it only saves you writing the template by hand.

## The three examples as wires

| You draw | Source port | Sink port | Lowers to |
| --- | --- | --- | --- |
| Endpoint list → scanner | `endpoints` out of a `discover`/`endpoints` step | targets in of an `active_scan` step (via `each`) | an `each` over `{{__port}}` feeding the scan’s targets |
| Findings → report | `findings` out of a `findings` read step | input of a `finding`/report step | the report step reads `{{__port}}` |
| Credentials → auth test | `credential` out of an extracting step | a send/session step’s auth input | the send’s header template is `{{__port}}` |

## PR plan

| PR | Scope | Crate(s) |
| --- | --- | --- |
| DP1 | Port signatures per op, the type lattice, `Workflow.connections`, compile-time type check and the lowering to variables; JSON round-trips | `oxytalon-workflow` (pure), `crates/core` compile path |
| DP2 | Clients carry `connections` and a port-schema catalogue; `workflow check` reports link errors | API, CLI, MCP |
| DP3 | Graph editor draws typed ports and data edges, drag to connect, greys incompatible ends, offers the `each` insert; import/export round-trips | `crates/desktop` |

Each PR stands on its own and ships behind the empty-`connections` default, so nothing changes for existing workflows until someone draws a wire.

## Open questions for you

1. **Lowering vs a first-class runtime.** I recommend lowering to variables (above). The alternative — the interpreter resolving data through port bindings directly — is more “pure” but rewrites `run()` and risks diverging from hand-written workflows. Agree with lowering?
2. **How many domain types.** I listed url, host, endpoints, findings, credential, flow. More (request, cookie, api-operation) make the wiring smarter but the lattice bigger. Start with these six?
3. **Explicit `each` on fan-out.** I favour a visible `each` node over an implicit loop, so the graph never hides iteration. OK, or would you rather list → scalar auto-loops?
4. **Keep templates as the escape hatch?** Ports cover the common wiring; templates stay for everything else (string interpolation, JSON-path into the middle of a value). I assume yes.

This does not block the live-run-feedback PR or the streaming-shell console; it is only ready to build once you have picked on these four.
