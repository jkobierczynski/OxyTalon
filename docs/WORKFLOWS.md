# Workflows

A workflow is a small graph of steps, stored as data, that extracts values, decodes and transforms them, branches, sends requests and raises findings. It is OxyTalon's no-code extension point: a check or a small tool that a tester writes as JSON instead of Rust or a plugin.

Workflows run on demand against a flow (its request, response and target) or against a URL: an **active workflow** run. A workflow that never sends can also run as a **passive workflow** on every flow the passive scanner scans (see below). Every request a workflow sends goes through the scope-checked connector and is recorded as a flow with component `workflow`. Its findings are stored with source `workflow` and check id `workflow/<name>/<check>`. Every run is audited (`workflow.run`).

## Example

```json
{
  "name": "jwt-none",
  "description": "Replay the request with an unsigned JWT",
  "max_sends": 1,
  "steps": [
    {"op": "extract", "from": "request", "header": "authorization",
     "regex": "Bearer [^.]+\\.([^.]+)\\.", "into": "claims"},
    {"op": "branch", "when": {"var": "claims", "exists": false}, "then": "end"},
    {"op": "set", "var": "forged", "value": "eyJhbGciOiJub25lIn0.{{claims}}."},
    {"op": "replace", "input": "{{request}}", "regex": "Bearer \\S+",
     "with": "Bearer {{forged}}", "into": "attack"},
    {"op": "send", "request": "{{attack}}", "into": "reply"},
    {"op": "finding", "if": {"var": "reply.status", "equals": "200"},
     "check": "accepted", "title": "Unsigned JWT accepted at {{request.path}}",
     "severity": "high", "evidence": "{{forged}}"},
    {"id": "end", "op": "stop"}
  ]
}
```

```
oxytalon workflow save jwt-none.json
oxytalon workflow run jwt-none --flow 1234
```

## Definition

| Key | Meaning |
| --- | --- |
| `name` | 1-64 of `A-Z a-z 0-9 _ -`, not only digits. |
| `description` | Free text. |
| `format` | `1` (the default). |
| `max_sends` | Requests one run may send, 0-100000 (default 10), its own and those of the jobs its `job` steps start. 0 means the workflow never sends. For an agent this (capped by the policy's `max_requests`) is the run's cost against its budget. |
| `policy` | The execution policy (see [Execution policy](#execution-policy)). Absent: the default policy. |
| `cookies` | `true`: cookies an answer sets go into the run's later `send` steps, as a browser would send them (host, path and `Secure` respected). Default `false`. |
| `params` | Parameters a caller sets with `--var name=value`, each with a default or `null` (must be given). |
| `menu` | Where a right-click **Run workflow** menu offers it (see [Run from a right-click menu](#run-from-a-right-click-menu)). Optional. |
| `steps` | 1-100 steps. |

Unknown keys are refused, so a typo is an error instead of a silently ignored setting.

## Steps

Steps run in order. Every step may have:

- `id`: a name other steps jump to.
- `if`: a condition; the step is skipped when it does not hold.
- `next`: the id of the step to go to after this one.
- `pos`: `[x, y]`, where the visual editor draws the step. The run ignores it; it travels with the definition, so a layout survives export and import.

| `op` | Fields | Does |
| --- | --- | --- |
| `set` | `var`, `value` | Sets a variable from a template. |
| `extract` | `from`, `into`, one of `header`, `cookie`, `json`, `form`, `meta`, or `regex` (with `group` and `part`: `all`, `head` or `body`) | Pulls a value out of the message held in `from`. `regex` can also narrow a header, cookie, JSON or form value. Nothing found leaves `into` unset. `cookie` reads `Set-Cookie` in a response, else `Cookie` in a request. |
| `codec` | `input`, `ops`, `into` | Runs Decoder steps over a template: `"base64 decode"`, `"url encode"`, `"sha256"` and so on. |
| `replace` | `input`, `regex`, `with`, `into` | Replaces every match; `$1` names a group, and `with` is a template. |
| `branch` | `when`, `then`, `else` | Jumps to `then` when the condition holds, else to `else` (or on). |
| `each` | `var`, `done`, one of `items` (a list of templates) or `list` (a template split on `sep`, default newline), optional `index` | Loops over a list. Each pass sets `var` to the next item (and `index` to its 0-based position), then runs the loop body: the step its own `next` names, else the step after it; put `"next"` back to the `each` step's `id` on a step that always runs to close the loop. When the list is exhausted it jumps to `done`. An empty list jumps straight to `done`. At most 1,000 items. |
| `send` | `request`, `into`, `target`, `update_content_length` | Sends a request (a template) to `target` (default: the input target) and keeps the response, with its body decoded, in `into`. A send without a response leaves `into` unset. `Content-Length` is updated unless `update_content_length` is false. |
| `command` | `extension`, `command`, `params`, `into`, `error` | Runs a command of a loaded extension (`oxytalon ext show` lists its commands). `params` is a template that must give JSON (default `{}`); the command's text output goes to `into`. When the command reports an error, the message goes to `error` and `into` is unset; without `error` the run fails. The command's own sends count against the workflow's `max_sends`: a send command whose `max_sends` is more than what is left is refused before it runs. Its flows count as the workflow's sends (`flow` of a later `finding` defaults to the last). |
| `finding` | `check`, `title`, `severity`, `confidence`, `detail`, `evidence`, `flow`, `param`, `mode`, `flows`, `steps`, `reproduction`, `verified`, `screenshot`, `into` | Raises a finding on the flow held in `flow` (default: the last response sent, else the input flow). Evidence is redacted like every other source. See [Evidence](#evidence). |
| `color` | `color`, `flow` | Colours a flow in History: one of `red`, `orange`, `yellow`, `green`, `cyan`, `blue`, `pink`, `magenta`, `gray`, `#rrggbb`, or `none` (clears it). `flow` names a message variable whose flow is coloured (default: the input flow, else the last response sent). The colour is the flow's automatic colour, like a Highlighter rule's (`auto_highlight`): a colour a person gave the flow still wins, and a later passive rescan gives the Highlighter's colour back. Colours are applied when the run ends, in active and passive runs alike; the run's audit entry lists them. |
| `javascript` | `code`, `input`, `into`, `error` | Runs JavaScript in an embedded interpreter ([Boa](https://boajs.dev), pure Rust) that has no network, files, timers, modules or console: a script can only compute. It sees `vars`, every variable as text, and `input`, the rendered `input` template (`undefined` without one). The value of its last expression goes into `into`: a string as it is, any other value as JSON (`JSON.stringify`), and `undefined` or `null` leave `into` unset. An exception fails the run, unless `error` names a variable for its message. A script runs for at most 2 seconds and is at most 64 KiB; its syntax is checked when the workflow is. It runs everywhere a workflow runs, offline and for agents too. |
| `job` | `tool`, `params`, `into`, `error` | Starts a tool as a job, waits for it and keeps its results as JSON in `into`. See [Job steps](#job-steps). |
| `findings` | `params`, `into` | Reads stored findings into `into` as JSON. See [Read steps](#read-steps). |
| `endpoints` | `params`, `into` | Reads the endpoint inventory of a host into `into` as JSON. See [Read steps](#read-steps). |
| `shell` | `command`, `input`, `into`, `error` | Runs `command` with the shell of the daemon's host (`/bin/sh -c`, `cmd /C` on Windows) with `input` (a template, default nothing) on its standard input, and keeps its standard output in `into`. The command is fixed text: it may not hold `{{`, so values reach it only through its input. A non-zero exit or a run past 10 seconds fails the run, unless `error` names a variable for the reason. **Off unless a person switches shell steps on** (`oxytalon workflow shell on`, audited `workflows.shell.set`); while off, a workflow with a shell step cannot be saved or run, and a saved one's shell step fails. **Agents never save, run or debug workflows with shell steps.** Passive workflows may run them (as `system`); payload processors and message panes may not. |
| `pipe` | `tool`, `input`, `into`, `error` | Pipes `input` (a template, such as `{{response.body}}`) through one of the project's saved [external tools](FEATURES.md#external-tools), named by its id, and keeps what the tool writes in `into`. The workflow only names the tool; the program and its arguments are saved in the project by a person (`oxytalon pipe add`, or Proxy > Settings). A tool's `{url}` is the input target with the request's path. A tool that fails or runs past its time limit fails the run, unless `error` names a variable for the reason. **Off unless a person allows external tools** (`oxytalon pipe allow on`): until then the workflow can be saved and not run. **Agents never save, run or debug workflows with pipe steps**, and payload processors and background runs cannot have them. Passive workflows may (as `system`). |
| `console` | `command` or `args`, `into`, `error` | Opens a streaming console and keeps its id in `into`, without waiting for it; its output streams in the Console view, where a person can watch it and stop it. Two forms. `command` is a fixed shell line (no `{{`) run through `/bin/sh -c` (`cmd /C` on Windows). `args` is an argument vector run with **no shell**: the first element is the program (fixed text, no `{{`) and the rest are its arguments, each a template, so a value taken from a flow (`{{host}}`, `{{url}}`) is passed as one whole argument and can never be split or read as a command — use this form whenever an argument comes from the target. Set one of `command` or `args`, not both (at most 64 args). A `console` step counts as a shell step, so it is gated by the same `workflows.shell` switch and refused for agents. There is no interactive input and no terminal. |
| `log` | `message` | Adds a line to the run's log. |
| `output` | `value` | Sets the run's output. |
| `stop` | | Ends the run. |

A run executes at most 1,000 steps, so a loop through `branch` or `each` ends. A value is at most 4 MiB.

## Variables and templates

Values are bytes. A run starts with:

- `request`, `response`: the input flow's messages (response body decoded).
- `target`: `scheme://host:port` of the input flow or `--url`.
- `payload`: `--payload`.
- every parameter in `params`.

A template inserts `{{name}}` or `{{name|filter|filter}}`. Filters are Decoder codecs (`base64`, `url`, `base64 decode`, `sha256`, …) and `len`, `lower`, `upper`, `trim`. A variable that holds an HTTP message also offers `name.head`, `name.body`, `name.status`, `name.method`, `name.target`, `name.path`, `name.header.NAME` and `name.flow` (the id of the flow it came from).

A variable holding JSON (a `job` step's result, a `javascript` step's object) offers its fields by path: `{{s.job}}`, `{{s.summary.states}}`, `{{crawl.endpoints.0.method}}`. A string comes out as it is, a list as one item per line (objects as compact JSON), so `each` with `list` walks it and an item's fields read the same way (`{{f.check}}`).

A template that reads a variable that is not set fails the run at that step. Variables are checked when the workflow is saved: a template that names a variable no step sets is refused.

## Connections (data-flow wires)

A workflow may wire one step's output to another step's input, instead of writing the template by hand. The graph editor draws these as edges; in the JSON they are a `connections` list:

```json
"connections": [
  {"from": {"step": "crawl", "port": "endpoints"}, "to": {"step": "loop", "port": "list"}},
  {"from": {"step": "loop", "port": "item"}, "to": {"step": "scan", "port": "params"}}
]
```

Each end names a step by its `id` and one of its ports. At save time every wire is **lowered to a template**: the sink's field becomes `{{source_var.path}}`, so a wired workflow runs exactly like a hand-written one and keeps the same policy, budget and scope checks. An empty list (the default) changes nothing.

Ports are typed. The types are `string`, `number`, `bool`, `json`, `list<T>`, and the domain types `url`, `host`, `endpoints`, `findings`, `credential` and `flow`. A wire is allowed when the source type fits the sink: a domain type feeds its base (`url`→`string`, `flow`→`number`, `endpoints`→`list<json>`), anything feeds `json`, and lists are checked element by element. The check is one-directional — a `string` does not feed a `url`.

A list output (such as a job's `endpoints` or `urls`) cannot feed a single value directly: put an `each` node between them and wire the list to `each.list`, then wire `each.item` onward. The item takes the list's element type (`list<url>` → `item` is a `url`). A field that is both hand-set and wired, or wired twice, is a save error.

`oxytalon workflow ports` (API `WorkflowPorts`, MCP `workflow_ports`) prints the catalogue a wire is checked against: every op's input and output ports with their types, and the type lattice (each type and the types it is assignable to). `oxytalon workflow check` (API `WorkflowCheck`, MCP `workflow_check`) validates a definition without saving it and reports a bad wire, naming the two ends and their types; a valid definition's check echoes its `connections`.

## Conditions

```json
{"var": "reply.status", "in": ["200", "201"]}
{"var": "reply.body", "matches": "(?i)sql syntax"}
{"all": [{"var": "jwt", "exists": true}, {"not": {"var": "jwt", "contains": "."}}]}
```

A test names `var` and exactly one of `exists`, `equals`, `contains`, `starts_with`, `matches`, `in`, `greater_than`, `less_than` (the value read as a number), `longer_than`, `shorter_than` (length in bytes). `ignore_case` applies to the text comparisons. `all`, `any` and `not` combine tests, up to 64 in one condition.

## Traces and debugging

A run asked to trace (`oxytalon workflow run ... --trace`, `trace: true` in the API and MCP) returns one entry per executed step: its position in the run, the step, whether its `if` skipped it, the step that ran next, what it read before it ran (`inputs`: every variable or message part its condition and templates name, with its value) and what it wrote after (`outputs`), the send it made and the time it took. A step that ended the run carries the error. Values are cut to 512 bytes; a loop's steps appear once per pass.

A **debug session** is a run held in the daemon that pauses before steps:

```
oxytalon workflow debug start jwt-none --flow 1234 --break '#5'
oxytalon workflow debug step 1        # run one step, pause again
oxytalon workflow debug continue 1    # run to the next breakpoint or the end
oxytalon workflow debug state 1       # variables, trace, result
oxytalon workflow debug stop 1
```

It starts paused before the first step (`--no-pause`: only at breakpoints; with no breakpoints that is a run with live status that clients poll). Breakpoints name steps by id or `#N`, and can be changed while it runs (`debug break ID STEP...`). Every answer has the status (`running`, `paused`, `finished`), the step it is paused before, the variables (4 KiB of each), the trace (from `--since N` on, so a poller fetches only what is new) and, once finished, the run's result. The run is an ordinary run: its sends go through scope, its findings are stored and it is audited `workflow.run` with `debug: true`. A session left paused for 30 minutes is stopped; at most 8 run at once and finished ones are kept for 30 minutes. Agents debug only workflows that never send or run commands (and only their own sessions); a run that acts goes through `workflow_run`, whose approval fixes the definition.

## How a run ends

| Status | Meaning |
| --- | --- |
| `completed` | The last step or a `stop` ran. |
| `failed` | A step failed (a variable not set, a bad codec input, `max_sends` reached); nothing after it ran. |
| `out_of_scope` | A send was refused by scope; nothing was sent. |
| `stopped` | The kill switch or a cancel stopped it. |

## Runs are jobs

Every active run is a job of kind `workflow_run`: it is listed on the
Dashboard with the other tools' jobs, its progress counts the requests sent
out of `max_sends`, each request it sent is a job result (with its flow),
and its summary keeps the status, findings, log (last 50 lines), output and
variables. Pause holds the run before its next step; cancel ends it before
its next step (state `cancelled`). `findings --job ID` lists what it
raised. A run that fails ends its job as `failed`, one stopped by the kill
switch or out of scope ends `done` with the reason.

`workflow run` waits for the run and prints its report with the job id;
`--no-wait` starts it and returns the job at once (MCP `workflow_run` with
`wait: false`; API: `"detach": true` in the run spec). Follow it with
`oxytalon fuzz status ID` and `fuzz results ID`. Debug sessions are not
jobs.

## Execution policy

Every run follows a policy: the workflow's `policy` block, or the default when it has none. It is checked when the workflow is checked or saved, and the engine enforces it on every request the run sends. Scope is still checked first on every request; a policy only narrows what scope allows.

```json
"policy": {"max_requests": 200, "rate": 2, "hosts": ["*.example.com"],
           "methods": ["GET", "POST"], "daily_cap": 1000,
           "approval": "always", "max_minutes": 10, "stop_on_refusal": false}
```

| Field | Meaning | Default |
|---|---|---|
| `max_requests` | Requests per run, 1-100000. The run's budget is the smaller of this and `max_sends`. | 500 |
| `rate` | Requests per second (above 0, at most 1000). | 5 |
| `hosts` | Hosts the run may send to: `example.com`, `*.example.com` (the domain and every name below it), `*`. | every host in scope |
| `methods` | Methods the run may send. | `GET`, `HEAD`, `OPTIONS` |
| `tools` | Tools a `job` step may start: `crawl`, `browser_crawl`, `discover`, `mine`, `active_scan`, `dom_scan`, `fuzz`, `template_scan`, `smuggle`, `api_authz`. A workflow with a `job` step whose tool is not listed is refused when checked. | none |
| `daily_cap` | Requests per UTC day, every run of this workflow (by name) together. Counted from the recorded flows, so a restarted daemon keeps counting. | 5000 |
| `approval` | `always`: every agent run and every background run waits for a person. For agents, `over_budget` and `never` leave it to the agent policy (`ask` still holds it). For background runs (see [Background runs](#background-runs)), `over_budget` holds a run whose budget is more than what is left of the daily cap, and `never` runs it (it still stops at the cap). | `always` |
| `max_minutes` | Wall clock per run (1-1440). | 30 |
| `stop_on_refusal` | End the run at the first request the policy refuses. | off |

What happens:

- A request with another method or to another host is **refused and counted**: nothing is sent, the send step's variable is left unset, the log and the job result say why (`refused by policy: ...`), and the run goes on. With `stop_on_refusal` the run stops there instead.
- The budget, the daily cap and the wall clock **stop** the run (`stopped`, with the reason) when they are reached.
- Requests are spaced by the rate.
- Saving a workflow whose policy allows methods other than `GET`, `HEAD`, `OPTIONS`, or any tool, is for a person: an agent's save is refused naming what it widens. An agent's run of a definition it wrote itself whose policy widens is always held for a person.
- An agent's run is approved once, for the whole budget; the approval names the policy's hosts, methods, tools, daily cap and time.
- `workflow check` reports the policy, the run's budget (`requests`) and what it widens. Saves are audited with the policy.

The active starter workflows carry a policy: `verb-tampering` allows `POST`, `PUT`, `DELETE` and `PATCH`; the others, which replay the flow they run on, allow `POST`.

Gap: the sends an extension command makes inside a `command` step count against `max_sends` but are not checked against the policy's methods and hosts.

## Job steps

A `job` step chains the workflow with OxyTalon's tools:

```json
{"op": "job", "tool": "browser_crawl",
 "params": "{\"seeds\": [\"{{target}}/\"], \"js_seeds\": true}", "into": "crawl"},
{"op": "job", "tool": "active_scan",
 "params": "{\"flows\": \"{{crawl.flows}}\", \"found_inputs\": true}", "into": "scan"},
{"op": "each", "id": "loop", "list": "{{scan.findings}}", "var": "f", "done": "end"},
{"op": "log", "message": "{{f.check}} on {{f.url}} ({{f.tier}})", "next": "loop"}
```

`params` is a template giving a JSON object (default `{}`); a key the tool does not know is an error. A list can be a JSON array or text with one item per line (what `{{x.flows}}` gives).

| Tool | Params | Results beside the common ones |
|---|---|---|
| `crawl` | `seeds`, `max_depth`, `max_pages`, `rate`, `forms`, `submit_forms`, `max_duration_ms`, `session_profile` | `urls` |
| `browser_crawl` | `seeds`, `max_states`, `max_depth`, `max_requests`, `rate`, `js_seeds`, `submit_posts`, `max_duration_ms`, `session_profile` | `endpoints` (method, url, kinds, dynamic), `dynamic`, `urls` |
| `discover` | `urls`, `max_depth`, `max_requests`, `rate`, `observed`, `params`, `max_duration_ms`, `session_profile` | `urls` |
| `mine` | `flows` or `url`, `max_requests`, `rate`, `per_endpoint`, `cache`, `max_duration_ms`, `session_profile` | `inputs` (endpoint, location, name, value, signal) |
| `active_scan` | `flows`, `url` (its host and path) or `api` (a stored model's operations, narrowed by `operations`, `tags`, `path`, `include_unsafe`), `rules` (run only these rule ids), `max_requests`, `rate`, `found_inputs`, `intrusive`, `max_duration_ms`, `session_profile` | |
| `dom_scan` | `urls`, `max_pages`, `max_requests`, `rate`, `max_duration_ms` | |
| `fuzz` | `flow`, or `url` and `request` (the raw request), `points` (`markers`, the default `§`, or `auto`), `attack`, `payloads` (a list) or `sets` (payload sets as the API takes them), `max_requests`, `rate`, `concurrency`, `baseline` (default true), `grep_payloads`, `session_profile` | `results` (seq, payloads, status, length, time_ms, anomalies, outcome, error, flow), `anomalies` (flows of results with an anomaly, `reflected` included) |
| `template_scan` | `urls`, `ids`, `tags`, `severities`, `max_requests`, `rate` (the project's template directories; a step names none) | |
| `smuggle` | `flows` or `url`, `techniques`, `max_requests`, `rate`, `per_endpoint`, `max_duration_ms` | |
| `api_authz` | `api` (a stored model's id), `identities`, `operations`, `tags`, `path`, `include_unsafe`, `max_requests`, `rate`, `max_duration_ms` | |
| `js_map_fetch` | `host` (fetch the source maps scripts of this host reference) or `assets`, `guess` (also try `<script>.map`), `max_requests`, `rate`, `max_duration_ms`, `session_profile` | |
| `js_chunk_fetch` | `host` (fetch the script files the scripts of this host load only later) or `assets`, `retry`, `follow` (default true), `max_requests`, `rate`, `max_duration_ms`, `session_profile`; only files on hosts the policy allows | |
| `api_undocumented` | `api`, `server`, `kinds`, `include_unsafe`, `max_requests`, `rate`, `max_duration_ms`, `session_profile` | |
| `api_rematch` | `api`, `limit` (no job, sends nothing: refreshes the model's coverage from stored flows) | the coverage answer |
| `api_infer` | `hosts`, `title`, `limit` (no job, sends nothing: builds an API model from the captured traffic of the hosts) | `id`, `operations`, `servers`, ... |

`api_rematch` and `api_infer` are not jobs: they run at once on stored data, start no job and send nothing; their answer is the step's variable. Every other result has `job`, `tool`, `state`, `message`, `sent`, `refused`, `errors`, `flows` (the job's flow ids, at most 1000), `findings` (id, check, title, severity, confidence, tier, url, host, path, param, status) and the job's `summary`.

The policy holds the job:

- The tool must be in the policy's `tools`, else the workflow is refused when checked (and the step is refused at run time).
- Every seed, URL and flow host (for `api_authz`, every server of the model) must be allowed by the policy's `hosts`, else the step is refused (`refused by policy: ...`) and nothing starts.
- A `fuzz` base request must use one of the policy's `methods`, and `api_authz` with `include_unsafe` needs `POST`, `PUT`, `PATCH` and `DELETE` in them; otherwise the step is refused and nothing starts.
- The job may send at most what is left of the run's budget and of the daily cap, at the policy's rate, within the time left; the requests it sent then count as the run's. When nothing is left the run stops (`budget is used`).
- The job runs as the workflow's actor and checks its own module (`require_module`) and scope as when started directly.
- Cancelling the workflow, the kill switch for an agent's run, or the run's time running out cancels the running job.
- A failed job sets `error` (or fails the run); a cancelled one stops the run.

Job steps run only in active runs (a run, a job, or a debug session); passive workflows and payload processors refuse them. Gaps: apart from the two checks above, the job's own requests are not checked against the policy's `methods` (the tool decides them, the smuggler's probes are POSTs; listing the tool is the permission), its findings are found with `findings --job <child>`, not the workflow's job, and after a daemon restart the daily cap counts only the workflow's own flows.

## Read steps

Two steps read what the project already knows, so a workflow can triage
and feed job steps without sending anything first. Both take `params`, a
template giving a JSON object (default `{}`; an unknown key fails the run),
and keep JSON in `into`. Reads send nothing, store nothing and are not
audited; they run in active runs (and debug sessions), not in passive
workflows or payload processors.

```json
{"op": "endpoints", "params": "{\"host\": \"app.test\", \"path\": \"/api\"}", "into": "ep"},
{"op": "job", "tool": "active_scan", "params": "{\"flows\": \"{{ep.flows}}\"}", "into": "scan"},
{"op": "findings", "params": "{\"job\": {{scan.job}}, \"tiers\": [\"confirmed\", \"likely\"]}", "into": "f"},
{"op": "each", "id": "loop", "list": "{{f.findings}}", "var": "x", "done": "end"},
{"op": "log", "message": "{{x.check}} on {{x.url}}", "next": "loop"}
```

| Step | Params | Result |
|---|---|---|
| `findings` | `host` (`app.test` or `*.app.test`), `check`, `source`, `severity` (the lowest), `tiers`, `statuses`, `job` (what that job found), `limit` (default 200, at most 1000) | `count`, `ids`, `findings` (id, check, title, severity, confidence, tier, url, host, path, param, status, source) |
| `endpoints` | `host` (required), `path` (that path and below), `sources` (`sitemap`, `miner`, `jsminer`; default all), `limit` (default 200, at most 1000) | `count`, `urls`, `flows` (the site map's newest flow per route, for a scan's `flows`), `endpoints` (source, method, url, path, params, and per source `status`, `inputs` or `flow`) |

`sitemap` lists answered routes of captured traffic (not the tools' own
probes), one per method and route; `miner` the endpoints Param Miner found
inputs on, with them; `jsminer` the endpoints JS Miner read in scripts on
that host (a placeholder in the path leaves one out, one in the query drops
the query; while the `jsminer` module is off this source gives nothing).

## Evidence

A `finding` step records its finding when the step runs (active runs and debug sessions; passive workflows record theirs when the run ends), so a later step can read it back with `into`. Besides the finding it can store:

| Field | What it does |
|---|---|
| `mode` | `upsert` (default): create the finding or add an occurrence. `create`: the step fails when the finding (same check, host, path and parameter) already exists. `update`: the step fails when it does not. |
| `flows` | More flows that show it (a JSON list or ids separated by spaces or commas, at most 100), linked as occurrences. |
| `steps` | Manual reproduction steps (templates, at most 50), shown under "How to reproduce" in `oxytalon findings proof`, the desktop and every report. |
| `reproduction` | A proof as JSON (the verifier's format: `kind`, `point`, `payload`, ...), so `findings retest` can verify it again. Checked before anything is stored. |
| `verified` | `confirmed`, `reproduced`, `inconclusive` or `refuted`: the workflow's own verification, recorded with verifier `workflow:<name>` (the tier follows it, as for scanner verifications). |
| `screenshot` | A message variable (`reply`): its response page is drawn by a headless Chromium-family browser on the daemon's host, offline (scripts off, no network: nothing is fetched), and attached as a PNG. Without a browser, or for a response that is no HTML page, the finding is still recorded and the note says why. Passive workflows take no screenshots. |
| `into` | The recorded finding as JSON: `id`, `new`, `check`, `mode`, `tier`, `url`, `flow`, `flows`, `attachments`, `notes`. |

Every check (mode, proof, outcome) runs before anything is stored, so a refused step stores nothing. Attachments are listed with `oxytalon findings attachments ID` and saved with `oxytalon findings attachment ID --out FILE` (API `ListFindingAttachments`, `GetFindingAttachment`); HTML reports show screenshots inline, Markdown reports name them, JSON reports list them without their bytes.

```json
{"op": "finding", "check": "admin-open", "title": "Admin page without login",
 "severity": "high", "flow": "reply", "screenshot": "reply", "verified": "confirmed",
 "steps": ["Open {{target}}/admin without a session cookie", "The user list is shown"],
 "into": "f"}
```

## Offline runs: passive workflows and payload processors

A workflow with no `send` and no `command` step can also run offline, without network access, in two places. Either step makes it ineligible (saving one that is in use is refused).

**Passive workflows.** Passive workflows run on every flow the passive scanner scans, and on rescans, after the built-in checks. They see the same exchange as the checks: `request` and `response` with decoded bodies, `target`, and the flow as evidence. Each can have a filter, a flow query in the History language, such as `host:api.example.com and status:200`. Their findings are stored with source `workflow` and raised by `system`; their `color` steps colour the flow. One that fails is logged and skipped. Only a person can change them (`oxytalon workflow passive add|rm|clear|list`; `hooks` is an alias, and the API and the setting `workflows.passive` keep the name hooks; audited `workflow.hooks.set`). A workflow in use as a passive workflow cannot be deleted. There are at most 32. They may run `shell` steps when a person switched those on, and `pipe` steps when external tools are allowed.

```
oxytalon workflow passive add debug-leak --filter 'path:/api/*'
```

**Fuzzer payload processors.** `oxytalon fuzz start --payload-workflow NAME` runs every payload through the workflow after the set's `--process` steps. The workflow's `payload` variable holds the payload, and what its last `output` step sets is what gets inserted. When a run fails or sets no output, that request is not sent, and its result says why. The job's configuration and approval name the workflow. When an agent's job is held for approval, the definition is fixed at that point.

```json
{"name": "wrap", "steps": [
  {"op": "codec", "input": "{{payload}}", "ops": ["base64 encode"], "into": "b"},
  {"op": "output", "value": "{\"q\":\"{{b}}\"}"}
]}
```

## Starter library

A set of ready-made workflows ship built in, as a read-only catalogue. They are not stored in any project: `oxytalon workflow library` lists them, `oxytalon workflow show NAME` prints one, and `oxytalon workflow run NAME ...` runs one by name (a saved workflow of the same name wins). To change one, copy it into the project first — `oxytalon workflow copy NAME [--as NEW]` saves an editable copy — then edit and run that. In the desktop **Workflows** view they are under **Starter library**: click one to preview it in the editor, or **Copy** to save it into the project.

The passive ones (`max_sends` 0) read a flow and raise findings without sending; they can be used as passive workflows. Several (missing headers, insecure cookies, 5xx errors, security.txt) are written for monitoring: run them as passive workflows or on a schedule to watch a target's posture over time. The active ones send probes, so running one is one approval whose cost is its `max_sends`.

The **console recon** workflows (`max_sends` 0, kind `console`) send no HTTP; each runs one recon command on the daemon's host and streams its output to the Console view. They take the host or URL from the flow or site-map node you run them on, and pass it as a single `args` argument with no shell, so a target-controlled value can never inject a command. They need the `workflows.shell` switch on and never run for agents. They name only standard tools (`nslookup`, `ping`, `tracert`/`traceroute`, `curl`); `curl` is locked to `http`/`https` with a timeout. Right-click a request in History or a node in the Site map and pick one under **Run workflow ▸**.

| Name | Kind | What it does |
| --- | --- | --- |
| `error-stack-trace` | passive | Flags a response that leaks a stack trace or framework exception. |
| `internal-ip-leak` | passive | Flags a private/internal IP address in a response body or header. |
| `tech-version-disclosure` | passive | Flags server/framework version banners (`Server`, `X-Powered-By`, generator tags). |
| `secret-in-response` | passive | Flags an API key, token or private-key block echoed in a response. |
| `missing-security-headers` | passive | Flags an HTML response missing X-Content-Type-Options, X-Frame-Options or CSP (posture monitoring). |
| `insecure-cookie` | passive | Flags a `Set-Cookie` without the `Secure` or `HttpOnly` attribute. |
| `cacheable-sensitive` | passive | Flags a cookie-bearing or authenticated 200 response that is cacheable (no `no-store`/`private`). |
| `directory-listing` | passive | Flags an auto-generated directory listing (Apache/nginx/Python). |
| `csp-unsafe` | passive | Flags a CSP weakened by `unsafe-inline` or `unsafe-eval`. |
| `graphql-introspection` | passive | Flags a GraphQL response that exposes its schema through introspection. |
| `server-error-5xx` | passive | Flags any 5xx response (stability and error-rate monitoring). |
| `open-redirect-reflected` | passive | Flags a 3xx whose `Location` echoes an off-site URL from a redirect-style query parameter (low confidence). |
| `basic-auth-cleartext` | passive | Flags HTTP Basic credentials sent over cleartext `http://`. |
| `inspect-jwt` | passive | Decodes a bearer JWT (request `Authorization`, else a token in the response) and flags `alg:none` or a token with no expiry. |
| `verb-tampering` | active | Replays the request with other HTTP methods (`each` over a verb list) and flags one that is accepted where it should not be. |
| `debug-params` | active | Adds common debug/trace parameters (`debug=1`, `test=1`, …) and flags a changed response. |
| `cors-origin-reflection` | active | Sends an attacker `Origin` and flags a reflected `Access-Control-Allow-Origin` with credentials. |
| `forwarded-host-spoof` | active | Sends `X-Forwarded-Host` and flags the spoofed host reflected in the response or a redirect. |
| `jwt-none` | active | Re-signs a bearer JWT with `alg:none` and flags the request being accepted. |
| `forbidden-bypass` | active | Retries a 401/403 path with bypass headers and path tricks (`each`) and flags one that succeeds. |
| `idor-id-swap` | active | Swaps the `id` parameter to another value (`--var id=N`) and flags another object being returned (low confidence; copy and tune). |
| `test-authorization` | active | Replays the request with the credentials stripped (`Authorization`, `Cookie`, API-key headers) and flags the same response coming back without them (missing access control, low confidence). |
| `trace-method` | active | Sends the request as `TRACE` with a probe header and flags it echoed back (Cross-Site Tracing). |
| `sensitive-files` | active | Requests commonly exposed files at the root (`.git/config`, `.env`, config backups, cloud creds, `server-status`) and flags any served. |
| `backup-file-probe` | active | Appends backup/source suffixes (`~`, `.bak`, `.old`, …) to the path and flags one that is served. |
| `reflected-value` | active | Replaces query values with a canary and flags it reflected unencoded (reflected-XSS indicator). |
| `options-allow` | active | Sends `OPTIONS` and flags the `Allow` header advertising risky methods (PUT, DELETE, PATCH, TRACE, CONNECT). |
| `security-txt` | active | Checks for `/.well-known/security.txt` (RFC 9116) and flags its absence (posture monitoring). |
| `dns-lookup` | console | `nslookup {{host}}` — resolves the host. |
| `dns-mx` | console | `nslookup -type=MX {{host}}` — the host's mail exchangers. |
| `dns-txt` | console | `nslookup -type=TXT {{host}}` — TXT records (SPF, verification). |
| `dns-ns` | console | `nslookup -type=NS {{host}}` — the authoritative name servers. |
| `ping-host` | console | `ping` (4 packets) — reachability and round-trip time. |
| `traceroute` | console | `tracert`/`traceroute` — the network path to the host. |
| `http-headers` | console | `curl -I` — the response headers only (`http`/`https` locked). |
| `http-fetch` | console | `curl -i -L` — the response with headers, following redirects. |
| `tls-handshake` | console | `curl -v -I` over `https` — the TLS handshake and certificate. |
| `http-timing` | console | `curl -w` — DNS, connect, TLS and time-to-first-byte timings. |

| `new-target-sweep` | playbook | `--var seed=URL`: browser crawl with JS Miner seeds, source maps, content discovery, Param Miner and an active scan of the seed's subtree with the inputs mining found; outputs the count of confirmed and likely findings. |
| `api-assessment` | playbook | `--var api=ID`: refresh the model's coverage, probe for undocumented endpoints, run the authorization matrix and actively scan the model's operations. |
| `multi-role-access` | playbook | `--var seed=URL --var identities=alice,bob`: a browser crawl as each session profile (`each`), an API model inferred from the traffic, then the authorization matrix over those roles. |
| `infrastructure-sweep` | playbook | `--var seed=URL` (intrusive): request smuggling on the seed's routes, cache-key analysis and the host-header rule alone. |

The **playbooks** are the playbook runner's four built-in playbooks rebuilt as workflows: every step is a `job` step, held by the workflow's own policy (tools listed, a 10/s rate, a request budget of 8,000 to 15,000, a daily cap and a few hours' wall clock). A step that finds nothing to do (no scripts referencing source maps, no captured routes under the seed) sets its `*_error` variable and the run goes on. To tune one (caps, rules, an `include_unsafe` authorization run), copy it and edit the copy. Unlike the runner's playbooks they end with a `findings` read, not a report: `oxytalon report` writes one when the run is over.

The active starters are honest heuristics written to be copied and tuned to a target, not turnkey detectors; several raise low-confidence findings on purpose. `idor-id-swap` in particular needs the tester to pick the swapped id and confirm the result.

## Run from a right-click menu

The desktop offers **Run workflow ▸** on a right-click of a request (a History row or the flow detail), a finding (its detail), an endpoint (a Site map node or an API operation) and a Fuzzer result. The submenu lists the workflows that declare a `menu` block first, then **Custom workflows ▸** with the rest; picking one runs it on that target as a detached `workflow_run` job (it shows on the Dashboard).

Picking one also opens a small **live run panel** in the corner, so a right-click run is never silent: it follows the detached job, shows its progress and, when the job ends, its result (status, steps run, requests sent, findings, output and the run log). **Open in Dashboard** jumps to the job; **Close** dismisses the panel.

A workflow says where it appears with a top-level `menu` block:

```json
"menu": { "label": "Test authorization", "on": ["request", "finding", "endpoint", "result"] }
```

`label` (optional, at most 60 characters) is the menu text, the name otherwise; `on` lists the targets — `request`, `finding`, `endpoint`, `result` — and omitting or emptying it offers the workflow everywhere, under **Custom workflows**. A saved workflow with a `menu` block shadows a built-in of the same name. Both new starters carry one: `inspect-jwt` and `test-authorization` appear on all four targets.

**Nested menus.** A label may be a `/`-separated path, so one flat menu need not hold everything: the part before the last `/` names folders and the last segment is the entry. Entries sharing a prefix merge into one folder (a built-in and a saved workflow with the same path land together, never in two folders of the same name), and the custom workflows stay under their own **Custom workflows ▸** folder, drawn last. Every segment must be non-empty (no leading, trailing or doubled `/`), and the whole path still counts against the 60-character limit. The console recon starters show the convention — they group under **Recon ▸** (with **DNS ▸** and **HTTP ▸** subfolders), e.g.

```json
"menu": { "label": "Recon/DNS/MX records", "on": ["request", "endpoint"] }
```

The target becomes the run's input. A finding resolves to its evidence flow (and supplies `host`, `path`, `url`, `check_id`, `title`, `severity`, `param`, `payload`); an endpoint or Site map node to the newest flow matching its query; a Fuzzer result to its flow; a request to that flow. Any parameter the workflow declares but leaves blank is filled from the target. It is the same run as `oxytalon workflow run`: scope-checked, audited, and for an agent held for approval — resolution happens before the approval, so the approval names (and the approved run uses) the very flow the person saw.

Over the CLI and MCP the catalogue and target are explicit:

```
oxytalon workflow menu [--on request|finding|endpoint|result]
oxytalon workflow run NAME --finding ID | --result JOB:SEQ | --filter QUERY
```

(`--flow` and `--url` still work.) MCP has `workflow_menu` and `workflow_run` with `finding_id`, `job_id` + `result_seq`, or `filter`.

## Request chains (Stepper)

A chain sends requests in order and puts values from earlier answers into later requests: a CSRF token from the login form, the access token from the login answer, an id from a list. It is an ordinary workflow of one shape, a `send` step per request, each followed by `extract` steps that read its answer, with `cookies` on. So everything on this page works on a chain: right-click runs, background runs, policies, approvals, the graph and the debugger.

The desktop's **Stepper** view (`--view stepper`) edits chains as a list of requests, with each request and its answer side by side:

- **From History**: select the requests, right-click, **Send N to Stepper**. The values each request took from an earlier answer are found and linked.
- **By hand**: **+ Add** a request, **Run to here**, select a value in the answer and press **Use selection as value**. **Insert value** puts it in a later request, as it is or encoded. A request that uses a value no earlier answer gives is marked.
- **Run all** or **Run to here** runs the chain as it stands, saved or not, and shows each status, answer and value read.
- **Save** stores it as a workflow; **Open in Workflows** shows the same chain as a graph, to add conditions, loops or findings. A workflow that has those opens in Workflows only.

![Stepper](screenshots/desktop/stepper.png)

```
oxytalon workflow chain --flow 12 --flow 13 --flow 15 --name login --save
oxytalon workflow run login --url https://shop.test
oxytalon workflow reading --flow 13 tok-8a41c0        # the extract step that reads this value from that answer
```

MCP has `workflow_from_flows` and `workflow_reading`; both only read.

A value is linked when it is in an earlier answer, no request up to that answer had it, and the step written for it gives exactly that value on the captured answer. Anything else stays as captured. At most 30 requests. The requests go out as HTTP/1.1. A chain with a method other than GET, HEAD and OPTIONS gets a policy that names it, and only a person can save that.

To put a fresh login behind single Replay sends, the Fuzzer or a crawl, use a session profile's macro instead.

## Background runs

A person can set **triggers**: a saved workflow that starts by itself, as a `workflow_run` job, when an event matches. The run acts as `agent:trigger:<id>`, so its flows, jobs, findings and audit entries say which trigger started it, and the agents' kill switch stops it.

```json
[{"id": "new-endpoint", "workflow": "debug-probe", "on": "endpoint", "when": "host:*.example.com"},
 {"id": "mark", "workflow": "mark", "on": "finding", "check": "active/*", "severity": "medium"},
 {"id": "after-crawl", "workflow": "triage", "on": "job", "kinds": ["browser_crawl"]}]
```

| Field | Meaning | Default |
|---|---|---|
| `id` | 1-32 of `a-z 0-9 -`. | |
| `workflow` | A saved workflow. | |
| `on` | `flow`: a flow from the browser (the proxy) or the crawler was recorded. `endpoint`: the first such flow of a route (method, host, port and the path with ids collapsed) since the trigger was set or the daemon started. `finding`: a finding was raised or reopened. `job`: a job ended. | |
| `when` | A flow query on the event's flow (`flow`, `endpoint`, `finding`). | every flow |
| `check`, `severity` | `finding`: the check id (`*` globs) and the lowest severity. | any |
| `kinds`, `states` | `job`: job kinds and end states (`done`, `failed`, `cancelled`, `interrupted`). | any kind, `done` |
| `max_runs_per_hour` | Runs started or held per rolling hour, 1-1000. | 10 |
| `enabled` | Switch it off without removing it. | on |

The run's input is the event's flow (`flow`, `endpoint`, and `finding` when the finding has one). It also gets these parameters, when the workflow declares them in `params`: `trigger`, `event`, `flow_id`, `route` (endpoint), `finding_id`, `check_id`, `title`, `severity`, `host`, `reopened` (finding), `job_id`, `job_kind`, `job_state` (job; the job's URL is the target).

What keeps it safe:

- Only a person sets triggers (audited `workflows.triggers.set`). Setting them **pins** each workflow's definition (its SHA-256): a workflow saved again later, by anyone, is skipped as `stale` until a person sets the triggers again (`oxytalon workflow triggers pin`). So a background run always runs a definition a person approved.
- A workflow that sends, runs extension commands or starts tools must carry its own `policy` block, and none may have a shell or pipe step.
- The policy's `approval` decides: `always` holds each run in the approval queue (with the trigger named; approving it does not use the agent budget), `over_budget` holds a run whose request budget is more than what is left of the workflow's daily cap, `never` runs it. A workflow that neither sends nor acts runs without approval.
- Nothing starts when the daily cap is spent, while the trigger's last run is still running or its approval still waits, past `max_runs_per_hour`, or while agents are stopped. Each such event is counted under `skipped` with its reason.
- Events caused by background runs (their flows, findings and jobs) never fire a trigger, so triggers cannot start each other.
- A workflow a trigger names cannot be deleted.

`oxytalon workflow triggers list` shows each trigger with the workflow's approval mode, daily cap and today's requests, whether it is stale, and what it did since the daemon started (started, held, skipped by reason, the last job or approval).

Gaps: the routes an `endpoint` trigger has seen are kept in memory (a restarted daemon fires again for routes it saw before); events the worker falls behind on are dropped and counted (`lagged_events`).

## Agents

Saving and deleting a workflow are changes: an agent's call waits for approval under policy `ask`. Running a workflow that sends is one approval whose cost is its `max_sends` capped by its policy's `max_requests`; under the default policy (`approval: always`) it is held even when the agent policy is `auto`. The definition is fixed when the run is held, so the run that is approved is the one the person saw. A workflow that never sends only reads and raises findings, so it runs at once. A workflow with a `command` step always needs approval under `ask`, whatever the commands' risk, and the approval lists the commands (`ext/command`); `workflow_check` lists them too. The approval fixes the workflow, not the extension: the commands run as the extension is loaded when the run starts, and their sends still count against `max_sends`.

Deleting a workflow waits for a person under `auto` too. A send in an agent's run that would carry a token captured from one site to another site is refused and fails the step, unless a person approved that run or set the trigger that started it; to be asked beforehand, give the workflow `approval: always`. What counts is where a value came from: anything a step makes of a site's answer (an extraction, a codec, a script) still belongs to that site. Two things leave no trace: which way a `branch` went, and what a tool that the workflow started as a job sends with a session profile, which is judged by that profile's own list ([FEATURES.md](FEATURES.md), Tokens of another site).

## Interfaces

- CLI: `oxytalon workflow list|show|check|save|rm|run [--trace]|debug start|step|continue|pause|stop|state|break|hooks|triggers list|add|rm|enable|disable|pin|clear|library|copy|chain|reading`, `oxytalon fuzz start --payload-workflow`. `show`/`run` accept a built-in's name; `copy NAME [--as NEW]` saves an editable copy.
- MCP: `workflows_list`, `workflows_builtins`, `workflow_get`, `workflow_check`, `workflow_hooks_list`, `workflow_triggers_list`, `workflow_save`, `workflow_copy`, `workflow_delete`, `workflow_run` (with `trace`), `workflow_debug`, `workflow_from_flows`, `workflow_reading`, and `payload_workflow` on `fuzz_start`.
- API: `WorkflowList`, `WorkflowBuiltins`, `WorkflowGet`, `WorkflowCheck`, `WorkflowSave`, `WorkflowCopyBuiltin`, `WorkflowDelete`, `WorkflowRun`, `WorkflowDebugStart`, `WorkflowDebugControl`, `WorkflowDebugState`, `WorkflowHooksGet`, `WorkflowHooksSet`, `WorkflowTriggersGet`, `WorkflowTriggersSet`, `WorkflowFromFlows`, `WorkflowReading` (JSON replies), and `StartFuzzRequest.payload_workflow`.
- Desktop: the **Workflows** view (`--view workflows`): saved workflows, a JSON editor with one step per line, an **Insert step** menu of templates (including `each`), a step outline, a **Starter library** section (preview or copy a built-in), **Check**, **Save** and **Delete** through the daemon, **Active workflow** (Run now) on a flow id or URL with payload and parameters (status, sends, findings, output and log), the passive workflows (**Run passively** with a filter, remove), **Background runs** (the triggers with their state and counts, on/off, Pin, Edit, Remove, and a form adding one for the selected workflow) and the **Shell steps** switch (a second click confirms). The Fuzzer has a **Payload workflow** field. ![Workflows view](screenshots/desktop/workflows.png)

  The editor opens on a **Graph** (switch to **JSON** for the text; both edit the same definition, the daemon's check stays the authority). Every step is a node coloured by its kind, showing its label, op, what it does and its `if`; the jumps are wires from its output ports (`next`, a branch's `then`/`else`, an each's `body`/`done`) to the steps they reach, dashed where the run just falls through to the next step, with a faint dashed line from a step with an `if` to where it goes when skipped. Drag an op from the **Add** row onto the canvas (or click it) to add a step (an `each` comes as a loop: the each, a body that goes back to it, and a stop); drag nodes to move them (their `pos`); drag from an output port to a step to connect it, right-click the port to clear the jump; the typed **data ports** sit on the node's sides — inputs on the left, outputs on the right, their names shown on hover or when the node is selected — and a data connection is drawn as a teal edge across the canvas: drag a data output onto a data input to wire it (both steps gain an id), right-click an input to clear it, and a wire whose types do not fit is refused with the daemon's reason (a list into a single value asks for an `each`); right-click a node to delete it (its data wires go too); drag the background or scroll to pan, **−**/**+**/**Fit** to zoom, **Auto layout** to place every node again. With no step selected, the **inspector** shows the workflow's settings: `max_sends` and its execution policy (approval, requests, daily cap, minutes, rate, methods, tools, hosts, stop on refusal; **Use defaults** removes the block); job, findings and endpoints steps are in the **Add** row like the others, and adding a job step lists its tool in the policy. The **inspector** on the right edits the selected step: its id (renamed everywhere it is named), a condition builder for its `if` and a branch's `when` (variable, test, value, ignore case; **Combine…** for `all`/`any`/`not` as JSON), a form for every field of its op, and where each port goes. **Run live** runs the editor's text on the Run pane's input and colours the nodes as the steps run (green ran, red failed, faded skipped, ×N passes, the wires taken drawn green); **Debug** starts paused before the first step, then **Step**, **Continue**, **Pause** and **Stop**; double-click a node (or tick **Breakpoint**) to pause there, also while a run is live. The step it waits at is outlined amber, the inspector shows the selected step's last pass (what it read and wrote, how long it took, its send's flow in History) and the run's **Variables** and log. An ordinary **Run** keeps a trace too: its **Path** lists every step taken. **Import** and **Export** read and write a definition as a `.json` file on this computer (a starter's JSON with its `definition` works too); **Copy JSON** puts it on the clipboard. ![Workflow graph after a run](screenshots/desktop/workflow-graph.png) ![Paused at a breakpoint](screenshots/desktop/workflow-debug.png)
