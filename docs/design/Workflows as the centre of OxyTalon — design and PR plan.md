# Workflows as the centre of OxyTalon — design and PR plan

Dec 21, 2026 · @Jurgen Kobierczynski

Workflows become the glue between OxyTalon’s tools in 7 pull requests: a workflow can start any tool as a step, record and update findings with full evidence, and every sending run is held to a written execution policy. Safe execution comes first in the build order, because chaining multiplies how much a workflow can send.

This builds on what exists today: active and passive workflows, the step debugger, the playbook runner (which already starts jobs and waits for them) and the scanner verification engine (tiers, proofs, retests).

## Decisions needed

1. **Workflow runs become jobs.** Today a run is one synchronous call. A run that waits for a crawl or a scan needs progress, cancel and a place on the Dashboard. Recommended: yes, every active run is a `workflow_run` job.
2. **Playbooks stay, but as built-in workflows.** Recommended: keep the four playbooks by name, rebuild them as read-only workflows once the job step exists, so there is one chaining mechanism.
3. **Background runs from events.** A workflow could start by itself when something happens (a new endpoint, a finding raised, a job finished). Recommended: yes, switched on by a person only, and never sending without a policy that has a budget and a daily cap.
4. **Screenshots on findings.** Recommended: store page screenshots as attachments to findings, taken by the headless browser the crawler already uses.

## 1. Chaining workflows with modules

A new `job` step starts any existing OxyTalon tool, waits for it to finish and hands its results to the next steps as variables. It uses the same engine entry points the playbook runner uses, so scope, budgets and the module switches apply unchanged.

| Step `tool` | Starts | Results it hands on |
| --- | --- | --- |
| `browser_crawl` | SPA crawler | endpoints (method, URL, parameters, dynamic), flow ids |
| `crawl`, `discover` | link crawler, content discovery | URLs found, flow ids |
| `mine` | Param Miner | hidden inputs per endpoint, unkeyed cache inputs |
| `active_scan` | active scanner (with `found_inputs`) | finding ids, flow ids |
| `fuzz` | Intruder attack | results (status, length, anomalies), flow ids |
| `dom_scan` | DOM analysis | finding ids, page structures |
| `template_scan`, `smuggle`, `api_authz` | the other scanners | finding ids |

Results are lists, so the existing `each` loop walks them. Two read steps go with it: `endpoints` (the inventory: Site map routes, Param Miner inputs, JS Miner endpoints, by host and filter) and `findings` (stored findings by filter, as objects with id, check, tier, URL and parameter).

The chain from the request, as a workflow:

1. `browser_crawl` the seed, keep the dynamic endpoints.
2. `each` endpoint: `mine` its parameters.
3. `active_scan` the endpoints with the inputs mining found.
4. `each` new finding: a `branch` on its tier; confirmed ones get colour and a note, tentative ones a `retest`.

A step’s limits (requests, rate, minutes) are its own fields and also count against the workflow’s policy (section 3). A child job is cancelled when the workflow is cancelled or the kill switch is on.

## 2. Evidence-aware workflows

Findings become objects a workflow reads and updates, not only creates. The `finding` step today always records an occurrence; it gains an explicit identity and evidence.

- **Update, not duplicate.** The step computes the finding’s key (check, host, path, parameter) the way the store already does. An existing finding gets a new occurrence and a verification row; its tier only rises, a refuted or suppressed one stays as the person or rule left it. `mode: create | update | upsert` (default `upsert`); `update` on a missing finding is a step error.
- **Evidence attached.** `flows` (request and response pairs, any number), `screenshot` (a page drawn by the headless browser, stored as an attachment), `reproduction` (the existing proof format: kind, point, payload, what to look for, the control) and `steps` (numbered manual steps as text).
- **Confidence and tier.** The step sets confidence; the tier comes from the verification engine as for every other source. A workflow that verifies something itself (two rounds, a control) records that as a verification with verifier `workflow:<name>`.
- **Findings as input.** The `findings` read step and the `finding` object (`{{f.id}}`, `{{f.tier}}`, `{{f.url}}`) let a workflow triage: retest, colour the flow, add a note, or set a status, which stays an audited change that agents need approval for.

Storage: one migration adds `finding_attachments` (finding, kind screenshot/file, blob hash, caption, actor, time). Screenshots and reproduction show in the Findings detail and in reports, under “How to reproduce”.

## 3. Safe execution policies

Every workflow that sends carries a `policy` block, checked when it is saved and enforced by the engine on every request the workflow or its child jobs send. Scope still decides first; a policy can only narrow, never widen.

| Field | Meaning | Default |
| --- | --- | --- |
| `max_requests` | requests per run, child jobs included | 500 |
| `rate` | requests per second, shared with child jobs | 5 |
| `hosts` | allowed hosts (`*.example.com`), inside scope | the scope |
| `methods` | allowed methods | GET, HEAD, OPTIONS |
| `tools` | job steps it may start | none |
| `daily_cap` | requests per day, all runs together | 5,000 |
| `approval` | `always`, `over_budget` or `never` | `always` for agents and background runs |
| `max_minutes` | wall clock per run | 30 |

Rules that do not change with the policy:

- An agent’s run is approved once, for the policy’s full budget; the approval lists the hosts, methods and tools.
- A background run (started by an event) needs a policy a person saved, and sends nothing past its daily cap; `approval: always` holds it in the approval queue.
- A request outside the policy is refused and counted, like a scope refusal; the run goes on unless `stop_on_refusal` is set.
- Policy changes are audited, and saving a policy that widens methods or tools is person-only.

## PR plan

Seven reviewable PRs, in this order; each adds its API message once and exposes it through the CLI, MCP and the desktop.

| PR | Delivers | Depends on |
| --- | --- | --- |
| WP1 | Workflow runs as jobs: progress, cancel, Dashboard row, results | PR 331 |
| WP2 | Execution policies: the `policy` block, enforcement, approval cost from the policy | WP1 |
| WP3 | The `job` step for crawl, browser crawl, discovery, Param Miner, active scan, DOM scan | WP2 |
| WP4 | `endpoints` and `findings` read steps, the `job` step for fuzz, templates, smuggler, API authz | WP3 |
| WP5 | Evidence: `finding` upsert, attachments migration, screenshots, reproduction, reports | WP1 |
| WP6 | Background runs from events, with daily caps and person-only switch | WP2 |
| WP7 | Desktop: job nodes in the graph, policy editor, evidence in Findings; playbooks rebuilt as built-in workflows | WP3-WP6 |

Each PR gets an end-to-end test against a local lab with a safe twin, and the policy PR gets tests that try to break it: a request to another host, a POST under a GET-only policy, a child job past the budget.
