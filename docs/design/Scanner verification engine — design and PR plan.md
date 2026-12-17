# OxyTalon scanner verification engine: design and PR plan

Design reviewed and approved by Jurgen on 2026-12-17 (answers under Open questions).

## Summary

I propose a **verification engine** that every finding passes through: a finding is raised, then re-tested by an independent check before it is labelled `confirmed`, and anything that does not reproduce is labelled `refuted` and greyed out instead of reported as real. The scanner’s quality becomes something we measure, not something we hope for.

Your seven asks map onto one design:

| Ask | What it becomes |
| --- | --- |
| Confidence-based findings | Every finding carries a **tier** (`confirmed`, `likely`, `tentative`, `refuted`) next to the rule’s own confidence, and lists, reports and CI filter on the tier |
| Automatic verification | After a rule fires, a **verifier** for its kind of proof (reflection, error, boolean, timing, out-of-band, content) re-tests it with fresh payloads, inside the same scan’s budget |
| False-positive suppression | Refuted findings are hidden automatically; **suppression rules** (check, host, path, parameter, evidence pattern) are a project setting; marking a finding false positive offers “suppress similar”; a check that fires on most pages of a host is collapsed and downgraded |
| Differential testing | One shared primitive: baseline, control and attack, each repeated, compared with the Comparer’s masking; an endpoint that does not answer itself the same way twice is never judged |
| Evidence reproducibility | Every finding stores a **proof**: the ordered requests, what to look for, and the verifier that judged it. `oxytalon findings proof ID` prints it as raw requests and curl; reports carry a “how to reproduce” section |
| Scan verification tiers | A scan’s **verification level** (`off`, `standard`, `thorough`) decides how hard it verifies; reports and CI choose the lowest tier they show |
| Retest workflows | A `retest` job re-runs a finding’s proof (and optionally its rule) and records `still_present`, `not_reproduced` or `inconclusive` in the finding’s history; a scan-wide retest feeds the findings diff |

It also adds a **quality benchmark**: a lab of vulnerable endpoints next to safe lookalikes for every active rule, run in CI, so a change that adds a false positive or loses a true one fails the build. Nine PRs, listed under PR plan, after you approve this.

## Where the scanner stands today

Each rule decides on its own how sure it is, and nothing checks it afterwards. The pieces of a verification engine exist, but scattered across modules:

- **Confidence** (`low`, `medium`, `high`) is set by the rule’s `AlertDef` or `Finding::confidence`. The policy’s threshold drops low-confidence findings; nothing re-tests the rest.
- **Status** `confirmed` exists, but only a person sets it. `false_positive` hides one finding by its dedup key; the next host or path with the same noise raises a new one.
- **Proof material** is kept partly: an active finding stores its payload, its evidence flows and the attack request, but not the control it was judged against or what the rule looked for. You cannot re-run it.
- **Per-module verification** already works where it was built: the smuggler’s 3-round verify (High only when every round reproduces), `timing::attributable` for time-based rules, Param Miner’s weak-find marking, the not-found fingerprints shared by discovery and the probe rules (`oxytalon_compare::notfound`), access control’s `--expect-denied`, OAST callbacks.
- **Findings over time** compares two scans by re-observation (`findings diff`). There is no retest: “not seen” means the second scan did not reach it, not that it is fixed.

The last noise reports (T-7 hidden files, T-8 smuggler, T-10 miner, PR 226, PR 262) were all the same bug in different modules: a single signal taken as proof. The design below makes “reproduce it independently before calling it real” a property of the platform instead of each rule.

## Design

A finding moves through three stages: a rule raises it with a **proof**, a **verifier** re-tests the proof with fresh payloads against controls, and the outcome sets its **tier**. Suppression and retest are later passes over the same proof.

### Tiers

The tier is the machine’s evidence; the status (`open`, `confirmed`, `false_positive`, `fixed`) stays the person’s decision. Severity does not change with the tier.

| Tier | Meaning | Set by |
| --- | --- | --- |
| `confirmed` | Reproduced by an independent check: a fresh payload behaved the same and the control did not, or an out-of-band callback arrived | a verifier, OAST, the smuggler when every round reproduces |
| `likely` | The signal came back on a re-send, but no independent check exists for it or the check was inconclusive | the generic verifier; template matches; passive facts (a missing header is a fact) |
| `tentative` | Seen once and not verified: verification off, budget spent, a weak heuristic | the default for anything not verified; miner weak finds; smuggler timing-only |
| `refuted` | The verifier showed the payload did not cause it: the control showed it too, or it did not come back twice | a verifier, a suppression rule; listed greyed out, behind a “Show refuted” switch |

Existing findings are migrated to a tier from their confidence and source (high → `likely`, the rest `tentative`; OAST-confirmed and smuggler all-round findings `confirmed`). A finding a person sets to status `confirmed` shows as confirmed everywhere.

### Proofs (evidence reproducibility)

A proof is a small, ordered recipe stored with the finding:

- **Steps**, each a role (`baseline`, `control`, `attack`, `confirm`), the request bytes (or the flow that holds them) and an **oracle**: what the response must or must not show. Oracles: `contains` a marker (with HTML context for reflection), `matches` a pattern in a part, `status_in`, `same_as` or `differs_from` another step (masked comparison), `slower_than` a step by a delay, `oob_callback` for a payload id.
- **Target**: the insertion point label and the payload, so a verifier can build fresh variants with `points::inject`.
- **Verifier** and **verdict** of the last run.

Rules give their proof through an additive `Finding::proof(...)` builder in `oxytalon-active`; a rule that gives none gets a generic proof (the attack, with the evidence excerpt as the oracle, and the original value at the same point as the control). `oxytalon findings proof ID [--format raw|curl|json]` prints it, and reports get a “How to reproduce” block per finding: the requests, and what to look for.

### Verifiers (automatic verification)

A new pure crate, `oxytalon-verify`, holds one verifier per kind of proof. Each is a stepper like the miner’s and the smuggler’s (`step()` gives requests, `record()` takes responses, `report()` gives the outcome), so it is tested without a network and the engine sends through the scope-checked connector.

| Proof kind | Rules | How it is verified |
| --- | --- | --- |
| Reflection | XSS, CRLF, open redirect, SSTI output | a fresh random canary in the same payload shape must come back unescaped in the same context; the baseline never held it |
| Error | SQL, XPath, LDAP and template errors | the attack shows the signature twice; a benign value of the same length and the baseline never do |
| Boolean | blind SQL, NoSQL, XPath | 3 rounds of fresh true/false pairs (`AND 7=7` / `AND 7=8` with new numbers): true matches the baseline, false differs, every round |
| Timing | time-based SQL and command injection | two delays (3 s, then 6 s) must slow the response by about that much, a control stays fast; extends `timing::attributable` |
| Out-of-band | Log4Shell, SSRF, blind XSS | the callback is proof (`confirmed`); `thorough` mints a second payload and needs it to call back too |
| Content | exposed files, backups, `.git`, actuator, traversal | the signature still matches on a re-fetch, and two fresh random sibling names give answers unlike it (`notfound::alike`) |
| Generic | any rule without a proof kind | re-send the attack twice (evidence present), send the control (evidence absent); at best `likely` |

Outcomes: `confirmed`, `reproduced` (→ `likely`), `inconclusive` (endpoint unstable, errors, budget: the tier stays) and `refuted`.

### Differential testing

One primitive in `oxytalon-verify`, used by the verifiers and offered to rules through `Cx` (additive): responses grouped by role (baseline, control, attack) with repeats, compared with `oxytalon-compare`’s masking. It first checks **stability**: if two baselines differ, nothing on that endpoint is judged by body comparison, and the outcome is `inconclusive` instead of a false positive. Then `differs(attack, control)` and `same(attack, baseline)` across every repeat.

### False-positive suppression

- **Refuted** findings are kept with the verifier’s reason and listed greyed out; a “Show refuted” switch (on by default; CLI `--hide-refuted`, MCP `hide_refuted`) hides them.
- **Suppression rules**, a project setting `findings.suppress`: each `{check, host, path, param, evidence}` pattern with an action, `hide` or `downgrade` (to `tentative`), and a note. Applied when a finding is recorded and again to existing findings when the rules change; the finding names the rule that matched. Audited `findings.suppress.set`; agents need approval.
- **Suppress similar**: marking a finding `false_positive` offers a rule built from it (same check and host, the parameter as a pattern), shown before it is saved.
- **Storms**: when one check raises findings on more than 20 paths of a host in one scan, more than half of them with the same evidence, they are collapsed to `tentative` with a note. That is the catch-all page or the global header, not 20 bugs.

### Scan verification levels

A scan’s `verification` setting: `off` (as today), `standard` (verify every Medium and above, one verification each, at most 20% of the scan’s budget) or `thorough` (verify everything, two independent rounds, both timing delays). It applies to active, template and Param Miner scans (the smuggler already verifies). Reports and CI take a lowest tier: `report --min-tier likely` (default; tentative findings go in an appendix), and a future CI mode can fail only on `confirmed`.

### Retest workflow

A `retest` job takes finding ids or a filter (host, source, check, status, tier). Per finding it re-runs the proof through its verifier with fresh payloads and, with `rerun_rule`, the rule itself on the same insertion point. Outcomes: `still_present` (tier refreshed), `not_reproduced`, `inconclusive`. Each run is a row in the finding’s verification history (when, who, which job, outcome, the flows). `not_reproduced` suggests `fixed`; it sets the status only with `--mark-fixed`, and for an agent only through approval. Passive findings are retested by fetching the page again (GET and HEAD only, unless asked) and re-running the passive check. The findings diff shows each finding’s last retest beside “not seen”.

### Quality benchmark

A lab in `crates/core/tests/scanner_quality.rs`: for every active rule a vulnerable endpoint and the lookalikes that trip scanners (escaped output, a page that echoes everything, catch-all 200s, a WAF block page, an endpoint that is always slow, a page with a random token, an error page that always says “SQL”). It runs every rule with verification on and writes a precision and recall table to `docs/SCANNER_QUALITY.md` (regenerated with `OXYTALON_BLESS=1`, like `docs/CHECKS.md`). CI fails when a lookalike raises a non-refuted finding or a vulnerable endpoint stops being confirmed.

## Safety and budget

Verification sends more requests, so it follows the rules every sending tool already follows:

- Every verification and retest request goes through the `Connector` (scope on the resolved IP), is recorded as a flow (component `verify`, test = the finding and step) and counts against the job’s budget, rate limit, cancel and kill switch.
- Verification inside a scan uses that scan’s approval and budget (at most 20% of it at `standard`); an agent sees the extra estimate in the approval before anything is sent.
- A retest is its own job: `Action::RetestStart` (class Send, cost = the planned requests). Marking findings fixed from a retest is class Change.
- Verifiers only resend what the rule already sent, with fresh canaries or harmless variants. Unsafe methods and intrusive rules are retested only when the original scan had them opted in, and the retest says so first.
- Suppression rules and setting a tier by hand are audited; refuted findings are never deleted, so a wrong suppression can be undone.

## PR plan

Nine PRs, one at a time, each with its tests and the AGENTS.md status entry. No new dependencies: comparison is `oxytalon-compare`, sending is the existing replay path.

1. **V1 Tiers and storage.** Store migration 34: `findings.tier`, `findings.proof` (JSON), `findings.suppressed_by`, and a `finding_verifications` table; existing findings get a tier from confidence and source. Tier in the API (`Finding.tier`, `FindingFilter.tiers`), `findings list --tier`, MCP `findings_list` `tier`, reports group by tier. Nothing is verified yet.
2. **V2 `oxytalon-verify` crate.** Pure: proofs and oracles, the differential primitive with the stability check, the seven verifiers as steppers, tests against fake servers (vulnerable, escaped, echoing, unstable, slow, catch-all).
3. **V3 Quality benchmark.** The vulnerable-and-lookalike lab and `docs/SCANNER_QUALITY.md`, run against today’s scanner, so the table shows where we start and every later PR moves it.
4. **V4 Verification in the active scanner.** `Finding::proof` and `Cx` differential helpers (additive), proof kinds for the rules that have one, the engine verifying after each unit at the scan’s level, `ActiveSpec.verification` (proto, CLI `--verify off|standard|thorough`, MCP, desktop dialog).
5. **V5 Other sources.** Template scans (re-send with matchers and a not-found control), Param Miner, smuggler, OAST, access control and the API workbench set tiers from what they already know; templates and Param Miner take `verification`.
6. **V6 Suppression.** Suppression rules (setting, applied at record time and retroactively, audited, agents under approval), storms, “suppress similar”; API, CLI `findings suppress list|add|rm|test`, MCP.
7. **V7 Retest.** The `retest` job, the verification history, `--mark-fixed`, retest in the findings diff; API `StartRetest`, CLI `findings retest`, MCP `retest_start`.
8. **V8 Proofs and reports.** `findings proof ID` (raw, curl, JSON), “How to reproduce” in Markdown and HTML reports, `report --min-tier`, SARIF level and `tier` property.
9. **V9 Desktop.** Findings view: tier column and filter, a verification panel (proof steps linked to their flows, history), Retest, Suppress similar, the suppression rule editor; the verification level in the scan dialogs.

## Open questions for Jurgen

Answered 2026-12-17: every recommendation approved except question 3. Refuted findings are shown greyed out, with an option to hide them.

1. **Tier names**: `confirmed`, `likely`, `tentative`, `refuted`? (Alternative: Burp’s `certain`, `firm`, `tentative`, which collides with our existing confidence words.)
2. **Default verification level** for new scans: `standard` (Medium and above, at most 20% extra requests)? Or `off` until the benchmark shows it pays off?
3. **Refuted findings**: kept and hidden by default? Or shown, greyed out? Decided by option (default greyed out)
4. **Retest and status**: `not_reproduced` only suggests `fixed` unless `--mark-fixed`? Or sets it automatically?
5. **Passive retests** fetch only GET and HEAD unless asked?
6. **Suppression rules** per project, with an export/import, and a section in the user defaults for new projects?
7. **Reports** default to `--min-tier likely` with tentative findings in an appendix? Or everything in the main body as today?
8. **Order**: V3 (benchmark) before V4, so we have a “before” number? And nine PRs as listed?
