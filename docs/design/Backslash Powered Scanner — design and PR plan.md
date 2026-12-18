# Backslash Powered Scanner — design and PR plan

Dec 18, 2026 · @Jurgen Kobierczynski

## Goal

OxyTalon gets a scanner that finds server-side injection **without known payloads or error messages**: it watches whether the server treats input as code. It follows the technique James Kettle published in 2016 as Backslash Powered Scanner ([PortSwigger research](https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes)). OxyTalon’s own code implements it; nothing is copied.

The idea is to send **pairs of inputs** that differ only in whether they break the syntax of a surrounding context. One example is `\` against `\\`, and another is `'` against `\'`. A server that only stores or echoes the value answers both the same way. A server that parses it (in SQL, a template, JavaScript, a shell or an expression language) answers the breaking one differently from the harmless one, and does so consistently. Once a pair shows a consistent difference, the scanner narrows down the context with further pairs, such as string concatenation or arithmetic. It reports what it learned as a finding with the evidence pairs.

This finds bugs the 38 rule-based checks miss: unusual databases, custom template engines, filtered errors and second-order parsers. It suits OxyTalon’s verification engine because every finding is, by construction, a reproducible differential.

## Design

The rule works in three stages for each insertion point, stopping as soon as a stage finds nothing.

**1. Baseline and stability.** Send the point’s original value two or three times. If the answers are not stable (status and masked body alike, using `Differential::stable`), the endpoint is too noisy to judge and the point is skipped with a note. This is the step that keeps the false-positive rate down.

**2. The core probe pair.** Send two inputs built from the original value: one that would break a surrounding syntax and one that is semantically equivalent but harmless. The harmless one acts as the control. If the broken input answers like the baseline (or the control) and the harmless one differs, nothing is parsing it. The signal the rule looks for is the opposite: the harmless one matches the baseline and the breaking one does not, *and the pattern repeats* on a second round with fresh markers, so a one-off difference is not taken as proof.

**3. Narrowing the context.** Once the core pair shows a difference, the rule sends a few more pairs, each designed to confirm one class: whether the input is concatenated as a string, evaluated as arithmetic, or interpolated into markup. Each family is a small set of input builders returning the breaking and control forms for a given original value; the families live in one table (`families()`), so the catalogue grows by adding a row, not by editing the rule. The rule records which families showed a difference in the finding’s detail, so the analyst sees “behaves like a SQL string context” rather than a bare “possible injection”.

Each probe is attributed: the finding keeps the two exchanges of the strongest pair as its evidence flows, and the breaking input as its payload. Nothing destructive is ever sent; the inputs only test whether the server parses, they do not carry a working exploit.

## Fit with the active scanner and the verification engine

The scanner is a new active rule, not a crate of its own. It reuses what the 38 existing rules use, so there is little new plumbing.

- **Insertion points.** `crates/active/src/points.rs` already finds every place to inject (query, form, JSON, path, header, cookie, GraphQL, protobuf). The rule runs once per point, like any `RuleScope::Param` rule.
- **The probe.** Every pair is two `cx.send(...)` calls through the job’s `ActiveProbe`, so scope, the request budget, the per-host cap, the rate limit, the kill switch and cancellation all apply unchanged. No new network path.
- **The differential.** `crates/active/src/diff.rs` (`same_page`, `word_distance`, `strip_off`) and `oxytalon-verify`’s `Differential` (stability check, masking of dynamic and injected values, the `SAME` 0.95 / `DIFFERS` 0.85 thresholds) already do exactly the comparison the technique needs. The rule reuses them rather than inventing a new comparator.
- **Confirmation.** A finding carries a `ProofKind::Boolean` proof: the harmless input as the true template and the breaking input as the false template. The verification engine re-runs it, so the finding gets a **confirmed** tier and a stored proof with no extra code in the rule.
- **Findings.** Source `active`, one `AlertDef`, `check_id` `active/backslash`, CWE-20 with a note on the likely class (SQL, template, code). Severity Medium at first (it proves parsing, not yet a working exploit), Low confidence until a context is pinned down.
- **Policy.** It is an ordinary rule in the `injection` category, enabled by the default policy, strength-aware: Low strength sends the core pair per point, higher strengths add the follow-up pairs that narrow the context.

## Noise control and the quality benchmark

The technique is powerful but can be noisy, so the design puts the guards first.

- **Stability gate.** An unstable endpoint (step 1) is skipped, never reported. This alone removes most false positives, because a page that changes on its own would otherwise look like it reacts to the breaking input.
- **Repeat the signal.** The core difference must repeat with fresh markers before the rule continues. A single different answer is treated as noise.
- **Control input.** Every pair carries a harmless control of the same shape and length as the breaking input, so a length-sensitive or value-sensitive page does not read as a difference.
- **Verification tier.** The finding lands as `tentative`/`likely` and only reaches `confirmed` when the verification engine reproduces the boolean difference, so the analyst can filter on tier.
- **Benchmark gate.** The rule gets a case in `crates/core/tests/scanner_quality.rs`: a vulnerable endpoint that parses input and the lookalikes that fool scanners (an echo, a catch-all, a page that always differs, a WAF block). The result goes into `docs/SCANNER_QUALITY.md`, which is the gate: a change that adds a false positive or loses the true positive has to be blessed on purpose. This is the same discipline the 38 other rules follow.

## Decisions for Jurgen

1. **A rule, not a module.** I propose building it as one active rule (`active/backslash`) in the `injection` category, not a separate module with its own job. It reuses the active scanner’s targeting, probe, budget and policy, and shows up wherever active scans already run. Agree, or do you want it as its own toggle so it can be turned on and off apart from the other injection rules?
2. **Default on or off.** The 38 rules are on by default. This one is more request-hungry (several pairs per point). I’d leave it **on at Low strength** (core pair only) and let higher strengths add the narrowing pairs. Acceptable, or on only above Low?
3. **Severity.** A confirmed differential proves the server parses the input, which is strong evidence of injection but not yet a demonstrated exploit. I propose Medium severity, Low confidence until a context is pinned, rising to High once a family confirms a known class. Good?
4. **Scope of the first PR.** I suggest the pure differential logic plus the core pair and the stability gate (finds the bug, no context narrowing yet), with the benchmark case, then add the families in a second PR. This keeps each PR reviewable. Or build it whole in one PR?

## PR plan

Three small PRs, each green on CI before the next, as with the verification work.

| PR | What | Where |
| --- | --- | --- |
| **BP1** | The differential logic as a pure stepper (baseline, stability gate, core pair, repeat-the-signal, judging) with its own unit tests against a fake parsing server and its lookalikes. No engine wiring. | a new module in `crates/active/src`, reusing `diff.rs` and `oxytalon-verify` |
| **BP2** | The rule: wire the stepper into an `ActiveRule` (`active/backslash`), attach the boolean proof, raise the finding, register it in `rules/mod.rs`, add the catalogue row and the `scanner_quality.rs` case, bless `docs/SCANNER_QUALITY.md`. | `crates/active/src/rules/`, `crates/core` |
| **BP3** | The probe families that narrow the context (string, arithmetic, markup), strength-gated, each a row in `families()`, with a benchmark case per family and a finding detail that names the class. | `crates/active/src/rules/` |

No new crates or dependencies, no proto or client changes (it is an existing active rule, so it already shows up in `active scan`, the CLI, MCP and the desktop active-scan dialog). After BP1 merges I reset the branch to `origin/main` and open BP2, as the verification PRs did.

If you’re happy with the decisions above, I’ll start BP1.
