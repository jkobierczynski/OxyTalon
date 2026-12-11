# SAML / OAuth2 / OIDC Security Workbench

OxyTalon design doc · draft for Jurgen's review · Dec 10, 2026

**What this is.** A new built-in OxyTalon module — `auth`, "Auth workbench" — that gives the CLI, the desktop app and agents one set of federated-auth testing tools: JWT / token manipulation, OAuth2 flow analysis and testing, PKCE checks, redirect-URI validation, and SAML XML / signature inspection and replay. Built the established way (pure crate → core glue → API → CLI → MCP → desktop), every send through the scope-checked `Connector` and the agent approval path. This doc proposes the scope, the crate layout, the exact surface on each client, the dependency decisions, and a PR plan — and asks you six questions before any code.

[1 · Why / positioning](#why)\
[2 · The module](#module)\
[3 · New crate `oxytalon-auth`](#crate)\
[4 · Crypto & dependency decisions](#deps)\
[5 · Store footprint](#store)\
[6 · Jobs (active tests)](#jobs)\
[7 · Agent actions](#agent)\
[8 · API (proto)](#api)\
[9 · CLI](#cli)\
[10 · MCP](#mcp)\
[11 · Desktop](#desktop)\
[12 · Safety](#safety)\
[13 · Phasing (PRs)](#phasing)\
[14 · Open questions](#questions)

## 1 · Why, and where it sits

The roadmap already anticipates this layer: *"Later: JWT, OAuth and OIDC-aware sessions, refresh tokens, request signing"* and *"Other classes: OAuth and OIDC misconfigurations"*. Today the pieces are scattered and shallow:

- The **Decoder** decodes a JWT but never verifies it, and does nothing with OAuth/OIDC/SAML.
- The **JWT example extension** (`extensions/examples/jwt`) shows token editing, but as a WASM SDK demo — it imports nothing, sends nothing, and isn't wired into Replay, scope or findings.

This module makes auth testing a first-class, send-integrated capability, consistent with Sequencer, Comparer and Param Miner: one pure crate for the logic, one API, the same limits for all three operators. It demonstrates auth flaws; per the project's non-goals it stops at demonstration — no account-takeover tooling.

## 2 · The module

A new builtin, kind `B` (feature module), in the `BUILTINS` table:

```
Builtin {
  id: "auth",
  name: "Auth workbench",
  kind: B,
  description: "SAML, OAuth2 and OIDC testing: token manipulation, flow analysis, \
                PKCE, redirect-URI validation, SAML inspection and replay",
  views: &[("auth", "Auth", 155, "JWT/OAuth/OIDC/SAML workbench")],
  actions: &[
    ("auth.send_to", "Send to Auth workbench", Flows, Some("auth")),
    ("auth.send_node", "Send to Auth workbench", SiteNode, Some("auth")),
  ],
}
```

**Default on or off?** Inspection and token minting are local/read-only; every request it puts on the wire already goes through `perform` + scope + approval, exactly like Replay and the Fuzzer (both default on). I lean **default on**. If you'd rather it behave like the active scanner (`DEFAULT_OFF`), that's a one-line change — see Q4.

## 3 · New pure crate `oxytalon-auth` (`crates/auth`)

No I/O, like `oxytalon-fuzz` / `oxytalon-miner` / `oxytalon-compare`. Everything that sends does so through a trait the engine implements (same shape as the miner/cache steppers and the workflow `Host`). Four source files:

### 3a · `tokens.rs` — JWT & token manipulation

- Parse a JWS (header.payload.signature) and detect JWE; decode header + claims; surface standard claims (`exp nbf iat iss aud sub jti nonce azp`) with human-readable times and pass/fail on validity windows.
- **Verify / sign:** HS256/384/512 (HMAC over `sha2`, built in-crate — no new dep, same as `jwt-core`), RS256/384/512 and PS256/384/512 (`rsa` + `sha2`).
- **Attack generators** (each returns a modified token + an explanation of what a vulnerable verifier does): `alg:none` and case variants (`nOnE`); RS→HS algorithm confusion (sign with the server's public key / embedded cert as the HMAC secret); `kid` path-traversal and SQLi; `jwk` self-signed-key header injection; `jku`/`x5u` header pointing at an attacker URL (OAST payload when Collaborator is on, else inert); empty-signature / signature-stripping; claim tampering (expiry, `sub`, roles).
- **PKCE math:** `code_challenge = base64url(SHA256(verifier))`; verify a (verifier, challenge, method) triple; compute a challenge from a verifier; classify `plain` vs `S256`.

### 3b · `oauth.rs` — OAuth2 / OIDC flow model

- Parse an **authorization request** (query/form): `response_type, client_id, redirect_uri, scope, state, nonce, code_challenge[_method], response_mode, prompt`.
- Parse an **authorization response** (redirect `Location`, fragment, or `form_post`): `code, state, error, access_token, id_token, token_type`.
- Parse the **token endpoint** request/response: `grant_type, code, code_verifier, client_id/secret, refresh_token` → `access_token, refresh_token, id_token, expires_in, scope`.
- **Classify** the flow: authorization code, code+PKCE, implicit, hybrid, client credentials, ROPC, device code, refresh.
- **Static checks** over one or a correlated pair of captured flows (passive, mostly informational/low findings): missing/short/reused `state` (CSRF), missing OIDC `nonce` (replay), PKCE absent for a public client, `plain` PKCE method, implicit/ROPC in use, token carried in a URL (history/referer leak), id_token `aud`/`iss`/`nonce` mismatches, scope escalation between request and grant, auth material over non-TLS.

### 3c · `redirect.rs` — redirect-URI mutation generator

Given an observed/registered `redirect_uri`, generate candidate values that probe lax validation, each tagged with its technique and the vulnerable behaviour it would prove: subdomain and suffix/prefix confusion, path append and `../` traversal, `%2f` and backslash tricks, `@userinfo` host confusion, open-redirect chaining, scheme downgrade to `http`, `localhost`, extra/duplicate parameters, fragment injection, double-encoding, unicode dot. A small stepper drives "send the modified authorization request, read the resulting `Location`/accept" and judges whether the server honoured the attacker value.

### 3d · `saml.rs` — SAML inspection & replay

- **Decode** both bindings: base64 (POST) and `DEFLATE`+base64 (redirect); `flate2` is already approved for inflate.
- **Parse & inspect** (needs an XML crate — see Q1): message type (`AuthnRequest` / `Response` / `LogoutRequest`), `ID`, `IssueInstant`, `Issuer`, `Destination`, `Status`; each `Assertion`: `Subject`/`NameID` (+Format), `Conditions` (`NotBefore`/`NotOnOrAfter`, `AudienceRestriction`), `AuthnStatement`, `AttributeStatement`; each `Signature`: where it sits (Response vs Assertion), `SignatureMethod`, `DigestMethod`, `Reference URI`, `Transforms`, embedded `X509Certificate`, `KeyInfo`.
- **Inspection findings** map to the known SAML attack classes: unsigned Response/Assertion; signature on one but not the other (XML Signature Wrapping surface); weak algo (RSA-SHA1, SHA-1/MD5 digest); no `AudienceRestriction`; absent/over-long validity window; missing `InResponseTo`/`Recipient` (replay / recipient confusion); NameID comment-injection surface; transforms that enable wrapping.
- **Mutate & replay:** edit the decoded XML, re-encode to the right binding, send through Replay/the connector; ship XSW templates (move the signature, inject a second assertion); optionally re-sign with a private key + cert the tester provides (`rsa`+`sha2`, with the c14n caveat below).
- **Signature verification** is the hard part — see Q3. It needs exclusive XML canonicalization (c14n), for which no crate is approved. Proposal: ship *inspection + replay* first and label verification "unverified (c14n variant unsupported)" where we can't do it; invest in c14n later if you want true verification.

## 4 · Crypto & dependency decisions

Already approved and in the tree: `rsa` 0.10, `sha2` 0.11, `base64`, `rand`, `flate2`, `aes`, `cfb-mode`, `rustls`/`ring`.

| Need | Plan | New dep? |
| --- | --- | --- |
| HMAC-SHA2 (JWT HS\*) | Build HMAC over `sha2` in-crate (precedent: `jwt-core`) | No |
| SHA-1 (SAML digests, legacy JWT) | Pure in-crate impl (precedent: `crates/scan/src/zap/util.rs` already has SHA-1 for Retire.js) | No |
| MD5 (weak-algo flagging only) | Flag by name; never need to compute it | No |
| RSA sign/verify (RS\*/PS\*, SAML RSA-SHA1/256) | `rsa` + `sha2` | No |
| ES256 / EdDSA JWT, ECDSA SAML | Not available today | Q2 — defer, or approve `p256`/`ecdsa`/`ed25519-dalek` |
| **XML parsing for SAML** | Read-only DOM for inspection; text/writer for re-encoding | Q1 — **required**: approve `roxmltree` (+ maybe `quick-xml`) |
| XML c14n (true signature verify) | No crate; scope decision | Q3 |

So the **only unavoidable new dependency is an XML parser** for SAML. I recommend `roxmltree` (MIT/Apache-2.0, read-only, allocation-light, safe — a good fit for inspection) and, if we re-serialise through a writer rather than editing bytes, `quick-xml` (MIT). Both are permissively licensed per the MIT-OR-Apache rule. Everything else is covered by crates already approved or by small in-crate implementations with existing precedent.

## 5 · Store footprint

Deliberately minimal — the workbench operates on existing flows, Replay and findings rather than a new store of its own:

- A findings source `auth` (`SOURCE_AUTH`), checks `auth/jwt-*`, `auth/oauth-*`, `auth/pkce-*`, `auth/redirect-*`, `auth/saml-*`. `findings.source` is already a free column, so this likely needs *no* new migration — just the constant and the enum entry.
- Active tests reuse the existing `jobs` / `job_results` tables (like the active scanner and Param Miner).
- **No new tables in v1.** Token/SAML editing is stateless like the Decoder; a signing key is a setting (below), not a table. If you want saved "workbench documents" (named token/SAML drafts), that's a small later migration — see Q5.

## 6 · Jobs (active tests)

Most of the module is read + compute + a single edited send through Replay (no job needed). The one genuinely multi-request test is redirect-URI validation:

- `oauth_redirect` job — a baseline authorization request, then one send per candidate `redirect_uri`, judging the redirect/accept. Send-class, like `fuzz`.
- A "token attack battery" (send each attack token, compare responses) is fuzz-shaped; v1 can lean on the existing Fuzzer with an auth payload source, or get its own small job later. I'd keep it out of v1 to stay focused.

## 7 · Agent actions (`perform` / `verdict`)

- Inspection, flow analysis, PKCE checks, token minting, SAML editing → pure reads/compute, **no Action** (run directly, like the Decoder and Comparer's read side).
- `AuthRedirectScan(spec)` → `ActionClass::Send`, cost = candidate count; the approval shows the base authorization URL and the techniques.
- Sending an edited token or SAML message rides the existing `ReplaySend` path, so it is already gated and budgeted.
- Setting a default signing key → `agent::human_only` (person-only), stored like the OAST token / network passwords (separate column, never returned or audited in clear).

## 8 · API (proto)

Reads & compute (no side effects): `InspectToken`, `AnalyzeOAuthFlow` (flow id(s) or raw), `CheckPkce`, `InspectSaml`, `MintToken` (apply an attack / re-sign → returns bytes, sends nothing), `BuildSamlReplay` (edit + re-encode → bytes). Job: `StartRedirectUriScan` (with `dry_run`). Everything else reuses existing `SendReplay`, `ListFindings`, job and `FindingFilter.source="auth"` RPCs.

## 9 · CLI

```
oxytalon auth jwt inspect [--flow ID | --raw TOKEN]
oxytalon auth jwt mint --flow ID --attack alg-none|rs-to-hs|... [--key F]
oxytalon auth jwt attacks            # list available attacks
oxytalon auth pkce check --verifier V --challenge C [--method S256|plain]
oxytalon auth pkce challenge --verifier V
oxytalon auth oauth analyze FLOW...  # classify + static checks
oxytalon auth oauth redirect-scan --flow ID [--dry-run]   # job
oxytalon auth saml inspect [--flow ID | --raw B64] [--binding post|redirect]
oxytalon auth saml edit  --flow ID ... | saml replay --flow ID [--sign F]
```

Reads need no send; `mint`/`edit` emit bytes; `redirect-scan`/`replay` send through the connector.

## 10 · MCP

Read-only: `auth_token_inspect`, `oauth_flow_analyze`, `pkce_check`, `saml_inspect`. Compute: `auth_token_mint`, `saml_build`. Job (approval): `oauth_redirect_scan_start`. Status/results via the existing job tools; findings via `findings_list source=auth`.

## 11 · Desktop — the Auth view

One tab (`auth`, order 155) with four sub-panes, each able to receive a flow via the "Send to Auth workbench" context action on History and Site-map nodes:

- **Token** — paste or send a JWT; decoded header/claims; verify against a key; edit; one-click attacks; "Send to Replay".
- **OAuth** — pick the flow(s) from History; a leg-by-leg view of the flow; a checks panel; launch the redirect-URI scan.
- **PKCE** — a verifier/challenge calculator and checker.
- **SAML** — decode a SAMLRequest/Response; tree view; issues panel; edit + re-encode; XSW templates; "Send to Replay".

Screenshots land in `docs/screenshots/desktop/auth-*.png`, as with other views.

## 12 · Safety

- Every request leaves through the `Connector` (scope on the resolved IP) and `perform`/approval; the kill switch applies.
- Signing keys the tester supplies are a person-only setting, stored like the OAST token (separate column, never returned or audited in clear); key material is redacted from findings and audit.
- `jku`/`x5u`/SSRF-style attacks that need a callback use Collaborator (OAST) when it's on, otherwise they're offered as inert payloads.
- Scope: demonstrate auth flaws, full stop — no session-riding or takeover automation.

## 13 · Phasing (one PR each, into `main`, no auto-merge, your review)

1. **PR1** — `oxytalon-auth` crate: `tokens.rs` (JWT parse/verify/sign HS+RS+PS, PKCE math, attack generators) + unit tests. No engine wiring.
2. **PR2** — `oauth.rs`: flow parsing, classification, static checks (pure) + tests.
3. **PR3** — `saml.rs`: decode, parse, inspection issues, re-encode (needs the XML dep from Q1) + tests.
4. **PR4** — `redirect.rs`: mutation generator + redirect-scan stepper (pure) + tests.
5. **PR5** — core glue: module registration, `SOURCE_AUTH`, the read/compute RPCs + convert, CLI + MCP for reads/compute, audit.
6. **PR6** — the `oauth_redirect` job end-to-end: core + tests, CLI, MCP, agent approval.
7. **PR7** — desktop Auth view + context actions + screenshots.

Follow-ups if you want them: ES256/EdDSA (Q2), true SAML signature verification via c14n (Q3), saved workbench documents (Q5), token-attack-battery job.

## 14 · Open questions for you

**Q1 — XML crate.** Approve `roxmltree` (and possibly `quick-xml` for writing) for SAML? This is the one unavoidable new dependency.

**Q2 — Elliptic-curve tokens.** Defer ES256/EdDSA (and ECDSA SAML), or approve `p256`/`ecdsa`/`ed25519-dalek` now? HS\* and RS\*/PS\* cover most real traffic.

**Q3 — SAML signature verification depth.** Ship inspection + replay first (verification best-effort, labelled when c14n variant is unsupported), or invest in exclusive-c14n up front for true verification?

**Q4 — Module default.** Default **on** (inspection-first, sends still gated), or `DEFAULT_OFF` like the active scanner / discovery?

**Q5 — Persistence.** Stateless like the Decoder (my default), or do you want saved named token/SAML workbench documents (a small later migration)?

**Q6 — JWT overlap.** Keep the existing JWT example extension as the SDK demo and build token handling fresh in the core module, or retire/trim the extension? (I'd keep both — they serve different purposes.)

Once you've picked on Q1–Q6, I'll start at PR1 and go in order, each as its own PR for your review and merge. Nothing ships until you say.