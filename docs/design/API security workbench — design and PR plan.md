# OxyTalon API security workbench: design and PR plan

Design reviewed and approved by Jurgen on 2026-12-15 (decisions at the end).

## Summary

I propose one new built-in module, **API workbench** (`api`), built around a stored **API model**: the operations, parameters, schemas and security rules of every API the project knows. Today an import produces seed flows and then forgets the spec. Under this design the spec stays in the project, and every feature below reads it.

The seven asks map onto five tracks, built as 17 PRs after v0.5.1 is out and you have approved this design:

1. **API model + OpenAPI coverage + undocumented endpoints.** Coverage per operation, parameter and status code, per identity and per tool. Traffic that matches no documented operation becomes a list of shadow endpoints.
2. **Auth profiles and request signing.** Session profiles get a credential section: bearer, API key, Basic, OAuth 2 client-credentials, refresh-token and password grants with automatic refresh, HMAC signing and AWS SigV4. Secrets are kept apart from the audited config.
3. **Authorization matrix.** Operations × identities, with the expected access written down (from the spec's `security` rules, roles you declare, or both). Only mismatches become findings (BOLA, BFLA, missing authentication).
4. **GraphQL, schema-aware.** A stored schema (from introspection, an SDL file or recovered from field suggestions), every argument as an active-scan insertion point, coverage of queries and mutations, plus depth, alias and batching tests and per-field authorization.
5. **gRPC and Protocol Buffers.** gRPC messages decoded in every view, with or without a schema. Schemas come from `.proto` files or server reflection. Messages can be edited as JSON in Replay and Intercept, protobuf fields are fuzzer and active-scan insertion points, and `.proto` files import as seed flows. This track needs one dependency decision (see Dependencies).

**Safety rules are unchanged.** Every request goes through the scope-checked `Connector`. Writes (PUT, PATCH, DELETE, GraphQL mutations, gRPC methods not marked read-only) stay opt-in. Agents need approval for every sending job, and the cost is shown up front.

## What exists today

Most of the pieces exist but are not joined up. The main gap is that an import keeps no model of the API, so nothing can say what was documented, what was tested, or what lies outside the spec.

| Area | What is there | Gap for the workbench |
| --- | --- | --- |
| Import (`crates/import`, module `import`) | OpenAPI 3, Swagger 2, HAR, Postman with environments, GraphQL introspection. Each operation becomes an unsent seed flow (`import_flows`: flow id + label). Unsafe methods and mutations are opt-in. | The spec itself is thrown away: no path templates, parameter schemas, response schemas or `security` rules are stored. Scans cannot take an import as a target (the roadmap's "feed scans" item is still open). |
| Access control (`core/access.rs`) | Identity replay, horizontal IDOR (id slots swapped across identities) and vertical checks (route and verb as a lower role), the built-in `unauthenticated` identity, and the desktop verdict matrix. | It is flow-driven, not operation-driven. There is no expected policy, so every "same resource" result is reported, even where the access is intended. |
| Session profiles (`crates/session`) | Cookie jar, extract and inject rules, macros (before, every N, on status or match), variables, tracked hosts. Used by replay, fuzzer, races, scans and crawls. | No first-class credentials. OAuth refresh can only be faked with an on-401 macro and a regex. There is no token-lifetime handling and no signing step. Secrets would land in the audited config. |
| GraphQL | Import from introspection. Active rule 100012 (introspection, field suggestions, batching, GET/simple-POST CSRF). JS Miner finds operations in scripts. | No stored schema. GraphQL arguments are not insertion points (the scanner sees one JSON string `query`). No mutation coverage and no per-field authorization. |
| Discovery and Param Miner | Content discovery, route extraction, hidden-parameter mining, learned names, SecLists. | They do not know the spec, so they cannot target "siblings of documented routes" or report "exists but undocumented". |
| JS Miner and browser crawler | Endpoints from scripts (dynamic ones flagged), crawler endpoint lists. | Not compared with any spec. |
| HTTP/2 | Proxy, replay and race over h2. | Trailers are forwarded but not captured, and gRPC's `grpc-status` lives in trailers. No protobuf or gRPC framing awareness anywhere. |
| Crypto | SHA-2, in-crate HMAC-SHA256/512 (`crates/auth`), RSA. | Enough for HMAC signing and SigV4 with no new crate. |

## Architecture

The design follows the pattern of every recent module: pure no-I/O crates decide what to send and judge what came back, the engine sends through the `Connector` and records, and the API, CLI, MCP and desktop only translate.

### The API model (`crates/apimodel`, pure)

One normalised description that every source produces and every feature reads:

- **Api**: id, kind (`openapi`, `swagger`, `postman`, `graphql`, `grpc`, `har-inferred`), title, servers and base path, source SHA-256.
- **Operation**: stable key (`GET /pets/{petId}`, `query user`, `mutation deleteUser`, `/pkg.Svc/Method`), operation id, tags, whether it is **safe** (GET, HEAD, OPTIONS, a GraphQL query, a gRPC method marked `NO_SIDE_EFFECTS`), parameters by location (path, query, header, cookie, body field, GraphQL argument, protobuf field) with a schema, request content types, documented responses (status to schema), and **security requirements** (schemes and scopes, or explicitly none).
- **Schema**: a bounded JSON Schema subset (type, format, enum, required, properties, items, min/max, pattern, `additionalProperties`, `oneOf`/`anyOf`/`allOf` flattened), with an in-crate validator that reports the path of each violation. GraphQL types and protobuf messages map onto it.
- **Matcher**: compiles path templates into a routing table (literal segments win over parameters, longest match first), so any flow can be mapped to its operation in microseconds.

`crates/import` is refactored to emit an `Api` next to the seed requests it already builds, so existing imports keep working. Example generation moves onto the model, so the GraphQL, OpenAPI and proto generators share one example-value engine.

### Storage (one migration)

- `apis`: the model as JSON, its import, kind, title, SHA-256. Create, replace and delete are audited (`api.create`, `api.replace`, `api.delete`), like `import.create`.
- `api_operations`: one row per operation (key, method, template, safe, tags), so coverage queries are SQL.
- `api_hits`: flow to operation links with identity, component (proxy, replay, fuzzer, active, ...), status, and a small conformance JSON (undocumented status, schema violations). Derived from flows, so not audited. Bounded (1,000,000 rows, oldest pruned) and rebuilt by a passive rescan.
- `api_unmatched`: traffic to an API's hosts that matches no operation, grouped by method and inferred route (`/users/{id}/export`), with count, first and last flow, and source (proxy, crawler, JS Miner, discovery).

### Module and flow of data

- New built-in module **`api`** ("API workbench"), which requires `import`. View `api` (order 125, next to Imports). Context actions on flows, site-map nodes and imports.
- `scan_flow` (the passive worker) matches every in-scope flow with a response against the stored models, from any origin, since coverage should count the tools' own tests. The proxy path itself is not touched.
- Sending features are **jobs** (`api_authz`, `graphql_scan`, `api_undocumented`), with preview, budget, rate, cancel, kill switch and agent approval, exactly like `oauth_redirect` and `param_mine`.
- Findings get one new source, `api` (`SOURCE_API`), added to `FINDING_SOURCES`. No migration is needed, because the source column is free text.
- Auth profiles and signing extend **session profiles**. They are not a new concept, so every tool that already takes `--session-profile` gets them for free.

### Safety

- Every send goes through `Connector` and is scope-checked on the resolved IP, including token endpoints, reflection calls and signing-related requests.
- Unsafe operations (non-GET HTTP, GraphQL mutations, gRPC methods without the `NO_SIDE_EFFECTS` option) are excluded unless `include_unsafe` is given, and the preview lists them by name.
- Every sending job is a Send-class `Action` for agents, costed by its planned request count plus session macros and token refreshes.
- Credential secrets are never written to the audit log, never returned by any API (only `has_secret`), and never shown to MCP.

## Feature designs

### 1. OpenAPI coverage analysis

For each stored API, the workbench answers "what have we actually tested?" per operation, parameter, status code, identity and tool.

- **Per operation**: hit or not; statuses seen (2xx, 4xx, 5xx); identities that reached it; components that sent to it (proxy, replay, fuzzer, active, authz, ...); last tested.
- **Per parameter**: documented parameters seen with a value, parameters an active scan or fuzz job actually attacked (from job results' insertion-point labels), and parameters never exercised.
- **Conformance** (passive, on matched flows): status codes the spec does not list; response bodies that violate the response schema; response properties the schema does not declare. The last one hints at excessive data exposure and raises an Info finding, `api/undocumented-response-field`. Hidden request parameters that Param Miner found on a documented operation raise `api/undocumented-parameter`.
- **Acting on gaps**: "scan untested operations" and "fuzz this parameter" start the existing tools on the operation's seed flow. Active, template, smuggle and authz scans gain a target `Api { api, filter }` (operation key, tag or path glob). That closes the roadmap's open "feed scans" item.
- **Reports**: a coverage section in Markdown and HTML reports, and a CSV export.

### 2. Undocumented endpoints

Two halves: what traffic already shows, and what a bounded job can find.

- **Passive (no requests)**: every flow to an API's hosts that matches no operation goes to `api_unmatched`, grouped by inferred route (ids collapsed the way the crawler's `route_of` does). JS Miner endpoint items, crawler endpoint lists and discovery hits for those hosts feed the same list, each marked with where it came from. An entry that answered 2xx raises an Info finding `api/undocumented-endpoint`. It becomes Medium when the documented sibling requires authentication and this one answered without it.
- **Active job `api_undocumented`**: candidates built from the model, judged with Discovery's not-found fingerprints (`oxytalon_compare::notfound`):
  - other methods on documented paths (OPTIONS and `Allow` first, then HEAD and GET; PUT, PATCH and DELETE only with `include_unsafe`);
  - version siblings (`/v1` to `/v2` and `/v3`, `/beta`, `/internal`, `/admin`);
  - the spec's own nouns combined with common actions (`export`, `search`, `count`, `bulk`, `me`, `debug`);
  - format suffixes (`.json`, `.xml`) and old spec documents (`swagger.json`, `/v2/api-docs`, `openapi.yaml`, `/graphql`).
- Param Miner can be run per operation from the same view; its finds are matched back to the operation.

### 3. GraphQL, schema-aware

- **Schema sources**: an introspection file (as today), introspection fetched by a job, an SDL file (an in-crate SDL parser on the existing GraphQL lexer), JS Miner's operations, and **schema recovery** when introspection is off. Recovery uses field suggestions ("Did you mean ...") with a wordlist, clairvoyance-style, bounded by a request budget. Each source produces a GraphQL `Api` in the model.
- **Operations**: every query and mutation field, with arguments passed as **variables**, never inline, and a configurable selection depth. These become seed flows. Mutations stay opt-in.
- **Insertion points**: each variable, typed (String and ID get string payloads; Int, Float and Boolean get type-preserving ones). Inline literal arguments of captured queries count too. The active scanner then runs SQLi, NoSQL, command injection, SSRF and the rest per argument. This needs one additive `Loc::GraphqlVar` in `crates/active`.
- **Coverage**: fields and nested fields touched, arguments exercised, and mutations listed apart with who tested them.
- **`graphql_scan` job** adds bounded checks to rule 100012. Each check uses one fixed size, to show a missing limit, never to load the server:
  - query depth on a recursive type;
  - alias overloading;
  - field duplication;
  - directive overloading;
  - query cost;
  - introspection over GET;
  - debug or stack traces in `errors`.
- **Authorization**: GraphQL operations are operations, so the authz matrix (4) covers them per identity. Horizontal IDOR swaps id-typed variables (`ID!`, `node(id:)`) across identities.
- **Mutation authorization without side effects** (opt-in, heuristic): the job sends a mutation with a type-valid but non-existent id. If each identity gets "not authorised" versus "not found", authorisation is checked before lookup. If a low identity also gets "not found", the check is missing or comes late. Findings from this probe are Low confidence.

### 4. Authorization matrix

Operations × identities, compared with an **expected policy**, so only real violations are reported.

- **Identities**: session and auth profiles, plus the built-in `unauthenticated`.
- **Expected policy**, stored per API as setting `api.authz.policy` (audited; people, or agents with approval). It comes from three places:
  1. the spec: `security: []` means public, a security requirement means authentication is needed, and scopes are recorded;
  2. roles you declare: each identity gets roles, and rules map operations (by key, tag, path glob or method) to allowed roles; a vendor extension such as `x-roles` is read when present;
  3. learn mode: run without a policy, see the matrix, mark cells allow or deny, save that as the policy.
- **Requests per cell**: each identity's own captured flow for the operation when there is one (real ids), else the seed flow with the identity's credentials. For BOLA, id slots are swapped with the other identity's objects (the existing `discover_ids` and `apply_id`).
- **Verdicts**: allowed, denied, error, or other object served, using the existing `classify` plus the Comparer. A mismatch with the policy is a finding:
  - `api/authz/missing-authentication`: anonymous access was allowed where authentication is required;
  - `api/authz/bfla`: a role that is not allowed was served the function;
  - `api/authz/bola`: another identity's object was served.
- Unsafe operations are opt-in, with the same "non-existent id" probe as GraphQL mutations, so function-level authorization can be tested without changing data.
- Job `api_authz`. The matrix is kept as job results. The desktop draws expected versus actual per cell.

### 5. Auth profiles, OAuth refresh and request signing

Session profiles gain an optional **credential** and an optional **signer**. Both are applied by `Compiled::prepare` in a fixed order: placeholders, then jar, then injection rules, then credential, then transform tags, then **signer last**. That way fuzz and scan payloads are signed and the signatures stay valid.

- **Credentials**: `bearer` (static), `api_key` (header, query or cookie), `basic`, and `oauth2` with the `client_credentials`, `refresh_token` and `password` grants. Each has a token URL, client id, client authentication (`client_secret_basic` or `client_secret_post`), scope, audience and extra parameters.
- **Token lifecycle**: access and refresh tokens and their expiry (from `expires_in`, or the JWT `exp`) live in the profile state. Refresh happens proactively 30 s before expiry and once on 401 or a configured match, with a retry. Refreshes are single-flight per profile, so 20 concurrent fuzz requests trigger one refresh. Rotated refresh tokens are kept. Token requests are linked flows, like macro steps, and they are scope-checked and counted against the budget.
- **HMAC signer**: a canonical-string template with parts such as method, path, sorted query, host, chosen headers, body SHA-256, timestamp and nonce. Algorithms are SHA-256 or SHA-512 (in-crate HMAC). Output is hex or base64, written to a header with a prefix template (for example `HMAC {{key_id}}:{{sig}}`), plus timestamp and nonce headers.
- **AWS SigV4 signer**: built in-crate to the AWS specification, with region, service, an optional session token, `UNSIGNED-PAYLOAD` as an option, and the signed-headers list. It is tested against AWS's published example vectors.
- **Re-signing in the proxy** (opt-in, off by default): a `signer` stage that re-signs requests to a profile's hosts after match-and-replace and Intercept edits, so a person can edit a signed request in the browser flow.
- **Secrets** live in a new `profile_secrets` table. Values are never audited (only `secret.set name=...`), never returned (`has_secret`), never in project defaults, reports or MCP. Token-request flows are stored with the secret values masked as `«secret:name»`; see the open questions. Setting a secret is person-only.

### 6. gRPC and Protocol Buffers

- **Capture prerequisite**: HTTP/2 trailers are captured, closing a known gap. That needs a migration column `response_trailers` (and request trailers), filled by the proxy and replay, because `grpc-status` and `grpc-message` live there.
- **Pure crate `oxytalon-grpc`**:
  - gRPC framing (5-byte prefix, compressed flag, gzip via `flate2`);
  - gRPC-Web binary and text, with trailers in the body;
  - a protobuf wire decoder **without a schema** (field numbers, wire types, nested-message and packed guesses, like `protoc --decode_raw`);
  - **with a schema**, decode to JSON and encode back from JSON.
- **Schemas**: `.proto` files (the client reads them and sends their text with any imports, and the daemon compiles them), a binary `FileDescriptorSet`, or **server reflection** (`grpc.reflection.v1` and `v1alpha`) fetched by a small scope-checked job over h2. Each schema is stored as a `grpc` `Api` whose model holds the descriptor set. `NO_SIDE_EFFECTS` and `idempotency_level` mark safe methods.
- **Views**: a gRPC tab in the flow detail (each message as JSON or a raw field tree, plus status and trailers) and Inspector rows per field.
- **Editing**: a transform tag, `<@grpc(pkg.HelloRequest)>{"name":"x"}</@grpc>`, expands JSON to a framed protobuf message using the stored schemas. Replay, Intercept, the Fuzzer and races can therefore work on readable JSON, and payloads go inside it. The desktop's "Edit as JSON" switch converts a captured body into that tag.
- **Scanning**: protobuf string and numeric fields become insertion points (additive `Loc::Protobuf`, re-encoded with lengths fixed) for the active scanner and Fuzzer, over h2 replay.
- **Import**: services become seed flows, one unary call per method with an example message. Server-streaming methods read every response. Client and bidirectional streaming are listed but skipped in the first version.
- Coverage, undocumented methods (via reflection versus traffic) and the authz matrix work for gRPC through the model with no extra code.

## Surfaces

One API, every client, as AGENTS.md requires. Reads return JSON through the `OrganizerJsonReply` pattern, like the Auth workbench and JS Miner, so the proto stays small. Jobs get typed request messages, like `StartOAuthRedirect`.

| Surface | Additions |
| --- | --- |
| gRPC API | `ListApis`, `GetApi`, `DeleteApi`, `ApiCoverage`, `ApiUnmatched`, `GetAuthzPolicy`, `SetAuthzPolicy`, `GrpcDecode`, `GrpcSchemas` (JSON reads and writes). Jobs: `StartApiAuthz`, `StartApiUndocumented`, `StartGraphqlScan`, `StartGrpcReflection`. Credentials: `UpdateSessionProfile` gains `credential`, `signer` and `secret` changes. Scan targets gain `ApiTarget`. |
| CLI | `oxytalon api list\|show\|rm\|coverage\|unmatched\|export-coverage`, `api authz policy\|run\|matrix`, `api undocumented`, `graphql schema\|recover\|scan`, `grpc schema add\|reflect\|list\|decode`, `session credential\|signer\|secret`, `--api ID [--operation K]` on `active scan`, `templates run`, `smuggle scan`. |
| MCP | Read-only: `api_list`, `api_coverage`, `api_unmatched`, `authz_policy_show`, `grpc_decode`. Send-class with approval: `api_authz_start`, `api_undocumented_start`, `graphql_scan_start`, `grpc_reflect_start`. `authz_policy_set` needs approval. No tool ever sees a secret. |
| Desktop | A new **API** view: a list of APIs on the left; tabs **Operations** (coverage table with filters, untested in red, per-parameter detail, "scan untested"), **Undocumented** (unmatched routes by source), **Authorization** (matrix editor: expected versus actual, learn mode), **Schema** (OpenAPI tree, GraphQL types, proto messages). The Sessions view gets **Credential** and **Signer** sections with masked secret fields and a "test token" button. The flow detail gets a **gRPC** tab. Replay and Intercept get **Edit as JSON** for gRPC bodies. Context actions: "Show operation" on History flows and "Authz matrix…" on site-map nodes. |

## Dependencies

Only the gRPC track needs a decision. Everything else is built in-crate on dependencies already approved.

| Need | Proposal | New to the lock file? |
| --- | --- | --- |
| Compile `.proto` files at run time, descriptors and dynamic messages | **`protox` 0.10 + `prost-reflect` 0.16** (both MIT OR Apache-2.0) as runtime dependencies of `oxytalon-grpc`. Both are already in `Cargo.lock` as build dependencies of `oxytalon-api`, so nothing new is downloaded. The cost is daemon binary size (estimate 1–2 MiB; I will measure it in the PR). | No (needs your approval as runtime use) |
| `FileDescriptorSet` types for reflection | `prost-types` 0.14 (Apache-2.0), already in the tree through `tonic-prost-build`. | No (approval as runtime use) |
| Alternative to the two rows above | An in-crate `.proto` parser and descriptor resolver, plus our own dynamic codec. It is roughly 3,000–4,000 lines with an edge-case tail (imports, options, `oneof`, maps, extensions, proto3 `optional`). Schema-less raw decoding is in-crate either way. | No |
| HMAC, SHA-256 and SigV4 | In-crate on `sha2`; the HMAC from `crates/auth` moves to a shared spot (`oxytalon-codec`). The `hmac` crate is in the tree via `rsa` but is not approved, so it is not used. | No |
| GraphQL SDL parser, JSON Schema validator, OAuth token client, SigV4 date formatting | In-crate. | No |
| gzip for gRPC message compression | `flate2` (approved). | No |

## PR plan

17 PRs in six tracks, one at a time on this thread's branch, each into `main`, and none opened before v0.5.1 ships. The API model comes first because every other track reads it. Credentials come before the authorization matrix because the matrix needs logged-in identities. gRPC comes last because it alone needs a dependency decision and the trailer-capture change.

| PR | Track | Scope | Needs |
| --- | --- | --- | --- |
| A1 | Model | `crates/apimodel` (pure): `Api`, `Operation`, the schema subset and validator, the path-template matcher, the shared example engine | — |
| A2 | Model | `crates/import` emits an `Api`; migration (`apis`, `api_operations`); module `api`; scan target `ApiTarget` for active, template and smuggle scans | A1 |
| A3 | Coverage | Passive matching in `scan_flow` (`api_hits`, conformance, `api_unmatched` from traffic, JS Miner, crawler and discovery); findings source `api`; reads over API, CLI and MCP; coverage in reports and CSV | A2 |
| A4 | Coverage | Desktop API view: Operations, Undocumented and Schema tabs; "Show operation" on flows | A3 |
| E1 | Auth | Credentials in profiles, the `profile_secrets` table, the OAuth 2 token client (pure, in `crates/session`), the single-flight token lifecycle in the engine; API, CLI and MCP | — |
| E2 | Auth | HMAC and SigV4 signers (pure, with AWS vectors), signer last in `prepare`, the opt-in proxy re-sign stage | E1 |
| E3 | Auth | Desktop: credential and signer sections in Sessions, masked secrets, test token | E2 |
| D1 | Authz | Expected policy (spec, roles, learn), the `api_authz` job, BOLA, BFLA and missing-authentication findings; API, CLI and MCP | A3, E1 |
| D2 | Authz | Desktop matrix editor (expected versus actual, learn mode, mark cells) | D1 |
| B1 | Undocumented | The `api_undocumented` job (methods, versions, nouns × actions, suffixes, old spec files), judged with not-found fingerprints; API, CLI, MCP and the desktop tab hookup | A3 |
| C1 | GraphQL | SDL parser, GraphQL `Api`, operation generation with variables, the pure schema-recovery stepper | A2 |
| C2 | GraphQL | `Loc::GraphqlVar` insertion points; `graphql_scan` job (fetch or recover the schema, depth, alias and duplication limits, the mutation authz probe); API, CLI and MCP | C1 |
| C3 | GraphQL | Desktop: the schema tree, field and argument coverage, GraphQL scan dialog | C2, A4 |
| F1 | gRPC | HTTP/2 trailer capture in the proxy and replay (migration, flow views, query field) | — |
| F2 | gRPC | `crates/grpc` (pure): framing, gRPC-Web, raw decode, schema decode and encode | F1, Q1 |
| F3 | gRPC | Schemas in the model (`.proto`, descriptor sets, reflection job), the `<@grpc>` transform tag, `Loc::Protobuf`, `.proto` import as seed flows; API, CLI and MCP | F2, A2 |
| F4 | gRPC | Desktop: gRPC tab in the flow detail, Edit as JSON in Replay and Intercept, proto schemas in the API view | F3 |

Every PR updates AGENTS.md, the roadmap and docs, with the tests the safety rules require. Each scan job gets an origin with a vulnerable twin and a safe twin; each sending job gets the scope, budget and "agent held with nothing sent" tests.

## Open questions for Jurgen

Each question has my recommendation. Answering by number is enough.

1. **gRPC dependencies.** Approve `protox`, `prost-reflect` and `prost-types` as runtime dependencies of `crates/grpc`? They are already in the lock file. *Recommend yes.* The in-crate alternative is about 4,000 lines of edge cases.
2. **Module default.** Should `api` be on by default? Its passive part only reads traffic, and every sending part is an explicit job. *Recommend on, like `auth` and `jsminer`.*
3. **Secrets in token-request flows.** OAuth token requests carry the client secret or password. The options are: store them masked as `«secret:name»` (flows are then not byte-exact for these requests only), store them as sent, or do not record token requests. *Recommend masked*, with a hook note that says so.
4. **Who can set secrets.** *Recommend people only*, as with CA import and upstream proxy passwords. Agents can use a profile but never set or read its credentials.
5. **Matrix without a policy.** Today's "same resource" findings keep being raised when no policy exists. *Recommend yes, at Low,* until a policy is saved; a mismatch with a saved policy is High or Medium.
6. **Authorization-code + PKCE login.** This grant needs an interactive browser login. *Recommend deferring it*; the browser crawler's headless Chromium could drive it later. The other grants cover most API testing.
7. **Proxy re-signing.** Is a `signer` proxy stage, off by default and per profile and host, wanted at all, or are tool sends enough? *Recommend including it*, because editing a signed request in Intercept is otherwise impossible.
8. **Order.** Model, then auth, authz, undocumented, GraphQL, gRPC. Or should GraphQL or gRPC move up? *Recommend the order as written.*
9. **Size.** Is 17 PRs at this granularity right, or would you rather review fewer, larger ones per track?

### Decisions (Jurgen, 2026-12-15)

| # | Decision |
| --- | --- |
| 1 | `protox`, `prost-reflect` and `prost-types` approved as runtime dependencies |
| 2 | Module `api` on by default |
| 3 | Token-request recording is a per-profile option: masked (default), as sent, or not recorded |
| 4 | Secrets are set by people only |
| 5 | Without a policy, "same resource" stays a Low finding; a mismatch with a saved policy is High or Medium |
| 6 | Authorization-code + PKCE deferred |
| 7 | Opt-in proxy re-sign stage included |
| 8 | Order as proposed |
| 9 | 17 PRs is fine |
