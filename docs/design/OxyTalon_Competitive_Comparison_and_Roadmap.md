# OxyTalon Competitive Comparison and Feature Roadmap

**Prepared:** 5 December 2026\
**Projects compared:** OxyTalon, GulpSuite, Brainproxy, Burp Suite, and
Caido

## Executive summary

OxyTalon has a distinctive architectural direction: a Rust daemon owns
state and exposes a shared API to its desktop GUI, CLI, and MCP clients.
Its strongest differentiator is not raw scanner breadth, but the
combination of centralized scope enforcement, approval-gated agent
actions, remote daemon access over SSH, and a consistent control plane
for human and AI-assisted testing.

That foundation is promising, but OxyTalon is not yet a
feature-for-feature replacement for Burp Suite or Caido. Its documented
active scanner is relatively narrow, and it needs stronger crawling, API
discovery and testing, WebSocket workflows, authentication coverage, and
extensibility.

The closest comparisons are:

-   **Brainproxy** is the closest philosophical competitor: Rust,
    AI-oriented workflows, CLI/MCP/GUI, scope controls, and security
    testing. Its documented API scanning, authentication/signing
    support, WebSocket handling, and reporting are broader.
-   **GulpSuite** is the closest Rust-native desktop workbench, with a
    wide collection of Burp-like tools. Its feature list is broad,
    although individual features and maturity should be validated
    hands-on.
-   **Caido** is the most relevant modern workflow and extensibility
    benchmark, with workflows, plugins, CLI/SDK, WebSocket support, and
    OOB capabilities.
-   **Burp Suite** remains the maturity and depth benchmark, especially
    for crawling, active scanning, manual testing, extensions, and OAST.

The recommended strategy is not to clone Burp's entire feature list.
OxyTalon should preserve its daemon-first design and make its scope- and
policy-enforced agent execution a first-class differentiator, while
closing the biggest practical testing gaps.

------------------------------------------------------------------------

## 1. OxyTalon: current documented capabilities

### Architecture and control plane

-   Rust daemon owns application state.
-   Desktop GUI, CLI, and MCP clients interact with the daemon API.
-   gRPC API.
-   Remote daemon access over SSH.
-   Scope is organized into system, engagement, and working layers.
-   Scope checks are performed after DNS resolution.
-   Interception and replay, HTTP flow history, and content-addressed
    body storage.

### Agent governance and safety

-   Agent policy defaults to `ask`.
-   Approval queue retains the exact request bytes and target for human
    review.
-   A human can approve or reject queued actions.
-   `auto` mode can operate within configured scope and budget.
-   Per-agent, per-hour request budgets.
-   Kill switch.
-   MCP actions use the same APIs and scope enforcement as other
    clients.
-   Local actor attribution is explicitly not a security boundary:
    access to the local socket is effectively owner-level access.

This is a meaningful architectural strength. It provides a consistent
place to enforce scope, budgets, approvals, and auditability across GUI,
CLI, and agent clients.

### Scanning and testing

-   Passive scanner with 64 documented built-in checks, including 58
    ported from ZAP passive rules.
-   Checks cover areas such as security headers, cookies, CORS, exposed
    secrets, and vulnerable JavaScript libraries.
-   Findings include evidence, deduplication, status tracking, and audit
    history.
-   Reports in Markdown, HTML, JSON, and SARIF.
-   Native Nuclei-format HTTP template support, but only partial
    compatibility: approximately 8,800 of 14,655 template files load
    according to the project documentation.
-   Unsupported Nuclei features include non-HTTP protocols, headless,
    code, JavaScript, flow, workflows, interactsh/OAST, and unknown DSL
    functions.
-   Active scanner currently documents four built-in checks: reflected
    XSS, SQL injection (error/boolean), path traversal, and OS command
    injection.
-   Active checks support query, form, JSON, multipart, and XML inputs,
    with optional testing of paths, cookies, headers, and parameter
    names.
-   Strength/threshold policies, limits, session profiles, and agent
    approval controls.
-   Access-control comparison replays flows under different session
    profiles and compares response similarity to identify potential
    broken access control.

### Authentication and out-of-band testing

-   Session profiles, cookie jar, CSRF extraction, and macros.
-   OAST framework/provider wiring exists, and an initial active SSRF
    rule ships.
-   Interactsh support and a self-hosted HTTP listener are documented.
-   A native DNS listener is not yet built.

### Areas where documentation suggests further work

-   A comprehensive authenticated crawler and API discovery/scanning
    workflow is not yet a mature, clearly documented capability.
-   The active scanner's built-in rule set is narrow compared with
    established tools.
-   HTTP/1.1 and HTTP/2 are emphasized. WebSocket support should be
    treated as an area to verify and complete as a first-class workflow
    rather than assumed to be equivalent to the more mature competitors.
-   A planned WASM plugin architecture should not be counted as an
    implemented capability until it ships.

------------------------------------------------------------------------

## 2. Competitor profiles

### GulpSuite

GulpSuite is a Rust-native desktop application built around eframe/egui,
Tokio, rustls, and rcgen. Its README at the time of review identified
release v0.2.8.

Documented capabilities include:

-   HTTP/1.1, HTTP/2, TLS, and WebSocket MITM proxy.
-   DAST scanner and native ProjectDiscovery Nuclei YAML engine.
-   CVE/OSV auditing.
-   Request manipulation and fuzzing.
-   WebSocket history, filtering, notes, and inspection. Its
    documentation distinguishes capture/viewing from live replay.
-   Intruder-style attack modes: Sniper, Battering ram, Pitchfork, and
    Cluster bomb.
-   Payload generators and payload-processing rules.
-   Repeater, Decoder, Comparer, Sequencer, Collaborator, Logger, and
    Organizer.
-   Bambda-style scripting and directory discovery.
-   Large collections of issue definitions and client-side
    JavaScript/npm library checks.
-   Live OSV.dev queries.

**Assessment:** GulpSuite is the closest Rust-native, desktop-first
Burp-like workbench in this comparison. Its breadth is attractive.
However, a large README feature list is not proof that every feature has
the depth, reliability, or workflow polish of a mature commercial tool.
Validate scan quality, false-positive rates, proxy edge cases, and
feature completeness with representative targets.

### Brainproxy

Brainproxy is a Rust-based, AI-first security testing toolkit with a
JSON CLI, MCP server, desktop application, and Braintruder agent
platform.

Documented capabilities include:

-   Guided scans and guided API scans.
-   OpenAPI 3, Swagger 2, Postman collections and environments, and
    GraphQL schema/endpoint support.
-   Authentication support covering API keys, bearer tokens, OAuth2
    flows, browser login, and request signing.
-   Signing options include HMAC, RSA, ECDSA, Ed25519, JWT, AWS SigV4,
    and collection pre-request scripts.
-   Mutating methods such as PUT, PATCH, DELETE, and GraphQL mutations
    are opt-in.
-   Engagement scope enforcement.
-   Checks drawing from ZAP, Nuclei, and project-native rules.
-   Signed Ed25519 vulnerability-check feed with daily updates.
-   Sandboxed JavaScript custom checks with resource limits and no
    file/network access.
-   Technical, executive, and developer-handoff reporting, including
    curl reproduction; HTML, PDF, Word, and Markdown output.
-   CVSS 4.0 support, redaction, and scan-to-scan comparison.
-   WebSocket interception, fragmentation reassembly,
    permessage-deflate, message intercept/edit/drop, and replay using
    new connections.
-   Project documentation claims roughly 10,000 Nuclei templates.

**Assessment:** Brainproxy is the closest competitor to OxyTalon's
AI-oriented architecture and product philosophy. Its documented API
scanning, authentication/signing, WebSocket testing, and reporting
capabilities are ahead in several practical areas. OxyTalon's
opportunity is to differentiate through a particularly coherent
daemon-based policy and approval model, not simply to match feature
counts.

### Burp Suite

Burp Suite is the established depth and maturity benchmark.

Its documented toolset includes:

-   Dashboard, Target, built-in browser, Proxy, and Scanner
    (Professional).
-   Intruder, Repeater, Sequencer, Decoder, Comparer, Logger, Inspector,
    Collaborator, and Organizer.
-   DOM Invader and Clickbandit.
-   Crawling and auditing, including authenticated application testing
    and API workflows.
-   Extensive manual request manipulation and repeatable testing
    workflows.
-   Collaborator-based out-of-band testing.
-   Extension ecosystem spanning BApps, Java extensions, custom checks,
    and Bambdas.

**Assessment:** Burp's advantage is not just the number of tools. It is
the depth and reliability of the complete workflow: crawling, session
handling, manual testing, scanner verification, extensions, and OAST. It
is the benchmark to learn from, but reproducing its full ecosystem would
be a poor use of OxyTalon's development effort.

### Caido

Caido is a modern, extensible web security testing platform.

Documented capabilities include:

-   HTTP and WebSocket interception and history.
-   Replay, Automate, Findings, Sitemap, Scope, and filtering.
-   Match & Replace.
-   Workflows supporting passive, active, and conversion-style
    processing.
-   Community workflow library and plugin ecosystem.
-   CLI and client SDK for scripts and AI agents.
-   Server/self-hosting and team-oriented capabilities.
-   Out-of-band integration and continued improvements to WebSocket and
    replay workflows.

**Assessment:** Caido is a strong benchmark for a modern,
workflow-centric product. Its plugin and workflow ecosystem, CLI/SDK,
and OOB integrations are especially relevant to OxyTalon's future.
OxyTalon should study the usability and composability of Caido's
workflows while retaining its own centralized policy enforcement.

------------------------------------------------------------------------

## 3. Comparative capability matrix

The table is a qualitative comparison based on publicly documented
capabilities at the time of review. "Partial" means some support exists,
but the documented workflow or breadth is not equivalent to a mature
implementation. It is not a benchmark of detection accuracy.

  --------------------------------------------------------------------------------------------------------------------------------
  Capability           OxyTalon                  GulpSuite            Brainproxy     Burp Suite                Caido
  -------------------- ------------------------- -------------------- -------------- ------------------------- -------------------
  HTTP                 Yes                       Yes                  Yes            Mature                    Yes
  proxy/interception                                                                                           

  HTTP/2               Yes/documented            Yes                  Verify per     Mature                    Yes
                                                                      workflow                                 

  WebSocket workflow   Needs                     Capture/inspection   Strong         Mature ecosystem          Yes
                       verification/completion   documented; replay   documented                               
                                                 caveat               support                                  

  Manual replay        Yes                       Yes                  Yes            Mature                    Yes

  Intruder/fuzzing     Limited/narrower          Broad documented     Agent/guided   Mature                    Workflow/plugin
                                                 modes                testing                                  based
                                                                      emphasis                                 

  Passive scanning     Broad initial set         Yes                  Yes            Mature                    Workflow based

  Active scanning      Four documented built-ins Broad feature claims Broader guided Mature                    Workflow/plugin
                                                                      checks                                   based

  Nuclei support       Partial native HTTP       Native engine        Large template Via                       Via
                       template compatibility    documented           set claimed    extensions/integrations   workflows/plugins

  Crawler              Needs substantial         Directory discovery  Guided/API     Mature                    Sitemap/workflow
                       expansion                 documented           discovery                                features

  API                  Needs expansion           Verify depth         OpenAPI,       Mature API workflows      Extensible
  definitions/import                                                  Swagger,                                 workflows
                                                                      Postman,                                 
                                                                      GraphQL                                  

  Authentication       Session profiles/macros   Verify depth         Broad auth and Mature                    Workflow/plugin
  testing                                                             signing                                  based

  Access-control       Session comparison        Verify depth         Guided testing Mature/manual +           Workflows/plugins
  testing              foundation                                     capabilities   extensions                

  OAST                 Initial                   Collaborator-like    Verify         Mature Collaborator       OOB integration
                       SSRF/Interactsh/HTTP      tool documented      provider depth                           
                       listener                                                                                

  CLI                  Yes                       Verify current depth Yes            Available in ecosystem    Yes

  MCP / AI-agent       Yes                       Not a central        Yes            Through                   CLI/SDK and AI
  interface                                      documented                          extensions/integrations   integrations
                                                 differentiator                                                

  Central agent        Strong documented         Not a central        Scope          Not core product model    Not equivalent to
  approvals/budgets    differentiator            documented feature   controls;                                Oxy's stated model
                                                                      different                                
                                                                      model                                    

  Extensibility        WASM planned; do not      Scripting documented Sandboxed JS   Very mature ecosystem     Plugins/workflows
                       count as shipped                               checks                                   

  Remote/team          Daemon over SSH           Desktop-centric in   Verify         Collaboration options     Server/team
  architecture                                   current docs         deployment                               capabilities
                                                                      model                                    

  Reporting            Markdown, HTML, JSON,     Verify breadth       Multiple       Mature reporting          Findings/workflow
                       SARIF                                          formats and                              ecosystem
                                                                      report types                             
  --------------------------------------------------------------------------------------------------------------------------------

### Interpreting the matrix

-   **OxyTalon's strongest differentiator:** centralized scope
    enforcement and approval/budget controls across human and AI
    clients.
-   **OxyTalon's largest functional gaps:** crawling, API testing,
    active scanner breadth, WebSocket workflows, and extensibility.
-   **Brainproxy's strongest overlap:** AI-first architecture and
    API/security testing workflows.
-   **GulpSuite's strongest overlap:** Rust-native desktop workbench and
    broad collection of manual testing tools.
-   **Caido's strongest lesson:** a coherent workflow/plugin system can
    make a smaller core highly extensible.
-   **Burp's strongest advantage:** maturity, depth, and accumulated
    ecosystem quality.

------------------------------------------------------------------------

## 4. Recommended OxyTalon roadmap

Priorities below are based on practical coverage gaps and strategic fit,
not on how impressive a feature sounds in a README.

### P0 --- Make the proxy and WebSockets excellent

A web security tool lives or dies by the quality of its traffic
handling.

Recommended work:

-   First-class WebSocket handshake interception.
-   Frame/message history with filtering and search.
-   Text and binary message inspection/editing.
-   Intercept, modify, drop, and forward messages.
-   Replay using correctly recreated connections and handshake state.
-   WebSocket fuzzing and message diffing.
-   Support compression and fragmentation correctly.
-   Preserve authentication/session context during replay.
-   Add regression tests for protocol edge cases and malformed traffic.
-   Review HTTP/1.1 and HTTP/2 handling for request smuggling-relevant
    ambiguities, normalization differences, and parser inconsistencies.

**Why this matters:** WebSockets are common in modern applications.
Partial capture without a complete inspect/edit/replay workflow leaves a
real testing gap.

### P1 --- Build a serious authenticated crawler

Recommended capabilities:

-   Traditional link and form crawling.
-   JavaScript/SPA crawling using Chromium/CDP.
-   Route and endpoint discovery.
-   Form submission and parameter discovery.
-   Sitemap and robots.txt ingestion.
-   Authentication-aware crawling with session preservation.
-   Configurable depth, request, time, and host limits.
-   Deduplication and canonicalization.
-   Clear separation between discovered, visited, excluded, and tested
    resources.
-   A reviewable crawl plan before active testing.

**Why this matters:** Without reliable discovery, active scanning can
only test the small part of an application that the operator already
knows about.

### P2 --- Add API-first testing

Support common API definition and capture formats:

-   OpenAPI 3.
-   Swagger 2.
-   Postman collections and environments.
-   GraphQL schemas and endpoints.
-   HAR import.
-   Consider SOAP/WSDL where target users need it.

Build more than an importer. The engine should understand methods,
parameters, request bodies, schemas, authentication, dependencies, and
API versions. It should generate an attack surface and test plan, then
correlate findings back to the source operation and parameter.

Mutating operations should be explicitly controlled, with safe defaults,
scope checks, and request budgets.

**Why this matters:** API security is not an edge case. It is a core
part of modern web application testing, and Brainproxy already documents
a broader API workflow.

### P3 --- Expand and strengthen the active scanner

The four currently documented built-in active checks are a useful start,
but are not enough for broad application testing.

Potential coverage areas:

  -----------------------------------------------------------------------
  Category                            Examples
  ----------------------------------- -----------------------------------
  Injection                           SQL, NoSQL, LDAP, XPath, command
                                      injection, SSTI

  Cross-site scripting                Reflected, stored, DOM-based XSS

  Server-side request and file        SSRF, XXE, path traversal, LFI/RFI
  handling                            

  Browser and policy issues           CSRF, clickjacking, CORS

  Routing and request handling        Open redirect, host-header
                                      injection, request smuggling

  Authentication and authorization    Auth bypass, IDOR/BOLA, privilege
                                      escalation, session fixation

  Token and identity systems          JWT, OAuth/OIDC, password-reset
                                      weaknesses

  Exposure and dependencies           Secrets, misconfiguration,
                                      vulnerable libraries/CVEs
  -----------------------------------------------------------------------

Do not optimize for the raw number of checks. Build a robust detection
framework:

-   Confidence and severity kept separate.
-   Baseline, boolean, error-based, and time-based techniques where
    appropriate.
-   Multi-request verification for findings that need it.
-   Evidence and reproducible request/response pairs.
-   False-positive controls and safe confirmation modes.
-   Clear distinction between confirmed, likely, and informational
    results.
-   Per-check request budgets and rate limits.

### P4 --- Turn access-control comparison into a full identity matrix

OxyTalon already has a useful foundation in comparing responses across
session profiles.

Extend it with:

-   Named identities and roles.
-   Horizontal and vertical access-control test matrices.
-   Object identifier discovery and substitution.
-   Cross-user resource access tests.
-   Role transition and privilege escalation checks.
-   JWT and OAuth/OIDC-aware session handling.
-   Refresh-token and request-signing support.
-   Isolated cookie jars and session state.
-   Evidence that records which identity performed each action.

This could become a genuine differentiator if it is reliable and easy to
operate.

### P5 --- Complete OAST

Recommended work:

-   Native DNS callback listener.
-   Robust correlation of callbacks to the originating request and
    finding.
-   Blind SSRF, XXE, and other out-of-band checks.
-   Self-hosted deployment options.
-   Callback authentication, tenant isolation, and retention controls.
-   Clear handling of DNS/HTTP callback timing and delayed interactions.

OAST is particularly useful when the vulnerable behavior does not
produce a visible response in the original HTTP transaction.

### P6 --- Ship a real extension and workflow model

The planned WASM architecture could be strategically important, but it
should be treated as roadmap until it is shipped and usable.

Useful extension points:

-   Passive checks.
-   Active checks.
-   Request/response processors.
-   Payload generators and encoders.
-   Authentication providers.
-   Workflow nodes.
-   Reporting/export integrations.
-   UI extensions where appropriate.

All extensions should run through the same scope, budget, approval, and
audit policy as built-in functionality. Consider adapters for Nuclei and
ZAP checks. Avoid promising full Burp extension compatibility unless
there is a compelling reason and a realistic implementation plan.

### P7 --- Make findings useful over time

Add:

-   Scan-to-scan comparison.
-   New, fixed, reopened, and still-present finding states.
-   Regression testing against previously found issues.
-   CI/CD integration and machine-readable outputs.
-   Team-level engagement management.
-   Finding ownership, notes, and retest history.
-   Consistent evidence and redaction controls.

### Longer-term opportunities

Once the core workflows are strong:

-   Visual workflow editor.
-   More complete gRPC testing.
-   HTTP/3 and QUIC support.
-   Better centralized team/remote engagement management.
-   Advanced reporting and compliance-oriented exports.
-   AI-assisted finding verification and remediation guidance.

AI should help operators reason about evidence and prioritize tests. It
should not bypass scope, silently expand targets, or execute
unrestricted network actions.

------------------------------------------------------------------------

## 5. Strategic product direction

OxyTalon should avoid becoming "another Burp clone written in Rust."
That would put it in a direct feature-count contest against products
with much larger ecosystems and years of accumulated edge-case handling.

A stronger position is:

> **A policy-governed web security testing platform, built around a
> shared daemon and API, where humans and AI agents operate against the
> same engagement scope, budgets, approvals, and audit trail.**

That positioning suggests three product principles:

1.  **One enforcement plane:** GUI, CLI, MCP, plugins, and remote
    clients must all use the same scope and policy controls.
2.  **Human-verifiable automation:** agents should propose or execute
    bounded actions, with exact request evidence, approval gates,
    budgets, and a kill switch.
3.  **Composable testing:** workflows and extensions should make the
    platform adaptable without creating policy bypasses or fragmented
    state.

The moat is not the use of Rust, MCP, or a particular scanner rule
count. It is the quality of the integrated control plane and the trust
operators can place in its enforcement.

------------------------------------------------------------------------

## 6. Bottom line

OxyTalon already has a credible architectural identity and a useful
baseline of proxy, passive scanning, session, reporting, and
agent-governance capabilities.

However, based on the documented feature sets reviewed on 5 December
2026:

-   It is **not yet a full Burp Suite or Caido replacement**.
-   **Brainproxy is the closest direct competitor** in AI-first
    architecture and currently documents stronger
    API/authentication/WebSocket coverage.
-   **GulpSuite is the closest Rust-native desktop workbench** and has a
    broad set of Burp-like tools.
-   **Caido is the best modern workflow and extensibility reference**.
-   **Burp Suite remains the depth and maturity benchmark**.

The highest-value sequence is:

1.  Complete WebSocket and proxy workflows.
2.  Build an authenticated crawler.
3.  Add first-class API discovery and scanning.
4.  Expand active scanning with a rigorous verification framework.
5.  Turn access-control comparison into multi-identity testing.
6.  Complete DNS-based OAST.
7.  Ship a secure, useful plugin/workflow system.

If OxyTalon executes those steps without compromising its central policy
model, it can occupy a differentiated position rather than competing
only on the number of tools in its menu.

------------------------------------------------------------------------

## 7. Sources and review notes

This comparison reflects publicly available repository documentation and
official product documentation reviewed on **5 December 2026**. It is a
documentation-based competitive assessment, not a source-code audit,
independent detection benchmark, or hands-on verification of every
feature.

### Project repositories

-   OxyTalon: https://github.com/jkobierczynski/OxyTalon
-   GulpSuite: https://github.com/Aryma-f4/gulpsuite
-   Brainproxy: https://github.com/r4nd0mth1ngs/brainproxy

### Product documentation

-   Burp Suite tools: https://portswigger.net/burp
-   Burp Suite documentation: https://portswigger.net/burp/documentation
-   Caido: https://caido.io/
-   Caido documentation: https://docs.caido.io/

### Caveats

-   Feature availability and maturity can change quickly. Re-check
    current releases and documentation before making product or
    procurement decisions.
-   README feature lists are vendor/project claims, not proof of
    detection quality or production reliability.
-   "Not documented" does not always mean "not implemented." This is
    particularly relevant to WebSocket support and less prominent
    features.
-   The comparison does not claim equivalent performance, accuracy, or
    false-positive rates across scanners.
