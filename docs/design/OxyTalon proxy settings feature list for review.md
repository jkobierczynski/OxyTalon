# OxyTalon proxy settings: feature list for review

Dec 11, 2026 · @Jurgen Kobierczynski

OxyTalon already has much of a proxy settings engine (listener, CA, match-and-replace, intercept queue, TLS pass-through, decoding); what is missing is mostly rule-based interception, WebSocket handling, response modification and one Proxy settings screen that gathers it all. This list is for review before any code is written.

## How to read this

Each section lists the settings in Burp's Proxy settings order. Every row carries a priority and the current state in the repo (checked against `main` and AGENTS.md on 11 December 2026).

| Priority | Meaning |
| --- | --- |
| Must-have | Blocks daily manual testing without it |
| High value | Clear win, build in the first round |
| Nice-to-have | Build once the above is done |
| Minor | Small toggle or display preference |

| State | Meaning |
| --- | --- |
| Done | Exists end to end (engine, API, CLI, MCP, desktop) |
| Partial | The engine part exists; a client, a rule type or a setting is missing |
| Not yet | Nothing exists |

Ground rules every new setting follows, from AGENTS.md:

- One API: added once to the proto, implemented in `core`, exposed in CLI, MCP and the desktop app.
- Stored as a project setting and audited on change. Interception rules are class Change for agents (approval); listeners, CA and logging are person-only (decision 3).
- No setting may widen scope. Anything rewritten is checked against scope again, as match-and-replace is today.
- Settings are per project, seeded from user-level defaults when a project is created (decision 1).

## Proxy listeners

OxyTalon runs one listener per project (HTTP proxy, CONNECT and SOCKS5 on the same port), started on demand and not remembered across daemon restarts; the CA exists and can be exported but not imported or regenerated.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Listener table | Several listeners per project, each with bind address and port, enabled flag, started with the daemon | High value | Partial: one listener via `proxy start [--listen] [--allow-remote]`; not persisted |
| Bind to loopback / all interfaces / a specific address | Where the listener accepts clients | Must-have | Done: loopback by default, other addresses need `--allow-remote` |
| Invisible proxying | Accept requests from clients that are not proxy-aware (origin-form request line, target from `Host` or SNI) | Nice-to-have | Not yet |
| Request redirection | Send every request on this listener to one fixed host and port, optionally forcing TLS | Nice-to-have | Not yet (host overrides in Network settings cover part of it, per name) |
| Per-host certificate mode | Mint a leaf per host (default), or one fixed host name, or a custom certificate and key for a listener | Nice-to-have | Partial: per-host leaves only, all sharing one leaf key |
| Supported TLS protocols | Which TLS versions and ALPN (h2, http/1.1) the listener offers clients | Minor | Partial: rustls safe defaults (TLS 1.2 and 1.3), h2 and http/1.1 offered; not configurable |
| Force HTTP/1.1 to clients | Stop offering h2 on a listener | Minor | Not yet |
| CA certificate export | PEM of the CA certificate (DER too) | Must-have | Done: `CaCertificate` RPC, desktop CA export |
| CA certificate and key export | Export the CA with its private key (PKCS#8 PEM) to reuse elsewhere | Must-have | Not yet |
| CA import | Use an existing CA certificate and key (PEM; PKCS#12 later) instead of the generated one | Must-have | Not yet |
| CA regenerate | Throw away the project CA and leaf key and make new ones; clients must trust the new CA | Must-have | Not yet |

Notes for the design:

- CA import, key export and regenerate are person-only and audited with the certificate's SHA-256, never the key.
- Regenerating also rotates `ca/leaf.key.pem`, so a running managed browser keeps the old SPKI hash; the desktop should say a relaunch is needed.
- Invisible proxying and redirection both pick the target from something other than the proxy request, so scope is still checked on the resolved IP as now, and a redirect target out of scope is refused when saved and per request.

## Request and response interception rules

The intercept queue exists (hold, edit, forward, drop, on HTTP/1.1 and HTTP/2), but what gets held is one flow-query filter plus a "responses too" switch; Burp's ordered rule table with AND/OR rows, and the response-side conditions, are the gap.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Intercept requests: rule table | Ordered rows of (enabled, AND/OR, match type, relationship, condition); a request is held when the rows evaluate true | Must-have | Partial: one free-text flow query (`intercept on --filter`) |
| Request match types | Domain name, IP address, protocol, method, URL, file extension, request has parameters, header, body, cookie name and value, listener port | Must-have | Partial: the flow query language covers host, method, path, headers, body; no file-extension or has-params fields, no listener port |
| Default request rule: skip static files | Pre-filled row: do not hold `gif, jpg, png, css, js, ico, svg, woff…` | Must-have | Not yet |
| Default request rule: in scope only | Pre-filled row: hold only in-scope targets | Must-have | Done in effect: out-of-scope requests are refused before the pipeline, so they are never held |
| Intercept responses: rule table | Same table for responses, with response match types | Must-have | Partial: `responses` switch on the same single filter |
| Response match types | Content type, status code, request was intercepted, response was modified, response header, response body | Must-have | Partial: status and headers via the query; no "request was intercepted" or "was modified" conditions |
| Default response rule: only if request was intercepted | Pre-filled, so turning on responses does not flood the queue | High value | Not yet |
| Automatically update Content-Length on edit | After an intercepted message is edited, set `Content-Length` to the new body length | Must-have | Partial: match-and-replace rules and decoded edits fix it; a raw edit in the queue does not, there is no switch |
| Automatically fix missing or stray newlines at end of request | Add the final CRLF CRLF to a hand-edited head, or trim stray ones | High value | Not yet |
| Rule tester | Run the rule table against a stored flow and show which row decided | Nice-to-have | Not yet (flow queries can be tried in History) |

Notes for the design:

- Rules compile to the existing flow query language, so `Query::matches_flow` stays the single matcher; the table is a structured editor on top, with "advanced" as the raw query (keeps today's `--filter`).
- Two new query fields are needed: `ext` (file extension of the path) and `has_params`; and two flags known only in flight: `intercepted` and `modified`.
- Rules persist as a project setting (`intercept.rules`, audited), separate from the on/off state (next sections).

## WebSocket interception rules

WebSocket messages can already be held and edited (switch `websockets` on the intercept settings, both directions, handshake-based filter); what is missing is per-direction switches and message-content conditions.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Intercept client-to-server messages | Hold messages the browser sends | High value | Done: `websockets` switch |
| Intercept server-to-client messages | Hold messages the server sends, independent of HTTP responses | High value | Partial: tied to the HTTP `responses` switch |
| Only intercept in-scope connections | Hold only on connections whose handshake is in scope | High value | Done in effect (out-of-scope handshakes are refused) |
| Message rule table | Rows on message content (text contains, regex, opcode text/binary, length) besides the handshake | Nice-to-have | Not yet: filter matches the handshake flow only |
| Size cap for holding | Messages larger than the cap pass through as sent | Minor | Done (fixed cap in `crates/proxy/src/ws.rs`), not configurable |

## Response modification rules

None of Burp's response modification toggles exist yet; they fit as one new pipeline stage (after match-and-replace) on HTML responses, each toggle off by default and recorded as a hook note, so the original response stays in `original_response`. Three are risky and should be gated or skipped.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Unhide hidden form fields | `type=hidden` inputs become visible text inputs (optionally highlighted) | Nice-to-have | Not yet |
| Enable disabled form fields | Remove `disabled` from inputs, selects, buttons | Nice-to-have | Not yet |
| Remove input field length limits | Remove `maxlength` | Nice-to-have | Not yet |
| Remove JavaScript form validation | Remove `onsubmit` handlers and `required`/`pattern`/`min`/`max` attributes | Nice-to-have | Not yet |
| Remove all JavaScript | Strip `<script>` and `on*` handlers | Minor, gated | Not yet. Breaks most modern apps; behind an explicit confirm |
| Remove CSS | Strip `<style>` and stylesheet links | Minor | Not yet |
| Remove object tags | Strip `<object>`/`<embed>` | Minor | Not yet |
| Convert HTTPS links to HTTP | Rewrite `https://` links in responses | Skip | Not planned (decision 2) |
| Remove secure flag from cookies | Drop `Secure` from `Set-Cookie` | Minor, gated | Not yet. Weakens the tester's own session; behind a confirm, scoped by filter |
| Per-toggle filter | Apply only to responses matching a flow query (default: in scope, `text/html`) | High value (for this stage) | Not yet |

Notes for the design:

- Edits are made on the decoded body and sent without `Content-Encoding` with `Content-Length` set, as body rules already do.
- HTML is rewritten with a small tag scanner, not a full parser (no new dependency).
- Agents may read these settings; changing them is person-only.

## HTTP match and replace rules

HTTP match-and-replace is built end to end (ordered rules in the store, literal or regex, request or response, flow-query filter, Content-Length fix, audited, CLI, MCP, desktop); the remaining work is Burp's extra match types and a preset list.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Ordered rule table (enable, move, edit, delete) | Rules apply top to bottom | High value | Done |
| Literal or regex, `$1` groups | How the pattern is read | High value | Done |
| Request/response first line, header value, header line, whole head, body | Where the rule matches | High value | Done |
| Request parameter name / value | Match a query or form parameter by name or value, re-encoded correctly | Nice-to-have | Not yet |
| Add a header when absent | Empty match on header lines appends a new header | High value | To check: needs a test and a documented form |
| Per-rule filter (flow query) | Apply only to matching flows | High value | Done |
| Update Content-Length after a change | Per rule | Must-have | Done (per rule switch) |
| Preset rules | Disabled starter rules: drop `If-Modified-Since`/`If-None-Match`, set a mobile User-Agent, remove `Accept-Encoding`, add `X-Forwarded-For: 127.0.0.1`, strip CSP and HSTS from responses | Nice-to-have | Not yet |
| Rule tester | Run one rule on a stored flow and show before and after | Nice-to-have | Not yet |
| Import and export rules (JSON) | Share rule sets between projects | Minor | Not yet |

## WebSocket match and replace rules

WebSocket match-and-replace already exists (its own ordered rule table, per direction, literal or regex, filter on the handshake flow, in API, CLI, MCP and desktop), so this section needs only small additions.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Ordered rule table per direction | `to_server` or `to_client` | Nice-to-have | Done |
| Literal or regex |  | Nice-to-have | Done |
| Handshake filter | Apply only on connections matching a flow query | Nice-to-have | Done |
| Binary messages | Match on hex bytes for binary frames | Minor | To check: text vs binary handling is not documented |
| Rule tester on a captured message |  | Minor | Not yet |

## TLS pass-through

TLS pass-through is done (host, `*.suffix` or `*` with an optional port, matched on the CONNECT or SOCKS destination, relayed untouched and unrecorded, scope still checked); two gaps remain.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Pass-through host list | Tunnels to these destinations are relayed without interception | High value | Done (`network passthrough`, desktop Network section) |
| Match on the ClientHello SNI | For SOCKS or invisible clients that connect by IP | Nice-to-have | Not yet (matches the CONNECT host) |
| Auto-add on TLS failure | Offer to add a host to pass-through when the client rejects the OxyTalon certificate (pinned apps) | Nice-to-have | Not yet |
| Show passed-through connections | A line in History or the Logger per relayed tunnel (no content) | Minor | Not yet |
| Placement | Shown in the combined Proxy settings screen (decided) | Minor | Lives under Network settings today; moves to Proxy settings |

## Default proxy history message display

The desktop already has Pretty, Raw and Hex views per side, a Columns/Rows/Tabs layout saved in `desktop.json`, the Inspector and per-pane zoom; Burp's settings here are mostly display defaults, so this is a small desktop-only change (stored per user, not per project).

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Message layout | Columns, rows or tabs | Minor | Done (`message_layout`) |
| Default view per side | Open requests and responses in Pretty, Raw or Hex | Minor | Partial: chosen per session, not a saved default |
| Show non-printing characters | `\r\n` and control bytes as visible symbols | Minor | Partial: control pictures shown when a font has them |
| Default decoding of bodies | Show decoded (gzip/br/zstd undone) or wire bytes by default | Minor | Partial: Pretty is decoded, Raw is wire; no default switch |
| Font and size for message text |  | Minor | Done (Appearance window, message editor font) |

## Proxy history logging

OxyTalon differs from Burp here on purpose: out-of-scope requests are not passed through unlogged, they are refused with a 403 and recorded as refused flows. Scope-based logging therefore means controlling what is recorded among the traffic that is allowed and refused.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Record refused (out-of-scope) requests | Keep the refused flows in History, or count them only | High value | Done: always recorded (with redaction); stays the default (decision 5), switch optional |
| Hide refused flows in History by default | A default History filter, without deleting anything | High value | Partial: possible with a filter, not a default |
| Do not record static assets | Skip storing bodies (or whole flows) for images, fonts, CSS by extension or content type | Nice-to-have | Not yet |
| Capture limit per body | Bytes of each body kept in history (rest forwarded, not stored) | Minor | Partial: 10 MiB fixed in `ProxyConfig`, not a setting |
| Pause recording | Proxy keeps forwarding, nothing is stored (audited) | Nice-to-have | Not yet |
| Pass out-of-scope traffic unlogged (Burp's behaviour) | Forward out-of-scope requests without recording | Not planned | Conflicts with the scope guarantee: every target connection goes through the scope-checked connector |

## Default interception state

Interception is already off whenever the daemon starts, because the intercept state lives in memory only; the open question is whether the rules should persist while the on/off switch stays off at start.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Interception on at startup: always off / always on / restore last | What happens when the daemon starts | High value | Partial: always off (not persisted); no other choice |
| Rules persist across restarts | The rule tables survive, only the switch resets | High value | Not yet: filter and switches are lost on restart |
| Held messages on shutdown | Forward everything held before the daemon stops | Must-have | Done (`drain_intercept`, waits up to 5 s) |
| Held messages on `proxy stop` | Forward instead of losing them | High value | Not yet: they are lost (known gap) |

Recommendation: keep "always off" as the default and only add "restore last" as an opt-in, since an agent-driven session that forgets it left intercept on stalls all traffic.

## Miscellaneous

Most of Burp's miscellaneous switches exist to work around a proxy that rewrites traffic; OxyTalon forwards HTTP/1.x byte-exact and decodes only for display and search, so several are not needed and the rest are small toggles.

| Setting | What it does | Priority | Current state |
| --- | --- | --- | --- |
| Use HTTP/1.0 in requests to server | Downgrade the request line and drop keep-alive upstream | Nice-to-have | Not yet |
| Use HTTP/1.0 in responses to client |  | Minor | Not yet |
| Set `Connection: close` on requests / responses | Turn off keep-alive either side | Minor | Not yet |
| Upstream connection pooling and idle timeout | Reuse connections to a target; close idle ones after N seconds | Nice-to-have | Partial: pooling done, no idle timeout (known gap) |
| Strip `Proxy-*` headers before forwarding | Remove `Proxy-Connection`, `Proxy-Authorization` meant for OxyTalon | High value | Partial: removed on the HTTP/2 path; HTTP/1.x forwards byte-exact, to check |
| Remove `Accept-Encoding` from requests | Ask the server for uncompressed bodies | Minor | Not needed as a switch: bodies are decoded for display; a preset match-and-replace rule covers it |
| Unpack compressed responses | Show and search decoded bodies | Done | Done (gzip, deflate, br, zstd; bounded) |
| Remove `Sec-WebSocket-Extensions` | Turn off permessage-deflate so messages are plain | Minor | Not needed: compressed messages are decoded, and edited ones are sent uncompressed |
| Disable web interface / CA download page (`http://burp`) | A page on the proxy port serving the CA certificate | Nice-to-have | Not yet: decided to add a loopback-only CA download page (decision 4) |
| Suppress proxy error pages in the browser | Plain connection close instead of an OxyTalon 403/502 page | Minor | Not yet |
| Disable logging to History or Logger for tool traffic |  | Minor | Not needed: tool flows carry their origin and can be filtered |
| Drop all requests from the client while paused | Emergency stop for one listener | Minor | Partial: the agent kill switch covers agents, not proxied traffic |

## Proposed build order

Seven pull requests, Must-haves first, each one end to end (proto, core, CLI, MCP, desktop, tests) as the other features were built.

1. **Interception rule tables.** Request and response rule tables compiled to the flow query language, new query fields (`ext`, `has_params`) and in-flight flags (`intercepted`, `modified`), default rows (skip static files, responses only if the request was held), rules persisted with the switch still off at start, a "restore last" opt-in. Desktop: the Proxy > Settings tab is created here (listeners, CA, interception, match and replace, TLS pass-through, history logging as sections), starting with the two tables; later PRs add their sections to it.
2. **Edit fixes in the queue.** Auto-update Content-Length and auto-fix end-of-head newlines for raw intercept edits, as two switches (on by default).
3. **CA import, export with key, regenerate.** Person-only, audited by certificate hash, leaf key rotated, desktop warns that browsers need a relaunch.
4. **Listener table.** Several persisted listeners started with the daemon, per-listener HTTP/1.1-only switch; invisible proxying and redirection as later options of the same table.
5. **History logging and Proxy-header hygiene.** Record-refused switch, hide-refused default, static-asset skip, capture limit as a setting, pause recording; strip `Proxy-*` headers on HTTP/1.x; held messages forwarded on `proxy stop`.
6. **Response modification stage and polish.** The HTML toggles (risky ones behind a confirm), HTTP match-and-replace presets and parameter match types, WebSocket direction switches and message rules, HTTP/1.0 forcing, TLS pass-through by SNI.
7. **User-level defaults and CA page.** A user defaults file that `init` copies into new projects, with "save as default" in the Settings tab; the loopback-only CA download page.

TLS pass-through and WebSocket match-and-replace need no first-round work: they are already built.

## Decisions (Jurgen, 2026-12-12)

1. **User-level defaults.** Rules and listeners get user-level defaults that new projects copy (Burp's user vs project settings); each project then holds its own copy.
2. **Risky response toggles.** "Convert HTTPS links to HTTP" is not built; "Remove all JavaScript" and "Remove secure flag" are built behind a confirm.
3. **Agents and interception rules.** Agents may change interception rules under approval (class Change). Listeners, CA and logging stay person-only.
4. **CA download page.** A loopback-only CA download page is added on the proxy port.
5. **Refused out-of-scope flows.** Keep recording them by default.
6. **Where the settings live.** One combined Proxy settings screen as a new **Settings** tab under Proxy, next to Intercept, HTTP Match and WebSocket Match. The Intercept tab stays the queue; its toolbar gets a link to the interception rules in Settings. TLS pass-through moves there from Network.
