# Nuclei-format templates

OxyTalon runs [Nuclei](https://github.com/projectdiscovery/nuclei) HTTP
templates natively, in Rust (`crates/checks`). It never runs the nuclei
binary and never downloads templates. This page lists what is supported, what
is skipped and why, and how a scan behaves.

## Getting templates

OxyTalon does not ship or fetch the community library. Clone it yourself, and
pin a commit if you want repeatable scans:

```
git clone https://github.com/projectdiscovery/nuclei-templates ~/nuclei-templates
git -C ~/nuclei-templates checkout <commit>     # optional: pin a commit
git -C ~/nuclei-templates rev-parse HEAD        # record what you scanned with
```

Templates are read from directories (or single files) on the daemon's
machine:

- the ones a scan names (`--templates PATH`, repeatable; people only),
- the project's default directories (`oxytalon templates dirs --set PATH ...`,
  audited as `templates.dirs.set`). Agents cannot name directories in a
  scan, but they can set this list (MCP `templates_dirs_set`): a change under
  the agent policy, so with policy `ask` a person approves the old and new
  paths first, and every path must exist on the daemon's machine,
- `<project>/checks/`, when it exists: project-local templates.

Only `.yaml` and `.yml` files are read. Hidden files and directories and
directory symlinks are skipped. Files over 512 KiB are errors, and at most
100,000 files are read. Two templates with the same id are an error for the
second file.

```
oxytalon templates check ~/nuclei-templates/http        # loaded, skipped by reason, errors with file:line
oxytalon templates list --tags cve --severity high,critical
oxytalon templates run --url https://app.test/ --tags exposure,misconfig --dry-run
oxytalon templates run --url https://app.test/ --tags exposure,misconfig --wait
oxytalon templates run --sitemap --host '*.app.test' --severity medium,high,critical
oxytalon templates status 7 [--wait]
oxytalon templates results 7 [--requests]
oxytalon templates cancel 7
oxytalon findings list --source template
```

Every command takes `--json`.

With the full library at commit `e7a2f7f` (December 2026), about 8,800 of
14,655 files load in about 6 s. The rest are skipped with a reason. The
biggest groups are `flow` (about 1,400), `code` (about 960),
`self-contained` (about 940), other protocols, interactsh (about 430),
authenticated templates that need `-var username=... -var password=...`
(about 370), headless and workflows.

## Filters and opt-ins

A scan runs the loaded templates that pass the filter:

| Filter | CLI | Meaning |
| --- | --- | --- |
| ids | `--id` | only these template ids |
| tags | `--tags` | any of these tags |
| exclude tags | `--exclude-tags` | none of these tags |
| severities | `--severity` | any of info, low, medium, high, critical |
| authors | `--author` | any of these authors |
| opt-in | `--include-tags` | tags excluded by default |

Templates tagged **`dos`, `intrusive`, `fuzz` or `bruteforce`** are left out
by default. They can change state on the target or load it heavily. To run
them, opt in with `--include-tags intrusive` (naming the tag in `--tags`
opts in too). Approvals and plans show every opt-in first, in capitals.
Non-HTTP templates are never run: they are skipped as unsupported.

## Scans

A scan is a job of kind `template_scan` on the jobs infrastructure (like fuzz
and race jobs):

- **Targets** are base URLs (`--url`) and/or every origin with answered flows
  in the site map (`--sitemap`, at most 200, optionally only `--host`
  patterns), at most 1,000.
- **Estimate.** The plan counts the requests every template makes against
  every target before any request is sent: payload combinations times
  paths or raw requests, redirects not included. `--dry-run` (MCP `dry_run`,
  the desktop's Preview) returns the plan without sending: template count,
  what was filtered out and skipped (by reason), and the estimate.
- **Limits** default to 4 requests in flight, 4 per host, 10 requests/s,
  10,000 requests (redirect hops included) and 10 s per request. A scan
  that reaches the cap stops, with state `done` and a message saying so.
  Pause, resume and cancel work as for other jobs.
- **Every request goes through `oxytalon_replay::send` with the engine's
  connector.** Scope is checked on the resolved address. A refused request
  is never sent, is counted (`refused`) and is listed as a result without a
  flow. Redirects are followed by the scan, not the HTTP client. Each hop is
  a new request through the connector, so **a redirect that leaves scope is
  refused and the chain ends there**. Sent requests are flows whose origin
  is the scan's actor, and each is listed as a job result with the template
  id.
- **Findings.** A match becomes a finding with source `template` and check
  id `template:<id>`. It has the template's name, severity, description,
  remediation and references, its first CWE, and the matched flow as
  evidence (the excerpt is redacted). The details are kept with the finding
  (`template_json`): id, file, tags, authors, classification (CVE, CWE,
  CVSS), matcher names, extracted values and payloads, method, URL and job
  id. Findings are de-duplicated like passive ones: one per template, host,
  path and matcher names. Extracted values, payloads and URL query values
  are redacted unless they are version strings or short plain words.
  Findings appear in `findings list`, the desktop's Findings view, MCP's
  `findings_list` and every report format. Reports show the template and
  CVE/CVSS, and SARIF carries `source` and `template` properties.
- **Agents** start scans only through `Engine::perform`
  (`Action::TemplateScanStart`). The scan is planned when asked for. Under
  policy `ask`, one approval shows the targets, filter, opt-ins, template
  count and estimate, plus the template list as its request. The approved
  scan runs exactly that plan, and the hourly budget counts the estimate.
  Agents use the project's template directories and `<project>/checks/`
  only: they cannot name other paths, change the defaults, or `templates
  check` arbitrary paths.

**Behind a WAF.** A block page, a browser challenge or a rate limit answered by something in front of the target is not matched against: rate limits are waited out, and the job's `waf` summary (`templates status`) lists the templates that were not, or only partly, tested. Templates tagged `waf` are matched against block pages, since they look for them. Such a job sends a few requests more: the target's ordinary request and, for a refusal that names no WAF, an attack and a harmless word in a parameter nobody reads.

## Supported

- **Templates:** `id`; `info` (`name`, `author`, `severity`, `description`,
  `remediation`, `reference`, `tags`, `classification`: `cve-id`, `cwe-id`,
  `cvss-score`, `cvss-metrics`); `variables` (string values, which may use
  DSL and refer to each other); `http` and the legacy `requests` key.
- **Requests:** `method`, `path` (several), `raw` (several; CRLF
  normalised, `Content-Length` fixed unless `unsafe: true`, `Host` added if
  missing, absolute-form targets), `headers`, `body`, `payloads` (inline
  lists and files inside the template directory, at most 4 MiB),
  `attack: batteringram | pitchfork | clusterbomb` (the attack maths of
  `crates/fuzz`; at most 1,000 combinations a block), `stop-at-first-match`,
  `redirects`/`host-redirects` (same host only) with `max-redirects` (10 by
  default, at most 20), `cookie-reuse` (on unless `disable-cookie`),
  `req-condition` with numbered parts (`status_code_1`, `body_2`), named
  extractor values carried to later requests and blocks, `matchers-condition`
  and `timeout`.
- **Matchers:** `word`, `regex`, `status`, `size`, `binary` and `dsl`, with
  `part` (body, header, all, response, request, status_code, content_length,
  duration, host, any named part), `condition: and|or`, `negative`,
  `case-insensitive`, `name` and `internal`. A regex that cannot be built
  never matches, even when negated.
- **Extractors:** `regex` (with `group`), `kval`, `json` (paths such as
  `.a.b[0]` and `.items[]`) and `dsl`, `name` and `internal`.
- **Variables:** `BaseURL`, `RootURL`, `Hostname`, `Host`, `Port`, `Path`,
  `File`, `Scheme`, `FQDN`, `RDN`, `DN`, `TLD`, `SD`, `randstr` (and
  `randstr_N`), response parts (`body`, `header`, `status_code`,
  `content_length`, `content_type`, `duration`, named headers...), and
  nested placeholders (`{{md5({{rand}})}}` style).
- **DSL functions:** `contains`, `contains_all`, `contains_any`,
  `starts_with`, `ends_with`, `to_lower`/`tolower`, `to_upper`/`toupper`,
  `len`, `regex`, `replace`, `replace_regex`, `concat`, `join`, `trim`,
  `trim_space`, `trim_left`, `trim_right`, `trim_prefix`, `trim_suffix`,
  `to_string`, `to_number`, `substr`, `reverse`, `repeat`, `base64`,
  `base64_encode`, `base64_py`, `base64_decode`, `hex_encode`, `hex_decode`,
  `url_encode`, `url_decode`, `html_escape`, `html_unescape`, `sha256`,
  `sha512`, `mmh3`, `rand_base`, `rand_char`, `rand_text_alpha`,
  `rand_text_alphanumeric`, `rand_text_numeric`, `rand_int`, `unix_time`,
  `compare_versions`, `dec_to_hex`, `hex_to_dec`. Operators: `== != < <= >
  >= && || ! + - * / %`, string concatenation with `+`, and parentheses.
- **Regexes:** Go RE2 syntax is rewritten for Rust's `regex` crate.
  `\d \s \w` are ASCII. A literal `{` that is not a repetition is escaped,
  and so is a `[` inside a class (`[:alpha:]` is kept).

## Unsupported: skip reasons

A template outside the subset is **skipped with a reason, never half-run**.
`templates check`, `templates list`, plans and approvals count the skipped
templates by reason. A file that is not a valid template is an **error**,
with its file, line and message.

| Reason | Why |
| --- | --- |
| `protocol dns/file/network/ssl/websocket/whois (only http is supported)` | only HTTP templates run |
| `headless (browser) templates` | no browser automation |
| `code templates`, `javascript templates` | never run code from a template |
| `workflows` | workflow files are not templates to run |
| `flow` | `flow:` JavaScript control flow |
| `signed code (signature)`, `request signatures (AWS)` | not implemented |
| `self-contained requests` | requests to fixed hosts, not the target |
| `interactsh (out-of-band, OAST)` | needs a callback server |
| `fuzzing (DAST) rules` | Nuclei's fuzzing mode |
| `race requests`, `HTTP pipelining`, `digest authentication`, `pre-condition`, `constants` | not implemented |
| `DSL function `x` (needs a hash or cipher crate that is not approved)` | `md5`, `sha1`, `hmac`, `generate_jwt`, `crc32`, `aes_gcm`, `aes_cbc`: they would need a new dependency |
| `DSL function `x``, `DSL operator `x`` | any other unknown function; the `?:`, `=~`, `<<` and indexing operators |
| `template inputs without a value: a, b` | placeholders that only `-var` would fill (authenticated templates); there is no `-var` yet |
| `xpath matchers`, `xpath extractors` | not implemented |
| `json extractor query (beyond .a.b[0][] paths)` | jq-style queries |
| `regex syntax (lookaround/backreference)` | Rust's `regex` crate does not have them |
| `more than 1000 payload combinations` | bounded per block |
| `payload file ...` | missing, too large, or outside the template directory |
| `top-level `x``, `request `x``, `matcher `x``, `extractor `x`` | any other key OxyTalon does not know |
| `not a template (no id or info)` | helper YAML in a template tree (profiles, configs) |

## Version comparisons are not proof

A match that holds only because of `compare_versions` shows which version
runs, not that the vulnerability is there. Its finding is titled
`(version only)`, is Low at most (Info stays Info), keeps the template's own
rating in the description, and is never marked confirmed: running it again
compares the same version again. A match that something else in the response
carries is not affected. A template that recognises vulnerable versions with
a regex or a word instead of `compare_versions` cannot be told apart and
keeps its own severity.

## Differences from Nuclei

- `sha256`, `sha512` and `mmh3` are supported; MD5 and SHA-1 are not (see
  above).
- A redirect that leaves scope ends the chain. The 3xx response is what the
  matchers see.
- Requests that need a value no earlier response gave (a missing named
  extractor value) are not sent.
- Payload names are taken in alphabetical order, so a clusterbomb iterates
  in a different order than Nuclei's. The set of requests is the same.
- `max-request` metadata is ignored. The estimate is computed from the
  template.
- Default headers: `User-Agent` (OxyTalon's), `Accept: */*`,
  `Connection: close`. A template's own headers win.
