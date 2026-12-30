# Authenticated scanning

Most of a web application's attack surface is behind a login. A scanner that
cannot hold a session reaches only the public pages: its probes land on a login
wall or a `401`, the vulnerable sink is never exercised, and the flaw is missed.

OxyTalon's active scanner, Nuclei-format template scanner and DOM scanner each
take an optional **session profile**. A session profile carries a cookie jar,
header and body injection rules, a credential (bearer token, API key, basic
auth or an OAuth 2 flow) and login macros. When a scan runs with one, every
probe it sends is prepared through the profile first, so it reaches the target
authenticated.

```
oxytalon active scan   --target https://app.example --raw req.http --session-profile staff
oxytalon templates run --url https://app.example --session-profile staff
oxytalon dom scan      https://app.example/account --session-profile staff
```

The same option is a field in the desktop's scan dialogs and a parameter on the
`StartActiveScan`, `StartTemplateScan` and `StartDomScan` API calls and their
MCP tools.

## What authenticated scanning does and does not change

- **The attacked value is left alone.** A probe that fuzzes a cookie or an
  `Authorization` header would be useless if the profile then overwrote that
  cookie or header with its own value. The scanner names the fields a probe
  changed and the profile leaves exactly those alone, so the attack reaches the
  target while the rest of the session is kept intact.
- **A mid-scan logout is recovered.** If the profile has a session check and a
  probe's answer reads as logged out, the scan logs in again between units
  (reusing the login macro), up to a cap, and the re-login requests count
  against the scan budget. Without a check the scan cannot tell it was logged
  out, so it does not log back in — and the pages behind the dead session are
  missed.
- **Scope is still judged on the resolved IP.** A session profile changes what
  a request carries, never where it goes; a probe out of scope is still refused.

## Measured before and after

The deliberately vulnerable applications the network benchmark runs (OWASP
Benchmark 1.2, VAmPI, DVGA, Juice Shop) expose their injectable endpoints
**without authentication** — VAmPI's one SQL injection, for example, is the
public `GET /users/v1/{username}`; its authenticated endpoints are parameterized
and carry only access-control and mass-assignment flaws, which an injection
scanner does not target. So those apps cannot provide an authentication-gated
injection to measure accuracy on, and `docs/SCANNER_APPS.md` carries no
authenticated row.

Authenticated scanning is instead measured by deterministic lab tests that
serve a sink only to an authenticated request and run the scan twice, once with
the profile and once without. Each is reproducible (`cargo test -p
oxytalon-core --test all ...`); the DOM one is gated behind a real browser
(`OXYTALON_REQUIRE_BROWSER`).

| scan | test (`crates/core/tests/`) | without a profile | with the profile |
| --- | --- | --- | --- |
| active | `active_session::an_active_scan_logged_out_midway_logs_in_again` vs `without_a_check_a_logged_out_scan_finds_nothing` | logged out after the baseline, nothing found, 0 re-logins | logs in again mid-scan, the flaw on the authenticated page is found |
| template | `templates::a_template_scan_with_a_session_profile_runs_authenticated` | sees the `403` login page, no finding | the login macro sets the session cookie, the template reaches the admin page and matches its token (`template:admin-config`) |
| DOM | `dom_scan::a_session_profile_scans_a_page_behind_a_login` | the browser gets the login wall, which has no sink, so `/gated` yields nothing | the `before` macro logs in, the gated page serves its `innerHTML` sink, and the fragment DOM XSS on `/gated` is confirmed (`dom/xss`, tier confirmed) |

Two more active-scanner lab tests check that an attack on a session field
survives the profile and reaches the target:
`active_session::an_attack_on_a_cookie_the_profile_keeps_reaches_the_target`
and `a_forged_token_is_sent_in_the_place_of_the_profiles`.

In every case the before column is **nothing found** and the after column is
**the flaw found behind the login**, which is the whole of what authenticated
scanning buys.

## Measuring it against a real authenticated target

Point a session profile at your own authenticated application and scan with
`--session-profile`. Build the profile the usual way: a login macro that posts
credentials and extracts the token or cookie, or a stored credential, plus a
session check so a mid-scan logout is recovered (`oxytalon session new`,
`session macro add`, `session check set`, `session credential ...`). The scan
then reaches the logged-in surface the same way the lab tests above do.
