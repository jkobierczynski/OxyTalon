//! Keeps the active rules' section of `docs/CHECKS.md` in step with the code
//! (everything after `<!-- active rules -->`). Tests only:
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog` rewrites it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::rules;

const MARKER: &str = "\n<!-- active rules -->\n";

/// What each rule does, by rule id. Every rule needs an entry.
const DOCS: &[(&str, &str)] = &[
    (
        "active/xss-reflected",
        "Sends a harmless eye-catcher to find where the value is reflected, works out the HTML context there (text, tag, script, comment, or an attribute in single, double or no quotes) and sends a payload that would run in it (a script tag, a comment or script breakout, an attribute breakout with an event handler). Raised only when the payload comes back unescaped in a response a browser renders as HTML (not JSON or plain text).",
    ),
    (
        "active/sql-injection",
        "Error-based: appends a quote or double quote and looks for a database error message (MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and generic SQL errors) that the original page did not show. Boolean-based: sends a true and a false condition (`AND 1=1` / `AND 1=2`, plain, quoted and with a comment); raised when the true one keeps the page and the false one changes it, confirmed by a repeat.",
    ),
    (
        "active/path-traversal",
        "Replaces the value with absolute paths and paths that climb out of the web root (`/etc/passwd`, `../../../etc/passwd`, `file:///etc/passwd`, `/proc/version`, `c:/Windows/win.ini`, `..\\..\\Windows\\win.ini`) and with directory roots (`/`, `c:/`). Raised when the response shows the file's tell-tale contents (`root:x:0:0`, `Linux version`, `[fonts]`) or a directory listing that the original page lacked.",
    ),
    (
        "active/command-injection",
        "Feedback-based: appends shell metacharacters (`;`, `&`, `|`, `&&`, `||`, backticks, newline, quote breakouts) with a harmless read-only command for Unix (`cat /etc/passwd`, and `id` for targets that filter the passwd read), Windows (`type %SYSTEMROOT%\\\\win.ini`) and PowerShell (`get-help`). Raised when the command's output appears and the same payload with the command commented out does not show it (so a page that echoes the input is not reported).",
    ),
    (
        "active/backslash",
        "Backslash-powered differential scanning (payload-free): sends pairs of inputs that differ only in whether one breaks the surrounding syntax while the other is inert, and watches whether the server's answer changes. First checks the endpoint is stable; then, with a fresh marker each round, raises a finding only when the syntax-breaking input consistently changes the response while the inert one does not, so a parser is treating the value as code even before any known payload or error message. The core family is a trailing backslash (a lone one breaks a quoted string, a doubled one is inert). From Medium strength up, context-narrowing families run too — a single quote (`'` vs `''`), a double quote, and a bare angle bracket (`<` vs `&lt;`) — and whichever fires pins the class (a single- or double-quoted string, or an HTML/XML markup context) and raises the confidence to High. Confirmed with a boolean proof the verification engine re-runs.",
    ),
    (
        "active/command-injection-timing",
        "Time-based (blind): when no command output reaches the response, appends a pause command (`sleep n` on Unix, `timeout /T n` or `ping -n` on Windows, `start-sleep -s n` in PowerShell) wrapped in shell metacharacters, and confirms the value controls the response time by sending a slow and a zero-delay payload and comparing over repeated rounds. Intrusive (sleeps on the server).",
    ),
    (
        "active/sqli-mysql-timing",
        "Time-based: injects MySQL `SLEEP(n)` payloads (plain, quoted, commented) and confirms the value controls the delay by sending a slow and a zero-delay payload and comparing. Intrusive (sleeps on the server).",
    ),
    (
        "active/sqli-postgresql-timing",
        "Time-based: injects PostgreSQL `pg_sleep(n)` payloads and confirms the delay is attributable to the value. Intrusive.",
    ),
    (
        "active/sqli-oracle-timing",
        "Time-based: injects Oracle payloads that busy-wait for n seconds and confirms the induced delay. Intrusive.",
    ),
    (
        "active/sqli-mssql-timing",
        "Time-based: injects Microsoft SQL Server `WAITFOR DELAY` payloads and confirms the delay. Intrusive.",
    ),
    (
        "active/sqli-hypersonic-timing",
        "Time-based: injects HyperSQL (HSQLDB) time-consuming payloads and confirms the delay. Intrusive.",
    ),
    (
        "active/sqli-sqlite-timing",
        "Time-based: injects SQLite payloads whose cost scales with a row count that targets a chosen delay, and confirms it. Intrusive.",
    ),
    (
        "active/nosql-mongodb",
        "Injects MongoDB operators into string, JSON and named parameters (`[$ne]`, `[$gt]`, `'||'1'=='1`, `$where` sleeps) and compares the responses: a value that changes the result set like an always-true condition is reported.",
    ),
    (
        "active/nosql-mongodb-timing",
        "Time-based MongoDB: injects a `$where` / `sleep()` payload and confirms the value controls the delay. Intrusive.",
    ),
    (
        "active/ldap-injection",
        "Sends an always-true and an always-false LDAP filter and compares with the original: the true one like the original and the false one different means the value reaches an LDAP filter. Also reports LDAP error messages a special-character payload provokes.",
    ),
    (
        "active/xpath-injection",
        "Sends always-true and always-false XPath expressions and compares the responses (boolean differential), and looks for XPath error messages, to find a value used in an XPath query.",
    ),
    (
        "active/xslt-injection",
        "Injects XSLT fragments and looks for their effect in the response: the XSLT processor's name and version, an echoed string, or an error that reveals XSLT processing.",
    ),
    (
        "active/hql-injection",
        "Sends Hibernate HQL error payloads and boolean conditions and looks for HQL/Hibernate error messages or a boolean-differential response, to find a value used in an HQL query.",
    ),
    (
        "active/code-injection",
        "Injects PHP and ASP code snippets (into the value and as a page-level payload) and reports when their evaluated output appears in the response.",
    ),
    (
        "active/ssti",
        "Injects template expressions for common engines (Freemarker, Velocity, Twig, Jinja2, Smarty, …) that evaluate to a known arithmetic result, and reports when that result appears in the response.",
    ),
    (
        "active/ssti-blind",
        "Blind SSTI: injects template expressions that call a sleep/heavy operation and confirms the value controls the response time. Intrusive.",
    ),
    (
        "active/expression-language",
        "Injects Java Expression Language `${...}` arithmetic and reports when the evaluated result appears, to find EL evaluation of the value.",
    ),
    (
        "active/server-side-include",
        "Injects Server-Side Include directives (`<!--#echo ...-->`, `<!--#exec ...-->`) and reports when the directive's output appears in the response.",
    ),
    (
        "active/xxe",
        "Page-scoped: replaces an XML request body with one that declares an external entity and reports when the file's contents appear in the response (local file reflection, and a fixed `file://` inclusion). When OAST is configured, also sends an entity pointing at a unique callback URL and reports an out-of-band hit (blind XXE), caught immediately or by the scan's end-of-scan sweep.",
    ),
    (
        "active/soap-xml-injection",
        "Changes an XML/SOAP value and injects XML tags into it, reporting when the server parses the injected XML (the changed value reflected, or an XML/SOAP error) rather than treating it as text.",
    ),
    (
        "active/crlf-injection",
        "Injects carriage-return/line-feed sequences with an extra header (and a cookie) into the value and reports when the injected header appears in the response (HTTP response splitting / header injection).",
    ),
    (
        "active/external-redirect",
        "Injects an off-site URL (several forms) into the value and reports when the response redirects there via a Location or Refresh header, a meta refresh, or a JavaScript location assignment.",
    ),
    (
        "active/ssrf",
        "Out-of-band: puts a unique callback URL (from the project's OAST backend) into a parameter; a callback from the server is proof the parameter drives a server-side request. Each insertion point gets its own URL, so a callback names the parameter. Needs OAST configured (`oxytalon oast configure`); does nothing without it. A late callback is caught by the scan's end-of-scan sweep.",
    ),
    (
        "active/remote-file-include",
        "Injects a URL to `www.google.com` (ZAP's in-band form) as the value and reports when the fetched page's title appears in the response, meaning the server fetched the remote file.",
    ),
    (
        "active/parameter-tamper",
        "Sends empty and odd values and a request with the parameter removed, and reports a Java stack trace or a database/VBScript error page that the normal response does not have.",
    ),
    (
        "active/format-string",
        "Sends C format-string specifiers (`%n%s…`, Microsoft `%N!s`) and reports a 500 that harmless controls of the same length do not provoke, indicating the value reaches a format function.",
    ),
    (
        "active/buffer-overflow",
        "Sends an over-long value and reports a 500 with a closed connection, which can indicate a buffer overflow. Intrusive (the large payload can crash the process).",
    ),
    (
        "active/padding-oracle",
        "Takes a value that looks like an encoded ciphertext (hex or base64, ≥16 bytes), flips a bit in the last block and reports a 500 or a padding/crypto error that the original and an empty value do not produce.",
    ),
    (
        "active/parameter-pollution",
        "Page-scoped: resends with each parameter followed by an encoded `&name=value`, and reports when a link or form action on the answer carries the injected parameter as its own, meaning the server decoded the delimiter into a URL.",
    ),
    (
        "active/directory-browsing",
        "Requests the directory of the page and reports a directory-listing page (IIS, Apache/Tomcat, or a generic parent-directory listing) that is not the host's not-found page.",
    ),
    (
        "active/env-file",
        "Requests `.env` in the page's directory and reports a 200 that looks like a dotenv file (comment or key=value lines) rather than HTML.",
    ),
    (
        "active/htaccess",
        "Requests `.htaccess` in the page's directory and reports a 200 that contains Apache directives and is not HTML.",
    ),
    (
        "active/trace-axd",
        "Requests `trace.axd` in the page's directory and reports the ASP.NET Trace Viewer page (Application Trace / Request Details / Trace Information).",
    ),
    (
        "active/elmah",
        "Requests `/elmah.axd` at the host root and reports the ELMAH error log page (the text Error Log for).",
    ),
    (
        "active/hidden-files",
        "Host-scoped: requests a built-in list of sensitive files (`.git/config`, `.svn/entries`, config and backup files from snallygaster) and reports a 200 unlike the host's answer for a random path; a content-signature match is high confidence.",
    ),
    (
        "active/source-code-disclosure-git",
        "Reads a served `.git` folder: finds the page's file in `.git/index`, then reads its blob (loose or from a pack, deltas resolved) and reports the recovered source when it differs from the served page.",
    ),
    (
        "active/source-code-disclosure-svn",
        "Reads a served `.svn` folder: the pre-1.7 `text-base` copy, or the 1.7+ `wc.db` SQLite database (parsed in memory) that names the file's pristine copy, and reports the recovered source.",
    ),
    (
        "active/backup-files",
        "Requests the page's file under backup names (`page.php.bak`, `page.bak`, `page - Copy.php`, `Copy of page.php`, and folder variants) and reports one served with content, ruling out catch-all pages with a random-name probe. Count scales with strength.",
    ),
    (
        "active/insecure-http-methods",
        "Asks OPTIONS which methods are allowed and tries them: DELETE listed, a working PUT/PATCH or WebDAV method, and TRACE/TRACK confirmed by a reflected cookie. Intrusive (sends state-changing methods).",
    ),
    (
        "active/spring-actuator",
        "Host-scoped: requests `actuator/health` and reports a Spring Boot Actuator JSON health response that is not the host's not-found page.",
    ),
    (
        "active/cloud-metadata",
        "Host-scoped: requests cloud metadata paths (AWS/GCP/Azure/OCI/Alibaba/IBM/OpenStack) through the target with the metadata service in the Host header, and reports a response containing that provider's metadata indicators.",
    ),
    (
        "active/cors",
        "Host-scoped: resends the request with a probe Origin header and reads the Access-Control-Allow-Origin response header, reporting a reflected origin, `*`, or `null` (higher confidence when Access-Control-Allow-Credentials is true).",
    ),
    (
        "active/forbidden-bypass",
        "When the base response is 403, resends the request with trusted-client headers (X-Forwarded-For and friends) and path rewrites (trailing slash, `/.`, `%2e`) and reports a variant the server answers with success.",
    ),
    (
        "active/get-for-post",
        "Resends a form POST as a GET with the fields in the query and reports when the answer is the same page (ZAP's ComparableResponse ≥ 0.95), meaning the endpoint accepts either method.",
    ),
    (
        "active/shellshock",
        "Intrusive: sends the Shellshock (CVE-2014-6271) `() { :;};` payload in the User-Agent and Referer headers and confirms either by a unique marker echoed back (content check) or by the server pausing for a requested time (timing check, confirmed across repeats).",
    ),
    (
        "active/user-agent",
        "Resends the request with each of ZAP's User-Agent strings and reports one that changes the status or body (after checking the page is not simply dynamic).",
    ),
    (
        "active/source-code-disclosure-cve-2012-1823",
        "Requests the page with the query `?-s`; a vulnerable PHP-CGI answers with the highlighted PHP source, which is reported.",
    ),
    (
        "active/rce-cve-2012-1823",
        "Posts a PHP payload with the PHP-CGI `-d auto_prepend_file=php://input` query and reports a random marker echoed at the start of the body, confirming code execution.",
    ),
    (
        "active/spring4shell",
        "Sends a `class.module.classLoader…` data-binding payload as a GET query and a form POST and reports a 400 that a harmless payload does not provoke (CVE-2022-22965).",
    ),
    (
        "active/relative-path-confusion",
        "Requests the page under two made-up extra folders and reports when it is still served with relative resource links, no single `<base>`, and a way past strict content-type parsing (Quirks Mode or framing).",
    ),
    (
        "active/slacker-cookie",
        "Resends the page with each cookie dropped in turn and reports a cookie whose absence does not change the response body length; an ignored session/userid cookie is a low risk.",
    ),
    (
        "active/soap-action-spoofing",
        "Resends a SOAP 1.1 request with an empty and a made-up `SOAPAction` header and reports when the service answers with the same body elements, meaning it ignores the header and routes by the body.",
    ),
    (
        "active/file-upload",
        "Replaces a multipart file part with harmless HTML/SVG/text marker files, finds where they are served, and reports an HTML or SVG file served back inline as a renderable type (stored XSS). Intrusive (files remain on the server).",
    ),
    (
        "active/stored-xss",
        "Injects a random script marker into each parameter, re-fetches the same page, and reports the marker served back unescaped in an HTML context (persistent cross-site scripting). Intrusive (the marker is stored).",
    ),
    (
        "active/jwt",
        "Finds a JSON Web Token in the request, cracks an HS256 signature offline against a common-secret list, then forges tokens (flipped signature, stripped signature, alg:none, past-expiry, kid path traversal) and reports each the server accepts in place of the real token. Intrusive.",
    ),
    (
        "active/host-header",
        "Resends the page with a made-up .invalid host in X-Forwarded-Host and other forwarding headers, a Forwarded header, an absolute-URI request line and a second Host header, and reports the made-up host coming back as the host of a URL the page builds (reflected host-header injection). Out-of-band routing-SSRF and password-reset poisoning are out of scope.",
    ),
    (
        "active/graphql",
        "On a GraphQL endpoint, sends read-only __typename/__schema probes and reports introspection enabled, field \"Did you mean\" suggestions, array and alias batching, and queries accepted over GET or a simple (form/text) POST a browser can forge cross-site.",
    ),
    (
        "active/cross-domain-policy",
        "Host-scoped: reads `/crossdomain.xml` (Flash) and `/clientaccesspolicy.xml` (Silverlight) at the host root and reports a wildcard (`domain=\"*\"` / `uri=\"*\"`) that lets any origin make credentialed cross-domain requests. HTML pages served with a 200 are ruled out.",
    ),
    (
        "active/web-inf",
        "Requests `WEB-INF/web.xml` in the page's directory and at the host root and reports it when served (a `<web-app` deployment descriptor), which the servlet container should keep private. ZAP's further reading and decompiling of the servlet classes it names is not ported.",
    ),
    (
        "active/web-cache-deception",
        "Appends a made-up static file name to an authenticated page's URL (`/account` → `/account/oxytalon-wcd.css`) and reports when the server still returns the same private page (ZAP's ComparableResponse ≥ 0.9), which a cache keyed on the extension may store and serve to others. Only runs when the request carries a Cookie or Authorization header.",
    ),
    (
        "active/log4shell",
        "Out-of-band: injects a Log4j JNDI lookup (`${jndi:ldap://host/…}`, a dns variant and a lower-case-obfuscated one) whose host is a unique callback target into each insertion point; a callback (DNS/LDAP lookup) means a vulnerable Log4j logged and expanded it (CVE-2021-44228). Needs OAST configured; a late callback is caught by the end-of-scan sweep.",
    ),
    (
        "active/text4shell",
        "Out-of-band: injects Apache Commons Text `${url:…}` and `${dns:…}` interpolators pointing at a unique callback host into each insertion point; a callback means a vulnerable Commons Text expanded it (CVE-2022-42889). Needs OAST configured.",
    ),
    (
        "active/httpoxy",
        "Out-of-band, page-scoped: resends the request with a `Proxy:` header pointing at a unique callback host; a callback means the application used it as its outbound HTTP proxy (the CGI HTTP_PROXY collision, httpoxy / CVE-2016-5385). Needs OAST configured.",
    ),
    (
        "active/oob-xss",
        "Out-of-band: injects a marker that loads a script/image from a unique callback host into each insertion point; a callback means the markup was later rendered in a browser (stored/blind cross-site scripting). Needs OAST configured; the callback usually arrives after the scan, via the end-of-scan sweep. Intrusive (the payload is stored).",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// The active section as it should be (from the marker on).
fn active_md() -> String {
    let mut md = String::from(MARKER);
    md.push_str(
        "\n# Active scan rules\n\n\
         <!-- Generated from the code: OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog -->\n\n\
         Active rules send attack variants of a recorded request, one insertion point at a time \
         (query, form, JSON, GraphQL variables and inline argument literals, the string and \
         number fields of gRPC and protobuf bodies, XML and multipart values by default; path segments, cookies, chosen headers and parameter names on \
         request), and raise a finding from what comes back. They \
         run only as `active_scan` jobs (`oxytalon active scan`, MCP `active_scan_start`, the \
         desktop's **Active scan…**), through the scope-checked connector, never following \
         redirects. `oxytalon active rules` shows the same list.\n\n\
         The rules are ports of ZAP's active scan rules (the `ascanrules`, `ascanrulesBeta`, \
         `ascanrulesAlpha` and `soap` add-ons of \
         [zap-extensions](https://github.com/zaproxy/zap-extensions), and the JWT rule from the \
         SasanLabs JWT add-on, Apache License 2.0) by way of brainproxy (Apache License 2.0); the \
         host-header and GraphQL rules are brainproxy's own. Their findings have source `active` and keep ZAP's \
         alert id, CWE and WASC, plus the insertion point and the payload. **Strength** (low, \
         medium, high, insane) sets how many payloads a rule tries; **threshold** (low, medium, \
         high) the confidence a finding needs to be reported. A finding is the same finding when \
         rule, host, path and insertion point match. **Intrusive** rules (state-changing or heavy) \
         are off unless the policy opts in.\n\n\
         | Rule | ZAP rule | CWE | WASC | Category | Severity | Intrusive | What it does |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for r in rules::all() {
        let doc = DOCS
            .iter()
            .find(|(id, _)| *id == r.id())
            .map(|(_, d)| *d)
            .unwrap_or_else(|| panic!("add {} to DOCS in crates/active/src/catalog.rs", r.id()));
        let mut sev: Vec<&str> = r.alerts().iter().map(|a| a.severity.as_str()).collect();
        sev.dedup();
        writeln!(
            md,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            r.id(),
            r.zap_plugin_id(),
            r.cwe(),
            r.wasc(),
            r.category().as_str(),
            sev.join(", "),
            if r.intrusive() { "yes" } else { "no" },
            cell(doc)
        )
        .unwrap();
    }

    // ZAP active rules in the tracked add-ons that OxyTalon does not port, from
    // zap-sync.json's `skipped` (filtered to the active add-ons).
    const ACTIVE_ADDONS: &[&str] = &["ascanrules", "ascanrulesBeta", "ascanrulesAlpha", "soap"];
    let sync: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(repo_root().join("zap-sync.json")).unwrap())
            .unwrap();
    let mut skipped: Vec<(&str, &serde_json::Value)> = sync["skipped"]
        .as_object()
        .expect("skipped")
        .iter()
        .filter(|(_, s)| ACTIVE_ADDONS.contains(&s["addon"].as_str().unwrap_or("")))
        .map(|(c, s)| (c.as_str(), s))
        .collect();
    skipped.sort_by_key(|(c, _)| *c);
    md.push_str(
        "\n## ZAP active rules not ported\n\n\
         | ZAP rule | Add-on | Why |\n|---|---|---|\n",
    );
    for (class, s) in skipped {
        writeln!(
            md,
            "| {} ({class}) | {} | {} |",
            s["plugin_id"],
            s["addon"].as_str().unwrap_or_default(),
            cell(s["reason"].as_str().unwrap_or_default())
        )
        .unwrap();
    }
    md
}

#[test]
fn catalog_lists_every_active_rule() {
    let path = repo_root().join("docs/CHECKS.md");
    let current = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    let passive = match current.find(MARKER) {
        Some(i) => &current[..i],
        None => current.as_str(),
    };
    let want = active_md();
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&path, format!("{passive}{want}")).unwrap();
        return;
    }
    assert!(
        current[passive.len()..] == want,
        "docs/CHECKS.md (active rules) is out of date: run OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog"
    );
    assert!(
        DOCS.iter()
            .all(|(id, _)| rules::all().iter().any(|r| r.id() == *id))
    );
}
