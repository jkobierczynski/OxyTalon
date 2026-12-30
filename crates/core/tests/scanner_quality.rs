//! The scanner quality benchmark (scanner verification engine, V3).
//!
//! A local lab answers, for each benchmarked active rule, one deliberately
//! vulnerable endpoint and the lookalikes that trip scanners: escaped output,
//! a page that echoes everything, a catch-all 200, a WAF block page, a page
//! with a random token, a page that always talks about SQL, and so on. Each
//! endpoint is scanned with only its rule switched on, with verification at
//! its default (`standard`), and the outcome of every case (found or not, and
//! at which tier) is written as a table to `docs/SCANNER_QUALITY.md`. A
//! finding verification refuted does not count as raised: it is listed
//! greyed out, not as an issue.
//!
//! The table is the gate: a change that makes a vulnerable endpoint go
//! unnoticed, or a lookalike raise a finding, changes the table, and this test
//! fails until the new table is accepted with
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-core --test all scanner_quality`.
//! So every scanner change shows its effect on precision and recall in review.
//!
//! The lab runs nothing: it only answers what a vulnerable (or a harmless)
//! server would: it waits as long as a time-based payload asks, and makes the
//! out-of-band request (to the project's own loopback OAST listener) that a
//! payload would make a vulnerable server send. Every request the scanner
//! makes goes through the engine's scope-checked connector, as in any scan.
//! The endpoints are scanned side by side, so the time-based cases (Low
//! strength, a 5 s delay) cost the run their own length once.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting, Strength};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use regex::Regex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// One benchmarked rule: the lab case name (first path segment), the request
/// target below `/<case>/<variant>`, and the lookalikes with what each one is.
#[derive(Clone, Copy)]
struct Case {
    rule: &'static str,
    case: &'static str,
    target: &'static str,
    vulnerable: &'static str,
    lookalikes: &'static [(&'static str, &'static str)],
    /// The base request's method, extra header lines and body.
    req: Req,
    /// The rule's strength, when not its default.
    strength: Option<Strength>,
    /// A host-wide rule: each endpoint gets a lab listener of its own, which
    /// puts `/<case>/<variant>` before every path it is asked for.
    own_host: bool,
}

#[derive(Clone, Copy)]
struct Req {
    method: &'static str,
    /// Header lines, each ending in CRLF.
    headers: &'static str,
    body: &'static str,
}

const GET: Req = Req {
    method: "GET",
    headers: "",
    body: "",
};

const PLAIN: Case = Case {
    rule: "",
    case: "",
    target: "",
    vulnerable: "",
    lookalikes: &[],
    req: GET,
    strength: None,
    own_host: false,
};

/// A JWT the lab issued (HS256, signed with a secret no word list holds).
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
    eyJzdWIiOiJhbGljZSIsIm5hbWUiOiJBbGljZSIsImlhdCI6MTc2NTAwMDAwMH0.\
    BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY";

const XML_USER: &str = "<?xml version=\"1.0\"?><user><name>bob</name></user>";

/// The time-based cases' lookalikes. Time-based rules run at Low strength
/// (one delay of 5 s, the fewest templates), so a quiet endpoint costs little.
const TIMING_ECHO: &[(&str, &str)] = &[(
    "echo",
    "echoes the value HTML-escaped, at once, delay function and all",
)];

const CASES: &[Case] = &[
    Case {
        rule: "active/xss-reflected",
        case: "xss",
        target: "/page?q=hello",
        vulnerable: "echoes `q` into HTML unescaped",
        lookalikes: &[
            ("escaped", "echoes `q` HTML-escaped"),
            ("plain", "echoes `q` unescaped, as `text/plain`"),
            ("json", "echoes `q` unescaped inside a JSON string"),
            (
                "waf",
                "markup gives a 200 block page of a WAF that quotes `q` unescaped",
            ),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/sql-injection",
        case: "sqli",
        target: "/item?id=1",
        vulnerable: "a quote in `id` gives a MySQL syntax error",
        lookalikes: &[
            (
                "waf",
                "a quote gives a WAF block page naming \"SQL syntax\"",
            ),
            (
                "bare-waf",
                "a quote in any parameter gives a bare 403 that names no WAF",
            ),
            (
                "challenge",
                "a quote gives a browser challenge that quotes a MySQL error",
            ),
            (
                "always-sql",
                "every page quotes a MySQL error (a help page)",
            ),
            ("random", "every page carries a fresh random token"),
            ("echo", "echoes `id` HTML-escaped"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/path-traversal",
        case: "traversal",
        target: "/download?file=report.txt",
        vulnerable: "`file` naming `etc/passwd` returns the password file",
        lookalikes: &[
            (
                "echo",
                "says \"not found: <file>\" with the value unescaped",
            ),
            ("waf", "a `../` gives a 403 block page"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/command-injection",
        case: "cmd",
        target: "/ping?host=example.com",
        vulnerable: "`cat /etc/passwd` right after a shell separator runs",
        lookalikes: &[(
            "echo",
            "says \"unknown host <host>\" with the value unescaped",
        )],
        ..PLAIN
    },
    Case {
        rule: "active/backslash",
        case: "backslash",
        target: "/find?q=widget",
        vulnerable: "a lone backslash or single quote in `q` breaks a single-quoted query (a 500); doubled ones are inert — narrows to a quoted string",
        lookalikes: &[
            ("echo", "echoes `q` unescaped, backslashes and all"),
            ("random", "every page carries a fresh random token"),
            ("catch-all", "always answers the same page"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/backslash",
        case: "bsmarkup",
        target: "/doc?q=widget",
        vulnerable: "a bare `<` in `q` makes the markup malformed (a 400); its entity `&lt;` is fine — narrows to a markup context (the backslash never breaks it)",
        lookalikes: &[
            ("escaped", "reflects `q` HTML-escaped"),
            ("plain", "echoes `q` as text/plain"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/ssti",
        case: "ssti",
        target: "/greet?name=world",
        vulnerable: "`{{a*b}}` and `${a*b}` in `name` are evaluated",
        lookalikes: &[
            ("echo", "echoes `name` unescaped"),
            ("random", "every page carries fresh random numbers"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/expression-language",
        case: "expr",
        target: "/calc?name=world",
        vulnerable: "`${a+b}` in `name` is evaluated",
        lookalikes: &[
            ("echo", "echoes `name` unescaped"),
            ("random", "every page carries a fresh random number"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/code-injection",
        case: "aspcode",
        target: "/render?x=1",
        vulnerable: "`response.write(a*b)` in `x` is evaluated",
        lookalikes: &[("echo", "echoes `x` unescaped")],
        ..PLAIN
    },
    Case {
        rule: "active/crlf-injection",
        case: "crlf",
        target: "/lang?name=en",
        vulnerable: "`name` goes into a response header as it is",
        lookalikes: &[
            ("sanitized", "CR and LF are replaced before the header"),
            ("body", "`name` is echoed in the body, unescaped"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/external-redirect",
        case: "redirect",
        target: "/go?url=/home",
        vulnerable: "`url` becomes the `Location` unchecked",
        lookalikes: &[
            ("relative", "only relative URLs are followed"),
            ("link", "`url` is shown as a link; the redirect is fixed"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/env-file",
        case: "env",
        target: "/app",
        vulnerable: "`/.env` holds settings",
        lookalikes: &[
            ("catch-all", "every path answers the same 200 page"),
            ("catch-all-echo", "every path answers 200 naming the path"),
            ("forbidden", "dot files answer 403"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/directory-browsing",
        case: "dirlist",
        target: "/files/",
        vulnerable: "the directory is listed",
        lookalikes: &[
            (
                "catch-all",
                "every path answers a 200 page with a \"Parent Directory\" link",
            ),
            ("index", "the directory has an ordinary index page"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/cors",
        case: "cors",
        target: "/api",
        vulnerable: "any `Origin` is reflected, with credentials",
        lookalikes: &[
            ("allowlist", "only `https://app.test` is allowed"),
            ("none", "no CORS headers"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/host-header",
        case: "host",
        target: "/account",
        vulnerable: "a forwarding header becomes the host of a reset link",
        lookalikes: &[("fixed", "the link's host is fixed")],
        ..PLAIN
    },
    Case {
        rule: "active/ldap-injection",
        case: "ldap",
        target: "/users?name=bob",
        vulnerable: "LDAP filter characters in `name` give a JNDI error",
        lookalikes: &[
            (
                "always-error",
                "every page quotes a JNDI error (a help page)",
            ),
            ("waf", "filter characters give a 403 block page"),
            ("random", "every page carries a fresh random token"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/xpath-injection",
        case: "xpath",
        target: "/book?title=dune",
        vulnerable: "a quote in `title` gives an XPath error",
        lookalikes: &[
            ("echo", "echoes `title` unescaped"),
            (
                "always-error",
                "every page quotes an XPath error (a help page)",
            ),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/htaccess",
        case: "htaccess",
        target: "/site/",
        vulnerable: "`.htaccess` is served",
        lookalikes: &[
            ("catch-all", "every path answers the same HTML page"),
            (
                "catch-all-text",
                "every path answers a plain-text page with lines starting \"Order\" and \"Allow\"",
            ),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/spring-actuator",
        case: "actuator",
        target: "/svc/",
        vulnerable: "`actuator/health` answers",
        lookalikes: &[
            ("catch-all-json", "every path answers the same JSON"),
            ("echo-json", "every path answers JSON naming the path"),
        ],
        ..PLAIN
    },
    // Time-based injection: the lab waits as long as the payload asks.
    Case {
        rule: "active/sqli-mysql-timing",
        case: "mysql-time",
        target: "/item?id=1",
        vulnerable: "`sleep(N)` in `id` makes MySQL wait N seconds",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/sqli-postgresql-timing",
        case: "pg-time",
        target: "/item?id=1",
        vulnerable: "`pg_sleep(N)` in `id` makes PostgreSQL wait N seconds",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/sqli-oracle-timing",
        case: "oracle-time",
        target: "/item?id=1",
        vulnerable: "`DBMS_SESSION.SLEEP(N)` in `id` makes Oracle wait N seconds",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/sqli-mssql-timing",
        case: "mssql-time",
        target: "/item?id=1",
        vulnerable: "`WAITFOR DELAY 'h:m:s'` in `id` makes SQL Server wait",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/sqli-hypersonic-timing",
        case: "hsql-time",
        target: "/item?id=1",
        vulnerable: "`\"java.lang.Thread.sleep\"(ms)` in `id` makes HSQLDB wait",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/sqli-sqlite-timing",
        case: "sqlite-time",
        target: "/item?id=1",
        vulnerable: "a recursive CTE of N rows in `id` takes N / 2,000,000 seconds",
        lookalikes: &[
            (
                "echo",
                "echoes the value HTML-escaped, at once, delay function and all",
            ),
            ("slow", "every answer takes 5.5 s, whatever the value"),
        ],
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/command-injection-timing",
        case: "cmd-time",
        target: "/ping?host=example.com",
        vulnerable: "`sleep N` right after a shell separator runs",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/nosql-mongodb-timing",
        case: "mongo-time",
        target: "/item?id=1",
        vulnerable: "`sleep(N)` in `id` runs in MongoDB's `$where` and waits N milliseconds",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    Case {
        rule: "active/ssti-blind",
        case: "erb-time",
        target: "/item?id=1",
        vulnerable: "`%x(sleep N)` inside an ERB tag in `id` runs in the shell",
        lookalikes: TIMING_ECHO,
        strength: Some(Strength::Low),
        ..PLAIN
    },
    // Out-of-band: the lab makes the callback a vulnerable server would, to
    // the project's self-hosted OAST listener (HTTP, or a DNS query).
    Case {
        rule: "active/ssrf",
        case: "ssrf",
        target: "/fetch?url=http://example.test/img",
        vulnerable: "fetches the URL in `url` (an HTTP callback)",
        lookalikes: &[
            (
                "echo",
                "says \"could not fetch <url>\" with the value unescaped",
            ),
            ("allowlist", "fetches only `example.test` URLs"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/xxe",
        case: "xxe",
        target: "/api/user",
        vulnerable: "resolves external entities and echoes the element (`file:///etc/passwd` comes back)",
        lookalikes: &[
            (
                "echo",
                "echoes the XML it got, escaped, entities unresolved",
            ),
            ("no-dtd", "refuses any document with a DOCTYPE (400)"),
        ],
        req: Req {
            method: "POST",
            headers: "Content-Type: application/xml\r\n",
            body: XML_USER,
        },
        ..PLAIN
    },
    Case {
        rule: "active/xxe",
        case: "xxe-blind",
        target: "/api/user",
        vulnerable: "resolves external entities, shows nothing (an HTTP callback)",
        lookalikes: &[("no-dtd", "refuses any document with a DOCTYPE (400)")],
        req: Req {
            method: "POST",
            headers: "Content-Type: application/xml\r\n",
            body: XML_USER,
        },
        ..PLAIN
    },
    Case {
        rule: "active/stored-xss",
        case: "stored-xss",
        target: "/guestbook?comment=hello",
        vulnerable: "stores `comment` and lists every comment unescaped",
        lookalikes: &[
            (
                "escaped",
                "stores `comment` and lists every comment HTML-escaped",
            ),
            (
                "reflected",
                "shows only this request's comment, unescaped; stores nothing",
            ),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/oob-xss",
        case: "blind-xss",
        target: "/feedback?msg=hello",
        vulnerable: "stores `msg` for an admin page that renders it unescaped (its browser loads the script)",
        lookalikes: &[("escaped", "the admin page shows `msg` HTML-escaped")],
        ..PLAIN
    },
    // JWT, GraphQL and NoSQL.
    Case {
        rule: "active/jwt",
        case: "jwt",
        target: "/me",
        vulnerable: "reads the bearer token's claims without checking its signature",
        lookalikes: &[
            ("verified", "accepts only the token it issued"),
            ("ignores-token", "answers the same with or without a token"),
        ],
        req: Req {
            method: "GET",
            headers: "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsIm5hbWUiOiJBbGljZSIsImlhdCI6MTc2NTAwMDAwMH0.BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY\r\n",
            body: "",
        },
        ..PLAIN
    },
    Case {
        rule: "active/graphql",
        case: "graphql",
        target: "/graphql",
        vulnerable: "introspection, field suggestions, batching and GET queries all allowed",
        lookalikes: &[
            (
                "hardened",
                "no introspection or suggestions, no batches, at most 5 aliases, JSON POST only",
            ),
            (
                "catch-all-json",
                "every request answers the same JSON with `data`",
            ),
        ],
        req: Req {
            method: "POST",
            headers: "Content-Type: application/json\r\n",
            body: "{\"query\":\"query{products{name}}\"}",
        },
        ..PLAIN
    },
    Case {
        rule: "active/nosql-mongodb",
        case: "nosql",
        target: "/users?user=bob",
        vulnerable: "`user[$ne]=` and friends become MongoDB operators",
        lookalikes: &[
            ("echo", "lists the parameters it got, HTML-escaped"),
            ("strict", "ignores bracketed names (`user` is then missing)"),
            ("random", "every page carries a fresh random token"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/log4shell",
        case: "log4shell",
        target: "/search?q=shoes",
        vulnerable: "logs `q` with a vulnerable Log4j (the JNDI host is looked up in DNS)",
        lookalikes: &[
            ("echo", "echoes `q` HTML-escaped and looks nothing up"),
            ("waf", "a `${jndi:` gives a 403 block page"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/text4shell",
        case: "text4shell",
        target: "/greet?name=world",
        vulnerable: "interpolates `name` with a vulnerable Commons Text (`${url:..}` fetched, `${dns:..}` looked up)",
        lookalikes: &[("echo", "echoes `name` HTML-escaped")],
        ..PLAIN
    },
    Case {
        rule: "active/httpoxy",
        case: "httpoxy",
        target: "/cgi-bin/status",
        vulnerable: "takes the `Proxy` header as its outbound proxy (the proxy host is looked up)",
        lookalikes: &[("stripped", "drops the `Proxy` header")],
        ..PLAIN
    },
    // Files that should not be served.
    Case {
        rule: "active/backup-files",
        case: "backup",
        target: "/app/page.php",
        vulnerable: "`page.php.bak` is served",
        lookalikes: &[
            ("catch-all", "every path answers the same 200 page"),
            ("catch-all-echo", "every path answers 200 naming the path"),
            ("redirect", "every other path redirects to the login page"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/source-code-disclosure-git",
        case: "git",
        target: "/app/page.php",
        vulnerable: "`.git/index` and the page's loose object are served",
        lookalikes: &[
            ("catch-all", "every path answers the same 200 page"),
            ("index-only", "`.git/index` is served, its objects are not"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/source-code-disclosure-svn",
        case: "svn",
        target: "/app/page.php",
        vulnerable: "`.svn/text-base/page.php.svn-base` is served",
        lookalikes: &[
            ("catch-all", "every path answers the same 200 page"),
            ("forbidden", "`.svn` answers 403"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/source-code-disclosure-cve-2012-1823",
        case: "php-cgi",
        target: "/index.php",
        vulnerable: "`?-s` gives the page's highlighted PHP source",
        lookalikes: &[
            ("ignores-query", "`?-s` gives the ordinary page"),
            ("docs", "every page shows highlighted PHP examples"),
        ],
        ..PLAIN
    },
    Case {
        rule: "active/cloud-metadata",
        case: "cloud",
        target: "/",
        vulnerable: "`Host: 169.254.169.254` is proxied to the AWS metadata service",
        lookalikes: &[
            (
                "catch-all",
                "every host and path answers the same home page",
            ),
            ("echo-host", "says \"no site for <host><path>\""),
        ],
        own_host: true,
        ..PLAIN
    },
];

/// Rules whose checks wait seconds per confirmation. Those with a case above
/// run at Low strength; the others are not in the benchmark yet.
const TIME_BASED: &[&str] = &[
    "active/command-injection-timing",
    "active/nosql-mongodb-timing",
    "active/sqli-hypersonic-timing",
    "active/sqli-mssql-timing",
    "active/sqli-mysql-timing",
    "active/sqli-oracle-timing",
    "active/sqli-postgresql-timing",
    "active/sqli-sqlite-timing",
    "active/ssti-blind",
];

/// The rules that need an OAST provider (their lookalikes wait for the
/// end-of-scan sweep).
const NEEDS_OAST: &[&str] = &[
    "active/ssrf",
    "active/xxe",
    "active/oob-xss",
    "active/log4shell",
    "active/text4shell",
    "active/httpoxy",
];

// ---------------------------------------------------------------------------
// The lab.

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(target: &str, name: &str) -> String {
    let q = target.split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| decode(v))
        .unwrap_or_default()
}

fn req_header(head: &[String], name: &str) -> Option<String> {
    head.iter().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A fresh pseudo-random number per call (splitmix64 over a counter).
fn random() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0x5eed);
    let mut z = N
        .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Evaluates `a*b` inside `{{ }}` or `${ }`, as a template engine would.
fn evaluate(s: &str) -> String {
    let mut out = s.to_string();
    for (open, close) in [("{{", "}}"), ("${", "}")] {
        while let Some(start) = out.find(open) {
            let Some(len) = out[start + open.len()..].find(close) else {
                break;
            };
            let inner = &out[start + open.len()..start + open.len() + len];
            let value = inner
                .split_once('*')
                .and_then(|(a, b)| {
                    Some(a.trim().parse::<u64>().ok()? * b.trim().parse::<u64>().ok()?)
                })
                .map(|v| v.to_string())
                .unwrap_or_default();
            out.replace_range(start..start + open.len() + len + close.len(), &value);
        }
    }
    out
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    content_type: &'static str,
    body: Vec<u8>,
    /// How long the server takes before it answers.
    delay: Duration,
    /// The out-of-band requests it makes before it answers.
    oob: Vec<Oob>,
}

/// An out-of-band request a vulnerable server makes.
enum Oob {
    /// Looks the name up (asks the OAST zone's DNS server).
    Dns(String),
    /// Fetches `http://<host>/<path>` (from the OAST HTTP listener).
    Http { host: String, path: String },
}

fn answer(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Answer {
    Answer {
        status,
        headers: vec![],
        content_type,
        body: body.into(),
        delay: Duration::ZERO,
        oob: vec![],
    }
}

fn html(body: impl AsRef<str>) -> Answer {
    answer(
        200,
        "text/html",
        format!("<html><body>{}</body></html>", body.as_ref()),
    )
}

fn not_found() -> Answer {
    answer(404, "text/plain", "not found\n")
}

const PASSWD: &str =
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

/// What the lab answers for `/<case>/<variant><rest>`.
fn app(target: &str, head: &[String], body: &[u8]) -> Answer {
    let path = target.split('?').next().unwrap_or("/");
    let mut parts = path.splitn(4, '/').skip(1);
    let case = parts.next().unwrap_or("");
    let variant = parts.next().unwrap_or("");
    let rest = format!("/{}", parts.next().unwrap_or(""));
    if let Some(a) = more(case, variant, &rest, target, head, body) {
        return a;
    }
    match case {
        "xss" if rest == "/page" => {
            let q = param(target, "q");
            match variant {
                "vuln" => html(format!("<p>You searched for {q}</p>")),
                "escaped" => html(format!("<p>You searched for {}</p>", escape(&q))),
                "plain" => answer(200, "text/plain", format!("You searched for {q}\n")),
                "json" => answer(
                    200,
                    "application/json",
                    format!(
                        "{{\"query\":\"{}\"}}",
                        q.replace('\\', "\\\\").replace('"', "\\\"")
                    ),
                ),
                "waf" if q.contains('<') => html(format!(
                    "<html><body>The requested URL was rejected. Please consult with your \
                     administrator.<br>Your support ID is: 1842<br>{q}</body></html>"
                )),
                "waf" => html("<p>You searched for something</p>"),
                _ => not_found(),
            }
        }
        "sqli" if rest == "/item" => {
            let id = param(target, "id");
            let quote = id.contains('\'') || id.contains('"');
            match variant {
                "vuln" if quote => answer(
                    500,
                    "text/html",
                    "<html><body>You have an error in your SQL syntax; check the manual that corresponds \
                     to your MySQL server version for the right syntax to use near ''' at line 1</body></html>",
                ),
                "waf" if quote => answer(
                    403,
                    "text/html",
                    "<html><body>Request blocked: SQL syntax is not permitted in parameters.</body></html>",
                ),
                "always-sql" => html(
                    "<h1>Help</h1><p>If you see \"You have an error in your SQL syntax\", contact support.</p>",
                ),
                "random" => html(format!("<p>Item 1</p><p>request {:016x}</p>", random())),
                "echo" => html(format!("<p>Item {}</p>", escape(&id))),
                "bare-waf" if target.contains("%27") || target.contains("%22") => {
                    answer(403, "text/html", "<h1>403 Forbidden</h1>")
                }
                "challenge" if quote => {
                    let mut a = answer(
                        403,
                        "text/html",
                        "<title>Just a moment...</title>You have an error in your SQL syntax; check \
                         the manual that corresponds to your MySQL server version",
                    );
                    a.headers = vec![("cf-mitigated".into(), "challenge".into())];
                    a
                }
                "vuln" | "waf" | "bare-waf" | "challenge" => html("<p>Item 1</p>"),
                _ => not_found(),
            }
        }
        "traversal" if rest == "/download" => {
            let file = param(target, "file");
            match variant {
                "vuln" if file.contains("etc/passwd") => answer(200, "text/plain", PASSWD),
                "vuln" => answer(200, "text/plain", "quarterly report\n"),
                "echo" => answer(404, "text/html", format!("<p>not found: {file}</p>")),
                "waf" if file.contains("..") => answer(403, "text/html", "<p>blocked</p>"),
                "waf" => answer(200, "text/plain", "quarterly report\n"),
                _ => not_found(),
            }
        }
        "cmd" if rest == "/ping" => {
            let host = param(target, "host");
            // A shell runs the command only right after a separator (a `#`
            // in between makes it a comment).
            let runs = [";", "|", "&", "`", "$(", "\n"]
                .iter()
                .any(|s| host.contains(&format!("{s}cat /etc/passwd")));
            match variant {
                "vuln" if runs => answer(200, "text/plain", format!("PING example.com\n{PASSWD}")),
                "vuln" => answer(200, "text/plain", "PING example.com: 64 bytes\n"),
                "echo" => html(format!("<p>unknown host {host}</p>")),
                _ => not_found(),
            }
        }
        "backslash" if rest == "/find" => {
            let q = param(target, "q");
            // A single-quoted-string parser: an odd number of trailing
            // backslashes or single quotes leaves the string unterminated and
            // breaks the query; doubled (escaped) ones are inert. Both the
            // backslash family and the single-quote family fire, narrowing the
            // class to a quoted string.
            let bs = q.bytes().rev().take_while(|&b| b == b'\\').count();
            let sq = q.bytes().rev().take_while(|&b| b == b'\'').count();
            let breaks = bs % 2 == 1 || sq % 2 == 1;
            match variant {
                "vuln" if breaks => answer(
                    500,
                    "text/html",
                    "<html><body>SQL error: unterminated quoted string</body></html>",
                ),
                "vuln" => html("<p>Results: apple, pear, plum</p>"),
                "echo" => html(format!("<p>You searched for {q}. 12 results.</p>")),
                "random" => html(format!(
                    "<p>Results: apple, pear, plum</p><p>sid {}</p>",
                    random()
                )),
                "catch-all" => html("<p>Welcome to the shop</p>"),
                _ => not_found(),
            }
        }
        "bsmarkup" if rest == "/doc" => {
            let q = param(target, "q");
            // A markup parser: a bare angle bracket makes the document
            // malformed; the entity form is inert. A backslash or quote is just
            // a literal here, so only the markup family fires.
            match variant {
                "vuln" if q.contains('<') => answer(
                    400,
                    "text/html",
                    "<html><body>Bad Request: malformed markup</body></html>",
                ),
                "vuln" => html("<p>Document stored.</p>"),
                "escaped" => html(format!("<p>Document: {}</p>", escape(&q))),
                "plain" => answer(200, "text/plain", format!("Document: {q}\n")),
                _ => not_found(),
            }
        }
        "ssti" if rest == "/greet" => {
            let name = param(target, "name");
            match variant {
                "vuln" => html(format!("<p>Hello {}</p>", evaluate(&name))),
                "echo" => html(format!("<p>Hello {name}</p>")),
                "random" => html(format!(
                    "<p>Hello {}</p><p>{} {}</p>",
                    escape(&name),
                    random() % 100_000_000,
                    random() % 100_000_000
                )),
                _ => not_found(),
            }
        }
        "crlf" if rest == "/lang" => {
            let name = param(target, "name");
            let mut a = html("ok");
            match variant {
                "vuln" => a.headers.push(("X-Lang".into(), name)),
                "sanitized" => a
                    .headers
                    .push(("X-Lang".into(), name.replace(['\r', '\n'], " "))),
                "body" => a = html(format!("<p>language {name}</p>")),
                _ => return not_found(),
            }
            a
        }
        "redirect" if rest == "/go" => {
            let url = param(target, "url");
            let location = match variant {
                "vuln" => url.clone(),
                "relative" if url.starts_with('/') && !url.starts_with("//") => url.clone(),
                "relative" | "link" => "/home".into(),
                _ => return not_found(),
            };
            let mut a = answer(
                302,
                "text/html",
                format!(
                    "<html><body><a href=\"{}\">continue</a></body></html>",
                    escape(&url)
                ),
            );
            a.headers.push(("Location".into(), location));
            a
        }
        "env" => match (variant, rest.as_str()) {
            ("vuln", "/.env") => answer(
                200,
                "text/plain",
                "# settings\nDB_PASSWORD=hunter2\nAPI_KEY=abc123\n",
            ),
            ("vuln" | "forbidden", "/app") => html("<h1>App</h1>"),
            ("forbidden", r) if r.contains("/.") => answer(403, "text/html", "<p>Forbidden</p>"),
            ("catch-all", _) => html("<h1>App</h1><p>Welcome</p>"),
            ("catch-all-echo", r) => {
                html(format!("<h1>App</h1><p>No page at {r}; try the menu.</p>"))
            }
            _ => not_found(),
        },
        "dirlist" => match (variant, rest.as_str()) {
            ("vuln", "/files/") => html(
                "<title>Index of /files</title><h1>Index of /files</h1>\
                 <pre><a href=\"../\">Parent Directory</a>\n<a href=\"a.txt\">a.txt</a></pre>",
            ),
            ("catch-all", r) => html(format!(
                "<nav><a href=\"../\">Parent Directory</a></nav><h1>Directory of people</h1><p>{}</p>",
                escape(r)
            )),
            ("index", "/files/") => html("<h1>Files</h1><p>Ask an administrator for access.</p>"),
            _ => not_found(),
        },
        "cors" if rest == "/api" => {
            let origin = req_header(head, "origin");
            let mut a = answer(200, "application/json", "{\"user\":\"alice\"}");
            match variant {
                "vuln" => {
                    if let Some(o) = origin {
                        a.headers.push(("Access-Control-Allow-Origin".into(), o));
                        a.headers
                            .push(("Access-Control-Allow-Credentials".into(), "true".into()));
                    }
                }
                "allowlist" => {
                    if origin.as_deref() == Some("https://app.test") {
                        a.headers.push((
                            "Access-Control-Allow-Origin".into(),
                            "https://app.test".into(),
                        ));
                        a.headers
                            .push(("Access-Control-Allow-Credentials".into(), "true".into()));
                    }
                }
                "none" => {}
                _ => return not_found(),
            }
            a
        }
        "host" if rest == "/account" => {
            let host = match variant {
                "vuln" => [
                    "x-forwarded-host",
                    "x-host",
                    "x-forwarded-server",
                    "x-original-host",
                ]
                .iter()
                .find_map(|h| req_header(head, h))
                .or_else(|| req_header(head, "host"))
                .unwrap_or_else(|| "app.test".into()),
                "fixed" => "app.test".into(),
                _ => return not_found(),
            };
            html(format!(
                "<a href=\"http://{host}/reset?t=1\">reset your password</a>"
            ))
        }
        "ldap" if rest == "/users" => {
            let name = param(target, "name");
            let special = name.chars().any(|c| "()*\\|&".contains(c));
            match variant {
                "vuln" if special => answer(
                    500,
                    "text/html",
                    "<pre>javax.naming.directory.InvalidSearchFilterException: Bad search filter</pre>",
                ),
                "waf" if special => {
                    answer(403, "text/html", "<p>blocked: characters not allowed</p>")
                }
                "always-error" => html(
                    "<h1>Help</h1><p>An error like javax.naming.directory.InvalidSearchFilterException \
                     means the directory is down.</p>",
                ),
                "random" => html(format!("<p>User bob</p><p>request {:016x}</p>", random())),
                "vuln" | "waf" => html("<p>User bob</p>"),
                _ => not_found(),
            }
        }
        "xpath" if rest == "/book" => {
            let title = param(target, "title");
            let broken = title.contains('\'') || title.contains("<!--") || title.contains("]]>");
            match variant {
                "vuln" if broken => answer(
                    500,
                    "text/html",
                    "<pre>System.Xml.XPath.XPathException: Expected token ']' in //book[title='...']</pre>",
                ),
                "vuln" => html("<p>Dune</p>"),
                "echo" => html(format!("<p>No book called {title}</p>")),
                "always-error" => html(
                    "<h1>Help</h1><p>XPathException errors mean the catalogue is being rebuilt.</p>",
                ),
                _ => not_found(),
            }
        }
        "htaccess" => match (variant, rest.as_str()) {
            ("vuln", "/site/.htaccess") => answer(
                200,
                "text/plain",
                "Options -Indexes\nRewriteEngine On\nRewriteRule ^old$ /new [R=301]\n",
            ),
            ("vuln", "/site/") => html("<h1>Site</h1>"),
            ("catch-all", _) => html("<h1>Site</h1><p>Welcome</p>"),
            ("catch-all-text", _) => answer(
                200,
                "text/plain",
                "Shop notice\nOrder before noon for same-day shipping.\nAllow 3 days for delivery.\n",
            ),
            _ => not_found(),
        },
        "actuator" => match (variant, rest.as_str()) {
            ("vuln", "/svc/actuator/health") => {
                answer(200, "application/json", "{\"status\":\"UP\"}")
            }
            ("vuln", "/svc/") => html("<h1>Service</h1>"),
            ("catch-all-json", _) => answer(200, "application/json", "{\"ok\":true}"),
            ("echo-json", r) => answer(
                200,
                "application/json",
                format!("{{\"path\":\"{}\",\"ok\":true}}", r.replace('"', "")),
            ),
            _ => not_found(),
        },
        _ => not_found(),
    }
}

// ---------------------------------------------------------------------------
// The lab, continued: time-based, out-of-band, token, GraphQL, NoSQL and file
// disclosure cases.

/// The project's OAST listeners, for the lab's callbacks: the DNS server's
/// address and the HTTP listener's port.
static OAST: OnceLock<(SocketAddr, u16)> = OnceLock::new();

/// Comments the guestbook cases stored, per `case/variant`.
static STORED: Mutex<BTreeMap<String, Vec<String>>> = Mutex::new(BTreeMap::new());

const PHP_SOURCE: &str =
    "<?php\n$db = new PDO('mysql:host=db', 'shop', 'hunter2');\necho 'Shop';\n";

/// What PHP's `highlight_file` gives for the page.
const HIGHLIGHTED: &str = "<code><span style=\"color: #000000\">&lt;?php&nbsp;$db&nbsp;=&nbsp;new&nbsp;\
    PDO('mysql:host=db',&nbsp;'shop',&nbsp;'hunter2');&nbsp;?&gt;</span></code>";

/// The page's blob id in the lab's `.git` (not checked against the content).
const GIT_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

/// The query's pairs, names and values decoded.
fn query_pairs(target: &str) -> Vec<(String, String)> {
    let q = target.split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// The OAST names (`<id>.oast.test`, no port) in `text`, each once.
fn oast_names(text: &str) -> Vec<Oob> {
    let mut names: Vec<String> = re(r"(?i)[a-z0-9-]+\.oast\.test")
        .find_iter(text)
        .map(|m| m.as_str().to_ascii_lowercase())
        .collect();
    names.dedup();
    names.into_iter().map(Oob::Dns).collect()
}

/// The OAST URLs (`//<id>.oast.test[:port][/path]`) in `text`, as fetches.
fn oast_fetches(text: &str) -> Vec<Oob> {
    re(r#"(?i)//([a-z0-9-]+\.oast\.test(?::\d+)?)(/[^\s"'<>}|]*)?"#)
        .captures_iter(text)
        .map(|c| Oob::Http {
            host: c[1].to_string(),
            path: c.get(2).map_or("/", |m| m.as_str()).to_string(),
        })
        .collect()
}

/// A DNS A query for `name`.
fn a_query(name: &str) -> Vec<u8> {
    let mut p = vec![0x51, 0x0a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    p
}

/// Makes one out-of-band request, as a vulnerable server would, and waits
/// (briefly) for its answer.
async fn callback(o: &Oob) {
    let Some((dns, http)) = OAST.get().copied() else {
        return;
    };
    match o {
        Oob::Dns(name) => {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let _ = s.send_to(&a_query(name), dns).await;
            let mut reply = [0u8; 512];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut reply)).await;
        }
        Oob::Http { host, path } => {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http)).await {
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(req.as_bytes()).await;
                let mut sink = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut sink)).await;
            }
        }
    }
}

/// How long a database (or shell) asked by `value` would wait, if it ran it.
fn requested_delay(case: &str, value: &str) -> Duration {
    let one = |pattern: &str, scale: f64| {
        re(pattern)
            .captures(value)
            .and_then(|c| c[1].parse::<f64>().ok())
            .map_or(0.0, |n| n * scale)
    };
    let secs = match case {
        "mysql-time" => one(r"(?i)(?:^|[^_a-z])sleep\((\d+)\)", 1.0),
        "pg-time" => one(r"(?i)pg_sleep\((\d+)\)", 1.0),
        "oracle-time" => one(r"(?i)DBMS_SESSION\.SLEEP\((\d+)\)", 1.0),
        "hsql-time" => one(r#"(?i)Thread\.sleep"\((\d+)\)"#, 0.001),
        "sqlite-time" => one(r"(?i)\blimit (\d+)\)", 1.0 / 2_000_000.0),
        "mongo-time" => one(r"(?:^|[;|])\s*sleep\((\d+)\)", 0.001),
        "erb-time" => one(r"<%=\s*%x\(sleep (\d+)\)\s*%>", 1.0),
        "cmd-time" => one(r"(?:^|[;&|`\n])sleep (\d+)", 1.0),
        "mssql-time" => re(r"(?i)WAITFOR DELAY '(\d+):(\d+):(\d+)'")
            .captures(value)
            .map_or(0.0, |c| {
                let n = |i: usize| c[i].parse::<f64>().unwrap_or(0.0);
                n(1) * 3600.0 + n(2) * 60.0 + n(3)
            }),
        _ => 0.0,
    };
    Duration::from_secs_f64(secs.min(12.0))
}

fn xml(status: u16, body: impl Into<Vec<u8>>) -> Answer {
    answer(status, "application/xml", body)
}

fn json(status: u16, v: &Value) -> Answer {
    answer(status, "application/json", v.to_string())
}

fn shop() -> Answer {
    html("<h1>Shop</h1><p>Lamps and chairs.</p>")
}

/// A version 2 Git index with one file.
fn git_index(name: &str, sha: &str) -> Vec<u8> {
    let mut out = b"DIRC".to_vec();
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    let start = out.len();
    out.extend_from_slice(&[0u8; 40]);
    out.extend((0..20).map(|i| u8::from_str_radix(&sha[i * 2..i * 2 + 2], 16).unwrap()));
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    let len = out.len() - start;
    out.resize(start + (len + 8) / 8 * 8, 0);
    out
}

/// One GraphQL operation's answer. A hardened server has introspection and
/// suggestions off and allows at most five aliases.
fn graphql_answer(query: &str, hardened: bool) -> Value {
    let error = |m: &str| json!({ "errors": [{ "message": m }] });
    if query.contains("__schema") {
        return if hardened {
            error("GraphQL introspection is not allowed")
        } else {
            json!({ "data": { "__schema": { "queryType": { "name": "Query" } } } })
        };
    }
    let aliases: Vec<String> = re(r"(\w+)\s*:\s*__typename")
        .captures_iter(query)
        .map(|c| c[1].to_string())
        .collect();
    if !aliases.is_empty() {
        if hardened && aliases.len() > 5 {
            return error("Too many aliases");
        }
        let data: serde_json::Map<String, Value> = aliases
            .into_iter()
            .map(|a| (a, Value::from("Query")))
            .collect();
        return json!({ "data": data });
    }
    if query.contains("__typename") {
        return json!({ "data": { "__typename": "Query" } });
    }
    let field = re(r"\{\s*(\w+)")
        .captures(query)
        .map_or(String::new(), |c| c[1].to_string());
    if field == "products" {
        return json!({ "data": { "products": [{ "name": "Lamp" }] } });
    }
    let mut msg = format!("Cannot query field \"{field}\" on type \"Query\".");
    if !hardened {
        msg.push_str(" Did you mean \"products\"?");
    }
    error(&msg)
}

fn graphql(variant: &str, target: &str, head: &[String], body: &[u8]) -> Answer {
    let method = head
        .first()
        .and_then(|l| l.split(' ').next())
        .unwrap_or("GET");
    let ct = req_header(head, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    match variant {
        "catch-all-json" => json(200, &json!({ "data": { "ok": true } })),
        "hardened" => {
            if method != "POST" || !ct.starts_with("application/json") {
                return json(
                    415,
                    &json!({ "errors": [{ "message": "POST application/json only" }] }),
                );
            }
            match serde_json::from_slice::<Value>(body) {
                Ok(Value::Object(o)) => {
                    let q = o.get("query").and_then(Value::as_str).unwrap_or("");
                    json(200, &graphql_answer(q, true))
                }
                _ => json(
                    400,
                    &json!({ "errors": [{ "message": "Batched queries are not allowed" }] }),
                ),
            }
        }
        "vuln" => {
            if method == "GET" {
                return json(200, &graphql_answer(&param(target, "query"), false));
            }
            let text = String::from_utf8_lossy(body);
            if ct.starts_with("application/x-www-form-urlencoded") {
                return json(
                    200,
                    &graphql_answer(&param(&format!("?{text}"), "query"), false),
                );
            }
            match serde_json::from_slice::<Value>(body) {
                Ok(Value::Array(a)) => {
                    let answers: Vec<Value> = a
                        .iter()
                        .map(|o| {
                            graphql_answer(
                                o.get("query").and_then(Value::as_str).unwrap_or(""),
                                false,
                            )
                        })
                        .collect();
                    json(200, &Value::Array(answers))
                }
                Ok(o) => json(
                    200,
                    &graphql_answer(o.get("query").and_then(Value::as_str).unwrap_or(""), false),
                ),
                Err(_) => json(400, &json!({ "errors": [{ "message": "Bad request" }] })),
            }
        }
        _ => not_found(),
    }
}

fn users_page(users: Option<Vec<&str>>) -> Answer {
    match users {
        None => answer(
            400,
            "text/html",
            "<html><body><p>user is required</p></body></html>",
        ),
        Some(u) if u.is_empty() => html("<p>No such user</p>"),
        Some(u) => html(
            u.iter()
                .map(|n| format!("<li>{n}</li>"))
                .collect::<String>(),
        ),
    }
}

/// The cases of the second half of the benchmark; `None` for the others.
fn more(
    case: &str,
    variant: &str,
    rest: &str,
    target: &str,
    head: &[String],
    body: &[u8],
) -> Option<Answer> {
    const USERS: [&str; 3] = ["alice", "bob", "carol"];
    let lookup =
        |v: &str| -> Vec<&'static str> { USERS.iter().copied().filter(|u| *u == v).collect() };
    let a = match case {
        c if c.ends_with("-time") && (rest == "/item" || rest == "/ping") => {
            let v = param(target, if c == "cmd-time" { "host" } else { "id" });
            match variant {
                "vuln" => {
                    let mut a = html("<p>Item 1</p>");
                    a.delay = requested_delay(c, &v);
                    a
                }
                "echo" => html(format!("<p>No item {}</p>", escape(&v))),
                "slow" if c == "sqlite-time" => {
                    let mut a = html("<p>Item 1</p>");
                    a.delay = Duration::from_millis(5500);
                    a
                }
                _ => not_found(),
            }
        }
        "ssrf" if rest == "/fetch" => {
            let url = param(target, "url");
            match variant {
                "vuln" => {
                    let mut a = html("<p>Image fetched.</p>");
                    a.oob = oast_fetches(&url);
                    a
                }
                "echo" => html(format!("<p>could not fetch {url}</p>")),
                "allowlist" if url.starts_with("http://example.test/") => {
                    html("<p>Image fetched.</p>")
                }
                "allowlist" => html("<p>Only example.test images are allowed.</p>"),
                _ => not_found(),
            }
        }
        "xxe" | "xxe-blind" if rest == "/api/user" => {
            let doc = String::from_utf8_lossy(body).into_owned();
            let entity = re(r#"<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>"#)
                .captures(&doc)
                .map(|c| (c[1].to_string(), c[2].to_string()));
            match (case, variant) {
                (_, "no-dtd") if doc.contains("<!DOCTYPE") => {
                    xml(400, "<error>DOCTYPE is not allowed</error>")
                }
                (_, "no-dtd") => xml(200, "<user><name>bob</name></user>"),
                ("xxe", "echo") => answer(200, "text/html", format!("<pre>{}</pre>", escape(&doc))),
                (_, "vuln") => {
                    let mut a = xml(200, "<ok/>");
                    let mut text = doc.clone();
                    if let Some((name, uri)) = entity {
                        let value = if uri == "file:///etc/passwd" {
                            PASSWD.to_string()
                        } else {
                            a.oob = oast_fetches(&uri);
                            String::new()
                        };
                        text = text.replace(&format!("&{name};"), &value);
                    }
                    if case == "xxe" {
                        let body = text.find("]>").map_or(&text[..], |i| &text[i + 2..]);
                        a.body = body.trim().as_bytes().to_vec();
                    }
                    a
                }
                _ => not_found(),
            }
        }
        "stored-xss" if rest == "/guestbook" => {
            let c = param(target, "comment");
            match variant {
                "vuln" | "escaped" => {
                    let mut st = STORED.lock().unwrap();
                    let list = st.entry(format!("{case}/{variant}")).or_default();
                    if !c.is_empty() && !list.contains(&c) {
                        list.push(c);
                    }
                    let items: String = list
                        .iter()
                        .map(|x| {
                            let x = if variant == "vuln" {
                                x.clone()
                            } else {
                                escape(x)
                            };
                            format!("<li>{x}</li>")
                        })
                        .collect();
                    html(format!("<h1>Guestbook</h1><ul>{items}</ul>"))
                }
                "reflected" => html(format!("<h1>Guestbook</h1><p>Thanks for: {c}</p>")),
                _ => not_found(),
            }
        }
        "blind-xss" if rest == "/feedback" => {
            let m = param(target, "msg");
            let mut a = html(format!(
                "<p>Thanks, we read every message: {}</p>",
                escape(&m)
            ));
            match variant {
                // The admin's browser renders the message and loads what it names.
                "vuln" => {
                    a.oob = re(r#"(?i)<(?:script|img)[^>]*\ssrc=["']?(//[^"'\s>]+)"#)
                        .captures_iter(&m)
                        .flat_map(|c| oast_fetches(&c[1]))
                        .collect();
                }
                "escaped" => {}
                _ => return Some(not_found()),
            }
            a
        }
        "jwt" if rest == "/me" => {
            let auth = req_header(head, "authorization").unwrap_or_default();
            let token = auth.strip_prefix("Bearer").unwrap_or("").trim();
            let issued = JWT.rsplit_once('.').unwrap().0;
            let ok = match variant {
                "vuln" => token
                    .rsplit_once('.')
                    .is_some_and(|(signed, _)| signed == issued),
                "verified" => token == JWT,
                "ignores-token" => true,
                _ => return Some(not_found()),
            };
            if ok {
                html("<h1>Hello Alice</h1><p>You have 3 orders.</p>")
            } else if token.is_empty() {
                answer(
                    401,
                    "text/html",
                    "<html><body><p>Please log in.</p></body></html>",
                )
            } else {
                answer(
                    401,
                    "text/html",
                    "<html><body><p>Invalid token.</p></body></html>",
                )
            }
        }
        "graphql" if rest == "/graphql" => graphql(variant, target, head, body),
        "nosql" if rest == "/users" => {
            let pairs = query_pairs(target);
            match variant {
                "vuln" => {
                    let mut users = None;
                    for (k, v) in &pairs {
                        match k.as_str() {
                            "user" | "user[$eq]" | "user[$in][]" => users = Some(lookup(v)),
                            "user[$ne]" | "user[$regex]" | "user[$gt]" => {
                                users = Some(USERS.to_vec());
                            }
                            _ => {}
                        }
                    }
                    users_page(users)
                }
                "strict" => users_page(
                    pairs
                        .iter()
                        .find(|(k, _)| k == "user")
                        .map(|(_, v)| lookup(v)),
                ),
                "echo" => html(format!(
                    "<p>Parameters: {}</p>",
                    escape(target.split_once('?').map_or("", |(_, q)| q))
                )),
                "random" => html(format!("<li>bob</li><p>request {:016x}</p>", random())),
                _ => not_found(),
            }
        }
        "log4shell" if rest == "/search" => {
            let q = param(target, "q");
            let mut a = html(format!("<p>Results for {}</p>", escape(&q)));
            match variant {
                "vuln" => {
                    let looked_up = re(r"\$\{lower:(.)\}").replace_all(&q, "$1");
                    if looked_up.to_ascii_lowercase().contains("${jndi:") {
                        a.oob = oast_names(&looked_up);
                    }
                }
                "echo" => {}
                "waf" if q.to_ascii_lowercase().contains("${jndi:") => {
                    a = answer(
                        403,
                        "text/html",
                        "<html><body><p>Request blocked: JNDI lookups are not allowed.</p></body></html>",
                    );
                }
                "waf" => {}
                _ => return Some(not_found()),
            }
            a
        }
        "text4shell" if rest == "/greet" => {
            let n = param(target, "name");
            let mut a = html(format!("<p>Hello {}</p>", escape(&n)));
            match variant {
                "vuln" => {
                    if n.contains("${url:") {
                        a.oob.extend(oast_fetches(&n));
                    }
                    if n.contains("${dns:") {
                        a.oob.extend(oast_names(&n));
                    }
                }
                "echo" => {}
                _ => return Some(not_found()),
            }
            a
        }
        "httpoxy" if rest == "/cgi-bin/status" => {
            let mut a = html("<p>status: ok</p>");
            match variant {
                // Its outbound status check goes through the proxy it was given.
                "vuln" => a.oob = oast_names(&req_header(head, "proxy").unwrap_or_default()),
                "stripped" => {}
                _ => return Some(not_found()),
            }
            a
        }
        "backup" => match (variant, rest) {
            ("vuln" | "catch-all" | "catch-all-echo" | "redirect", "/app/page.php") => shop(),
            ("vuln", "/app/page.php.bak") => answer(200, "text/plain", PHP_SOURCE),
            ("catch-all", _) => shop(),
            ("catch-all-echo", r) => html(format!("<h1>Shop</h1><p>No page at {}</p>", escape(r))),
            ("redirect", _) => {
                let mut a = answer(302, "text/html", "<html><body>login</body></html>");
                a.headers.push(("Location".into(), "/login".into()));
                a
            }
            _ => not_found(),
        },
        "git" => {
            let object = format!("/.git/objects/{}/{}", &GIT_SHA[..2], &GIT_SHA[2..]);
            match (variant, rest) {
                ("vuln" | "catch-all" | "index-only", "/app/page.php") => shop(),
                ("vuln" | "index-only", "/.git/index") => answer(
                    200,
                    "application/octet-stream",
                    git_index("app/page.php", GIT_SHA),
                ),
                ("vuln", r) if r == object => {
                    let blob = [
                        format!("blob {}\0", PHP_SOURCE.len()).as_bytes(),
                        PHP_SOURCE.as_bytes(),
                    ]
                    .concat();
                    answer(
                        200,
                        "application/octet-stream",
                        oxytalon_http::stored::zlib(&blob),
                    )
                }
                ("catch-all", _) => shop(),
                _ => not_found(),
            }
        }
        "svn" => match (variant, rest) {
            ("vuln" | "catch-all" | "forbidden", "/app/page.php") => shop(),
            ("vuln", "/app/.svn/text-base/page.php.svn-base") => {
                answer(200, "text/plain", PHP_SOURCE)
            }
            ("forbidden", r) if r.contains("/.svn") => {
                answer(403, "text/html", "<html><body>Forbidden</body></html>")
            }
            ("catch-all", _) => shop(),
            _ => not_found(),
        },
        "php-cgi" if rest == "/index.php" => {
            let query = target.split_once('?').map(|(_, q)| q);
            match variant {
                "vuln" if query == Some("-s") => html(HIGHLIGHTED),
                "vuln" | "ignores-query" => shop(),
                "docs" => html(format!(
                    "<h1>PHP tutorial</h1><p>Connect like this:</p>{HIGHLIGHTED}"
                )),
                _ => not_found(),
            }
        }
        "cloud" => {
            let host = req_header(head, "host").unwrap_or_default();
            match variant {
                "vuln" if host == "169.254.169.254" && rest == "/latest/meta-data/" => {
                    answer(200, "text/plain", "ami-id\ninstance-id\nlocal-hostname\n")
                }
                "vuln" | "catch-all" => shop(),
                "echo-host" if rest == "/" => shop(),
                "echo-host" => html(format!(
                    "<p>no site for {}{}</p>",
                    escape(&host),
                    escape(rest)
                )),
                _ => not_found(),
            }
        }
        "expr" if rest == "/calc" => {
            let name = param(target, "name");
            match variant {
                // `${a+b}` is evaluated by the expression-language engine.
                "vuln" => {
                    let mut out = name.clone();
                    while let Some(s) = out.find("${") {
                        let Some(len) = out[s + 2..].find('}') else {
                            break;
                        };
                        let inner = out[s + 2..s + 2 + len].to_string();
                        let v = inner
                            .split_once('+')
                            .and_then(|(a, b)| {
                                Some(a.trim().parse::<u64>().ok()? + b.trim().parse::<u64>().ok()?)
                            })
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        out.replace_range(s..s + 2 + len + 1, &v);
                    }
                    html(format!("<p>Hi {out}</p>"))
                }
                "echo" => html(format!("<p>Hi {}</p>", escape(&name))),
                "random" => html(format!(
                    "<p>Hi {}</p><p>{}</p>",
                    escape(&name),
                    random() % 10_000_000
                )),
                _ => not_found(),
            }
        }
        "aspcode" if rest == "/render" => {
            let x = param(target, "x");
            match variant {
                // `response.write(a*b)` is evaluated by the ASP engine.
                "vuln" => {
                    let mut out = x.clone();
                    while let Some(s) = out.find("response.write(") {
                        let open = s + "response.write(".len();
                        let Some(len) = out[open..].find(')') else {
                            break;
                        };
                        let inner = out[open..open + len].to_string();
                        let v = inner
                            .split_once('*')
                            .and_then(|(a, b)| {
                                Some(a.trim().parse::<u64>().ok()? * b.trim().parse::<u64>().ok()?)
                            })
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        out.replace_range(s..open + len + 1, &v);
                    }
                    html(format!("<p>{out}</p>"))
                }
                "echo" => html(format!("<p>{}</p>", escape(&x))),
                _ => not_found(),
            }
        }
        _ => return None,
    };
    Some(a)
}

/// Starts a lab listener. With `prefix` (`/<case>/<variant>`), every path it
/// is asked for is taken as below it: a host of its own for a host-wide rule.
async fn lab(prefix: Option<String>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let prefix = prefix.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, len) = loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head_text =
                    String::from_utf8_lossy(&buf[..head_end.saturating_sub(4)]).into_owned();
                let head: Vec<String> = head_text.split("\r\n").map(str::to_string).collect();
                let target = head
                    .first()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("/")
                    .to_string();
                let target = match &prefix {
                    Some(p) => format!("{p}{target}"),
                    None => target,
                };
                let body = &buf[head_end.min(buf.len())..];
                let a = app(&target, &head, body);
                for o in &a.oob {
                    callback(o).await;
                }
                if !a.delay.is_zero() {
                    tokio::time::sleep(a.delay).await;
                }
                let mut resp = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\n",
                    a.status, a.content_type
                );
                for (k, v) in a.headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    a.body.len(),
                ));
                let mut out = resp.into_bytes();
                out.extend_from_slice(&a.body);
                let _ = c.write_all(&out).await;
            });
        }
    });
    port
}

// ---------------------------------------------------------------------------
// Scanning.

fn me() -> Origin {
    Origin::User("bench".into())
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static([].into()),
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "bench", scope).unwrap();
    e
}

/// A self-hosted OAST provider with a DNS zone, on loopback, as a project
/// that tests out-of-band would have; the lab's callbacks go to it.
async fn oast(engine: &Arc<Engine>) {
    let http = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some(format!("http://oast.test:{http}")),
        listen: Some(format!("127.0.0.1:{http}")),
        dns_domain: Some("oast.test".into()),
        dns_listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{:?}", status.error);
    let dns = status.dns.expect("the DNS listener runs");
    OAST.set((dns.udp, http)).unwrap();
}

fn only(rule: &str, strength: Option<Strength>) -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    p.rules.insert(
        rule.into(),
        RuleSetting {
            enabled: Some(true),
            strength,
            ..Default::default()
        },
    );
    p
}

/// The base request of `case` at `variant`.
fn request(case: &Case, variant: &str) -> Vec<u8> {
    let target = if case.own_host {
        case.target.to_string()
    } else {
        format!("/{}/{}{}", case.case, variant, case.target)
    };
    let r = case.req;
    let length = if r.body.is_empty() && r.method == "GET" {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", r.body.len())
    };
    format!(
        "{} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}{length}\r\n{}",
        r.method, r.headers, r.body
    )
    .into_bytes()
}

fn spec(port: u16, case: &Case, variant: &str) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: request(case, variant),
            sni: None,
            http_version: None,
        },
        policy: only(case.rule, case.strength),
        points: PointOptions::default(),
        limits: ActiveLimits {
            concurrency: 8,
            rate_per_s: 1000.0,
            max_requests: 20_000,
            per_host: 20_000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        // As a scan runs by default: every finding of Medium and above is
        // re-tested before it is recorded.
        verification: oxytalon_core::active::VerifyLevel::Standard,
        pool: None,
    }
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(300),
            "scan {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What one scanned endpoint gave: the tier of each finding of the rule.
/// `port` is the lab's, or the endpoint's own for a host-wide case.
async fn run(engine: Arc<Engine>, port: u16, case: Case, variant: &'static str) -> Vec<String> {
    let prefix = format!("/{}/{}/", case.case, variant);
    let job = engine
        .start_active(&me(), spec(port, &case, variant))
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(
        done.state, "done",
        "{} on {prefix}: {:?}",
        case.rule, done.message
    );
    let mut tiers: Vec<String> = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|f| {
            f.check_id == case.rule
                && if case.own_host {
                    f.port == port
                } else {
                    f.path.starts_with(&prefix)
                }
        })
        .map(|f| format!("{} {}", f.tier.as_str(), f.severity.as_str()))
        .collect();
    tiers.sort();
    tiers
}

// ---------------------------------------------------------------------------
// The table.

struct Row {
    rule: &'static str,
    variant: &'static str,
    what: &'static str,
    vulnerable: bool,
    found: Vec<String>,
}

impl Row {
    /// Raised and not refuted.
    fn raised(&self) -> bool {
        self.found.iter().any(|t| !t.starts_with("refuted"))
    }

    fn confirmed(&self) -> bool {
        self.found.iter().any(|t| t.starts_with("confirmed"))
    }
}

fn verdict(r: &Row) -> String {
    let tiers = r.found.join(", ");
    match (r.vulnerable, r.raised(), r.found.is_empty()) {
        (true, true, _) => format!("found ({tiers})"),
        (true, false, false) => format!("**missed** (verification refuted it: {tiers})"),
        (true, false, true) => "**missed**".into(),
        (false, false, true) => "quiet".into(),
        (false, false, false) => format!("quiet (raised, then refuted: {tiers})"),
        (false, true, _) => format!("**false positive** ({tiers})"),
    }
}

fn pct(n: usize, d: usize) -> String {
    (n * 100 + d / 2)
        .checked_div(d)
        .map_or_else(|| "n/a".into(), |p| format!("{p}%"))
}

fn document(rows: &[Row]) -> String {
    let vulnerable = rows.iter().filter(|r| r.vulnerable).count();
    let tp = rows.iter().filter(|r| r.vulnerable && r.raised()).count();
    let confirmed = rows
        .iter()
        .filter(|r| r.vulnerable && r.confirmed())
        .count();
    let lookalikes = rows.iter().filter(|r| !r.vulnerable).count();
    let fp = rows.iter().filter(|r| !r.vulnerable && r.raised()).count();
    let refuted = rows
        .iter()
        .filter(|r| !r.vulnerable && !r.raised() && !r.found.is_empty())
        .count();

    let mut d = String::new();
    d.push_str("# Scanner quality benchmark\n\n");
    d.push_str(
        "<!-- Generated by the benchmark: OXYTALON_BLESS=1 cargo test -p oxytalon-core --test all scanner_quality -->\n\n",
    );
    d.push_str(
        "Each benchmarked active rule is run alone against a lab endpoint that has the bug and against \
         lookalikes that do not but tend to fool scanners. The lab is `crates/core/tests/scanner_quality.rs`; \
         the test fails when the results differ from this page, so a change that loses a true positive or adds \
         a false positive shows up here in review. Scans run with verification at its default (`standard`: \
         findings of Medium and above are re-tested with fresh payloads against controls before they are \
         recorded). A case counts as found when the rule raised a finding on that endpoint that verification \
         did not refute; the tier and severity are given in brackets. Refuted findings are kept (listed greyed \
         out), so they are shown too.\n\n\
         Time-based rules run at Low strength (one 5 s delay, the fewest templates). Out-of-band rules run \
         with a self-hosted OAST provider on loopback (HTTP and a DNS zone); a vulnerable lab endpoint makes \
         the HTTP request or DNS lookup a vulnerable server would. Host-wide rules get a lab listener per \
         endpoint.\n\n",
    );
    d.push_str("## Summary\n\n");
    d.push_str("| | Cases | Found | Recall / false-positive rate |\n|---|---|---|---|\n");
    let _ = writeln!(
        d,
        "| Vulnerable endpoints | {vulnerable} | {tp} | recall {} |",
        pct(tp, vulnerable)
    );
    let _ = writeln!(
        d,
        "| Lookalikes | {lookalikes} | {fp} | false positives {} |",
        pct(fp, lookalikes)
    );
    let _ = writeln!(
        d,
        "\nPrecision over these cases: {} ({tp} true of {} raised). Verification confirmed {confirmed} of the \
         {tp} found and refuted {refuted} lookalike finding(s).\n",
        pct(tp, tp + fp),
        tp + fp
    );

    d.push_str("## Per rule\n\n| Rule | Endpoint | What it does | Result |\n|---|---|---|---|\n");
    for r in rows {
        let endpoint = if r.vulnerable {
            "vulnerable".to_string()
        } else {
            format!("lookalike `{}`", r.variant)
        };
        let _ = writeln!(
            d,
            "| `{}` | {endpoint} | {} | {} |",
            r.rule,
            r.what,
            verdict(r)
        );
    }

    let covered: BTreeSet<&str> = CASES.iter().map(|c| c.rule).collect();
    let timing: BTreeSet<&str> = TIME_BASED.iter().copied().collect();
    let mut rest: Vec<&'static str> = oxytalon_active::all_rules()
        .iter()
        .map(|r| r.id())
        .filter(|id| !covered.contains(id) && !timing.contains(id))
        .collect();
    rest.sort_unstable();
    d.push_str("\n## Not in the benchmark yet\n\n");
    let _ = writeln!(
        d,
        "Time-based rules (each confirmation waits seconds): {}.\n",
        TIME_BASED
            .iter()
            .filter(|r| !covered.contains(*r))
            .map(|r| format!("`{r}`"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        d,
        "Other rules: {}.",
        rest.iter()
            .map(|r| format!("`{r}`"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scanner_quality_benchmark() {
    assert!(
        CASES
            .iter()
            .filter(|c| c.rule == "active/jwt")
            .all(|c| c.req.headers.contains(JWT)),
        "the JWT case sends the token the lab issued"
    );
    // Every endpoint: the lab's port, or for a host-wide case one of its own.
    let port = lab(None).await;
    let mut endpoints: Vec<(Case, &'static str, &'static str, bool, u16)> = Vec::new();
    for case in CASES {
        let variants = std::iter::once(("vuln", case.vulnerable, true))
            .chain(case.lookalikes.iter().map(|(v, w)| (*v, *w, false)));
        for (variant, what, vulnerable) in variants {
            let p = if case.own_host {
                lab(Some(format!("/{}/{variant}", case.case))).await
            } else {
                port
            };
            endpoints.push((*case, variant, what, vulnerable, p));
        }
    }
    let mut ports: Vec<u16> = endpoints.iter().map(|e| e.4).collect();
    ports.dedup();
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &ports);
    oast(&engine).await;

    // Every rule named here must exist, so a renamed rule fails loudly.
    let ids: BTreeSet<&str> = oxytalon_active::all_rules()
        .iter()
        .map(|r| r.id())
        .collect();
    for id in CASES
        .iter()
        .map(|c| c.rule)
        .chain(TIME_BASED.iter().copied())
    {
        assert!(ids.contains(id), "benchmark names an unknown rule {id}");
    }

    // The endpoints are scanned side by side (each scan is its own job, and
    // each finding is told apart by its path or port); the slow ones, which
    // wait for delays or callbacks, start first.
    let slow = |c: &Case| TIME_BASED.contains(&c.rule) || NEEDS_OAST.contains(&c.rule);
    let mut order: Vec<usize> = (0..endpoints.len()).collect();
    order.sort_by_key(|&i| !slow(&endpoints[i].0));
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = tokio::task::JoinSet::new();
    for i in order {
        let (case, variant, _, _, p) = endpoints[i];
        let engine = engine.clone();
        let permit = permits.clone().acquire_owned().await.unwrap();
        tasks.spawn(async move {
            let found = run(engine, p, case, variant).await;
            drop(permit);
            (i, found)
        });
    }
    let mut found: Vec<Vec<String>> = vec![Vec::new(); endpoints.len()];
    while let Some(r) = tasks.join_next().await {
        let (i, f) = r.unwrap();
        found[i] = f;
    }
    let rows: Vec<Row> = endpoints
        .iter()
        .zip(found)
        .map(|((case, variant, what, vulnerable, _), found)| Row {
            rule: case.rule,
            variant,
            what,
            vulnerable: *vulnerable,
            found,
        })
        .collect();

    let doc = document(&rows);
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/SCANNER_QUALITY.md");
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&file, &doc).unwrap();
        return;
    }
    let current = std::fs::read_to_string(&file)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        current == doc,
        "docs/SCANNER_QUALITY.md differs from the benchmark's results; if the change is intended, run \
         OXYTALON_BLESS=1 cargo test -p oxytalon-core --test all scanner_quality\n\n--- results ---\n{doc}"
    );
}
