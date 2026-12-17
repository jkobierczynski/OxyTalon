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
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-core --test scanner_quality`.
//! So every scanner change shows its effect on precision and recall in review.
//!
//! The lab runs nothing: it only answers what a vulnerable (or a harmless)
//! server would. Every request goes through the engine's scope-checked
//! connector, as in any scan. Time-based rules are not in the benchmark yet
//! (each confirmation waits several seconds); they are listed as such.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One benchmarked rule: the lab case name (first path segment), the request
/// target below `/<case>/<variant>`, and the lookalikes with what each one is.
struct Case {
    rule: &'static str,
    case: &'static str,
    target: &'static str,
    vulnerable: &'static str,
    lookalikes: &'static [(&'static str, &'static str)],
}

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
        ],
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
                "always-sql",
                "every page quotes a MySQL error (a help page)",
            ),
            ("random", "every page carries a fresh random token"),
            ("echo", "echoes `id` HTML-escaped"),
        ],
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
    },
    Case {
        rule: "active/host-header",
        case: "host",
        target: "/account",
        vulnerable: "a forwarding header becomes the host of a reset link",
        lookalikes: &[("fixed", "the link's host is fixed")],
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
    },
];

/// Rules whose checks wait seconds per confirmation: not in the benchmark yet.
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
    body: String,
}

fn answer(status: u16, content_type: &'static str, body: impl Into<String>) -> Answer {
    Answer {
        status,
        headers: vec![],
        content_type,
        body: body.into(),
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
fn app(target: &str, head: &[String]) -> Answer {
    let path = target.split('?').next().unwrap_or("/");
    let mut parts = path.splitn(4, '/').skip(1);
    let case = parts.next().unwrap_or("");
    let variant = parts.next().unwrap_or("");
    let rest = format!("/{}", parts.next().unwrap_or(""));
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
                "vuln" | "waf" => html("<p>Item 1</p>"),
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

async fn lab() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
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
                let a = app(&target, &head);
                let mut resp = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\n",
                    a.status, a.content_type
                );
                for (k, v) in a.headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    a.body.len(),
                    a.body
                ));
                let _ = c.write_all(resp.as_bytes()).await;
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

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static([].into()),
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "bench", scope).unwrap();
    e
}

fn only(rule: &str) -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    p.rules.insert(
        rule.into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    p
}

fn spec(port: u16, target: &str, rule: &str) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
            sni: None,
            http_version: None,
        },
        policy: only(rule),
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
            start.elapsed() < Duration::from_secs(120),
            "scan {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What one scanned endpoint gave: the tier of each finding of the rule.
async fn run(engine: &Arc<Engine>, port: u16, case: &Case, variant: &str) -> Vec<String> {
    let prefix = format!("/{}/{}/", case.case, variant);
    let target = format!("/{}/{}{}", case.case, variant, case.target);
    let job = engine
        .start_active(&me(), spec(port, &target, case.rule))
        .unwrap();
    let done = wait_done(engine, job.id).await;
    assert_eq!(
        done.state, "done",
        "{} on {target}: {:?}",
        case.rule, done.message
    );
    let mut tiers: Vec<String> = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|f| f.check_id == case.rule && f.path.starts_with(&prefix))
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
        "<!-- Generated by the benchmark: OXYTALON_BLESS=1 cargo test -p oxytalon-core --test scanner_quality -->\n\n",
    );
    d.push_str(
        "Each benchmarked active rule is run alone against a lab endpoint that has the bug and against \
         lookalikes that do not but tend to fool scanners. The lab is `crates/core/tests/scanner_quality.rs`; \
         the test fails when the results differ from this page, so a change that loses a true positive or adds \
         a false positive shows up here in review. Scans run with verification at its default (`standard`: \
         findings of Medium and above are re-tested with fresh payloads against controls before they are \
         recorded). A case counts as found when the rule raised a finding on that endpoint that verification \
         did not refute; the tier and severity are given in brackets. Refuted findings are kept (listed greyed \
         out), so they are shown too.\n\n",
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
    let port = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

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

    let mut rows = Vec::new();
    for case in CASES {
        let found = run(&engine, port, case, "vuln").await;
        rows.push(Row {
            rule: case.rule,
            variant: "vuln",
            what: case.vulnerable,
            vulnerable: true,
            found,
        });
        for (variant, what) in case.lookalikes {
            let found = run(&engine, port, case, variant).await;
            rows.push(Row {
                rule: case.rule,
                variant,
                what,
                vulnerable: false,
                found,
            });
        }
    }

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
         OXYTALON_BLESS=1 cargo test -p oxytalon-core --test scanner_quality\n\n--- results ---\n{doc}"
    );
}
