//! Information disclosure: version banners, stack traces, debug pages and
//! internal IP addresses.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};
use regex::bytes::Regex;

use super::Def;
use crate::{CheckInfo, Exchange, header_evidence, match_evidence};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "stack-trace",
        name: "Stack trace or error detail in response",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response contains a stack trace or detailed runtime error. It reveals code paths, file names, frameworks and sometimes data, and usually means errors are not handled.",
        remediation: "Catch errors and return a generic error page; log the details on the server only. Turn off detailed errors in production.",
        docs: "Looks in the decoded response body (first 1 MiB) for stack frames and error formats of Java (`at pkg.Class.method(File.java:12)`), .NET (`at X.Y() in C:\\...cs:line 12`), Python (`Traceback (most recent call last):`), PHP (`Fatal error: ... in /path on line 12`), Node.js (`at fn (/path/file.js:1:2)`), Ruby (`/path/file.rb:12:in`) and Go (`goroutine 1 [running]:`). The parameter is the language. One finding per path and language.",
        run: stack_trace,
    },
    Def {
        id: "debug-page",
        name: "Framework debug page",
        severity: Severity::Medium,
        confidence: Confidence::High,
        dedup: Dedup::Path,
        description: "The response is a framework's debug or diagnostics page. These show source code, configuration, environment variables and sometimes an interactive console.",
        remediation: "Turn debug mode off in production (Django `DEBUG = False`, Flask/Werkzeug without the debugger, Laravel `APP_DEBUG=false`, ASP.NET `customErrors`), and remove phpinfo() pages.",
        docs: "Looks in the decoded response body for the debug pages of Django (`DEBUG = True`), Werkzeug, Laravel/Ignition (Whoops), Rails, ASP.NET (yellow screen `Server Error in '/' Application`), Symfony's profiler toolbar and phpinfo(). The parameter is the framework. One finding per path and framework.",
        run: debug_page,
    },
];
/// Kept for what the ZAP port of check `server-banner` does not cover (see
/// `checks::extra`).
pub(crate) const BANNER: Def = Def {
    id: "server-banner",
    name: "Server or framework version disclosed",
    severity: Severity::Low,
    confidence: Confidence::High,
    dedup: Dedup::Host,
    description: "A response header names the server software or framework, often with its version. This tells an attacker which known vulnerabilities to try.",
    remediation: "Remove X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version and X-Generator, and reduce Server to a product name without version (for example `server_tokens off` in nginx, `ServerTokens Prod` in Apache).",
    docs: "Checks the response headers Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version, X-Generator and X-Runtime-Version. Low when the value contains a version number, info otherwise (Server without a version is not raised). One finding per host and header.",
    run: banner,
};

/// Kept for what the ZAP port of check `internal-ip` does not cover (see
/// `checks::extra`).
pub(crate) const INTERNAL_IP: Def = Def {
    id: "internal-ip",
    name: "Private IP address disclosed",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    dedup: Dedup::Path,
    description: "The response contains a private (RFC 1918) IPv4 address, which reveals internal network layout to an outside client.",
    remediation: "Remove internal addresses from headers (Via, X-Backend-Server, Location) and bodies; check proxies and error pages.",
    docs: "Looks in response headers and the decoded body for 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16 addresses that are not part of a longer dotted number (a version string). Not raised when the target itself is at a private address (an internal application naturally shows internal addresses). One finding per path.",
    run: internal_ip,
};

const BANNERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-runtime-version",
];

fn banner(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    for name in BANNERS {
        let Some(h) = ex.response.header(name) else {
            continue;
        };
        let value = h.value.trim();
        if value.is_empty() {
            continue;
        }
        let versioned = value.bytes().any(|b| b.is_ascii_digit());
        if *name == "server" && !versioned {
            continue;
        }
        let mut i = info.issue(
            format!(
                "{} header discloses {}",
                h.name,
                if versioned {
                    "a version"
                } else {
                    "the technology"
                }
            ),
            header_evidence(Location::ResponseHead, h),
        );
        i.severity = if versioned {
            Severity::Low
        } else {
            Severity::Info
        };
        i.param = Some(name.to_string());
        out.push(i);
    }
}

fn regex(
    cell: &'static OnceLock<Vec<(&'static str, Regex)>>,
    src: &[(&'static str, &str)],
) -> &'static [(&'static str, Regex)] {
    cell.get_or_init(|| {
        src.iter()
            .map(|(k, p)| (*k, Regex::new(p).expect("valid pattern")))
            .collect()
    })
}

const TRACES: &[(&str, &str)] = &[
    (
        "java",
        r"(?m-u)^\s*at [A-Za-z_$][\w$]*(?:\.[\w$<>]+)+\((?:[\w$]+\.java:\d+|Native Method|Unknown Source)\)",
    ),
    (
        "dotnet",
        r"(?m-u)^\s*at [\w.`<>\[\],]+\(.*\) in .{1,300}:line \d+",
    ),
    ("python", r"(?-u)Traceback \(most recent call last\):"),
    (
        "php",
        r"(?-u)(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\s.{0,500}? in (?:<b>)?(?:/|[A-Za-z]:\\)[^<\n]{1,300}?(?:</b>)? on line (?:<b>)?\d+",
    ),
    (
        "node",
        r"(?m-u)^\s*at (?:[\w.<>$\[\] ]+ \()?(?:/|[A-Za-z]:\\|node:|file://)[^()\n]{1,300}:\d+:\d+\)?\s*$",
    ),
    (
        "ruby",
        r"(?m-u)^\s*(?:from )?/[\w./-]{1,300}\.rb:\d+:in [`']",
    ),
    ("go", r"(?-u)goroutine \d+ \[running\]:"),
];

fn stack_trace(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    static RE: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let body = ex.response.body;
    if body.is_empty() {
        return;
    }
    for (lang, re) in regex(&RE, TRACES) {
        if let Some(m) = re.find(body) {
            let mut i = info.issue(
                format!("Stack trace in response ({lang})"),
                match_evidence(Location::ResponseBody, body, m.start(), m.end()),
            );
            i.param = Some((*lang).into());
            out.push(i);
        }
    }
}

const DEBUG_PAGES: &[(&str, &str)] = &[
    (
        "django",
        r"(?-u)You're seeing this error because you have <code>DEBUG = True</code>",
    ),
    (
        "werkzeug",
        r"(?-u)Werkzeug Debugger|The debugger caught an exception in your WSGI application",
    ),
    (
        "laravel",
        r"(?-u)Whoops! There was an error\.|window\.ignite|Illuminate\\[A-Za-z\\]+Exception",
    ),
    ("rails", r"(?-u)Action Controller: Exception caught"),
    (
        "aspnet",
        r"(?-u)Server Error in '[^']{0,200}' Application\.",
    ),
    (
        "symfony",
        r#"(?-u)<div id="sfwdt[0-9a-f]*"|class="sf-toolbar"#,
    ),
    (
        "phpinfo",
        r"(?-u)<title>phpinfo\(\)</title>|<h1 class=.p.>PHP Version \d",
    ),
];

fn debug_page(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    static RE: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let body = ex.response.body;
    if body.is_empty() {
        return;
    }
    for (fw, re) in regex(&RE, DEBUG_PAGES) {
        if let Some(m) = re.find(body) {
            let mut i = info.issue(
                format!("Debug page ({fw})"),
                match_evidence(Location::ResponseBody, body, m.start(), m.end()),
            );
            i.param = Some((*fw).into());
            out.push(i);
        }
    }
}

pub(crate) fn private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// The first private IPv4 address in `bytes` that stands alone.
fn find_private(bytes: &[u8]) -> Option<(usize, usize, Ipv4Addr)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?-u)\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").expect("valid pattern")
    });
    for m in re.find_iter(bytes) {
        let before = m.start().checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(m.end()..m.end() + 2);
        // Part of a longer dotted number (1.10.0.0.1, a version) or a word.
        if matches!(before, Some(b'.') | Some(b'-'))
            || after.is_some_and(|a| a[0] == b'.' && a[1].is_ascii_digit())
        {
            continue;
        }
        let Ok(ip) = std::str::from_utf8(m.as_bytes())
            .unwrap_or("")
            .parse::<Ipv4Addr>()
        else {
            continue;
        };
        if private_v4(ip) {
            return Some((m.start(), m.end(), ip));
        }
    }
    None
}

fn internal_ip(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let target_private = match ex.ip.map(oxytalon_model::scope::canonical_ip) {
        Some(IpAddr::V4(v4)) => private_v4(v4),
        _ => false,
    } || ex.host.parse::<Ipv4Addr>().is_ok_and(private_v4);
    if target_private {
        return;
    }
    let r = &ex.response;
    let found = find_private(r.head)
        .map(|f| (Location::ResponseHead, r.head, f))
        .or_else(|| find_private(r.body).map(|f| (Location::ResponseBody, r.body, f)));
    if let Some((loc, bytes, (start, end, ip))) = found {
        out.push(info.issue(
            format!("Private IP address {ip} in response"),
            match_evidence(loc, bytes, start, end),
        ));
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::Severity;

    use crate::testing::https;

    #[test]
    fn banner() {
        // ZAP 10036 judges Server; X-Powered-By is the x-powered-by check.
        let f = https(
            "HTTP/1.1 200 OK\nServer: Apache/2.4.41 (Ubuntu)\nX-Powered-By: Express\nX-Generator: Drupal 10",
            "",
        );
        let i = f.run("server-banner");
        assert_eq!(i.len(), 2, "{i:?}");
        assert_eq!(i[0].taxonomy.zap_alert.as_deref(), Some("10036-2"));
        assert_eq!(i[0].severity, Severity::Low);
        assert!(i[0].evidence.excerpt.contains("Apache/2.4.41"));
        assert_eq!(
            (i[1].param.as_deref(), i[1].severity),
            (Some("x-generator"), Severity::Low)
        );
        assert_eq!(f.run("x-powered-by").len(), 1);
        // ZAP raises a Server header without a version at info.
        let plain = https("HTTP/1.1 200 OK\nServer: nginx", "").run("server-banner");
        assert!(
            plain.iter().all(|i| i.severity == Severity::Info),
            "{plain:?}"
        );
        assert!(https("HTTP/1.1 200 OK", "").run("server-banner").is_empty());
    }

    #[test]
    fn stack_traces() {
        let cases = [
            (
                "java",
                "java.lang.NullPointerException\n\tat com.acme.web.Login.check(Login.java:42)\n",
            ),
            (
                "dotnet",
                "System.NullReferenceException\n   at Acme.Web.Login.Check() in C:\\src\\Login.cs:line 42\n",
            ),
            (
                "python",
                "Traceback (most recent call last):\n  File \"app.py\", line 3",
            ),
            (
                "php",
                "<b>Fatal error</b>: Uncaught Error in <b>/var/www/html/index.php</b> on line <b>12</b>",
            ),
            (
                "node",
                "TypeError: x is undefined\n    at Object.<anonymous> (/srv/app/index.js:10:5)\n",
            ),
            ("ruby", "/app/controllers/login_controller.rb:12:in `check'"),
            ("go", "panic: boom\n\ngoroutine 1 [running]:\nmain.main()"),
        ];
        for (lang, body) in cases {
            let i = https("HTTP/1.1 500 Internal Server Error", body).run("stack-trace");
            assert_eq!(i.len(), 1, "{lang}: {i:?}");
            assert_eq!(i[0].param.as_deref(), Some(lang));
            assert!(i[0].evidence.start.is_some());
        }
        for body in [
            "<p>at the office (call 555:12)</p>",
            "Traceback is a word",
            "Warning: low battery",
            "error at line 3",
        ] {
            assert!(
                https("HTTP/1.1 500 Error", body)
                    .run("stack-trace")
                    .is_empty(),
                "{body}"
            );
        }
    }

    #[test]
    fn debug_pages() {
        let cases = [
            (
                "django",
                "<p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>",
            ),
            ("werkzeug", "<title>Werkzeug Debugger</title>"),
            ("aspnet", "<h1>Server Error in '/' Application.</h1>"),
            ("phpinfo", "<html><head><title>phpinfo()</title></head>"),
            ("rails", "<h1>Action Controller: Exception caught</h1>"),
        ];
        for (fw, body) in cases {
            let i = https("HTTP/1.1 500 Error\nContent-Type: text/html", body).run("debug-page");
            assert_eq!(i.len(), 1, "{fw}");
            assert_eq!(i[0].param.as_deref(), Some(fw));
        }
        assert!(
            https("HTTP/1.1 200 OK", "<p>We fixed DEBUG settings</p>")
                .run("debug-page")
                .is_empty()
        );
    }

    #[test]
    fn internal_ips() {
        // OxyTalon: in a response header.
        let i = https("HTTP/1.1 200 OK\nX-Backend: 10.1.2.3:8080", "").run("internal-ip");
        assert_eq!(i.len(), 1);
        assert!(i[0].title.contains("10.1.2.3"));
        // ZAP 2: in the body.
        let body = https(
            "HTTP/1.1 200 OK\nContent-Type: text/html",
            "<!-- upstream 192.168.10.20 -->",
        )
        .run("internal-ip");
        assert_eq!(body.len(), 1);
        assert_eq!(body[0].taxonomy.zap_alert.as_deref(), Some("2"));
        assert_eq!(
            body[0].evidence.location,
            oxytalon_model::Location::ResponseBody
        );
        assert!(body[0].evidence.excerpt.contains("192.168.10.20"));
        for b in ["version 1.10.0.1.2", "8.8.8.8", "172.32.0.1", "10.0.0.256"] {
            assert!(
                https("HTTP/1.1 200 OK\nContent-Type: text/plain", b)
                    .run("internal-ip")
                    .is_empty(),
                "{b}"
            );
        }
        // An internal target naturally shows internal addresses.
        let mut f = https("HTTP/1.1 200 OK\nX-Backend: 10.1.2.3", "10.1.2.3");
        f.ip = Some("10.9.9.9".parse().unwrap());
        assert!(f.run("internal-ip").is_empty());
    }
}
