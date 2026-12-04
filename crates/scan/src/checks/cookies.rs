//! Cookie flags: Secure, HttpOnly, SameSite. Evidence never shows a cookie's value.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::Def;
use crate::redact::redact_value;
use crate::{CheckInfo, Exchange, Header, evidence};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "cookie-secure",
        name: "Cookie without the Secure flag",
        severity: Severity::Low,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "A cookie set over HTTPS lacks the Secure attribute, so the browser also sends it over plain HTTP, where an attacker on the network can read it.",
        remediation: "Add `Secure` to every cookie set by an HTTPS site.",
        docs: "Checks every Set-Cookie header of HTTPS responses. Cookies being deleted (empty value or Max-Age=0) are skipped. Browsers refuse Secure cookies from plain-HTTP responses, so those are not checked. One finding per host and cookie name.",
        run: secure,
    },
    Def {
        id: "cookie-httponly",
        name: "Cookie without the HttpOnly flag",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        dedup: Dedup::Host,
        description: "A cookie lacks the HttpOnly attribute, so scripts in the page can read it. If it carries a session, any cross-site scripting flaw can steal the session.",
        remediation: "Add `HttpOnly` to session and authentication cookies (and to any cookie scripts do not need).",
        docs: "Checks every Set-Cookie header. Severity is low for names that look like sessions or credentials (`session`, `sess`, `sid`, `auth`, `token`, `jwt`, `login`, `remember`, `JSESSIONID`, `PHPSESSID`, `ASP.NET_SessionId`, `connect.sid`) and info for others, which scripts may legitimately read. Deleted cookies are skipped. One finding per host and cookie name.",
        run: httponly,
    },
    Def {
        id: "cookie-samesite",
        name: "Cookie without a usable SameSite attribute",
        severity: Severity::Info,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "A cookie has no SameSite attribute, or has `SameSite=None` without `Secure` (which browsers reject). SameSite limits when a cookie is sent on cross-site requests and so blunts cross-site request forgery.",
        remediation: "Set `SameSite=Lax` (or `Strict`) on session cookies; use `SameSite=None; Secure` only for cookies that must be sent cross-site.",
        docs: "Checks every Set-Cookie header. Missing SameSite is info (current browsers treat it as Lax, older ones as None); `SameSite=None` without `Secure` is low. Deleted cookies are skipped. One finding per host and cookie name.",
        run: samesite,
    },
];

/// A parsed Set-Cookie header.
struct Cookie<'h> {
    header: &'h Header,
    name: String,
    value_len: usize,
    attrs: Vec<(String, String)>,
}

impl Cookie<'_> {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn deleted(&self) -> bool {
        self.value_len == 0
            || self
                .attr("max-age")
                .and_then(|v| v.trim().parse::<i64>().ok())
                .is_some_and(|n| n <= 0)
    }

    /// The header with the value replaced by its length.
    fn evidence(&self) -> oxytalon_model::Evidence {
        let v = &self.header.value;
        let shown = match v.split_once('=') {
            Some((name, rest)) => {
                let (value, tail) = rest.split_once(';').map_or((rest, ""), |(a, b)| (a, b));
                let tail = if tail.is_empty() {
                    String::new()
                } else {
                    format!(";{tail}")
                };
                format!("{}={}{tail}", name.trim(), redact_value(value.trim()))
            }
            None => v.clone(),
        };
        evidence(
            Location::ResponseHead,
            Some((self.header.start, self.header.end)),
            &format!("{}: {shown}", self.header.name),
        )
    }
}

fn cookies<'e>(ex: &'e Exchange<'_>) -> Vec<Cookie<'e>> {
    ex.response
        .headers_named("set-cookie")
        .filter_map(|h| {
            let mut parts = h.value.split(';');
            let (name, value) = parts.next()?.split_once('=')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some(Cookie {
                header: h,
                name: name.to_string(),
                value_len: value.trim().trim_matches('"').len(),
                attrs: parts
                    .map(|a| {
                        let (k, v) = a.split_once('=').unwrap_or((a, ""));
                        (k.trim().to_string(), v.trim().to_string())
                    })
                    .collect(),
            })
        })
        .filter(|c| !c.deleted())
        .collect()
}

fn sessionish(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sess", "sid", "auth", "token", "jwt", "login", "remember"]
        .iter()
        .any(|k| n.contains(k))
}

fn push(info: &CheckInfo, c: &Cookie<'_>, title: String, severity: Severity, out: &mut Vec<Issue>) {
    let mut i = info.issue(title, c.evidence());
    i.severity = severity;
    i.param = Some(c.name.clone());
    out.push(i);
}

fn secure(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !ex.https() {
        return;
    }
    for c in cookies(ex) {
        if c.attr("secure").is_none() {
            push(
                info,
                &c,
                format!("Cookie {} without Secure", c.name),
                Severity::Low,
                out,
            );
        }
    }
}

fn httponly(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    for c in cookies(ex) {
        if c.attr("httponly").is_none() {
            let sev = if sessionish(&c.name) {
                Severity::Low
            } else {
                Severity::Info
            };
            push(
                info,
                &c,
                format!("Cookie {} without HttpOnly", c.name),
                sev,
                out,
            );
        }
    }
}

fn samesite(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    for c in cookies(ex) {
        match c.attr("samesite").map(str::to_ascii_lowercase).as_deref() {
            None => push(
                info,
                &c,
                format!("Cookie {} without SameSite", c.name),
                Severity::Info,
                out,
            ),
            Some("none") if c.attr("secure").is_none() => push(
                info,
                &c,
                format!("Cookie {} has SameSite=None without Secure", c.name),
                Severity::Low,
                out,
            ),
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::{Scheme, Severity};

    use crate::testing::{fixture, https};

    const SID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn flags() {
        let resp = format!(
            "HTTP/1.1 200 OK\nSet-Cookie: SESSIONID={SID}; Path=/\nSet-Cookie: lang=en; Path=/; Secure; HttpOnly; SameSite=Lax\nSet-Cookie: track=1; SameSite=None"
        );
        let f = https(&resp, "");
        let s = f.run("cookie-secure");
        assert_eq!(
            s.iter()
                .map(|i| i.param.as_deref().unwrap())
                .collect::<Vec<_>>(),
            ["SESSIONID", "track"]
        );
        // The value never appears in evidence.
        assert!(
            !s[0].evidence.excerpt.contains(SID),
            "{}",
            s[0].evidence.excerpt
        );
        assert!(
            s[0].evidence
                .excerpt
                .starts_with("Set-Cookie: SESSIONID=01...[redacted, 32 chars]; Path=/")
        );
        let h = f.run("cookie-httponly");
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].severity, Severity::Low, "session cookie");
        assert_eq!(h[1].severity, Severity::Info, "other cookie");
        let ss = f.run("cookie-samesite");
        assert_eq!(ss.len(), 2);
        assert_eq!(
            (ss[0].param.as_deref(), ss[0].severity),
            (Some("SESSIONID"), Severity::Info)
        );
        assert_eq!(
            (ss[1].param.as_deref(), ss[1].severity),
            (Some("track"), Severity::Low)
        );
    }

    #[test]
    fn negatives() {
        let good = "HTTP/1.1 200 OK\nSet-Cookie: sid=abc; Secure; HttpOnly; SameSite=Strict";
        for id in ["cookie-secure", "cookie-httponly", "cookie-samesite"] {
            assert!(https(good, "").run(id).is_empty(), "{id}");
            // Deletions are not judged.
            assert!(
                https("HTTP/1.1 200 OK\nSet-Cookie: sid=; Max-Age=0", "")
                    .run(id)
                    .is_empty(),
                "{id}"
            );
            assert!(
                https("HTTP/1.1 200 OK\nSet-Cookie: sid=x; Max-Age=0", "")
                    .run(id)
                    .is_empty(),
                "{id}"
            );
        }
        // Secure cannot be set over plain HTTP.
        assert!(
            fixture(
                Scheme::Http,
                "/",
                "",
                "HTTP/1.1 200 OK\nSet-Cookie: sid=abc",
                ""
            )
            .run("cookie-secure")
            .is_empty()
        );
    }
}
