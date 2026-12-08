//! Missing or weak security headers.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::{Def, directive};
use crate::{CheckInfo, Exchange, header_evidence, missing_evidence};

/// HSTS shorter than this (180 days) is reported as weak.
const HSTS_MIN_AGE: u64 = 15_552_000;
pub(crate) const HSTS_SHORT_TITLE: &str = "HSTS max-age is shorter than 180 days";

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "referrer-policy",
        name: "Referrer-Policy missing or unsafe",
        severity: Severity::Info,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "The page does not set a Referrer-Policy, or sets one that sends the full URL (path and query) to other sites. URLs often carry identifiers or tokens.",
        remediation: "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`/`same-origin`).",
        docs: "Checks HTML responses that are not 1xx, 204 or 304. Raised at info when the header is missing (current browsers default to strict-origin-when-cross-origin), and at low for `unsafe-url`, which sends the full URL cross-site even from HTTPS to HTTP. `no-referrer-when-downgrade` is noted at info. The last valid policy in the header counts. One finding per host and value.",
        run: referrer,
    },
    Def {
        id: "duplicate-set-cookie",
        name: "Cookie set more than once",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response sets the same cookie name in more than one Set-Cookie header. Browsers keep only one, and which one is not specified, so the value, flags (Secure, HttpOnly, SameSite) or scope that takes effect can differ between browsers or from what the application intends.",
        remediation: "Send one Set-Cookie header per cookie name per response; remove the duplicate code path.",
        docs: "Responses that set the same cookie name in two or more Set-Cookie headers. Cookies being deleted (the later a delete of the earlier) still count, as the pair is ambiguous. One finding per path and cookie name.",
        run: duplicate_cookie,
    },
];

fn duplicate_cookie(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let names: Vec<(String, &crate::Header)> = ex
        .response
        .headers_named("set-cookie")
        .filter_map(|h| {
            let first = h.value.split(';').next().unwrap_or("");
            let name = first.split('=').next().unwrap_or("").trim();
            (!name.is_empty()).then(|| (name.to_ascii_lowercase(), h))
        })
        .collect();
    let mut reported: Vec<&str> = Vec::new();
    for (i, (name, _)) in names.iter().enumerate() {
        if reported.contains(&name.as_str()) {
            continue;
        }
        if names.iter().skip(i + 1).any(|(n, _)| n == name) {
            reported.push(name);
            let (_, h) = &names[i];
            let mut issue = info.issue(
                format!("Cookie \"{name}\" set more than once"),
                header_evidence(Location::ResponseHead, h),
            );
            issue.param = Some(name.clone());
            out.push(issue);
        }
    }
}
/// Kept for what the ZAP port of check `hsts` does not cover (see
/// `checks::extra`).
pub(crate) const HSTS: Def = Def {
    id: "hsts",
    name: "Strict-Transport-Security missing or weak",
    severity: Severity::Low,
    confidence: Confidence::High,
    dedup: Dedup::Host,
    description: "The HTTPS response does not set a sufficient Strict-Transport-Security (HSTS) header. Without it, a browser that is sent to the plain-HTTP site (a typed address, an old link, an active network attacker) talks to it unencrypted first, which allows SSL stripping.",
    remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response (consider `preload` once all subdomains serve HTTPS).",
    docs: "Checks HTTPS responses (not 1xx). Raised when the header is missing, when max-age is missing or invalid, is 0 (which removes the policy) or is below 180 days. HSTS on plain-HTTP responses is ignored by browsers and is not checked. One finding per host.",
    run: hsts,
};

fn html_page(ex: &Exchange<'_>) -> bool {
    ex.has_content() && ex.response.is_html()
}

fn hsts(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !ex.https() || ex.status < 200 {
        return;
    }
    let Some(h) = ex.response.header("strict-transport-security") else {
        out.push(info.issue(
            "Strict-Transport-Security header missing",
            missing_evidence(Location::ResponseHead, &ex.response),
        ));
        return;
    };
    let ev = header_evidence(Location::ResponseHead, h);
    let age = directive(&h.value, "max-age").and_then(|v| v.parse::<u64>().ok());
    let (title, severity) = match age {
        None => ("HSTS header without a valid max-age", Severity::Low),
        Some(0) => ("HSTS max-age=0 removes the policy", Severity::Low),
        Some(n) if n < HSTS_MIN_AGE => (HSTS_SHORT_TITLE, Severity::Info),
        Some(_) => return,
    };
    let mut i = info.issue(title, ev);
    i.severity = severity;
    i.param = Some("max-age".into());
    out.push(i);
}

const POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

fn referrer(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !html_page(ex) {
        return;
    }
    let r = &ex.response;
    let Some(h) = r.header("referrer-policy") else {
        out.push(info.issue(
            "Referrer-Policy header missing",
            missing_evidence(Location::ResponseHead, r),
        ));
        return;
    };
    let effective = h
        .value
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .rfind(|t| POLICIES.contains(&t.as_str()));
    let (title, severity) = match effective.as_deref() {
        Some("unsafe-url") => (
            "Referrer-Policy unsafe-url sends full URLs cross-site",
            Severity::Low,
        ),
        Some("no-referrer-when-downgrade") => (
            "Referrer-Policy no-referrer-when-downgrade sends full URLs cross-site",
            Severity::Info,
        ),
        Some(_) => return,
        None => ("Referrer-Policy has no valid policy", Severity::Info),
    };
    let mut i = info.issue(title, header_evidence(Location::ResponseHead, h));
    i.severity = severity;
    i.param = Some(effective.unwrap_or_else(|| "invalid".into()));
    out.push(i);
}

#[cfg(test)]
mod tests {
    use oxytalon_model::{Scheme, Severity};

    use crate::testing::{fixture, https};

    const HTML: &str = "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8";

    #[test]
    fn hsts_port_and_short_max_age() {
        // ZAP 10035.
        let i = https(HTML, "<p>").run("hsts");
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].title, "Strict-Transport-Security Header Not Set");
        assert_eq!(i[0].taxonomy.zap_alert.as_deref(), Some("10035-1"));
        assert_eq!(i[0].taxonomy.cwe, Some(319));
        assert_eq!(i[0].evidence.excerpt, "HTTP/1.1 200 OK");
        let zero = https(&format!("{HTML}\nStrict-Transport-Security: max-age=0"), "").run("hsts");
        assert_eq!(zero.len(), 1);
        assert_eq!(zero[0].title, "Strict-Transport-Security Disabled");
        assert!(zero[0].evidence.excerpt.contains("max-age=0"));
        // OxyTalon: a short max-age, at info, without a ZAP alert.
        let weak = https(
            &format!("{HTML}\nStrict-Transport-Security: max-age=3600"),
            "",
        )
        .run("hsts");
        assert_eq!(weak.len(), 1);
        assert_eq!(weak[0].severity, Severity::Info);
        assert_eq!(weak[0].param.as_deref(), Some("max-age"));
        assert_eq!(weak[0].taxonomy.zap_alert, None);
        assert!(weak[0].evidence.excerpt.contains("max-age=3600"));
        // Negative: a good header; plain HTTP without one.
        assert!(
            https(
                &format!("{HTML}\nStrict-Transport-Security: max-age=31536000; includeSubDomains"),
                ""
            )
            .run("hsts")
            .is_empty()
        );
        assert!(
            fixture(Scheme::Http, "/", "", HTML, "")
                .run("hsts")
                .is_empty()
        );
    }

    #[test]
    fn referrer() {
        let missing = https(HTML, "<p>").run("referrer-policy");
        assert_eq!(missing[0].severity, Severity::Info);
        let unsafe_url = https(
            &format!("{HTML}\nReferrer-Policy: no-referrer, unsafe-url"),
            "",
        )
        .run("referrer-policy");
        assert_eq!(unsafe_url[0].severity, Severity::Low);
        assert_eq!(unsafe_url[0].param.as_deref(), Some("unsafe-url"));
        // The last valid token counts; unknown tokens are skipped.
        assert!(
            https(
                &format!("{HTML}\nReferrer-Policy: unsafe-url, strict-origin, bogus"),
                ""
            )
            .run("referrer-policy")
            .is_empty()
        );
        assert!(
            https("HTTP/1.1 200 OK\nContent-Type: text/css", "a{}")
                .run("referrer-policy")
                .is_empty()
        );
    }
}

#[cfg(test)]
mod duplicate_cookie_tests {
    use crate::testing::https;

    const OK: &str = "HTTP/1.1 200 OK\nContent-Type: text/html";

    #[test]
    fn duplicate_set_cookie() {
        let i = https(
            &format!("{OK}\nSet-Cookie: sid=1; Path=/\nSet-Cookie: sid=2; Secure"),
            "",
        )
        .run("duplicate-set-cookie");
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].param.as_deref(), Some("sid"));
        // Different names: not flagged.
        assert!(
            https(&format!("{OK}\nSet-Cookie: a=1\nSet-Cookie: b=2"), "")
                .run("duplicate-set-cookie")
                .is_empty()
        );
        // One cookie: not flagged.
        assert!(
            https(&format!("{OK}\nSet-Cookie: a=1"), "")
                .run("duplicate-set-cookie")
                .is_empty()
        );
    }
}
