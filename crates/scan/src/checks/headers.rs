//! Missing or weak security headers.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::{Def, directive};
use crate::{CheckInfo, Exchange, header_evidence, missing_evidence};

/// HSTS shorter than this (180 days) is reported as weak.
const HSTS_MIN_AGE: u64 = 15_552_000;

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "hsts",
        name: "Strict-Transport-Security missing or weak",
        severity: Severity::Low,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "The HTTPS response does not set a sufficient Strict-Transport-Security (HSTS) header. Without it, a browser that is sent to the plain-HTTP site (a typed address, an old link, an active network attacker) talks to it unencrypted first, which allows SSL stripping.",
        remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response (consider `preload` once all subdomains serve HTTPS).",
        docs: "Checks HTTPS responses (not 1xx). Raised when the header is missing, when max-age is missing or invalid, is 0 (which removes the policy) or is below 180 days. HSTS on plain-HTTP responses is ignored by browsers and is not checked. One finding per host.",
        run: hsts,
    },
    Def {
        id: "csp",
        name: "Content-Security-Policy missing or weak",
        severity: Severity::Low,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "The HTML page has no Content-Security-Policy, or the policy does not restrict scripts. A CSP that limits script sources is the main browser-side defence against cross-site scripting.",
        remediation: "Send a Content-Security-Policy that restricts script-src (or default-src) to known sources, using nonces or hashes instead of 'unsafe-inline', and without 'unsafe-eval' or wildcard sources.",
        docs: "Checks HTML responses that are not 1xx, 204 or 304. Raised when there is no CSP header (a report-only policy is noted separately at info), when neither script-src nor default-src is set, when the script policy allows 'unsafe-inline' without a nonce or hash, 'unsafe-eval', `*` or a bare scheme (`https:`, `http:`, `data:`). The parameter names the weakness. One finding per host and weakness.",
        run: csp,
    },
    Def {
        id: "x-content-type-options",
        name: "X-Content-Type-Options missing",
        severity: Severity::Low,
        confidence: Confidence::High,
        dedup: Dedup::Host,
        description: "The response does not send `X-Content-Type-Options: nosniff`, so browsers may guess (sniff) its content type and, for example, run uploaded content as script or HTML.",
        remediation: "Send `X-Content-Type-Options: nosniff` on every response.",
        docs: "Checks responses with a body (not 1xx, 204 or 304). Raised when the header is missing or its value is not `nosniff`. One finding per host.",
        run: xcto,
    },
    Def {
        id: "frame-protection",
        name: "No protection against framing (clickjacking)",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        dedup: Dedup::Host,
        description: "The HTML page can be embedded in a frame by any site: it sets neither X-Frame-Options nor a Content-Security-Policy frame-ancestors directive. An attacker's page can overlay it and trick users into clicking (clickjacking).",
        remediation: "Send `Content-Security-Policy: frame-ancestors 'self'` (or 'none'), and `X-Frame-Options: DENY` or `SAMEORIGIN` for older browsers.",
        docs: "Checks HTML responses that are not 1xx, 204 or 304. Raised when there is no frame-ancestors directive and X-Frame-Options is missing or not DENY/SAMEORIGIN (ALLOW-FROM is not supported by current browsers). One finding per host.",
        run: frames,
    },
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
];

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
        Some(n) if n < HSTS_MIN_AGE => ("HSTS max-age is shorter than 180 days", Severity::Info),
        Some(_) => return,
    };
    let mut i = info.issue(title, ev);
    i.severity = severity;
    i.param = Some("max-age".into());
    out.push(i);
}

/// The script policy of a CSP: script-src, else default-src.
fn script_sources(policy: &str) -> Option<Vec<String>> {
    let mut default = None;
    for d in policy.split(';') {
        let mut words = d.split_whitespace();
        let Some(name) = words.next() else { continue };
        let values: Vec<String> = words.map(|w| w.to_ascii_lowercase()).collect();
        match name.to_ascii_lowercase().as_str() {
            "script-src" => return Some(values),
            "default-src" => default = Some(values),
            _ => {}
        }
    }
    default
}

fn csp(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !html_page(ex) {
        return;
    }
    let r = &ex.response;
    let Some(h) = r.header("content-security-policy") else {
        if let Some(ro) = r.header("content-security-policy-report-only") {
            let mut i = info.issue(
                "Content-Security-Policy is report-only",
                header_evidence(Location::ResponseHead, ro),
            );
            i.severity = Severity::Info;
            i.param = Some("report-only".into());
            out.push(i);
        } else {
            out.push(info.issue(
                "Content-Security-Policy header missing",
                missing_evidence(Location::ResponseHead, r),
            ));
        }
        return;
    };
    let ev = || header_evidence(Location::ResponseHead, h);
    let Some(sources) = script_sources(&h.value) else {
        let mut i = info.issue(
            "CSP does not restrict scripts (no script-src or default-src)",
            ev(),
        );
        i.param = Some("no-script-src".into());
        out.push(i);
        return;
    };
    let has = |s: &str| sources.iter().any(|v| v == s);
    let nonce_or_hash = sources.iter().any(|v| {
        v.starts_with("'nonce-")
            || v.starts_with("'sha256-")
            || v.starts_with("'sha384-")
            || v.starts_with("'sha512-")
    });
    if has("'unsafe-inline'") && !nonce_or_hash && !has("'strict-dynamic'") {
        let mut i = info.issue("CSP allows inline scripts ('unsafe-inline')", ev());
        i.param = Some("unsafe-inline".into());
        out.push(i);
    }
    if has("'unsafe-eval'") {
        let mut i = info.issue("CSP allows eval ('unsafe-eval')", ev());
        i.severity = Severity::Info;
        i.param = Some("unsafe-eval".into());
        out.push(i);
    }
    if sources
        .iter()
        .any(|v| matches!(v.as_str(), "*" | "http:" | "https:" | "data:"))
    {
        let mut i = info.issue(
            "CSP allows scripts from any host (wildcard or bare scheme)",
            ev(),
        );
        i.param = Some("wildcard".into());
        out.push(i);
    }
}

fn xcto(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !ex.has_content() || ex.response.body.is_empty() {
        return;
    }
    match ex.response.header("x-content-type-options") {
        None => out.push(info.issue(
            "X-Content-Type-Options header missing",
            missing_evidence(Location::ResponseHead, &ex.response),
        )),
        Some(h) if !h.value.trim().eq_ignore_ascii_case("nosniff") => out.push(info.issue(
            "X-Content-Type-Options is not nosniff",
            header_evidence(Location::ResponseHead, h),
        )),
        Some(_) => {}
    }
}

fn frames(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !html_page(ex) {
        return;
    }
    let r = &ex.response;
    let ancestors = r
        .headers_named("content-security-policy")
        .any(|h| h.value.to_ascii_lowercase().contains("frame-ancestors"));
    if ancestors {
        return;
    }
    match r.header("x-frame-options") {
        None => out.push(info.issue(
            "No X-Frame-Options or CSP frame-ancestors",
            missing_evidence(Location::ResponseHead, r),
        )),
        Some(h) => {
            let v = h.value.trim().to_ascii_uppercase();
            if v != "DENY" && v != "SAMEORIGIN" {
                let mut i = info.issue(
                    "X-Frame-Options value is not DENY or SAMEORIGIN",
                    header_evidence(Location::ResponseHead, h),
                );
                i.param = Some("x-frame-options".into());
                out.push(i);
            }
        }
    }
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
    fn hsts() {
        let i = https(HTML, "<p>").run("hsts");
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].title, "Strict-Transport-Security header missing");
        assert_eq!(i[0].evidence.excerpt, "HTTP/1.1 200 OK");
        let weak = https(
            &format!("{HTML}\nStrict-Transport-Security: max-age=3600"),
            "",
        )
        .run("hsts");
        assert_eq!(weak[0].severity, Severity::Info);
        assert_eq!(weak[0].param.as_deref(), Some("max-age"));
        assert!(weak[0].evidence.excerpt.contains("max-age=3600"));
        let zero = https(&format!("{HTML}\nStrict-Transport-Security: max-age=0"), "").run("hsts");
        assert_eq!(zero[0].severity, Severity::Low);
        // Negative: a good header; plain HTTP.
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
    fn csp() {
        assert_eq!(
            https(HTML, "<p>").run("csp")[0].title,
            "Content-Security-Policy header missing"
        );
        let weak = https(
            &format!("{HTML}\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:"),
            "",
        )
        .run("csp");
        let params: Vec<_> = weak.iter().map(|i| i.param.clone().unwrap()).collect();
        assert_eq!(params, ["unsafe-inline", "unsafe-eval", "wildcard"]);
        let no_script = https(
            &format!("{HTML}\nContent-Security-Policy: frame-ancestors 'none'"),
            "",
        )
        .run("csp");
        assert_eq!(no_script[0].param.as_deref(), Some("no-script-src"));
        let ro = https(
            &format!("{HTML}\nContent-Security-Policy-Report-Only: default-src 'self'"),
            "",
        )
        .run("csp");
        assert_eq!(ro[0].param.as_deref(), Some("report-only"));
        // Negative: strict policy; inline with nonce; not HTML; 304.
        assert!(
            https(
                &format!("{HTML}\nContent-Security-Policy: default-src 'self'"),
                ""
            )
            .run("csp")
            .is_empty()
        );
        assert!(
            https(
                &format!("{HTML}\nContent-Security-Policy: script-src 'nonce-abc' 'unsafe-inline'"),
                ""
            )
            .run("csp")
            .is_empty()
        );
        assert!(
            https("HTTP/1.1 200 OK\nContent-Type: application/json", "{}")
                .run("csp")
                .is_empty()
        );
        assert!(
            https("HTTP/1.1 304 Not Modified\nContent-Type: text/html", "")
                .run("csp")
                .is_empty()
        );
    }

    #[test]
    fn xcto() {
        assert_eq!(
            https("HTTP/1.1 200 OK", "x")
                .run("x-content-type-options")
                .len(),
            1
        );
        let wrong = https("HTTP/1.1 200 OK\nX-Content-Type-Options: sniff", "x")
            .run("x-content-type-options");
        assert!(wrong[0].title.contains("not nosniff"));
        assert!(
            https("HTTP/1.1 200 OK\nX-Content-Type-Options: NoSniff", "x")
                .run("x-content-type-options")
                .is_empty()
        );
        assert!(
            https("HTTP/1.1 204 No Content", "")
                .run("x-content-type-options")
                .is_empty()
        );
        assert!(
            https("HTTP/1.1 200 OK", "")
                .run("x-content-type-options")
                .is_empty()
        );
    }

    #[test]
    fn frames() {
        assert_eq!(https(HTML, "<p>").run("frame-protection").len(), 1);
        let allow = https(
            &format!("{HTML}\nX-Frame-Options: ALLOW-FROM https://x.test"),
            "",
        )
        .run("frame-protection");
        assert_eq!(allow[0].param.as_deref(), Some("x-frame-options"));
        assert!(
            https(&format!("{HTML}\nX-Frame-Options: sameorigin"), "")
                .run("frame-protection")
                .is_empty()
        );
        assert!(
            https(
                &format!("{HTML}\nContent-Security-Policy: frame-ancestors 'none'"),
                ""
            )
            .run("frame-protection")
            .is_empty()
        );
        assert!(
            https("HTTP/1.1 200 OK\nContent-Type: image/png", "x")
                .run("frame-protection")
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
