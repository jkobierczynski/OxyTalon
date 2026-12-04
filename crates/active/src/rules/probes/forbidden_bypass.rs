//! Bypassing 403 Forbidden.
//!
//! Ported from OWASP ZAP's `ForbiddenBypassScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 40038, Apache License 2.0). When the endpoint
//! answers 403, the rule resends it with a few well-known access-control
//! request headers and path variants and reports a variant the server answers
//! with success instead — an access-control check that trusts a client-set
//! header or a path rewrite. All variants are GET/HEAD reads; no state changes.
//! Redirects are not followed.

use oxytalon_model::{Confidence, Severity};

use super::common::{base_path_query, is_success, request_line_of, with_request_line};
use crate::raw::{method, split_head_body};
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40038",
    name: "Bypassing 403",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 285,
    wasc: 2,
    description: "A resource that answered 403 Forbidden was served with success when the request \
        carried a common access-control header or a rewritten path. The access check can be \
        bypassed by a client that sets these headers or varies the path, so it does not actually \
        protect the resource.",
    solution: "Enforce authorization on the server from trusted state, not from client-supplied \
        headers (X-Forwarded-For, X-Original-URL, …) or on the exact path string. Normalise the \
        path before the access check.",
    references: &[],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// A header a reverse proxy or framework may trust for the real client address
/// or target path, with the value to try.
const HEADER_TRICKS: &[(&str, &str)] = &[
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Forwarded-Host", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Remote-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
];

/// Path rewrites that some servers normalise only after the access check.
fn path_tricks(path_query: &str) -> Vec<String> {
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, format!("?{q}")),
        None => (path_query, String::new()),
    };
    let trimmed = path.trim_end_matches('/');
    vec![
        format!("{path}/{query}"),
        format!("{trimmed}/.{query}"),
        format!("{trimmed}/%2e{query}"),
        format!("{trimmed}//{query}"),
    ]
}

/// `raw` with request line verb `method`/target `target` and `name: value`
/// added (any existing instance of `name` dropped).
fn variant(raw: &[u8], verb: &str, target: &str, header: Option<(&str, &str)>) -> Vec<u8> {
    let head = split_head_body(raw).0;
    let mut out = with_request_line(head, verb, target);
    if let Some((name, value)) = header {
        // Drop any existing header of this name, then add ours before the
        // blank line that ends the head.
        let lower = format!("{}:", name.to_ascii_lowercase());
        let text = String::from_utf8_lossy(&out).into_owned();
        let mut kept: Vec<&str> = text
            .split("\r\n")
            .filter(|l| !l.to_ascii_lowercase().starts_with(&lower))
            .collect();
        // kept ends with "" "" (blank line + nothing after the final CRLF).
        let insert_at = kept.len().saturating_sub(2);
        let added = format!("{name}: {value}");
        kept.insert(insert_at, &added);
        out = kept.join("\r\n").into_bytes();
    }
    out
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() || cx.base_response().status != 403 {
        return;
    }
    let base = cx.base_request();
    let m = method(base);
    let verb = if m.eq_ignore_ascii_case("HEAD") {
        "HEAD"
    } else {
        "GET"
    };
    let target = base_path_query(cx);

    // Header tricks keep the path; path tricks keep the headers.
    for (name, value) in HEADER_TRICKS {
        if cx.stopped() {
            return;
        }
        let req = variant(base, verb, &target, Some((name, value)));
        if let Ok(resp) = cx.send(req).await
            && is_success(&resp)
        {
            cx.report(
                ALERT
                    .raise(
                        Some(format!("403 became {} with {name}: {value}", resp.status)),
                        request_line_of(&resp),
                    )
                    .payload(format!("{name}: {value}")),
                &resp,
            );
            return;
        }
    }
    for tweaked in path_tricks(&target) {
        if cx.stopped() {
            return;
        }
        if tweaked == target {
            continue;
        }
        let req = variant(base, verb, &tweaked, None);
        if let Ok(resp) = cx.send(req).await
            && is_success(&resp)
        {
            cx.report(
                ALERT
                    .raise(
                        Some(format!("403 became {} for path {tweaked}", resp.status)),
                        request_line_of(&resp),
                    )
                    .payload(tweaked),
                &resp,
            );
            return;
        }
    }
}

probe_rule!(ForbiddenBypass, "active/forbidden-bypass", "Bypassing 403", zap: 40038, cwe: 285, wasc: 2,
    Other, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;
    use crate::probe::Response;

    fn forbidden() -> Response {
        html(403, "<html><body>Forbidden</body></html>")
    }

    #[test]
    fn path_tricks_vary_the_path() {
        let t = path_tricks("/admin");
        assert!(t.iter().any(|p| p == "/admin/"));
        assert!(t.iter().any(|p| p.contains("%2e")));
        let q = path_tricks("/admin?x=1");
        assert!(q.iter().all(|p| p.ends_with("?x=1")));
    }

    #[test]
    fn variant_replaces_a_header_once() {
        let raw = b"GET /admin HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n";
        let out = variant(raw, "GET", "/admin", Some(("X-Forwarded-For", "127.0.0.1")));
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s.to_lowercase().matches("x-forwarded-for:").count(), 1);
        assert!(s.contains("X-Forwarded-For: 127.0.0.1"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn header_bypass_is_found() {
        let (f, _) = run_with(
            &ForbiddenBypass,
            get("/admin"),
            forbidden(),
            Strength::Medium,
            |req| {
                if req.header("x-forwarded-for").is_some() {
                    html(200, "<html><body>admin panel</body></html>")
                } else {
                    forbidden()
                }
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert!(f[0].payload.to_lowercase().contains("x-forwarded-for"));
    }

    #[tokio::test]
    async fn still_forbidden_is_quiet() {
        let (f, _) = run_with(
            &ForbiddenBypass,
            get("/admin"),
            forbidden(),
            Strength::Medium,
            |_| forbidden(),
        )
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn not_forbidden_base_does_nothing() {
        let (f, sent) = run_with(
            &ForbiddenBypass,
            get("/admin"),
            html(200, "ok"),
            Strength::Medium,
            |_| html(200, "ok"),
        )
        .await;
        assert!(f.is_empty());
        assert!(sent.is_empty(), "no probes when the base is not 403");
    }
}
