//! Cross-Origin Resource Sharing misconfiguration.
//!
//! Ported from OWASP ZAP's `CorsScanRule` (zap-extensions `ascanrulesBeta`,
//! plugin 40040, Apache License 2.0). The rule resends the request with a
//! chosen `Origin` request header and reads the `Access-Control-Allow-Origin`
//! and `Access-Control-Allow-Credentials` *response* headers; it changes no
//! server state. Redirects are not followed.

use oxytalon_model::{Confidence, Severity};

use super::common::{request_line_of, with_request_line};
use crate::raw::{method, split_head_body};
use crate::rule::{AlertDef, Cx};

static WILDCARD: AlertDef = AlertDef {
    alert_ref: "40040",
    name: "Cross-Domain Misconfiguration (CORS)",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 942,
    wasc: 14,
    description: "The server answered a cross-origin request with a permissive \
        Access-Control-Allow-Origin header, so a page on any other site can read responses from \
        this endpoint in the victim's browser.",
    solution: "Return Access-Control-Allow-Origin only for the specific origins that must be \
        allowed, and never combine a reflected or wildcard origin with \
        Access-Control-Allow-Credentials: true.",
    references: &["https://developer.mozilla.org/docs/Web/HTTP/CORS"],
};

static ALERTS: [&AlertDef; 1] = [&WILDCARD];

/// A probe origin that the target does not own; if it comes back in
/// Access-Control-Allow-Origin, the server reflects arbitrary origins.
const PROBE_ORIGIN: &str = "https://cors-probe.oxytalon.invalid";

/// `raw` with any existing `Origin` request header replaced by `value`.
fn with_origin(raw: &[u8], value: &str) -> Vec<u8> {
    let (head, body) = split_head_body(raw);
    let mut out = Vec::with_capacity(raw.len() + value.len() + 16);
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| i + 2)
        .unwrap_or(head.len());
    out.extend_from_slice(&head[..line_end]);
    out.extend_from_slice(format!("Origin: {value}\r\n").as_bytes());
    // The rest of the head, dropping any original Origin line.
    let mut rest = &head[line_end..];
    while !rest.is_empty() {
        let end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|i| i + 2)
            .unwrap_or(rest.len());
        let line = &rest[..end];
        if !line
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"Origin:"))
        {
            out.extend_from_slice(line);
        }
        rest = &rest[end..];
    }
    out.extend_from_slice(body);
    out
}

/// The verdict for an Access-Control-Allow-Origin value, given the probe origin
/// sent and whether credentials are allowed.
fn verdict(acao: &str, sent_origin: &str, credentials: bool) -> Option<(Confidence, String)> {
    let acao = acao.trim();
    if acao == "*" {
        // A wildcard cannot be combined with credentials by browsers, so it is
        // informational unless the site also claims to allow credentials.
        let conf = if credentials {
            Confidence::High
        } else {
            Confidence::Low
        };
        Some((
            conf,
            "Access-Control-Allow-Origin: * (any site can read responses)".into(),
        ))
    } else if acao.eq_ignore_ascii_case(sent_origin) {
        Some((
            Confidence::High,
            format!("Access-Control-Allow-Origin reflects the request Origin ({sent_origin})"),
        ))
    } else if acao.eq_ignore_ascii_case("null") {
        Some((
            Confidence::Medium,
            "Access-Control-Allow-Origin: null (reachable from sandboxed or data: origins)".into(),
        ))
    } else {
        None
    }
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() {
        return;
    }
    // Only safe, side-effect-free verbs: a GET/HEAD/OPTIONS probe tells us how
    // the endpoint answers cross-origin reads without changing anything.
    let base = cx.base_request();
    let m = method(base);
    let probe_method = if m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD") {
        m.to_ascii_uppercase()
    } else {
        "GET".to_string()
    };
    let head = split_head_body(base).0;
    let probe = with_origin(
        &with_request_line(
            head,
            &probe_method,
            super::common::base_path_query(cx).as_str(),
        ),
        PROBE_ORIGIN,
    );
    let Ok(resp) = cx.send(probe).await else {
        return;
    };
    let Some(acao) = resp.header("access-control-allow-origin") else {
        return;
    };
    let credentials = resp
        .header("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if let Some((confidence, what)) = verdict(acao, PROBE_ORIGIN, credentials) {
        let detail = if credentials {
            format!("{what}; Access-Control-Allow-Credentials: true")
        } else {
            what
        };
        cx.report(
            WILDCARD
                .raise(Some(detail), request_line_of(&resp))
                .confidence(confidence)
                .payload(format!("Origin: {PROBE_ORIGIN}")),
            &resp,
        );
    }
}

probe_rule!(Cors, "active/cors", "Cross-Domain Misconfiguration (CORS)", zap: 40040, cwe: 942, wasc: 14,
    Other, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;

    fn get() -> Vec<u8> {
        b"GET /api/data HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()
    }

    #[test]
    fn verdicts() {
        assert!(verdict("*", PROBE_ORIGIN, false).unwrap().0 == Confidence::Low);
        assert!(verdict("*", PROBE_ORIGIN, true).unwrap().0 == Confidence::High);
        assert!(verdict(PROBE_ORIGIN, PROBE_ORIGIN, false).unwrap().0 == Confidence::High);
        assert!(verdict("null", PROBE_ORIGIN, false).is_some());
        assert!(verdict("https://trusted.example", PROBE_ORIGIN, false).is_none());
    }

    #[test]
    fn origin_header_is_replaced_once() {
        let raw = b"GET / HTTP/1.1\r\nHost: h\r\nOrigin: https://old\r\nAccept: */*\r\n\r\n";
        let out = with_origin(raw, PROBE_ORIGIN);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s.matches("Origin:").count(), 1);
        assert!(s.contains(&format!("Origin: {PROBE_ORIGIN}\r\n")));
        assert!(!s.contains("https://old"));
        assert!(s.contains("Accept: */*"));
    }

    #[tokio::test]
    async fn reflected_origin_is_found() {
        let (f, sent) = run_with(&Cors, get(), html(200, "{}"), Strength::Medium, |req| {
            assert_eq!(req.header("origin").as_deref(), Some(PROBE_ORIGIN));
            resp(
                200,
                &[
                    ("Access-Control-Allow-Origin", PROBE_ORIGIN),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "{}",
            )
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
        assert!(sent[0].contains("Origin:"));
    }

    #[tokio::test]
    async fn specific_allowed_origin_is_quiet() {
        let (f, _) = run_with(&Cors, get(), html(200, "{}"), Strength::Medium, |_| {
            resp(
                200,
                &[("Access-Control-Allow-Origin", "https://trusted.example")],
                "{}",
            )
        })
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn no_cors_header_is_quiet() {
        let (f, _) = run_with(&Cors, get(), html(200, "{}"), Strength::Medium, |_| {
            html(200, "{}")
        })
        .await;
        assert!(f.is_empty());
    }
}
