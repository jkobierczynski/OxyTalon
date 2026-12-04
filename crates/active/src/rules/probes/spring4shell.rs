//! Spring4Shell (CVE-2022-22965).
//!
//! Ported from OWASP ZAP's `Spring4ShellScanRule` (zap-extensions `ascanrules`,
//! plugin 40045, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/spring4shell.rs` (Apache-2.0).
//!
//! Sends a `class.module.classLoader…` data-binding payload as a GET query and
//! a form POST; a 400 that a harmless payload does not provoke means the Spring
//! binder tried to resolve it.

use oxytalon_model::{Confidence, Severity};

use super::common::{base_path_query, request_line_of, with_body, with_request_line};
use crate::probe::Response;
use crate::raw::{header, set_header, split_head_body};
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40045",
    name: "Spring4Shell",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 78,
    wasc: 20,
    description: "The application appears to be vulnerable to CVE-2022-22965 (otherwise known as Spring4Shell) - \
        remote code execution (RCE) via data binding.",
    solution: "Upgrade Spring Framework to versions 5.3.18, 5.2.20, or newer.",
    references: &[
        "https://nvd.nist.gov/vuln/detail/cve-2022-22965",
        "https://www.rapid7.com/blog/post/2022/03/30/spring4shell-zero-day-vulnerability-in-spring-framework/",
        "https://spring.io/security/cve-2022-22965/",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ATTACK: &str = "class.module.classLoader.DefaultAssertionStatus=nonsense";
const SAFE_PAYLOAD: &str = "aaa=bbb";
const FORM_CT: &str = "application/x-www-form-urlencoded";

fn is_400(resp: &Response) -> bool {
    resp.status == 400
}

/// The request target with `payload` appended to the query (ZAP setGetPayload).
fn append_query(path_query: &str, payload: &str) -> String {
    match path_query.split_once('?') {
        Some((p, q)) if !q.is_empty() => format!("{p}?{q}&{payload}"),
        Some((p, _)) => format!("{p}?{payload}"),
        None => format!("{path_query}?{payload}"),
    }
}

/// The POST body with `payload` appended (ZAP setPostPayload): a form body is
/// extended, anything else is replaced.
fn append_body(body: &str, is_form: bool, payload: &str) -> String {
    if body.is_empty() || !is_form {
        payload.to_string()
    } else {
        format!("{body}&{payload}")
    }
}

fn get_payload(cx: &Cx, payload: &str) -> Vec<u8> {
    let target = append_query(&base_path_query(cx), payload);
    with_request_line(cx.base_request(), "GET", &target)
}

fn post_payload(cx: &Cx, payload: &str) -> Vec<u8> {
    let is_form = header(cx.base_request(), "content-type")
        .is_some_and(|ct| ct.eq_ignore_ascii_case(FORM_CT));
    let body = String::from_utf8_lossy(split_head_body(cx.base_request()).1).into_owned();
    let new_body = append_body(&body, is_form, payload);
    let raw = with_request_line(cx.base_request(), "POST", &base_path_query(cx));
    let raw = set_header(&raw, "Content-Type", FORM_CT);
    with_body(&raw, new_body.as_bytes())
}

/// Sends the attack with the given method; a 400 that a safe payload does not
/// provoke means vulnerable. Returns the attack exchange when vulnerable.
async fn try_attack(cx: &Cx<'_>, is_get: bool) -> Option<Response> {
    let build = |p: &str| {
        if is_get {
            get_payload(cx, p)
        } else {
            post_payload(cx, p)
        }
    };
    let resp = cx.send(build(ATTACK)).await.ok()?;
    if !is_400(&resp) {
        return None;
    }
    let safe = cx.send(build(SAFE_PAYLOAD)).await.ok()?;
    (!is_400(&safe)).then_some(resp)
}

async fn run(cx: &Cx<'_>) {
    if is_400(cx.base_response()) || cx.stopped() {
        return;
    }
    for is_get in [true, false] {
        if cx.stopped() {
            return;
        }
        if let Some(resp) = try_attack(cx, is_get).await {
            cx.report(
                ALERT
                    .raise(None::<String>, request_line_of(&resp))
                    .payload(ATTACK),
                &resp,
            );
            return;
        }
    }
}

probe_rule!(Spring4Shell, "active/spring4shell", "Spring4Shell", zap: 40045, cwe: 78, wasc: 20, Injection, Page,
    ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn payload_targets() {
        assert_eq!(append_query("/a", ATTACK), format!("/a?{ATTACK}"));
        assert_eq!(append_query("/a?x=1", "p"), "/a?x=1&p");
        assert_eq!(append_body("x=1", true, "p"), "x=1&p");
        assert_eq!(append_body("x=1", false, "p"), "p");
    }

    #[tokio::test]
    async fn vulnerable_binder_is_found() {
        let f = scan_page(&Spring4Shell, "/greeting?name=x", |r| {
            if r.target.contains("classLoader") {
                resp(400, &[], "Bad Request")
            } else {
                html(200, "ok")
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn server_that_400s_everything_is_quiet() {
        let f = scan_page(&Spring4Shell, "/greeting?name=x", |_| {
            resp(400, &[], "Bad Request")
        })
        .await;
        assert!(f.is_empty());
    }
}
