//! Parameter tampering.
//!
//! Ported from OWASP ZAP's `ParameterTamperScanRule` (zap-extensions
//! `ascanrules`, plugin 40008, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/parameter_tamper.rs` (Apache-2.0).
//!
//! Sends empty and odd values (and a request with the parameter removed) and
//! looks for a Java stack trace or a database/VBScript error page that the
//! normal response does not have. ZAP's first attack drops the parameter
//! entirely; the insertion-point API cannot remove a value, so [`remove_point`]
//! rebuilds that request locally for query/form/JSON/cookie points and empties
//! the value for the rest.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use crate::points::{self, InsertionPoint, PointKind};
use crate::probe::{BoxFuture, Response};
use crate::raw::{request_line, split_head_body, update_content_length};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40008",
    name: "Parameter Tampering",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 472,
    wasc: 20,
    description: "Parameter manipulation caused an error page or Java stack trace to be displayed. This indicated lack \
        of exception handling and potential areas for further exploit.",
    solution: "Identify the cause of the error and fix it. Do not trust client side input and enforce a tight check in \
        the server side. Besides, catch the exception properly. Use a generic 500 error page for internal server \
        error.",
    references: &[],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// None = remove the parameter.
const PARAM_LIST: [Option<&str>; 6] = [None, Some(""), Some("@"), Some("+"), Some("\0"), Some("|")];

const MARKER: &str = "oxytalonRemoveMe7f3a";

fn re(p: &str) -> Regex {
    // ZAP's PATTERN_PARAM: CASE_INSENSITIVE | MULTILINE.
    Regex::new(&format!("(?im){p}")).unwrap()
}

static JAVA1: LazyLock<Regex> = LazyLock::new(|| re(r"javax\.servlet\.\S+"));
static JAVA2: LazyLock<Regex> = LazyLock::new(|| re(r"invoke.+exception|exception.+invoke"));
static OTHERS: LazyLock<[Regex; 6]> = LazyLock::new(|| {
    [
        re(r"Microsoft(?:\s|&nbsp)+VBScript(?:\s|&nbsp)+error"),
        re(r"Microsoft OLE DB Provider for ODBC Drivers.*error"),
        re(r"ODBC.*Drivers.*error"),
        re(r"Microsoft JET Database Engine.*error"),
        re(r"(Apache Tomcat).*(Caused by:|HTTP Status 500 - Internal Server Error)"),
        re(r" on line <b>"),
    ]
});

/// ZAP's `checkResult` pattern half: (evidence, confidence).
fn error_evidence(body: &str) -> Option<(String, Confidence)> {
    if let Some(m) = JAVA1.find(body)
        && JAVA2.is_match(body)
    {
        return Some((m.as_str().to_string(), Confidence::Medium));
    }
    OTHERS
        .iter()
        .find_map(|r| r.find(body))
        .map(|m| (m.as_str().to_string(), Confidence::Low))
}

fn drop_pair(pairs: &str) -> String {
    pairs
        .split('&')
        .filter(|p| p.split_once('=').map(|(_, v)| v) != Some(MARKER))
        .collect::<Vec<_>>()
        .join("&")
}

fn remove_json(v: &mut serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(m) => {
            if let Some(k) = m
                .iter()
                .find(|(_, x)| x.as_str() == Some(MARKER))
                .map(|(k, _)| k.clone())
            {
                m.remove(&k);
                return true;
            }
            m.values_mut().any(remove_json)
        }
        serde_json::Value::Array(a) => {
            if let Some(i) = a.iter().position(|x| x.as_str() == Some(MARKER)) {
                a.remove(i);
                return true;
            }
            a.iter_mut().any(remove_json)
        }
        _ => false,
    }
}

/// The request without the parameter at `point`. Query/form/JSON/cookie points
/// are rebuilt with the pair dropped; everything else is emptied.
pub(crate) fn remove_point(raw: &[u8], point: &InsertionPoint) -> Vec<u8> {
    match point.kind {
        PointKind::Query | PointKind::Form | PointKind::Json | PointKind::Cookie => {}
        _ => return points::inject(raw, point, "", false),
    }
    let marked = points::inject(raw, point, MARKER, false);
    let (head, body) = split_head_body(&marked);
    let mut head = String::from_utf8_lossy(head).into_owned();
    let mut body = body.to_vec();
    match point.kind {
        PointKind::Query => {
            let line_end = head.find("\r\n").unwrap_or(head.len());
            let (m, t, v) = request_line(&head[..line_end]);
            let (m, v) = (m.to_string(), v.to_string());
            let new_target = match t.split_once('?') {
                Some((p, q)) => {
                    let q = drop_pair(q);
                    if q.is_empty() {
                        p.to_string()
                    } else {
                        format!("{p}?{q}")
                    }
                }
                None => t.to_string(),
            };
            head.replace_range(..line_end, &format!("{m} {new_target} {v}"));
        }
        PointKind::Form => body = drop_pair(&String::from_utf8_lossy(&body)).into_bytes(),
        PointKind::Json => {
            if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&body) {
                remove_json(&mut v);
                body = serde_json::to_vec(&v).unwrap_or(body);
            }
        }
        PointKind::Cookie => {
            let lines: Vec<String> = head
                .trim_end_matches("\r\n")
                .split("\r\n")
                .map(|l| match l.split_once(':') {
                    Some((k, v)) if k.trim().eq_ignore_ascii_case("cookie") => {
                        let kept: Vec<&str> = v
                            .split(';')
                            .map(str::trim)
                            .filter(|c| c.split_once('=').map(|(_, x)| x) != Some(MARKER))
                            .collect();
                        format!("{k}: {}", kept.join("; "))
                    }
                    _ => l.to_string(),
                })
                .collect();
            head = format!("{}\r\n\r\n", lines.join("\r\n"));
        }
        _ => unreachable!(),
    }
    update_content_length(&[head.as_bytes(), &body].concat())
}

pub struct ParameterTamper;

impl ActiveRule for ParameterTamper {
    fn id(&self) -> &'static str {
        "active/parameter-tamper"
    }
    fn name(&self) -> &'static str {
        "Parameter Tampering"
    }
    fn zap_plugin_id(&self) -> u32 {
        40008
    }
    fn cwe(&self) -> u32 {
        472
    }
    fn wasc(&self) -> u32 {
        20
    }
    fn category(&self) -> Category {
        Category::Injection
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(normal) = cx.send(cx.base_request().to_vec()).await else {
                return;
            };
            if normal.status != 200 {
                return;
            }
            let normal_body = normal.body_str().to_string();
            for attack in PARAM_LIST {
                if cx.stopped() {
                    return;
                }
                let req = match attack {
                    None => remove_point(cx.base_request(), cx.point()),
                    Some(v) => points::inject(cx.base_request(), cx.point(), v, true),
                };
                let Ok(resp) = cx.send(req).await else {
                    continue;
                };
                if check_result(cx, &resp, attack.unwrap_or(""), &normal_body) {
                    return;
                }
            }
        })
    }
}

fn check_result(cx: &Cx, resp: &Response, attack: &str, normal: &str) -> bool {
    if resp.status != 200 && resp.status != 500 {
        return false;
    }
    // The parameter has no effect on the output.
    if resp.body_str() == normal {
        return false;
    }
    let Some((evidence, confidence)) = error_evidence(resp.body_str()) else {
        return false;
    };
    cx.report(
        ALERT
            .raise(Some(cx.point().label()), evidence)
            .payload(attack)
            .confidence(confidence),
        resp,
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::FakeProbe;
    use crate::raw::target;

    #[test]
    fn error_patterns() {
        let java = "javax.servlet.ServletException: x\n at Method.invoke(..) threw exception";
        assert_eq!(
            error_evidence(java),
            Some(("javax.servlet.ServletException:".into(), Confidence::Medium))
        );
        assert_eq!(
            error_evidence("Parse error in <b>x.php</b> on line <b>3</b>")
                .unwrap()
                .1,
            Confidence::Low
        );
        assert!(error_evidence("javax.servlet.Foo only").is_none());
        assert!(error_evidence("all fine").is_none());
    }

    #[test]
    fn removes_parameters() {
        let raw = b"POST /p?a=1&b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=1; t=2\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nc=3&d=4".to_vec();
        let opts = PointOptions {
            cookies: true,
            graphql: false,
            ..Default::default()
        };
        let pts = points(&raw, &opts);
        let by = |kind: PointKind, name: &str| {
            pts.iter()
                .find(|p| p.kind == kind && p.name == name)
                .cloned()
                .unwrap()
        };
        let q = String::from_utf8(remove_point(&raw, &by(PointKind::Query, "a"))).unwrap();
        assert!(q.starts_with("POST /p?b=2 HTTP/1.1\r\n"), "{q}");
        let f = String::from_utf8(remove_point(&raw, &by(PointKind::Form, "c"))).unwrap();
        assert!(
            f.ends_with("\r\n\r\nd=4") && f.contains("Content-Length: 3\r\n"),
            "{f}"
        );
        let c = String::from_utf8(remove_point(&raw, &by(PointKind::Cookie, "s"))).unwrap();
        assert!(c.contains("Cookie: t=2\r\n"), "{c}");

        let json = b"POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"a\":1,\"b\":[2]}".to_vec();
        let jp = points(&json, &PointOptions::default());
        let ap = jp
            .iter()
            .find(|p| p.kind == PointKind::Json && p.name == "a")
            .cloned()
            .unwrap();
        let out = String::from_utf8(remove_point(&json, &ap)).unwrap();
        assert!(out.ends_with("{\"b\":[2]}"), "{out}");
    }

    async fn scan_rule(
        answer: impl Fn(&str) -> Response + Send + Sync + 'static,
    ) -> (usize, Confidence) {
        let raw = b"GET /s?q=hi HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query && p.name == "q")
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = match t.split_once('?') {
                Some((_, q)) if q.contains("q=") => crate::encode::url_decode(
                    q.split("q=")
                        .nth(1)
                        .unwrap_or("")
                        .split('&')
                        .next()
                        .unwrap_or(""),
                ),
                // Query parameter removed entirely.
                _ => "\u{1}removed".to_string(),
            };
            Ok(answer(&v))
        });
        let base = Response::new(200, vec![], b"normal".to_vec());
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        ParameterTamper.scan(&cx).await;
        let fs = cx.take_findings();
        let conf = fs.first().map(|f| f.confidence).unwrap_or(Confidence::High);
        (fs.len(), conf)
    }

    #[tokio::test]
    async fn stack_trace_on_empty_is_found() {
        let (n, conf) = scan_rule(|v| {
            if v.is_empty() {
                Response::new(
                    500,
                    vec![],
                    b"javax.servlet.ServletException\n at x.invoke() threw an exception".to_vec(),
                )
            } else {
                Response::new(200, vec![], b"normal".to_vec())
            }
        })
        .await;
        assert_eq!(n, 1);
        assert_eq!(conf, Confidence::Medium);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let (n, _) = scan_rule(|_| Response::new(200, vec![], b"normal".to_vec())).await;
        assert_eq!(n, 0);
    }
}
