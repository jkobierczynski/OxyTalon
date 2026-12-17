//! Spring Boot Actuator information leak.
//!
//! Ported from OWASP ZAP's `SpringActuatorScanRule` (zap-extensions
//! `ascanrules`, plugin 40042, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/spring_actuator.rs` (Apache-2.0).

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{NotFound, base_path, request_for};
use crate::raw::set_header;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40042",
    name: "Spring Actuator Information Leak",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 215,
    wasc: 13,
    description: "Spring Actuator for Health is enabled and may reveal sensitive information about this application. \
        Spring Actuators can be used for real monitoring purposes, but should be used with caution as to not expose \
        too much information about the application or the infrastructure running it.",
    solution: "Disable the Health Actuators and other actuators, or restrict them to administrative users.",
    references: &["https://docs.spring.io/spring-boot/api/rest/actuator/index.html#overview"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ENDPOINTS: [&str; 1] = ["actuator/health"];

static CONTENT_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"application/vnd\.spring-boot\.actuator\.v[0-9]\+json|application/json").unwrap()
});
static JSON_PAYLOAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)\{.*:.*\}").unwrap());

/// ZAP's actuator `generatePath`: cuts at the *last* '/' of a non-directory base.
fn generate_path(base_path: &str, endpoint: &str) -> String {
    if base_path.contains('/') {
        if base_path.ends_with('/') {
            format!("{base_path}{endpoint}")
        } else {
            format!(
                "{}/{endpoint}",
                &base_path[..base_path.rfind('/').unwrap_or(0)]
            )
        }
    } else {
        format!("{base_path}/{endpoint}")
    }
}

fn matches(content_type: &str, body: &str) -> bool {
    CONTENT_TYPE.is_match(content_type) && JSON_PAYLOAD.is_match(body)
}

async fn run(cx: &Cx<'_>) {
    let base = base_path(cx);
    let not_found = NotFound::learn(cx).await;
    for endpoint in ENDPOINTS {
        let path = generate_path(&base, endpoint);
        // ZAP sends the same path twice with different Accept-Encoding values.
        for encoding in [None, Some("application/json")] {
            if cx.stopped() {
                return;
            }
            let mut req = request_for(cx, "GET", &path);
            if let Some(enc) = encoding {
                req = set_header(&req, "Accept-Encoding", enc);
            }
            let Ok(resp) = cx.send(req).await else {
                continue;
            };
            let ct = resp.content_type();
            if !ct.is_empty() && not_found.page_200(&resp) && matches(&ct, resp.body_str()) {
                let evidence: String = resp.body_str().chars().take(100).collect();
                cx.report(
                    ALERT
                        .raise(None::<String>, evidence)
                        .payload(path.clone())
                        .proof(crate::verify::Proof::new(
                            crate::verify::ProofKind::Content {
                                signature: JSON_PAYLOAD.as_str().to_string(),
                            },
                        )),
                    &resp,
                );
                break;
            }
        }
    }
}

probe_rule!(SpringActuator, "active/spring-actuator", "Spring Actuator Information Leak", zap: 40042, cwe: 215,
    wasc: 13, Disclosure, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(generate_path("/", "actuator/health"), "/actuator/health");
        assert_eq!(
            generate_path("/app/x", "actuator/health"),
            "/app/actuator/health"
        );
    }

    #[tokio::test]
    async fn health_endpoint_is_found() {
        let f = scan_page(&SpringActuator, "/", |r| {
            if r.path() == "/actuator/health" {
                resp(
                    200,
                    &[("Content-Type", "application/json")],
                    "{\"status\":\"UP\"}",
                )
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn json_catch_all_is_quiet() {
        // Every path gives the same JSON: the soft-404 check rules it out.
        let f = scan_page(&SpringActuator, "/", |_| {
            resp(
                200,
                &[("Content-Type", "application/json")],
                "{\"error\":\"not found\"}",
            )
        })
        .await;
        assert!(f.is_empty());
    }
}
