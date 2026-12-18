//! Stored (persistent) Cross-Site Scripting.
//!
//! Adapted from OWASP ZAP's `PersistentXSS…ScanRule` family (zap-extensions
//! `ascanrules`, plugin 40014, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/persistent_xss.rs` (Apache-2.0).
//!
//! brainproxy's rule spiders the site and tracks where a submitted marker shows
//! up (source/sink across pages). OxyTalon's active engine has no crawl or
//! cross-page sink store, so this is a **same-URL** persistence check: it
//! injects a unique HTML-breakout marker at a parameter, re-requests the page,
//! and reports when the marker comes back unescaped in a response a browser
//! renders as HTML (or, Low, in a JSON or non-HTML response). It cannot see a
//! value stored on *one* page and shown on *another*; such cases are a known
//! gap of the port.
//!
//! **Intrusive**: submitting the payload may store it on the server.

use oxytalon_model::{Confidence, Location, Severity};

use crate::html::renders_as_html;
use crate::rule::{AlertDef, Cx};
use crate::rules::xss::{DESCRIPTION, REFERENCES, SOLUTION};
use crate::util::rand_u64;
use crate::verify::{Proof, ProofKind};

static HTML_ALERT: AlertDef = AlertDef {
    alert_ref: "40014-1",
    name: "Cross Site Scripting (Persistent)",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 79,
    wasc: 8,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static JSON_ALERT: AlertDef = AlertDef {
    alert_ref: "40014-2",
    name: "Cross Site Scripting Weakness (Persistent in JSON Response)",
    severity: Severity::Low,
    confidence: Confidence::Low,
    cwe: 79,
    wasc: 8,
    description: "An XSS attack was found in a JSON response, this might leave content consumers vulnerable to \
        attack if they don't appropriately handle the data.",
    solution: SOLUTION,
    references: REFERENCES,
};

static NOT_HTML_ALERT: AlertDef = AlertDef {
    alert_ref: "40014-3",
    name: "Cross Site Scripting (Persistent)",
    severity: Severity::Low,
    confidence: Confidence::Low,
    cwe: 79,
    wasc: 8,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 3] = [&HTML_ALERT, &JSON_ALERT, &NOT_HTML_ALERT];

fn nosniff(resp: &crate::probe::Response) -> bool {
    resp.header("x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"))
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() {
        return;
    }
    // A unique marker as an HTML breakout that would run as a script.
    let marker = format!("oxss{:08x}", rand_u64() as u32);
    let payload = format!("'\"><script>{marker}</script>");
    let probe = format!("<script>{marker}</script>");

    // Submit the payload, then re-request the page to see whether it stuck.
    let Ok(_submit) = cx.send_payload(&payload).await else {
        return;
    };
    if cx.stopped() {
        return;
    }
    let Ok(resp) = cx.send(cx.base_request().to_vec()).await else {
        return;
    };
    if !resp.body_str().contains(&probe) {
        return;
    }
    let ct = resp.content_type();
    let alert = if renders_as_html(&ct, nosniff(&resp)) {
        &HTML_ALERT
    } else if ct.contains("json") {
        &JSON_ALERT
    } else {
        &NOT_HTML_ALERT
    };
    let f = alert
        .raise(Some(cx.point().label()), probe.clone())
        .proof(stored_proof(&payload, &probe, &marker))
        .payload(payload)
        .location(Location::ResponseBody)
        .other_info(
            "The payload was stored at this parameter and came back unescaped when the page was requested again \
             (same-URL persistence).",
        );
    cx.report(f, &resp);
}

/// A fresh marker in the payload's shape must show on the page asked for
/// again: a generic proof would send the original value as its control and
/// find the payload still stored there, refuting a real finding.
fn stored_proof(payload: &str, probe: &str, marker: &str) -> Proof {
    let mut p = Proof::new(ProofKind::Reflection {
        template: payload.replace(marker, "{canary}"),
        marker: probe.replace(marker, "{canary}"),
        stored: true,
    });
    p.payload = Some(payload.to_string());
    p.evidence = Some(probe.to_string());
    p
}

probe_rule!(StoredXss, "active/stored-xss", "Cross Site Scripting (Persistent)", zap: 40014, cwe: 79, wasc: 8,
    Xss, Param, ALERTS, run, intrusive: true);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;
    use crate::rule::ActiveRule;
    use std::sync::{Arc, Mutex};

    async fn scan_rule(stores: bool, ct: &'static str) -> usize {
        let raw = b"GET /guestbook?comment=hi HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query && p.name == "comment")
            .unwrap();
        let stored: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let s2 = stored.clone();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(
                t.split("comment=")
                    .nth(1)
                    .unwrap_or("")
                    .split('&')
                    .next()
                    .unwrap_or(""),
            );
            if !v.is_empty() && v != "hi" {
                // A submission: keep it (unescaped) if this app stores it.
                if stores {
                    *s2.lock().unwrap() = v.clone();
                }
                return Ok(Response::new(
                    200,
                    vec![("Content-Type".into(), ct.into())],
                    b"thanks".to_vec(),
                ));
            }
            // A plain view of the page shows whatever was stored.
            let body = format!("<html><body>{}</body></html>", s2.lock().unwrap());
            Ok(Response::new(
                200,
                vec![("Content-Type".into(), ct.into())],
                body.into_bytes(),
            ))
        });
        let base = Response::new(
            200,
            vec![("Content-Type".into(), ct.into())],
            b"<html></html>".to_vec(),
        );
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        StoredXss.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn persisted_payload_is_found() {
        assert_eq!(scan_rule(true, "text/html").await, 1);
    }

    #[tokio::test]
    async fn escaped_or_dropped_is_quiet() {
        assert_eq!(scan_rule(false, "text/html").await, 0);
    }

    #[test]
    fn the_proof_asks_for_the_page_again() {
        let p = stored_proof(
            "'\"><script>oxss1</script>",
            "<script>oxss1</script>",
            "oxss1",
        );
        assert_eq!(
            p.kind,
            ProofKind::Reflection {
                template: "'\"><script>{canary}</script>".into(),
                marker: "<script>{canary}</script>".into(),
                stored: true,
            }
        );
        assert!(p.check().is_ok());
    }

    #[test]
    fn rule_is_intrusive() {
        assert!(StoredXss.intrusive());
    }
}
