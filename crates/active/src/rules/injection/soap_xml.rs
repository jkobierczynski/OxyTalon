//! SOAP / XML injection.
//!
//! Ported from OWASP ZAP's `SOAPXMLInjectionActiveScanRule` (zap-extensions
//! `soap` add-on, plugin 90029, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/soap_xml_injection.rs` (Apache-2.0).
//!
//! For each element value in the Body of a recorded SOAP request: a request
//! with the value changed, and one that closes the element and opens a second
//! of the same name with the changed value (sent unescaped). If the server
//! answers the injection exactly as it answers the changed value (and not the
//! original), it read the injected element (high). An answer that is no longer
//! SOAP is reported at low.

use oxytalon_model::{Confidence, Severity};

use crate::points::PointKind;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

const DESC: &str = "Some XML injected code has been interpreted by the server.";
const SOLN: &str = "Use a detailed description of SOAP attributes in the WSDL file.";
const REFS: &[&str] = &["https://cwe.mitre.org/data/definitions/91.html"];

static HIGH_ALERT: AlertDef = AlertDef {
    alert_ref: "90029",
    name: "SOAP XML Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 91,
    wasc: 0,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static LOW_ALERT: AlertDef = AlertDef {
    alert_ref: "90029-2",
    name: "SOAP XML Injection",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    cwe: 91,
    wasc: 0,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static ALERTS: [&AlertDef; 2] = [&HIGH_ALERT, &LOW_ALERT];

const SOAP_11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP_12: &str = "http://www.w3.org/2003/05/soap-envelope";

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Whether `body` is a SOAP envelope: a SOAP namespace is declared and the root
/// element (after any declaration or comment) is an `Envelope`.
fn is_soap(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    if !(text.contains(SOAP_11) || text.contains(SOAP_12)) {
        return false;
    }
    let mut rest = text.trim_start_matches('\u{feff}');
    loop {
        rest = rest.trim_start();
        let skip = [("<?", "?>"), ("<!--", "-->")]
            .into_iter()
            .find(|(open, _)| rest.starts_with(open));
        match skip {
            Some((_, close)) => match rest.find(close) {
                Some(i) => rest = &rest[i + close.len()..],
                None => return false,
            },
            None => break,
        }
    }
    let Some(tag) = rest.strip_prefix('<') else {
        return false;
    };
    let name = tag
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()
        .unwrap_or("");
    local(name) == "Envelope"
}

/// The element a point names, if it is an element in the SOAP Body.
fn body_element(point_name: &str) -> Option<&str> {
    let segments: Vec<&str> = point_name.split('.').collect();
    let last = *segments.last()?;
    if last.starts_with('@') {
        return None;
    }
    let in_body = segments
        .iter()
        .rev()
        .skip(1)
        .any(|s| local(s.split('[').next().unwrap_or(s)) == "Body");
    in_body.then(|| last.split('[').next().unwrap_or(last))
}

pub struct SoapXmlInjection;

impl ActiveRule for SoapXmlInjection {
    fn id(&self) -> &'static str {
        "active/soap-xml-injection"
    }
    fn name(&self) -> &'static str {
        "SOAP XML Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90029
    }
    fn cwe(&self) -> u32 {
        91
    }
    fn wasc(&self) -> u32 {
        0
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
            let point = cx.point();
            if point.kind != PointKind::Xml {
                return;
            }
            let Some(element) = body_element(&point.name) else {
                return;
            };
            let (_, body) = crate::raw::split_head_body(cx.base_request());
            if !is_soap(body) {
                return;
            }
            let label = point.label();
            let modified = format!("{}_modified", point.value);
            let attack = format!("{}</{element}><{element}>{modified}", point.value);
            let Ok(changed) = cx.send_payload(&modified).await else {
                return;
            };
            if cx.stopped() {
                return;
            }
            let Ok(injected) = cx.send_payload_raw(&attack).await else {
                return;
            };
            let version = if crate::raw::header(cx.base_request(), "soapaction").is_some() {
                "1.1"
            } else {
                "1.2"
            };
            if !is_soap(&injected.body) {
                let info = format!(
                    "Response does not have SOAP format after XML Injection attack. SOAP version {version}."
                );
                let finding = LOW_ALERT
                    .raise(Some(label), "")
                    .payload(attack)
                    .other_info(info);
                cx.report(finding, &injected);
            } else if injected.body == changed.body && changed.body != cx.base_response().body {
                let info = format!(
                    "Response content has been altered after XML Injection attack. SOAP version {version}."
                );
                cx.report(
                    HIGH_ALERT
                        .raise(Some(label), "")
                        .payload(attack)
                        .other_info(info),
                    &injected,
                );
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::split_head_body;

    fn envelope(inner: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"{SOAP_11}\"><soap:Body><getUser><name>{inner}</name>\
             </getUser></soap:Body></soap:Envelope>"
        )
    }

    fn names(body: &str) -> Vec<String> {
        body.split("<name>")
            .skip(1)
            .filter_map(|s| s.split("</name>").next())
            .map(str::to_string)
            .collect()
    }

    fn soap_req(body: &str) -> Vec<u8> {
        format!(
            "POST /svc HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn xml_resp(user: &str) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "text/xml".into())],
            envelope(&format!("user {user}")).into_bytes(),
        )
    }

    async fn scan_with(lax: bool) -> (usize, String) {
        let raw = soap_req(&envelope("alice"));
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Xml && p.value == "alice")
            .expect("xml point");
        let probe = FakeProbe::new(move |raw| {
            let (_, body) = split_head_body(raw);
            let body = String::from_utf8_lossy(body);
            let user = if lax {
                // Concatenates and reads the LAST <name>: the injection is read.
                names(&body).last().cloned().unwrap_or_default()
            } else {
                names(&body).concat()
            };
            Ok(xml_resp(&user))
        });
        let base = xml_resp("alice");
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        SoapXmlInjection.scan(&cx).await;
        let findings = cx.take_findings();
        let payload = findings
            .first()
            .map(|f| f.payload.clone())
            .unwrap_or_default();
        (findings.len(), payload)
    }

    #[tokio::test]
    async fn lax_parser_reads_the_injection() {
        let (n, payload) = scan_with(true).await;
        assert_eq!(n, 1);
        assert_eq!(payload, "alice</name><name>alice_modified");
    }

    #[tokio::test]
    async fn strict_parser_is_quiet() {
        let (n, _) = scan_with(false).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn soap_shapes() {
        assert!(is_soap(envelope("x").as_bytes()));
        assert!(!is_soap(b"<html><body>no</body></html>"));
        assert_eq!(
            body_element("soap:Envelope.soap:Body.getUser.name"),
            Some("name")
        );
        assert_eq!(body_element("soap:Envelope.soap:Header.token"), None);
        assert_eq!(body_element("soap:Envelope.soap:Body.getUser.@id"), None);
    }
}
