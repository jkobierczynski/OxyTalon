//! SOAP action spoofing.
//!
//! Ported from OWASP ZAP's `SOAPActionSpoofingActiveScanRule` (zap-extensions
//! `soap`, plugin 90026, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/soap_action_spoofing.rs` (Apache-2.0).
//!
//! On a recorded SOAP 1.1 request (a `SOAPAction` header and an envelope with a
//! body), resends the same envelope with an empty `SOAPAction` and a made-up
//! one. An answer with the same body elements and no fault means the header is
//! ignored and the service goes by the body alone. As brainproxy: without a
//! WSDL the port cannot spoof to another named operation, so it only reports
//! the "SOAPAction ignored" case.

use oxytalon_model::{Confidence, Severity};

use crate::raw::{header, set_header, split_head_body};
use crate::rule::{AlertDef, Cx};
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "90026",
    name: "SOAP Action Spoofing",
    severity: Severity::Info,
    confidence: Confidence::Medium,
    cwe: 451,
    wasc: 0,
    description: "An unintended SOAP operation was executed by the server.",
    solution: "If not required, the SOAPAction attribute should be disabled. If needed, the operation within the \
        SOAPAction and the SOAP body should always be compared before executing any operation. Any mismatch should be \
        regarded as an attack.",
    references: &[
        "https://www.nds.ruhr-uni-bochum.de/media/nds/veroeffentlichungen/2012/07/11/camera-ready.pdf",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];
async fn run(cx: &Cx<'_>) {
    let Some(original) = header(cx.base_request(), "soapaction") else {
        return;
    };
    let original = original.trim().to_string();
    let body = String::from_utf8_lossy(split_head_body(cx.base_request()).1).into_owned();
    if body_elements(&body).is_none() {
        return;
    }
    let Some(expected) = body_elements(cx.base_response().body_str()).filter(|e| !is_fault(e))
    else {
        return;
    };
    let quoted = original.starts_with('"');
    let random = format!("urn:oxytalon:{:016x}", rand_u64());
    for spoofed in [String::new(), random] {
        if cx.stopped() {
            return;
        }
        let value = if quoted {
            format!("\"{spoofed}\"")
        } else {
            spoofed
        };
        let Ok(resp) = cx
            .send(set_header(cx.base_request(), "SOAPAction", &value))
            .await
        else {
            continue;
        };
        if body_elements(resp.body_str()).as_ref() == Some(&expected) {
            let info = format!(
                "The SOAPAction header has been ignored. SOAP version 1.1\nOriginal SOAP Action: {original}\n\
                 Spoofed SOAP Action: {value}\nThe server answered as it answered the original action, so it goes by \
                 the SOAP body and not the header. Without a WSDL, the scan can't name another operation to spoof to: \
                 check by hand whether a gateway or filter in front of the service allows or routes requests by \
                 SOAPAction."
            );
            cx.report(
                ALERT
                    .raise(Some("SOAPAction".to_string()), "")
                    .payload(value)
                    .other_info(info),
                &resp,
            );
            return;
        }
    }
}

probe_rule!(SoapActionSpoofing, "active/soap-action-spoofing", "SOAP Action Spoofing", zap: 90026, cwe: 451,
    wasc: 0, Injection, Page, ALERTS, run);

/// Whether the SOAP body's elements are a fault.
fn is_fault(elements: &[String]) -> bool {
    elements.iter().any(|e| e.eq_ignore_ascii_case("fault"))
}
/// The local names of the SOAP body's child elements, in order, when `xml` is a SOAP envelope
/// with a body; None otherwise (no envelope, or an empty body).
fn body_elements(xml: &str) -> Option<Vec<String>> {
    let mut depth = 0usize;
    let mut body_depth = None;
    let mut seen_envelope = false;
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let end = rest.find('>')?;
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let closing = tag.starts_with('/');
        let self_closing = tag.ends_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if closing {
            if body_depth == Some(depth) {
                break;
            }
            depth = depth.saturating_sub(1);
            continue;
        }
        depth += 1;
        match body_depth {
            None if depth == 1 && local == "Envelope" => seen_envelope = true,
            None if seen_envelope && depth == 2 && local == "Body" => body_depth = Some(depth),
            Some(b) if depth == b + 1 => out.push(local.to_string()),
            _ => {}
        }
        if self_closing {
            if body_depth == Some(depth) {
                break;
            }
            depth -= 1;
        }
    }
    (body_depth.is_some() && !out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const ENVELOPE: &str =
        "<soap:Envelope><soap:Body><getUser><id>1</id></getUser></soap:Body></soap:Envelope>";

    fn soap_request() -> Vec<u8> {
        format!(
            "POST /svc HTTP/1.1\r\nHost: h\r\nSOAPAction: \"urn:getUser\"\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{ENVELOPE}",
            ENVELOPE.len()
        )
        .into_bytes()
    }

    #[test]
    fn body_parsing() {
        assert_eq!(body_elements(ENVELOPE).unwrap(), ["getUser"]);
        assert!(body_elements("<html>no soap</html>").is_none());
        assert!(is_fault(
            &body_elements("<soap:Envelope><soap:Body><soap:Fault/></soap:Body></soap:Envelope>")
                .unwrap()
        ));
    }

    #[tokio::test]
    async fn ignored_action_is_found() {
        let (f, _) = run_with(
            &SoapActionSpoofing,
            soap_request(),
            resp(200, &[("Content-Type", "text/xml")], ENVELOPE),
            crate::policy::Strength::Medium,
            |_| resp(200, &[("Content-Type", "text/xml")], ENVELOPE),
        )
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn checked_action_is_quiet() {
        let fault = "<soap:Envelope><soap:Body><soap:Fault><faultstring>bad action</faultstring></soap:Fault></soap:Body></soap:Envelope>";
        let (f, _) = run_with(
            &SoapActionSpoofing,
            soap_request(),
            resp(200, &[("Content-Type", "text/xml")], ENVELOPE),
            crate::policy::Strength::Medium,
            move |_| resp(500, &[("Content-Type", "text/xml")], fault),
        )
        .await;
        assert!(f.is_empty());
    }
}
