//! Reflected Cross-Site Scripting (ZAP plugin 40012).
//!
//! Ported and adapted from OWASP ZAP's `CrossSiteScriptingScanRule`
//! (zap-extensions `ascanrules`, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/cross_site_scripting.rs` (Apache-2.0). It injects
//! a safe eye-catcher to find where a value reflects, works out the HTML
//! context, and sends a payload that would execute there; a finding is raised
//! only when the active payload reflects unescaped in a response a browser
//! renders as HTML.

use oxytalon_model::{Confidence, Location, Severity};

use crate::html::{self, Context};
use crate::probe::BoxFuture;
use crate::probe::Response;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::verify::{Proof, ProofKind};

pub(crate) const DESCRIPTION: &str = "Cross-site Scripting (XSS) is an attack technique that involves echoing attacker-supplied \
    code into a user's browser instance. When an attacker gets a user's browser to execute their code, the code runs \
    within the security context of the hosting web site, with the ability to read, modify and transmit any sensitive \
    data accessible by the browser.";
pub(crate) const SOLUTION: &str = "Phase: Architecture and Design. Use a vetted library or framework that does not allow this \
    weakness to occur or provides constructs that make it easier to avoid. For any data output to a web page, use the \
    appropriate output encoding for the context (HTML body, attribute, JavaScript, URL, CSS) on all non-alphanumeric \
    characters. Validate input against an allow list. Set session cookies HttpOnly.";
pub(crate) const REFERENCES: &[&str] = &[
    "https://owasp.org/www-community/attacks/xss/",
    "https://cwe.mitre.org/data/definitions/79.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "40012",
    name: "Cross Site Scripting (Reflected)",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 79,
    wasc: 8,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// ZAP's safe eye-catcher.
const EYE_CATCHER: &str = "0W45pz4p";

/// Active payloads whose bytes must survive into an HTML-rendered response.
const SCRIPT_PAYLOAD: &str = "<scrIpt>alert(1);</scRipt>";
const IMG_PAYLOAD: &str = "<img src=x onerror=prompt()>";
const SVG_PAYLOAD: &str = "<svg onload=alert(1)>";

pub struct CrossSiteScripting;

impl ActiveRule for CrossSiteScripting {
    fn id(&self) -> &'static str {
        "active/xss-reflected"
    }
    fn name(&self) -> &'static str {
        "Cross Site Scripting (Reflected)"
    }
    fn zap_plugin_id(&self) -> u32 {
        40012
    }
    fn cwe(&self) -> u32 {
        79
    }
    fn wasc(&self) -> u32 {
        8
    }
    fn category(&self) -> Category {
        Category::Xss
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move { run(cx).await })
    }
}

/// Whether the response renders as HTML (so a reflected script would run).
fn renders_as_html(resp: &Response) -> bool {
    let nosniff = resp
        .header("x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"));
    html::renders_as_html(&resp.content_type(), nosniff)
}

/// Payloads to try for a context, and the substring that must appear unescaped
/// for the payload to prove execution.
fn attacks(ctx: &Context) -> Vec<(String, String)> {
    let script = |prefix: &str| {
        [SCRIPT_PAYLOAD, IMG_PAYLOAD, SVG_PAYLOAD]
            .iter()
            .map(|p| (format!("{prefix}{p}"), (*p).to_string()))
            .collect::<Vec<_>>()
    };
    match ctx {
        Context::Text | Context::Tag => script(""),
        Context::Script => {
            // Close the script element, then inject.
            script("</scRipt>")
        }
        Context::Comment => script("-->"),
        Context::Attribute(q) => {
            let quote = if *q == '\0' {
                String::new()
            } else {
                q.to_string()
            };
            let mut out = Vec::new();
            // Break out of the attribute and the tag.
            for (p, needle) in script(&format!("{quote}>")) {
                out.push((p, needle));
            }
            // Or inject an event handler without leaving the tag.
            let handler = format!("{quote} onmouseover={quote}alert(1){quote} x={quote}");
            out.push((handler, "onmouseover=".to_string()));
            out
        }
    }
}

async fn run(cx: &Cx<'_>) {
    // A PUT often stores rather than reflects; ZAP skips it here.
    if cx.base_request().starts_with(b"PUT ") {
        return;
    }
    let value = cx.point().value.clone();

    // Find where (and whether) a safe value reflects.
    let (ctx, _probe_resp) = match reflect(cx, EYE_CATCHER).await {
        Some(r) => r,
        None => match reflect(cx, &format!("{value}{EYE_CATCHER}")).await {
            Some(r) => r,
            None => return,
        },
    };

    for (payload, needle) in attacks(&ctx) {
        if cx.stopped() {
            return;
        }
        let Ok(resp) = cx.send_payload(&payload).await else {
            continue;
        };
        if !renders_as_html(&resp) {
            continue;
        }
        // The active bytes must appear unescaped in the same kind of context.
        if let Some(found) = html::context_of(resp.body_str(), &needle)
            && executes(&found)
            && resp.body_str().contains(&needle)
        {
            let finding = ALERT
                .raise(Some(cx.point().label()), needle.clone())
                .payload(payload.clone())
                .confidence(Confidence::Medium)
                .location(Location::ResponseBody);
            let finding = match reflection_proof(&payload, &needle) {
                Some(p) => finding.proof(p),
                None => finding,
            };
            cx.report(finding, &resp);
            return;
        }
    }
}

/// How to re-test a reflection: the payload with a fresh canary in its
/// script call, which must come back unescaped with the active bytes.
fn reflection_proof(payload: &str, needle: &str) -> Option<Proof> {
    let call = ["alert(1)", "prompt()"]
        .into_iter()
        .find(|c| payload.contains(c))?;
    const CANARY_CALL: &str = "alert({canary})";
    let template = payload.replacen(call, CANARY_CALL, 1);
    let marker = if needle.contains(call) {
        needle.replacen(call, CANARY_CALL, 1)
    } else {
        // The handler payloads: from the needle to the end of the call.
        let start = template.find(needle)?;
        let end = template.find(CANARY_CALL)? + CANARY_CALL.len();
        template.get(start..end)?.to_string()
    };
    let mut p = Proof::new(ProofKind::Reflection {
        template,
        marker,
        stored: false,
    });
    p.payload = Some(payload.to_string());
    p.evidence = Some(needle.to_string());
    p.check().ok().map(|()| p)
}

/// Whether the payload, found in this context, would run.
fn executes(ctx: &Context) -> bool {
    matches!(ctx, Context::Text | Context::Script | Context::Tag)
}

/// Send `value` into the point and return the reflection context, if any.
async fn reflect(cx: &Cx<'_>, value: &str) -> Option<(Context, Response)> {
    let resp = cx.send_payload(value).await.ok()?;
    if !renders_as_html(&resp) {
        return None;
    }
    let ctx = html::context_of(resp.body_str(), value)?;
    Some((ctx, resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, ProbeError};

    #[test]
    fn reflection_proofs_put_a_canary_in_the_call() {
        let p = reflection_proof(SCRIPT_PAYLOAD, SCRIPT_PAYLOAD).unwrap();
        let ProofKind::Reflection {
            template, marker, ..
        } = &p.kind
        else {
            panic!("{p:?}");
        };
        assert_eq!(template, "<scrIpt>alert({canary});</scRipt>");
        assert_eq!(marker, template);
        let img = format!("\">{IMG_PAYLOAD}");
        let p = reflection_proof(&img, IMG_PAYLOAD).unwrap();
        let ProofKind::Reflection {
            template, marker, ..
        } = &p.kind
        else {
            panic!("{p:?}");
        };
        assert_eq!(template, "\"><img src=x onerror=alert({canary})>");
        assert_eq!(marker, "<img src=x onerror=alert({canary})>");
        // The handler payload: from the needle to the end of the call.
        let p = reflection_proof("' onmouseover='alert(1)' x='", "onmouseover=").unwrap();
        let ProofKind::Reflection { marker, .. } = &p.kind else {
            panic!("{p:?}");
        };
        assert_eq!(marker, "onmouseover='alert({canary})");
    }

    fn html_resp(body: &str) -> Response {
        let mut r = Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        );
        r.raw = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes();
        r
    }

    async fn scan_query(
        answer: impl Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync + 'static,
    ) -> usize {
        let raw = b"GET /s?q=hi HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let pts = points(&raw, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(answer);
        let base = html_resp("<p>hi</p>");
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        run(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn reflects_in_text_is_found() {
        let n = scan_query(|raw| {
            // The vulnerable app echoes the raw query value into the page.
            let target = crate::raw::target(raw);
            let q = target.split("q=").nth(1).unwrap_or("");
            let value = crate::encode::url_decode(q);
            Ok(html_resp(&format!("<p>You searched for {value}</p>")))
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn escaped_output_is_not_found() {
        let n = scan_query(|raw| {
            let target = crate::raw::target(raw);
            let q = target.split("q=").nth(1).unwrap_or("");
            let value = crate::encode::url_decode(q);
            let escaped = value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;");
            Ok(html_resp(&format!("<p>You searched for {escaped}</p>")))
        })
        .await;
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn attribute_breakout_is_found() {
        let n = scan_query(|raw| {
            let target = crate::raw::target(raw);
            let q = target.split("q=").nth(1).unwrap_or("");
            let value = crate::encode::url_decode(q);
            // Reflected into an attribute value with '<', '>' and '"' escaped.
            let v = value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;");
            Ok(html_resp(&format!("<input value=\"{v}\">")))
        })
        .await;
        // The quote is escaped, so neither the tag breakout nor an event-handler
        // injection can leave the attribute value: no finding.
        assert_eq!(n, 0);

        let n = scan_query(|raw| {
            let target = crate::raw::target(raw);
            let q = target.split("q=").nth(1).unwrap_or("");
            let value = crate::encode::url_decode(q);
            Ok(html_resp(&format!("<input value=\"{value}\">")))
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn json_response_is_not_found() {
        let n = scan_query(|raw| {
            let target = crate::raw::target(raw);
            let q = target.split("q=").nth(1).unwrap_or("");
            let value = crate::encode::url_decode(q);
            let mut r = Response::new(
                200,
                vec![("Content-Type".into(), "application/json".into())],
                format!("{{\"q\":\"{value}\"}}").into_bytes(),
            );
            r.raw = r.body.clone();
            Ok(r)
        })
        .await;
        assert_eq!(n, 0);
    }
}
