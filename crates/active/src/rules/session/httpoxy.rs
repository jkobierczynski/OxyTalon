//! httpoxy (CGI `Proxy:` header), out-of-band.
//!
//! Ported from OWASP ZAP's `HttPoxyScanRule` (zap-extensions `ascanrulesBeta`,
//! plugin 10107, Apache-2.0). A CGI environment turns the request `Proxy:`
//! header into the `HTTP_PROXY` variable, which some HTTP client libraries use
//! as their upstream proxy. The rule sends a `Proxy:` header pointing at a
//! unique out-of-band host; if the application then makes an outbound request,
//! it connects through that host and the callback is proof (httpoxy,
//! CVE-2016-5385 and related). Needs OAST configured.

use oxytalon_model::{Confidence, Severity};

use super::super::common::{kinds_note, oob_proof};
use crate::probe::BoxFuture;
use crate::raw::set_header;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10107",
    name: "httpoxy - Proxy Header Misconfiguration",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 441,
    wasc: 20,
    description: "The application appears to use the request `Proxy:` header as its outbound HTTP proxy (the CGI \
        `HTTP_PROXY` namespace collision, \"httpoxy\"). An attacker can set `Proxy:` to a host they control and \
        intercept or redirect the server's outbound requests.",
    solution: "Strip the `Proxy` request header at the edge, and do not read HTTP_PROXY in CGI/FastCGI applications. \
        Upgrade affected HTTP client libraries and language runtimes.",
    references: &[
        "https://httpoxy.org/",
        "https://nvd.nist.gov/vuln/detail/CVE-2016-5385",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

async fn scan(cx: &Cx<'_>) {
    let Some(oast) = cx.oast() else {
        return;
    };
    if cx.stopped() {
        return;
    }
    let Ok(probe) = oast.register().await else {
        return;
    };
    // The Proxy value is host:port; the app would connect to it as a proxy.
    let proxy = format!("http://{}:80/", probe.host);
    let req = set_header(cx.base_request(), "Proxy", &proxy);
    let Ok(resp) = cx.send(req).await else {
        return;
    };
    let note = "The request carried a Proxy header pointing at an out-of-band host.";
    let payload = format!("Proxy: {proxy}");
    let finding = |extra: String| {
        ALERT
            .raise(None::<String>, probe.url.clone())
            .payload(payload.clone())
            .other_info(if extra.is_empty() {
                note.to_string()
            } else {
                format!("{note} {extra}")
            })
    };
    match oast.poll(&probe).await {
        // The callback for this payload's own host already arrived: an Oob
        // proof (oob_seen) records it, so verification confirms the finding
        // at no further cost. The watch path (no callback yet) is confirmed by
        // the delayed callback itself when the sweep raises it.
        Ok(hits) if !hits.is_empty() => {
            let mut f = finding(kinds_note(&hits));
            if let Some(p) = oob_proof(&probe, &payload) {
                f = f.proof_raw(p);
            }
            cx.report(f, &resp);
        }
        _ => cx.watch_oast(probe.clone(), finding(String::new()), &resp),
    }
}

pub struct HttPoxy;

impl ActiveRule for HttPoxy {
    fn id(&self) -> &'static str {
        "active/httpoxy"
    }
    fn name(&self) -> &'static str {
        "httpoxy - Proxy Header Misconfiguration"
    }
    fn zap_plugin_id(&self) -> u32 {
        10107
    }
    fn cwe(&self) -> u32 {
        441
    }
    fn wasc(&self) -> u32 {
        20
    }
    fn category(&self) -> Category {
        Category::Misconfiguration
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Page
    }
    fn needs_oast(&self) -> bool {
        true
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(scan(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::oob_testkit::run_page_oob;

    #[tokio::test]
    async fn callback_is_reported_and_proxy_header_sent() {
        let (findings, watches, sent) = run_page_oob(&HttPoxy, "/app", true).await;
        assert_eq!(findings.len(), 1);
        assert!(watches.is_empty());
        assert!(
            sent.iter()
                .any(|s| s.to_lowercase().contains("proxy: http://")),
            "{sent:?}"
        );
        // The callback is proof: an Oob proof (oob_seen) rides the finding so
        // verification confirms it at no further cost.
        let proof = findings[0].proof.as_ref().expect("oob proof");
        assert!(proof.oob_seen);
        assert!(matches!(proof.kind, crate::verify::ProofKind::Oob { .. }));
    }

    #[tokio::test]
    async fn no_callback_leaves_a_watch() {
        let (findings, watches, _) = run_page_oob(&HttPoxy, "/app", false).await;
        assert!(findings.is_empty());
        assert_eq!(watches.len(), 1);
    }
}
