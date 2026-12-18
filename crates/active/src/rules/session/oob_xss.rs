//! Out-of-band (blind) Cross-Site Scripting.
//!
//! Ported from OWASP ZAP's `OutOfBandXssScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 40031, Apache-2.0). Injects a marker that loads a
//! script/image from a unique out-of-band host into each insertion point. When
//! the injected markup is later rendered in a browser (an admin panel, a report,
//! a second page), that browser fetches the host, and the callback is proof of a
//! stored/blind XSS sink. Needs OAST configured; the callback usually arrives
//! after the scan, so it is caught by the end-of-scan sweep. Intrusive: the
//! payload is stored.

use oxytalon_model::{Confidence, Severity};

use super::super::common::param_oob_check;
use crate::oast::OastProbe;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40031",
    name: "Out-of-band Cross-Site Scripting",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 79,
    wasc: 8,
    description: "A marker injected into this parameter loaded a resource from an attacker-controlled host when it \
        was rendered, which arrived out-of-band. The value is reflected or stored somewhere that a browser renders \
        as HTML, so an attacker can run script in a victim's session (out-of-band / blind cross-site scripting).",
    solution: "Contextually encode untrusted data on output (HTML, attribute, JavaScript and URL contexts), and set \
        a Content-Security-Policy. Validate input where a fixed format is expected.",
    references: &[
        "https://owasp.org/www-community/attacks/xss/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Script- and image-loading markers that break out of common HTML contexts;
/// `{host}` is the unique callback host (scheme-relative so it works under both
/// http and https pages).
fn payloads(probe: &OastProbe) -> Vec<String> {
    let h = &probe.host;
    vec![
        format!("\"><script src=\"//{h}/o\"></script>"),
        format!("'><script src=//{h}/o></script>"),
        format!("<img src=\"//{h}/o\">"),
    ]
}

async fn scan(cx: &Cx<'_>) {
    param_oob_check(
        cx,
        &ALERT,
        payloads,
        "A script/image marker loading an out-of-band host was injected into this insertion point; a callback means the markup was rendered in a browser.",
        true,
    )
    .await;
}

pub struct OutOfBandXss;

impl ActiveRule for OutOfBandXss {
    fn id(&self) -> &'static str {
        "active/oob-xss"
    }
    fn name(&self) -> &'static str {
        "Out-of-band Cross-Site Scripting"
    }
    fn zap_plugin_id(&self) -> u32 {
        40031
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
    fn intrusive(&self) -> bool {
        true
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
    use crate::rules::oob_testkit::run_param_oob;

    #[tokio::test]
    async fn late_callback_is_watched() {
        // The browser render happens later, so normally nothing is in yet.
        let (findings, watches, sent) = run_param_oob(&OutOfBandXss, "/s?q=1", false).await;
        assert!(findings.is_empty());
        assert_eq!(watches.len(), 1);
        // Escaped for the query, so the markup arrives whole (a raw space
        // would end the request target).
        assert!(sent.iter().any(|s| s.contains("%3Cscript")), "{sent:?}");
        assert!(
            sent.iter()
                .all(|s| s.lines().next().unwrap().split(' ').count() == 3),
            "{sent:?}"
        );
    }

    #[tokio::test]
    async fn immediate_callback_is_reported() {
        let (findings, watches, _) = run_param_oob(&OutOfBandXss, "/s?q=1", true).await;
        assert_eq!(findings.len(), 1);
        assert!(watches.is_empty());
    }
}
