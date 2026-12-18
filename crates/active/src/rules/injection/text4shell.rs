//! Text4Shell (CVE-2022-42889), out-of-band.
//!
//! Ported from OWASP ZAP's `Text4ShellScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 40047, Apache-2.0). Apache Commons Text's
//! `StringSubstitutor` evaluates `${prefix:...}` interpolators; the `url`, `dns`
//! and `script` prefixes let an attacker make the server fetch a URL, resolve a
//! name or run script (CVE-2022-42889). The rule injects `url`/`dns`
//! interpolators pointing at a unique out-of-band host into each insertion
//! point and reports a callback. Needs OAST configured.

use oxytalon_model::{Confidence, Severity};

use super::super::common::param_oob_check;
use crate::oast::OastProbe;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "40047",
    name: "Text4Shell (CVE-2022-42889)",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 1336,
    wasc: 20,
    description: "The application passes this value to a vulnerable version of Apache Commons Text, which expands \
        `${url:...}`, `${dns:...}` and `${script:...}` interpolators (CVE-2022-42889, \"Text4Shell\"). That lets an \
        attacker make the server issue requests or run script, and can lead to remote code execution.",
    solution: "Upgrade Apache Commons Text to 1.10.0 or later, and do not build StringSubstitutor input from \
        untrusted data (or disable the url/dns/script interpolators).",
    references: &[
        "https://commons.apache.org/proper/commons-text/security.html",
        "https://nvd.nist.gov/vuln/detail/CVE-2022-42889",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// `url` and `dns` interpolators; `{host}` is the unique callback host.
fn payloads(probe: &OastProbe) -> Vec<String> {
    let h = &probe.host;
    vec![
        format!("${{url:UTF-8:http://{h}/o}}"),
        format!("${{dns:address|{h}}}"),
    ]
}

async fn scan(cx: &Cx<'_>) {
    param_oob_check(
        cx,
        &ALERT,
        payloads,
        "An Apache Commons Text url/dns interpolator pointing at an out-of-band host was injected into this insertion point.",
        false,
    )
    .await;
}

pub struct Text4Shell;

impl ActiveRule for Text4Shell {
    fn id(&self) -> &'static str {
        "active/text4shell"
    }
    fn name(&self) -> &'static str {
        "Text4Shell (CVE-2022-42889)"
    }
    fn zap_plugin_id(&self) -> u32 {
        40047
    }
    fn cwe(&self) -> u32 {
        1336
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
    async fn callback_is_reported() {
        let (findings, watches, sent) = run_param_oob(&Text4Shell, "/s?q=1", true).await;
        assert_eq!(findings.len(), 1);
        assert!(watches.is_empty());
        assert!(sent.iter().any(|s| s.contains("url:UTF-8")), "{sent:?}");
    }

    #[tokio::test]
    async fn no_callback_leaves_a_watch() {
        let (findings, watches, _) = run_param_oob(&Text4Shell, "/s?q=1", false).await;
        assert!(findings.is_empty());
        assert_eq!(watches.len(), 1);
    }
}
