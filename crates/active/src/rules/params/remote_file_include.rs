//! Remote file inclusion (RFI).
//!
//! Ported from OWASP ZAP's `RemoteFileIncludeScanRule` (zap-extensions
//! `ascanrules`, plugin 7, Apache-2.0). This is ZAP's in-band check: a payload
//! makes the *target* fetch `www.google.com` and the rule looks for Google's
//! page title in the response (the target's own outbound fetch, not OxyTalon's).
//! brainproxy replaced it with an out-of-band variant; OxyTalon keeps the
//! in-band form, which needs no out-of-band listener.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use crate::policy::Strength;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static ALERT: AlertDef = AlertDef {
    alert_ref: "7",
    name: "Remote File Inclusion",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 98,
    wasc: 5,
    description: "Remote File Include (RFI) is an attack technique used to exploit \"dynamic file include\" mechanisms \
        in web applications. When web applications take user input (URL, parameter value, etc.) and pass it into file \
        include commands, the web application might be tricked into including remote files with malicious code.",
    solution: "Phase: Architecture and Design. When the set of acceptable objects, such as filenames or URLs, is \
        limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual \
        filenames or URLs, and reject all other inputs. Store library, include and utility files outside of the web \
        document root where possible.",
    references: &[
        "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.2-Testing_for_Remote_File_Inclusion",
        "https://cwe.mitre.org/data/definitions/98.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const NULL_BYTE: char = '\0';

static PREFIXES: LazyLock<Vec<String>> = LazyLock::new(|| {
    let plain = [
        "http://", "", "HTTP://", "https://", "HTTPS://", "HtTp://", "HtTpS://",
    ];
    plain
        .iter()
        .map(|p| p.to_string())
        .chain(plain.iter().map(|p| format!("{NULL_BYTE}{p}")))
        .collect()
});

const TARGETS: [&str; 5] = [
    "www.google.com/",
    "www.google.com:80/",
    "www.google.com",
    "www.google.com/search?q=ZAP",
    "www.google.com:80/search?q=ZAP",
];

static PATTERNS: LazyLock<[Regex; 5]> = LazyLock::new(|| {
    let g = || Regex::new(r"<title>Google</title>").unwrap();
    let z = || Regex::new(r"(?s)<title.*?ZAP[ -]*?Google.*?/title>").unwrap();
    [g(), g(), g(), z(), z()]
});

fn prefix_count(strength: Strength) -> usize {
    match strength {
        Strength::Low => 1,
        Strength::Medium => 2,
        Strength::High => 4,
        Strength::Insane => PREFIXES.len(),
    }
}

pub struct RemoteFileInclude;

impl ActiveRule for RemoteFileInclude {
    fn id(&self) -> &'static str {
        "active/remote-file-include"
    }
    fn name(&self) -> &'static str {
        "Remote File Inclusion"
    }
    fn zap_plugin_id(&self) -> u32 {
        7
    }
    fn cwe(&self) -> u32 {
        98
    }
    fn wasc(&self) -> u32 {
        5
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
            let original = cx.base_response().body_str().to_string();
            for prefix in &PREFIXES[..prefix_count(cx.strength())] {
                for (i, target) in TARGETS.iter().enumerate() {
                    if cx.stopped() {
                        return;
                    }
                    let payload = format!("{prefix}{target}");
                    let Ok(resp) = cx.send_payload(&payload).await else {
                        continue;
                    };
                    if let Some(m) = PATTERNS[i].find(resp.body_str())
                        && !PATTERNS[i].is_match(&original)
                    {
                        let evidence = m.as_str().to_string();
                        let f = ALERT
                            .raise(Some(cx.point().label()), evidence)
                            .payload(payload);
                        cx.report(f, &resp);
                        return;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::Threshold;
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;

    fn html(body: &str) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    async fn scan_rule(answer: impl Fn(&str) -> Response + Send + Sync + 'static) -> usize {
        let raw = b"GET /page?file=home.txt HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("file=").nth(1).unwrap_or(""));
            Ok(answer(&v))
        });
        let cx = Cx::new(
            &probe,
            raw,
            html("<p>home</p>"),
            Some(point),
            Strength::Low,
            Threshold::Low,
        );
        RemoteFileInclude.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn remote_include_is_found() {
        let n = scan_rule(|v| {
            if v.contains("google.com") {
                html("<html><head><title>Google</title></head></html>")
            } else {
                html("<p>home</p>")
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>"))).await;
        assert_eq!(n, 0);
    }

    #[test]
    fn prefixes_and_counts() {
        assert_eq!(PREFIXES.len(), 14);
        assert_eq!(PREFIXES[7], "\0http://");
        assert_eq!(prefix_count(Strength::Medium), 2);
    }
}
