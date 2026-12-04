//! Cookie slack detector.
//!
//! Ported from OWASP ZAP's `SlackerCookieScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 90027, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/session/slacker_cookie.rs` (Apache-2.0).
//!
//! Sends the page again once per cookie, with that cookie left out, and
//! compares the body length with a fresh baseline: a cookie whose absence
//! changes nothing is one the page ignores, and an ignored session cookie means
//! the page does not enforce it. OxyTalon works from the base request's cookies
//! only (no scan session to restore).

use oxytalon_model::{Confidence, Severity};

use crate::raw::{header, set_header};
use crate::rule::{AlertDef, Cx};

static INFO: AlertDef = AlertDef {
    alert_ref: "90027",
    name: "Cookie Slack Detector",
    severity: Severity::Info,
    confidence: Confidence::Low,
    cwe: 205,
    wasc: 45,
    description: "Repeated GET requests, dropping a different cookie each time, compared against a baseline GET. \
        This can reveal areas where cookie based authentication or attributes are not actually enforced.",
    solution: "Ensure that every session or authorization cookie the application sets is required for the resources \
        it protects, and that dropping it denies access.",
    references: &["https://projects.webappsec.org/Fingerprinting"],
};

/// An ignored cookie whose name suggests it matters is a low risk, not info.
static SESSION: AlertDef = AlertDef {
    alert_ref: "90027",
    severity: Severity::Low,
    ..INFO
};

static ALERTS: [&AlertDef; 2] = [&INFO, &SESSION];

const HIGH_RISK_COOKIE_NAMES: [&str; 2] = ["session", "userid"];

fn cookie_names(cx: &Cx) -> Vec<String> {
    header(cx.base_request(), "cookie")
        .into_iter()
        .flat_map(|c| {
            c.split(';')
                .filter_map(|p| p.split('=').next().map(|n| n.trim().to_string()))
                .collect::<Vec<_>>()
        })
        .filter(|n| !n.is_empty())
        .collect()
}

/// The base request with `drop` left out of its Cookie header.
fn without_cookie(cx: &Cx, drop: &str) -> Vec<u8> {
    let left: Vec<String> = header(cx.base_request(), "cookie")
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|c| c.split('=').next().map(str::trim) != Some(drop))
        .map(str::to_string)
        .collect();
    set_header(cx.base_request(), "Cookie", &left.join("; "))
}

fn important(cookie: &str) -> bool {
    let lower = cookie.to_ascii_lowercase();
    HIGH_RISK_COOKIE_NAMES.iter().any(|n| lower.contains(n))
}

fn other_info(matter: &[String], slack: &[String]) -> String {
    let mut out = String::new();
    for c in slack.iter().filter(|c| important(c)) {
        out.push_str(&format!(
            "NOTE: Because of its name this cookie may be important, but dropping it appears to have no effect: [{c}]\n"
        ));
    }
    out.push_str(
        "Cookies that don't have expected effects can reveal flaws in application logic. In the worst case, this can \
         reveal where authentication via cookie token(s) is not actually enforced.\n",
    );
    out.push_str(&format!(
        "These cookies affected the response: {}\n",
        matter.join(",")
    ));
    out.push_str(&format!(
        "These cookies did NOT affect the response: {}\n",
        slack.join(",")
    ));
    out
}

async fn run(cx: &Cx<'_>) {
    let names = cookie_names(cx);
    if names.is_empty() || cx.stopped() {
        return;
    }
    let Ok(baseline) = cx.send(cx.base_request().to_vec()).await else {
        return;
    };
    let length = baseline.body.len();
    let (mut matter, mut slack) = (Vec::new(), Vec::new());
    let mut last = None;
    for name in &names {
        if cx.stopped() {
            return;
        }
        let Ok(resp) = cx.send(without_cookie(cx, name)).await else {
            continue;
        };
        if resp.body.len() == length {
            slack.push(name.clone());
            last = Some(resp);
        } else {
            matter.push(name.clone());
        }
    }
    let Some(resp) = last else {
        return;
    };
    let alert = if slack.iter().any(|c| important(c)) {
        &SESSION
    } else {
        &INFO
    };
    cx.report(
        alert
            .raise(None::<String>, "")
            .other_info(other_info(&matter, &slack)),
        &resp,
    );
}

probe_rule!(SlackerCookie, "active/slacker-cookie", "Cookie Slack Detector", zap: 90027, cwe: 205, wasc: 45,
    Misconfiguration, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    fn with_cookies(path: &str, cookies: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: h\r\nCookie: {cookies}\r\n\r\n").into_bytes()
    }

    #[tokio::test]
    async fn ignored_session_cookie_is_low() {
        let base = with_cookies("/account", "sessionid=abc; theme=dark");
        let (f, _) = run_with(
            &SlackerCookie,
            base,
            html(200, "<p>Welcome, Jo</p>"),
            crate::policy::Strength::Medium,
            |r| {
                // Dropping theme shortens the page; dropping sessionid changes nothing.
                if r.header("cookie").as_deref().map(|c| c.contains("theme")) == Some(false) {
                    html(200, "<p>Welcome, Jo</p> theme default")
                } else {
                    html(200, "<p>Welcome, Jo</p>")
                }
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.severity, Severity::Low);
    }

    #[tokio::test]
    async fn enforced_cookies_are_quiet() {
        let base = with_cookies("/account", "sessionid=abc");
        let (f, _) = run_with(
            &SlackerCookie,
            base,
            html(200, "<p>Welcome, Jo</p>"),
            crate::policy::Strength::Medium,
            |r| {
                if r.header("cookie")
                    .as_deref()
                    .unwrap_or("")
                    .contains("sessionid=abc")
                {
                    html(200, "<p>Welcome, Jo</p>")
                } else {
                    html(403, "Login")
                }
            },
        )
        .await;
        assert!(f.is_empty());
    }
}
