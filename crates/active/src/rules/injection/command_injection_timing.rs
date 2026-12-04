//! Remote OS Command Injection (time-based, blind).
//!
//! The blind variant of ZAP's `CommandInjectionScanRule` (zap-extensions
//! `ascanrules`, plugin 90037, Apache-2.0): when the command's output never
//! reaches the response, a payload that runs `sleep N` (Unix / PowerShell) or
//! `timeout /T N` (Windows) still makes the server pause. The rule confirms the
//! pause with the engine's [`timing`](crate::timing) helper — a slow payload
//! and an instant control, over repeated rounds — so a one-off slow response is
//! not reported. It is `intrusive` (it makes the server wait) and off by
//! default.

use std::time::Duration;

use oxytalon_model::{Confidence, Severity};

use super::super::common::{grouped, point};
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::timing::{self, Timing};

const DESCRIPTION: &str = "Attack technique used for unauthorized execution of operating system commands. This is \
    possible when an application accepts untrusted input to build operating system commands in an insecure manner. \
    Confirmed here without reading any output: a payload that pauses the shell made the server's response time \
    controllable.";
const SOLUTION: &str = "Use library calls rather than external processes where possible. Keep untrusted data out of \
    the command. Use an allow list of acceptable characters, and quote/escape arguments. Prefer APIs that take an \
    argument array (execve, CreateProcess) over ones that run a command string through a shell.";
const REFERENCES: &[&str] = &[
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cwe.mitre.org/data/definitions/78.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "90037",
    name: "Remote OS Command Injection (Time Based)",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 78,
    wasc: 31,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// `<<<<SLEEP>>>>` is replaced by the whole-second delay the payload asks for.
const SLEEP: &str = "<<<<SLEEP>>>>";

/// Blind payloads for one OS family, newline/metacharacter wrappers around a
/// pause command. Mirrors ZAP's blind payload lists.
struct Os {
    name: &'static str,
    payloads: &'static [&'static str],
}

static NIX: Os = Os {
    name: "Unix",
    payloads: &[
        "&sleep <<<<SLEEP>>>>&",
        ";sleep <<<<SLEEP>>>>;",
        "&sleep <<<<SLEEP>>>>&'\"`0&sleep <<<<SLEEP>>>>&`'",
        "\"&sleep <<<<SLEEP>>>>&\"",
        "'&sleep <<<<SLEEP>>>>&'",
        "\nsleep <<<<SLEEP>>>>\n",
        "`sleep <<<<SLEEP>>>>`",
        "|sleep <<<<SLEEP>>>>",
        "||sleep <<<<SLEEP>>>>",
        "&&sleep <<<<SLEEP>>>>",
    ],
};

static WIN: Os = Os {
    name: "Windows",
    payloads: &[
        "&timeout /T <<<<SLEEP>>>>",
        "|timeout /T <<<<SLEEP>>>>",
        "\"&timeout /T <<<<SLEEP>>>>&\"",
        "'&timeout /T <<<<SLEEP>>>>&'",
        "&ping -n <<<<SLEEP>>>> 127.0.0.1",
        "|ping -n <<<<SLEEP>>>> 127.0.0.1",
    ],
};

static PS: Os = Os {
    name: "PowerShell",
    payloads: &[
        ";start-sleep -s <<<<SLEEP>>>>",
        "&start-sleep -s <<<<SLEEP>>>>",
        "\";start-sleep -s <<<<SLEEP>>>>",
        "';start-sleep -s <<<<SLEEP>>>>",
    ],
};

/// Build one payload: `value` then the wrapper with its sleep token filled in.
/// `ping -n N` waits about N-1 seconds, so it is sent one higher.
fn assemble(template: &str, value: &str, secs: u64) -> String {
    let n = if template.contains("ping -n") {
        secs.saturating_add(1)
    } else {
        secs
    };
    format!("{value}{}", template.replace(SLEEP, &n.to_string()))
}

/// Confirm one template controls the response time: alternate a slow payload and
/// an instant control (`sleep 0`) over repeated rounds and require the timing
/// helper to attribute the delay to the payload.
async fn confirm(
    cx: &Cx<'_>,
    template: &str,
    value: &str,
) -> Option<(String, Response, u128)> {
    const ROUNDS: usize = 2;
    for &secs in timing::delays(cx.strength()) {
        let delay = Duration::from_secs(secs);
        let mut rounds = Vec::new();
        let mut last_slow = None;
        let mut payload = String::new();
        for _ in 0..ROUNDS {
            if cx.stopped() {
                return None;
            }
            payload = assemble(template, value, secs);
            let slow = cx.send_payload(&payload).await.ok()?;
            let control = cx.send_payload(&assemble(template, value, 0)).await.ok()?;
            rounds.push((slow.duration, control.duration));
            last_slow = Some(slow);
        }
        if timing::attributable(delay, &rounds) == Timing::Confirmed {
            let slow = last_slow?;
            let ms = slow.duration.as_millis();
            return Some((payload, slow, ms));
        }
    }
    None
}

async fn scan(cx: &Cx<'_>) {
    let (param, value) = point(cx);
    let count = cx.strength().pick([2usize, 4, 6, usize::MAX]);
    for os in [&NIX, &WIN, &PS] {
        for template in os.payloads.iter().take(count) {
            if cx.stopped() {
                return;
            }
            if let Some((payload, resp, slow_ms)) = confirm(cx, template, &value).await {
                let base_ms = cx.base_response().duration.as_millis();
                let info = format!(
                    "The response time is controllable using {} parameter value [{payload}], which caused the \
                     request to take [{}] milliseconds, when the unmodified request took [{}] milliseconds.",
                    os.name,
                    grouped(slow_ms as i64),
                    grouped(base_ms as i64),
                );
                let finding = ALERT
                    .raise(Some(param.clone()), "")
                    .payload(payload)
                    .confidence(Confidence::Medium)
                    .other_info(info);
                cx.report(finding, &resp);
                return;
            }
        }
    }
}

pub struct CommandInjectionTiming;

impl ActiveRule for CommandInjectionTiming {
    fn id(&self) -> &'static str {
        "active/command-injection-timing"
    }
    fn name(&self) -> &'static str {
        "Remote OS Command Injection (Time Based)"
    }
    fn zap_plugin_id(&self) -> u32 {
        90037
    }
    fn cwe(&self) -> u32 {
        78
    }
    fn wasc(&self) -> u32 {
        31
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
    fn intrusive(&self) -> bool {
        true
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(scan(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, ProbeError};

    fn html(body: &str) -> Response {
        let mut r = Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        );
        r.raw = format!("HTTP/1.1 200 X\r\n\r\n{body}").into_bytes();
        r
    }

    fn host(raw: &[u8]) -> String {
        let t = crate::raw::target(raw);
        let q = t.split_once('?').map(|(_, q)| q).unwrap_or("");
        q.split('&')
            .find_map(|p| p.strip_prefix("host="))
            .map(crate::encode::url_decode)
            .unwrap_or_default()
    }

    /// Parse the whole-second delay out of a `sleep N` / `start-sleep -s N`
    /// injected value, if any.
    fn requested_secs(value: &str) -> Option<u64> {
        for marker in ["sleep ", "sleep -s "] {
            if let Some(i) = value.rfind(marker) {
                let rest = &value[i + marker.len()..];
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(n) = digits.parse::<u64>() {
                    return Some(n);
                }
            }
        }
        None
    }

    async fn scan_with(
        answer: impl Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync + 'static,
    ) -> usize {
        let raw = b"GET /ping?host=localhost HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(answer);
        let cx = Cx::new(
            &probe,
            raw,
            html("<p>PING ok</p>"),
            Some(point),
            Strength::Low,
            Threshold::Low,
        );
        CommandInjectionTiming.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn timed_pause_is_found() {
        let n = scan_with(|raw| {
            let host = host(raw);
            let mut r = html("<p>PING ok</p>");
            // A vulnerable endpoint runs the injected command and pauses.
            if let Some(secs) = requested_secs(&host) {
                r.duration = Duration::from_millis(secs * 1000 + 40);
            }
            Ok(r)
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn constant_time_is_not_found() {
        let n = scan_with(|_raw| {
            let mut r = html("<p>PING ok</p>");
            r.duration = Duration::from_millis(30);
            Ok(r)
        })
        .await;
        assert_eq!(n, 0);
    }
}
