//! Remote OS Command Injection (ZAP plugin 90020), feedback-based.
//!
//! Ported and adapted from OWASP ZAP's `CommandInjectionScanRule`
//! (zap-extensions `ascanrules`, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/injection/command_injection.rs` (Apache-2.0). It sends
//! shell metacharacter payloads that run a harmless read-only command (`cat
//! /etc/passwd`, `type win.ini`, `get-help`) and looks for that command's
//! output. To avoid a search/help page that merely echoes the words, the same
//! payload with its command commented out must *not* show the output.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Location, Severity};
use regex::Regex;

use crate::encode::unescape_html4;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::verify::{Proof, ProofKind};

const DESCRIPTION: &str = "Attack technique used for unauthorized execution of operating system commands. This is \
    possible when an application accepts untrusted input to build operating system commands in an insecure manner.";
const SOLUTION: &str = "Use library calls rather than external processes where possible. Keep untrusted data out of \
    the command. Use an allow list of acceptable characters, and quote/escape arguments. Prefer APIs that take an \
    argument array (execve, CreateProcess) over ones that run a command string through a shell.";
const REFERENCES: &[&str] = &[
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cwe.mitre.org/data/definitions/78.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "90020",
    name: "Remote OS Command Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 78,
    wasc: 31,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const NIX_CMD: &str = "cat /etc/passwd";
const NIX_ID_CMD: &str = "id";
const WIN_CMD: &str = "type %SYSTEMROOT%\\win.ini";
const PS_CMD: &str = "get-help";
const NULL: &str = "\0";

static NIX_CTRL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"root:.:0:0").unwrap());
// `id` prints `uid=0(root) gid=0(root) ...`; the numeric id with the opening
// paren is specific enough not to match ordinary prose.
static NIX_ID_CTRL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"uid=\d+\(").unwrap());
static WIN_CTRL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[fonts\]").unwrap());
static PS_CTRL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)SHORT DESCRIPTION\s+Displays help about (?:Windows )?PowerShell cmdlets and concepts",
    )
    .unwrap()
});

static NIX_PAYLOADS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let c = NIX_CMD;
    vec![
        c.to_string(),
        format!("&{c}&"),
        format!(";{c};"),
        format!("\"&{c}&\""),
        format!("\";{c};\""),
        format!("'&{c}&'"),
        format!("';{c};'"),
        format!("\n{c}\n"),
        format!("`{c}`"),
        format!("||{c}"),
        format!("&&{c}"),
        format!("|{c}#"),
        format!(";{c}{NULL}"),
        format!("&{c}{NULL}"),
    ]
});

// The same shell-metacharacter breakouts as the Unix set, but running `id`.
// A WAF that blocks `cat /etc/passwd` (or the `/etc/passwd` path) often lets a
// bare `id` through, so this proves command execution where the file read is
// filtered.
static NIX_ID_PAYLOADS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let c = NIX_ID_CMD;
    vec![
        c.to_string(),
        format!("&{c}&"),
        format!(";{c};"),
        format!("\"&{c}&\""),
        format!("\";{c};\""),
        format!("'&{c}&'"),
        format!("';{c};'"),
        format!("\n{c}\n"),
        format!("`{c}`"),
        format!("||{c}"),
        format!("&&{c}"),
        format!("|{c}#"),
        format!(";{c}{NULL}"),
        format!("&{c}{NULL}"),
    ]
});

static WIN_PAYLOADS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let c = WIN_CMD;
    vec![
        c.to_string(),
        format!("&{c}"),
        format!("|{c}"),
        format!("\"&{c}&\""),
        format!("\"|{c}"),
        format!("'&{c}&'"),
        format!("'|{c}"),
        format!("&{c}{NULL}"),
        format!("|{c}{NULL}"),
    ]
});

static PS_PAYLOADS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        PS_CMD.to_string(),
        format!(";{PS_CMD}"),
        format!("\";{PS_CMD}"),
        format!("';{PS_CMD}"),
    ]
});

struct Os {
    payloads: &'static LazyLock<Vec<String>>,
    ctrl: &'static LazyLock<Regex>,
    /// First word of the command, where the comment marker goes.
    command: &'static str,
    comment: &'static str,
}

static NIX: Os = Os {
    payloads: &NIX_PAYLOADS,
    ctrl: &NIX_CTRL,
    command: "cat",
    comment: "#",
};
static NIX_ID: Os = Os {
    payloads: &NIX_ID_PAYLOADS,
    ctrl: &NIX_ID_CTRL,
    command: NIX_ID_CMD,
    comment: "#",
};
static WIN: Os = Os {
    payloads: &WIN_PAYLOADS,
    ctrl: &WIN_CTRL,
    command: "type",
    comment: "rem ",
};
static PS: Os = Os {
    payloads: &PS_PAYLOADS,
    ctrl: &PS_CTRL,
    command: PS_CMD,
    comment: "#",
};

pub struct CommandInjection;

impl ActiveRule for CommandInjection {
    fn id(&self) -> &'static str {
        "active/command-injection"
    }
    fn name(&self) -> &'static str {
        "Remote OS Command Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        90020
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
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let count = cx.strength().pick([3usize, 7, 13, usize::MAX]);
            for os in [&NIX, &NIX_ID, &WIN, &PS] {
                if cx.stopped() || test_os(cx, os, count).await {
                    return;
                }
            }
        })
    }
}

/// The payload with its command commented out: the same words reach the app but
/// a shell runs nothing.
fn commented(payload: &str, os: &Os) -> Option<String> {
    let at = payload.find(os.command)?;
    Some(format!(
        "{}{}{}",
        &payload[..at],
        os.comment,
        &payload[at..]
    ))
}

/// The body as text, HTML entities resolved in HTML responses.
/// How to re-test an injected command: the attack again must show the
/// command's output, and a benign value of the same length must not.
fn output_proof(pattern: &str, attack: &str) -> Option<Proof> {
    let mut p = Proof::new(ProofKind::Error {
        signatures: vec![pattern.to_string()],
    });
    p.payload = Some(attack.to_string());
    p.check().ok().map(|()| p)
}

fn content(resp: &Response) -> String {
    let body = resp.body_str();
    if resp.content_type().contains("html") {
        unescape_html4(body)
    } else {
        body.to_string()
    }
}

async fn test_os(cx: &Cx<'_>, os: &Os, count: usize) -> bool {
    let ctrl: &Regex = os.ctrl;
    // Skip when the command's output already shows in the original page.
    if ctrl.is_match(&content(cx.base_response())) {
        return false;
    }
    let value = cx.point().value.clone();
    for (i, payload) in os.payloads.iter().take(count).enumerate() {
        if cx.stopped() {
            return false;
        }
        let prefix = if i == 0 { "" } else { value.as_str() };
        let attack = format!("{prefix}{payload}");
        let Ok(resp) = cx.send_payload(&attack).await else {
            continue;
        };
        if let Some(m) = ctrl.find(&content(&resp)) {
            // Verify with the same payload but the command commented out, so a
            // page that merely echoes the words is not reported. If that
            // control request fails (a dropped connection, a timeout) we cannot
            // rule out an echo, but the attack response carried the command's
            // output, so still report it and say the control was unavailable.
            let note = match commented(payload, os) {
                Some(control) => match cx.send_payload(&format!("{prefix}{control}")).await {
                    Ok(control_resp) => {
                        if ctrl.is_match(&content(&control_resp)) {
                            // The commented attack shows the output too: the
                            // page matches words, it does not run the command.
                            continue;
                        }
                        " The same payload with the command commented out did not show it."
                    }
                    Err(_) => {
                        " The control request (the same payload with the command commented out) \
                         could not be retrieved, so a page that merely echoes the payload was not \
                         ruled out."
                    }
                },
                None => "",
            };
            let proof = output_proof(ctrl.as_str(), &attack);
            let finding = ALERT
                .raise(Some(cx.point().label()), m.as_str().to_string())
                .payload(attack.clone())
                .confidence(Confidence::Medium)
                .location(Location::ResponseBody)
                .other_info(format!(
                    "The scan retrieved the output of a command by sending [{attack}].{note}"
                ));
            let finding = match proof {
                Some(p) => finding.proof(p),
                None => finding,
            };
            cx.report(finding, &resp);
            return true;
        }
    }
    false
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

    async fn scan(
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
            Strength::Medium,
            Threshold::Low,
        );
        CommandInjection.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn command_output_is_found() {
        let n = scan(|raw| {
            let host = host(raw);
            // The shell runs the injected command unless it is commented out.
            if host.contains("cat /etc/passwd") && !host.contains("#cat") {
                Ok(html("PING ok\nroot:x:0:0:root:/root:/bin/bash"))
            } else {
                Ok(html("<p>PING ok</p>"))
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn output_is_reported_when_the_control_request_fails() {
        // The attack returns the command output, but the verification request
        // (the same payload with the command commented out) cannot connect.
        // The finding must still be raised rather than silently dropped.
        let n = scan(|raw| {
            let host = host(raw);
            if host.contains("#cat") {
                // Control request: the connection drops.
                Err(ProbeError::Failed(
                    "target closed the connection [closed]".into(),
                ))
            } else if host.contains("cat /etc/passwd") {
                Ok(html("PING ok\nroot:x:0:0:root:/root:/bin/bash"))
            } else {
                Ok(html("<p>PING ok</p>"))
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn echoing_search_page_is_not_found() {
        // A help page that shows the passwd-like text for any query, commented or
        // not: the control still matches, so no finding.
        let n = scan(|_raw| {
            Ok(html(
                "manual: root:x:0:0:root:/root:/bin/bash is the root entry",
            ))
        })
        .await;
        assert_eq!(n, 0);
    }
}
