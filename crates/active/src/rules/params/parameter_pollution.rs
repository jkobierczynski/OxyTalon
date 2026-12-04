//! HTTP parameter pollution (HPP).
//!
//! Ported from OWASP ZAP's `HttpParameterPollutionScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 20014, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/parameter_pollution.rs` (Apache-2.0).
//!
//! Page-scoped. For a page with input fields it sends one GET carrying every
//! parameter it knows (the request's query and form parameters, plus the page's
//! named inputs), each value followed by an encoded `&name=value` of its own
//! (`%26op…%3Dzaproxy`). A link or form action on the answer that carries that
//! injected parameter as a parameter of its own shows the application decoded
//! the `&` and wrote it into a URL unencoded. The injected name is random so a
//! page's own links cannot match by accident.

use oxytalon_model::{Confidence, Severity};

use crate::encode::{form_encode, url_decode};
use crate::probe::BoxFuture;
use crate::raw::{header, method, split_head_body, target};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::rules::common::tags;
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "20014",
    name: "HTTP Parameter Pollution",
    severity: Severity::Info,
    confidence: Confidence::Low,
    cwe: 20,
    wasc: 20,
    description: "HTTP Parameter Pollution (HPP) attacks consist of injecting encoded query string delimiters into \
        other existing parameters. If a web application does not properly sanitize the user input, a malicious user \
        can compromise the logic of the application to perform either client-side or server-side attacks. One \
        consequence of HPP attacks is that the attacker can potentially override existing hard-coded HTTP parameters \
        to modify the behavior of an application, bypass input validation checkpoints, and access and possibly exploit \
        variables that may be out of direct reach.",
    solution: "Properly sanitize the user input for parameter delimiters.",
    references: &[
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Query of a URL split into (decoded name, raw value), as ZAP splits links.
fn query_pairs(url: &str) -> Vec<(String, String)> {
    let Some((_, q)) = url.split_once('?') else {
        return Vec::new();
    };
    let q = q.split('#').next().unwrap_or_default();
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (url_decode(k), v.to_string())
        })
        .collect()
}

/// Decoded (name, value) pairs of a urlencoded body or query string.
fn decoded_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

pub struct ParameterPollution;

impl ActiveRule for ParameterPollution {
    fn id(&self) -> &'static str {
        "active/parameter-pollution"
    }
    fn name(&self) -> &'static str {
        "HTTP Parameter Pollution"
    }
    fn zap_plugin_id(&self) -> u32 {
        20014
    }
    fn cwe(&self) -> u32 {
        20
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
        RuleScope::Page
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if cx.stopped() {
                return;
            }
            let base = cx.base_request().to_vec();
            let body = cx.base_response().body_str().to_string();
            let inputs: Vec<_> = tags(&body, &["input"]);
            if inputs.is_empty() {
                return;
            }

            let marker = format!("op{:08x}", rand_u64() as u32);

            // Known parameters: base query, base form body, then page inputs.
            let full_target = target(&base);
            let path = full_target
                .split_once('?')
                .map(|(p, _)| p)
                .unwrap_or(&full_target)
                .to_string();
            let mut params: Vec<(String, String)> = Vec::new();
            let mut add = |name: String, value: String| {
                if !name.is_empty() && !params.iter().any(|(n, v)| *n == name && *v == value) {
                    params.push((name, value));
                }
            };
            for (n, v) in query_pairs(&full_target) {
                add(n, url_decode(&v));
            }
            if method(&base).eq_ignore_ascii_case("POST")
                && header(&base, "content-type")
                    .is_some_and(|c| c.contains("application/x-www-form-urlencoded"))
            {
                let form = String::from_utf8_lossy(split_head_body(&base).1).into_owned();
                for (n, v) in decoded_pairs(&form) {
                    add(n, v);
                }
            }
            for t in &inputs {
                if let (Some(n), Some(v)) = (t.attr("name"), t.attr("value")) {
                    add(n, v);
                }
            }
            if params.is_empty() {
                return;
            }

            let polluted = |v: &str| format!("{}%26{marker}%3Dzaproxy", form_encode(v));
            let query: Vec<String> = params
                .iter()
                .map(|(n, v)| format!("{}={}", form_encode(n), polluted(v)))
                .collect();
            let host = header(&base, "host").unwrap_or_else(|| "localhost".into());
            let req = format!(
                "GET {path}?{} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                query.join("&")
            )
            .into_bytes();

            let Ok(resp) = cx.send(req).await else {
                return;
            };
            let answer = resp.body_str().to_string();
            let mut vulnerable: Vec<String> = Vec::new();
            for t in tags(&answer, &["a", "form"]) {
                let url = match t.name.as_str() {
                    "a" => t.attr("href"),
                    _ => t.attr("action"),
                };
                let pairs = query_pairs(&url.unwrap_or_default());
                if !pairs.iter().any(|(k, v)| *k == marker && v == "zaproxy") {
                    continue;
                }
                for (name, _) in &params {
                    if pairs.iter().any(|(k, _)| k == name) && !vulnerable.contains(name) {
                        vulnerable.push(name.clone());
                    }
                }
            }
            if !vulnerable.is_empty() {
                let attack = format!("%26{marker}%3Dzaproxy");
                let f = ALERT
                    .raise(Some(vulnerable.join(", ")), format!("{marker}=zaproxy"))
                    .payload(attack);
                cx.report(f, &resp);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target as raw_target;

    fn html(body: &str) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    #[test]
    fn link_queries() {
        assert_eq!(
            query_pairs("/a?x=1&bp=z#f"),
            [("x".into(), "1".into()), ("bp".into(), "z".into())]
        );
        assert!(query_pairs("/a").is_empty());
    }

    async fn scan_rule(
        base_body: &str,
        answer: impl Fn(&str) -> Response + Send + Sync + 'static,
    ) -> usize {
        let raw = b"GET /search?q=shoes HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let probe = FakeProbe::new(move |raw| {
            let t = raw_target(raw);
            Ok(answer(&t))
        });
        let base = html(base_body);
        let cx = Cx::new(&probe, raw, base, None, Strength::Medium, Threshold::Low);
        ParameterPollution.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn decoded_value_written_into_a_link() {
        // The answer writes the (decoded) q value straight into a link, so the
        // injected &op..=zaproxy becomes a parameter of its own.
        let n = scan_rule("<form><input name=q value=\"shoes\"></form>", |t| {
            let q = query_pairs(t)
                .into_iter()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v)
                .unwrap_or_default();
            // Decode the raw value and splice it into the next link unencoded.
            let decoded = crate::encode::url_decode(&q);
            html(&format!("<a href=\"/search?q={decoded}&page=2\">next</a>"))
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn encoded_value_is_quiet() {
        let n = scan_rule("<form><input name=q value=\"shoes\"></form>", |t| {
            let q = query_pairs(t)
                .into_iter()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v)
                .unwrap_or_default();
            let decoded = crate::encode::url_decode(&q);
            // Re-encode before writing, as a safe app does.
            html(&format!(
                "<a href=\"/search?q={}&page=2\">next</a>",
                form_encode(&decoded)
            ))
        })
        .await;
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn no_inputs_is_quiet() {
        let n = scan_rule("<p>no forms here</p>", |_| html("<a href=\"/x?q=1\">x</a>")).await;
        assert_eq!(n, 0);
    }
}
