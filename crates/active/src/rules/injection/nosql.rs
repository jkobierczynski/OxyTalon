//! NoSQL (MongoDB) injection, boolean/operator and time-based.
//!
//! Ported from OWASP ZAP's `MongoDbInjectionScanRule` (40033) and
//! `MongoDbInjectionTimingScanRule` (90039) (zap-extensions `ascanrulesBeta`,
//! Apache-2.0) by way of brainproxy's
//! `scan/active/rules/injection/nosql_mongodb.rs` and `nosql_mongodb_timing.rs`
//! (Apache-2.0).
//!
//! The operator rule injects `name[$ne]=` style parameters and, for JSON points,
//! operator objects (`{"$ne":"0"}`), confirmed with a counter-proof (`$eq`/`$in`
//! on the original value) that must answer like the original. Deviation:
//! brainproxy's record-similarity helper is replaced by the engine's word
//! distance (`alike` = distance ≤ 0.1). The timing rule is intrusive.

use std::time::Duration;

use oxytalon_model::{Confidence, Severity};
use serde_json::{Value, json};

use super::super::common::{by_strength, control_token, point};
use crate::diff::word_distance;
use crate::points::{self, PointKind};
use crate::policy::Strength;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::timing::{self, Timing};

const DESC: &str = "MongoDB query injection may be possible.";
const SOLN: &str = "Do not trust client side input and escape all data on the server side.\nAvoid to use the query \
    input directly into the where and group clauses and upgrade all drivers at the latest available version.";
const REFS: &[&str] = &[
    "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection",
    "https://cwe.mitre.org/data/definitions/943.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "40033",
    name: "NoSQL Injection - MongoDB",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 943,
    wasc: 19,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ALL_DATA_INFO: &str = "In some PHP or NodeJS based back end implementations, in order to obtain sensitive data \
    it is possible to inject the \"[$ne]\" string (or other similar ones) that is processed as an associative array \
    rather than a simple text. Through this, the queries made to MongoDB will always be true.";
const CRASH_INFO: &str = "A MongoDB exception hasn't been properly handled.";
const BYPASS_INFO: &str = "The original request was refused and the operator's was not: this may bypass \
    authentication or authorisation.";
const JSON_INFO: &str = "In some NodeJS based back end implementations, messages having the JSON format as \
    content-type are expected. In order to obtain sensitive data it is possible to attack these applications \
    injecting the \"{$ne:}\" string (or other similar ones) that is processed as an associative array.";

const ALL_DATA: [(&str, &str); 3] = [("[$ne]", ""), ("[$regex]", ".*"), ("[$gt]", "0")];
const CRASH: [&str; 5] = ["\"", "'", "//", "});", ");"];
const JSON_OPERATORS: [(&str, &str); 3] = [("$ne", "0"), ("$gt", ""), ("$regex", ".*")];
const ERRORS: [&str; 6] = [
    "runtimeexception: syntaxerror: unterminated string literal",
    "mongoresultexception",
    "mongoservererror",
    "mongoerror:",
    "executor error during find command",
    "casterror: cast to",
];

fn same_answer(a: &Response, b: &Response) -> bool {
    a.status == b.status && a.body_str() == b.body_str()
}

fn changed(attack: &Response, base: &Response) -> bool {
    attack.status < 500 && attack.status != 429 && !same_answer(attack, base)
}

fn alike(a: &Response, b: &Response) -> bool {
    a.status == b.status && word_distance(a.body_str(), b.body_str(), false) <= 0.1
}

fn info(text: &str, attack: &Response, base: &Response) -> String {
    let refused = matches!(base.status, 401 | 403);
    if refused && (200..400).contains(&attack.status) {
        format!("{text}\n{BYPASS_INFO}")
    } else {
        text.to_string()
    }
}

fn new_error(base: &str, attacked: &str) -> bool {
    let (base, attacked) = (base.to_lowercase(), attacked.to_lowercase());
    ERRORS
        .iter()
        .any(|e| !base.contains(e) && attacked.contains(e))
}

async fn counter_proof(cx: &Cx<'_>, attack: &Response, proofs: Vec<Vec<u8>>) -> bool {
    let base = cx.base_response();
    let mut answers = Vec::new();
    for proof in proofs {
        if cx.stopped() {
            return false;
        }
        let Ok(answer) = cx.send(proof).await else {
            return false;
        };
        if same_answer(&answer, base) {
            return true;
        }
        if answer.status < 500 {
            answers.push(answer);
        }
    }
    if answers.is_empty() || cx.stopped() {
        return false;
    }
    let Ok(now) = cx.send(cx.base_request().to_vec()).await else {
        return false;
    };
    !alike(attack, &now) && answers.iter().any(|answer| alike(answer, &now))
}

enum Step {
    Next,
    Done,
}

async fn all_data(cx: &Cx<'_>, param: &str, value: &str) -> Step {
    let base = cx.base_response();
    // The operator goes after the parameter's own name, not its label
    // (`user[$ne]`, never `query:user[$ne]`).
    let plain = &cx.point().name;
    for (suffix, injected) in ALL_DATA {
        if cx.stopped() {
            return Step::Done;
        }
        let name = format!("{plain}{suffix}");
        let Some(request) = points::inject_named(cx.base_request(), cx.point(), &name, injected)
        else {
            return Step::Next;
        };
        let Ok(resp) = cx.send(request).await else {
            return Step::Done;
        };
        if !changed(&resp, base) {
            continue;
        }
        let proofs = [format!("{plain}[$eq]"), format!("{plain}[$in][]")]
            .iter()
            .filter_map(|n| points::inject_named(cx.base_request(), cx.point(), n, value))
            .collect();
        if counter_proof(cx, &resp, proofs).await {
            let attack = format!("{name}{injected}");
            cx.report(
                ALERT
                    .raise(Some(param.to_string()), "")
                    .payload(attack)
                    .other_info(info(ALL_DATA_INFO, &resp, base)),
                &resp,
            );
            return Step::Done;
        }
    }
    Step::Next
}

async fn crash(cx: &Cx<'_>, param: &str) -> Step {
    let base = cx.base_response().body_str().to_string();
    for injected in CRASH {
        if cx.stopped() {
            return Step::Done;
        }
        let Ok(resp) = cx.send_payload(injected).await else {
            return Step::Done;
        };
        if new_error(&base, resp.body_str()) {
            let control = format!("{}{injected}", control_token(false));
            let Ok(again) = cx.send_payload(&control).await else {
                return Step::Done;
            };
            if !new_error(&base, again.body_str()) {
                continue;
            }
            let Ok(plain) = cx.send_payload(&control_token(false)).await else {
                return Step::Done;
            };
            if new_error(&base, plain.body_str()) {
                return Step::Next;
            }
            let finding = ALERT
                .raise(Some(param.to_string()), injected)
                .payload(injected)
                .other_info(CRASH_INFO)
                .confidence(Confidence::Medium);
            cx.report(finding, &resp);
            return Step::Done;
        }
    }
    Step::Next
}

async fn json_query(cx: &Cx<'_>, param: &str) {
    let base = cx.base_response();
    for (operator, operand) in JSON_OPERATORS {
        if cx.stopped() {
            return;
        }
        let Some(attack) = points::inject_json(
            cx.base_request(),
            cx.point(),
            |_| json!({ operator: operand }),
        ) else {
            return;
        };
        let Ok(resp) = cx.send(attack).await else {
            return;
        };
        if !changed(&resp, base) {
            continue;
        }
        let name = format!("{operator}{operand}");
        let proofs = [
            points::inject_json(
                cx.base_request(),
                cx.point(),
                |original: Value| json!({ "$eq": original }),
            ),
            points::inject_json(
                cx.base_request(),
                cx.point(),
                |original: Value| json!({ "$in": [original] }),
            ),
        ];
        if counter_proof(cx, &resp, proofs.into_iter().flatten().collect()).await {
            cx.report(
                ALERT
                    .raise(Some(param.to_string()), "")
                    .payload(name)
                    .other_info(info(JSON_INFO, &resp, base)),
                &resp,
            );
            return;
        }
    }
}

pub struct MongoDbInjection;

impl ActiveRule for MongoDbInjection {
    fn id(&self) -> &'static str {
        "active/nosql-mongodb"
    }
    fn name(&self) -> &'static str {
        "NoSQL Injection - MongoDB"
    }
    fn zap_plugin_id(&self) -> u32 {
        40033
    }
    fn cwe(&self) -> u32 {
        943
    }
    fn wasc(&self) -> u32 {
        19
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
            let (param, value) = point(cx);
            let is_json = cx.point().kind == PointKind::Json;
            if !is_json && let Step::Done = all_data(cx, &param, &value).await {
                return;
            }
            if cx.strength() != Strength::Low
                && let Step::Done = crash(cx, &param).await
            {
                return;
            }
            if is_json {
                json_query(cx, &param).await;
            }
        })
    }
}

// ---- Time based (90039) ----

static TIMING_ALERT: AlertDef = AlertDef {
    alert_ref: "90039",
    name: "NoSQL Injection - MongoDB (Time Based)",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 943,
    wasc: 19,
    description: DESC,
    solution: SOLN,
    references: REFS,
};
static TIMING_ALERTS: [&AlertDef; 1] = [&TIMING_ALERT];

const TIMING_INFO: &str =
    "Through the where or group MongoDB clauses, Javascript sleep function is probably executable.";

const SLEEP_INJECTION: [&str; 13] = [
    "\"); sleep({0}); print(\"",
    "'; sleep({0}); print('",
    "0); sleep({0}); print(\"",
    "'; sleep({0}); var x='",
    "\"; sleep({0}); var x=\"",
    "0; sleep({0})",
    "zap' || sleep({0}) && 'zap'=='zap",
    "zap\" || sleep({0}) && \"zap\"==\"zap",
    "0 || sleep({0})",
    "zap') || sleep({0}) && hex_md5('zap",
    "zap\") || sleep({0}) && md5(\"zap",
    "0)  || sleep({0})",
    "_id);}, function(inj) { sleep({0});return 1;}, { out: 'x'}); db.injection.mapReduce(function() { emit(1,1",
];
const TIMING_LIMITS: [usize; 4] = [6, 10, 12, 13];

fn sleep_payload(template: &str, secs: u64) -> String {
    template.replace("{0}", &format!("{:?}", secs as f64))
}

pub struct MongoDbInjectionTiming;

impl ActiveRule for MongoDbInjectionTiming {
    fn id(&self) -> &'static str {
        "active/nosql-mongodb-timing"
    }
    fn name(&self) -> &'static str {
        "NoSQL Injection - MongoDB (Time Based)"
    }
    fn zap_plugin_id(&self) -> u32 {
        90039
    }
    fn cwe(&self) -> u32 {
        943
    }
    fn wasc(&self) -> u32 {
        19
    }
    fn category(&self) -> Category {
        Category::Injection
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &TIMING_ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn intrusive(&self) -> bool {
        true
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (param, value) = point(cx);
            let max = by_strength(cx.strength(), TIMING_LIMITS);
            for template in SLEEP_INJECTION.iter().take(max) {
                if cx.stopped() {
                    return;
                }
                let make = |secs: u64| format!("{value}{}", sleep_payload(template, secs));
                if let Some((payload, resp)) = confirm(cx, make).await {
                    cx.report(
                        TIMING_ALERT
                            .raise(Some(param.clone()), "")
                            .payload(payload)
                            .other_info(TIMING_INFO),
                        &resp,
                    );
                    return;
                }
            }
        })
    }
}

async fn confirm(cx: &Cx<'_>, make: impl Fn(u64) -> String) -> Option<(String, Response)> {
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
            payload = make(secs);
            let slow = cx.send_payload_delayed(&payload, delay).await.ok()?;
            let control = cx.send_payload(&make(0)).await.ok()?;
            rounds.push((slow.duration, control.duration));
            last_slow = Some(slow);
        }
        if timing::attributable(delay, &rounds) == Timing::Confirmed {
            return Some((payload, last_slow?));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointOptions, points};
    use crate::policy::Threshold;
    use crate::probe::FakeProbe;
    use crate::raw::target;

    fn resp(status: u16, body: &str) -> Response {
        Response::new(
            status,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    fn query_point(raw: &[u8]) -> crate::points::InsertionPoint {
        points(raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap()
    }

    #[tokio::test]
    async fn operator_injection_is_found() {
        // Vulnerable: `user[$ne]=` logs in (status 200) where `user=admin` is 401,
        // and the `$eq`/`$in` counter-proof answers like the original (401).
        let raw = b"GET /login?user=admin HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = query_point(&raw);
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let q = t.split_once('?').map(|(_, q)| q).unwrap_or("");
            // `$ne` logs in; everything else (incl. the $eq/$in counter-proof) is denied.
            // The operator follows the parameter's own name, as a PHP or
            // Express back end reads it.
            if q.starts_with("user%5B%24ne%5D=") || q.starts_with("user[$ne]=") {
                Ok(resp(200, "<p>Welcome admin</p>"))
            } else {
                Ok(resp(401, "<p>Denied</p>"))
            }
        });
        let cx = Cx::new(
            &probe,
            raw,
            resp(401, "<p>Denied</p>"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        MongoDbInjection.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let raw = b"GET /login?user=admin HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = query_point(&raw);
        let probe = FakeProbe::new(|_| Ok(resp(401, "<p>Denied</p>")));
        let cx = Cx::new(
            &probe,
            raw,
            resp(401, "<p>Denied</p>"),
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        MongoDbInjection.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 0);
    }

    #[tokio::test]
    async fn timing_is_found() {
        let raw = b"GET /s?q=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = query_point(&raw);
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = t.split("q=").nth(1).unwrap_or("");
            let decoded = crate::encode::url_decode(v);
            let secs = decoded
                .find("sleep(")
                .and_then(|i| decoded[i + 6..].split(')').next())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(0.0) as u64;
            let mut r = resp(200, "ok");
            r.duration = Duration::from_millis(secs * 1000 + 40);
            Ok(r)
        });
        let base = {
            let mut r = resp(200, "ok");
            r.duration = Duration::from_millis(40);
            r
        };
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Low,
            Threshold::Low,
        );
        MongoDbInjectionTiming.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 1);
    }

    #[test]
    fn errors_and_payloads() {
        assert!(new_error(
            "<p>ok</p>",
            "com.mongodb.MongoResultException: bad"
        ));
        assert!(!new_error(
            "MongoResultException in the docs",
            "MongoResultException in the docs"
        ));
        assert_eq!(sleep_payload("0; sleep({0})", 5), "0; sleep(5.0)");
    }
}
