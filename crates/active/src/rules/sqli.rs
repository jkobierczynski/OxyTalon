//! SQL Injection (ZAP plugin 40018), error-based and boolean-based.
//!
//! Ported and adapted from OWASP ZAP's `SqlInjectionScanRule` (zap-extensions
//! `ascanrules`, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/injection/sql_injection.rs` (Apache-2.0). This port
//! covers the two checks the brief asks for: RDBMS error messages provoked by a
//! metacharacter, and boolean conditions that keep or change the page. Each
//! positive is confirmed by a repeat so transient differences are not reported.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Location, Severity};
use regex::Regex;

use crate::diff::same_page;
use crate::probe::{BoxFuture, Response};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::control_token;
use crate::verify::{Proof, ProofKind};

const DESCRIPTION: &str = "SQL injection may be possible. A SQL injection attack consists of insertion or \"injection\" \
    of a SQL query via the input data from the client to the application, letting an attacker read or modify data in \
    the database.";
const SOLUTION: &str = "Do not trust client-side input even when there is client-side validation. Use parameterised \
    queries (prepared statements) or stored procedures; never build SQL by concatenating untrusted strings. Apply an \
    allow list of acceptable characters, and the least database privilege necessary.";
const REFERENCES: &[&str] = &[
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/89.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "40018",
    name: "SQL Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 89,
    wasc: 19,
    description: DESCRIPTION,
    solution: SOLUTION,
    references: REFERENCES,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// RDBMS error signatures: (name, regex). A subset of ZAP's patterns, enough to
/// name the common databases at medium confidence.
static RDBMS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let p = |s: &str| Regex::new(&format!("(?im){s}")).expect("rdbms pattern");
    vec![
        (
            "MySQL",
            p(
                r"You have an error in your SQL syntax|check the manual that corresponds to your (MySQL|MariaDB)|valid MySQL result|MySqlClient\.|com\.mysql\.jdbc",
            ),
        ),
        (
            "PostgreSQL",
            p(
                r"PostgreSQL.*ERROR|org\.postgresql\.util\.PSQLException|PSQLException|pg_query\(\)|unterminated quoted string at or near",
            ),
        ),
        (
            "Microsoft SQL Server",
            p(
                r"Microsoft SQL (Server|Native Client)|Unclosed quotation mark after the character string|System\.Data\.SqlClient\.|ODBC SQL Server Driver|SQLServer JDBC Driver|Incorrect syntax near",
            ),
        ),
        (
            "Oracle",
            p(r"ORA-[0-9]{4,5}|Oracle error|quoted string not properly terminated|oracle\.jdbc"),
        ),
        (
            "SQLite",
            p(
                r"SQLITE_ERROR|SQLite/JDBCDriver|System\.Data\.SQLite\.SQLiteException|sqlite3\.OperationalError|unrecognized token:",
            ),
        ),
        (
            "Generic",
            p(
                r"SQL syntax.*|Warning.*\bsql_|java\.sql\.SQLException|SQLSyntaxErrorException|malformed string",
            ),
        ),
    ]
});

/// Metacharacters tried to provoke an error, one per request.
const META: &[&str] = &["'", "\""];

/// Boolean condition pairs appended after the original value: (and-true,
/// and-false, or-true) — the first family gives the original page for and-true
/// and the full set for or-true, while and-false restricts it.
const BOOLEAN: &[(&str, &str, &str)] = &[
    (" AND 1=1 -- ", " AND 1=2 -- ", " OR 1=1 -- "),
    ("' AND '1'='1' -- ", "' AND '1'='2' -- ", "' OR '1'='1' -- "),
    (
        "\" AND \"1\"=\"1\" -- ",
        "\" AND \"1\"=\"2\" -- ",
        "\" OR \"1\"=\"1\" -- ",
    ),
    (" AND 1=1", " AND 1=2", " OR 1=1"),
    ("' AND '1'='1", "' AND '1'='2", "' OR '1'='1"),
];

pub struct SqlInjection;

impl ActiveRule for SqlInjection {
    fn id(&self) -> &'static str {
        "active/sql-injection"
    }
    fn name(&self) -> &'static str {
        "SQL Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        40018
    }
    fn cwe(&self) -> u32 {
        89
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
        Box::pin(async move { run(cx).await })
    }
}

/// How to re-test an error-based finding: the payload again, with the
/// database's own error patterns as the signature.
fn error_proof(db: &str, attack: &str) -> Option<Proof> {
    let (_, re) = RDBMS.iter().find(|(n, _)| *n == db)?;
    let mut p = Proof::new(ProofKind::Error {
        signatures: vec![re.as_str().to_string()],
    });
    p.payload = Some(attack.to_string());
    p.check().ok().map(|()| p)
}

/// How to re-test a boolean finding: fresh numbers in the same conditions,
/// `{a}={a}` true and `{a}={b}` false. `value` is the original value the
/// conditions follow.
fn boolean_proof(value: &str, true_cond: &str, false_cond: &str) -> Option<Proof> {
    let t = true_cond.strip_prefix(value)?.replace('1', "{a}");
    let f = false_cond
        .strip_prefix(value)?
        .replace('1', "{a}")
        .replace('2', "{b}");
    let esc = |s: &str| s.replace('{', "{{").replace('}', "}}");
    // An original value with braces would read as placeholders: skip.
    if esc(value) != value {
        return None;
    }
    let mut p = Proof::new(ProofKind::Boolean {
        true_template: format!("{value}{t}"),
        false_template: format!("{value}{f}"),
    });
    p.payload = Some(true_cond.to_string());
    p.check().ok().map(|()| p)
}

/// An RDBMS error in `resp` not already in the baseline body.
fn new_error(resp: &Response, baseline: &str) -> Option<(&'static str, String)> {
    let body = resp.body_str();
    for (name, re) in RDBMS.iter() {
        if re.is_match(baseline) {
            continue;
        }
        if let Some(m) = re.find(body) {
            return Some((name, m.as_str().to_string()));
        }
    }
    None
}

async fn run(cx: &Cx<'_>) {
    let value = cx.point().value.clone();
    let baseline = cx.base_response().body_str().to_string();
    let limit = cx.strength().pick([4usize, 8, 16, 100]);
    let mut sent = 0;

    // Check 1: database error messages.
    for meta in META {
        for prefix in ["", value.as_str()] {
            if cx.stopped() || sent >= limit {
                break;
            }
            let attack = format!("{prefix}{meta}");
            let Ok(resp) = cx.send_payload(&attack).await else {
                continue;
            };
            sent += 1;
            if let Some((name, evidence)) = new_error(&resp, &baseline) {
                // Confirm: the same metacharacter after a random value must
                // bring the same database's error — a syntax error, not content.
                let numeric = value.parse::<f64>().is_ok();
                let control = format!("{}{meta}", control_token(numeric));
                if let Ok(c) = cx.send_payload(&control).await
                    && new_error(&c, &baseline).is_some_and(|(n, _)| n == name)
                {
                    let proof = error_proof(name, &attack);
                    let finding = ALERT
                        .raise(Some(cx.point().label()), evidence)
                        .payload(attack)
                        .confidence(Confidence::Medium)
                        .location(Location::ResponseBody)
                        .other_info(format!(
                            "RDBMS [{name}] likely: an error message appeared for the metacharacter but not for the \
                             original value, and again for a random value with the same character."
                        ));
                    let finding = match proof {
                        Some(p) => finding.proof(p),
                        None => finding,
                    };
                    cx.report(finding, &resp);
                    return;
                }
            }
        }
    }

    // Check 2: boolean conditions.
    boolean_based(cx, &value).await;
}

async fn boolean_based(cx: &Cx<'_>, value: &str) {
    // Re-fetch the original page: earlier attacks may have changed data.
    let Ok(base) = cx.send(cx.base_request().to_vec()).await else {
        return;
    };
    let limit = cx.strength().pick([0usize, 3, 20, 100]);
    if limit == 0 {
        return;
    }
    let same =
        |a: &Response, a_sent: &str, b: &Response, b_sent: &str| same_page(a, a_sent, b, b_sent);

    for (i, (and_true_s, and_false_s, or_true_s)) in BOOLEAN.iter().enumerate() {
        if cx.stopped() || i >= limit {
            break;
        }
        let and_true = format!("{value}{and_true_s}");
        let and_false = format!("{value}{and_false_s}");
        let or_true = format!("{value}{or_true_s}");

        let Ok(t) = cx.send_payload(&and_true).await else {
            continue;
        };
        // "AND true" must look like the original page.
        if !same(&base, value, &t, &and_true) {
            continue;
        }
        let Ok(f) = cx.send_payload(&and_false).await else {
            continue;
        };
        if !same(&base, value, &f, &and_false) {
            // Data existed: AND false restricted it. Confirm with a repeat.
            if confirm(cx, value, &and_true, &and_false, true).await {
                report_boolean(
                    cx,
                    &and_true,
                    &and_false,
                    &t,
                    boolean_proof(value, &and_true, &and_false),
                );
                return;
            }
            continue;
        }
        // AND false kept the page too (no data originally): try OR true.
        let Ok(o) = cx.send_payload(&or_true).await else {
            continue;
        };
        if !same(&base, value, &o, &or_true)
            && confirm(cx, value, &and_false, &or_true, false).await
        {
            report_boolean(cx, &or_true, &and_false, &o, None);
            return;
        }
    }
}

/// Repeat the comparison: `keep` (an injection that leaves the page as the
/// original) must still match the original, and `change` must still differ.
async fn confirm(cx: &Cx<'_>, value: &str, keep: &str, change: &str, _data: bool) -> bool {
    if cx.stopped() {
        return false;
    }
    let Ok(base) = cx.send(cx.base_request().to_vec()).await else {
        return false;
    };
    let Ok(k) = cx.send_payload(keep).await else {
        return false;
    };
    if !same_page(&base, value, &k, keep) {
        return false;
    }
    match cx.send_payload(change).await {
        Ok(c) => c.status < 500 && c.status != 429 && !same_page(&base, value, &c, change),
        Err(_) => false,
    }
}

fn report_boolean(
    cx: &Cx<'_>,
    true_cond: &str,
    false_cond: &str,
    resp: &Response,
    proof: Option<Proof>,
) {
    let finding = ALERT
        .raise(Some(cx.point().label()), String::new())
        .payload(true_cond.to_string())
        .confidence(Confidence::Medium)
        .location(Location::ResponseBody)
        .other_info(format!(
            "The page was manipulated with the boolean conditions [{true_cond}] and [{false_cond}]: one kept the \
             original results and the other changed them, confirmed by a repeat."
        ));
    let finding = match proof {
        Some(p) => finding.proof(p),
        None => finding,
    };
    cx.report(finding, resp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, ProbeError, Response};

    #[test]
    fn proofs_carry_fresh_number_templates_and_the_database_pattern() {
        let p = boolean_proof("7", "7' AND '1'='1' -- ", "7' AND '1'='2' -- ").unwrap();
        let ProofKind::Boolean {
            true_template,
            false_template,
        } = &p.kind
        else {
            panic!("{p:?}");
        };
        assert_eq!(true_template, "7' AND '{a}'='{a}' -- ");
        assert_eq!(false_template, "7' AND '{a}'='{b}' -- ");
        // The original value keeps its digits.
        let p = boolean_proof("12", "12 AND 1=1", "12 AND 1=2").unwrap();
        let ProofKind::Boolean { true_template, .. } = &p.kind else {
            panic!("{p:?}");
        };
        assert_eq!(true_template, "12 AND {a}={a}");
        assert!(boolean_proof("{x}", "{x} AND 1=1", "{x} AND 1=2").is_none());
        let p = error_proof("MySQL", "1'").unwrap();
        assert_eq!(p.payload.as_deref(), Some("1'"));
        assert!(error_proof("Nope", "1'").is_none());
    }

    fn resp(status: u16, body: &str) -> Response {
        let mut r = Response::new(
            status,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        );
        r.raw = format!("HTTP/1.1 {status} X\r\n\r\n{body}").into_bytes();
        r
    }

    fn q(raw: &[u8], name: &str) -> String {
        let t = crate::raw::target(raw);
        let query = t.split_once('?').map(|(_, q)| q).unwrap_or("");
        query
            .split('&')
            .find_map(|p| p.strip_prefix(&format!("{name}=")))
            .map(crate::encode::url_decode)
            .unwrap_or_default()
    }

    async fn scan(
        base_body: &str,
        answer: impl Fn(&[u8]) -> Result<Response, ProbeError> + Send + Sync + 'static,
    ) -> Vec<crate::rule::Finding> {
        let raw = b"GET /p?id=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(answer);
        let base = resp(200, base_body);
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::High,
            Threshold::Low,
        );
        run(&cx).await;
        cx.take_findings()
    }

    #[tokio::test]
    async fn error_based_positive() {
        let f = scan("<p>item 1</p>", |raw| {
            let id = q(raw, "id");
            if id.contains('\'') {
                Ok(resp(200, "<b>Warning</b>: You have an error in your SQL syntax; check the manual near ''' at line 1"))
            } else {
                Ok(resp(200, &format!("<p>item {id}</p>")))
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "40018");
        assert!(f[0].other_info.as_deref().unwrap().contains("MySQL"));
    }

    #[tokio::test]
    async fn error_based_negative_when_article_quotes_error() {
        // A knowledge-base search: an article quoting an SQL error is returned
        // only when the query is a substring of it. A quote matches (the article
        // contains one), but the random control value does not, so the error
        // does not persist and nothing is reported.
        const ARTICLE: &str =
            "Escaping the quote's: You have an error in your SQL syntax; check the manual.";
        let f = scan("<p>no articles</p>", |raw| {
            let q = q(raw, "id");
            if !q.is_empty() && ARTICLE.contains(q.as_str()) {
                Ok(resp(200, &format!("<p>{ARTICLE}</p>")))
            } else {
                Ok(resp(200, "<p>no articles</p>"))
            }
        })
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn boolean_based_positive() {
        // WHERE id = <value>: only "1" (or "OR 1=1") returns the row.
        let f = scan("<ul><li>apple</li></ul>", |raw| {
            let id = q(raw, "id");
            let rows = match id.split_once(" AND ") {
                None => match id.split_once(" OR ") {
                    Some((_, _)) => true,
                    None => id == "1",
                },
                Some((head, tail)) => head == "1" && tail.starts_with("1=1"),
            };
            Ok(resp(
                200,
                if rows {
                    "<ul><li>apple</li></ul>"
                } else {
                    "<ul></ul>"
                },
            ))
        })
        .await;
        assert_eq!(f.len(), 1, "boolean SQLi should be found");
    }

    #[tokio::test]
    async fn boolean_based_negative_on_static_page() {
        // A page that ignores the value entirely: no boolean difference.
        let f = scan("<ul><li>apple</li></ul>", |_raw| {
            Ok(resp(200, "<ul><li>apple</li></ul>"))
        })
        .await;
        assert!(f.is_empty());
    }
}
