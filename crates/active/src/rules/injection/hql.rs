//! HQL/JPQL injection: user input concatenated into a Hibernate, EclipseLink or
//! OpenJPA query.
//!
//! brainproxy's own rule (`scan/active/rules/injection/hql_injection.rs`,
//! Apache-2.0), not an OWASP ZAP port; it has no ZAP class. ZAP's SQL injection
//! rule (40018, ported by the engine) finds some of these through its boolean
//! checks but names them after an RDBMS at best.
//!
//! Two error-based checks per parameter: an unknown dotted path on a random
//! name (only an ORM query parser answers "could not resolve property"), and
//! query parser errors confirmed with a random control value. Blind HQL
//! injection is left to 40018's boolean checks.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::super::common::{control_token, point};
use crate::policy::Strength;
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "100003",
    name: "HQL Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 564,
    wasc: 19,
    description: "User input reaches an object query (Hibernate HQL, or JPQL with EclipseLink or OpenJPA) without \
        being bound as a parameter, so it can change the query. An attacker can read entities and fields the query \
        was not meant to return, bypass conditions such as ownership checks or a login's password comparison, and \
        through the ORM's SQL translation often reach the database further.",
    solution: "Bind every value as a query parameter (setParameter with named or positional parameters, or the \
        Criteria API) instead of building the query string by concatenation. Do not pass user input as an entity, \
        property or ORDER BY name; map it from a fixed list instead. Do not show query or stack trace errors to \
        users.",
    references: &[
        "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/564.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Query parser errors, per ORM. Case-insensitive.
const PARSER_ERRORS: [(&str, &str); 13] = [
    (
        "Hibernate 4/5",
        r"org\.hibernate\.hql\.internal\.ast\.QuerySyntaxException",
    ),
    (
        "Hibernate 4/5",
        r"org\.hibernate\.hql\.internal\.ast\.ErrorCounter",
    ),
    (
        "Hibernate 3",
        r"org\.hibernate\.hql\.ast\.QuerySyntaxException",
    ),
    (
        "Hibernate",
        r"unexpected (?:token|char): .{0,200}?near line \d+, column \d+",
    ),
    ("Hibernate", r"unexpected end of subtree \["),
    (
        "Hibernate",
        r"expecting .{1,40}?, found .{1,40}? near line \d+, column \d+",
    ),
    ("Hibernate", r"org\.hibernate\.QueryException"),
    (
        "Hibernate 6",
        r"org\.hibernate\.query\.(?:SyntaxException|SemanticException|sqm\.ParsingException)",
    ),
    (
        "Hibernate 6",
        r"At \d+:\d+ and token '.{0,80}?', (?:mismatched input|no viable alternative|extraneous input|missing|token recognition error)",
    ),
    (
        "EclipseLink",
        r"org\.eclipse\.persistence\.exceptions\.JPQLException",
    ),
    ("EclipseLink", r"Exception \[EclipseLink-80\d\d\]"),
    (
        "OpenJPA",
        r"org\.apache\.openjpa\.persistence\.ArgumentException",
    ),
    (
        "OpenJPA",
        r"An error occurred while parsing the query filter",
    ),
];

static PARSER: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    PARSER_ERRORS
        .iter()
        .map(|(orm, p)| (*orm, Regex::new(&format!("(?i){p}")).expect("HQL pattern")))
        .collect()
});

/// Unknown path errors, with `{P}` for either random name and a group for the entity.
const PROPERTY_ERRORS: [(&str, &str); 7] = [
    (
        "Hibernate 3 to 5",
        r"could not resolve property: (?:\w+\.)?{P} of: ([\w.$]+)",
    ),
    ("Hibernate 3 to 5", r"Invalid path: '(?:\w+\.)?{P}'()"),
    (
        "Hibernate 6",
        r"Could not resolve attribute '(?:\w+\.)?{P}' of '([\w.$]+)'",
    ),
    (
        "Hibernate 6",
        r"Could not interpret path expression '(?:\w+\.)?{P}'()",
    ),
    ("Hibernate", r"unable to resolve path \[(?:\w+\.)?{P}\]()"),
    (
        "EclipseLink",
        r"(?:state field path|identification variable) '(?:\w+\.)?{P}'()",
    ),
    ("OpenJPA", r#"No field named "{P}" in "?([\w.$]+)"#),
];

const BREAKERS: [&str; 6] = ["'", "\"", "{V}'", "{V}\"", "{V}')", "{V})"];

const PROPERTY_ATTACKS: [&str; 3] = [
    "{V}' and {A}.{P}=1 and '1'='1",
    "{V}\" and {A}.{P}=1 and \"1\"=\"1",
    "{V} and {A}.{P}=1",
];

fn budget(s: Strength) -> (usize, usize) {
    match s {
        Strength::Low => (2, 1),
        Strength::Medium => (3, 3),
        Strength::High | Strength::Insane => (3, BREAKERS.len()),
    }
}

/// The body with the escapes a page puts around an error message undone.
fn unescaped(body: &str) -> String {
    let mut s = body
        .replace("\\\"", "\"")
        .replace("\\u0027", "'")
        .replace("\\u0022", "\"")
        .replace("\\/", "/");
    for (from, to) in [
        ("&#39;", "'"),
        ("&#x27;", "'"),
        ("&apos;", "'"),
        ("&quot;", "\""),
        ("&#34;", "\""),
        ("&lt;", "<"),
        ("&gt;", ">"),
    ] {
        s = s.replace(from, to);
    }
    s.replace("&amp;", "&")
}

fn parser_error(body: &str) -> Option<(&'static str, String)> {
    let body = unescaped(body);
    PARSER
        .iter()
        .find_map(|(orm, re)| re.find(&body).map(|m| (*orm, m.as_str().to_string())))
}

fn property_error(body: &str, names: &[&str]) -> Option<(&'static str, String, Option<String>)> {
    let body = unescaped(body);
    let names = names
        .iter()
        .map(|n| regex::escape(n))
        .collect::<Vec<_>>()
        .join("|");
    PROPERTY_ERRORS.iter().find_map(|(orm, p)| {
        let re = Regex::new(&format!(
            "(?i){}",
            p.replace("{P}", &format!("(?:{names})"))
        ))
        .ok()?;
        let c = re.captures(&body)?;
        let entity = c
            .get(1)
            .map(|m| m.as_str().to_string())
            .filter(|e| !e.is_empty());
        Some((*orm, c[0].to_string(), entity))
    })
}

async fn unknown_property(cx: &Cx<'_>, param: &str, value: &str, budget: usize) -> bool {
    for template in PROPERTY_ATTACKS.iter().take(budget) {
        if cx.stopped() {
            return true;
        }
        let alias = format!("bp{:x}", rand_u64() & 0xff_ffff);
        let property = format!("bp{:x}", rand_u64() & 0xff_ffff);
        let attack = template
            .replace("{V}", value)
            .replace("{A}", &alias)
            .replace("{P}", &property);
        let Ok(resp) = cx.send_payload(&attack).await else {
            return true;
        };
        if let Some((orm, evidence, entity)) = property_error(resp.body_str(), &[&alias, &property])
        {
            let entity = entity.map_or(String::new(), |e| format!(" It names the entity {e}."));
            let info = format!(
                "The query parser ({orm}) reports the random path {alias}.{property} as unknown, so the value was \
                 parsed as part of an object query rather than bound as a parameter.{entity}"
            );
            let finding = ALERT
                .raise(Some(param.to_string()), evidence)
                .payload(attack)
                .other_info(info)
                .confidence(Confidence::High);
            cx.report(finding, &resp);
            return true;
        }
    }
    false
}

async fn parser_errors(cx: &Cx<'_>, param: &str, value: &str, budget: usize) {
    let base = unescaped(cx.base_response().body_str());
    if PARSER.iter().any(|(_, re)| re.is_match(&base)) {
        return;
    }
    for template in BREAKERS.iter().take(budget) {
        if cx.stopped() {
            return;
        }
        let attack = template.replace("{V}", value);
        let Ok(resp) = cx.send_payload(&attack).await else {
            return;
        };
        if let Some((orm, evidence)) = parser_error(resp.body_str()) {
            let token = control_token(value.parse::<f64>().is_ok());
            let control = if template.contains("{V}") {
                template.replace("{V}", &token)
            } else {
                format!("{token}{template}")
            };
            let Ok(again) = cx.send_payload(&control).await else {
                return;
            };
            if parser_error(again.body_str()).is_none() {
                continue;
            }
            let info = format!(
                "The value broke the query, and the answer has an error of the {orm} query parser, which the \
                 original page doesn't. The unknown property check didn't confirm it, so the query may only be \
                 reached in part, or its error not shown in full."
            );
            cx.report(
                ALERT
                    .raise(Some(param.to_string()), evidence)
                    .payload(attack)
                    .other_info(info),
                &resp,
            );
            return;
        }
    }
}

pub struct HqlInjection;

impl ActiveRule for HqlInjection {
    fn id(&self) -> &'static str {
        "active/hql-injection"
    }
    fn name(&self) -> &'static str {
        "HQL Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        100003
    }
    fn cwe(&self) -> u32 {
        564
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
            let (properties, breakers) = budget(cx.strength());
            if !unknown_property(cx, &param, &value, properties).await {
                parser_errors(cx, &param, &value, breakers).await;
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

    async fn scan_rule(
        answer: impl Fn(&str) -> Response + Send + Sync + 'static,
        base: &str,
    ) -> usize {
        let raw = b"GET /s?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let pts = points(&raw, &PointOptions::default());
        let point = pts
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = t.split("name=").nth(1).unwrap_or("");
            Ok(answer(&crate::encode::url_decode(v)))
        });
        let base = html(base);
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::High,
            Threshold::Low,
        );
        HqlInjection.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn unknown_property_is_found() {
        // Vulnerable ORM: an injected dotted path on a random name is unresolved.
        let n = scan_rule(
            |v| {
                if let Some(rest) = v.split(" and ").nth(1) {
                    if let Some(path) = rest.split('=').next() {
                        let path = path.trim();
                        if path.contains('.') {
                            let prop = path.split('.').next_back().unwrap_or("");
                            return html(&format!(
                                "org.hibernate.QueryException: could not resolve property: {prop} of: com.shop.User"
                            ));
                        }
                    }
                }
                html("results")
            },
            "results",
        )
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let n = scan_rule(|v| html(&format!("<p>{v}</p>")), "<p>bob</p>").await;
        assert_eq!(n, 0);
    }

    #[test]
    fn parser_errors_of_each_orm() {
        for (body, orm) in [
            (
                "org.hibernate.hql.internal.ast.QuerySyntaxException: unexpected token: ' near line 1, column 42",
                "Hibernate 4/5",
            ),
            ("unexpected char: ''' near line 1, column 40", "Hibernate"),
            (
                "Exception [EclipseLink-8025] (Eclipse Persistence Services)",
                "EclipseLink",
            ),
            (
                "org.apache.openjpa.persistence.ArgumentException: An error occurred while parsing",
                "OpenJPA",
            ),
        ] {
            assert_eq!(parser_error(body).map(|e| e.0), Some(orm), "{body}");
        }
        assert!(parser_error("unexpected token: &#39; near line 1, column 9").is_some());
        for body in [
            "You have an error in your SQL syntax",
            "org.hibernate.exception.SQLGrammarException: could not extract ResultSet",
        ] {
            assert!(parser_error(body).is_none(), "{body}");
        }
    }

    #[test]
    fn unknown_path_names_a_random_name_and_the_entity() {
        let (a, p) = ("bp9d8e7f", "bp1a2b3c");
        let found = |body: String| property_error(&body, &[a, p]);
        let e = found(format!("could not resolve property: {a} of: com.shop.User")).unwrap();
        assert_eq!(
            (e.0, e.2.as_deref()),
            ("Hibernate 3 to 5", Some("com.shop.User"))
        );
        assert!(found("could not resolve property: bpffffff of: com.shop.User".into()).is_none());
    }
}
