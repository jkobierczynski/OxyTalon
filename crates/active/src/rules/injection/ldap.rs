//! LDAP injection.
//!
//! Ported from OWASP ZAP's `LdapInjectionScanRule` (zap-extensions, plugin
//! 40015, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/injection/ldap_injection.rs` (Apache-2.0).
//!
//! Error-based: LDAP metacharacters bring a client-library or server error the
//! original page lacks, absent for a same-length placebo, present again for an
//! unbalanced filter after a random value. Boolean-based (brainproxy's own):
//! an always-true/always-false pair that, read as data, give the same page but,
//! read as a filter, keep or change it (the shared [`Differential`]).

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::super::common::{Differential, Kept, by_strength, control_token, point};
use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::verify::{Proof, ProofKind};

const DESC: &str = "LDAP Injection may be possible. It may be possible for an attacker to bypass authentication \
    controls, and to view and modify arbitrary data in the LDAP directory.";
const SOLN: &str = "Validate and/or escape all user input before using it to create an LDAP query. In particular, \
    the following characters (or combinations) should be deny listed: & | ! < > = ~= >= <= * ( ) , + - \" ' ; \\ / \
    and the NUL character.";
const REFS: &[&str] = &[
    "https://owasp.org/www-community/attacks/LDAP_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html",
];

static ERROR_ALERT: AlertDef = AlertDef {
    alert_ref: "40015-1",
    name: "LDAP Injection",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 90,
    wasc: 29,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static BOOLEAN_ALERT: AlertDef = AlertDef {
    alert_ref: "40015-2",
    name: "LDAP Injection",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 90,
    wasc: 29,
    description: DESC,
    solution: SOLN,
    references: REFS,
};

static ALERTS: [&AlertDef; 2] = [&ERROR_ALERT, &BOOLEAN_ALERT];

const ERROR_ATTACK: &str = "|!<>=~=>=<=*(),+-\"'\\/";

const ERRORS: &[(&str, &str)] = &[
    (
        "JNDI",
        r"javax\.naming\.(?:directory\.InvalidSearchFilterException|NamingException|InvalidNameException)",
    ),
    ("JNDI", r"\[LDAP: error code \d+"),
    (
        "Spring LDAP",
        r"org\.springframework\.ldap\.[A-Za-z.]*Exception",
    ),
    (
        "UnboundID LDAP SDK",
        r"com\.unboundid\.ldap\.sdk\.LDAPException",
    ),
    (
        "Apache Directory",
        r"org\.apache\.directory\.api\.ldap\.[A-Za-z.]*Exception",
    ),
    (
        "PHP",
        r"ldap_(?:search|list|read)\(\)(?: \[<a [^\]]*\])?: Search: ",
    ),
    ("libldap", r"Bad search filter"),
    ("python-ldap", r"ldap\.FILTER_ERROR"),
    ("ldap3", r"LDAPInvalidFilterError"),
    ("ldapjs", r"node_modules[/\\]@?ldapjs"),
    (
        ".NET",
        r"System\.DirectoryServices(?:\.Protocols)?\.[A-Za-z]*Exception",
    ),
    (
        ".NET",
        r"The search filter (?:is invalid|cannot be recognized)",
    ),
    ("Active Directory", r"LdapErr: DSID-[0-9A-Fa-f]+"),
    ("go-ldap", r#"LDAP Result Code \d+ "[A-Za-z ]+""#),
    ("Ruby net-ldap", r"Net::LDAP::[A-Za-z]*Error"),
];

static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    ERRORS
        .iter()
        .map(|(_, p)| Regex::new(p).expect("LDAP pattern"))
        .collect()
});

fn new_error(body: &str, base: &str) -> Option<(usize, String)> {
    COMPILED.iter().enumerate().find_map(|(i, re)| {
        if re.is_match(base) {
            return None;
        }
        re.find(body).map(|m| (i, m.as_str().to_string()))
    })
}

fn placebo(len: usize) -> String {
    let mut s = String::new();
    while s.len() < len {
        s.push_str(&control_token(false));
        s.push_str(&control_token(true));
    }
    s.truncate(len);
    s
}

fn pair(start: &str, depth: usize, word: &str) -> (String, String) {
    let head = format!(
        "{start}{}{}",
        ")".repeat(depth),
        "(&".repeat(depth.saturating_sub(1))
    );
    (
        format!("{head}(objectClass=*"),
        format!("{head}(objectClass={word}"),
    )
}

fn error_info(param: &str, implementation: &str, pattern: &str) -> String {
    format!(
        "parameter [{param}] may be vulnerable to LDAP injection, using an attack with LDAP meta-characters \
         [{ERROR_ATTACK}], yielding known [{implementation}] error message [{pattern}], which was not present in the \
         original response."
    )
}

fn boolean_info(param: &str, t: &str, f: &str, kept: Kept) -> String {
    let how = match kept {
        Kept::ByTrue => "kept the original results and the FALSE expression changed them",
        Kept::ByFalse => "changed the original results and the FALSE expression kept them",
    };
    format!(
        "parameter [{param}] may be vulnerable to LDAP injection: the logically TRUE expression [{t}] {how} \
         [{f}]. Taken as plain values, the two would give the same page."
    )
}

pub struct LdapInjection;

impl ActiveRule for LdapInjection {
    fn id(&self) -> &'static str {
        "active/ldap-injection"
    }
    fn name(&self) -> &'static str {
        "LDAP Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        40015
    }
    fn cwe(&self) -> u32 {
        90
    }
    fn wasc(&self) -> u32 {
        29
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
            if cx.base_response().status >= 400 || cx.point().kind == PointKind::Path {
                return;
            }
            if error_based(cx).await || cx.stopped() {
                return;
            }
            boolean_based(cx).await;
        })
    }
}

use crate::points::PointKind;

async fn error_based(cx: &Cx<'_>) -> bool {
    let (param, orig) = point(cx);
    let base = cx.base_response().body_str().to_string();
    let attacks = [ERROR_ATTACK.to_string(), format!("{orig})")];
    let n = by_strength(cx.strength(), [1, 2, 2, 2]);
    for attack in attacks.iter().take(n) {
        let Ok(resp) = cx.send_payload(attack).await else {
            continue;
        };
        let Some((i, evidence)) = new_error(resp.body_str(), &base) else {
            continue;
        };
        if cx.stopped() {
            return false;
        }
        let Ok(placebo_resp) = cx.send_payload(&placebo(attack.chars().count())).await else {
            return false;
        };
        if new_error(placebo_resp.body_str(), &base).is_some() {
            return false;
        }
        let control = format!("{})(", control_token(orig.parse::<f64>().is_ok()));
        let Ok(control_resp) = cx.send_payload(&control).await else {
            return false;
        };
        if new_error(control_resp.body_str(), &base).is_none() {
            return false;
        }
        let (implementation, pattern) = ERRORS[i];
        let mut f = ERROR_ALERT
            .raise(Some(param.clone()), evidence)
            .payload(attack.clone())
            .other_info(error_info(&param, implementation, pattern));
        let mut proof = Proof::new(ProofKind::Error {
            signatures: vec![pattern.to_string()],
        });
        proof.payload = Some(attack.clone());
        if proof.check().is_ok() {
            f = f.proof(proof);
        }
        cx.report(f, &resp);
        return true;
    }
    false
}

async fn boolean_based(cx: &Cx<'_>) {
    let (param, orig) = point(cx);
    let Some(diff) = Differential::new(cx).await else {
        return;
    };
    let depths = by_strength(cx.strength(), [1, 1, 2, 3]);
    let word = control_token(false);
    for depth in 1..=depths {
        for start in [orig.as_str(), "*"] {
            if cx.stopped() {
                return;
            }
            let (t, f) = pair(start, depth, &word);
            if let Some((kept, resp)) = diff.test(&t, &f).await {
                let finding = BOOLEAN_ALERT
                    .raise(Some(param.clone()), "")
                    .payload(t.clone())
                    .other_info(boolean_info(&param, &t, &f, kept));
                cx.report(finding, &resp);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;

    fn html(status: u16, body: &str) -> Response {
        Response::new(
            status,
            vec![("Content-Type".into(), "text/html".into())],
            body.as_bytes().to_vec(),
        )
    }

    #[tokio::test]
    async fn error_based_is_found() {
        let raw = b"GET /s?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("name=").nth(1).unwrap_or(""));
            // A parenthesis or `*` breaks the LDAP filter and brings an error; a
            // plain random value (the placebo) is fine.
            if v.contains('(') || v.contains(')') || v.contains('*') {
                Ok(html(
                    200,
                    "javax.naming.directory.InvalidSearchFilterException: bad filter",
                ))
            } else {
                Ok(html(200, "<p>results</p>"))
            }
        });
        let cx = Cx::new(
            &probe,
            raw,
            html(200, "<p>results</p>"),
            Some(point),
            Strength::Low,
            Threshold::Low,
        );
        LdapInjection.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let raw = b"GET /s?name=bob HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query)
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("name=").nth(1).unwrap_or(""));
            Ok(html(200, &format!("<p>You searched for {v}</p>")))
        });
        let cx = Cx::new(
            &probe,
            raw,
            html(200, "<p>You searched for bob</p>"),
            Some(point),
            Strength::Low,
            Threshold::Low,
        );
        LdapInjection.scan(&cx).await;
        assert_eq!(cx.take_findings().len(), 0);
    }

    #[test]
    fn error_patterns_and_pairs() {
        assert_eq!(
            new_error("javax.naming.NamingException: [LDAP: error code 1]", "")
                .map(|e| ERRORS[e.0].0),
            Some("JNDI")
        );
        assert_eq!(
            new_error("Bad search filter", "FAQ: Bad search filter"),
            None
        );
        assert_eq!(
            pair("alice", 1, "zz"),
            (
                "alice)(objectClass=*".into(),
                "alice)(objectClass=zz".into()
            )
        );
        assert_eq!(placebo(ERROR_ATTACK.len()).len(), ERROR_ATTACK.len());
    }
}
