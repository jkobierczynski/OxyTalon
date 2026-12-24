use super::*;
use crate::data::baseline;
use crate::state::{CveState, judge};
use crate::{Observed, Verdict};

fn page<'a>(headers: &'a [(&'a str, &'a str)], body: &'a str) -> Page<'a> {
    Page {
        url: "http://t.test/",
        status: 200,
        headers,
        body: body.as_bytes(),
    }
}

fn facts(headers: &[(&str, &str)], body: &str, http2: bool) -> Vec<String> {
    let shown = shipped().observe(&page(headers, body), http2);
    shown.into_iter().map(|s| s.fact).collect()
}

fn purl(p: &str) -> Package {
    Package::try_from(p.to_owned()).unwrap()
}

/// The answer for a CVE when these facts and packages were found.
fn ask(package: &str, id: &str, facts: &[&str], packages: &[&str]) -> Answer {
    let host = Host {
        facts: facts
            .iter()
            .map(|f| ((*f).to_owned(), Sighting::default()))
            .collect(),
        packages: packages
            .iter()
            .map(|p| (purl(p), Sighting::default()))
            .collect(),
    };
    shipped().answer(&purl(package), [id], &host).unwrap()
}

const APACHE: &str = "pkg:bitnami/apache";
const NGINX: &str = "pkg:bitnami/nginx";
const PHP: &str = "pkg:bitnami/php";
const TOMCAT: &str = "pkg:bitnami/tomcat";

/// A rule for a CVE that the data does not have for that package is a typing
/// error, or answers nothing.
#[test]
fn every_rule_is_about_an_advisory_of_the_data() {
    let json = crate::data::unpack(crate::data::BASELINE, 64 << 20).unwrap();
    let data = crate::data::Data::read(&json).unwrap();
    let mut known: HashSet<(String, String)> = HashSet::new();
    for a in data.database.into_advisories() {
        for p in &a.affected {
            for id in std::iter::once(&a.id).chain(&a.aliases) {
                known.insert((p.package.purl(None), id.clone()));
            }
        }
    }
    let missing: Vec<String> = shipped()
        .ids()
        .filter(|(p, id)| !known.contains(&(p.purl(None), (*id).to_owned())))
        .map(|(p, id)| format!("{p} {id}"))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn a_fact_is_about_the_server_that_answered() {
    let apache = [("Server", "Apache/2.4.38 (Win64) OpenSSL/1.1.1")];
    assert_eq!(facts(&apache, "", false), ["apache-windows"]);
    assert_eq!(facts(&apache, "", true), ["apache-windows", "apache-http2"]);
    assert_eq!(
        facts(
            &[("Server", "Apache/2.4.38 (Unix)"), ("Upgrade", "h2,h2c")],
            "",
            false
        ),
        ["apache-unix", "apache-http2"]
    );
    // HTTP/2 answered by something in front says nothing about the rest.
    assert!(facts(&[("Server", "cloudflare")], "", true).is_empty());
    assert!(facts(&[("Server", "Apache-Coyote/1.1")], "", true).is_empty());
    assert!(facts(&[], "Apache/2.4.38 (Win64)", true).is_empty());
    // Another server's HTTP/3 offer is not nginx's.
    let alt = ("Alt-Svc", "h3=\":443\"; ma=86400");
    assert!(facts(&[("Server", "cloudflare"), alt], "", false).is_empty());
    assert_eq!(
        facts(&[("Server", "nginx/1.25.3"), alt], "", false),
        ["nginx-http3"]
    );
}

#[test]
fn a_phpinfo_page_says_how_php_runs_and_a_text_about_it_does_not() {
    let info = |api: &str| {
        format!(
            "<tr><td class=\"e\">System </td><td class=\"v\">Windows NT WEB 10.0 </td></tr>\n\
             <tr><td class=\"e\">Server API </td><td class=\"v\">{api} </td></tr>"
        )
    };
    assert_eq!(
        facts(&[], &info("CGI/FastCGI"), false),
        ["php-windows", "php-cgi"]
    );
    assert_eq!(
        facts(&[], &info("FPM/FastCGI"), false),
        ["php-windows", "php-fpm"]
    );
    assert!(facts(&[], "Server API: CGI/FastCGI, System: Windows NT", false).is_empty());
    let escaped = info("CGI/FastCGI").replace('<', "&lt;");
    assert!(facts(&[], &escaped, false).is_empty());
    // An error page that quotes one shows nothing.
    let text = info("CGI/FastCGI");
    let mut quoted = page(&[], &text);
    quoted.status = 404;
    assert!(shipped().observe(&quoted, false).is_empty());
}

#[test]
fn conditions_are_seen_only_when_every_need_is() {
    let id = "CVE-2024-4577";
    let answer = |facts: &[&str]| ask(PHP, id, facts, &[]).conditions;
    assert_eq!(answer(&[]), Conditions::Unknown);
    assert_eq!(answer(&["apache-windows"]), Conditions::Unknown);
    assert_eq!(answer(&["apache-windows", "php-cgi"]), Conditions::Seen);
    assert_eq!(
        answer(&["apache-windows", "php-module"]),
        Conditions::NotSeen
    );
    assert_eq!(answer(&["apache-unix"]), Conditions::NotSeen);
    // Two servers behind one address: nobody can tell.
    assert_eq!(
        answer(&["apache-windows", "apache-unix", "php-cgi"]),
        Conditions::Unknown
    );
    // What the design gives as its example.
    let fpm = "CVE-2019-11043";
    assert_eq!(ask(PHP, fpm, &[], &[]).conditions, Conditions::Unknown);
    let seen = ask(PHP, fpm, &[], &[NGINX]);
    assert_eq!(seen.conditions, Conditions::Seen);
    assert_eq!(
        seen.needs[0].because,
        ["nginx was found on this host and port"]
    );
    assert!(seen.note.contains("fastcgi_split_path_info"));
    assert!(shipped().asks_for(&purl(NGINX)) && !shipped().asks_for(&purl(PHP)));
}

/// A need that traffic cannot show never counts as seen, whatever was found.
#[test]
fn a_need_nobody_can_see_stays_unknown() {
    let rules = shipped();
    let host = Host {
        facts: rules
            .facts
            .iter()
            .map(|f| (f.id.clone(), Sighting::default()))
            .collect(),
        packages: rules
            .packages
            .iter()
            .map(|p| (p.clone(), Sighting::default()))
            .collect(),
    };
    for (package, id) in rules.ids() {
        let a = rules.answer(package, [id], &host).unwrap();
        for need in a.needs.iter().filter(|n| n.because.is_empty()) {
            assert_eq!(need.answer, Conditions::Unknown);
            assert_ne!(a.conditions, Conditions::Seen, "{id}");
        }
    }
    // HTTP/2 on the port of a Tomcat may be the server's in front of it.
    let a = ask(TOMCAT, "CVE-2023-44487", &["nginx-http2"], &[NGINX]);
    assert_eq!(a.conditions, Conditions::Unknown);
    let a = ask(NGINX, "CVE-2023-44487", &["nginx-http2"], &[]);
    assert_eq!(a.conditions, Conditions::Seen);
}

#[test]
fn rules_of_merged_records_all_count() {
    let host = Host {
        facts: [("apache-http2".to_owned(), Sighting::default())].into(),
        ..Host::default()
    };
    let both = ["CVE-2023-43622", "CVE-2020-9490"];
    let a = shipped().answer(&purl(APACHE), both, &host).unwrap();
    assert_eq!((a.needs.len(), a.conditions), (3, Conditions::Unknown));
    assert!(shipped().answer(&purl(NGINX), both, &host).is_none());
}

/// Conditions never make a vulnerability of a version that is not affected.
#[test]
fn conditions_seen_need_an_affected_version() {
    let data = baseline();
    let state = |version: &str| {
        let found = data
            .database
            .lookup(&purl(PHP), &Observed::new(purl(PHP).ecosystem(), version));
        let m = found.into_iter().find(|m| m.ids.contains(&"CVE-2024-4577"));
        let verdict = m.map_or(Verdict::NotAffected, |m| m.verdict);
        judge(&verdict, Conditions::Seen, None)
    };
    assert_eq!(state("8.3.7"), Some(CveState::ConditionsSeen));
    assert_eq!(state("8.3.8"), None);
}

#[test]
fn one_bad_rule_refuses_the_file() {
    let file = |facts: &str, conditions: &str| {
        ConditionRules::parse(&format!(
            r#"{{"format": 1, "facts": [{facts}], "conditions": [{conditions}]}}"#
        ))
    };
    let fact = r#"{"id": "f", "title": "F", "any": [{"header:server": "x"}]}"#;
    let rule =
        r#"{"package": "pkg:npm/a", "ids": ["CVE-1-1"], "needs": [{"what": "w", "seen": ["f"]}]}"#;
    assert!(file(fact, rule).is_ok());
    for (facts, conditions, why) in [
        (
            fact.replace("header:server", "cookie"),
            rule.to_owned(),
            "no such place",
        ),
        (
            fact.replace("\"x\"", "\"x*\""),
            rule.to_owned(),
            "empty text",
        ),
        (
            fact.replace("\"x\"", "\"(\""),
            rule.to_owned(),
            "fact \"f\"",
        ),
        (
            fact.replace("[{\"header:server\": \"x\"}]", "[{}]"),
            rule.to_owned(),
            "without a place",
        ),
        (format!("{fact}, {fact}"), rule.to_owned(), "named twice"),
        (fact.to_owned(), format!("{rule}, {rule}"), "two rules"),
        (
            fact.to_owned(),
            rule.replace("\"f\"", "\"g\""),
            "no such fact",
        ),
        (
            fact.to_owned(),
            rule.replace("\"f\"", "\"pkg:npm/a\""),
            "of its own",
        ),
        (
            fact.to_owned(),
            rule.replace("\"w\"", "\"a\\nb\""),
            "one line",
        ),
        (
            fact.to_owned(),
            rule.replace("\"needs\"", "\"wants\""),
            "wants",
        ),
    ] {
        let e = file(&facts, &conditions).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    assert!(ConditionRules::parse(r#"{"format": 2, "facts": [], "conditions": []}"#).is_err());
}
