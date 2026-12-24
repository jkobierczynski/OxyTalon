use std::cmp::Ordering::{self, Equal, Greater, Less};

use oxytalon_model::{Severity, Tier};
use serde_json::json;

use crate::cvss::{CvssVersion, Rating, Vector};
use crate::state::{Conditions, CveState, Evidence, Judged, Strength, Test, grade, judge};
use crate::*;

// ----- Names -----

#[test]
fn package_urls_round_trip() {
    for (eco, name, version, purl) in [
        (Ecosystem::Npm, "jquery", "1.8.3", "pkg:npm/jquery@1.8.3"),
        (
            Ecosystem::Npm,
            "@babel/core",
            "7.0.0",
            "pkg:npm/%40babel/core@7.0.0",
        ),
        (
            Ecosystem::Maven,
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        ),
        (
            Ecosystem::Go,
            "github.com/gin-gonic/gin",
            "v1.8.0+meta",
            "pkg:golang/github.com/gin-gonic/gin@v1.8.0%2Bmeta",
        ),
        (
            Ecosystem::Bitnami,
            "apache",
            "2.4.49",
            "pkg:bitnami/apache@2.4.49",
        ),
    ] {
        let p = Package::new(eco, name).unwrap();
        assert_eq!(p.purl(Some(version)), purl);
        assert_eq!(
            Package::from_purl(purl).unwrap(),
            (p.clone(), Some(version.to_owned()))
        );
        assert_eq!(Package::from_purl(&p.purl(None)).unwrap(), (p, None));
    }
    // A scope written plainly, a qualifier and a subpath.
    let (p, v) = Package::from_purl("pkg:npm/@babel/core@7.0.0?arch=x#dist").unwrap();
    assert_eq!((p.name(), v.as_deref()), ("@babel/core", Some("7.0.0")));
    for bad in [
        "npm/jquery",
        "pkg:npm",
        "pkg:deb/debian/curl",
        "pkg:npm/%zz",
        "pkg:npm/",
        "pkg:maven/log4j",
        "é",
    ] {
        assert!(Package::from_purl(bad).is_err(), "{bad}");
    }
}

#[test]
fn names_compare_as_their_ecosystem_compares_them() {
    let same = |eco, a, b| Package::new(eco, a).unwrap() == Package::new(eco, b).unwrap();
    assert!(same(Ecosystem::PyPi, "Flask_Login", "flask-login"));
    assert!(same(Ecosystem::PyPi, "zope.interface", "zope--interface"));
    assert!(same(Ecosystem::NuGet, "Newtonsoft.Json", "newtonsoft.json"));
    assert!(same(
        Ecosystem::Packagist,
        "Symfony/HTTP-Kernel",
        "symfony/http-kernel"
    ));
    // Two different packages on npm.
    assert!(!same(Ecosystem::Npm, "JSONStream", "jsonstream"));
    assert_eq!(
        Ecosystem::parse("Packagist:https://packages.drupal.org/8"),
        Some(Ecosystem::Packagist)
    );
    assert_eq!(Ecosystem::parse("Debian:12"), None);
}

#[test]
fn cpes_round_trip_and_compare_by_product() {
    let text = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*";
    let cpe = Cpe::parse(text).unwrap();
    assert_eq!(cpe.to_string(), text);
    assert_eq!(cpe.version(), Some("2.4.49"));
    assert_eq!(
        Cpe::application("Apache", "HTTP_Server").with_version("2.4.49"),
        cpe
    );
    let any = Cpe::application("apache", "http_server");
    assert_eq!(any.version(), None);
    assert!(any.same_product(&cpe));
    assert!(!any.same_product(&Cpe::application("apache", "tomcat")));

    let escaped = r"cpe:2.3:a:a\:b:c\+\+:1.0\(2\):*:*:*:*:node.js:*:*";
    let cpe = Cpe::parse(escaped).unwrap();
    assert_eq!((cpe.vendor(), cpe.product()), ("a:b", "c++"));
    assert_eq!(cpe.to_string(), escaped);

    for bad in [
        "cpe:/a:apache:http_server:2.4.49",
        "cpe:2.3:a:apache:http_server",
        "cpe:2.3:x:apache:http_server:*:*:*:*:*:*:*:*",
        "cpe:2.3:a::http_server:*:*:*:*:*:*:*:*",
        r"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:\",
    ] {
        assert!(Cpe::parse(bad).is_err(), "{bad}");
    }
}

// ----- Version order -----

fn order(eco: Ecosystem, a: &str, b: &str) -> Ordering {
    let read = |s| Version::parse(eco, s).unwrap_or_else(|| panic!("{eco} cannot read {s}"));
    read(a).compare(&read(b)).unwrap()
}

/// Real versions from OSV's exports with the answers of the ecosystems' own
/// implementations.
#[test]
fn versions_order_as_their_ecosystems_order_them() {
    use Ecosystem::{Maven, Npm, Packagist, PyPi, RubyGems};
    for (eco, a, b, want) in [
        // node-semver (loose)
        (Npm, "9.7.0-alpha.8", "9.7.0", Less),
        (Npm, "0.9.0-beta.4", "0.9.22-0", Less),
        (Npm, "9.8.0-alpha.7", "9.8.0-alpha.6", Greater),
        (Npm, "20.0.0-beta.1", "20.0.0-next.0", Less),
        (Npm, "15.6.0-canary.60", "15.6.0-canary.61", Less),
        (Npm, "1.5.0b2", "v1.5.4", Less),
        (Npm, "0.50.0a1", "0.50.0rc0", Less),
        // packaging
        (PyPi, "24.10.0rc1", "24.10rc1", Equal),
        (PyPi, "12.7.0b1", "12.7.0-beta.1", Equal),
        (PyPi, "2024.3.3.232706.dev0", "2024.3.0b7", Greater),
        (PyPi, "0.39.10", "0.39.2.dev54", Greater),
        (PyPi, "1.1.0b2", "1.1.68", Less),
        (PyPi, "0.32.2.dev3", "0.32.4", Less),
        (PyPi, "0.107", "0.107.0b5", Greater),
        // Gem::Version
        (RubyGems, "3.11.0.rc2", "3.11.0.rc.2", Equal),
        (RubyGems, "1.0.0.alpha.1", "1.0.alpha.1", Equal),
        (RubyGems, "1.19.1.pre.6", "1.19.1.pre.10", Less),
        (RubyGems, "12.0.0.rc6", "12.0.0.beta1", Greater),
        (RubyGems, "3.19.0", "3.19.0-rc-2", Greater),
        // ComparableVersion
        (Maven, "27.0.0", "27.0.0.Final", Equal),
        (Maven, "13.10.0.RELEASE", "13.10", Equal),
        (Maven, "2.12.4", "2.12.0-beta-5", Greater),
        (Maven, "18-ea+8", "18.8.2", Less),
        (Maven, "3.37", "3.37.0.CR1", Greater),
        (Maven, "2692.v76b_089ccd026", "2692.v76b", Greater),
        (Maven, "2.333.vc81e525974a_c", "2.333", Greater),
        (Maven, "1.48-beta-1", "1.48.1", Less),
        // Composer
        (Packagist, "v3.12.0RC1", "v3.12.0-rc.1", Equal),
        (Packagist, "3.1.0-rc1", "3.1-RC1", Equal),
        (Packagist, "2.15.2-beta", "2.15.1.1", Greater),
        (Packagist, "9.7.61188", "9.7-beta", Greater),
        (Packagist, "2.7.0.1", "2.7.0-beta-4", Greater),
        (Packagist, "22.10.0-beta1", "v22.10", Less),
    ] {
        assert_eq!(order(eco, a, b), want, "{eco}: {a} and {b}");
        assert_eq!(order(eco, b, a), want.reverse(), "{eco}: {b} and {a}");
    }
}

#[test]
fn server_versions_know_letters_and_packagers_revisions() {
    use Ecosystem::Bitnami;
    for (a, b, want) in [
        ("2.4.9", "2.4.49", Less),
        ("1.0.2k", "1.0.2", Greater),
        ("1.0.2k", "1.0.2zb", Less),
        ("8.1.0RC1", "8.1.0", Less),
        ("9.0.0-M3", "9.0.0.M10", Less),
        ("2.4.7-p3", "2.4.7", Greater),
        ("17.0.21-1", "17.0.21", Equal),
        ("9.0.35-3.57.3", "9.0.35", Equal),
    ] {
        assert_eq!(order(Bitnami, a, b), want, "{a} and {b}");
    }
}

#[test]
fn go_and_nuget_read_their_own_forms() {
    assert_eq!(order(Ecosystem::Go, "go1.21.1", "1.21.1"), Equal);
    assert_eq!(
        order(
            Ecosystem::Go,
            "v1.3.1-0.20190301021747-ccb9e902956d",
            "v1.3.1"
        ),
        Less
    );
    assert_eq!(order(Ecosystem::NuGet, "4.5.0", "4.5.0.0"), Equal);
    assert_eq!(order(Ecosystem::NuGet, "4.5.0.1", "4.5.0"), Greater);
    assert_eq!(order(Ecosystem::NuGet, "1.0.0-RC1", "1.0.0-rc1"), Equal);
}

#[test]
fn what_cannot_be_read_is_not_guessed() {
    let long = "1.".repeat(200);
    for eco in Ecosystem::ALL {
        for s in ["", "   ", "latest", "main", "unknown", "é1.0", "%s", &long] {
            assert!(Version::parse(eco, s).is_none(), "{eco}: {s}");
        }
    }
    // Four numbers are no npm version.
    assert!(Version::parse(Ecosystem::Npm, "3.3.0.1").is_none());
    let npm = Version::parse(Ecosystem::Npm, "1.0.0").unwrap();
    let gem = Version::parse(Ecosystem::RubyGems, "1.0.0").unwrap();
    assert_eq!(npm.compare(&gem), None);
}

// ----- Ranges -----

fn range(events: serde_json::Value) -> Range {
    serde_json::from_value(json!({ "events": events })).unwrap()
}

fn affected(eco: Ecosystem, r: &Range, version: &str) -> bool {
    match r.verdict(&Observed::new(eco, version)) {
        Verdict::Affected { .. } => true,
        Verdict::NotAffected => false,
        v => panic!("{version}: {v:?}"),
    }
}

#[test]
fn a_range_ends_at_its_fix() {
    let r = range(json!([
        {"fixed": "3.4.0"}, {"introduced": "1.1.4"},
        {"introduced": "4.0.0-beta"}, {"last_affected": "4.0.2"}
    ]));
    for (v, want) in [
        ("1.1.3", false),
        ("1.1.4", true),
        ("3.4.0-rc1", true),
        ("3.4.0", false),
        ("3.9.0", false),
        ("4.0.2", true),
        ("4.0.3", false),
    ] {
        assert_eq!(affected(Ecosystem::Npm, &r, v), want, "{v}");
    }
    let open = range(json!([{"introduced": "0"}]));
    assert!(affected(Ecosystem::Npm, &open, "0.0.0-a"));
    assert!(affected(Ecosystem::Npm, &open, "99.0.0"));
    let limit = range(json!([{"introduced": "0"}, {"limit": "2.0.0"}, {"limit": "*"}]));
    assert!(affected(Ecosystem::Npm, &limit, "1.9.9"));
    assert!(!affected(Ecosystem::Npm, &limit, "2.0.0"));
    // Nothing was ever introduced.
    assert!(!affected(Ecosystem::Npm, &Range::default(), "1.0.0"));
}

/// CVE-2021-42013: the fix of CVE-2021-41773 in 2.4.50 was incomplete.
#[test]
fn an_incomplete_fix_does_not_end_the_range() {
    let r = range(json!([
        {"introduced": "2.4.49"}, {"fixed": "2.4.50"},
        {"introduced": "2.4.50"}, {"fixed": "2.4.51"}
    ]));
    for (v, want) in [
        ("2.4.48", false),
        ("2.4.49", true),
        ("2.4.50", true),
        ("2.4.51", false),
    ] {
        assert_eq!(affected(Ecosystem::Bitnami, &r, v), want, "{v}");
    }
}

#[test]
fn a_partial_version_is_only_possibly_affected() {
    let eco = Ecosystem::Bitnami;
    let r = range(json!([{"introduced": "1.20.0"}, {"fixed": "1.24.3"}]));
    let verdict = |v| r.verdict(&Observed::new(eco, v));
    assert_eq!(Observed::new(eco, "1.24").precision(), Precision::Partial);
    assert_eq!(
        verdict("1.24"),
        Verdict::Possible {
            fixed: Some("1.24.3".into())
        }
    );
    assert!(matches!(verdict("1"), Verdict::Possible { .. }));
    // Every 1.22 is in the range, and no 1.25 is.
    assert!(matches!(verdict("1.22"), Verdict::Affected { .. }));
    assert!(matches!(verdict("1.22.x"), Verdict::Affected { .. }));
    assert_eq!(verdict("1.25"), Verdict::NotAffected);
    assert_eq!(verdict("1.19"), Verdict::NotAffected);
    // 1.2 is not 1.20.
    assert_eq!(verdict("1.2"), Verdict::NotAffected);

    // A version of its own where the ecosystem writes such; cut if told so.
    assert_eq!(
        Observed::new(Ecosystem::PyPi, "2.0").precision(),
        Precision::Exact
    );
    assert_eq!(
        Observed::partial(Ecosystem::PyPi, "2.0").precision(),
        Precision::Partial
    );
}

#[test]
fn what_cannot_be_read_is_undecided_and_never_a_match() {
    let all = range(json!([{"introduced": "0"}]));
    for v in ["", "latest", "x", ".x", "3.3.0.1"] {
        let seen = Observed::new(Ecosystem::Npm, v);
        assert_eq!(seen.precision(), Precision::None, "{v}");
        let verdict = all.verdict(&seen);
        assert!(matches!(verdict, Verdict::Undecided { .. }), "{v}");
        assert!(!verdict.is_match());
    }
    let odd = range(json!([{"introduced": "0"}, {"fixed": "next-release"}]));
    let verdict = odd.verdict(&Observed::new(Ecosystem::Npm, "1.0.0"));
    assert!(matches!(verdict, Verdict::Undecided { .. }));
}

// ----- The database -----

fn database(advisories: serde_json::Value) -> Database {
    Database::new(serde_json::from_value(advisories).unwrap()).unwrap()
}

fn django(id: &str, aliases: &[&str], fixed: &str) -> serde_json::Value {
    json!({
        "id": id, "aliases": aliases, "title": id,
        "affected": [{"package": "pkg:pypi/django",
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]}]
    })
}

fn lookup<'a>(db: &'a Database, version: &str) -> Vec<Match<'a>> {
    let p = Package::new(Ecosystem::PyPi, "Django").unwrap();
    db.lookup(&p, &Observed::new(Ecosystem::PyPi, version))
}

#[test]
fn records_of_one_vulnerability_are_one_match() {
    let db = database(json!([
        django("GHSA-aaaa", &["CVE-2025-0001"], "4.0"),
        django("PYSEC-1", &["CVE-2025-0001", "BIT-django-1"], "3.0"),
        // Joins the two through an id only one of them has.
        django("BIT-django-1", &[], "4.0"),
        django("GHSA-bbbb", &[], "4.0"),
    ]));
    let m = lookup(&db, "2.0");
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].id, "CVE-2025-0001");
    assert_eq!(
        m[0].ids,
        ["BIT-django-1", "CVE-2025-0001", "GHSA-aaaa", "PYSEC-1"]
    );
    assert!(!m[0].disputed);
    assert_eq!(m[1].id, "GHSA-bbbb");

    // The records disagree about 3.5: said, not hidden.
    let m = lookup(&db, "3.5");
    assert!(m[0].disputed && m[0].verdict.is_match());
    assert!(!m[1].disputed);

    assert!(lookup(&db, "4.0").is_empty());
    let other = Package::new(Ecosystem::PyPi, "flask").unwrap();
    assert!(
        db.lookup(&other, &Observed::new(Ecosystem::PyPi, "1.0"))
            .is_empty()
    );
}

#[test]
fn exploited_ones_come_first_then_the_higher_score() {
    let with = |id: &str, vector: Option<&str>, exploited: Option<&str>| {
        let mut a = django(id, &[], "9.0");
        a["scores"] = vector
            .iter()
            .map(|v| json!({"source": "github", "vector": v}))
            .collect();
        a["exploited"] = json!(exploited);
        a
    };
    let db = database(json!([
        with("CVE-1", None, None),
        with(
            "CVE-2",
            Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
            None
        ),
        with(
            "CVE-3",
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        ),
        with("CVE-4", None, Some("2021-10-07")),
        {"id": "CVE-0", "title": "unreadable", "affected": [{"package": "pkg:pypi/django",
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "??"}]}]}]},
    ]));
    let ids: Vec<&str> = lookup(&db, "1.0").iter().map(|m| m.id).collect();
    assert_eq!(ids, ["CVE-4", "CVE-3", "CVE-2", "CVE-1", "CVE-0"]);
}

#[test]
fn the_preferred_source_is_shown_with_its_vector() {
    let mut a = django("CVE-1", &[], "9.0");
    let nvd = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    let old = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
    let new = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    a["scores"] = json!([
        {"source": "nvd", "vector": nvd},
        {"source": "somebody", "vector": nvd},
        {"source": "vendor", "vector": "critical!"},
        {"source": "github", "vector": old},
        {"source": "github", "vector": new},
    ]);
    a["cwe"] = json!([89, 20]);
    let db = database(json!([a]));
    let m = lookup(&db, "1.0");
    let (score, vector) = m[0].score().unwrap();
    assert_eq!(
        (score.source, score.vector.as_str()),
        (ScoreSource::GitHub, new)
    );
    assert_eq!(vector.version(), CvssVersion::V4);
    assert_eq!(m[0].cwe(), [20, 89]);
}

#[test]
fn a_version_list_matches_its_own_versions() {
    let db = database(json!([{
        "id": "PYSEC-1", "title": "t",
        "affected": [{"package": "pkg:pypi/django", "versions": ["1.2.0", "odd-build", "3.0rc1"]}]
    }]));
    for (v, found) in [
        ("1.2", true),
        ("3.0-rc.1", true),
        ("1.2.1", false),
        ("3.0", false),
    ] {
        assert_eq!(!lookup(&db, v).is_empty(), found, "{v}");
    }
    assert!(lookup(&db, "odd-build")[0].verdict.is_match());
    assert!(!lookup(&db, "other-build")[0].verdict.is_match());
    let p = Package::new(Ecosystem::PyPi, "django").unwrap();
    let m = db.lookup(&p, &Observed::partial(Ecosystem::PyPi, "1.2"));
    assert!(matches!(m[0].verdict, Verdict::Possible { .. }));
}

#[test]
fn records_out_of_bounds_are_refused() {
    let refused = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut a = django("CVE-1", &[], "9.0");
        change(&mut a);
        Database::new(vec![serde_json::from_value(a).unwrap()]).is_err()
    };
    assert!(!refused(&|_| {}));
    assert!(refused(&|a| a["id"] = json!("")));
    assert!(refused(&|a| a["id"] = json!("CVE 1")));
    assert!(refused(&|a| a["title"] = json!("a\u{1b}[31m")));
    assert!(refused(&|a| a["title"] = json!("a".repeat(1001))));
    assert!(refused(&|a| a["aliases"] = json!(vec!["x"; 65])));
    assert!(refused(&|a| {
        a["affected"][0]["ranges"][0]["events"] = json!(vec![json!({"fixed": "1"}); 513]);
    }));
    // A package URL with a version is no package.
    let mut a = django("CVE-1", &[], "9.0");
    a["affected"][0]["package"] = json!("pkg:pypi/django@1.0");
    assert!(serde_json::from_value::<Advisory>(a).is_err());
}

// ----- CVSS -----

/// The version 4 scores are those of FIRST's own calculator.
#[test]
fn vectors_score_as_first_scores_them() {
    for (vector, tenths, rating) in [
        ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 100, Rating::High),
        ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 43, Rating::Medium),
        ("(AV:L/AC:H/Au:M/C:N/I:N/A:N)", 0, Rating::Low),
        (
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            61,
            Rating::Medium,
        ),
        (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            98,
            Rating::Critical,
        ),
        (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            100,
            Rating::Critical,
        ),
        (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            0,
            Rating::None,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            93,
            Rating::Critical,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
            100,
            Rating::Critical,
        ),
        (
            "CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P",
            12,
            Rating::Low,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
            0,
            Rating::None,
        ),
    ] {
        let v = Vector::parse(vector).unwrap_or_else(|| panic!("{vector}"));
        assert_eq!((v.tenths(), v.rating()), (tenths, rating), "{vector}");
    }
    let v = Vector::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
    assert_eq!(v.to_string(), "9.8 (critical, CVSS 3.1)");
}

#[test]
fn vectors_that_are_not_whole_have_no_score() {
    for bad in [
        "",
        "9.8",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:5.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ] {
        assert!(Vector::parse(bad).is_none(), "{bad}");
    }
}

// ----- States: a vulnerable version is not a confirmed vulnerability -----

const PRECISIONS: [Precision; 3] = [Precision::Exact, Precision::Partial, Precision::None];
const STRENGTHS: [Strength; 4] = [
    Strength::Weak,
    Strength::Medium,
    Strength::Strong,
    Strength::Exact,
];
const CONDITIONS: [Conditions; 3] = [Conditions::Seen, Conditions::NotSeen, Conditions::Unknown];

fn verdicts() -> [Verdict; 4] {
    [
        Verdict::Affected {
            introduced: None,
            fixed: None,
        },
        Verdict::Possible { fixed: None },
        Verdict::NotAffected,
        Verdict::Undecided {
            reason: String::new(),
        },
    ]
}

fn failed() -> Test {
    Test::Failed {
        check: "template:x".into(),
        at_ms: 5,
    }
}

/// Every way in, without a demonstration: never confirmed, never above
/// Medium, and above Low only when the conditions were seen too.
#[test]
fn nothing_but_a_demonstration_confirms() {
    let mut graded = 0;
    for verdict in verdicts() {
        for conditions in CONDITIONS {
            for test in [None, Some(Test::VersionOnly), Some(failed())] {
                let Some(state) = judge(&verdict, conditions, test.as_ref()) else {
                    assert!(!verdict.is_match());
                    continue;
                };
                assert!(verdict.is_match());
                assert!(!matches!(state, CveState::Confirmed { .. }));
                for precision in PRECISIONS {
                    for strength in STRENGTHS {
                        for (backportable, disputed) in
                            [(false, false), (false, true), (true, false), (true, true)]
                        {
                            let evidence = Evidence {
                                precision,
                                strength,
                                backportable,
                            };
                            let cve = Judged {
                                state: &state,
                                verdict: &verdict,
                                disputed,
                            };
                            let g = grade(evidence, &[cve]).unwrap();
                            graded += 1;
                            assert!(g.tier < Tier::Confirmed);
                            assert!(g.severity <= Severity::Medium);
                            if g.severity > Severity::Low {
                                assert_eq!(state, CveState::ConditionsSeen);
                                assert!(precision == Precision::Exact && !backportable);
                                assert!(strength > Strength::Weak && !disputed);
                                assert!(g.title.contains("not confirmed"));
                            } else {
                                assert!(g.title.contains("(version only)"));
                            }
                            if precision != Precision::Exact || backportable {
                                assert_eq!(g.severity, Severity::Info);
                                assert_eq!(g.tier, Tier::Tentative);
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(graded > 100);
}

#[test]
fn a_demonstration_confirms_and_is_its_own_finding() {
    let shown = Test::Demonstrated { finding: 7 };
    // It needs no version at all.
    for verdict in verdicts() {
        assert_eq!(
            judge(&verdict, Conditions::Unknown, Some(&shown)),
            Some(CveState::Confirmed { finding: 7 })
        );
    }
    let evidence = Evidence {
        precision: Precision::Exact,
        strength: Strength::Strong,
        backportable: false,
    };
    let verdict = &verdicts()[0];
    let confirmed = Judged {
        state: &CveState::Confirmed { finding: 7 },
        verdict,
        disputed: false,
    };
    let open = Judged {
        state: &CveState::VersionAffected,
        verdict,
        disputed: false,
    };
    assert_eq!(grade(evidence, &[confirmed]), None);
    assert_eq!(grade(evidence, &[]), None);
    // It does not lift the component's other advisories.
    let g = grade(evidence, &[confirmed, open]).unwrap();
    assert_eq!((g.severity, g.tier), (Severity::Low, Tier::Likely));
    assert_eq!(
        g.title,
        "has known advisories (version only); 1 confirmed separately"
    );
}

#[test]
fn a_failed_check_clears_nothing() {
    let verdict = &verdicts()[0];
    let state = judge(verdict, Conditions::Seen, Some(&failed())).unwrap();
    assert_eq!(
        state,
        CveState::NotReproduced {
            check: "template:x".into(),
            at_ms: 5
        }
    );
    let evidence = Evidence {
        precision: Precision::Exact,
        strength: Strength::Strong,
        backportable: false,
    };
    let cve = Judged {
        state: &state,
        verdict,
        disputed: false,
    };
    assert_eq!(grade(evidence, &[cve]).unwrap().severity, Severity::Low);
}

// ----- The data that ships -----

fn known(package: &str, version: &str) -> Vec<String> {
    let (package, _) = Package::from_purl(package).unwrap();
    let seen = Observed::new(package.ecosystem(), version);
    data::baseline()
        .database
        .lookup(&package, &seen)
        .into_iter()
        .filter(|m| m.verdict.is_match())
        .map(|m| m.id.to_owned())
        .collect()
}

#[test]
fn the_shipped_data_loads_and_knows_well_known_vulnerabilities() {
    let info = data::baseline().info();
    assert!(info.advisories > 15_000);
    assert!(info.sources.iter().any(|s| s.contains("CC-BY 4.0")));
    for (package, version, cve) in [
        ("pkg:npm/jquery", "1.8.3", "CVE-2020-11023"),
        ("pkg:npm/lodash", "4.17.11", "CVE-2019-10744"),
        ("pkg:npm/%40babel/traverse", "7.20.0", "CVE-2023-45133"),
        ("pkg:bitnami/apache", "2.4.49", "CVE-2021-41773"),
        ("pkg:bitnami/apache", "2.4.50", "CVE-2021-42013"),
        ("pkg:bitnami/apache", "2.2.8", "CVE-2011-3192"),
        ("pkg:bitnami/nginx", "1.18.0", "CVE-2021-23017"),
        ("pkg:bitnami/php", "7.3.10", "CVE-2019-11043"),
        ("pkg:composer/laravel/framework", "8.4.0", "CVE-2021-21263"),
        ("pkg:pypi/django", "3.2.0", "CVE-2021-35042"),
        ("pkg:bitnami/tomcat", "9.0.30", "CVE-2020-1938"),
    ] {
        let got = known(package, version);
        assert!(
            got.iter().any(|id| id == cve),
            "{package}@{version}: {got:?}"
        );
    }
    // Fixed versions, and one that never was a release.
    for (package, version, cve) in [
        ("pkg:npm/jquery", "3.7.1", "CVE-2020-11022"),
        ("pkg:bitnami/apache", "2.4.51", "CVE-2021-42013"),
        ("pkg:bitnami/nginx", "1.20.1", "CVE-2021-23017"),
        ("pkg:npm/lodash", "no version", "CVE-2019-10744"),
    ] {
        assert!(
            !known(package, version).iter().any(|id| id == cve),
            "{package}@{version}"
        );
    }
}

#[test]
fn data_files_of_another_format_or_with_a_bad_record_are_refused() {
    let file = |format: u32, title: &str| {
        serde_json::to_vec(&json!({
            "format": format,
            "date": "2026-12-24",
            "sources": ["a test"],
            "later": true,
            "advisories": [{"id": "X-1", "title": title, "affected": []}],
        }))
        .unwrap()
    };
    assert_eq!(
        data::Data::read(&file(1, "fine"))
            .unwrap()
            .info()
            .advisories,
        1
    );
    assert!(data::Data::read(&file(2, "fine")).is_err());
    assert!(data::Data::read(&file(1, "two\nlines")).is_err());
    assert!(data::Data::read(b"{").is_err());
}
