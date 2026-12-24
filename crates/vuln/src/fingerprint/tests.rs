use std::sync::LazyLock;

use super::*;
use crate::state::Strength;

static FINGERPRINTS: LazyLock<Fingerprints> = LazyLock::new(|| {
    Fingerprints::new(include_str!("../../../scan/data/jsrepository.json"), RULES).unwrap()
});

fn identify(url: &str, status: u16, headers: &[(&str, &str)], body: &str) -> Vec<Found> {
    FINGERPRINTS.identify(&Page {
        url,
        status,
        headers,
        body: body.as_bytes(),
    })
}

/// `name version`, or `name` alone.
fn names(found: &[Found]) -> Vec<String> {
    found
        .iter()
        .map(|f| match &f.version {
            Some(v) => format!("{} {v}", f.name),
            None => f.name.clone(),
        })
        .collect()
}

fn file(url: &str, body: &str) -> Vec<Found> {
    identify(url, 200, &[("Content-Type", "text/plain")], body)
}

fn html(body: &str) -> Vec<Found> {
    identify(
        "https://app.test/",
        200,
        &[("Content-Type", "text/html")],
        body,
    )
}

fn script(body: &str) -> Vec<Found> {
    let js = [("Content-Type", "text/javascript")];
    identify("https://app.test/static/a81f.js", 200, &js, body)
}

fn one(found: Vec<Found>) -> Found {
    assert_eq!(found.len(), 1, "{found:#?}");
    found.into_iter().next().unwrap()
}

#[test]
fn a_header_names_the_server_and_its_distribution() {
    let plain = one(identify(
        "https://app.test/",
        200,
        &[("Server", "nginx/1.24.0")],
        "",
    ));
    assert_eq!(plain.version.as_deref(), Some("1.24.0"));
    assert_eq!(plain.source, Source::Header);
    assert_eq!(plain.strength, Strength::Strong);
    assert_eq!(plain.evidence, "nginx/1.24.0");
    assert!(plain.cpe.is_some() && plain.package.is_some());
    assert!(!plain.backportable);

    // Ubuntu puts fixes in 1.24.0 without changing the number.
    let ubuntu = one(identify(
        "https://app.test/",
        200,
        &[("server", "nginx/1.24.0 (Ubuntu)")],
        "",
    ));
    assert_eq!(ubuntu.version.as_deref(), Some("1.24.0"));
    assert!(ubuntu.backportable && ubuntu.trust().unwrap().backportable);

    let silent = one(identify(
        "https://app.test/",
        200,
        &[("Server", "nginx")],
        "",
    ));
    assert_eq!(silent.version, None);
    assert!(silent.observed().is_none() && silent.trust().is_none());
}

#[test]
fn a_cookie_names_a_product_only() {
    let found = one(identify(
        "https://app.test/",
        200,
        &[("Set-Cookie", "laravel_session=9.1.0; path=/")],
        "",
    ));
    assert_eq!((found.name.as_str(), found.version), ("Laravel", None));
    assert_eq!(found.strength, Strength::Weak);
    assert_eq!(found.evidence, "laravel_session", "never the value");
}

#[test]
fn a_banner_is_read_and_a_sentence_is_not() {
    let found = one(script("/*! jQuery v3.4.1 | (c) JS Foundation */"));
    assert_eq!(names(std::slice::from_ref(&found)), ["jquery 3.4.1"]);
    assert_eq!(found.source, Source::Content);
    assert_eq!(found.package.unwrap().purl(None), "pkg:npm/jquery");

    for quiet in [
        "/* jQuery 1.9 removed the live method */",
        "// we need lodash 4.17.21 or newer",
        "/*! acme-widgets v3.4.1 | MIT */",
        "throw new Error('react 16.8.0 is required')",
    ] {
        assert_eq!(names(&script(quiet)), [""; 0], "{quiet}");
    }
}

#[test]
fn angular_and_angularjs_are_two_packages() {
    assert_eq!(
        names(&script("/**\n * @license Angular v20.3.13\n * (c) 2025 */")),
        ["@angular/core 20.3.13"]
    );
    assert_eq!(
        names(&script(
            "/*\n AngularJS v1.8.2\n (c) 2010-2020 Google LLC. */"
        )),
        ["angular 1.8.2"]
    );
}

#[test]
fn a_version_written_in_parts_is_put_together() {
    let found = script("// threejs.org/license\nconst REVISION = '150';");
    assert_eq!(names(&found), ["three 0.150.0"]);
}

#[test]
fn a_missing_script_answered_with_a_page_is_no_library() {
    let url = "https://app.test/js/jquery-1.12.4.min.js";
    let js = [("Content-Type", "text/javascript")];
    let there = one(identify(url, 200, &js, "x()"));
    assert_eq!(there.version.as_deref(), Some("1.12.4"));
    assert_eq!(there.strength, Strength::Weak, "a name anyone can give");
    assert!(identify(url, 404, &js, "x()").is_empty());
    let page = [("Content-Type", "text/html")];
    assert!(identify(url, 200, &page, "<p>Not found</p>").is_empty());
}

#[test]
fn pages_show_what_they_load() {
    let found = html(concat!(
        r#"<script src="https://cdn.jsdelivr.net/npm/vue@3.2.47/dist/vue.global.js"></script>"#,
        r#"<script src='//cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.20/lodash.min.js'></script>"#,
        r#"<script src="https://unpkg.com/react@17/umd/react.js"></script>"#,
        r#"<link rel=stylesheet href=https://cdn.jsdelivr.net/npm/@scope/kit@1.2.3/kit.css>"#,
    ));
    assert_eq!(
        names(&found),
        ["@scope/kit 1.2.3", "lodash 4.17.20", "react", "vue 3.2.47"],
        "`react@17` is whatever 17 is newest"
    );
    for f in &found {
        assert_eq!((f.source, f.strength), (Source::Url, Strength::Strong));
        assert!(f.loaded_from.is_some());
    }

    let combined = html(
        r#"<script src="https://cdn.jsdelivr.net/combine/npm/jquery@3.6.0/a.js,npm/vue@2.6.14/b.js"></script>"#,
    );
    assert_eq!(names(&combined), ["jquery 3.6.0", "vue 2.6.14"]);
}

#[test]
fn inline_scripts_are_read_as_code() {
    let found = one(html(
        "<p>/*! jQuery v1.0.0 | in text */</p><script>/*! jQuery v3.5.0 | (c) */</script>",
    ));
    assert_eq!(found.version.as_deref(), Some("3.5.0"));
}

#[test]
fn wordpress_does_not_give_its_version_to_a_plugin() {
    let found = html(concat!(
        r#"<meta name="generator" content="WordPress 6.4.2" />"#,
        r#"<script src="/wp-content/plugins/contact-form-7/a.js?ver=5.8.1"></script>"#,
        r#"<script src="/wp-content/plugins/akismet/b.js?ver=6.4.2"></script>"#,
    ));
    assert_eq!(
        names(&found),
        [
            "WordPress 6.4.2",
            "wordpress-plugin:akismet",
            "wordpress-plugin:contact-form-7 5.8.1"
        ]
    );
}

#[test]
fn one_product_found_twice_is_listed_once() {
    // The banner is stronger than the file name.
    let js = [("Content-Type", "text/javascript")];
    let body = "/*! jQuery v3.4.1 | (c) JS Foundation */";
    let same = one(identify("https://app.test/jquery-3.4.1.js", 200, &js, body));
    assert_eq!(same.source, Source::Content);
    // Sources that disagree are both kept.
    let both = identify("https://app.test/jquery-3.4.0.js", 200, &js, body);
    assert_eq!(names(&both), ["jquery 3.4.0", "jquery 3.4.1"]);
}

#[test]
fn npm_lock_files() {
    let v3 = file(
        "https://app.test/package-lock.json",
        r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/a/node_modules/@s/b":{"version":"2.0.0"},
            "node_modules/old":{"name":"lodash","version":"3.10.1"},
            "node_modules/jest":{"version":"29.0.0","dev":true},
            "node_modules/link":{"version":"file:../link"}}}"#,
    );
    assert_eq!(
        names(&v3),
        ["@s/b 2.0.0", "lodash 3.10.1", "lodash 4.17.20"]
    );
    assert!(v3.iter().all(|f| f.strength == Strength::Exact));

    let v1 = file(
        "https://app.test/package-lock.json",
        r#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},
            "old":{"version":"npm:lodash@3.10.1"},
            "jest":{"version":"29.0.0","dev":true}}}"#,
    );
    assert_eq!(names(&v1), ["a 1.0.0", "b 2.0.0", "lodash 3.10.1"]);
}

#[test]
fn yarn_and_composer_lock_files() {
    let yarn = file(
        "https://app.test/yarn.lock",
        "# yarn lockfile v1\n\n\"@s/b@^2.0.0\", \"@s/b@^2.1.0\":\n  version \"2.1.3\"\n  dependencies:\n    version \"^9.0.0\"\n\nlodash@^4.0.0:\n  version \"4.17.20\"\n",
    );
    assert_eq!(names(&yarn), ["@s/b 2.1.3", "lodash 4.17.20"]);
    let berry = file(
        "https://app.test/yarn.lock",
        "__metadata:\n  version: 6\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n\n\"old@npm:lodash@^3.0.0\":\n  version: 3.10.1\n",
    );
    assert_eq!(names(&berry), ["lodash 3.10.1"]);

    let lock = r#"{"packages":[{"name":"monolog/monolog","version":"v2.3.0"}],
        "packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}"#;
    assert_eq!(
        names(&file("https://app.test/composer.lock", lock)),
        ["monolog/monolog v2.3.0"]
    );
}

#[test]
fn source_maps_name_the_packages_in_a_bundle() {
    let found = file(
        "https://app.test/app.js.map",
        r#"{"version":3,"sources":[
            "webpack:///./src/index.js",
            "webpack:///./node_modules/moment/moment.js",
            "../node_modules/.pnpm/@s+b@2.1.3/node_modules/@s/b/index.js",
            "../node_modules/.pnpm/lodash@4.17.20/node_modules/lodash/map.js",
            null],"mappings":""}"#,
    );
    assert_eq!(names(&found), ["@s/b 2.1.3", "lodash 4.17.20", "moment"]);
    assert!(found.iter().all(|f| f.strength == Strength::Medium));
}

#[test]
fn junk_is_read_without_harm() {
    for body in [
        "",
        "{",
        "[]",
        "{\"packages\":7}",
        "\u{0}\u{feff}/*!",
        "{\"version\":3",
    ] {
        for name in [
            "package-lock.json",
            "yarn.lock",
            "composer.lock",
            "a.map",
            "a.js",
        ] {
            let found = file(&format!("https://app.test/{name}"), body);
            assert!(found.is_empty(), "{name} {body:?}: {found:?}");
        }
    }
    assert!(identify("", 0, &[], "").is_empty());
}

#[test]
fn a_file_with_one_bad_rule_is_refused() {
    let with = |rule: &str| {
        Rules::parse(&format!(
            r#"{{"format":1,"products":[{{"name":"x","match":[{rule}]}}],"libraries":{{}}}}"#
        ))
        .map(|_| ())
    };
    with(r#"{"in":"script","re":"x/{v}","strength":"strong"}"#).unwrap();
    with(r#"{"in":"script","re":"x ([0-9]+) ([0-9]+)","version":"$1.$2.0","strength":"strong"}"#)
        .unwrap();
    for (rule, why) in [
        (r#"{"in":"body","re":"x","strength":"strong"}"#, "no place"),
        (
            r#"{"in":"header:Server","re":"x","strength":"strong"}"#,
            "no place",
        ),
        (
            r#"{"in":"script","re":"x*","strength":"strong"}"#,
            "empty text",
        ),
        (
            r#"{"in":"script","re":"(x","strength":"strong"}"#,
            "unclosed",
        ),
        (
            r#"{"in":"script","re":"(x) {v}","strength":"strong"}"#,
            "at most one",
        ),
        (
            r#"{"in":"script","re":"{v} {v}","strength":"strong"}"#,
            "at most one",
        ),
        (
            r#"{"in":"script","re":"x{v}","version":"$1","strength":"strong"}"#,
            "at most one",
        ),
        (
            r#"{"in":"script","re":"(x) (y)","version":"$1","strength":"strong"}"#,
            "at most one",
        ),
        (
            r#"{"in":"script","re":"(x)","version":"9$1","strength":"strong"}"#,
            "at most one",
        ),
        (
            r#"{"in":"script","re":"(?:\\w{1000}){1000}","strength":"strong"}"#,
            "size limit",
        ),
        (r#"{"in":"script","re":"x","strength":"sure"}"#, "sure"),
        (
            r#"{"in":"script","re":"x","strength":"strong","run":"y"}"#,
            "run",
        ),
    ] {
        let e = with(rule).unwrap_err();
        assert!(e.contains(why), "{rule}: {e}");
    }
    let twice = r#"{"format":1,"products":[],"libraries":{"pkg:npm/a":["x"],"pkg:npm/b":["X"]}}"#;
    assert!(Rules::parse(twice).unwrap_err().contains("twice"));
    let newer = r#"{"format":2,"products":[],"libraries":{}}"#;
    assert!(Rules::parse(newer).unwrap_err().contains("format 2"));
}
