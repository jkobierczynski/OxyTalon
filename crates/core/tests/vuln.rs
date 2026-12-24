//! Components and their known vulnerabilities in the engine: what browser
//! traffic shows is named, its version compared with the shipped data, and
//! a match told apart from a confirmed vulnerability. Nothing is sent.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::vuln::{CHECK, ComponentReq, ComponentsReq, LookupReq};
use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope, Severity, Tier,
};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, SOURCE_VULN, Store};
use serde_json::Value;

#[path = "vuln/feed.rs"]
mod feed;

#[path = "vuln/confirm.rs"]
mod confirm;

#[path = "vuln/probe.rs"]
mod probe;

const JQUERY: &str = "/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(e,t){})();";

fn flow(host: &str, target: &str, headers: &str, body: &str) -> NewFlow {
    let message = |head: String, body: &str| CapturedMessage {
        head: head.into_bytes(),
        body: body.as_bytes().to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    };
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: message(format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n"), ""),
        response: Some(message(
            format!(
                "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n",
                body.len()
            ),
            body,
        )),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn script(host: &str, target: &str, body: &str) -> NewFlow {
    flow(
        host,
        target,
        "Content-Type: application/javascript\r\n",
        body,
    )
}

fn page(host: &str, target: &str, server: &str) -> NewFlow {
    let headers = format!("Server: {server}\r\nContent-Type: text/html\r\n");
    flow(host, target, &headers, "<html><p>Hello</p></html>")
}

fn open(dir: &Path) -> Arc<Engine> {
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = open(dir);
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("t".into())
}

/// Let go of the engine and wait until its workers did too.
async fn closed(e: Arc<Engine>) {
    let weak = Arc::downgrade(&e);
    drop(e);
    for _ in 0..1000 {
        if weak.strong_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the engine is still in use");
}

async fn scanned(e: &Arc<Engine>) {
    assert!(e.passive_idle(Duration::from_secs(60)).await);
}

fn findings(e: &Engine, source: Option<&str>) -> Vec<Finding> {
    e.findings(&FindingFilter {
        source: source.map(Into::into),
        limit: 500,
        ..Default::default()
    })
    .unwrap()
}

fn components(e: &Engine, r: ComponentsReq) -> Vec<Value> {
    let v = e.vuln_components_json(r).unwrap();
    assert!(v["note"].as_str().unwrap().contains("not a confirmed"));
    v["components"].as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vulnerable_version_is_one_low_finding_and_never_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for f in [
        script("www.acme.test", "/static/jquery.js", JQUERY),
        // The same library elsewhere on the host adds a place, no finding.
        script("www.acme.test", "/old/jquery.js", JQUERY),
        page("www.acme.test", "/", "nginx/1.18.0"),
        // A supported version of the same product.
        script(
            "new.acme.test",
            "/jquery.js",
            &JQUERY.replace("1.8.3", "3.7.1"),
        ),
        // Text about a version is no component.
        flow(
            "blog.acme.test",
            "/",
            "Content-Type: text/html\r\n",
            "<p>We moved from jQuery v1.8.3 and nginx/1.18.0 last year.</p>",
        ),
        // Out of scope.
        script("cdn.other.test", "/jquery.js", JQUERY),
    ] {
        e.record_flow(f).unwrap();
    }
    scanned(&e).await;

    let mut found = findings(&e, Some(SOURCE_VULN));
    found.sort_by(|a, b| a.title.cmp(&b.title));
    let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(
        titles,
        [
            "jquery 1.8.3 has known advisories (version only)",
            "nginx 1.18.0 has known advisories (version only)",
        ]
    );
    for f in &found {
        assert_eq!(f.check_id, CHECK);
        assert_eq!((f.severity, f.tier), (Severity::Low, Tier::Likely), "{f:?}");
        assert_eq!(f.host, "www.acme.test");
        assert!(f.description.contains("not a confirmed vulnerability"));
    }
    let jquery = &found[0];
    assert_eq!(jquery.param.as_deref(), Some("pkg:npm/jquery@1.8.3"));
    assert_eq!(jquery.occurrences, 2);
    assert!(jquery.description.contains("CVE-2020-11023"), "{jquery:?}");
    assert!(jquery.description.contains("fixed in 3.5.0"), "{jquery:?}");
    // The passive checks do not report the same again.
    let others = findings(&e, None);
    assert!(
        !others.iter().any(|f| f.check_id.contains("vulnerable")),
        "{others:?}"
    );

    let all = components(&e, ComponentsReq::default());
    let hosts: Vec<_> = all.iter().map(|c| c["host"].as_str().unwrap()).collect();
    assert!(!hosts.contains(&"cdn.other.test") && !hosts.contains(&"blog.acme.test"));
    let new = all.iter().find(|c| c["host"] == "new.acme.test").unwrap();
    assert_eq!(new["version"], "3.7.1");
    assert_eq!(new["advisories"], 0);
    assert!(new["finding_id"].is_null());

    let hit = components(
        &e,
        ComponentsReq {
            vulnerability: Some("cve-2020-11023".into()),
            ..Default::default()
        },
    );
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert_eq!(hit[0]["urls"].as_array().unwrap().len(), 2);
    let one = e
        .vuln_component_json(ComponentReq {
            id: hit[0]["id"].as_i64().unwrap(),
        })
        .unwrap();
    assert_eq!(one["finding"]["id"], jquery.id);
    let cve = one["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "CVE-2020-11023")
        .unwrap();
    assert_eq!(cve["state"], "version_affected");
    assert_eq!(cve["fixed"], "3.5.0");
    assert_eq!(cve["cwe"][0], 79);
    // The score is shown, and is not the finding's severity.
    assert!(cve["cvss_score"].as_f64().unwrap() >= 6.0, "{cve}");
    assert!(cve["finding_id"].is_null());
    let missing = e.vuln_component_json(ComponentReq { id: 999 });
    assert_eq!(missing.unwrap_err().code, ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_that_says_less_gives_a_weaker_finding() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // Ubuntu puts fixes into the old version; a bare 1.18 is any 1.18.x.
    e.record_flow(page("a.acme.test", "/", "Apache/2.4.41 (Ubuntu)"))
        .unwrap();
    e.record_flow(page("b.acme.test", "/", "nginx/1.18"))
        .unwrap();
    // No version at all: named, nothing to say about it.
    e.record_flow(page("c.acme.test", "/", "nginx")).unwrap();
    scanned(&e).await;
    let found = findings(&e, Some(SOURCE_VULN));
    assert_eq!(found.len(), 2, "{found:?}");
    for f in &found {
        assert_eq!((f.severity, f.tier), (Severity::Info, Tier::Tentative));
    }
    let c = components(
        &e,
        ComponentsReq {
            host: Some("c.acme.test".into()),
            ..Default::default()
        },
    );
    assert_eq!(c.len(), 1);
    assert_eq!(c[0]["name"], "nginx");
    assert!(c[0]["version"].is_null() && c[0]["finding_id"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_module_off_the_passive_checks_do_their_old_work() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_module_enabled(&me(), "vuln", false).unwrap();
    e.record_flow(script("www.acme.test", "/jquery.js", JQUERY))
        .unwrap();
    e.record_flow(page("www.acme.test", "/", "Apache/2.4.49"))
        .unwrap();
    scanned(&e).await;
    let checks: Vec<String> = findings(&e, None).into_iter().map(|f| f.check_id).collect();
    for c in ["vulnerable-js-library", "server-version-vulnerable"] {
        assert!(checks.iter().any(|x| x == c), "{c}: {checks:?}");
    }
    assert!(!checks.iter().any(|c| c == CHECK));
    let off = e.vuln_components_json(ComponentsReq::default());
    assert_eq!(off.unwrap_err().code, ErrorCode::PermissionDenied);
}

/// Another OxyTalon brings other data: stored components are compared again
/// at start, without a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_components_follow_the_data() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for host in ["www.acme.test", "b.acme.test"] {
        e.record_flow(script(host, "/jquery.js", JQUERY)).unwrap();
    }
    e.record_flow(script(
        "new.acme.test",
        "/jquery.js",
        &JQUERY.replace("1.8.3", "3.7.1"),
    ))
    .unwrap();
    scanned(&e).await;
    let (old, new) = {
        let c = components(&e, ComponentsReq::default());
        let id = |host: &str| {
            c.iter().find(|c| c["host"] == host).unwrap()["id"]
                .as_i64()
                .unwrap()
        };
        (id("www.acme.test"), id("new.acme.test"))
    };
    let finding = |host: &str| {
        let all = findings(&e, Some(SOURCE_VULN));
        all.iter().find(|f| f.host == host).unwrap().id
    };
    let (finding, taken_back) = (finding("www.acme.test"), finding("b.acme.test"));
    closed(e).await;

    // As if older data had listed nothing for 1.8.3, and had listed
    // something for 3.7.1 that was taken back since.
    let mut s = Store::open(dir.path()).unwrap();
    s.set_component_advisories(old, "baseline 2020-01-01", 0, &[])
        .unwrap();
    s.set_component_advisories(new, "baseline 2020-01-01", 0, &[])
        .unwrap();
    s.set_component_finding(old, 0).unwrap();
    s.set_component_finding(new, taken_back).unwrap();
    drop(s);

    let e = open(dir.path());
    let mut done = false;
    for _ in 0..600 {
        let c = components(&e, ComponentsReq::default());
        let stale = |c: &Value| c["data"] == "baseline 2020-01-01";
        if !c.iter().any(stale) {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done, "not compared again");
    let c = e.vuln_component_json(ComponentReq { id: old }).unwrap();
    assert!(c["component"]["advisories"].as_u64().unwrap() > 0);
    assert_eq!(c["component"]["finding_id"], finding);
    let f = e.finding(taken_back).unwrap();
    assert_eq!(f.finding.tier, Tier::Refuted, "nothing is listed any more");
    let note = f.verifications[0].note.as_deref().unwrap();
    assert!(note.contains("lists no advisory"), "{note}");
}

/// A component whose finding could not be brought up to date does not count
/// as compared, so the next start tries it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_component_counts_as_compared_only_after_its_finding() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let current = JQUERY.replace("1.8.3", "3.7.1");
    for host in ["a.acme.test", "b.acme.test"] {
        e.record_flow(script(host, "/jquery.js", &current)).unwrap();
    }
    scanned(&e).await;
    let mut ids: Vec<i64> = components(&e, ComponentsReq::default())
        .iter()
        .map(|c| c["id"].as_i64().unwrap())
        .collect();
    ids.sort_unstable();
    let [first, second] = ids[..] else {
        panic!("{ids:?}")
    };
    closed(e).await;

    // The first one's finding is not there, so withdrawing it fails.
    let old = "baseline 2020-01-01";
    let mut s = Store::open(dir.path()).unwrap();
    for id in [first, second] {
        s.set_component_advisories(id, old, 0, &[]).unwrap();
    }
    s.set_component_finding(first, 999_999).unwrap();
    drop(s);

    // They are compared in the order of their ids.
    let e = open(dir.path());
    let data = |id: i64| {
        let all = components(&e, ComponentsReq::default());
        let c = all.iter().find(|c| c["id"] == id).unwrap();
        c["data"].as_str().unwrap().to_owned()
    };
    for _ in 0..600 {
        if data(second) != old {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(data(second), old, "not compared again");
    assert_eq!(data(first), old, "its finding was not updated");
}

/// An answer over HTTP/2, as the proxy stores it.
fn page2(host: &str, target: &str, server: &str) -> NewFlow {
    let mut f = page(host, target, server);
    f.http_version = HttpVersion::Http2;
    let head = format!(":status: 200\r\nserver: {server}\r\ncontent-type: text/html\r\n\r\n");
    f.response.as_mut().unwrap().head = head.into_bytes();
    f
}

/// The finding of the one component on `host` whose name starts so.
fn finding_of(e: &Engine, host: &str, product: &str) -> Finding {
    let mut all = findings(e, Some(SOURCE_VULN));
    all.retain(|f| f.host == host && f.title.starts_with(product));
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

/// One advisory of the one component on `host` of this package.
fn advisory_of(e: &Engine, host: &str, package: &str, cve: &str) -> Value {
    let all = components(
        e,
        ComponentsReq {
            host: Some(host.into()),
            ..Default::default()
        },
    );
    let id = all.iter().find(|c| c["package"] == package).unwrap()["id"].as_i64();
    let v = e
        .vuln_component_json(ComponentReq { id: id.unwrap() })
        .unwrap();
    let list = v["advisories"].as_array().unwrap();
    list.iter().find(|a| a["id"] == cve).unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conditions_seen_make_a_finding_medium_and_never_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (host, apache, cve) = ("www.acme.test", "pkg:bitnami/apache", "CVE-2023-43622");
    e.record_flow(page(host, "/", "Apache/2.4.57")).unwrap();
    // HTTP/2 of something in front says nothing about Apache, nor does
    // Apache's own on another host.
    e.record_flow(page2(host, "/cdn", "cloudflare")).unwrap();
    e.record_flow(page2("other.acme.test", "/", "Apache/2.4.57"))
        .unwrap();
    scanned(&e).await;
    let f = finding_of(&e, host, "Apache");
    assert_eq!((f.severity, f.tier), (Severity::Low, Tier::Likely));
    assert!(f.title.contains("version only"), "{f:?}");
    let a = advisory_of(&e, host, apache, cve);
    assert_eq!(a["state"], "version_affected");
    assert_eq!(a["conditions"], "unknown");
    assert_eq!(a["needs"][0]["answer"], "unknown");

    let at = e.record_flow(page2(host, "/h2", "Apache/2.4.57")).unwrap();
    scanned(&e).await;
    let f = finding_of(&e, host, "Apache");
    assert_eq!((f.severity, f.tier), (Severity::Medium, Tier::Likely));
    assert!(f.title.contains("not confirmed"), "{f:?}");
    assert!(f.description.contains("None of them was tried"), "{f:?}");
    assert!(f.description.contains("was seen on this host"), "{f:?}");
    let a = advisory_of(&e, host, apache, cve);
    assert_eq!(a["state"], "conditions_seen");
    assert_eq!(a["needs"][0]["flows"], serde_json::json!([at]));
    // One that also needs something traffic cannot show stays as it was.
    let a = advisory_of(&e, host, apache, "CVE-2024-38475");
    assert_eq!(a["state"], "version_affected");
    // Nothing anywhere became confirmed.
    for f in findings(&e, Some(SOURCE_VULN)) {
        assert!(f.severity <= Severity::Medium && f.tier < Tier::Confirmed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conditions_never_make_up_for_an_unsure_version() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for (host, server) in [
        ("a.acme.test", "Apache/2.4"),
        ("b.acme.test", "Apache/2.4.57 (Debian)"),
    ] {
        e.record_flow(page2(host, "/", server)).unwrap();
        scanned(&e).await;
        let f = finding_of(&e, host, "Apache");
        assert_eq!(f.severity, Severity::Info, "{server}: {f:?}");
        assert!(f.tier <= Tier::Likely, "{server}");
    }
}

/// CVE-2019-11043 is about PHP under FPM behind nginx: another component,
/// found later or earlier, answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_component_of_the_host_answers_what_another_needs() {
    const PHP: &str = "pkg:bitnami/php";
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let php = |host: &str, body: &str| {
        flow(
            host,
            "/index.php",
            "X-Powered-By: PHP/7.2.10\r\nContent-Type: text/html\r\n",
            body,
        )
    };
    let host = "shop.acme.test";
    let state = |host: &str| advisory_of(&e, host, PHP, "CVE-2019-11043")["state"].clone();
    e.record_flow(php(host, "<html></html>")).unwrap();
    // Another port is another server.
    let mut elsewhere = page(host, "/", "nginx/1.28.0");
    elsewhere.port = 8443;
    e.record_flow(elsewhere).unwrap();
    scanned(&e).await;
    assert_eq!(state(host), "version_affected");
    assert_eq!(finding_of(&e, host, "PHP").severity, Severity::Low);

    e.record_flow(page(host, "/", "nginx/1.28.0")).unwrap();
    scanned(&e).await;
    assert_eq!(state(host), "conditions_seen");
    let f = finding_of(&e, host, "PHP");
    assert_eq!((f.severity, f.tier), (Severity::Medium, Tier::Likely));
    assert!(f.description.contains("CVE-2019-11043"), "{f:?}");

    // The other way round.
    let late = "late.acme.test";
    e.record_flow(page(late, "/", "nginx/1.28.0")).unwrap();
    e.record_flow(php(late, "<html></html>")).unwrap();
    scanned(&e).await;
    assert_eq!(state(late), "conditions_seen");

    // Signs that disagree show nothing: the finding goes back.
    let info = "<tr><td class=\"e\">Server API </td><td class=\"v\">Apache 2.0 Handler </td></tr>";
    e.record_flow(php(host, info)).unwrap();
    scanned(&e).await;
    assert_eq!(state(host), "version_affected");
    let f = finding_of(&e, host, "PHP");
    assert_eq!(f.severity, Severity::Low, "{f:?}");
    assert!(f.title.contains("version only"), "{f:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_answers_for_any_product_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let look = |product: &str, version: &str| {
        e.vuln_lookup_json(LookupReq {
            product: product.into(),
            version: version.into(),
        })
    };
    let ids = |v: &Value| -> Vec<String> {
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["advisories"].as_array().unwrap())
            .map(|a| a["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let v = look("jQuery", "1.8.3").unwrap();
    assert!(ids(&v).contains(&"CVE-2020-11023".to_owned()), "{v}");
    let v = look("pkg:pypi/django@3.2.0", "").unwrap();
    assert!(ids(&v).contains(&"CVE-2021-35042".to_owned()), "{v}");
    assert!(ids(&look("jquery", "3.7.1").unwrap()).is_empty());
    assert_eq!(
        look("jquery", "").unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let e = look("no such product", "1.0").unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert!(e.message.contains("package URL"), "{e:?}");
}
