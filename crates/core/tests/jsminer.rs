//! JS Miner in the engine: scripts, inline scripts and source maps the
//! browser fetched are analysed once per distinct text, their items stored,
//! their hints raised as findings (values redacted), their parameter names
//! learned for Param Miner. In scope and proxied traffic only; the module
//! switch stops it. Nothing is sent: a referenced map waits for traffic.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JsAssetQuery, JsItemQuery, MinerWordQuery, Store};

fn flow(host: &str, target: &str, ct: &str, body: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
        }),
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

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("t".into())
}

const JS: &str = "application/javascript";

/// Assembled at run time so push protection does not take it for a real
/// credential.
fn webhook() -> String {
    format!(
        "https://hooks.{}.com/services/T0ABCDEFG/B0ABCDEFG/{}",
        "slack", "abcdefghijklmnopqrstuvwx"
    )
}

fn bundle() -> String {
    format!(
        r#"function load(id) {{
  return fetch("/api/v1/users?id=" + id + "&expand=roles", {{ method: "POST" }});
}}
var hook = "{}";
document.getElementById("out").innerHTML = location.hash;
//# sourceMappingURL=app.js.map
"#,
        webhook()
    )
}

const MAP: &str = r#"{"version":3,"file":"app.js","sources":["webpack:///src/admin.js"],
"sourcesContent":["// TODO remove before release\nfetch('/internal/admin/reset?token=' + t);\n"],
"names":[],"mappings":"AAAA"}"#;

fn assets(e: &Engine, kind: &str) -> Vec<oxytalon_store::JsAsset> {
    e.js_assets(&JsAssetQuery {
        kind: Some(kind),
        limit: 100,
        ..Default::default()
    })
    .unwrap()
}

fn values(e: &Engine, kind: &str) -> Vec<String> {
    e.js_items(&JsItemQuery {
        kind: Some(kind),
        limit: 1000,
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .map(|i| i.value)
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_maps_and_inline_scripts_are_mined_once_each() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let first = e
        .record_flow(flow("www.acme.test", "/static/app.js", JS, &bundle()))
        .unwrap()
        .0;
    // The same bytes again (another path): linked, not analysed again.
    let again = e
        .record_flow(flow("cdn.acme.test", "/v2/app.js", JS, &bundle()))
        .unwrap()
        .0;
    // An HTML page with an inline script, and one without any.
    e.record_flow(flow(
        "www.acme.test",
        "/",
        "text/html",
        r#"<html><script>fetch("/api/v1/session")</script><script src="/static/app.js"></script></html>"#,
    ))
    .unwrap();
    e.record_flow(flow("www.acme.test", "/plain", "text/html", "<p>hi</p>"))
        .unwrap();
    // Out of scope, and the tools' own traffic: never read.
    e.record_flow(flow("other.test", "/x.js", JS, r#"fetch("/api/outside")"#))
        .unwrap();
    let mut probe = flow("www.acme.test", "/probe.js", JS, r#"fetch("/api/probe")"#);
    probe.origin = Origin::Agent("a".into());
    e.record_flow(probe).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let scripts = assets(&e, "script");
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    let s = &scripts[0];
    assert_eq!(s.url, "https://www.acme.test/static/app.js");
    assert_eq!(
        (s.flows, s.first_flow, s.last_flow),
        (2, Some(first), Some(again))
    );
    assert_eq!(
        s.map_url.as_deref(),
        Some("https://www.acme.test/static/app.js.map")
    );
    assert_eq!(s.map_state, "referenced");
    let (got, flows) = e.js_asset(&s.hash[..10], 10).unwrap();
    assert_eq!(got.hash, s.hash);
    assert_eq!(flows, [again, first]);

    let endpoints = values(&e, "endpoint");
    assert!(
        endpoints.iter().any(|v| v.starts_with("/api/v1/users")),
        "{endpoints:?}"
    );
    assert!(
        endpoints.iter().any(|v| v == "/api/v1/session"),
        "{endpoints:?}"
    );
    assert!(
        !endpoints
            .iter()
            .any(|v| v.contains("outside") || v.contains("probe"))
    );
    let params = values(&e, "param");
    for p in ["id", "expand"] {
        assert!(params.contains(&p.to_string()), "{p}: {params:?}");
    }
    // Secrets are kept whole in the store...
    assert!(
        values(&e, "secret").contains(&webhook()),
        "{:?}",
        values(&e, "secret")
    );
    assert_eq!(assets(&e, "inline").len(), 1);

    // ...and redacted in findings, which carry the source `jsminer`.
    let found = e
        .findings(&FindingFilter {
            source: Some("jsminer".into()),
            ..Default::default()
        })
        .unwrap();
    let checks: Vec<&str> = found.iter().map(|f| f.check_id.as_str()).collect();
    for c in ["jsminer/dom-xss", "jsminer/secret/slack-webhook"] {
        assert!(checks.contains(&c), "{c}: {checks:?}");
    }
    for f in &found {
        let text = format!("{} {} {}", f.description, f.evidence.excerpt, f.title);
        assert!(!text.contains(&webhook()), "{text}");
    }
    let xss = found
        .iter()
        .find(|f| f.check_id == "jsminer/dom-xss")
        .unwrap();
    assert_eq!(xss.taxonomy.cwe, Some(79));
    assert_eq!(xss.path, "/static/app.js");

    // Param Miner learns the names (Discovery is on in a fresh store).
    let words = e
        .miner_words(&MinerWordQuery {
            kind: Some("param"),
            hosts: &["www.acme.test".to_string()],
            limit: 1000,
        })
        .unwrap();
    assert!(words.iter().any(|w| w.name == "expand"), "{words:?}");

    // The map shows up in traffic: the script is marked captured, and the
    // map's application source is analysed as an asset of its own.
    e.record_flow(flow(
        "www.acme.test",
        "/static/app.js.map",
        "application/json",
        MAP,
    ))
    .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(assets(&e, "script")[0].map_state, "captured");
    let maps = assets(&e, "map");
    assert_eq!(maps.len(), 1);
    let sources = e
        .js_assets(&JsAssetQuery {
            parent: Some(&maps[0].hash),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(sources[0].kind, "source");
    assert_eq!(sources[0].url, "webpack:///src/admin.js");
    assert!(
        values(&e, "endpoint")
            .iter()
            .any(|v| v.starts_with("/internal/admin/reset")),
        "{:?}",
        values(&e, "endpoint")
    );
    let exposed = e
        .findings(&FindingFilter {
            check_id: Some("jsminer/source-map-exposed".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(exposed.len(), 1);

    // A rescan changes nothing: every hash is known.
    let before = e
        .js_assets(&JsAssetQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    e.rescan_passive(&me(), 1000, true).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let after = e
        .js_assets(&JsAssetQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(after.iter().find(|a| a.kind == "script").unwrap().flows, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_switch_stops_js_miner() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    e.record_flow(flow("www.acme.test", "/app.js", JS, &bundle()))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let err = e
        .js_assets(&JsAssetQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::PermissionDenied);
    e.set_module_enabled(&me(), "jsminer", true).unwrap();
    assert!(assets(&e, "script").is_empty());
    // Turned back on, a rescan picks up what was recorded meanwhile.
    e.rescan_passive(&me(), 1000, true).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(assets(&e, "script").len(), 1);
}
