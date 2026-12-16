//! Param Miner learns names from proxied traffic: parameter, header and
//! cookie names (never values), per host, only from in-scope flows the
//! browser made, only while the discovery module is on; content discovery
//! tries the learned parameter names.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{MinerWordQuery, Store};

fn flow(origin: Origin, host: &str, target: &str, extra: &str, body: &str) -> NewFlow {
    NewFlow {
        origin,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!(
                "GET {target} HTTP/1.1\r\nHost: {host}\r\nCookie: sid=s3cr3tvalue\r\n{extra}\r\n"
            )
            .into_bytes(),
            body: Vec::new(),
            body_truncated: false, trailers: Vec::new(),
},
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Request-Trace: 1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false, trailers: Vec::new(),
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
    e.new_engagement(&Origin::User("t".into()), "acme", scope)
        .unwrap();
    e
}

fn words(e: &Engine) -> Vec<(String, String, String, i64)> {
    e.miner_words(&MinerWordQuery {
        limit: 1000,
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .map(|w| (w.kind, w.name, w.host, w.seen))
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn names_are_learned_from_proxied_in_scope_traffic_only() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let page = r#"<form><input name="csrf_token" value="abc123"></form><a href="/x?debug=1">x</a>"#;
    for _ in 0..2 {
        e.record_flow(flow(
            Origin::Proxy,
            "www.acme.test",
            "/search?q=shoes",
            "X-Tenant-Id: 42\r\n",
            page,
        ))
        .unwrap();
    }
    // A tool's own probe: its names are not learned.
    e.record_flow(flow(
        Origin::User("t".into()),
        "www.acme.test",
        "/search?oxtcanary1=1",
        "",
        "",
    ))
    .unwrap();
    // Out of scope: not learned.
    e.record_flow(flow(Origin::Proxy, "other.test", "/?leak=1", "", ""))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let got = words(&e);
    let has = |kind: &str, name: &str| got.iter().any(|w| w.0 == kind && w.1 == name);
    for (kind, name) in [
        ("param", "q"),
        ("param", "csrf_token"),
        ("param", "debug"),
        ("header", "X-Tenant-Id"),
        ("header", "X-Request-Trace"),
        ("cookie", "sid"),
    ] {
        assert!(has(kind, name), "{kind} {name} missing from {got:?}");
    }
    assert!(!has("param", "oxtcanary1"), "{got:?}");
    assert!(!has("param", "leak"), "{got:?}");
    assert!(got.iter().all(|w| w.2 == "www.acme.test"), "{got:?}");
    // Values never.
    for value in ["shoes", "s3cr3tvalue", "abc123", "42"] {
        assert!(!got.iter().any(|w| w.1.contains(value)), "{value}: {got:?}");
    }
    let q = got.iter().find(|w| w.1 == "q").unwrap();
    assert_eq!(q.3, 2, "seen twice");

    // With the discovery module off nothing more is learned.
    e.set_module_enabled(&Origin::User("t".into()), "discover", false)
        .unwrap();
    e.record_flow(flow(Origin::Proxy, "www.acme.test", "/?later=1", "", ""))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert!(!words(&e).iter().any(|w| w.1 == "later"));
}
