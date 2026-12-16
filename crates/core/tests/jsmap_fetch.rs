//! JS Miner's `js_map_fetch` job end to end against a local origin: maps
//! scripts reference (and, with guess, `<script>.map`) are fetched through
//! the scope-checked connector, analysed like captured ones (sources and
//! findings), the scripts' map state follows (fetched, missing); a map on an
//! out-of-scope port is refused and never reached; an agent's fetch waits
//! for approval with nothing sent; the module switch refuses it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::jsmap_fetch::JsMapFetchSpec;
use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, JsAssetQuery, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const MAP: &str = r#"{"version":3,"file":"app.js","sources":["webpack:///src/admin.js"],"sourcesContent":["// TODO remove\nfetch('/internal/admin/reset?token=' + t);\n"],"names":[],"mappings":"AAAA"}"#;
const LIB_MAP: &str = r#"{"version":3,"file":"lib.js","sources":["webpack:///src/lib/util.js"],"sourcesContent":["export const api = '/api/v9/util';\n"],"names":[],"mappings":"AAAA"}"#;

async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = c.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(target.clone());
                let (status, body) = match target.as_str() {
                    "/app.js.map" => (200, MAP),
                    "/lib.js.map" => (200, LIB_MAP),
                    _ => (404, "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A script the browser loaded through the proxy.
fn script(port: u16, target: &str, body: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false, trailers: Vec::new(),
},
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n",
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

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn state_of(e: &Engine, path: &str) -> String {
    let a = e
        .js_assets(&JsAssetQuery {
            contains: Some(path),
            kind: Some("script"),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(a.len(), 1, "{path}: {a:?}");
    a[0].map_state.clone()
}

/// Record the lab's scripts: one whose map is there, one whose map is
/// gone, one with no reference (guessable), one whose map is on a port out
/// of scope.
async fn lab(e: &Engine, port: u16, other: u16) {
    for (path, body) in [
        (
            "/app.js",
            "load();\n//# sourceMappingURL=app.js.map\n".to_string(),
        ),
        (
            "/gone.js",
            "go();\n//# sourceMappingURL=gone.js.map\n".to_string(),
        ),
        ("/lib.js", "util();\n".to_string()),
        (
            "/far.js",
            format!("far();\n//# sourceMappingURL=http://127.0.0.1:{other}/far.js.map\n"),
        ),
    ] {
        e.record_flow(script(port, path, &body)).unwrap();
    }
    assert!(e.passive_idle(Duration::from_secs(10)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn referenced_and_guessed_maps_are_fetched_and_mined() {
    let (port, seen) = origin().await;
    let (other, other_seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    lab(&e, port, other).await;
    assert_eq!(state_of(&e, "/app.js"), "referenced");
    assert_eq!(state_of(&e, "/lib.js"), "none");

    // Preview: the referenced URLs; with guess, the .map of lib.js too.
    let p = e
        .preview_js_map_fetch(&me(), &JsMapFetchSpec::default())
        .unwrap();
    assert_eq!(
        (p.id, p.state.as_str(), p.total),
        (0, "preview", 3),
        "{p:?}"
    );
    let spec = JsMapFetchSpec {
        guess: true,
        rate: 1000.0,
        ..Default::default()
    };
    let p = e.preview_js_map_fetch(&me(), &spec).unwrap();
    assert_eq!(p.total, 4, "{p:?}");
    let urls = p.config["urls"].to_string();
    assert!(urls.contains("/lib.js.map"), "{urls}");
    assert!(seen.lock().unwrap().is_empty(), "a preview sends nothing");

    let j = e.start_js_map_fetch(&me(), spec).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert_eq!(done.refused, 1, "the out-of-scope map: {done:?}");
    assert_eq!(done.sent, 3, "{done:?}");
    assert!(
        other_seen.lock().unwrap().is_empty(),
        "out of scope never reached"
    );
    let mut got = seen.lock().unwrap().clone();
    got.sort();
    assert_eq!(got, ["/app.js.map", "/gone.js.map", "/lib.js.map"]);
    let summary = done.summary.clone().unwrap();
    assert_eq!(summary["fetched"], 2, "{summary}");
    assert_eq!(summary["missing"], 1, "{summary}");

    // Map states follow; the refused one stays referenced.
    assert_eq!(state_of(&e, "/app.js"), "fetched");
    assert_eq!(state_of(&e, "/lib.js"), "fetched");
    assert_eq!(state_of(&e, "/gone.js"), "missing");
    assert_eq!(state_of(&e, "/far.js"), "referenced");

    // The maps and their sources are assets; the source's endpoint is an item.
    let maps = e
        .js_assets(&JsAssetQuery {
            kind: Some("map"),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(maps.len(), 2, "{maps:?}");
    let sources = e
        .js_assets(&JsAssetQuery {
            kind: Some("source"),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sources.len(), 2, "{sources:?}");
    let items = e
        .js_items_json(oxytalon_core::jsminer::JsItemsReq {
            kind: Some("endpoint".into()),
            ..Default::default()
        })
        .unwrap()
        .to_string();
    assert!(items.contains("/internal/admin/reset"), "{items}");

    // Findings on the fetched map.
    let f = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_JSMINER.into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        f.iter().any(|f| f.check_id == "jsminer/source-map-exposed"),
        "{f:?}"
    );

    // Every fetch is a flow of the module, and the start is audited.
    let flows = e
        .query_flows("component:jsminer", 100, None, false)
        .unwrap();
    assert!(flows.flows.len() >= 3, "{}", flows.flows.len());
    assert!(
        e.audit(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "jsmap.fetch.start")
    );

    // Nothing left to fetch without guess but the out-of-scope one.
    let p = e
        .preview_js_map_fetch(&me(), &JsMapFetchSpec::default())
        .unwrap();
    assert_eq!(p.total, 1, "{p:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_wait_for_approval_and_the_module_switch_refuses() {
    let (port, seen) = origin().await;
    let (other, _) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    lab(&e, port, other).await;

    // Named assets by prefix.
    let app = e
        .js_assets(&JsAssetQuery {
            contains: Some("/app.js"),
            kind: Some("script"),
            limit: 1,
            ..Default::default()
        })
        .unwrap()
        .remove(0);
    let spec = JsMapFetchSpec {
        assets: vec![app.hash[..12].to_string()],
        ..Default::default()
    };
    let p = e.preview_js_map_fetch(&me(), &spec).unwrap();
    assert_eq!(p.total, 1);

    let agent = Origin::Agent("js".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match e
        .perform(&agent, Action::JsMapFetch(Box::new(spec.clone())))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "jsmap.fetch.start");
    assert_eq!(held.cost, 1);
    assert!(
        held.args.to_string().contains("/app.js.map"),
        "{}",
        held.args
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // Unknown assets and nothing to fetch are refused.
    let bad = JsMapFetchSpec {
        assets: vec!["deadbeefdeadbeef".into()],
        ..Default::default()
    };
    assert_eq!(
        e.preview_js_map_fetch(&me(), &bad).unwrap_err().code,
        ErrorCode::NotFound
    );
    let none = JsMapFetchSpec {
        host: Some("nowhere.test".into()),
        ..Default::default()
    };
    assert_eq!(
        e.preview_js_map_fetch(&me(), &none).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    assert_eq!(
        e.start_js_map_fetch(&me(), spec).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
