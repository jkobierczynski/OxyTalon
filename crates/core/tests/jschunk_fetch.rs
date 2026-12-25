//! JS Miner's `js_chunk_fetch` job end to end against a local origin: the
//! scripts a captured runtime names and no page loaded are fetched through
//! the scope-checked connector and analysed like captured ones, those they
//! name in turn follow; what was asked for before is not asked again; a
//! host out of scope is never reached; an agent's fetch waits for approval
//! with nothing sent; the module switch refuses it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::jschunk_fetch::JsChunkFetchSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, JsItemQuery, NewJsAsset, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

/// A webpack runtime: `admin` and `secret` were never opened, `old` is gone
/// from the server, `home` is loaded.
const RUNTIME: &str = r#"var r={};r.e=x=>x;r.u=e=>"js/"+{1:"home",2:"admin",3:"secret",4:"old"}[e]+"."+{1:"dd44",2:"aa11",3:"bb22",4:"cc33"}[e]+".js";r.p="/";r.e(1)"#;
const ADMIN: &str =
    r#"fetch("/api/admin/users/delete",{method:"POST"});const p=()=>import("./reports.js");"#;
const REPORTS: &str = r#"fetch("/api/admin/reports?quarter="+q)"#;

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
                let js = "application/javascript";
                let (status, kind, body) = match target.as_str() {
                    // The admin page: an API nobody called, and a chunk of its own.
                    "/js/admin.aa11.js" => (200, js, ADMIN),
                    "/js/reports.js" => (200, js, REPORTS),
                    "/js/41.js" => (200, js, "fetch('/api/v1/forty-one')"),
                    "/js/secret.bb22.js" => (403, "text/html", "<h1>no</h1>"),
                    // A single-page application answers every path with its page.
                    "/js/old.cc33.js" => (200, "text/html", "<html><body>app</body></html>"),
                    _ => (404, "text/plain", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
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

async fn capture(e: &Engine, port: u16, scripts: &[(&str, &str)]) {
    for (path, body) in scripts {
        e.record_flow(script(port, path, body)).unwrap();
    }
    assert!(e.passive_idle(Duration::from_secs(10)).await);
}

fn fast() -> JsChunkFetchSpec {
    JsChunkFetchSpec {
        rate: 1000.0,
        ..Default::default()
    }
}

fn endpoints(e: &Engine) -> String {
    e.js_items_json(oxytalon_core::jsminer::JsItemsReq {
        kind: Some("endpoint".into()),
        ..Default::default()
    })
    .unwrap()
    .to_string()
}

fn sorted(seen: &Seen) -> Vec<String> {
    let mut v = seen.lock().unwrap().clone();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_no_page_loaded_are_fetched_and_mined() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    capture(
        &e,
        port,
        &[("/runtime.js", RUNTIME), ("/js/home.dd44.js", "home();")],
    )
    .await;

    // The loaded chunk is left out; a preview sends nothing.
    let p = e.preview_js_chunk_fetch(&me(), &fast()).unwrap();
    assert_eq!((p.id, p.state.as_str(), p.total), (0, "preview", 3));
    let urls = p.config["urls"].to_string();
    assert!(urls.contains("/js/admin.aa11.js"), "{urls}");
    assert!(!urls.contains("home"), "{urls}");
    assert!(seen.lock().unwrap().is_empty(), "a preview sends nothing");

    let j = e.start_js_chunk_fetch(&me(), fast()).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert_eq!((done.sent, done.total), (4, 4), "{done:?}");
    assert_eq!(
        sorted(&seen),
        [
            "/js/admin.aa11.js",
            "/js/old.cc33.js",
            "/js/reports.js",
            "/js/secret.bb22.js"
        ]
    );
    let s = done.summary.clone().unwrap();
    assert_eq!(s["fetched"], 2, "{s}");
    assert_eq!(s["denied"], 1, "{s}");
    assert_eq!(s["missing"], 1, "an HTML page is no script: {s}");
    assert_eq!(s["followed"], 1, "the admin page's own chunk: {s}");

    // What the hidden scripts call is listed with the rest.
    let items = endpoints(&e);
    assert!(items.contains("/api/admin/users/delete"), "{items}");
    assert!(items.contains("/api/admin/reports"), "{items}");
    let flows = e
        .query_flows("component:jsminer", 100, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 4);
    assert!(
        e.audit(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "jschunk.fetch.start")
    );

    // Nobody is asked twice, unless told to: then only what did not come back.
    let again = e.preview_js_chunk_fetch(&me(), &fast()).unwrap_err();
    assert_eq!(again.code, ErrorCode::InvalidArgument);
    assert!(again.message.contains("retry"), "{again}");
    let retry = JsChunkFetchSpec {
        retry: true,
        ..fast()
    };
    let p = e.preview_js_chunk_fetch(&me(), &retry).unwrap();
    assert_eq!(p.total, 2, "{p:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_names_take_the_ids_of_the_site_and_the_budget_holds() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    capture(
        &e,
        port,
        &[
            (
                "/runtime.js",
                r#"var r={};r.e=x=>x;r.u=e=>"js/"+e+".js";r.p="/";"#,
            ),
            (
                "/main.js",
                "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[7],{9:(e,t,n)=>{n.e(41).then(n.bind(n,1));n.e(42).then(n.bind(n,2))}}]);",
            ),
        ],
    )
    .await;
    let p = e.preview_js_chunk_fetch(&me(), &fast()).unwrap();
    let urls = p.config["urls"].to_string();
    assert!(
        urls.contains("/js/41.js") && urls.contains("/js/42.js"),
        "{urls}"
    );
    let one = JsChunkFetchSpec {
        max_requests: 1,
        ..fast()
    };
    let j = e.start_js_chunk_fetch(&me(), one).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.sent, 1, "{done:?}");
    assert_eq!(sorted(&seen), ["/js/41.js"]);
    assert!(endpoints(&e).contains("/api/v1/forty-one"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_out_of_scope_is_never_reached() {
    let (port, seen) = origin().await;
    let (other, other_seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let far: String = (1..=6)
        .map(|i| format!("import(\"http://127.0.0.1:{other}/js/{i}.js\");"))
        .collect();
    capture(&e, port, &[("/app.js", &far)]).await;
    let j = e.start_js_chunk_fetch(&me(), fast()).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!((done.sent, done.refused), (0, 6), "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_wait_for_approval_and_the_module_switch_refuses() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    capture(&e, port, &[("/runtime.js", RUNTIME)]).await;

    let agent = Origin::Agent("js".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let mut costs = Vec::new();
    for follow in [true, false] {
        let spec = JsChunkFetchSpec { follow, ..fast() };
        let held = match e
            .perform(&agent, Action::JsChunkFetch(Box::new(spec)))
            .await
            .unwrap()
        {
            Performed::Pending(a) => a,
            Performed::Done(o) => panic!("ran without approval: {o:?}"),
        };
        assert_eq!(held.action, "jschunk.fetch.start");
        let args = held.args.to_string();
        assert!(args.contains("/js/admin.aa11.js"), "{args}");
        costs.push(held.cost);
    }
    // Following, it pays the whole budget; else one request per URL.
    assert_eq!(costs, [300, 4]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    let bad = JsChunkFetchSpec {
        assets: vec!["deadbeefdeadbeef".into()],
        ..fast()
    };
    assert_eq!(
        e.preview_js_chunk_fetch(&me(), &bad).unwrap_err().code,
        ErrorCode::NotFound
    );
    let none = JsChunkFetchSpec {
        host: Some("nowhere.test".into()),
        ..fast()
    };
    assert_eq!(
        e.preview_js_chunk_fetch(&me(), &none).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    assert_eq!(
        e.start_js_chunk_fetch(&me(), fast()).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_analysed_by_an_older_version_are_searched_too() {
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    {
        // What an older version left: the asset, with no word on chunks.
        let mut s = Store::create(dir.path()).unwrap();
        let flow = s
            .insert_flow(&script(8080, "/runtime.js", RUNTIME))
            .unwrap();
        let hash: String = sha2::Sha256::digest(RUNTIME.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        s.record_js_asset(
            &NewJsAsset {
                hash: &hash,
                kind: "script",
                url: "http://127.0.0.1:8080/runtime.js",
                host: "127.0.0.1",
                size: RUNTIME.len() as i64,
                truncated: false,
                notes: None,
                flow: Some(flow.0),
                map_url: None,
                map_state: "none",
                parent: None,
                chunk_ids: None,
            },
            &[],
        )
        .unwrap();
    }
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let start = Instant::now();
    loop {
        let found = e
            .js_items(&JsItemQuery {
                kind: Some("chunk"),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        if found.len() == 4 {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "{found:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
