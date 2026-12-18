//! API workbench: build an `inferred` model from captured traffic. The
//! request lines of in-scope flows are grouped by server and inferred
//! route, stored as a model, and the flows are matched against it. An
//! agent is held for approval (nothing stored), and the `api` module gates
//! it.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::api_infer::InferApiSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

const HOST: &str = "app.acme.test";

fn me() -> Origin {
    Origin::User("t".into())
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

fn flow(method: &str, target: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: HOST.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("{method} {target} HTTP/1.1\r\nHost: {HOST}\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n"
                .to_vec(),
            body: b"{}".to_vec(),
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

async fn record(e: &Arc<Engine>, f: NewFlow) {
    e.record_flow(f).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_is_inferred_from_traffic_and_the_flows_matched() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // Two calls to the same resource shape, one list, one write, and a
    // nested resource.
    record(&e, flow("GET", "/api/users/42")).await;
    record(&e, flow("GET", "/api/users/9")).await;
    record(&e, flow("GET", "/api/users?limit=10")).await;
    record(&e, flow("POST", "/api/users")).await;
    record(&e, flow("GET", "/api/users/42/orders/3")).await;

    let out = e.infer_api(&me(), &InferApiSpec::default()).expect("infer");
    let id = out["id"].as_i64().unwrap();
    assert!(id > 0);
    // Ids collapsed: /users/42 and /users/9 are one operation.
    assert_eq!(out["operations"], 4, "{out}");
    // Every operation's flows were matched back to the model.
    assert!(out["matched"].as_u64().unwrap() >= 5, "{out}");
    assert_eq!(out["kind"], "inferred");

    // The stored model lists the collapsed operations, with the whole
    // model so parameters are visible.
    let req: oxytalon_core::apis::GetApiReq =
        serde_json::from_value(serde_json::json!({ "id": id, "model": true })).unwrap();
    let model = e.api_json(&req).unwrap();
    let keys: Vec<String> = model["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["key"].as_str().unwrap().to_string())
        .collect();
    assert!(
        keys.contains(&"GET /api/users/{id}".to_string()),
        "{keys:?}"
    );
    assert!(keys.contains(&"POST /api/users".to_string()), "{keys:?}");
    assert!(keys.contains(&"GET /api/users".to_string()), "{keys:?}");
    assert!(
        keys.contains(&"GET /api/users/{id}/orders/{id}".to_string()),
        "{keys:?}"
    );

    // The query parameter was kept on the collapsed list operation.
    let users = model["model"]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "GET /api/users")
        .expect("GET /api/users in the model");
    assert!(
        users["params"]
            .as_array()
            .map(|p| p.iter().any(|x| x["name"] == "limit"))
            .unwrap_or(false),
        "{users}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_is_held_and_nothing_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    record(&e, flow("GET", "/api/users/42")).await;

    let agent = Origin::Agent("recon".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let before = e.apis_json().unwrap()["apis"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let held = match e
        .perform(&agent, Action::ApiInfer(Box::default()))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "api.infer");
    // Nothing was stored while it waits.
    let after = e.apis_json().unwrap()["apis"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(before, after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_module_gates_inference() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    record(&e, flow("GET", "/api/users/42")).await;
    e.set_module_enabled(&me(), "api", false).unwrap();
    let err = e.infer_api(&me(), &InferApiSpec::default()).unwrap_err();
    assert!(err.message.contains("api"), "{}", err.message);
}

/// The lab report's case: the same route captured on two ports of one
/// host (and with query strings) used to abort with
/// `two operations have the key "GET /"`. It is now one operation with
/// both servers, and `host:port` narrows the traffic to that port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_route_on_two_ports_is_one_operation_and_a_port_filter_narrows() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for port in [443u16, 8180] {
        for target in ["/", "/?page=home", "/index.php?x=1"] {
            let mut f = flow("GET", target);
            f.port = port;
            record(&e, f).await;
        }
    }

    let out = e
        .infer_api(
            &me(),
            &InferApiSpec {
                limit: 2000,
                ..Default::default()
            },
        )
        .expect("infer over both ports");
    assert_eq!(out["operations"], 2, "{out}");
    assert_eq!(out["servers"].as_array().unwrap().len(), 2, "{out}");

    let out = e
        .infer_api(
            &me(),
            &InferApiSpec {
                hosts: vec![format!("{HOST}:8180")],
                ..Default::default()
            },
        )
        .expect("infer with a host:port filter");
    let servers = out["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 1, "{out}");
    assert_eq!(servers[0]["port"], 8180, "{out}");
    assert_eq!(out["from_flows"], 3, "{out}");

    let err = e
        .infer_api(
            &me(),
            &InferApiSpec {
                hosts: vec![format!("{HOST}:nope")],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(err.message.contains("HOST:PORT"), "{}", err.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_found_answers_and_discovery_guesses_are_no_operations() {
    use oxytalon_store::{FlowSource, JobResult};
    let dir = tempfile::tempdir().unwrap();
    // The tools' flows are stored as the jobs store them, before the
    // engine opens the project.
    {
        let mut s = Store::create(dir.path()).unwrap();
        let mut tagged = |mut f: NewFlow, component: &str| {
            f.origin = me();
            let id = s.insert_flow(&f).unwrap().0;
            s.tag_flow(id, &FlowSource::new(component)).unwrap();
            id
        };
        // Content discovery: a random name answered by a catch-all page,
        // a missed guess, and a hit it recorded.
        let catch_all = tagged(
            flow("GET", "/twiki/bin/attach/Main/e5amvsoz0q8i"),
            "discover",
        );
        let missed = tagged(with_status(flow("GET", "/backup.zip"), 404), "discover");
        let hit = tagged(flow("GET", "/admin/export"), "discover");
        // The verifier's random sibling and an active-scan probe.
        tagged(flow("GET", "/api/oxv1a2b3c"), "verify");
        tagged(flow("GET", "/api/users/%27"), "active");
        let job = s
            .create_job(
                &me(),
                "discover",
                "https://app.acme.test/",
                b"",
                &serde_json::json!({}),
                3,
                "discover.start",
                &serde_json::json!({}),
            )
            .unwrap();
        s.insert_job_result(&JobResult {
            job_id: job.id,
            seq: 1,
            flow_id: Some(hit),
            payloads: vec![Some("admin/export".into())],
            status: Some(200),
            length: Some(2),
            time_ms: Some(2),
            words: None,
            lines: None,
            matches: Vec::new(),
            anomalies: Vec::new(),
            error: None,
            refused: false,
            extra: None,
            outcome: None,
        })
        .unwrap();
        assert!(catch_all != missed);
    }
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();

    // Browser traffic: a real page, one answered "not found", one gone,
    // one with a refused method, and one never answered.
    record(&e, flow("GET", "/api/users/42")).await;
    record(&e, with_status(flow("GET", "/robots.txt"), 404)).await;
    record(&e, with_status(flow("GET", "/old"), 410)).await;
    record(&e, with_status(flow("DELETE", "/api/users/42"), 405)).await;
    record(&e, with_status(flow("POST", "/login"), 302)).await;

    let out = e.infer_api(&me(), &InferApiSpec::default()).expect("infer");
    let req: oxytalon_core::apis::GetApiReq =
        serde_json::from_value(serde_json::json!({ "id": out["id"], "model": true })).unwrap();
    let model = e.api_json(&req).unwrap();
    let mut keys: Vec<String> = model["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["key"].as_str().unwrap().to_string())
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        ["GET /admin/export", "GET /api/users/{id}", "POST /login"],
        "{out}"
    );
    assert_eq!(out["left_out"]["not_found"], 3, "{out}");
    assert_eq!(out["left_out"]["discovery_misses"], 2, "{out}");
    assert_eq!(out["left_out"]["tool_probes"], 2, "{out}");
}

fn with_status(mut f: NewFlow, status: u16) -> NewFlow {
    let reason = match status {
        302 => "Found",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        _ => "Status",
    };
    f.status = Some(status);
    if let Some(r) = f.response.as_mut() {
        r.head = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\n\r\n").into_bytes();
    }
    f
}
