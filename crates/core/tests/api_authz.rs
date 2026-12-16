//! D1 authorization matrix end to end: a local lab with bearer profiles
//! alice, bob and admin, a vulnerable origin and a safe twin, the expected
//! policy setting, findings and severities, unsafe opt-in, scope, preview,
//! agent approvals and the module switch.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_apimodel::authz::Policy;
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::api_authz::ApiAuthzSpec;
use oxytalon_core::apis::ApiFilter;
use oxytalon_core::import::ImportSpec;
use oxytalon_core::session::{SessionChange, SessionCredential};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope, Severity,
};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, FindingFilter, FlowSource, JobRecord, Store, now_ms};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const SPEC: &str = r##"
openapi: 3.0.3
info: { title: AuthzLab, version: "1" }
servers:
  - url: http://127.0.0.1:9/api/v1
components:
  securitySchemes:
    bearer: { type: http, scheme: bearer }
security: [ { bearer: [] } ]
paths:
  /public:
    get:
      operationId: publicPage
      security: []
      responses: { "200": { description: ok } }
  /open:
    get:
      operationId: openData
      responses: { "200": { description: ok } }
  /admin/users:
    get:
      operationId: adminUsers
      x-roles: [admin]
      responses: { "200": { description: ok } }
  /orders/{id}:
    parameters:
      - { name: id, in: path, required: true, schema: { type: integer } }
    get:
      operationId: getOrder
      responses: { "200": { description: ok } }
    post:
      operationId: cancelOrder
      responses: { "200": { description: ok } }
"##;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn agent() -> Origin {
    Origin::Agent("bot".into())
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// (status, body) of the vulnerable lab or its safe twin.
fn site(vulnerable: bool, method: &str, path: &str, head: &str) -> (u16, &'static str) {
    let token = header(head, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let known = matches!(token, "alice" | "bob" | "admin");
    if vulnerable {
        match (method, path) {
            ("GET", "/api/v1/public") => (200, "public welcome page"),
            ("GET", "/api/v1/open") => (200, "open data for all"),
            ("GET", "/api/v1/admin/users") if known => (200, "admin users list secret"),
            ("POST", p) if p.starts_with("/api/v1/orders/") => {
                if known {
                    (200, "cancelled")
                } else {
                    (401, "unauthorized")
                }
            }
            ("GET", p) if p.starts_with("/api/v1/orders/") => {
                if known {
                    (200, "order secret same data for everyone")
                } else {
                    (401, "unauthorized")
                }
            }
            _ => (404, "not found"),
        }
    } else {
        match (method, path) {
            ("GET", "/api/v1/public") => (200, "public welcome page"),
            ("GET", "/api/v1/open") if known => (
                200,
                match token {
                    "alice" => "open data for alice",
                    "bob" => "open data for bob",
                    _ => "open data for admin",
                },
            ),
            ("GET", "/api/v1/open") => (401, "unauthorized"),
            ("GET", "/api/v1/admin/users") if token == "admin" => (200, "admin users list secret"),
            ("GET", "/api/v1/admin/users") if known => (403, "forbidden"),
            ("GET", "/api/v1/admin/users") => (401, "unauthorized"),
            ("GET", p) if p.starts_with("/api/v1/orders/") => {
                let id = p.rsplit('/').next().unwrap_or("");
                match (token, id) {
                    ("alice", "101") => (
                        200,
                        "alice private order alpha unique details one two three",
                    ),
                    ("bob", "102") => (200, "bob private order beta unique details four five six"),
                    ("admin", _) if known => {
                        (200, "admin private order gamma unique details seven eight")
                    }
                    ("", _) => (401, "unauthorized"),
                    _ => (403, "forbidden"),
                }
            }
            ("POST", _p) => {
                if token == "admin" {
                    (200, "cancelled")
                } else if known {
                    (403, "forbidden")
                } else {
                    (401, "unauthorized")
                }
            }
            _ => (404, "not found"),
        }
    }
}

async fn origin(vulnerable: bool) -> (u16, Seen) {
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
                let head_end = loop {
                    let Ok(n) = c.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let mut words = line.split(' ');
                let method = words.next().unwrap_or("");
                let target = words.next().unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();
                seen.lock().unwrap().push(format!("{method} {target}"));
                let (status, body) = site(vulnerable, method, &path, &head);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn profile(e: &Engine, name: &str, token: &str) {
    e.change_session(&me(), name, SessionChange::Create)
        .unwrap();
    let cred: SessionCredential = serde_json::from_str(r#"{"type":"bearer"}"#).unwrap();
    e.change_session(&me(), name, SessionChange::SetCredential(Some(cred)))
        .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::SetSecret {
            name: "token".into(),
            value: Some(token.into()),
        },
    )
    .unwrap();
}

async fn import(e: &Arc<Engine>, base_url: String) -> i64 {
    let report = e
        .import_api(
            &me(),
            ImportSpec {
                data: SPEC.as_bytes().to_vec(),
                name: "authz.yaml".into(),
                base_url: Some(base_url),
                include_unsafe: true,
                dry_run: false,
                env: Vec::new(),
            },
        )
        .await
        .unwrap();
    report.api.expect("a stored model").id
}

fn own_flow(e: &Arc<Engine>, port: u16, identity: &str, token: &str, path: &str, body: &str) {
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\r\n");
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let f = NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
        },
        response: Some(CapturedMessage {
            head: resp.into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
        }),
        status: Some(200),
        started_ms: now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    };
    let src = FlowSource {
        component: "proxy".into(),
        job_id: None,
        identity: Some(identity.into()),
        test: None,
    };
    e.record_flow_from(f, Some(&src)).unwrap();
}

fn saved_policy() -> Policy {
    serde_json::from_value(serde_json::json!({
        "identities": [
            {"name": "alice", "roles": ["user"]},
            {"name": "bob", "roles": ["user"]},
            {"name": "admin", "roles": ["admin"], "all_objects": true},
            {"name": "unauthenticated"}
        ],
        "rules": [
            {"path": "/admin/*", "allow": ["admin"]},
            {"path": "/orders/*", "allow": ["authenticated"]},
            {"path": "/open", "allow": ["authenticated"]},
            {"path": "/public", "allow": ["public"]}
        ]
    }))
    .unwrap()
}

fn spec(api: i64, identities: &[&str]) -> ApiAuthzSpec {
    ApiAuthzSpec {
        api,
        filter: ApiFilter::default(),
        identities: identities.iter().map(|s| s.to_string()).collect(),
        include_unsafe: false,
        rate: 1000.0,
        max_requests: 0,
        timeout_ms: 0,
        max_duration_ms: 0,
        similarity: 0.0,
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
            "api_authz {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn api_findings(engine: &Engine) -> Vec<Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_API.into()),
            ..Default::default()
        })
        .unwrap()
}

fn found<'a>(list: &'a [Finding], check: &str, path: &str) -> Vec<&'a Finding> {
    list.iter()
        .filter(|f| f.check_id == check && f.path == path)
        .collect()
}

async fn prepare_lab(vulnerable: bool) -> (tempfile::TempDir, Arc<Engine>, u16, Seen, i64) {
    let (port, seen) = origin(vulnerable).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let api = import(&e, format!("http://127.0.0.1:{port}/api/v1")).await;
    profile(&e, "alice", "alice");
    profile(&e, "bob", "bob");
    profile(&e, "admin", "admin");
    let body = if vulnerable {
        "order secret same data for everyone"
    } else {
        "alice private order alpha unique details one two three"
    };
    own_flow(&e, port, "alice", "alice", "/api/v1/orders/101", body);
    let body = if vulnerable {
        "order secret same data for everyone"
    } else {
        "bob private order beta unique details four five six"
    };
    own_flow(&e, port, "bob", "bob", "/api/v1/orders/102", body);
    assert!(e.passive_idle(Duration::from_secs(5)).await);
    (dir, e, port, seen, api)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matrix_finds_bfla_missing_auth_and_bola_on_the_lab_and_nothing_on_the_twin() {
    let (_dir, e, _port, seen, api) = prepare_lab(true).await;

    // Before any policy: unsaved.
    let read = e.api_authz_policy(api).unwrap();
    assert_eq!(read["saved"], false, "{read}");
    assert!(read["policy"].is_null(), "{read}");

    // Save the expected policy; the read shows identities and expected cells.
    let read = e
        .set_api_authz_policy(&me(), api, Some(saved_policy()))
        .unwrap();
    assert_eq!(read["saved"], true, "{read}");
    assert_eq!(read["identities"].as_array().unwrap().len(), 4, "{read}");
    let admin_op = read["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "GET /admin/users")
        .unwrap();
    assert_eq!(
        admin_op["expected"]["alice"]["expect"], "deny",
        "{admin_op}"
    );
    assert_eq!(
        admin_op["expected"]["admin"]["expect"], "allow",
        "{admin_op}"
    );

    let j = e
        .start_api_authz(
            &me(),
            spec(api, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.clone().unwrap();
    assert_eq!(summary["saved_policy"], true, "{summary}");

    let all = api_findings(&e);
    let missing = found(&all, "api/authz/missing-authentication", "/api/v1/open");
    assert!(!missing.is_empty(), "{all:#?}\n{summary:#}");
    assert!(
        missing
            .iter()
            .any(|f| f.param.as_deref() == Some("unauthenticated:GET /open")),
        "{missing:#?}"
    );
    assert!(
        missing.iter().any(|f| f.severity == Severity::High),
        "{missing:#?}"
    );

    let bfla = found(&all, "api/authz/bfla", "/api/v1/admin/users");
    assert!(!bfla.is_empty(), "{all:#?}\n{summary:#}");
    assert!(
        bfla.iter()
            .any(|f| matches!(f.severity, Severity::High | Severity::Medium)),
        "{bfla:#?}"
    );

    let bola = found(&all, "api/authz/bola", "/api/v1/orders/{id}");
    assert!(!bola.is_empty(), "{all:#?}\n{summary:#}");
    assert!(
        bola.iter().all(|f| f.severity == Severity::High),
        "{bola:#?}"
    );
    assert!(
        !bola
            .iter()
            .any(|f| f.param.as_deref() == Some("admin:GET /orders/{id}")),
        "admin sees every object (all_objects): {bola:#?}"
    );
    assert!(
        found(&all, "api/authz/missing-authentication", "/api/v1/public").is_empty(),
        "public route: {all:#?}"
    );

    // The matrix RPC shows rows, columns and cells with findings.
    let matrix = e
        .api_authz_matrix(&oxytalon_core::api_authz::ApiAuthzMatrixReq { job: j.id })
        .unwrap();
    assert_eq!(matrix["saved_policy"], true, "{matrix}");
    let ids: Vec<&str> = matrix["identities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(ids, ["alice", "bob", "admin", "unauthenticated"]);
    let open_row = matrix["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == "GET /open")
        .unwrap();
    let cell = &open_row["cells"]["unauthenticated"];
    assert_eq!(cell["expected"], "deny", "{cell}");
    assert_eq!(cell["actual"], "same_resource", "{cell}");
    assert_eq!(
        cell["finding"], "api/authz/missing-authentication",
        "{cell}"
    );

    // Learn mode turns actual outcomes into marks through the policy setter.
    let learned = e.learn_api_authz(&me(), j.id, api).unwrap();
    assert_eq!(learned["saved"], true);
    assert!(
        !learned["policy"]["marks"].as_array().unwrap().is_empty(),
        "{learned}"
    );

    // Without a saved policy the same matrix keeps Low findings.
    let (_dir2, e2, _p2, _seen2, api2) = prepare_lab(true).await;
    let j = e2
        .start_api_authz(
            &me(),
            spec(api2, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    let done = wait_done(&e2, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert_eq!(done.summary.unwrap()["saved_policy"], false);
    let f2 = api_findings(&e2);
    let low_missing = found(&f2, "api/authz/missing-authentication", "/api/v1/open");
    assert!(!low_missing.is_empty(), "{f2:#?}");
    assert!(
        low_missing.iter().all(|f| f.severity == Severity::Low),
        "{low_missing:#?}"
    );
    let low_bfla = found(&f2, "api/authz/bfla", "/api/v1/admin/users");
    assert!(!low_bfla.is_empty(), "{f2:#?}");
    assert!(
        low_bfla.iter().all(|f| f.severity == Severity::Low),
        "{low_bfla:#?}"
    );
    assert!(
        !found(&f2, "api/authz/bola", "/api/v1/orders/{id}").is_empty(),
        "{f2:#?}"
    );

    // The safe twin: with and without a saved policy, nothing is raised.
    let (_dir3, e3, _p3, _seen3, api3) = prepare_lab(false).await;
    e3.set_api_authz_policy(&me(), api3, Some(saved_policy()))
        .unwrap();
    let j = e3
        .start_api_authz(
            &me(),
            spec(api3, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    assert_eq!(wait_done(&e3, j.id).await.state, "done");
    let ft = api_findings(&e3);
    assert!(ft.is_empty(), "the safe twin raised findings: {ft:#?}");
    e3.set_api_authz_policy(&me(), api3, None).unwrap();
    let j = e3
        .start_api_authz(
            &me(),
            spec(api3, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    assert_eq!(wait_done(&e3, j.id).await.state, "done");
    let ft = api_findings(&e3);
    assert!(
        ft.is_empty(),
        "the safe twin without policy raised findings: {ft:#?}"
    );

    // Probes are stored as component `access` and audited.
    assert!(
        e.audit(100)
            .unwrap()
            .iter()
            .any(|a| a.action == "api_authz.start"),
        "audit"
    );
    let _ = seen;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preview_scope_unsafe_agents_and_the_module_switch() {
    let (_dir, e, port, seen, api) = prepare_lab(true).await;

    // Preview: id 0, state preview, sends nothing.
    let p = e
        .preview_api_authz(
            &me(),
            &spec(api, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    assert!(
        seen.lock().unwrap().is_empty(),
        "preview sent: {:?}",
        seen.lock()
    );

    // Default run skips unsafe operations; every safe cell sends.
    let j = e
        .start_api_authz(
            &me(),
            spec(api, &["alice", "bob", "admin", "unauthenticated"]),
        )
        .unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(
        !seen.lock().unwrap().iter().any(|r| r.starts_with("POST ")),
        "unsafe operation sent without include_unsafe: {:?}",
        seen.lock()
    );

    // With include_unsafe the unsafe probe uses a non-existent id.
    seen.lock().unwrap().clear();
    let mut s = spec(api, &["alice"]);
    s.include_unsafe = true;
    s.filter.operations = vec!["POST /orders/{id}".into()];
    let j = e.start_api_authz(&me(), s.clone()).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.starts_with("POST /api/v1/orders/999999999")),
            "{seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r == "POST /api/v1/orders/1"),
            "real id touched: {seen:?}"
        );
    }

    // A host outside scope is refused: nothing reaches it.
    let (other, other_seen) = origin(true).await;
    let other_api = import(&e, format!("http://127.0.0.1:{other}/api/v1")).await;
    let j = e
        .start_api_authz(&me(), spec(other_api, &["alice", "unauthenticated"]))
        .unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(
        other_seen.lock().unwrap().is_empty(),
        "out-of-scope host contacted: {:?}",
        other_seen.lock()
    );
    let _ = (port, other);

    // Agents: start held with nothing sent, and the policy setter held.
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100_000))
        .unwrap();
    seen.lock().unwrap().clear();
    let held = match e
        .perform(
            &agent(),
            Action::ApiAuthzStart(Box::new(spec(api, &["alice"]))),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "api_authz.start");
    assert!(held.cost >= 1, "cost: {}", held.cost);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "agent sent before approval"
    );

    let held = match e
        .perform(
            &agent(),
            Action::ApiAuthzPolicySet {
                api,
                policy: Some(saved_policy()),
            },
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("policy set ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "api.authz.policy.set");
    assert_eq!(e.api_authz_policy(api).unwrap()["saved"], false);

    // Under auto with a budget too small: refused up front.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1))
        .unwrap();
    assert_eq!(
        e.perform(
            &agent(),
            Action::ApiAuthzStart(Box::new(spec(api, &["alice"])))
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // The module switch refuses.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert_eq!(
        e.start_api_authz(&me(), spec(api, &["alice"]))
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        e.api_authz_policy(api).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        e.set_api_authz_policy(&me(), api, None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert!(
        e.audit(100)
            .unwrap()
            .iter()
            .any(|a| a.action == "api.rematch")
    );
}
