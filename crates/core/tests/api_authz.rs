//! The authorization matrix, end to end (D1): a vulnerable lab with an
//! object read that ignores the owner, an `/admin/*` route served to any
//! signed-in identity, a public route and an endpoint that needs no
//! credentials although the description says it does — and a safe twin that
//! enforces everything. The matrix flags `bola`, `bfla` and
//! `missing-authentication` on the lab (High with a saved policy, Low
//! without one) and nothing on the twin. Unsafe operations are skipped
//! unless asked (and then probed with a non-existent id); an out-of-scope
//! host is never contacted; a preview sends nothing; an agent's start and
//! policy change are held for approval; the module switch refuses.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_apimodel::authz::{Identity, Policy, Rule};
use oxytalon_core::agent::{Action, Outcome, Performed};
use oxytalon_core::api_authz::{ApiAuthzMatrixReq, ApiAuthzSpec, GetApiAuthzPolicyReq};
use oxytalon_core::apis::ApiFilter;
use oxytalon_core::import::ImportSpec;
use oxytalon_core::session::{SessionChange, SessionRule, SessionRuleKind};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope, Severity};
use oxytalon_net::Resolver;
use oxytalon_store::{FlowSource, Store, job_state_live};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

/// The API lab. `broken` serves everything to any signed-in identity and
/// the internal route to nobody-checked; the safe twin enforces owner,
/// role and credentials. Routes:
/// - `GET /orders/{id}`: each identity's own order (the owner is checked
///   only in the safe twin), 401 without a session.
/// - `GET /admin/stats`: role admin only (the safe twin); the lab serves
///   any signed-in identity.
/// - `GET /public/info`: public.
/// - `GET /internal/health`: the description says `security: required`,
///   but the lab answers without any credentials; the twin demands admin.
/// - `DELETE /orders/{id}`: unsafe; checked like the order read.
///
/// An origin with its own counter of requests that arrived.
async fn origin(broken: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let role = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    .and_then(|l| {
                        l.split(':')
                            .nth(1)?
                            .split(';')
                            .find_map(|c| c.trim().strip_prefix("role=").map(str::to_string))
                    })
                    .unwrap_or_default();
                let id: u64 = path
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let (status, body) = if path.starts_with("/orders/") && method == "GET" {
                    if role.is_empty() {
                        (401, "sign in".to_string())
                    } else if broken {
                        // The owner is never checked: whoever asks, gets
                        // "their" order whatever the id.
                        (200, "order: item 7, total 42.00, buyer listed".to_string())
                    } else {
                        // Enforced: each identity's own order only.
                        let owner = match id {
                            101 => "alice",
                            202 => "bob",
                            _ => "",
                        };
                        if owner == role && !owner.is_empty() {
                            (
                                200,
                                format!(
                                    "order {id}: buyer {owner}, total {}",
                                    if owner == "alice" { 42 } else { 7 }
                                ),
                            )
                        } else {
                            (404, "no such order".to_string())
                        }
                    }
                } else if path.starts_with("/orders/") && method == "DELETE" {
                    if role.is_empty() {
                        (401, "sign in".to_string())
                    } else if broken {
                        (200, format!("deleted order {id}"))
                    } else {
                        (403, "Forbidden".to_string())
                    }
                } else if path == "/admin/stats" {
                    if role == "admin" {
                        (
                            200,
                            "admin panel metrics: 42 sessions, 3 alerts".to_string(),
                        )
                    } else if broken && !role.is_empty() {
                        // Broken function-level check: any session gets in.
                        (
                            200,
                            "admin panel metrics: 42 sessions, 3 alerts".to_string(),
                        )
                    } else {
                        (403, "Forbidden".to_string())
                    }
                } else if path == "/public/info" {
                    (200, "public info: hello".to_string())
                } else if path == "/internal/health" {
                    if broken {
                        // No credential check at all, though the
                        // description marks the route authenticated.
                        (200, "internal health: all systems nominal".to_string())
                    } else if role == "admin" {
                        (200, "internal health: all systems nominal".to_string())
                    } else {
                        (401, "sign in".to_string())
                    }
                } else {
                    (404, "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, hits)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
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

/// Session profiles `alice`, `bob` and `admin`, each injecting its own role
/// cookie, so the origin can tell them apart.
fn profiles(e: &Engine) {
    for (name, role) in [("alice", "alice"), ("bob", "bob"), ("admin", "admin")] {
        e.change_session(&me(), name, SessionChange::Create)
            .unwrap();
        e.change_session(
            &me(),
            name,
            SessionChange::SetVariable {
                name: "role".into(),
                value: Some(role.into()),
            },
        )
        .unwrap();
        e.change_session(
            &me(),
            name,
            SessionChange::AddRule(
                SessionRule::parse_spec(SessionRuleKind::Inject, "role=cookie:role").unwrap(),
            ),
        )
        .unwrap();
    }
}

const SPEC: &str = r#"
openapi: 3.0.3
info: { title: Shop, version: "1" }
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      security: [ { bearer: [] } ]
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
      responses: { "200": { description: ok } }
    delete:
      operationId: dropOrder
      security: [ { bearer: [] } ]
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
      responses: { "200": { description: gone } }
  /admin/stats:
    get:
      operationId: adminStats
      security: [ { bearer: [] } ]
      responses: { "200": { description: ok } }
  /public/info:
    get:
      operationId: publicInfo
      security: []
      responses: { "200": { description: ok } }
  /internal/health:
    get:
      operationId: internalHealth
      security: [ { bearer: [] } ]
      responses: { "200": { description: ok } }
"#;

fn spec() -> ImportSpec {
    ImportSpec {
        data: SPEC.as_bytes().to_vec(),
        name: "shop.yaml".into(),
        base_url: None,
        include_unsafe: true,
        dry_run: false,
        env: Vec::new(),
    }
}

async fn import(e: &Engine, port: u16) -> i64 {
    let mut s = spec();
    s.base_url = Some(format!("http://127.0.0.1:{port}"));
    let report = e.import_api(&me(), s).await.unwrap();
    report.api.unwrap().id
}

/// One captured request per identity per operation (component `replay`), so
/// the matrix has identity flows and object ids to swap.
fn record_as(e: &Engine, port: u16, method: &str, path: &str, identity: &str) -> i64 {
    let req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: role={identity}\r\n\r\n");
    e.record_flow_from(
        NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: method.into(),
            target: path.into(),
            request: CapturedMessage {
                head: req.into_bytes(),
                body: Vec::new(),
                body_truncated: false,
            },
            response: Some(CapturedMessage {
                head: b"HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                body: b"ok".to_vec(),
                body_truncated: false,
            }),
            status: Some(200),
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        },
        Some(&FlowSource {
            component: "replay".into(),
            job_id: None,
            identity: Some(identity.into()),
            test: None,
        }),
    )
    .unwrap()
    .0
}

/// Every identity's own flow for the order read: alice's 101, bob's 202,
/// and each identity's flow of the other routes (a 2xx is what the
/// identity-flow query wants; the origin is asked for real).
fn identity_flows(e: &Engine, port: u16) {
    let flows = [
        ("/orders/101", "alice"),
        ("/orders/202", "bob"),
        ("/admin/stats", "alice"),
        ("/admin/stats", "admin"),
        ("/public/info", "alice"),
        ("/internal/health", "alice"),
    ];
    for (path, identity) in flows {
        record_as(e, port, "GET", path, identity);
    }
    let linked = e.rematch_api(&me(), 1, 10_000).unwrap();
    assert!(
        linked["matched"].as_u64().unwrap() >= 6,
        "rematch matched only {linked:?}"
    );
}

fn policy() -> Policy {
    Policy {
        identities: vec![
            Identity {
                name: "alice".into(),
                roles: vec!["user".into()],
                all_objects: false,
            },
            Identity {
                name: "bob".into(),
                roles: vec!["user".into()],
                all_objects: false,
            },
            Identity {
                name: "admin".into(),
                roles: vec!["admin".into()],
                all_objects: true,
            },
            Identity {
                name: "unauthenticated".into(),
                roles: vec![],
                all_objects: false,
            },
        ],
        rules: vec![
            Rule {
                path: "/admin/*".into(),
                allow: vec!["admin".into()],
                ..Default::default()
            },
            Rule {
                path: "/orders/*".into(),
                allow: vec!["authenticated".into()],
                ..Default::default()
            },
            Rule {
                path: "/public/*".into(),
                allow: vec!["public".into()],
                ..Default::default()
            },
            Rule {
                path: "/internal/*".into(),
                allow: vec!["admin".into()],
                ..Default::default()
            },
        ],
        marks: vec![],
    }
}

fn spec_for(api: i64, include_unsafe: bool) -> ApiAuthzSpec {
    ApiAuthzSpec {
        api,
        filter: ApiFilter::default(),
        identities: vec!["alice".into(), "bob".into(), "unauthenticated".into()],
        include_unsafe,
        rate: 100.0,
        max_requests: 0,
        timeout_ms: 5_000,
        max_duration_ms: 0,
        similarity: 0.0,
    }
}

async fn wait_done(e: &Engine, id: i64) -> oxytalon_store::JobRecord {
    let start = Instant::now();
    loop {
        let j = e.get_job(id).unwrap();
        if !job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn cells(e: &Engine, job: i64) -> Vec<(String, String, String, String)> {
    // (operation, identity, expected, actual)
    let q = oxytalon_store::ResultQuery {
        limit: 1_000,
        ..oxytalon_store::ResultQuery::default()
    };
    e.job_results(job, q)
        .unwrap()
        .results
        .iter()
        .filter_map(|r| {
            let x = r.extra.as_ref()?;
            Some((
                x["operation"].as_str()?.to_string(),
                x["identity"].as_str()?.to_string(),
                x["expected"].as_str().unwrap_or("").to_string(),
                x["actual"].as_str().unwrap_or("").to_string(),
            ))
        })
        .collect()
}

fn findings(e: &Engine, check: &str) -> Vec<oxytalon_store::Finding> {
    e.findings(&oxytalon_store::FindingFilter {
        source: Some(oxytalon_store::SOURCE_API.into()),
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .filter(|f| f.check_id == check)
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_matrix_flags_the_vulnerable_lab_and_spares_the_safe_twin() {
    // The vulnerable lab.
    let (port, _hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    let api = import(&e, port).await;
    identity_flows(&e, port);

    // Nothing raises while no policy is saved. Save one first, so the read
    // below shows the expected cells.
    let saved = e.set_api_authz_policy(&me(), api, Some(policy())).unwrap();
    assert_eq!(saved["saved"], true, "{saved}");
    let audit = e.audit(50).unwrap();
    assert!(audit.iter().any(|a| a.action == "api.authz.policy.set"));

    // The read shows the expected cells before anything is sent.
    let view = e
        .api_authz_policy_json(&GetApiAuthzPolicyReq { id: api })
        .unwrap();
    assert_eq!(view["saved"], true, "{view}");
    assert!(view["cells"].as_array().unwrap().len() >= 12, "{view}");
    let admin_cell = view["cells"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["operation"] == "GET /admin/stats" && c["identity"] == "alice")
        .unwrap();
    assert_eq!(admin_cell["expect"], "deny", "{admin_cell}");

    let job = e.start_api_authz(&me(), spec_for(api, false)).unwrap();
    assert_eq!(job.kind, "api_authz");
    let done = wait_done(&e, job.id).await;
    assert_eq!(done.state, "done", "{}", done.message.unwrap_or_default());

    let got = cells(&e, job.id);
    assert!(
        got.iter().any(|c| c
            == &(
                "GET /orders/{id}".into(),
                "bob".into(),
                "allow".into(),
                "same_resource".into()
            )),
        "{got:?}"
    );
    assert!(
        got.iter().any(|c| c
            == &(
                "GET /admin/stats".into(),
                "alice".into(),
                "deny".into(),
                "allowed".into()
            )),
        "{got:?}"
    );
    assert!(
        got.iter().any(|c| c
            == &(
                "GET /internal/health".into(),
                "unauthenticated".into(),
                "deny".into(),
                "same_resource".into()
            )),
        "{got:?}"
    );
    assert!(!got.iter().any(|c| c.0.starts_with("DELETE")), "{got:?}");

    let bola = findings(&e, "api/authz/bola");
    assert_eq!(bola.len(), 1, "{bola:?}");
    assert_eq!(bola[0].severity, Severity::High);
    assert_eq!(bola[0].taxonomy.cwe, Some(639));
    assert_eq!(bola[0].param.as_deref(), Some("bob:GET /orders/{id}"));
    let bfla = findings(&e, "api/authz/bfla");
    // Alice and Bob are both served the admin route.
    assert!(bfla.len() >= 2, "{bfla:?}");
    assert_eq!(bfla[0].severity, Severity::High);
    assert_eq!(bfla[0].taxonomy.cwe, Some(285));
    let missing = findings(&e, "api/authz/missing-authentication");
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert_eq!(missing[0].severity, Severity::High);
    assert_eq!(missing[0].taxonomy.cwe, Some(306));

    // The matrix read gives rows x columns.
    let matrix = e
        .api_authz_matrix_json(&ApiAuthzMatrixReq { job: job.id })
        .unwrap();
    assert_eq!(
        matrix["identities"].as_array().unwrap().len(),
        3,
        "{matrix}"
    );
    assert!(matrix["rows"].as_array().unwrap().len() >= 4, "{matrix}");

    // Learn turns the actual outcomes into marks.
    let learned = e.learn_api_authz(&me(), job.id, api).unwrap();
    assert!(learned["marked"].as_u64().unwrap() > 0, "{learned}");
    let after = e
        .api_authz_policy_json(&GetApiAuthzPolicyReq { id: api })
        .unwrap();
    let marks = after["policy"]["marks"].as_array().unwrap();
    assert!(
        marks.iter().any(|m| m["operation"] == "GET /admin/stats"
            && m["identity"] == "alice"
            && m["allow"] == true),
        "{after}"
    );

    // The safe twin: everything enforced, nothing raised.
    let (safe_port, _safe_hits) = origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let e2 = engine(dir2.path(), safe_port);
    profiles(&e2);
    let api2 = import(&e2, safe_port).await;
    identity_flows(&e2, safe_port);
    e2.set_api_authz_policy(&me(), api2, Some(policy()))
        .unwrap();
    let job2 = e2.start_api_authz(&me(), spec_for(api2, false)).unwrap();
    let done2 = wait_done(&e2, job2.id).await;
    assert_eq!(done2.state, "done", "{}", done2.message.unwrap_or_default());
    let got2 = cells(&e2, job2.id);
    let served = got2
        .iter()
        .filter(|c| matches!(c.3.as_str(), "allowed" | "same_resource") && c.2 == "deny");
    assert_eq!(served.count(), 0, "{got2:?}");
    for check in [
        "api/authz/bola",
        "api/authz/bfla",
        "api/authz/missing-authentication",
    ] {
        assert_eq!(findings(&e2, check).len(), 0, "{check}: {got2:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_saved_policy_the_findings_stay_low() {
    let (port, _hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    let api = import(&e, port).await;
    identity_flows(&e, port);
    assert!(
        !e.api_authz_policy_json(&GetApiAuthzPolicyReq { id: api })
            .unwrap()["saved"]
            .as_bool()
            .unwrap()
    );

    let job = e.start_api_authz(&me(), spec_for(api, false)).unwrap();
    let done = wait_done(&e, job.id).await;
    assert_eq!(done.state, "done", "{}", done.message.unwrap_or_default());
    let got = cells(&e, job.id);
    // The description still expects `unauthenticated` to be denied, so the
    // missing-authentication finding is raised — but at Low.
    let missing = findings(&e, "api/authz/missing-authentication");
    assert_eq!(missing.len(), 1, "{missing:?} cells {got:?}");
    assert_eq!(missing[0].severity, Severity::Low);
    // Without a saved policy, an unknown cell raises nothing.
    assert_eq!(findings(&e, "api/authz/bfla").len(), 0);
    // The object check fired: bola is High even without a saved policy.
    let bola = findings(&e, "api/authz/bola");
    assert_eq!(bola.len(), 1, "{bola:?}");
    assert_eq!(bola[0].severity, Severity::High);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsafe_operations_need_the_flag_and_get_a_dead_id() {
    let (port, hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    let api = import(&e, port).await;
    identity_flows(&e, port);
    e.set_api_authz_policy(&me(), api, Some(policy())).unwrap();

    // Without the flag, the DELETE stays out.
    let preview = e.preview_api_authz(&me(), &spec_for(api, false)).unwrap();
    assert_eq!(preview.state, "preview");
    assert!(
        !preview.config.to_string().contains("DELETE"),
        "{preview:?}"
    );

    // With it, the probe carries a non-existent object id.
    let before = hits.load(std::sync::atomic::Ordering::SeqCst);
    let job = e.start_api_authz(&me(), spec_for(api, true)).unwrap();
    let done = wait_done(&e, job.id).await;
    assert_eq!(done.state, "done", "{}", done.message.unwrap_or_default());
    let got = cells(&e, job.id);
    assert!(
        got.iter()
            .any(|c| c.0 == "DELETE /orders/{id}" && c.1 == "alice"),
        "{got:?}"
    );
    let q = oxytalon_store::ResultQuery {
        limit: 1_000,
        ..oxytalon_store::ResultQuery::default()
    };
    let results = e.job_results(job.id, q).unwrap();
    let mut saw_dead_id = false;
    for r in &results.results {
        if let Some(flow) = r.flow_id {
            match e.get_flow(flow, 4096, 4096) {
                Ok(f) => {
                    if f.flow.method == "DELETE" {
                        assert!(f.flow.target.contains("999999999"), "{}", f.flow.target);
                        saw_dead_id = true;
                    }
                }
                Err(err) => panic!("flow {flow}: {err}"),
            }
        }
    }
    assert!(saw_dead_id, "of {}", results.results.len());
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_out_of_scope_host_is_never_contacted() {
    let (port, hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    // The import points at another host entirely: out of scope.
    let mut s = spec();
    s.base_url = Some("http://192.0.2.9:8080".into());
    let api = e.import_api(&me(), s).await.unwrap().api.unwrap().id;
    e.set_api_authz_policy(&me(), api, Some(policy())).unwrap();
    let before = hits.load(std::sync::atomic::Ordering::SeqCst);
    let job = e.start_api_authz(&me(), spec_for(api, false)).unwrap();
    let done = wait_done(&e, job.id).await;
    assert!(done.refused > 0, "{done:?}");
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) == before,
        "an out-of-scope host was contacted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preview_sends_nothing_and_the_module_switch_refuses() {
    let (port, hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    let api = import(&e, port).await;
    e.set_api_authz_policy(&me(), api, Some(policy())).unwrap();

    let before = hits.load(std::sync::atomic::Ordering::SeqCst);
    let preview = e.preview_api_authz(&me(), &spec_for(api, false)).unwrap();
    assert_eq!(preview.id, 0);
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.total, 12, "{preview:?}");
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) == before,
        "a preview sent something"
    );

    // With the module off, everything refuses.
    e.set_module_enabled(&me(), "api", false).unwrap();
    let err = e
        .preview_api_authz(&me(), &spec_for(api, false))
        .unwrap_err();
    assert!(
        err.message.contains("is off in this project"),
        "{}",
        err.message
    );
    let err = e
        .set_api_authz_policy(&me(), api, Some(policy()))
        .unwrap_err();
    assert!(
        err.message.contains("is off in this project"),
        "{}",
        err.message
    );
    e.set_module_enabled(&me(), "api", true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_start_and_policy_set_are_held_for_approval() {
    let (port, hits) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profiles(&e);
    let api = import(&e, port).await;
    identity_flows(&e, port);

    let before = hits.load(std::sync::atomic::Ordering::SeqCst);
    let held = e
        .perform(
            &bot(),
            Action::ApiAuthzPolicySet {
                api,
                policy: Some(policy()),
            },
        )
        .await
        .unwrap();
    let Performed::Pending(a) = held else {
        panic!("an agent's policy set is held");
    };
    assert!(a.summary.contains("authorization policy"), "{}", a.summary);
    assert_eq!(
        e.api_authz_policy_json(&GetApiAuthzPolicyReq { id: api })
            .unwrap()["saved"],
        false,
        "a held action must not have run"
    );

    let held = e
        .perform(
            &bot(),
            Action::ApiAuthzStart(Box::new(spec_for(api, false))),
        )
        .await
        .unwrap();
    let Performed::Pending(a) = held else {
        panic!("an agent's start is held");
    };
    assert_eq!(a.class, oxytalon_core::agent::ActionClass::Send);
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) == before,
        "a held start sent something"
    );

    // A person runs both at once.
    let Performed::Done(Outcome::ApiAuthzPolicy(v)) = e
        .perform(
            &me(),
            Action::ApiAuthzPolicySet {
                api,
                policy: Some(policy()),
            },
        )
        .await
        .unwrap()
    else {
        panic!("a person sets the policy");
    };
    assert_eq!(v["saved"], true, "{v}");
    let Performed::Done(Outcome::Job(job)) = e
        .perform(&me(), Action::ApiAuthzStart(Box::new(spec_for(api, false))))
        .await
        .unwrap()
    else {
        panic!("a person starts the run");
    };
    let done = wait_done(&e, job.id).await;
    assert_eq!(done.state, "done", "{}", done.message.unwrap_or_default());
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > before);
    assert!(!findings(&e, "api/authz/bfla").is_empty());
}
