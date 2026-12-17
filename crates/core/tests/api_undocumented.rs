//! The API workbench's `api_undocumented` job end to end: a local API that
//! answers a few endpoints its description leaves out (an action beside a
//! documented noun, a newer version, an old description document, a
//! `DELETE` on a documented path) and 404 for everything else, next to a
//! catch-all twin that answers the same page for every path. The job finds
//! the undocumented endpoints on the first, raises nothing on the twin,
//! sends unsafe methods only when asked, stays in scope, and an agent's
//! probe waits for approval with nothing sent before it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::api_undocumented::ApiUndocumentedSpec;
use oxytalon_core::import::ImportSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const SPEC: &str = r##"
openapi: 3.0.3
info: { title: Pets, version: "1" }
servers:
  - url: https://pets.example.com/api/v1
components:
  securitySchemes:
    key: { type: apiKey, in: header, name: X-Key }
security: [ { key: [] } ]
paths:
  /pets:
    get:
      responses: { "200": { description: ok } }
  /pets/{petId}:
    parameters:
      - { name: petId, in: path, required: true, schema: { type: integer } }
    get:
      responses: { "200": { description: ok } }
  /orders/{id}/cancel:
    parameters:
      - { name: id, in: path, required: true, schema: { type: integer } }
    post:
      responses: { "200": { description: ok } }
"##;

/// (status, extra headers, body) of the vulnerable API.
fn api_site(method: &str, path: &str) -> (u16, &'static str, &'static str) {
    match (method, path) {
        ("OPTIONS", _) => (204, "Allow: GET, POST, DELETE, OPTIONS\r\n", ""),
        ("GET", "/api/v1/pets") => (200, "", r#"[{"id":1,"name":"rex"}]"#),
        ("GET", "/api/v1/pets/1") => (200, "", r#"{"id":1,"name":"rex"}"#),
        ("GET", "/api/v1/pets/export") => (
            200,
            "",
            "id,name,owner_email,microchip\n1,rex,alice@example.com,9810\n",
        ),
        ("GET", "/api/v2/pets") => (
            200,
            "",
            r#"{"version":2,"items":[{"id":1,"species":"dog","vaccinated":true}],"next":null}"#,
        ),
        ("GET", "/openapi.json") => (
            200,
            "",
            r#"{"openapi":"3.0.0","info":{"title":"internal admin","version":"0.9"},"paths":{"/admin/users":{}}}"#,
        ),
        // A trailing-slash redirect: not taken for an endpoint.
        ("GET", "/api/v1/pets/search") => (301, "Location: /api/v1/pets/search/\r\n", ""),
        ("GET", "/api/v1/orders/1/cancel") => (405, "Allow: POST\r\n", "method not allowed"),
        ("DELETE", "/api/v1/pets/1") => (204, "", ""),
        _ => (404, "", "Not Found"),
    }
}

async fn read_head(c: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut first = head.split("\r\n").next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    Some((method, target))
}

/// An origin; `catch_all` answers the same page for every request.
async fn origin(catch_all: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let Some((method, target)) = read_head(&mut c).await else {
                    return;
                };
                seen.lock().unwrap().push(format!("{method} {target}"));
                let path = target.split('?').next().unwrap_or("/").to_string();
                let (status, headers, body) = if catch_all {
                    (
                        200,
                        "",
                        "<html><body><h1>Welcome</h1><p>Our shop is open.</p></body></html>",
                    )
                } else {
                    api_site(&method, &path)
                };
                let body = if method == "HEAD" { "" } else { body };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{headers}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn me() -> Origin {
    Origin::User("tester".into())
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

async fn import(e: &Arc<Engine>, port: u16) -> i64 {
    let report = e
        .import_api(
            &me(),
            ImportSpec {
                data: SPEC.as_bytes().to_vec(),
                name: "pets.yaml".into(),
                base_url: Some(format!("http://127.0.0.1:{port}/api/v1")),
                include_unsafe: false,
                dry_run: false,
                env: Vec::new(),
            },
        )
        .await
        .unwrap();
    report.api.expect("a stored model").id
}

fn spec(api: i64) -> ApiUndocumentedSpec {
    ApiUndocumentedSpec {
        api,
        rate: 1000.0,
        ..ApiUndocumentedSpec::default()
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
            "api_undocumented {id} still {}",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undocumented_endpoints_are_found_and_a_catch_all_twin_is_quiet() {
    let (port, seen) = origin(false).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let api = import(&e, port).await;
    // The import itself sends nothing.
    assert!(seen.lock().unwrap().is_empty());

    // Preview: describes, sends nothing, no unsafe requests by default.
    let p = e.preview_api_undocumented(&me(), &spec(api)).unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    let list = p.config["candidate_list"].as_array().unwrap();
    assert!(
        list.iter()
            .any(|c| c.as_str().unwrap().starts_with("GET /api/v1/pets/export")),
        "{list:?}"
    );
    assert!(
        !list
            .iter()
            .any(|c| c.as_str().unwrap().starts_with("DELETE ")),
        "unsafe methods only when asked: {list:?}"
    );
    assert!(!p.message.as_deref().unwrap().contains("OPT-IN"), "{p:?}");
    assert!(seen.lock().unwrap().is_empty());

    let j = e.start_api_undocumented(&me(), spec(api)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.clone().unwrap();
    {
        let seen = seen.lock().unwrap();
        assert!(
            !seen.iter().any(|r| r.starts_with("DELETE ")),
            "no unsafe method without include_unsafe: {seen:?}"
        );
        // The documented operations themselves are not probed.
        assert!(!seen.iter().any(|r| r == "GET /api/v1/pets"), "{seen:?}");
    }

    let found = api_findings(&e);
    let has = |check: &str, path: &str| {
        found
            .iter()
            .find(|f| f.check_id == check && f.path == path)
            .cloned()
    };
    let export = has("api/undocumented-endpoint", "/api/v1/pets/export")
        .unwrap_or_else(|| panic!("export not found: {found:#?}\n{summary:#}"));
    assert_eq!(
        export.severity,
        oxytalon_model::Severity::Medium,
        "siblings need auth, no credentials sent"
    );
    let v2 = has("api/undocumented-endpoint", "/api/v2/pets")
        .unwrap_or_else(|| panic!("v2 not found: {found:#?}\n{summary:#}"));
    assert_eq!(v2.severity, oxytalon_model::Severity::Info);
    assert!(
        has("api/exposed-description", "/openapi.json").is_some(),
        "{found:#?}\n{summary:#}"
    );
    // Absent answers raise nothing: the 405, the 404s, the OPTIONS answers.
    assert!(
        found
            .iter()
            .all(|f| f.path != "/api/v1/orders/{id}/cancel" && f.path != "/api/v1/orders/1/cancel"),
        "{found:#?}"
    );
    // A redirect is a `redirect` verdict, kept with its Location, no finding.
    assert!(
        found.iter().all(|f| f.path != "/api/v1/pets/search"),
        "{found:#?}"
    );
    assert_eq!(summary["verdicts"]["redirect"], 1, "{summary:#}");
    assert!(
        summary["found"].as_array().unwrap().iter().any(|f| {
            f["path"] == "/api/v1/pets/search"
                && f["verdict"] == "redirect"
                && f["location"] == "/api/v1/pets/search/"
        }),
        "{summary:#}"
    );
    assert_eq!(found.len(), 3, "{found:#?}\n{summary:#}");
    assert_eq!(summary["new_findings"], 3, "{summary:#}");

    // OPTIONS answers name methods the model does not document.
    let results = e
        .job_results(
            j.id,
            oxytalon_store::ResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results;
    assert!(
        results.iter().any(|r| {
            let x = r.extra.as_ref().unwrap();
            x["method"] == "OPTIONS"
                && x["path"] == "/api/v1/pets"
                && x["allow_undocumented"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|m| m == "DELETE"))
        }),
        "{results:#?}"
    );

    // Every probe is a flow tagged to the job, audited start.
    let flows = e
        .query_flows("component:discover", 10_000, None, false)
        .unwrap();
    assert_eq!(flows.flows.len() as u64, done.sent, "one flow per probe");
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "api_undocumented.start")
    );

    // With include_unsafe the DELETE is sent and its 204 found.
    let mut s = spec(api);
    s.include_unsafe = true;
    s.kinds = vec![oxytalon_apimodel::undocumented::CandidateKind::Method];
    let p = e.preview_api_undocumented(&me(), &s).unwrap();
    assert!(p.message.as_deref().unwrap().contains("OPT-IN"), "{p:?}");
    let j = e.start_api_undocumented(&me(), s).unwrap();
    assert_eq!(wait_done(&e, j.id).await.state, "done");
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|r| r == "DELETE /api/v1/pets/1")
    );

    // The catch-all twin: everything answers 200 alike, nothing is raised.
    let (twin, _) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[twin]);
    let api = import(&e, twin).await;
    let j = e.start_api_undocumented(&me(), spec(api)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = api_findings(&e);
    assert!(
        found.is_empty(),
        "the catch-all twin raised findings: {found:#?}\n{:#}",
        done.summary.unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_bad_specs_agents_and_the_module_switch() {
    let (port, seen) = origin(false).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let api = import(&e, port).await;

    // Another port is out of scope: refused, nothing reaches it.
    let (other, other_seen) = origin(false).await;
    let mut s = spec(api);
    s.server = format!("http://127.0.0.1:{other}/api/v1");
    let j = e.start_api_undocumented(&me(), s).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(done.refused >= 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(api_findings(&e).is_empty());

    // Bad specs: an unknown model, an unknown kind.
    assert_eq!(
        e.start_api_undocumented(&me(), spec(api + 100))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let req: oxytalon_core::api_undocumented::ApiUndocumentedReq =
        serde_json::from_value(serde_json::json!({"api": api, "kinds": ["nope"]})).unwrap();
    assert_eq!(
        req.into_spec().unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("bot".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match e
        .perform(&agent, Action::ApiUndocumentedStart(Box::new(spec(api))))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "api_undocumented.start");
    assert!(held.cost > 2, "cost is the request count: {}", held.cost);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // Under auto with a budget too small: refused up front.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1))
        .unwrap();
    assert_eq!(
        e.perform(&agent, Action::ApiUndocumentedStart(Box::new(spec(api))))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(10_000))
        .unwrap();
    match e
        .perform(&agent, Action::ApiUndocumentedStart(Box::new(spec(api))))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => {
            assert_eq!(wait_done(&e, j.id).await.state, "done");
        }
        other => panic!("{other:?}"),
    }

    // The workbench off refuses the probe.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert_eq!(
        e.start_api_undocumented(&me(), spec(api)).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
