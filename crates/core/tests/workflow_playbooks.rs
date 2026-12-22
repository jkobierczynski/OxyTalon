//! The built-in playbooks rebuilt as workflows (WP7b of the workflow
//! plan): each chains OxyTalon's tools as `job` steps under the workflow's
//! own policy. Against a local lab: the API assessment refreshes coverage,
//! probes for undocumented endpoints and scans the model's operations; the
//! infrastructure sweep runs the smuggler, cache-key mining and the
//! host-header rule alone; a playbook's hosts are held to its policy, and
//! the inline tools (`api_rematch`, `api_infer`) send nothing.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_workflow::RunStatus;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A lab origin: `/app?q=` reflects `q` unescaped (reflected XSS), every
/// other path is a plain 200.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = match c.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let body = if let Some(q) = target
                    .split_once("?q=")
                    .map(|(_, v)| v.split('&').next().unwrap_or("").to_string())
                {
                    // Percent-decode q, then reflect it with no escaping.
                    let q = percent_decode(&q);
                    format!("<html><body>hello {q}</body></html>")
                } else {
                    "<html><body>home</body></html>".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// Minimal percent-decoder (and `+` to space) for the lab's query value.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn me() -> Origin {
    Origin::User("tester".into())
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

/// Record a captured flow for `GET /app?q=hello`, so the subtree of the
/// seed has an injectable target before the scan step runs.
fn seed_flow(engine: &Engine, port: u16) -> i64 {
    let body = b"<html><body>hello hello</body></html>".to_vec();
    engine
        .record_flow(NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/app?q=hello".into(),
            request: CapturedMessage {
                head: format!("GET /app?q=hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .into_bytes(),
                body: Vec::new(),
                body_truncated: false, trailers: Vec::new(),
},
            response: Some(CapturedMessage {
                head: format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body: body.clone(),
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
        })
        .unwrap()
        .0
}

fn api_spec(port: u16) -> oxytalon_core::import::ImportSpec {
    let spec = r##"
openapi: 3.0.3
info: { title: Lab, version: "1.0" }
servers:
  - url: http://REPLACE/v1
paths:
  /pets:
    get:
      operationId: listPets
      responses: { "200": { description: ok } }
  /pets/{id}:
    get:
      operationId: getPet
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
      responses: { "200": { description: ok } }
"##
    .replace("REPLACE", &format!("127.0.0.1:{port}"));
    oxytalon_core::import::ImportSpec {
        data: spec.into_bytes(),
        name: "lab.yaml".into(),
        base_url: Some(format!("http://127.0.0.1:{port}/v1")),
        include_unsafe: false,
        dry_run: false,
        env: Vec::new(),
    }
}

/// A built-in playbook's definition, made quick for a test: the rate up
/// (the lab answers at once) and the steps unchanged.
fn quick(name: &str) -> Value {
    let b = oxytalon_workflow::builtin(name).expect("built in");
    assert_eq!(b.kind.as_str(), "playbook");
    let mut def: Value = serde_json::from_str(b.json).unwrap();
    def["policy"]["rate"] = json!(1000);
    def
}

fn kinds(engine: &Engine) -> Vec<String> {
    let mut k: Vec<String> = engine
        .list_jobs(200)
        .unwrap()
        .into_iter()
        .map(|j| j.kind)
        .collect();
    k.reverse();
    k
}

async fn run(engine: &Arc<Engine>, def: Value, params: &[(&str, String)]) -> Value {
    let started = Instant::now();
    let run = engine
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(def),
                params: params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(120));
    assert!(
        matches!(run.report.status, RunStatus::Completed),
        "{:?} {:?}",
        run.report.status,
        run.report.vars
    );
    serde_json::to_value(&run.report.vars).unwrap()
}

#[tokio::test]
async fn the_playbooks_are_built_in_workflows() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), 9);
    let list = engine.builtin_workflows();
    for name in oxytalon_workflow::PLAYBOOKS {
        let b = list.iter().find(|b| b.name == *name).expect(name);
        assert_eq!(b.kind, "playbook");
        let tools = b.definition["policy"]["tools"].as_array().unwrap();
        assert!(!tools.is_empty(), "{name} lists its tools");
    }
    // A playbook needs its parameters.
    let run = engine
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                workflow: Some("infrastructure-sweep".into()),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(&run.report.status, RunStatus::Failed { error, .. } if error.contains("seed")),
        "{:?}",
        run.report.status
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_api_assessment_workflow_chains_the_api_tools() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let report = engine.import_api(&me(), api_spec(port)).await.unwrap();
    let api = report.api.expect("a stored model").id;

    let vars = run(
        &engine,
        quick("api-assessment"),
        &[("api", api.to_string())],
    )
    .await;
    // Coverage was refreshed inline (no job); the undocumented probe and
    // the scan ran as jobs of their own and ended.
    for k in ["coverage", "undocumented", "scan", "api_findings"] {
        assert!(vars.get(k).is_some(), "{k} missing: {vars}");
    }
    assert!(vars.get("undocumented_error").is_none(), "{vars}");
    assert!(vars.get("scan_error").is_none(), "{vars}");
    let k = kinds(&engine);
    assert!(k.contains(&"api_undocumented".to_string()), "{k:?}");
    assert!(k.contains(&"active_scan".to_string()), "{k:?}");
    for j in engine.list_jobs(200).unwrap() {
        assert_eq!(
            j.state, "done",
            "{} ended {}: {:?}",
            j.kind, j.state, j.message
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_infrastructure_sweep_workflow_runs_only_the_host_header_rule() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    seed_flow(&engine, port);
    let seed = format!("http://127.0.0.1:{port}/app");

    let vars = run(&engine, quick("infrastructure-sweep"), &[("seed", seed)]).await;
    assert_eq!(vars["host"], "127.0.0.1");
    for k in ["smuggling", "cache", "host_header"] {
        assert!(vars.get(k).is_some(), "{k} missing: {vars}");
    }
    let k = kinds(&engine);
    assert!(k.contains(&"smuggle_scan".to_string()), "{k:?}");
    assert!(k.contains(&"param_mine".to_string()), "{k:?}");
    let job = engine
        .list_jobs(200)
        .unwrap()
        .into_iter()
        .find(|j| j.kind == "active_scan")
        .expect("the host-header scan");
    // The scan ran the host-header rule and nothing else.
    let cfg = job.config.to_string();
    assert!(cfg.contains("active/host-header"), "{cfg}");
    assert!(!cfg.contains("active/xss"), "{cfg}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn playbook_hosts_are_held_to_the_policy_and_inline_tools_send_nothing() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    seed_flow(&engine, port);
    let seed = format!("http://127.0.0.1:{port}/app");

    // The infrastructure sweep held to another host: every job is refused,
    // nothing starts.
    let mut def = quick("infrastructure-sweep");
    def["policy"]["hosts"] = json!(["example.com"]);
    let vars = run(&engine, def, &[("seed", seed)]).await;
    for k in ["smuggling", "cache", "host_header"] {
        assert!(vars.get(k).is_none(), "{k} ran: {vars}");
    }
    assert!(
        kinds(&engine).iter().all(|k| k == "workflow_run"),
        "{:?}",
        kinds(&engine)
    );

    // api_infer builds a model from captured traffic without a request.
    let def = json!({
        "name": "infer", "max_sends": 10,
        "policy": {"tools": ["api_infer", "api_rematch"]},
        "steps": [
            {"op": "job", "tool": "api_infer", "params": "{\"hosts\": [\"127.0.0.1\"]}", "into": "model"},
            {"op": "job", "tool": "api_rematch", "params": "{\"api\": {{model.id}}}", "into": "coverage"},
            {"op": "job", "tool": "api_infer", "params": "{\"hosts\": [\"example.com\"]}", "into": "other", "error": "why"}
        ]
    });
    let before = engine.list_jobs(200).unwrap().len();
    let vars = run(&engine, def, &[]).await;
    assert!(vars["model"].as_str().unwrap().contains("\"id\""), "{vars}");
    assert_eq!(
        engine.apis_json().unwrap()["apis"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(vars.get("coverage").is_some(), "{vars}");
    assert!(vars.get("other").is_none(), "{vars}");
    // Only the run's own job: the inline tools start none.
    assert_eq!(engine.list_jobs(200).unwrap().len(), before + 1);
}
