//! The workflow `job` step end to end: a workflow starts content discovery
//! and an active scan as jobs, waits for them and walks the scan's findings
//! with `each`. A lab origin reflects `q` unescaped; its safe twin escapes
//! it, so the same workflow finds nothing there. The policy holds the
//! children: a tool it does not list never compiles, a host it does not
//! list starts nothing, a job gets at most the run's budget, and cancelling
//! the workflow cancels its running job.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use oxytalon_core::jobs::JobOp;
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store, job_state_live};
use oxytalon_workflow::{RunStatus, Workflow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A lab origin: `/app?q=` reflects `q` (unescaped unless `safe`); every
/// other path is a plain page. Answers wait `delay_ms`; `seen` counts
/// requests.
async fn origin(safe: bool, delay_ms: u64) -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                let body = match target.split_once("?q=") {
                    Some((_, v)) => {
                        let q = percent_decode(v.split('&').next().unwrap_or(""));
                        let q = if safe {
                            q.replace('&', "&amp;")
                                .replace('<', "&lt;")
                                .replace('>', "&gt;")
                                .replace('"', "&quot;")
                                .replace('\'', "&#39;")
                        } else {
                            q
                        };
                        format!("<html><body>hello {q}</body></html>")
                    }
                    None => "<html><body>home</body></html>".to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match (
                    (b[i + 1] as char).to_digit(16),
                    (b[i + 2] as char).to_digit(16),
                ) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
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

/// A captured `GET /app?q=hello`, the scan's target.
fn captured(e: &Engine, port: u16) -> i64 {
    let body = b"<html><body>hello hello</body></html>".to_vec();
    e.record_flow(NewFlow {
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
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body,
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
    })
    .unwrap()
    .0
}

/// Discovery from `base`, then an active scan of `seed`, then a log line
/// per finding.
fn chain() -> serde_json::Value {
    serde_json::json!({
        "name": "chain",
        "max_sends": 600,
        "params": {"base": null, "seed": null},
        "policy": {
            "tools": ["discover", "active_scan"],
            "max_requests": 600,
            "rate": 200,
        },
        "steps": [
            {"op": "job", "tool": "discover",
             "params": "{\"urls\": \"{{base}}/\", \"max_requests\": 5}", "into": "d"},
            {"op": "job", "tool": "active_scan",
             "params": "{\"flows\": \"{{seed}}\", \"max_requests\": 120, \"rate\": 100}", "into": "s"},
            {"op": "each", "id": "loop", "list": "{{s.findings}}", "var": "f", "done": "end"},
            {"op": "log", "message": "found {{f.check}} on {{f.param}} ({{f.tier}})", "next": "loop"},
            {"op": "output", "id": "end", "value": "scan job {{s.job}} sent {{s.sent}}"}
        ]
    })
}

fn params(base: String, seed: i64) -> std::collections::BTreeMap<String, String> {
    [
        ("base".to_string(), base),
        ("seed".to_string(), seed.to_string()),
    ]
    .into_iter()
    .collect()
}

async fn until_ended(e: &Engine, id: i64) -> JobRecord {
    for _ in 0..1500 {
        let j = e.get_job(id).unwrap();
        if !job_state_live(&j.state) {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job {id} did not end");
}

fn jobs_of(e: &Engine, kind: &str) -> Vec<JobRecord> {
    e.list_jobs(200)
        .unwrap()
        .into_iter()
        .filter(|j| j.kind == kind)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workflow_chains_discovery_and_a_scan_and_walks_the_findings() {
    let (vuln, _) = origin(false, 0).await;
    let (safe, _) = origin(true, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[vuln, safe]);

    for (port, expect_finding) in [(vuln, true), (safe, false)] {
        let seed = captured(&e, port);
        let run = e
            .run_workflow(
                &me(),
                WorkflowRunSpec {
                    definition: Some(chain()),
                    params: params(format!("http://127.0.0.1:{port}"), seed),
                    ..WorkflowRunSpec::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
        let log = run.report.log.join("\n");
        let found = log.contains("found active/xss-reflected on query:q");
        assert_eq!(found, expect_finding, "port {port}: {log}");

        // Both children ran as the workflow's actor, within its budget.
        let job = e.get_job(run.job_id.unwrap()).unwrap();
        let summary = job.summary.clone().unwrap();
        let children = summary["jobs"].as_array().unwrap();
        assert_eq!(children.len(), 2, "{summary}");
        assert_eq!(children[0]["tool"], "discover");
        assert_eq!(children[1]["tool"], "active_scan");
        let scan = e.get_job(children[1]["job"].as_i64().unwrap()).unwrap();
        assert_eq!(scan.kind, "active_scan");
        assert_eq!(scan.actor, job.actor);
        assert_eq!(scan.state, "done", "{scan:?}");
        let disc = e.get_job(children[0]["job"].as_i64().unwrap()).unwrap();
        assert!(disc.sent <= 5, "discovery kept its own cap: {}", disc.sent);
        assert_eq!(
            summary["job_requests"].as_u64().unwrap(),
            scan.sent + disc.sent
        );
        assert_eq!(job.sent, scan.sent + disc.sent, "children's requests count");
        let out = String::from_utf8(run.report.output.clone().unwrap()).unwrap();
        assert_eq!(out, format!("scan job {} sent {}", scan.id, scan.sent));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_policy_holds_job_steps() {
    let (port, seen) = origin(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let base = format!("http://127.0.0.1:{port}");

    // A tool the policy does not list never compiles.
    let err = Workflow::from_json(
        serde_json::json!({
            "name": "x", "max_sends": 5,
            "steps": [{"op": "job", "tool": "discover", "params": "{}", "into": "d"}]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap_err();
    assert!(err.message.contains("policy does not allow"), "{err}");
    let err = Workflow::from_json(
        br#"{"name":"x","max_sends":5,"policy":{"tools":["nmap"]},"steps":[{"op":"job","tool":"nmap","into":"d"}]}"#,
    )
    .unwrap_err();
    assert!(err.message.contains("unknown tool"), "{err}");

    // A host outside the policy starts nothing.
    let other_host = serde_json::json!({
        "name": "elsewhere", "max_sends": 50,
        "params": {"base": null},
        "policy": {"tools": ["discover"], "hosts": ["example.com"]},
        "steps": [
            {"op": "job", "tool": "discover", "params": "{\"urls\": [\"{{base}}/\"]}",
             "into": "d", "error": "why"},
            {"op": "output", "value": "{{why}}"}
        ]
    });
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(other_host),
                params: [("base".to_string(), base.clone())].into_iter().collect(),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
    let why = String::from_utf8(run.report.output.unwrap()).unwrap();
    assert!(why.contains("refused by policy"), "{why}");
    assert!(why.contains("hosts do not allow"), "{why}");
    assert!(jobs_of(&e, "discover").is_empty(), "nothing started");
    assert_eq!(seen.load(Ordering::SeqCst), 0, "nothing sent");
    let job = e.get_job(run.job_id.unwrap()).unwrap();
    assert_eq!(job.summary.unwrap()["refused_by_policy"], 1);

    // A job gets at most the run's budget; the next one finds it used.
    let budget = serde_json::json!({
        "name": "budget", "max_sends": 4,
        "params": {"base": null},
        "policy": {"tools": ["discover"], "rate": 200},
        "steps": [
            {"op": "job", "tool": "discover",
             "params": "{\"urls\": \"{{base}}/\", \"max_requests\": 1000}", "into": "a"},
            {"op": "job", "tool": "discover", "params": "{\"urls\": \"{{base}}/\"}", "into": "b"}
        ]
    });
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(budget),
                params: [("base".to_string(), base.clone())].into_iter().collect(),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    let first = &jobs_of(&e, "discover")[0];
    assert!(first.sent <= 4, "capped at the budget: {}", first.sent);
    assert_eq!(first.sent, 4, "discovery used what it was given");
    match &run.report.status {
        RunStatus::Stopped { reason, .. } => {
            assert!(reason.contains("budget is used"), "{reason}")
        }
        other => panic!("expected the budget to stop the run: {other:?}"),
    }
    assert_eq!(jobs_of(&e, "discover").len(), 1, "the second never started");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_workflow_cancels_its_job() {
    // Slow answers, so the discovery is still running when we cancel.
    let (port, seen) = origin(false, 300).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let wf = serde_json::json!({
        "name": "slow", "max_sends": 200,
        "params": {"base": null},
        "policy": {"tools": ["discover"], "rate": 5},
        "steps": [
            {"op": "job", "tool": "discover",
             "params": "{\"urls\": \"{{base}}/\", \"max_requests\": 200}", "into": "d"},
            {"op": "log", "message": "never"}
        ]
    });
    let parent = e
        .start_workflow_run(
            &me(),
            WorkflowRunSpec {
                definition: Some(wf),
                params: [("base".to_string(), format!("http://127.0.0.1:{port}"))]
                    .into_iter()
                    .collect(),
                detach: true,
                ..WorkflowRunSpec::default()
            },
        )
        .unwrap();
    let mut child = None;
    for _ in 0..200 {
        if let Some(j) = jobs_of(&e, "discover").pop()
            && seen.load(Ordering::SeqCst) > 0
        {
            child = Some(j);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let child = child.expect("the discovery started");
    e.control_job(&me(), parent.id, JobOp::Cancel).unwrap();
    let ended = until_ended(&e, parent.id).await;
    assert_eq!(ended.state, "cancelled", "{ended:?}");
    let child = until_ended(&e, child.id).await;
    assert_eq!(child.state, "cancelled", "{child:?}");
    let sent = seen.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        seen.load(Ordering::SeqCst) <= sent + 4,
        "nothing much after cancel"
    );
    assert!(child.sent < 200);
}
