//! The workflow read steps and the job step's other tools end to end. A
//! triage workflow reads the endpoint inventory of one lab path, scans it,
//! reads the scan's findings and fuzzes the endpoint with markup payloads,
//! flagging the ones that come back. The lab reflects `q` unescaped; its
//! safe twin escapes it, so the same workflow finds nothing there. Template
//! scans and the smuggler start as jobs on the lab, the policy refuses a
//! fuzz of a POST under its default methods, and JS Miner's endpoints come
//! out of the `endpoints` read.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use oxytalon_workflow::RunStatus;
use serde_json::{Value, json};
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

/// A captured exchange, as the proxy saw it.
fn captured(e: &Engine, port: u16, method: &str, target: &str, ctype: &str, body: &str) -> i64 {
    let body = body.as_bytes().to_vec();
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some("127.0.0.1".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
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

async fn run(
    e: &Arc<Engine>,
    wf: Value,
    params: &[(&str, String)],
) -> oxytalon_core::workflows::WorkflowRun {
    e.run_workflow(
        &me(),
        WorkflowRunSpec {
            definition: Some(wf),
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            ..WorkflowRunSpec::default()
        },
    )
    .await
    .unwrap()
}

fn children(e: &Engine, run: &oxytalon_core::workflows::WorkflowRun) -> Vec<JobRecord> {
    let job = e.get_job(run.job_id.unwrap()).unwrap();
    job.summary.unwrap()["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| e.get_job(c["job"].as_i64().unwrap()).unwrap())
        .collect()
}

/// Read the endpoints under one path, scan them, read the scan's findings,
/// then fuzz the endpoint and keep the flows whose payload came back.
fn triage() -> Value {
    json!({
        "name": "triage",
        "max_sends": 600,
        "params": {"path": null},
        "policy": {"tools": ["active_scan", "fuzz"], "max_requests": 600, "rate": 200},
        "steps": [
            {"op": "endpoints", "params": "{\"host\": \"127.0.0.1\", \"path\": \"{{path}}\", \"sources\": [\"sitemap\"]}", "into": "ep"},
            {"op": "job", "tool": "active_scan",
             "params": "{\"flows\": \"{{ep.flows}}\", \"max_requests\": 120, \"rate\": 100}", "into": "s"},
            {"op": "findings", "params": "{\"job\": {{s.job}}, \"check\": \"active/xss-reflected\"}", "into": "f"},
            {"op": "each", "id": "loop", "list": "{{f.findings}}", "var": "x", "done": "fuzz"},
            {"op": "log", "message": "finding {{x.check}} on {{x.param}} ({{x.tier}})", "next": "loop"},
            {"op": "job", "id": "fuzz", "tool": "fuzz",
             "params": "{\"flow\": {{ep.endpoints.0.flow}}, \"points\": \"auto\", \"payloads\": [\"<oxy>1</oxy>\", \"<oxy>2</oxy>\"], \"grep_payloads\": true, \"baseline\": false, \"rate\": 100}", "into": "fz"},
            {"op": "output", "value": "{{ep.count}} endpoint(s), {{f.count}} finding(s), reflected [{{fz.anomalies}}]"}
        ]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_triage_workflow_reads_scans_and_fuzzes() {
    let (vuln, _) = origin(false, 0).await;
    let (safe, _) = origin(true, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[vuln, safe]);

    for (port, vulnerable) in [(vuln, true), (safe, false)] {
        let path = format!("/p{port}");
        captured(
            &e,
            port,
            "GET",
            &format!("{path}/app?q=hello"),
            "text/html",
            "hello hello",
        );
        let run = run(&e, triage(), &[("path", path.clone())]).await;
        assert_eq!(run.report.status, RunStatus::Completed, "{:?}", run.report);
        let out = String::from_utf8(run.report.output.clone().unwrap()).unwrap();
        let log = run.report.log.join("\n");
        let kids = children(&e, &run);
        assert_eq!(kids.len(), 2, "{kids:?}");
        assert_eq!(
            (kids[0].kind.as_str(), kids[1].kind.as_str()),
            ("active_scan", "fuzz")
        );
        assert_eq!(kids[1].actor, kids[0].actor);
        assert!(out.starts_with("1 endpoint(s), "), "{out}");
        if vulnerable {
            assert!(out.contains("1 finding(s)"), "{out}");
            assert!(
                log.contains("finding active/xss-reflected on query:q"),
                "{log}"
            );
            assert!(
                !out.ends_with("reflected []"),
                "both payloads came back: {out}"
            );
        } else {
            assert!(out.contains("0 finding(s)"), "{out}");
            assert!(out.ends_with("reflected []"), "{out}");
        }
        assert!(
            kids[1].sent <= 2,
            "two payloads, no baseline: {}",
            kids[1].sent
        );
    }
}

const HOME_CHECK: &str = r#"id: oxy-home
info:
  name: Home page
  author: oxytalon
  severity: info
  tags: test
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - home
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn templates_and_the_smuggler_run_as_jobs_and_the_policy_holds_fuzz() {
    let (port, _) = origin(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    // The template scan's own finding is the only one: passive checks look at
    // its answers too, in the background, and would come first or not at all.
    e.set_module_enabled(&me(), "scanner.passive", false)
        .unwrap();
    let checks = dir.path().join("checks");
    std::fs::create_dir_all(&checks).unwrap();
    std::fs::write(checks.join("oxy-home.yaml"), HOME_CHECK).unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let seed = captured(&e, port, "GET", "/app?q=hello", "text/html", "hello hello");
    let post = captured(&e, port, "POST", "/app?q=hello", "text/html", "hello hello");

    let wf = json!({
        "name": "infra", "max_sends": 200,
        "params": {"base": null, "seed": null, "post": null},
        "policy": {"tools": ["template_scan", "smuggle", "fuzz"], "rate": 200},
        "steps": [
            {"op": "job", "tool": "template_scan",
             "params": "{\"urls\": [\"{{base}}/\"], \"ids\": [\"oxy-home\"], \"max_requests\": 20}", "into": "t"},
            {"op": "job", "tool": "smuggle",
             "params": "{\"flows\": [{{seed}}], \"techniques\": [\"cl.te\"], \"max_requests\": 20}", "into": "sm"},
            {"op": "job", "tool": "fuzz",
             "params": "{\"flow\": {{post}}, \"payloads\": [\"x\"], \"points\": \"auto\"}", "into": "fz", "error": "why"},
            {"op": "output", "value": "{{t.state}} {{t.findings.0.check}} | {{sm.state}} | {{why}}"}
        ]
    });
    let r = run(
        &e,
        wf,
        &[
            ("base", base),
            ("seed", seed.to_string()),
            ("post", post.to_string()),
        ],
    )
    .await;
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    let out = String::from_utf8(r.report.output.clone().unwrap()).unwrap();
    assert!(out.starts_with("done template:oxy-home | done | "), "{out}");
    assert!(out.contains("refused by policy"), "{out}");
    assert!(out.contains("POST"), "{out}");
    let kids = children(&e, &r);
    let kinds: Vec<&str> = kids.iter().map(|k| k.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["template_scan", "smuggle_scan"],
        "the fuzz never started"
    );
    assert!(kids[1].sent <= 20, "{}", kids[1].sent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endpoints_come_from_js_miner_and_reads_are_checked() {
    let (port, seen) = origin(false, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    captured(
        &e,
        port,
        "GET",
        "/static/app.js",
        "application/javascript",
        "function load(id) { return fetch(\"/api/v1/users?id=\" + id); }\nfetch(\"/api/health\");\n",
    );
    let wf = json!({
        "name": "inventory",
        "steps": [
            {"op": "endpoints", "params": "{\"host\": \"127.0.0.1\", \"sources\": [\"jsminer\"]}", "into": "ep"},
            {"op": "output", "value": "{{ep.urls}}"}
        ]
    });
    // The passive scanner mines the script in the background.
    let mut urls = String::new();
    for _ in 0..200 {
        let r = run(&e, wf.clone(), &[]).await;
        assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
        urls = String::from_utf8(r.report.output.unwrap()).unwrap();
        if urls.contains("/api/v1/users") && urls.contains("/api/health") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        urls.contains(&format!("http://127.0.0.1:{port}/api/v1/users")),
        "{urls}"
    );
    assert!(
        urls.contains(&format!("http://127.0.0.1:{port}/api/health")),
        "{urls}"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0, "reads send nothing");

    // A bad filter fails the run, naming the step's read.
    let bad = json!({
        "name": "bad",
        "steps": [{"op": "findings", "params": "{\"tiers\": [\"sure\"]}", "into": "f"}]
    });
    let r = run(&e, bad, &[]).await;
    match &r.report.status {
        RunStatus::Failed { error, .. } => assert!(error.starts_with("findings: "), "{error}"),
        other => panic!("expected a failure: {other:?}"),
    }
    let bad = json!({
        "name": "bad2",
        "steps": [{"op": "endpoints", "params": "{\"sources\": [\"sitemap\"]}", "into": "f"}]
    });
    let r = run(&e, bad, &[]).await;
    assert!(
        matches!(&r.report.status, RunStatus::Failed { error, .. } if error.contains("needs a host")),
        "{:?}",
        r.report.status
    );
}
