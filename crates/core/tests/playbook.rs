//! The playbook runner end to end: a local origin with a reflected-XSS
//! endpoint. A playbook of discovery → active scan → report runs each step
//! to completion, passes the seed's subtree forward so the scan sees what was
//! recorded, raises the finding and reports it, all under one action. An
//! agent's run waits for approval with nothing started before it, and the
//! cost is the summed worst-case request cap of every step.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::playbook::{PlaybookSpec, PlaybookStep};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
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
                body_truncated: false,
            },
            response: Some(CapturedMessage {
                head: format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body: body.clone(),
                body_truncated: false,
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

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "playbook {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

fn sweep(port: u16) -> PlaybookSpec {
    PlaybookSpec {
        name: "test-sweep".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        steps: vec![
            PlaybookStep::Discover {
                max_requests: 5,
                rate: 1000.0,
                observed: false,
                params: false,
            },
            PlaybookStep::ActiveScan {
                max_requests: 2000,
                rate: 1000.0,
                found_inputs: false,
                intrusive: false,
            },
            PlaybookStep::Report {
                format: Some("md".into()),
            },
        ],
        session: None,
        resolved: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_playbook_chains_discover_scan_and_report() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    seed_flow(&engine, port);

    let job = engine.start_playbook(&me(), sweep(port)).unwrap();
    assert_eq!(job.kind, "playbook");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);

    let summary = done.summary.expect("a playbook writes a summary");
    let steps = summary["steps"].as_array().expect("steps array");
    assert_eq!(steps.len(), 3, "three steps: {summary}");
    assert_eq!(steps[0]["step"], "discovery");
    assert_eq!(steps[1]["step"], "active scan");
    assert_eq!(steps[2]["step"], "report");
    // Every step reached a terminal state (not skipped/failed to start).
    for s in steps {
        let state = s["state"].as_str().unwrap_or("");
        assert!(
            matches!(state, "done" | "cancelled"),
            "step {} ended {state}: {s}",
            s["step"]
        );
    }
    // Discovery and the scan each ran as a child job.
    assert!(
        steps[0]["child_job"].as_i64().is_some(),
        "discover child job"
    );
    assert!(steps[1]["child_job"].as_i64().is_some(), "active child job");

    // The scan targeted the seed's subtree and found the reflected XSS.
    let finds = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        finds.iter().any(|f| f.check_id == "active/xss-reflected"),
        "the scan step should find the reflected XSS: {finds:?}"
    );
    // The report step saw it.
    let report_note = steps[2]["note"].as_str().unwrap_or("");
    assert!(
        report_note.contains("finding"),
        "report note: {report_note}"
    );
}

#[tokio::test]
async fn an_agent_playbook_waits_for_approval_with_nothing_started() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("sweeper".into());
    // Raise the budget past the plan so the verdict is Ask, not a budget refusal.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();

    let spec = sweep(port);
    // The preview names the plan and the summed estimate.
    let preview = engine.preview_playbook(&agent, &spec).unwrap();
    assert_eq!(preview.state, "preview");
    let estimate = preview.config["estimated_requests"].as_u64().unwrap();
    // discover cap 5 + active cap 2000 + report 0.
    assert_eq!(estimate, 2005);

    let jobs_before = engine.list_jobs(100).unwrap().len();
    let held = match engine
        .perform(&agent, Action::PlaybookStart(Box::new(spec)))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "playbook.start");
    assert_eq!(held.cost, estimate);
    // Nothing was started: no job was created while it waits.
    assert_eq!(engine.list_jobs(100).unwrap().len(), jobs_before);
}

/// The built-in "new-target sweep" expands to the recon-to-report chain
/// when a run names it with no explicit steps.
#[tokio::test]
async fn the_new_target_sweep_template_expands_to_the_chain() {
    use oxytalon_core::playbook::{PlaybookReq, PlaybookStep, playbook_templates, template_steps};

    // The catalogue lists it.
    let templates = playbook_templates();
    let sweep = templates
        .iter()
        .find(|t| t.id == "new-target-sweep")
        .expect("new-target-sweep is a built-in playbook");
    assert_eq!(
        sweep.steps,
        vec![
            "browser crawl",
            "source-map fetch",
            "discovery",
            "param mine",
            "active scan",
            "report",
        ]
    );
    // An unknown id has no steps.
    assert!(template_steps("no-such-playbook").is_none());

    // A request that names the template with empty steps expands to them,
    // in order, and takes the template's name.
    let spec = PlaybookReq {
        name: "new-target-sweep".into(),
        seeds: vec!["http://example.test/".into()],
        steps: Vec::new(),
        session_profile: None,
        dry_run: false,
    }
    .into_spec();
    assert_eq!(spec.name, "new-target-sweep");
    assert_eq!(spec.steps.len(), 6);
    assert!(matches!(
        spec.steps[0],
        PlaybookStep::BrowserCrawl { js_seeds: true, .. }
    ));
    assert!(matches!(
        spec.steps[4],
        PlaybookStep::ActiveScan {
            found_inputs: true,
            ..
        }
    ));
    assert!(matches!(spec.steps[5], PlaybookStep::Report { .. }));

    // The engine previews it: six steps, no job started.
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let jobs_before = engine.list_jobs(100).unwrap().len();
    let spec = PlaybookReq {
        name: "new-target-sweep".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        steps: Vec::new(),
        session_profile: None,
        dry_run: true,
    }
    .into_spec();
    let preview = engine.preview_playbook(&me(), &spec).unwrap();
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.config["steps"].as_array().unwrap().len(), 6);
    assert_eq!(engine.list_jobs(100).unwrap().len(), jobs_before);
}
