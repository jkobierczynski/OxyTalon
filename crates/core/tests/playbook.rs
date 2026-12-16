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
        api: None,
        identities: Vec::new(),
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

/// An infrastructure sweep with small caps: request smuggling, cache-key
/// analysis and the host-header checks over the seed subtree, then a report.
fn infra_sweep(port: u16) -> PlaybookSpec {
    PlaybookSpec {
        name: "test-infra".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        api: None,
        identities: Vec::new(),
        steps: vec![
            PlaybookStep::Smuggle {
                max_requests: 200,
                rate: 1000.0,
                per_endpoint: 20,
            },
            PlaybookStep::Mine {
                max_requests: 50,
                rate: 1000.0,
                cache: true,
            },
            PlaybookStep::HostHeader {
                max_requests: 50,
                rate: 1000.0,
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
        api: 0,
        steps: Vec::new(),
        identities: Vec::new(),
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
        api: 0,
        steps: Vec::new(),
        identities: Vec::new(),
        session_profile: None,
        dry_run: true,
    }
    .into_spec();
    let preview = engine.preview_playbook(&me(), &spec).unwrap();
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.config["steps"].as_array().unwrap().len(), 6);
    assert_eq!(engine.list_jobs(100).unwrap().len(), jobs_before);
}

/// A minimal OpenAPI model whose server is a local lab origin.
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

/// The api-assessment template is the recon-free API chain and its API steps
/// refuse to run without a model.
#[tokio::test]
async fn the_api_assessment_template_and_api_step_validation() {
    use oxytalon_core::playbook::{PlaybookReq, template_info};

    let info = template_info("api-assessment").expect("api-assessment is built in");
    assert_eq!(
        info.steps,
        vec![
            "api coverage",
            "api undocumented",
            "api authz matrix",
            "active scan",
            "report",
        ]
    );
    assert!(info.modules.contains(&"api"));

    // An API step with no api is rejected (no engine needed beyond prepare).
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let spec = PlaybookReq {
        name: "x".into(),
        seeds: Vec::new(),
        api: 0,
        steps: vec![PlaybookStep::ApiRematch { limit: 0 }],
        identities: Vec::new(),
        session_profile: None,
        dry_run: false,
    }
    .into_spec();
    let err = engine.preview_playbook(&me(), &spec).unwrap_err();
    assert!(err.message.contains("API model"), "{}", err.message);
}

/// An API-assessment playbook over an imported model: refresh coverage, probe
/// for undocumented endpoints, actively scan the operations, then report —
/// each step runs to completion and the scan targets the API (no seeds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_api_playbook_rematches_probes_scans_and_reports() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Import the model; its seed flows are the scan's targets.
    let report = engine.import_api(&me(), api_spec(port)).await.unwrap();
    let api = report.api.expect("a stored model").id;

    let spec = PlaybookSpec {
        name: "api-assessment".into(),
        seeds: Vec::new(),
        api: Some(api),
        identities: Vec::new(),
        steps: vec![
            PlaybookStep::ApiRematch { limit: 0 },
            PlaybookStep::ApiUndocumented {
                max_requests: 30,
                rate: 1000.0,
                include_unsafe: false,
            },
            PlaybookStep::ActiveScan {
                max_requests: 300,
                rate: 1000.0,
                found_inputs: true,
                intrusive: false,
            },
            PlaybookStep::Report {
                format: Some("md".into()),
            },
        ],
        session: None,
        resolved: None,
    };

    let job = engine.start_playbook(&me(), spec).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);

    let summary = done.summary.expect("summary");
    let steps = summary["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[0]["step"], "api coverage");
    assert_eq!(steps[1]["step"], "api undocumented");
    assert_eq!(steps[2]["step"], "active scan");
    assert_eq!(steps[3]["step"], "report");
    for s in steps {
        let state = s["state"].as_str().unwrap_or("");
        assert!(
            matches!(state, "done" | "cancelled"),
            "step {} ended {state}: {s}",
            s["step"]
        );
    }
    // Rematch is inline (no child job) and reports a count.
    assert!(steps[0]["child_job"].is_null(), "rematch has no child job");
    assert!(
        steps[0]["note"].as_str().unwrap_or("").contains("flow"),
        "rematch note: {}",
        steps[0]["note"]
    );
    // Undocumented and the active scan each ran as a child job.
    assert!(
        steps[1]["child_job"].as_i64().is_some(),
        "undocumented child"
    );
    assert!(steps[2]["child_job"].as_i64().is_some(), "active child");
    assert!(
        steps[3]["note"].as_str().unwrap_or("").contains("finding"),
        "report note: {}",
        steps[3]["note"]
    );
}

/// The multi-role-access template crawls as each role, infers a model from the
/// captured traffic, then runs the authz matrix. It needs the roles named, and
/// an `infer_api` step satisfies the later authz step's API requirement with no
/// stored model up front.
#[tokio::test]
async fn the_multi_role_access_template_expands_and_needs_identities() {
    use oxytalon_core::playbook::{PlaybookReq, PlaybookStep, template_info};

    // The catalogue lists it, in order, over the browser-crawl and API modules.
    let info = template_info("multi-role-access").expect("multi-role-access is built in");
    assert_eq!(
        info.steps,
        vec![
            "crawl as each role",
            "infer API model",
            "api authz matrix",
            "report",
        ]
    );
    assert!(info.modules.contains(&"crawl.browser"));
    assert!(info.modules.contains(&"api"));

    // A request naming the template with identities expands to the four steps
    // and carries the roles.
    let spec = PlaybookReq {
        name: "multi-role-access".into(),
        seeds: vec!["http://example.test/".into()],
        api: 0,
        steps: Vec::new(),
        identities: vec!["alice".into(), "bob".into()],
        session_profile: None,
        dry_run: false,
    }
    .into_spec();
    assert_eq!(spec.steps.len(), 4);
    assert!(matches!(spec.steps[0], PlaybookStep::CrawlRoles { .. }));
    assert!(matches!(spec.steps[1], PlaybookStep::InferApi { .. }));
    assert!(matches!(spec.steps[2], PlaybookStep::ApiAuthz { .. }));
    assert_eq!(
        spec.identities,
        vec!["alice".to_string(), "bob".to_string()]
    );

    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Without identities the crawl-as-each-role step is refused, nothing runs.
    let no_roles = PlaybookReq {
        name: "multi-role-access".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        api: 0,
        steps: Vec::new(),
        identities: Vec::new(),
        session_profile: None,
        dry_run: true,
    }
    .into_spec();
    let err = engine.preview_playbook(&me(), &no_roles).unwrap_err();
    assert!(err.message.contains("identity"), "{}", err.message);

    // With two roles it previews: four steps, no model needed up front (the
    // infer step satisfies the authz step), and the crawl cost is per role.
    let jobs_before = engine.list_jobs(100).unwrap().len();
    let spec = PlaybookReq {
        name: "multi-role-access".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        api: 0,
        steps: Vec::new(),
        identities: vec!["alice".into(), "bob".into()],
        session_profile: None,
        dry_run: true,
    }
    .into_spec();
    let preview = engine.preview_playbook(&me(), &spec).unwrap();
    assert_eq!(preview.state, "preview");
    let steps = preview.config["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    // The crawl-as-each-role step's estimate is the per-role cap times 2 roles.
    let crawl = steps[0]["estimated_requests"].as_u64().unwrap();
    assert_eq!(crawl, 2 * 2_000);
    // The whole plan is at least both crawls (plus the authz matrix cap).
    assert!(
        preview.config["estimated_requests"].as_u64().unwrap() >= crawl,
        "plan estimate: {}",
        preview.config["estimated_requests"]
    );
    assert_eq!(engine.list_jobs(100).unwrap().len(), jobs_before);
}

/// Item 5: the infrastructure-sweep template expands to the smuggler,
/// cache-key and host-header chain, and previews without starting anything.
#[tokio::test]
async fn the_infrastructure_sweep_template_expands_and_is_intrusive() {
    use oxytalon_core::playbook::{PlaybookReq, PlaybookStep, template_info};

    // The catalogue lists it, in order, over the smuggler and active-scanner
    // modules (cache-key analysis rides the Param Miner step).
    let info = template_info("infrastructure-sweep").expect("infrastructure-sweep is built in");
    assert_eq!(
        info.steps,
        vec![
            "request smuggling",
            "param mine",
            "host-header checks",
            "report",
        ]
    );
    assert!(info.modules.contains(&"smuggler"));
    assert!(info.modules.contains(&"scanner.active"));

    // Naming the template with empty steps expands to the four steps, and the
    // Param Miner step turns cache-key analysis on.
    let spec = PlaybookReq {
        name: "infrastructure-sweep".into(),
        seeds: vec!["http://example.test/".into()],
        api: 0,
        steps: Vec::new(),
        identities: Vec::new(),
        session_profile: None,
        dry_run: false,
    }
    .into_spec();
    assert_eq!(spec.steps.len(), 4);
    assert!(matches!(spec.steps[0], PlaybookStep::Smuggle { .. }));
    assert!(matches!(
        spec.steps[1],
        PlaybookStep::Mine { cache: true, .. }
    ));
    assert!(matches!(spec.steps[2], PlaybookStep::HostHeader { .. }));
    assert!(matches!(spec.steps[3], PlaybookStep::Report { .. }));

    // The engine previews it: four steps, nothing started.
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let jobs_before = engine.list_jobs(100).unwrap().len();
    let spec = PlaybookReq {
        name: "infrastructure-sweep".into(),
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        api: 0,
        steps: Vec::new(),
        identities: Vec::new(),
        session_profile: None,
        dry_run: true,
    }
    .into_spec();
    let preview = engine.preview_playbook(&me(), &spec).unwrap();
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.config["steps"].as_array().unwrap().len(), 4);
    assert!(preview.config["estimated_requests"].as_u64().unwrap() > 0);
    assert_eq!(engine.list_jobs(100).unwrap().len(), jobs_before);
}

/// Item 5 end to end: the smuggler, cache-key and host-header steps each run
/// as a child job over the seed subtree and the sweep chains to a report.
/// The benign origin is not vulnerable, so nothing is flagged; the test
/// proves the new steps start, scope-check and complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_infrastructure_sweep_runs_smuggler_cache_and_host_header() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // A captured flow so the seed subtree has an endpoint to probe.
    seed_flow(&engine, port);

    let job = engine.start_playbook(&me(), infra_sweep(port)).unwrap();
    assert_eq!(job.kind, "playbook");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);

    let summary = done.summary.expect("a playbook writes a summary");
    let steps = summary["steps"].as_array().expect("steps array");
    assert_eq!(steps.len(), 4, "four steps: {summary}");
    assert_eq!(steps[0]["step"], "request smuggling");
    assert_eq!(steps[1]["step"], "param mine");
    assert_eq!(steps[2]["step"], "host-header checks");
    assert_eq!(steps[3]["step"], "report");
    for s in steps {
        let state = s["state"].as_str().unwrap_or("");
        assert!(
            matches!(state, "done" | "cancelled"),
            "step {} ended {state}: {s}",
            s["step"]
        );
    }
    // Smuggler and the host-header scan each ran as a child job.
    assert!(
        steps[0]["child_job"].as_i64().is_some(),
        "smuggle child job"
    );
    assert!(
        steps[2]["child_job"].as_i64().is_some(),
        "host-header child job"
    );
}
