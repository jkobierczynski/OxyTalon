//! Turbo Intruder-style scripted attacks end to end: an engine, a local
//! origin that echoes the target, a script that queues requests and judges
//! each response, and the agent approval + budget path.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::jobs::{JobResultQuery, JobSource};
use oxytalon_core::script::ScriptSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An HTTP/1.1 origin that echoes the request target in its body. A target
/// containing `leak` adds `secret=abc123`.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let mut body = format!("you asked for {target}\n");
                if target.contains("leak") {
                    body.push_str("secret=abc123\n");
                }
                let resp = format!(
                    "HTTP/1.1 200 X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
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
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn raw(port: u16, request: &str) -> JobSource {
    JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: request.as_bytes().to_vec(),
        sni: None,
        http_version: None,
    }
}

fn spec(port: u16, code: &str) -> ScriptSpec {
    ScriptSpec {
        code: code.into(),
        source: raw(
            port,
            "GET /?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ),
        pool: None,
        session: None,
        timeout_ms: 5_000,
        max_duration_ms: None,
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
            start.elapsed() < Duration::from_secs(20),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A script queues three requests and flags the one whose body leaks a secret.
const SCRIPT: &str = r#"
engine({ concurrency: 2, maxRequests: 10 });
for (const p of ["alice", "bob", "leak"]) {
    queue(p);
}
function handleResponse(req, resp) {
    log("status " + resp.status + " len " + resp.length);
    if (resp.body.indexOf("secret=") !== -1) {
        return { interesting: true, mark: "secret" };
    }
    return false;
}
"#;

#[tokio::test]
async fn a_script_queues_requests_and_judges_each_response() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let job = engine.start_script(&me(), spec(port, SCRIPT)).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, 3);

    // Every send is a flow of the user who ran it.
    let flows = engine
        .query_flows("origin:user:tester", 0, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 3);

    // One result per request; the one whose body leaked is flagged by the
    // script's handleResponse.
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert_eq!(page.results.len(), 3);
    let flagged: Vec<_> = page
        .results
        .iter()
        .filter(|r| r.extra.as_ref().and_then(|e| e["mark"].as_str()) == Some("secret"))
        .collect();
    assert_eq!(flagged.len(), 1, "exactly one response flagged");
    assert_eq!(flagged[0].payloads, vec![Some("leak".to_string())]);
    assert!(flagged[0].anomalies.iter().any(|a| a == "interesting"));

    // The script's log lines reach the job summary.
    let log = done.summary.as_ref().unwrap()["log"].as_array().unwrap();
    assert_eq!(log.len(), 3, "one log line per response");
    assert!(
        log.iter()
            .all(|l| l.as_str().unwrap().contains("status 200")),
        "{log:?}"
    );
}

#[tokio::test]
async fn a_script_that_queues_nothing_is_refused() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let e = engine
        .start_script(&me(), spec(port, "engine({ concurrency: 1 });"))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(e.message.contains("queued no requests"), "{}", e.message);
}

/// A last-byte-sync race: three requests queued under one gate are sent
/// together (HTTP/1.x), every response judged, the one that leaks flagged.
const RACE_SCRIPT: &str = r#"
engine({ gate: 'last_byte', maxRequests: 10 });
for (const p of ["alice", "bob", "leak"]) {
    queue(p);
}
function handleResponse(req, resp) {
    log("status " + resp.status + " gate " + req.gate);
    return resp.body.indexOf("secret=") !== -1 ? "secret" : false;
}
"#;

#[tokio::test]
async fn a_race_script_sends_its_gate_together() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let job = engine.start_script(&me(), spec(port, RACE_SCRIPT)).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, 3);

    // The summary names the gate the race used (last-byte sync on HTTP/1.x).
    let summary = done.summary.as_ref().unwrap();
    assert_eq!(summary["mode"].as_str(), Some("last_byte"));

    // Three flows, three result rows, the leak flagged by handleResponse.
    let flows = engine
        .query_flows("origin:user:tester", 0, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 3);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert_eq!(page.results.len(), 3);
    let flagged: Vec<_> = page
        .results
        .iter()
        .filter(|r| r.extra.as_ref().and_then(|e| e["mark"].as_str()) == Some("secret"))
        .collect();
    assert_eq!(flagged.len(), 1, "exactly one response flagged");
    assert_eq!(flagged[0].payloads, vec![Some("leak".to_string())]);
}

#[tokio::test]
async fn an_agent_script_waits_for_approval_and_counts_its_cap() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("scripty".into());

    // "ask" with budget enough for the script's request cap.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(1000))
        .unwrap();

    let held = match engine
        .perform(
            &agent,
            Action::ScriptAttackStart(Box::new(spec(port, SCRIPT))),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "script.start");
    // The cost is the script's maxRequests (the worst case), not the three
    // it happens to queue.
    assert_eq!(held.cost, 10);
    assert!(held.summary.contains("scripted attack"), "{}", held.summary);

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        engine.list_jobs(0).unwrap().is_empty(),
        "nothing started before approval"
    );

    let decided = engine.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&engine, id).await;
    assert_eq!((done.actor.as_str(), done.sent), ("agent:scripty", 3));
    let flows = engine
        .query_flows("origin:agent:scripty", 0, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 3);
}
