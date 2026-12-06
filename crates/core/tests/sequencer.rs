//! The sequencer end to end: an engine and a local origin whose login page
//! sets a session cookie, either from a counter (weak) or from a good
//! random generator (strong). A capture re-sends the request without its
//! Cookie header, collects each new session id in order, analyses them and
//! raises a finding when they are weak. Also: preview, a token that is not
//! there, and scope.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::jobs::JobSource;
use oxytalon_core::sequencer::{CaptureSpec, Extract, Location, Rating};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Requests the origin saw that carried a Cookie header, and all requests.
#[derive(Default)]
struct Seen {
    with_cookie: AtomicU64,
    total: AtomicU64,
}

/// SplitMix64: a stand-in for a good generator.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

async fn origin() -> (u16, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let counter = Arc::new(AtomicU64::new(41_000));
    let rng = Arc::new(Mutex::new(Rng(7)));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (seen, counter, rng) = (s.clone(), counter.clone(), rng.clone());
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
                let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                seen.total.fetch_add(1, Ordering::SeqCst);
                if text.contains("\r\ncookie:") {
                    seen.with_cookie.fetch_add(1, Ordering::SeqCst);
                }
                let path = text.split(' ').nth(1).unwrap_or("/").to_string();
                let cookie = match path.as_str() {
                    // A counter, stepped by 3.
                    "/weak" => format!(
                        "Set-Cookie: SID=s{:010}; Path=/\r\n",
                        counter.fetch_add(3, Ordering::SeqCst)
                    ),
                    "/strong" => {
                        let mut r = rng.lock().unwrap();
                        format!(
                            "Set-Cookie: theme=dark\r\nSet-Cookie: SID={:016x}{:016x}; HttpOnly\r\n",
                            r.next(),
                            r.next()
                        )
                    }
                    _ => String::new(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n{cookie}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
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

fn me() -> Origin {
    Origin::User("tester".into())
}

fn spec(port: u16, path: &str, samples: u32) -> CaptureSpec {
    CaptureSpec {
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: SID=mine\r\n\r\n"
            )
            .into_bytes(),
            sni: None,
            http_version: None,
        },
        extract: Extract {
            location: Location::Cookie,
            name: "SID".into(),
            regex: None,
        },
        samples,
        rate: 1000.0,
        ..CaptureSpec::default()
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
            "capture {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn sequencer_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some("sequencer".into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test]
async fn a_counter_is_caught_and_raises_a_finding() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let job = engine
        .start_capture(&me(), spec(port, "/weak", 100))
        .unwrap();
    assert_eq!(job.kind, "sequencer");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, 100);
    let summary = done.summary.unwrap();
    assert_eq!(summary["captured"], 100);
    assert_eq!(summary["rating"], "predictable", "{summary}");
    assert_eq!(summary["finding"], true);

    // The Cookie header was taken out of every request.
    assert_eq!(seen.total.load(Ordering::SeqCst), 100);
    assert_eq!(seen.with_cookie.load(Ordering::SeqCst), 0);

    // The tokens, in the order they were issued.
    let tokens = engine.sequencer_tokens(job.id).unwrap();
    assert_eq!(tokens.len(), 100);
    assert_eq!(tokens[0], "s0000041000");
    assert_eq!(tokens[99], "s0000041297");

    let a = engine.sequencer_analyze(Vec::new(), Some(job.id)).unwrap();
    assert_eq!(a.rating, Rating::Predictable);
    assert_eq!(
        a.sequence
            .as_ref()
            .and_then(|s| s.constant_delta.as_deref()),
        Some("3")
    );

    // Only the first sample was kept as a flow; the finding points at it.
    let flows = engine
        .query_flows("path=/weak", 0, None, false)
        .unwrap()
        .flows;
    assert_eq!(flows.len(), 1);
    let f = sequencer_findings(&engine);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].check_id, "sequencer/weak-token");
    assert_eq!(f[0].path, "/weak");
    assert_eq!(f[0].taxonomy.cwe, Some(330));
    assert_eq!(f[0].severity, oxytalon_model::Severity::High);
    assert_eq!(f[0].evidence.flow_id, Some(flows[0].id));
}

#[tokio::test]
async fn random_tokens_pass_with_concurrency() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let mut s = spec(port, "/strong", 300);
    s.concurrency = 4;
    s.strip_cookies = false;
    let done = wait_done(&engine, engine.start_capture(&me(), s).unwrap().id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let summary = done.summary.unwrap();
    assert_eq!(summary["captured"], 300);
    let bits = summary["effective_bits"].as_u64().unwrap();
    assert!(bits >= 112, "{summary}");
    assert!(summary.get("finding").is_none(), "{summary}");
    assert!(sequencer_findings(&engine).is_empty());
    // Kept the Cookie header this time.
    assert_eq!(seen.with_cookie.load(Ordering::SeqCst), 300);

    let tokens = engine.sequencer_tokens(done.id).unwrap();
    assert_eq!(tokens.len(), 300);
    assert!(tokens.iter().all(|t| t.len() == 32));
}

#[tokio::test]
async fn preview_missing_token_and_scope() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Preview: nothing sent, nothing stored.
    let p = engine
        .preview_capture(&me(), &spec(port, "/weak", 50))
        .unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    let msg = p.message.unwrap();
    assert!(msg.contains("50 time(s)"), "{msg}");
    assert!(msg.contains("without its Cookie header"), "{msg}");
    assert!(!String::from_utf8_lossy(&p.request).contains("Cookie:"));

    // Bad specs are refused before anything is sent.
    assert!(engine.start_capture(&me(), spec(port, "/weak", 5)).is_err());
    let mut s = spec(port, "/weak", 50);
    s.extract.name = String::new();
    assert!(engine.start_capture(&me(), s).is_err());
    assert_eq!(seen.total.load(Ordering::SeqCst), 0);

    // No such cookie: gives up after a few responses, keeps them to look at.
    let done = wait_done(
        &engine,
        engine
            .start_capture(&me(), spec(port, "/nothing", 200))
            .unwrap()
            .id,
    )
    .await;
    assert_eq!(done.state, "failed");
    assert!(done.message.unwrap().contains("no token"));
    assert!(seen.total.load(Ordering::SeqCst) <= 12);
    assert!(
        !engine
            .query_flows("path=/nothing", 0, None, false)
            .unwrap()
            .flows
            .is_empty()
    );

    // Out of scope: refused, nothing sent.
    let before = seen.total.load(Ordering::SeqCst);
    let mut s = spec(port, "/weak", 50);
    s.source = JobSource::Raw {
        url: "http://127.0.0.2:1".into(),
        request: b"GET /weak HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
        sni: None,
        http_version: None,
    };
    match engine.start_capture(&me(), s) {
        Err(_) => {}
        Ok(j) => {
            let done = wait_done(&engine, j.id).await;
            assert_eq!(done.state, "failed");
            assert!(done.refused >= 1);
        }
    }
    assert_eq!(seen.total.load(Ordering::SeqCst), before);

    // Analysis of a job that is not a capture, and of too few tokens.
    assert!(engine.sequencer_analyze(vec!["a".into(); 3], None).is_err());
}

#[tokio::test]
async fn an_agent_capture_waits_for_approval() {
    use oxytalon_core::agent::{Action, Performed};
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("seq".into());
    let held = match engine
        .perform(
            &agent,
            Action::SequencerCapture(Box::new(spec(port, "/weak", 30))),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "sequencer.start");
    assert_eq!(held.cost, 30);
    assert!(held.summary.contains("30 time(s)"), "{}", held.summary);
    // The person sees the request as it will be sent: no Cookie header.
    let shown = String::from_utf8_lossy(held.request.as_deref().unwrap()).into_owned();
    assert!(
        shown.starts_with("GET /weak ") && !shown.contains("Cookie"),
        "{shown}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        seen.total.load(Ordering::SeqCst),
        0,
        "nothing before approval"
    );

    let outcome = engine
        .approve(&me(), held.id)
        .await
        .unwrap()
        .outcome
        .unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&engine, id).await;
    assert_eq!((done.actor.as_str(), done.sent), ("agent:seq", 30));
    assert_eq!(engine.sequencer_tokens(id).unwrap().len(), 30);
}
