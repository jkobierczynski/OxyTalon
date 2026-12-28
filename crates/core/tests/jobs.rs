//! Fuzz jobs and races end to end: an engine, a local origin that records
//! exactly what it received (and when), and every safety rule tried.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::jobs::{
    Attack, AutoKind, FuzzSpec, Grep, GrepKind, JobLimits, JobOp, JobResultQuery, JobSource,
    Markers, PayloadSet, PointSpec, Processor, RaceSpec, RecursiveGrep, Source, StopOn,
    VariantKind,
};
use oxytalon_core::pools::ResourcePool;
use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, HttpVersion, Origin, Role, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<(Vec<u8>, Instant)>>>;

/// An HTTP/1.1 origin. Each connection: read one request (head and
/// `Content-Length` body), record it with the time its last byte arrived,
/// answer and close. `?s=NNN` picks the status, `slow` in the target delays
/// the answer by 2 s, `leak` adds `secret=abc123` to the body.
async fn origin() -> (u16, Seen) {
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
                let (head_end, len) = loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                seen.lock().unwrap().push((buf.clone(), Instant::now()));
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let status = target
                    .split_once("s=")
                    .and_then(|(_, s)| s.get(..3))
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(200);
                if target.contains("slow") {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                let mut body = format!("you asked for {target}\n");
                if target.contains("leak") {
                    body.push_str("secret=abc123\n");
                }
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

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let resolver =
        Resolver::Static([("evil.test".to_string(), vec!["127.0.0.1".parse().unwrap()])].into());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[{{"host":"evil.test"}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn set(items: &[&str]) -> PayloadSet {
    PayloadSet::list(items.iter().map(|s| s.as_bytes().to_vec()))
}

fn raw(port: u16, request: &str) -> JobSource {
    JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: request.as_bytes().to_vec(),
        sni: None,
        http_version: None,
    }
}

fn fast() -> JobLimits {
    JobLimits {
        rate_per_s: 1000.0,
        ..JobLimits::default()
    }
}

fn spec(source: JobSource, attack: Attack, sets: Vec<PayloadSet>) -> FuzzSpec {
    FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source,
        points: PointSpec::Markers(Markers::default()),
        attack,
        sets,
        copies: Vec::new(),
        limits: fast(),
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: None,
        payload_workflow: None,
        ws: None,
        recursive: None,
        pool: None,
    }
}

/// A job that goes on for minutes, at one request a second.
pub(crate) fn long_fuzz(port: u16) -> FuzzSpec {
    let words = (0..1000).map(|i| i.to_string().into_bytes());
    let mut s = spec(
        raw(port, "GET /?n=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![PayloadSet::list(words)],
    );
    s.limits.rate_per_s = 1.0;
    s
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

async fn wait_state(engine: &Engine, id: i64, state: &str) {
    let start = Instant::now();
    while engine.get_job(id).unwrap().state != state {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "job {id} never {state}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn requests(seen: &Seen) -> BTreeSet<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|(b, _)| String::from_utf8(b.clone()).unwrap())
        .collect()
}

fn req(a: &str, b: &str) -> String {
    format!("GET /?a={a}&b={b} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
}

#[tokio::test]
async fn each_attack_sends_exactly_its_requests() {
    let template = "GET /?a=§x§&b=§y§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let cases: Vec<(Attack, Vec<PayloadSet>, Vec<String>)> = vec![
        (
            Attack::Sniper,
            vec![set(&["1", "2"])],
            vec![req("1", "y"), req("2", "y"), req("x", "1"), req("x", "2")],
        ),
        (
            Attack::BatteringRam,
            vec![set(&["1", "2"])],
            vec![req("1", "1"), req("2", "2")],
        ),
        (
            Attack::Pitchfork,
            vec![set(&["1", "2", "3"]), set(&["p", "q"])],
            vec![req("1", "p"), req("2", "q")],
        ),
        (
            Attack::ClusterBomb,
            vec![set(&["1", "2"]), set(&["p", "q"])],
            vec![req("1", "p"), req("1", "q"), req("2", "p"), req("2", "q")],
        ),
    ];
    for (attack, sets, expected) in cases {
        let (port, seen) = origin().await;
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path(), port);
        let mut events = engine.subscribe();
        let job = engine
            .start_fuzz(&me(), spec(raw(port, template), attack, sets))
            .unwrap();
        assert_eq!(job.total, expected.len() as u64);
        let done = wait_done(&engine, job.id).await;
        assert_eq!(done.state, "done", "{attack:?}: {:?}", done.message);
        assert_eq!(done.sent, expected.len() as u64);
        assert_eq!((done.refused, done.errors), (0, 0));
        // Byte for byte, nothing more, nothing less.
        let got = requests(&seen);
        assert_eq!(seen.lock().unwrap().len(), expected.len(), "{attack:?}");
        assert_eq!(got, expected.into_iter().collect(), "{attack:?}");
        // The stored job keeps the request with its points marked.
        assert_eq!(engine.get_job(job.id).unwrap().request, template.as_bytes());

        let page = engine
            .job_results(job.id, JobResultQuery::default())
            .unwrap();
        assert_eq!(page.results.len() as u64, done.sent);
        for r in &page.results {
            let f = engine.get_flow(r.flow_id.unwrap(), 0, 0).unwrap();
            assert_eq!(f.flow.origin, me());
            assert_eq!(r.status, Some(200));
            assert_eq!(r.length, Some(f.response.unwrap().body.total_len));
            assert_eq!(r.words, Some(4));
        }
        // The job's life on the event bus: created, running, done.
        let mut states = Vec::new();
        // The end is published just after it is stored, so wait for it.
        while states.last().map(String::as_str) != Some("done") {
            let e = tokio::time::timeout(Duration::from_secs(10), events.recv())
                .await
                .expect("the job's end was published")
                .unwrap();
            if let EventKind::JobUpdated { id, state, .. } = e.kind
                && id == job.id
                && states.last() != Some(&state)
            {
                states.push(state);
            }
        }
        assert_eq!(states.first().map(String::as_str), Some("queued"));
        assert_eq!(states.last().map(String::as_str), Some("done"));
        let audit = engine.audit(1000).unwrap();
        assert!(
            audit
                .iter()
                .any(|a| a.action == "fuzz.start" && a.args["job_id"] == job.id)
        );
        assert!(audit.iter().any(|a| a.action == "job.finish"
            && a.result == "done"
            && a.args["sent"] == done.sent));
        engine.verify_audit().unwrap();
    }
}

#[tokio::test]
async fn grep_payloads_flags_reflected_responses() {
    // The origin echoes the request target in the body, so a query payload
    // is reflected; a payload sent only in a header is not.
    let template = "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Probe: §y§\r\n\r\n";
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut spec = spec(
        raw(port, template),
        Attack::Pitchfork,
        vec![set(&["reflectme", "aa"])],
    );
    spec.flag_reflected = true;
    let job = engine.start_fuzz(&me(), spec).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    // "aa" is below the 3-byte floor and sits in a header: never reflected.
    // "reflectme" goes into the query, which the body echoes.
    let reflected: Vec<_> = page
        .results
        .iter()
        .filter(|r| r.anomalies.iter().any(|a| a == "reflected"))
        .map(|r| r.payloads[0].clone().unwrap())
        .collect();
    assert_eq!(reflected, ["reflectme"]);
}

#[tokio::test]
async fn generated_payloads_and_per_set_processing() {
    // Cluster bomb: set 1 is usernames from a full name, upper-cased with
    // `jsmith` left out; set 2 is brute force with its own processing.
    let template = "GET /?a=§x§&b=§y§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let users = PayloadSet {
        sources: vec![Source::Variants {
            variant: VariantKind::Usernames,
            base: vec![b"J Smith".to_vec()],
            index: Default::default(),
        }],
        processors: vec![
            Processor::parse("skip:^jsmith$").unwrap(),
            Processor::parse("upper").unwrap(),
        ],
    };
    let n_users = users.len();
    let brute = PayloadSet {
        sources: vec![Source::BruteForce {
            charset: b"01".to_vec(),
            min_len: 2,
            max_len: 2,
        }],
        processors: vec![Processor::parse("prefix:p").unwrap()],
    };
    let job = engine
        .start_fuzz(
            &me(),
            spec(raw(port, template), Attack::ClusterBomb, vec![users, brute]),
        )
        .unwrap();
    assert_eq!(job.total, n_users * 4);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let got = requests(&seen);
    assert!(got.contains(&req("SMITH", "p01")), "{got:?}");
    assert!(got.contains(&req("J.SMITH", "p11")), "{got:?}");
    // `jsmith` was skipped: never sent, a result saying why for each pair.
    assert!(
        !got.iter()
            .any(|r| r.contains("JSMITH") || r.contains("jsmith"))
    );
    assert_eq!(got.len() as u64, (n_users - 1) * 4);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    let skipped: Vec<_> = page
        .results
        .iter()
        .filter(|r| r.error.as_deref().is_some_and(|e| e.contains("skipped")))
        .collect();
    assert_eq!(skipped.len(), 4);
    assert!(skipped.iter().all(|r| r.flow_id.is_none()
        && r.outcome.as_deref() == Some("not_sent")
        && r.payloads[0].as_deref() == Some("jsmith")));
    // The stored configuration names the sources without their items.
    let cfg = &engine.get_job(job.id).unwrap().config;
    assert_eq!(cfg["sets"][0]["sources"][0]["type"], "usernames");
    assert_eq!(cfg["sets"][1]["sources"][0]["type"], "brute_force");
    assert_eq!(cfg["sets"][1]["processors"][0], "prefix:p");
}

#[tokio::test]
async fn copy_other_payload_reuses_a_points_bytes() {
    // Pitchfork: point `a` draws from a set, point `b` copies point `a` and
    // upper-cases it. Every request carries the same value in both points,
    // the second processed.
    let template = "GET /?a=§x§&b=§y§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let copy = PayloadSet {
        sources: Vec::new(),
        processors: vec![Processor::parse("upper").unwrap()],
    };
    let base = spec(
        raw(port, template),
        Attack::Pitchfork,
        vec![set(&["ab", "cd"]), copy],
    );
    let job = engine
        .start_fuzz(
            &me(),
            FuzzSpec {
                copies: vec![None, Some(0)],
                recursive: None,
                pool: None,
                ..base
            },
        )
        .unwrap();
    assert_eq!(job.total, 2);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!((done.sent, done.refused, done.errors), (2, 0, 0));
    let got = requests(&seen);
    assert_eq!(
        got,
        [req("ab", "AB"), req("cd", "CD")].into_iter().collect()
    );
    // The result rows keep both payloads, the copy processed.
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert!(
        page.results
            .iter()
            .any(|r| r.payloads[0].as_deref() == Some("ab")
                && r.payloads[1].as_deref() == Some("AB"))
    );
    // The stored configuration records the copy.
    let cfg = &engine.get_job(job.id).unwrap().config;
    assert_eq!(cfg["copies"][0], serde_json::Value::Null);
    assert_eq!(cfg["copies"][1], 0);
}

#[tokio::test]
async fn redirects_are_followed_and_the_final_response_is_graded() {
    // `/go?...` answers 302 to `/landing?...` on the same host; `/landing`
    // answers 200. Both are in scope (same host and port).
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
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
                let resp = if target.starts_with("/go") {
                    let loc = target.replacen("/go", "/landing", 1);
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    let body = format!("landed at {target}\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let template = "GET /go?to=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    // Following on: the result is graded on the final 200, and the 302 it
    // left is recorded as an intermediate hop flow.
    let mut following = spec(raw(port, template), Attack::Sniper, vec![set(&["one"])]);
    following.follow_redirects = oxytalon_core::jobs::FollowRedirects::OnSite;
    let job = engine.start_fuzz(&me(), following).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert_eq!(page.results.len(), 1);
    let r = &page.results[0];
    assert_eq!(r.status, Some(200), "graded on the final response");
    let hops = r.extra.as_ref().expect("redirect extra")["redirect_hops"]
        .as_array()
        .expect("redirect_hops array");
    assert_eq!(hops.len(), 1, "the 302 is one intermediate hop");

    // Following off (the default): the 302 itself is the result.
    let plain = spec(raw(port, template), Attack::Sniper, vec![set(&["one"])]);
    let job = engine.start_fuzz(&me(), plain).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert_eq!(page.results[0].status, Some(302));
    assert!(page.results[0].extra.is_none());
}

#[tokio::test]
async fn recursive_grep_chains_the_extract_into_the_next_request() {
    // `/page?cursor=N` answers a body with `next=N+1` until N reaches 3,
    // then a body with no `next=`: the chain ends there.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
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
                let cursor: u32 = target
                    .split_once("cursor=")
                    .and_then(|(_, s)| s.split(['&', ' ']).next())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let body = if cursor < 3 {
                    format!("cursor={cursor}\nnext={}\n", cursor + 1)
                } else {
                    format!("cursor={cursor}\nlast page\n")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let template = "GET /page?cursor=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    let mut s = spec(raw(port, template), Attack::Sniper, Vec::new());
    s.recursive = Some(RecursiveGrep {
        grep: Grep {
            kind: GrepKind::Regex,
            pattern: r"next=([0-9]+)".into(),
        },
        seed: b"0".to_vec(),
    });
    let job = engine.start_fuzz(&me(), s).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    // Seed 0, then 1, 2, 3 extracted in turn; request 3's page has no next,
    // so the chain ends with four requests, each chained from the one before.
    let mut results = page.results;
    results.sort_by_key(|r| r.seq);
    let payloads: Vec<&str> = results
        .iter()
        .map(|r| r.payloads[0].as_deref().unwrap_or(""))
        .collect();
    assert_eq!(payloads, ["0", "1", "2", "3"], "payloads chained in order");
    assert!(results.iter().all(|r| r.status == Some(200)));
    let note = done.summary.as_ref().unwrap()["recursive_note"]
        .as_str()
        .unwrap_or("");
    assert!(note.contains("no extract"), "chain ends dry: {note:?}");
}

#[tokio::test]
async fn recursive_grep_needs_one_point_and_no_sets() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), 9);
    let rg = RecursiveGrep {
        grep: Grep {
            kind: GrepKind::Literal,
            pattern: "x".into(),
        },
        seed: Vec::new(),
    };
    // Two insertion points: refused.
    let two = "GET /?a=§x§&b=§y§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let mut s = spec(raw(9, two), Attack::Sniper, Vec::new());
    s.recursive = Some(rg.clone());
    let e = engine.prepare_fuzz(&s).unwrap_err();
    assert!(e.message.contains("one insertion point"), "{}", e.message);
    // A payload set alongside recursive: refused.
    let one = "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let mut s = spec(raw(9, one), Attack::Sniper, vec![set(&["p"])]);
    s.recursive = Some(rg);
    let e = engine.prepare_fuzz(&s).unwrap_err();
    assert!(e.message.contains("no payload sets"), "{}", e.message);
}

#[tokio::test]
async fn baseline_anomalies_grep_and_auto_points() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(
        raw(port, "GET /x?s=200&n=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["500", "leak1"])],
    );
    s.points = PointSpec::Auto(vec![AutoKind::Query]);
    s.baseline = true;
    s.limits.concurrency = 1;
    s.grep = vec![Grep {
        kind: GrepKind::Regex,
        pattern: "secret=([a-z0-9]+)".into(),
    }];
    let job = engine.start_fuzz(&me(), s).unwrap();
    assert_eq!(job.total, 5);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.sent, 5);
    assert_eq!(seen.lock().unwrap().len(), 5);
    assert_eq!(
        done.summary.as_ref().unwrap()["baseline"]["status"],
        200,
        "{:?}",
        done.summary
    );
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    let by_payload = |p: &str| {
        page.results
            .iter()
            .find(|r| r.payloads.iter().any(|x| x.as_deref() == Some(p)))
            .unwrap()
    };
    assert_eq!(page.results[0].seq, 0);
    assert_eq!(page.results[0].payloads, [None, None]);
    // s=500 changes the status (same length); n=500 only the length.
    let r = page
        .results
        .iter()
        .find(|r| r.payloads[0].as_deref() == Some("500"))
        .unwrap();
    assert_eq!(r.status, Some(500));
    assert_eq!(r.anomalies, ["status"]);
    let r = page
        .results
        .iter()
        .find(|r| r.payloads[1].as_deref() == Some("500"))
        .unwrap();
    assert_eq!(r.anomalies, ["length"]);
    // `leak` in the target makes the origin leak; the regex extracts it.
    assert_eq!(by_payload("leak1").matches, [Some("abc123".to_string())]);
    // Results filter with the flow query language and on hints.
    let q = |f: &str| JobResultQuery {
        filter: Some(oxytalon_core::parse_query(f).unwrap()),
        ..Default::default()
    };
    assert_eq!(
        engine
            .job_results(job.id, q("status>=500"))
            .unwrap()
            .results
            .len(),
        1
    );
    assert_eq!(
        engine
            .job_results(job.id, q("resp.body~secret"))
            .unwrap()
            .results
            .len(),
        2
    );
    let matched = engine
        .job_results(
            job.id,
            JobResultQuery {
                matched_only: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(matched.results.len(), 2);
}

#[tokio::test]
async fn a_payload_in_the_host_header_is_refused_and_counted() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let s = spec(
        raw(port, "GET / HTTP/1.1\r\nHost: §127.0.0.1§\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["127.0.0.1", "evil.test", "evil.test"])],
    );
    let job = engine.start_fuzz(&me(), s).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done");
    assert_eq!((done.sent, done.refused, done.errors), (1, 2, 0));
    // Never sent: the origin saw only the in-scope request.
    assert_eq!(
        requests(&seen),
        BTreeSet::from(["GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string()])
    );
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    let refused: Vec<_> = page.results.iter().filter(|r| r.refused).collect();
    assert_eq!(refused.len(), 2);
    for r in refused {
        assert!(r.flow_id.is_none());
        assert!(
            r.error.as_deref().unwrap().contains("evil.test"),
            "{:?}",
            r.error
        );
    }
    // Only the sent request became a flow.
    assert_eq!(
        engine.query_flows("", 0, None, false).unwrap().flows.len(),
        1
    );
}

#[tokio::test]
async fn cancel_stops_promptly_and_nothing_follows() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(
        raw(port, "GET /slow?n=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![PayloadSet {
            sources: vec![oxytalon_core::jobs::Source::Numbers {
                from: 1,
                to: 1000,
                step: 1,
                width: 0,
                hex: false,
            }],
            processors: vec![],
        }],
    );
    s.limits.concurrency = 2;
    let job = engine.start_fuzz(&me(), s).unwrap();
    // Two requests are in flight at the slow origin.
    let start = Instant::now();
    while seen.lock().unwrap().len() < 2 {
        assert!(start.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let t = Instant::now();
    engine.control_job(&me(), job.id, JobOp::Cancel).unwrap();
    let done = wait_done(&engine, job.id).await;
    let took = t.elapsed();
    eprintln!("cancel took {took:?}");
    // The slow origin answers after 2 s: well under that means the cancel
    // did not wait for the requests in flight. (500 ms was too tight for a
    // busy Windows runner.)
    assert!(took < Duration::from_millis(1000), "{took:?}");
    assert_eq!(done.state, "cancelled");
    let n = seen.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        n,
        "nothing is sent after a cancel"
    );
    assert!(n <= 3, "{n}");
    // A finished job cannot be controlled.
    assert_eq!(
        engine
            .control_job(&me(), job.id, JobOp::Resume)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
}

#[tokio::test]
async fn caps_rate_stop_conditions_and_pause() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let numbers = |to| PayloadSet {
        sources: vec![oxytalon_core::jobs::Source::Numbers {
            from: 1,
            to,
            step: 1,
            width: 0,
            hex: false,
        }],
        processors: vec![],
    };
    // The hard cap holds.
    let mut s = spec(
        raw(port, "GET /?n=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![numbers(100_000)],
    );
    s.limits.max_requests = 7;
    let job = engine.start_fuzz(&me(), s.clone()).unwrap();
    assert_eq!(job.total, 7);
    assert_eq!(job.config["capped"], true);
    assert_eq!(wait_done(&engine, job.id).await.sent, 7);
    assert_eq!(seen.lock().unwrap().len(), 7);

    // The rate limit holds: 10 requests at 20/s span at least 0.45 s.
    seen.lock().unwrap().clear();
    s.limits.max_requests = 10;
    s.limits.rate_per_s = 20.0;
    let job = engine.start_fuzz(&me(), s.clone()).unwrap();
    wait_done(&engine, job.id).await;
    let times: Vec<Instant> = seen.lock().unwrap().iter().map(|(_, t)| *t).collect();
    let span = *times.iter().max().unwrap() - *times.iter().min().unwrap();
    eprintln!("10 requests at 20/s spanned {span:?}");
    assert!(span >= Duration::from_millis(400), "{span:?}");

    // Stop on a status code.
    seen.lock().unwrap().clear();
    let mut stop = spec(
        raw(port, "GET /?s=§200§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["200", "200", "429", "200", "200", "200"])],
    );
    stop.limits.concurrency = 1;
    stop.limits.stop = StopOn {
        statuses: vec![429],
        ..StopOn::default()
    };
    let job = engine.start_fuzz(&me(), stop).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done");
    assert!(
        done.message.as_deref().unwrap().contains("status 429"),
        "{:?}",
        done.message
    );
    assert_eq!(done.sent, 3);
    assert_eq!(seen.lock().unwrap().len(), 3);

    // Pause holds traffic; resume finishes the job.
    seen.lock().unwrap().clear();
    s.limits.max_requests = 12;
    s.limits.rate_per_s = 10.0;
    let job = engine.start_fuzz(&me(), s).unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    engine.control_job(&me(), job.id, JobOp::Pause).unwrap();
    wait_state(&engine, job.id, "paused").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let held = seen.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(seen.lock().unwrap().len(), held);
    assert!(held < 12);
    engine.control_job(&me(), job.id, JobOp::Resume).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!((done.state.as_str(), done.sent), ("done", 12));
    let audit = engine.audit(1000).unwrap();
    assert!(audit.iter().any(|a| a.action == "job.pause"));
    assert!(audit.iter().any(|a| a.action == "job.resume"));
}

#[tokio::test]
async fn an_approval_that_no_longer_fits_the_budget_stays_pending() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("fuzzy".into());
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(5))
        .unwrap();
    let s = spec(
        raw(port, "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["1", "2", "3"])],
    );
    let held = match engine
        .perform(&agent, Action::FuzzStart(Box::new(s)))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        other => panic!("{other:?}"),
    };
    assert_eq!(held.cost, 3);
    assert!(engine.approvals(true)[0].budget_warning.is_none());

    // The budget shrinks while it waits: the listing warns before anyone
    // approves, and approving is refused without using up the approval.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(2))
        .unwrap();
    let listed = engine.approval(held.id).unwrap();
    let warning = listed.budget_warning.expect("over budget is flagged");
    assert!(warning.contains("plans 3 requests"), "{warning}");
    let e = engine.approve(&me(), held.id).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    assert!(e.message.contains("stays pending"), "{}", e.message);
    assert_eq!(engine.approval(held.id).unwrap().state.as_str(), "pending");
    assert!(engine.list_jobs(0).unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");

    // Raised again, the same approval runs.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10))
        .unwrap();
    assert!(engine.approval(held.id).unwrap().budget_warning.is_none());
    let decided = engine.approve(&me(), held.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
}

#[tokio::test]
async fn an_agent_job_waits_for_approval_and_counts_its_budget() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("fuzzy".into());
    let s = spec(
        raw(port, "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["1", "2", "3"])],
    );
    let held = match engine
        .perform(&agent, Action::FuzzStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "fuzz.start");
    assert_eq!(held.cost, 3);
    assert!(held.summary.contains("3 request(s)"), "{}", held.summary);
    assert_eq!(
        held.request.as_deref(),
        Some("GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_bytes())
    );
    assert_eq!(held.args["points"][0]["default"], "x");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing is sent before approval"
    );
    assert!(engine.list_jobs(0).unwrap().is_empty());

    let decided = engine.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&engine, id).await;
    assert_eq!((done.actor.as_str(), done.sent), ("agent:fuzzy", 3));
    let flows = engine
        .query_flows("origin:agent:fuzzy", 0, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 3);
    assert_eq!(
        engine.agent_policy().usage,
        [("agent:fuzzy".to_string(), 3)]
    );

    // A job larger than what is left of the budget is refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(5))
        .unwrap();
    let e = engine
        .perform(&agent, Action::FuzzStart(Box::new(s.clone())))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    assert!(e.message.contains("plans 3 requests"), "{}", e.message);

    // In auto mode within budget it runs; the agent may cancel its own job
    // without asking, not someone else's; the kill switch cancels agent jobs.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1000))
        .unwrap();
    let mut slow = s.clone();
    slow.source = raw(port, "GET /slow?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    slow.limits.concurrency = 1;
    let job = match engine
        .perform(&agent, Action::FuzzStart(Box::new(slow.clone())))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => j,
        other => panic!("{other:?}"),
    };
    let other = engine.start_fuzz(&me(), slow).unwrap();
    let e = engine
        .perform(
            &agent,
            Action::JobControl {
                id: other.id,
                op: JobOp::Cancel,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), None)
        .unwrap();
    match engine
        .perform(
            &agent,
            Action::JobControl {
                id: job.id,
                op: JobOp::Pause,
            },
        )
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(_)) => {}
        other => panic!("pausing one's own job should not wait: {other:?}"),
    }
    engine.stop_agents(&me(), "enough").unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "cancelled");
    assert!(
        done.message.as_deref().unwrap().contains("enough"),
        "{:?}",
        done.message
    );
    engine.control_job(&me(), other.id, JobOp::Cancel).unwrap();
    wait_done(&engine, other.id).await;
    engine.verify_audit().unwrap();
}

#[tokio::test]
async fn a_stopping_daemon_interrupts_live_jobs() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let job = engine
        .start_fuzz(
            &me(),
            spec(
                raw(port, "GET /slow?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
                Attack::Sniper,
                vec![set(&["1", "2", "3", "4", "5"])],
            ),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    engine.shutting_down(&Origin::System);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "interrupted");
}

/// Race arrival spread at the origin: the time between the first and the
/// last request's final byte arriving.
fn spread(seen: &Seen) -> Duration {
    let times: Vec<Instant> = seen.lock().unwrap().iter().map(|(_, t)| *t).collect();
    *times.iter().max().unwrap() - *times.iter().min().unwrap()
}

#[tokio::test]
async fn http1_race_arrives_together() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let race = RaceSpec {
        transform: false,
        source: raw(
            port,
            "POST /redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\n\r\ncode=§A§1",
        ),
        count: 0,
        markers: Markers::default(),
        payloads: Some(set(&["A", "B", "C", "D", "E", "F", "G", "H", "I", "J"])),
        update_content_length: false,
        timeout_ms: 5000,
        session: None,
    };
    let job = engine.start_race(&me(), race).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!((done.state.as_str(), done.sent), ("done", 10));
    let got = requests(&seen);
    for v in ["A", "B", "J"] {
        assert!(got.contains(&format!(
            "POST /redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\n\r\ncode={v}1"
        )));
    }
    let s = spread(&seen);
    let summary = done.summary.unwrap();
    eprintln!(
        "HTTP/1.1 last-byte race, 10 requests: arrival spread at the origin {s:?}; release spread {} us",
        summary["release_spread_us"]
    );
    assert_eq!(summary["mode"], "last_byte");
    assert!(s < Duration::from_millis(50), "{s:?}");
    let page = engine
        .job_results(job.id, JobResultQuery::default())
        .unwrap();
    assert_eq!(page.results.len(), 10);
    assert!(
        page.results
            .iter()
            .all(|r| r.extra.as_ref().unwrap()["release_offset_us"].is_u64())
    );
    assert_eq!(page.results[3].payloads, [Some("D".to_string())]);
}

/// An HTTP/2 (prior knowledge) origin recording when each stream's request
/// body ended.
async fn h2_origin() -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(c).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let path = req.uri().path().to_string();
                        let mut body = req.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            got.extend_from_slice(&chunk);
                        }
                        let at = Instant::now();
                        seen.lock()
                            .unwrap()
                            .push(([path.as_bytes(), b" ", &got].concat(), at));
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(bytes::Bytes::from_static(b"ok"), true);
                        }
                    });
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn http2_race_is_a_single_packet() {
    let (addr, seen) = h2_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), addr.port());
    for (body, n) in [("", 10u32), ("x=1", 20)] {
        // The arrival spread is wall-clock time at the origin, so a loaded CI
        // runner (tests run in parallel) can delay the origin's tasks well past
        // the packet itself. The single-write and presend checks are exact on
        // every attempt; the timing bound must hold on one of three.
        let mut best = Duration::MAX;
        for _attempt in 0..3 {
            seen.lock().unwrap().clear();
            let request = if body.is_empty() {
                ":method: GET\r\n:path: /race\r\n\r\n".to_string()
            } else {
                format!(":method: POST\r\n:path: /race\r\ncontent-length: 3\r\n\r\n{body}")
            };
            let race = RaceSpec {
                transform: false,
                source: JobSource::Raw {
                    url: format!("http://127.0.0.1:{}", addr.port()),
                    request: request.into_bytes(),
                    sni: None,
                    http_version: Some(HttpVersion::Http2),
                },
                count: n,
                markers: Markers::default(),
                payloads: None,
                update_content_length: false,
                timeout_ms: 5000,
                session: None,
            };
            let job = engine.start_race(&me(), race).unwrap();
            let done = wait_done(&engine, job.id).await;
            assert_eq!(
                (done.state.as_str(), done.sent, done.errors),
                ("done", u64::from(n), 0),
                "{:?}",
                done.message
            );
            assert_eq!(seen.lock().unwrap().len(), n as usize);
            assert!(
                seen.lock()
                    .unwrap()
                    .iter()
                    .all(|(b, _)| b == format!("/race {body}").as_bytes())
            );
            let s = spread(&seen);
            let summary = done.summary.unwrap();
            eprintln!(
                "HTTP/2 single-packet race, {n} streams (body {body:?}): arrival spread at the origin {s:?}; final frames: {} write(s), {} bytes, header blocks sent first: {}",
                summary["final_writes"], summary["final_bytes"], summary["presend_complete"]
            );
            assert_eq!(summary["mode"], "single_packet");
            assert_eq!(summary["final_writes"], 1);
            assert_eq!(summary["presend_complete"], true);
            best = best.min(s);
            if best < Duration::from_millis(20) {
                break;
            }
        }
        assert!(best < Duration::from_millis(20), "best of 3: {best:?}");
    }
}

#[tokio::test]
async fn a_fuzz_jobs_responses_cluster_by_kind() {
    let dir = tempfile::tempdir().unwrap();
    let (port, _) = origin().await;
    let engine = engine(dir.path(), port);
    let mut s = spec(
        raw(port, "GET /item/§x§ HTTP/1.1\r\nHost: t\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["a", "b", "c", "d", "?s=500", "slow", "e", "f"])],
    );
    s.baseline = true;
    let job = engine.start_fuzz(&me(), s).unwrap();
    assert_eq!(wait_done(&engine, job.id).await.state, "done");

    let spec = oxytalon_core::compare::ClusterSpec {
        // The origin's pages are five words: a reflected payload is one.
        similarity: 0.75,
        ..Default::default()
    };
    let c = engine.cluster_job(job.id, spec).unwrap();
    assert_eq!((c.analyzed, c.skipped, c.truncated), (9, 0, false));
    assert_eq!(c.reference, Some(0), "the baseline");
    assert_eq!(c.clusters.len(), 2, "{c:#?}");
    let usual = &c.clusters[0];
    assert_eq!(usual.cluster.members, [0, 1, 2, 3, 4, 6, 7, 8]);
    assert!(usual.cluster.reference);
    assert_eq!(usual.examples.len(), 5);
    let odd = &c.clusters[1];
    assert_eq!(odd.cluster.members, [5]);
    assert_eq!(odd.cluster.status, Some(500));
    assert_eq!(odd.examples[0].payloads, [Some("?s=500".to_string())]);
    assert!(odd.examples[0].flow_id.is_some());
    let v = odd.cluster.vs_reference.as_ref().unwrap();
    assert!(v.summary.contains("200 → 500"), "{}", v.summary);
    // The slow payload is the same kind of page, but stands out in time.
    // (A loaded CI runner can make another request slow too.)
    assert!(
        c.slow
            .iter()
            .any(|e| e.payloads == [Some("slow".to_string())]),
        "{c:#?}"
    );

    // A strict similarity splits the reflected pages; races and fuzz jobs
    // only.
    let strict = engine
        .cluster_job(
            job.id,
            oxytalon_core::compare::ClusterSpec {
                similarity: 1.0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(strict.clusters.len(), 9);
    assert!(engine.cluster_job(9999, Default::default()).is_err());
}

/// The Logger: a fuzz job's requests carry the component, job and test
/// case that sent them, on the timeline, in the query language and in a
/// trace.
#[tokio::test]
async fn the_logger_shows_which_component_sent_each_request() {
    use oxytalon_core::logger::TimelineFilter;

    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let template = "GET /?a=§x§&s=500 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let job = engine
        .start_fuzz(
            &me(),
            spec(
                raw(port, template),
                Attack::Sniper,
                vec![set(&["one", "two"])],
            ),
        )
        .unwrap();
    wait_done(&engine, job.id).await;

    let page = engine
        .timeline(&TimelineFilter {
            kinds: vec!["request".into()],
            component: Some("fuzz".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.entries.len(), 2, "{page:#?}");
    let tests: BTreeSet<String> = page
        .entries
        .iter()
        .map(|e| e.test.clone().unwrap())
        .collect();
    assert_eq!(tests, ["#0 one", "#1 two"].map(String::from).into());
    for e in &page.entries {
        assert_eq!(e.job_id, Some(job.id));
        assert_eq!(e.actor.as_deref(), Some("user:tester"));
        assert_eq!(e.result, "5xx");
    }
    // The job is on the timeline too, filtered by its id.
    let by_job = engine
        .timeline(&TimelineFilter {
            job_id: Some(job.id),
            ..Default::default()
        })
        .unwrap();
    assert!(
        by_job
            .entries
            .iter()
            .any(|e| e.kind == "job" && e.id == job.id)
    );
    // The query language has the same fields.
    let q = engine
        .query_flows(
            &format!("component:fuzz AND job={} AND test~two", job.id),
            0,
            None,
            false,
        )
        .unwrap();
    assert_eq!(q.flows.len(), 1);
    // A trace names the job and its payload.
    let t = engine.trace_flow(q.flows[0].id).unwrap();
    let j = t.job.unwrap();
    assert_eq!((j.id, j.kind.as_str()), (job.id, "fuzz"));
    assert_eq!(j.payloads, [Some("two".to_string())]);
    assert_eq!(t.steps[0].stage, "request");
    assert!(t.steps.iter().any(|s| s.stage == "response"));
}

#[tokio::test]
async fn finished_jobs_are_removed_and_their_flows_stay() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let done = engine
        .start_fuzz(
            &me(),
            spec(
                raw(port, "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
                Attack::Sniper,
                vec![set(&["1", "2"])],
            ),
        )
        .unwrap();
    wait_done(&engine, done.id).await;
    let flows: Vec<i64> = engine
        .job_results(done.id, JobResultQuery::default())
        .unwrap()
        .results
        .iter()
        .filter_map(|r| r.flow_id)
        .collect();
    assert_eq!(flows.len(), 2);

    // A running job cannot be removed, by name or by "all".
    let mut slow = spec(
        raw(port, "GET /slow?n=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["1", "2", "3"])],
    );
    slow.limits.concurrency = 1;
    let live = engine.start_fuzz(&me(), slow).unwrap();
    assert_eq!(
        engine
            .delete_jobs(&me(), Some(&[live.id]))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );

    // An agent asks first, and may only remove its own jobs.
    let agent = Origin::Agent("tidy".into());
    match engine
        .perform(
            &agent,
            Action::JobsDelete {
                ids: Some(vec![done.id]),
            },
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => {
            assert_eq!(a.action, "job.delete");
            let outcome = engine.approve(&me(), a.id).await.unwrap().outcome.unwrap();
            assert!(!outcome.ok, "{outcome:?}");
            assert!(format!("{outcome:?}").contains("own jobs"), "{outcome:?}");
        }
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    }
    assert!(engine.get_job(done.id).is_ok());

    let r = engine.delete_jobs(&me(), None).unwrap();
    assert_eq!(r.deleted, vec![done.id]);
    assert_eq!(r.skipped_live, vec![live.id]);
    assert_eq!(
        engine.get_job(done.id).unwrap_err().code,
        ErrorCode::NotFound
    );
    for f in flows {
        assert!(engine.get_flow(f, 64, 0).is_ok(), "flow {f} stays");
    }
    engine.control_job(&me(), live.id, JobOp::Cancel).unwrap();
    wait_done(&engine, live.id).await;
    let r = engine.delete_jobs(&me(), Some(&[live.id])).unwrap();
    assert_eq!(r.deleted, vec![live.id]);
    assert!(engine.list_jobs(0).unwrap().is_empty());
    let audit = engine.audit(500).unwrap();
    // The refused agent attempt removed nothing and wrote no job.delete.
    assert_eq!(audit.iter().filter(|e| e.action == "job.delete").count(), 2);
}

fn pool(name: &str, concurrency: u32) -> ResourcePool {
    ResourcePool {
        name: name.into(),
        max_concurrency: concurrency,
        rate_per_s: 1000.0,
        description: String::new(),
        default: false,
    }
}

#[tokio::test]
async fn an_unknown_pool_is_refused_before_anything_is_sent() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(
        raw(port, "GET /?x=§p§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![set(&["1", "2"])],
    );
    s.pool = Some("ghost".into());
    // A preview and a start both refuse it, and the origin is never touched.
    let err = engine.preview_fuzz(&me(), &s).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(format!("{err}").contains("ghost"), "{err}");
    let err = engine.start_fuzz(&me(), s).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");
    assert!(engine.list_jobs(0).unwrap().is_empty(), "no job created");
}

#[tokio::test]
async fn a_pool_caps_concurrency_below_the_jobs_own_limits() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // Two slow (2 s) requests. The job's own limits allow four in flight.
    // Judged by when they reached the origin, not by how long the job took:
    // starting and finishing a job on a busy machine can take over a second.
    let template = "GET /slow?x=§p§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    let gap = || {
        let mut seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let gap = seen[1].1.duration_since(seen[0].1);
        seen.clear();
        gap
    };

    // Unpooled control: the second is sent before the first is answered.
    let job = engine
        .start_fuzz(
            &me(),
            spec(raw(port, template), Attack::Sniper, vec![set(&["1", "2"])]),
        )
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.sent, 2);
    let unpooled = gap();
    assert!(
        unpooled < Duration::from_secs(2),
        "unpooled requests arrived {unpooled:?} apart"
    );

    // A pool of one serialises them even though the job allows four: the
    // second waits for the first one's answer.
    engine
        .set_resource_pools(&me(), vec![pool("one", 1)])
        .unwrap();
    let mut s = spec(raw(port, template), Attack::Sniper, vec![set(&["1", "2"])]);
    s.pool = Some("one".into());
    let job = engine.start_fuzz(&me(), s).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.sent, 2);
    let pooled = gap();
    assert!(
        pooled >= Duration::from_secs(2),
        "pooled requests arrived {pooled:?} apart, expected the pool of one to serialise them"
    );
}

#[tokio::test]
async fn one_pool_is_shared_by_two_jobs_at_once() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    engine
        .set_resource_pools(&me(), vec![pool("shared", 1)])
        .unwrap();

    // No job running yet: the read shows the ceiling and no jobs.
    let pools = engine.resource_pools().unwrap();
    assert_eq!(pools.pools.len(), 1);
    assert_eq!(pools.pools[0].jobs, 0);
    assert_eq!(pools.pools[0].in_flight, 0);
    assert_eq!(pools.pools[0].concurrency, 1);

    // Two slow jobs on the one pool; a single slot is shared, so the two of
    // them together take about as long as four serial 2 s requests.
    let template = "GET /slow?x=§p§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let mut s1 = spec(raw(port, template), Attack::Sniper, vec![set(&["1", "2"])]);
    s1.pool = Some("shared".into());
    let mut s2 = spec(raw(port, template), Attack::Sniper, vec![set(&["3", "4"])]);
    s2.pool = Some("shared".into());
    let start = Instant::now();
    let j1 = engine.start_fuzz(&me(), s1).unwrap();
    let j2 = engine.start_fuzz(&me(), s2).unwrap();

    // While both run, the live read sees both jobs on the one pool.
    wait_state(&engine, j1.id, "running").await;
    let seen_jobs = (0..50).find_map(|_| {
        let p = engine.resource_pools().unwrap();
        (p.pools[0].jobs == 2).then_some(2)
    });
    // At least one moment both are attached (they may finish staggered).
    assert!(
        seen_jobs == Some(2) || engine.get_job(j2.id).unwrap().state == "running",
        "both jobs should share the pool"
    );

    wait_done(&engine, j1.id).await;
    wait_done(&engine, j2.id).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(7000),
        "four 2 s requests through one slot took {elapsed:?}"
    );

    // Both jobs gone: the pool reads idle again.
    let pools = engine.resource_pools().unwrap();
    assert_eq!(pools.pools[0].jobs, 0);
    assert_eq!(pools.pools[0].in_flight, 0);
}

#[tokio::test]
async fn setting_the_pool_table_is_person_only_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), 1);
    // A bad name is refused and nothing is stored.
    let err = engine
        .set_resource_pools(&me(), vec![pool("Bad Name", 1)])
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(engine.resource_pools().unwrap().pools.is_empty());
    // An agent may not change the table.
    let err = engine
        .set_resource_pools(&Origin::Agent("bot".into()), vec![pool("ok", 1)])
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    // A person sets it, and it reads back audited.
    engine
        .set_resource_pools(&me(), vec![pool("ok", 8)])
        .unwrap();
    let pools = engine.resource_pools().unwrap();
    assert_eq!(pools.pools.len(), 1);
    assert_eq!(pools.pools[0].pool.max_concurrency, 8);
    assert_eq!(
        engine
            .audit(50)
            .unwrap()
            .iter()
            .filter(|e| e.action == "resource.pools.set")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_library_source_sends_its_payloads() {
    let template = "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // What the built-in "xss" group holds, learned from the engine itself,
    // so the test does not break when the library grows.
    let group = engine.payload_group("xss", 0).unwrap();
    let payloads: Vec<String> = group["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_string())
        .collect();
    assert!(payloads.len() >= 4, "the xss group should hold several");
    let set = PayloadSet {
        sources: vec![Source::Library {
            group: "xss".into(),
            params: String::new(),
            items: Vec::new(),
        }],
        processors: Vec::new(),
    };
    let job = engine
        .start_fuzz(&me(), spec(raw(port, template), Attack::Sniper, vec![set]))
        .unwrap();
    // The group was resolved before the count was known.
    assert_eq!(job.total, payloads.len() as u64);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, payloads.len() as u64);
    assert_eq!((done.refused, done.errors), (0, 0));
    // Each payload went out exactly once, in the query.
    let got = requests(&seen);
    assert_eq!(got.len(), payloads.len());
    for p in &payloads {
        let want = format!("GET /?a={p} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(got.contains(&want), "missing payload {p:?}");
    }
}

#[tokio::test]
async fn an_agent_fuzz_with_a_library_source_is_resolved_before_approval() {
    let template = "GET /?a=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // Agents are held for approval under "ask", with budget enough for the
    // whole group.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(1000))
        .unwrap();
    let group = engine.payload_group("sqli", 0).unwrap();
    let count = group["payloads"].as_array().unwrap().len() as u64;
    assert!(count >= 4);
    let set = PayloadSet {
        sources: vec![Source::Library {
            group: "sqli".into(),
            params: String::new(),
            items: Vec::new(),
        }],
        processors: Vec::new(),
    };
    let s = spec(raw(port, template), Attack::Sniper, vec![set]);
    let agent = Origin::Agent("bot".into());
    // The agent's request is held: nothing sent yet, and the library is
    // already resolved, so the cost is the real payload count.
    let held = match engine
        .perform(&agent, Action::FuzzStart(Box::new(s)))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        other => panic!("expected a held approval, got {other:?}"),
    };
    assert_eq!(held.cost, count, "cost should be the resolved count");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing sent before approval"
    );
    // A person approves; the job runs the resolved payloads.
    let decided = engine.approve(&me(), held.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    let job = engine.list_jobs(0).unwrap().into_iter().next().unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, count);
}

/// A pool that holds every job without one, at `rate` requests a second.
fn team_pool(rate: f64) -> ResourcePool {
    ResourcePool {
        rate_per_s: rate,
        default: true,
        ..pool("team", 8)
    }
}

/// A job of `n` requests that names no pool and asks for 1000 a second.
fn greedy(port: u16, n: i64) -> FuzzSpec {
    spec(
        raw(port, "GET /?x=§p§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Attack::Sniper,
        vec![PayloadSet::list(
            (1..=n).map(|i| i.to_string().into_bytes()),
        )],
    )
}

#[tokio::test]
async fn jobs_without_a_pool_stay_together_under_the_default_one() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    engine
        .set_resource_pools(&me(), vec![team_pool(10.0)])
        .unwrap();

    // Two people start a job each, and each job asks for 1000 a second.
    let tom = Origin::Member {
        name: "tom".into(),
        role: Role::Tester,
    };
    let a = engine.start_fuzz(&me(), greedy(port, 15)).unwrap();
    let b = engine.start_fuzz(&tom, greedy(port, 15)).unwrap();
    wait_done(&engine, a.id).await;
    wait_done(&engine, b.id).await;
    assert_eq!(seen.lock().unwrap().len(), 30);
    // 30 requests at 10 a second, less what the bucket lets through at once.
    let took = spread(&seen);
    assert!(took >= Duration::from_millis(1700), "took {took:?}");

    // A tool that sends one request after another is held to it too, though
    // it never takes a slot.
    seen.lock().unwrap().clear();
    let look = oxytalon_core::discover::DiscoverSpec {
        urls: vec![format!("http://127.0.0.1:{port}/")],
        rate: 1000.0,
        max_requests: 30,
        ..Default::default()
    };
    let job = engine.start_discovery(&me(), look).unwrap();
    wait_done(&engine, job.id).await;
    let n = seen.lock().unwrap().len();
    assert!(n >= 25, "{n} requests");
    let took = spread(&seen);
    assert!(took >= Duration::from_millis(1200), "took {took:?}");
}

#[tokio::test]
async fn the_default_pool_never_makes_a_job_faster_and_is_felt_at_once() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    engine
        .set_resource_pools(&me(), vec![team_pool(1000.0)])
        .unwrap();
    // The job's own limit is the lower one.
    let mut slow = greedy(port, 10);
    slow.limits.rate_per_s = 5.0;
    slow.limits.concurrency = 1;
    let job = engine.start_fuzz(&me(), slow).unwrap();
    wait_done(&engine, job.id).await;
    let took = spread(&seen);
    assert!(took >= Duration::from_millis(900), "took {took:?}");

    // A lead lowers the rate while a job runs, and that job slows down.
    seen.lock().unwrap().clear();
    engine
        .set_resource_pools(&me(), vec![team_pool(20.0)])
        .unwrap();
    let job = engine.start_fuzz(&me(), greedy(port, 60)).unwrap();
    while seen.lock().unwrap().len() < 22 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    engine
        .set_resource_pools(&me(), vec![team_pool(2.0)])
        .unwrap();
    let before = seen.lock().unwrap().len();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = seen.lock().unwrap().len();
    // At the old rate 40 more would have gone.
    assert!(after - before <= 14, "{before} then {after}");
    engine.control_job(&me(), job.id, JobOp::Cancel).unwrap();
    wait_done(&engine, job.id).await;

    // Nobody but a lead changes it.
    for who in [
        Origin::Member {
            name: "tom".into(),
            role: Role::Tester,
        },
        Origin::Agent("claude".into()),
    ] {
        let e = engine.set_resource_pools(&who, vec![]).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
    }
    assert!(engine.resource_pools().unwrap().pools[0].pool.default);
}
