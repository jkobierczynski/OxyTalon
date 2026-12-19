//! Param Miner's job end to end: a local origin with hidden inputs of every
//! kind (a query parameter that switches on debugging, a header that breaks
//! the page, a reflected cookie, a key inside a nested JSON object, a name
//! only the engagement's traffic knows) next to a twin that has none. The
//! job finds them, records every probe as a flow (component `miner`),
//! fills the inventory, raises informational findings (source `miner`),
//! waits out throttling, stays in scope, and an agent's job waits for
//! approval with nothing sent before it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::active::ActiveTargetSel;
use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::mine::MineSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_miner::LocationKind;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    CapturedMessage, Confidence, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope,
};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, MinerInputQuery, ResultQuery, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

struct Req {
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn query(&self, name: &str) -> Option<String> {
        let q = self.target.split_once('?')?.1;
        q.split('&')
            .find_map(|p| p.strip_prefix(&format!("{name}=")).map(str::to_string))
    }
    fn cookie(&self, name: &str) -> Option<String> {
        self.header("cookie")?.split(';').find_map(|c| {
            c.trim()
                .strip_prefix(&format!("{name}="))
                .map(str::to_string)
        })
    }
}

/// (status, extra headers, body) for a request.
fn site(r: &Req, throttle: &mut u32) -> (u16, String, String) {
    let path = r.target.split('?').next().unwrap_or("/");
    match path {
        "/api/items" | "/slow/items" => {
            if path == "/slow/items" && *throttle > 0 {
                *throttle -= 1;
                return (429, "Retry-After: 1\r\n".into(), "slow down".into());
            }
            if r.header("x-debug-mode").is_some() {
                return (500, String::new(), "internal error".into());
            }
            let mut body = String::from("items: apple pear plum");
            if r.query("debug").is_some() {
                body.push_str(" DEBUG TRACE: sql=select * from items");
            }
            if r.query("zzlearned").is_some() {
                body.push_str(" legacy listing enabled");
            }
            if let Some(b) = r.cookie("beta") {
                body.push_str(&format!(" beta-channel={b}"));
            }
            (200, String::new(), body)
        }
        "/api/users" => {
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let mut body = String::from("{\"saved\":true}");
            if v["user"].get("role").is_some() {
                body = "{\"saved\":true,\"admin\":\"granted\"}".into();
            }
            (200, String::new(), body)
        }
        "/twin" => (200, String::new(), "items: apple pear plum".into()),
        // Any of six cookie names adds the same header: an effect not about
        // the name.
        "/noisy" => {
            let hit = (1..=6).any(|i| r.cookie(&format!("c{i}")).is_some());
            let mut body = String::from("items: apple pear plum");
            if let Some(b) = r.cookie("beta") {
                body.push_str(&format!(" beta-channel={b}"));
            }
            let headers = if hit {
                "X-Legacy-Mode: on\r\n".into()
            } else {
                String::new()
            };
            (200, headers, body)
        }
        _ => (404, String::new(), "nope".into()),
    }
}

async fn read_request(c: &mut tokio::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(Req {
        target,
        headers,
        body: buf[head_end..].to_vec(),
    })
}

async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let throttle = Arc::new(Mutex::new(2u32));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            let throttle = throttle.clone();
            tokio::spawn(async move {
                let Some(r) = read_request(&mut c).await else {
                    return;
                };
                seen.lock().unwrap().push(r.target.clone());
                let (status, headers, body) = site(&r, &mut throttle.lock().unwrap());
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

fn raw(port: u16, method: &str, target: &str, body: &str) -> ActiveTargetSel {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    ActiveTargetSel::Raw {
        url: format!("http://127.0.0.1:{port}{target}"),
        request: req.into_bytes(),
        sni: None,
        http_version: None,
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn spec(targets: ActiveTargetSel) -> MineSpec {
    MineSpec {
        targets,
        params: names(&["id", "page", "debug", "sort", "role", "limit", "q", "lang"]),
        headers: names(&["x-forwarded-host", "x-debug-mode", "x-api-version"]),
        cookies: names(&["session", "beta", "theme"]),
        builtin: false,
        rate: 1000.0,
        ..MineSpec::default()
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
            start.elapsed() < Duration::from_secs(90),
            "mine {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// (location, name) of every input `job` found.
fn found(engine: &Engine, job: i64) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = engine
        .job_results(
            job,
            ResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results
        .iter()
        .filter_map(|r| {
            let x = r.extra.as_ref()?;
            Some((
                x["location"].as_str()?.to_string(),
                x["name"].as_str()?.to_string(),
            ))
        })
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finds_hidden_inputs_of_every_kind_and_nothing_on_the_twin() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Preview: describes, sends nothing.
    let p = engine
        .preview_mine(&me(), &spec(raw(port, "GET", "/api/items", "")))
        .unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    assert!(
        p.message.as_deref().unwrap().contains("/api/items"),
        "{p:?}"
    );
    assert!(seen.lock().unwrap().is_empty());

    let j = engine
        .start_mine(&me(), spec(raw(port, "GET", "/api/items?x=1", "")))
        .unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let got = found(&engine, j.id);
    for want in [
        ("query", "debug"),
        ("header", "x-debug-mode"),
        ("cookie", "beta"),
    ] {
        assert!(
            got.iter().any(|(l, n)| (l.as_str(), n.as_str()) == want),
            "{want:?} not in {got:?}"
        );
    }
    assert!(
        !got.iter()
            .any(|(_, n)| n == "page" || n == "x-forwarded-host"),
        "{got:?}"
    );

    // Every probe is a flow of the miner, tagged with the job.
    let flows = engine
        .query_flows("component:miner", 10_000, None, false)
        .unwrap();
    assert_eq!(flows.flows.len() as u64, done.sent, "one flow per request");

    // The inventory and the findings.
    let inv = engine
        .miner_inputs(&MinerInputQuery {
            path: Some("/api/items"),
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(
        inv.iter()
            .any(|i| i.location == "header" && i.name == "x-debug-mode" && i.signal == "status"),
        "{inv:?}"
    );
    assert!(
        inv.iter()
            .any(|i| i.location == "cookie" && i.name == "beta" && i.signal == "reflected"),
        "{inv:?}"
    );
    let findings = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_MINER.into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.check_id == "miner/header" && f.title == "Hidden header"),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.check_id == "miner/param" && f.param.as_deref() == Some("query:debug")),
        "{findings:?}"
    );
    // Tiers from what the search knows: a reflected canary confirms the
    // input, a change that held in the confirmation rounds is likely.
    let by = |param: &str| findings.iter().find(|f| f.param.as_deref() == Some(param));
    let beta = by("cookie:beta").expect("the reflected cookie");
    assert_eq!(beta.tier, oxytalon_model::Tier::Confirmed, "{beta:?}");
    let v = &engine.finding(beta.id).unwrap().verifications[0];
    assert_eq!(v.verifier, "canary");
    let debug = by("query:debug").unwrap();
    assert_eq!(debug.tier, oxytalon_model::Tier::Likely, "{debug:?}");
    let audit = engine.audit(20).unwrap();
    assert!(audit.iter().any(|a| a.action == "mine.start"), "audited");

    // The twin has no hidden inputs.
    let j = engine
        .start_mine(&me(), spec(raw(port, "GET", "/twin?x=1", "")))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    assert!(found(&engine, j.id).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_json_keys_throttling_and_learned_names() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // A key inside the `user` object.
    let mut s = spec(raw(
        port,
        "POST",
        "/api/users",
        r#"{"user":{"name":"ann"},"note":"x"}"#,
    ));
    s.locations = vec![LocationKind::Json];
    let j = engine.start_mine(&me(), s).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let got = found(&engine, j.id);
    assert_eq!(got, [("json:user".to_string(), "role".to_string())]);

    // Throttled answers are waited out, not taken for a change.
    let mut s = spec(raw(port, "GET", "/slow/items?x=1", ""));
    s.locations = vec![LocationKind::Query];
    let j = engine.start_mine(&me(), s).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    assert_eq!(
        found(&engine, j.id),
        [("query".to_string(), "debug".to_string())]
    );

    // A name only the engagement's traffic knows.
    let body = r#"<a href="/api/items?zzlearned=1">old list</a>"#;
    engine
        .record_flow(NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/home".into(),
            request: CapturedMessage {
                head: format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body: body.as_bytes().to_vec(),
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
        .unwrap();
    assert!(engine.passive_idle(Duration::from_secs(10)).await);
    let only_learned = |learned| {
        let mut s = spec(raw(port, "GET", "/api/items?x=1", ""));
        s.locations = vec![LocationKind::Query];
        s.params = names(&["page"]);
        s.learned = learned;
        s
    };
    let j = engine.start_mine(&me(), only_learned(false)).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    assert!(found(&engine, j.id).is_empty());
    let j = engine.start_mine(&me(), only_learned(true)).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    assert_eq!(
        found(&engine, j.id),
        [("query".to_string(), "zzlearned".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_bad_specs_module_off_and_agents() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Another port is out of scope: refused, nothing reaches it.
    let (other, other_seen) = origin().await;
    let j = engine
        .start_mine(&me(), spec(raw(other, "GET", "/api/items", "")))
        .unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done");
    assert_eq!(done.refused, 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());

    // Bad specs.
    let mut s = spec(raw(port, "GET", "/api/items", ""));
    s.per_endpoint = oxytalon_core::mine::MAX_PER_ENDPOINT + 1;
    assert_eq!(
        engine.start_mine(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let mut s = spec(raw(port, "GET", "/api/items", ""));
    s.params.clear();
    s.headers.clear();
    s.cookies.clear();
    s.learned = false;
    assert_eq!(
        engine.start_mine(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An unknown resource pool is refused at preview and start, nothing sent.
    let mut s = spec(raw(port, "GET", "/api/items?x=1", ""));
    s.pool = Some("ghost".into());
    let e = engine.preview_mine(&me(), &s).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(format!("{e}").contains("ghost"), "{e}");
    assert_eq!(
        engine.start_mine(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("miner".into());
    let s = spec(raw(port, "GET", "/api/items?x=1", ""));
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match engine
        .perform(&agent, Action::MineStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "mine.start");
    assert_eq!(held.cost, 300, "the per-endpoint cap");
    assert!(held.summary.contains("/api/items"), "{}", held.summary);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // Under auto with a budget too small for it: refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(10))
        .unwrap();
    assert_eq!(
        engine
            .perform(&agent, Action::MineStart(Box::new(s.clone())))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(10_000))
        .unwrap();
    match engine
        .perform(&agent, Action::MineStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => {
            assert_eq!(wait_done(&engine, j.id).await.state, "done");
        }
        other => panic!("{other:?}"),
    }

    // Discovery off takes Attack surface (which requires it) off too, so
    // mining is refused.
    engine.set_module_enabled(&me(), "discover", false).unwrap();
    assert_eq!(
        engine.start_mine(&me(), s).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_names_with_one_effect_are_recorded_as_weak() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(raw(port, "GET", "/noisy?x=1", ""));
    s.params = Vec::new();
    s.headers = Vec::new();
    s.cookies = names(&["c1", "c2", "c3", "c4", "c5", "c6", "theme"]);
    let j = engine.start_mine(&me(), s).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.unwrap();
    assert_eq!(summary["found"], 6, "{summary}");
    assert_eq!(summary["weak"], 6, "{summary}");

    let findings = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_MINER.into()),
            ..Default::default()
        })
        .unwrap();
    for f in &findings {
        let p = f.param.as_deref().unwrap();
        assert!(p.starts_with("cookie:c"), "{p}");
        assert_eq!(f.confidence, Confidence::Low, "{f:?}");
        assert_eq!(f.tier, oxytalon_model::Tier::Tentative, "{f:?}");
        assert!(f.title.contains("weak signal"), "{}", f.title);
        assert!(
            f.description.contains("6 names at cookie"),
            "{}",
            f.description
        );
    }
    assert_eq!(findings.len(), 6);

    // The job results and the inventory say so too.
    let rows = engine
        .job_results(
            j.id,
            ResultQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap()
        .results;
    let weak = rows
        .iter()
        .filter_map(|r| r.extra.as_ref())
        .filter(|e| e["weak"].is_string())
        .count();
    assert_eq!(weak, 6);
    let inv = engine
        .miner_inputs(&MinerInputQuery {
            path: Some("/noisy"),
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(
        inv.iter()
            .filter(|i| i.name.starts_with('c'))
            .all(|i| i.reason.contains("weak signal")),
        "{inv:?}"
    );
}
