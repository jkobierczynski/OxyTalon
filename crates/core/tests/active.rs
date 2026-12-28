//! Active scans end to end: an engine, a deliberately vulnerable local origin
//! (a port of brainproxy's `test_app`: reflected XSS, error-based SQL
//! injection, path traversal and OS command injection) next to a safe twin
//! that handles the same input correctly, and the safety rules (scope,
//! approvals, budget, cancel, request caps).
//!
//! The origin never runs anything: the "vulnerable" endpoints only simulate
//! what a vulnerable server would answer.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const PASSWD: &str =
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or(())
                {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(target: &str, name: &str) -> String {
    let q = target.split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| decode(v))
        .unwrap_or_default()
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// What the app answers: (status, content type, body).
fn app(target: &str) -> (u16, &'static str, String) {
    let path = target.split('?').next().unwrap_or("/");
    let (safe, route) = match path.strip_prefix("/safe") {
        Some(r) => (true, r),
        None => (false, path.strip_prefix("/vuln").unwrap_or(path)),
    };
    match route {
        // Reflected XSS: the search term goes into the page as is.
        "/search" => {
            let q = param(target, "q");
            let shown = if safe { escape_html(&q) } else { q };
            (
                200,
                "text/html; charset=utf-8",
                format!("<html><body><h1>Search</h1><p>Results for {shown}</p></body></html>"),
            )
        }
        // Error-based SQL injection: a quote breaks the (simulated) query.
        "/item" => {
            let id = param(target, "id");
            if !safe && (id.contains('\'') || id.contains('"')) {
                (
                    500,
                    "text/html",
                    "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use</body></html>".into(),
                )
            } else {
                (
                    200,
                    "text/html",
                    "<html><body><h1>Item</h1><p>A fine item.</p></body></html>".into(),
                )
            }
        }
        // Path traversal: the name is joined to a directory without checks.
        "/file" => {
            let name = param(target, "name");
            let norm = name.replace('\\', "/");
            let norm = norm.trim_start_matches("file://");
            let mut parts: Vec<&str> = Vec::new();
            for p in norm.split('/') {
                match p {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    p => parts.push(p),
                }
            }
            if !safe && parts == ["etc", "passwd"] {
                (200, "text/plain", PASSWD.into())
            } else {
                (404, "text/plain", "no such file\n".into())
            }
        }
        // OS command injection: `ping -c 1 <host>` through a (simulated) shell.
        "/ping" => {
            let host = param(target, "host");
            let mut body = String::from("PING done\n");
            if !safe {
                let cmd = format!("ping -c 1 {host}");
                let ran_cat = cmd
                    .split([';', '&', '|', '\n', '`'])
                    .any(|seg| seg.trim().starts_with("cat /etc/passwd"));
                if ran_cat {
                    body.push_str(PASSWD);
                }
            }
            (200, "text/plain", body)
        }
        // A login redirect: an unauthenticated request is bounced to /login.
        "/redirect" => (
            302,
            "text/html",
            "<html><body>redirecting</body></html>".into(),
        ),
        // A page carrying a POST form whose body parameter feeds /ping. The
        // page itself is harmless; the form body is the attack surface.
        "/formpage" => (
            200,
            "text/html; charset=utf-8",
            "<html><body><form method=\"POST\" action=\"/vuln/ping\">\
             <input name=\"host\" value=\"127.0.0.1\">\
             <input type=\"submit\" name=\"go\" value=\"Ping\"></form></body></html>"
                .into(),
        ),
        _ => (404, "text/plain", "not found\n".into()),
    }
}

/// An HTTP/1.1 origin serving [`app`]; records every request target.
/// `slow` in the target delays the answer by 1 s.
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
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let mut parts = line.split(' ');
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                seen.lock().unwrap().push(target.clone());
                // A POST body's fields are merged into the target's query, so
                // the handler reads form-body parameters the same way.
                let body_bytes = &buf[head_end..(head_end + len).min(buf.len())];
                let effective = if method == "POST" && !body_bytes.is_empty() {
                    let sep = if target.contains('?') { '&' } else { '?' };
                    format!("{target}{sep}{}", String::from_utf8_lossy(body_bytes))
                } else {
                    target.clone()
                };
                if target.contains("slow") {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let (status, ct, body) = app(&effective);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn limits() -> ActiveLimits {
    ActiveLimits {
        concurrency: 8,
        rate_per_s: 1000.0,
        max_requests: 20_000,
        per_host: 20_000,
        timeout_ms: 10_000,
        max_duration_ms: None,
    }
}

/// The engine's own four rules. These tests exercise the engine; the other
/// rule ports (phase6/active-rules) have their own end-to-end test.
const ENGINE_RULES: [&str; 4] = [
    "active/xss-reflected",
    "active/sql-injection",
    "active/path-traversal",
    "active/command-injection",
];

fn engine_policy() -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    for id in ENGINE_RULES {
        p.rules.insert(
            id.into(),
            RuleSetting {
                enabled: Some(true),
                ..Default::default()
            },
        );
    }
    p
}

fn spec_for(url: String, target: &str) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url,
            request: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
            sni: None,
            http_version: None,
        },
        policy: engine_policy(),
        points: PointOptions::default(),
        limits: limits(),
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    }
}

fn spec(port: u16, target: &str) -> ActiveSpec {
    spec_for(format!("http://127.0.0.1:{port}"), target)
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
            "scan {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn active_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
}

/// Run one scan to the end and return the job.
async fn scan(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    assert_eq!(job.kind, "active_scan");
    wait_done(engine, job.id).await
}

/// The active path-traversal rule's payloads really reach the target: a scan
/// emits an `/etc/passwd` read (the merged shallow-depth payloads are wired
/// into the active-scan path, not only unit-tested on the rule).
#[tokio::test]
async fn path_traversal_emits_the_etc_passwd_payload() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(port, "/safe/file?name=readme.txt");
    // Only the path-traversal rule, so the emitted requests are its payloads.
    s.policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    s.policy.rules.insert(
        "active/path-traversal".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let targets = seen.lock().unwrap().clone();
    assert!(
        targets.iter().any(|t| param(t, "name") == "/etc/passwd"),
        "no absolute /etc/passwd payload among the emitted requests: {targets:#?}"
    );
}

/// A fresh connection the target drops before answering (an overloaded VM
/// resetting at random) is retried once, so the probe — and the finding it
/// proves — is not silently lost. Without the retry, the lab's dozens of
/// `closed` failures swallowed confirmed findings.
#[tokio::test]
async fn a_dropped_probe_is_retried_on_a_fresh_connection() {
    // An origin that drops the first connection of every traversal probe (any
    // `name` that climbs to a file: reads the request, then closes without a
    // response) and serves it on the retry. The baseline (`readme.txt`) is
    // always answered, so only the per-probe retry can reach the finding.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let dropped: Arc<Mutex<std::collections::HashSet<String>>> = Arc::default();
    let any_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d = dropped.clone();
    let ad = any_dropped.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let d = d.clone();
            let ad = ad.clone();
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
                let name = param(&target, "name");
                // A traversal attempt (not the plain baseline) gets dropped the
                // first time this exact target is seen.
                let traversal = name.contains("..") || name.starts_with('/');
                if traversal && d.lock().unwrap().insert(target.clone()) {
                    ad.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                let (status, ct, body) = app(&target);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    let dropped = any_dropped;

    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(port, "/vuln/file?name=readme.txt");
    s.policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    s.policy.rules.insert(
        "active/path-traversal".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "the origin never saw an /etc/passwd probe to drop"
    );
    let finds = active_findings(&engine);
    assert!(
        finds.iter().any(|f| f.check_id == "active/path-traversal"),
        "the finding was lost although the dropped probe was retried: {finds:?}"
    );
}

#[tokio::test]
async fn finds_each_vulnerability_and_nothing_on_the_safe_twin() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // The safe twin first: no finding at all.
    for t in [
        "/safe/search?q=shoes",
        "/safe/item?id=1",
        "/safe/file?name=readme.txt",
        "/safe/ping?host=example.org",
    ] {
        let done = scan(&engine, spec(port, t)).await;
        assert_eq!(done.state, "done", "{t}: {:?}", done.message);
        assert!(done.total > 0, "{t}: no units");
        assert_eq!(done.refused, 0);
    }
    let fp = active_findings(&engine);
    assert!(fp.is_empty(), "false positives on the safe twin: {fp:#?}");

    // The vulnerable app: each rule finds its bug.
    let cases = [
        ("/vuln/search?q=shoes", "active/xss-reflected", "40012", 79),
        ("/vuln/item?id=1", "active/sql-injection", "40018", 89),
        (
            "/vuln/file?name=readme.txt",
            "active/path-traversal",
            "6",
            22,
        ),
        (
            "/vuln/ping?host=example.org",
            "active/command-injection",
            "90020",
            78,
        ),
    ];
    for (t, rule, zap, cwe) in cases {
        let done = scan(&engine, spec(port, t)).await;
        assert_eq!(done.state, "done", "{t}: {:?}", done.message);
        let path = t.split('?').next().unwrap();
        let all = active_findings(&engine);
        let f = all
            .iter()
            .find(|f| f.check_id == rule && f.path == path)
            .unwrap_or_else(|| panic!("{rule} not found on {path}: {all:#?}"));
        assert_eq!(f.source, "active");
        assert_eq!(f.taxonomy.zap_alert.as_deref(), Some(zap));
        assert_eq!(f.taxonomy.cwe, Some(cwe));
        assert!(
            f.param.as_deref().is_some_and(|p| p.starts_with("query:")),
            "{f:?}"
        );
        assert!(f.payload.as_deref().is_some_and(|p| !p.is_empty()), "{f:?}");
        assert_eq!(f.raised_by, "user:tester");
        // The evidence flow is stored, sent by the tester, tagged to the job.
        let flow_id = f.first_flow_id.expect("an evidence flow");
        let flow = engine.get_flow(flow_id, 64, 0).unwrap();
        assert_eq!(flow.flow.origin.to_string(), "user:tester");
        let page = engine
            .job_results(
                done.id,
                oxytalon_store::ResultQuery {
                    limit: 10_000,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            page.results.iter().any(|r| r.flow_id == Some(flow_id)),
            "evidence flow {flow_id} not among job {}'s results",
            done.id
        );
    }

    // Nothing landed on the safe paths, and scanning again adds no duplicate.
    let before = active_findings(&engine);
    assert!(
        before.iter().all(|f| f.path.starts_with("/vuln/")),
        "{before:#?}"
    );
    scan(&engine, spec(port, "/vuln/search?q=shoes")).await;
    let after = active_findings(&engine);
    assert_eq!(before.len(), after.len(), "a rescan duplicated findings");

    // Reports include active findings with their source and payload.
    let r = engine
        .report(
            &me(),
            oxytalon_scan::report::Format::Sarif,
            &FindingFilter::default(),
            oxytalon_model::Tier::Refuted,
        )
        .unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&r.content).unwrap();
    let md = engine
        .report(
            &me(),
            oxytalon_scan::report::Format::Markdown,
            &FindingFilter::default(),
            oxytalon_model::Tier::Refuted,
        )
        .unwrap();
    assert!(
        md.content.contains("active scan, payload"),
        "{}",
        md.content
    );
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(
            |x| x["properties"]["source"] == "active" && x["properties"]["payload"].is_string()
        ),
        "{sarif:#}"
    );
}

#[tokio::test]
async fn only_probes_backing_a_finding_are_recorded_unless_asked() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // A high limit so the count is not capped at the default page size: the
    // scan records more than 50 probe flows with record_all.
    let flows = |e: &Engine| e.query_flows("", 1000, None, false).unwrap().flows.len();

    let done = scan(&engine, spec(port, "/safe/search?q=x")).await;
    assert!(done.sent > 0);
    assert_eq!(flows(&engine), 0, "a clean scan records no probe flows");

    let mut s = spec(port, "/safe/search?q=x");
    s.record_all = true;
    let done = scan(&engine, s).await;
    let summary = done.summary.unwrap();
    let sent = summary["requests_sent"].as_u64().unwrap();
    let retried = summary["retried"].as_u64().unwrap();
    // Every probe is recorded (the baseline is not a probe); a retried probe
    // sends a second request but still backs a single flow.
    assert_eq!(flows(&engine) as u64 + 1 + retried, sent, "{summary}");
}

#[tokio::test]
async fn out_of_scope_targets_are_never_contacted() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    // evil.test resolves to the origin's address but is denied by scope.
    let s = spec_for(format!("http://evil.test:{port}"), "/vuln/search?q=shoes");
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done");
    assert!(done.refused >= 1, "{done:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "the origin was contacted");
    assert!(active_findings(&engine).is_empty());

    // A port outside scope is refused the same way.
    let other: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let s = spec_for(format!("http://{other}"), "/vuln/search?q=shoes");
    let done = scan(&engine, s).await;
    assert!(done.refused >= 1, "{done:?}");
}

#[tokio::test]
async fn an_unknown_pool_is_refused_before_the_scan_starts() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = spec(port, "/vuln/search?q=shoes");
    s.pool = Some("ghost".into());
    // Both the preview and the start refuse an unknown pool, and nothing is sent.
    let err = engine.preview_active(&me(), &s).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(format!("{err}").contains("ghost"), "{err}");
    let err = engine.start_active(&me(), s).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");
    assert!(engine.list_jobs(0).unwrap().is_empty(), "no job created");
}

#[tokio::test]
async fn baseline_notes_explain_targets_the_scan_could_not_probe() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // A baseline that redirects: the scan hints that it may be unauthenticated.
    let done = scan(&engine, spec(port, "/vuln/redirect?x=1")).await;
    assert_eq!(done.state, "done");
    let summary = done.summary.unwrap();
    let notes = summary["baseline_notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|n| {
            let s = n.as_str().unwrap_or("");
            s.contains("redirected (302)") && s.contains("session profile")
        }),
        "redirect hint missing: {summary:#}"
    );

    // An out-of-scope baseline: the note says the target was not probed.
    let s = spec_for(format!("http://evil.test:{port}"), "/vuln/search?q=x");
    let done = scan(&engine, s).await;
    let summary = done.summary.unwrap();
    let notes = summary["baseline_notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("refused")),
        "refused note missing: {summary:#}"
    );
    // The summary carries a grouped failures list (empty here, but present).
    assert!(summary["failures"].is_array(), "{summary:#}");
}

#[tokio::test]
async fn caps_and_cancel_stop_a_scan() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // A request cap: never more than max_requests on the wire.
    let mut s = spec(port, "/vuln/search?q=shoes&page=1&sort=asc");
    s.limits.max_requests = 15;
    s.limits.per_host = 15;
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done");
    assert!(
        seen.lock().unwrap().len() <= 15,
        "{} sent",
        seen.lock().unwrap().len()
    );
    seen.lock().unwrap().clear();

    // The rate limit spaces requests out.
    let mut s = spec(port, "/safe/item?id=1");
    s.limits.rate_per_s = 20.0;
    s.limits.max_requests = 11;
    s.limits.per_host = 11;
    let start = Instant::now();
    scan(&engine, s).await;
    let n = seen.lock().unwrap().len();
    assert!(n >= 6, "{n} sent");
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "{n} requests in {:?} at 20/s",
        start.elapsed()
    );
    seen.lock().unwrap().clear();

    // Cancel: a slow target, cancelled while running.
    let mut s = spec(port, "/vuln/slow?a=1&b=2&c=3");
    s.limits.concurrency = 1;
    let job = engine.start_active(&me(), s).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    engine
        .control_job(&me(), job.id, oxytalon_core::jobs::JobOp::Cancel)
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "cancelled");
    assert!(done.sent < done.total, "{done:?}");
}

#[tokio::test]
async fn an_agent_scan_waits_for_approval_and_counts_its_budget() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let agent = Origin::Agent("scanner".into());
    let s = spec(port, "/vuln/item?id=1");
    let estimate = engine.preview_active(&agent, &s).unwrap();
    assert_eq!(estimate.state, "preview");
    let planned = estimate.config["estimated_requests"].as_u64().unwrap();
    assert!(planned > 1);

    let held = match engine
        .perform(&agent, Action::ActiveScanStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "active.start");
    assert_eq!(held.cost, planned);
    assert!(
        held.summary.contains("active scan: 1 target(s)"),
        "{}",
        held.summary
    );
    assert!(
        held.summary.contains(&format!("~{planned} request(s)")),
        "{}",
        held.summary
    );
    assert!(!held.summary.contains("INTRUSIVE"), "{}", held.summary);
    assert_eq!(held.args["has_intrusive"], false);
    assert!(held.args["rules"].as_array().unwrap().len() >= 4);
    assert!(
        held.target
            .as_deref()
            .unwrap()
            .contains(&format!("127.0.0.1:{port}"))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing is sent before approval"
    );

    let decided = engine.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&engine, id).await;
    assert_eq!(done.actor, "agent:scanner");
    let f = active_findings(&engine);
    assert!(
        f.iter().any(|f| f.check_id == "active/sql-injection"),
        "{f:#?}"
    );
    assert!(f.iter().all(|f| f.raised_by == "agent:scanner"));

    // A scan larger than what is left of the budget is refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(5))
        .unwrap();
    let e = engine
        .perform(&agent, Action::ActiveScanStart(Box::new(s.clone())))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    // The kill switch cancels a running agent scan.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(100_000))
        .unwrap();
    let mut slow = spec(port, "/vuln/slow?a=1&b=2&c=3");
    slow.limits.concurrency = 1;
    let job = match engine
        .perform(&agent, Action::ActiveScanStart(Box::new(slow)))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => j,
        other => panic!("{other:?}"),
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    engine.stop_agents(&me(), "enough").unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "cancelled");
}

#[tokio::test]
async fn policy_is_validated_stored_and_people_only() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    assert_eq!(engine.active_policy().unwrap(), Policy::default());
    let rules = engine.active_rules().unwrap();
    // The default policy runs every rule except the intrusive ones.
    assert!(rules.iter().all(|r| r.enabled != r.intrusive), "{rules:?}");

    let mut p = Policy::default();
    p.rules.insert(
        "active/xss-reflected".into(),
        oxytalon_active::RuleSetting {
            enabled: Some(false),
            ..Default::default()
        },
    );
    let saved = engine.set_active_policy(&me(), p.clone()).unwrap();
    assert_eq!(saved, p);
    assert_eq!(engine.active_policy().unwrap(), p);
    assert!(
        !engine
            .active_rules()
            .unwrap()
            .iter()
            .find(|r| r.id == "active/xss-reflected")
            .unwrap()
            .enabled
    );

    let mut bad = Policy::default();
    bad.rules.insert("nope".into(), Default::default());
    bad.rules.get_mut("nope").unwrap().enabled = Some(true);
    assert_eq!(
        engine.set_active_policy(&me(), bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let agent = Origin::Agent("a".into());
    assert_eq!(
        engine.set_active_policy(&agent, p).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // A policy that enables nothing is refused before anything is sent.
    let mut s = spec(port, "/vuln/item?id=1");
    s.policy.enabled = false;
    s.policy.rules.clear();
    assert_eq!(
        engine.start_active(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn found_inputs_are_scanned_as_added_points() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Param Miner found a hidden query input `q` on /vuln/search (the base
    // request carries none). Record it in the inventory through its own store
    // connection, the way a mine job would.
    {
        let mut store = oxytalon_store::Store::open(dir.path()).unwrap();
        store
            .record_miner_input(&oxytalon_store::NewMinerInput {
                scheme: "http",
                host: "127.0.0.1",
                port,
                method: "GET",
                path: "/vuln/search",
                location: "query",
                name: "q",
                value: "test",
                signal: "reflected",
                reason: "reflected in the body",
                flow_id: None,
                job_id: None,
            })
            .unwrap();
    }

    // Without found_inputs the base request has nothing to attack: no finding.
    let base = spec(port, "/vuln/search");
    let j = scan(&engine, base).await;
    assert_eq!(j.state, "done");
    assert!(
        active_findings(&engine).is_empty(),
        "nothing to attack without the hidden input"
    );

    // With found_inputs the scan adds `q` and the reflected-XSS rule fires.
    let mut s = spec(port, "/vuln/search");
    s.found_inputs = true;
    let j = scan(&engine, s).await;
    assert_eq!(j.state, "done");
    let finds = active_findings(&engine);
    assert!(
        finds
            .iter()
            .any(|f| f.check_id == "active/xss-reflected" && f.param.as_deref() == Some("query:q")),
        "the hidden input q should be actively scanned: {finds:?}"
    );
}

#[tokio::test]
async fn forms_on_a_page_are_scanned_as_extra_targets() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Record a GET page whose HTML carries a POST form to /vuln/ping. The
    // scanner was only ever given this page, not the form submission.
    let body = app("/formpage").2;
    let id = engine
        .record_flow(oxytalon_model::NewFlow {
            origin: Origin::Proxy,
            scheme: oxytalon_model::Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: oxytalon_model::HttpVersion::Http11,
            method: "GET".into(),
            target: "/formpage".into(),
            request: oxytalon_model::CapturedMessage {
                head: format!("GET /formpage HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .into_bytes(),
                body: Vec::new(),
                body_truncated: false, trailers: Vec::new(),
},
            response: Some(oxytalon_model::CapturedMessage {
                head: format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body: body.into_bytes(),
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
        .0;

    let flow_spec = |scan_forms| ActiveSpec {
        targets: ActiveTargetSel::Flows(vec![id]),
        policy: engine_policy(),
        points: PointOptions::default(),
        limits: limits(),
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    };

    // Off: the GET page has only static HTML, no injectable point: no finding.
    let j = scan(&engine, flow_spec(false)).await;
    assert_eq!(j.state, "done", "{:?}", j.message);
    assert!(
        active_findings(&engine).is_empty(),
        "without scan_forms the page's form is never submitted"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|t| !t.starts_with("/vuln/ping")),
        "the form's POST target was reached with scan_forms off"
    );

    // On: the form becomes a POST /vuln/ping target and command injection on
    // the `host` body parameter is found.
    let j = scan(&engine, flow_spec(true)).await;
    assert_eq!(j.state, "done", "{:?}", j.message);
    let finds = active_findings(&engine);
    assert!(
        finds
            .iter()
            .any(|f| f.check_id == "active/command-injection"),
        "the form-body parameter should be actively scanned: {finds:?}"
    );
}

/// A single-rule spec at the default (medium) strength.
fn one_rule_spec(port: u16, target: &str, rule: &str) -> ActiveSpec {
    let mut s = spec(port, target);
    s.policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    s.policy.rules.insert(
        rule.into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    s
}

/// An origin behind a filter that FINs any request whose value carries a
/// blocked token (`drop`), reads the request otherwise and answers `reply`
/// with the decoded `name`/`host` value. Returns the port.
async fn filtered_origin(
    drop: impl Fn(&str) -> bool + Send + Sync + 'static,
    reply: impl Fn(&str) -> (u16, &'static str, String) + Send + Sync + 'static,
) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let drop = Arc::new(drop);
    let reply = Arc::new(reply);
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let drop = drop.clone();
            let reply = reply.clone();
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
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                let body_bytes = &buf[head_end..(head_end + len).min(buf.len())];
                let effective = if !body_bytes.is_empty() {
                    let sep = if target.contains('?') { '&' } else { '?' };
                    format!("{target}{sep}{}", String::from_utf8_lossy(body_bytes))
                } else {
                    target.clone()
                };
                // The whole request line (path + query) is what a path/query
                // filter inspects.
                if drop(&effective) {
                    return; // FIN: no response, like the lab's filter.
                }
                let (status, ct, body) = reply(&effective);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// Command injection is detected through `id` when the target's filter drops
/// the `cat /etc/passwd` read: the `uid=…` output is proof on its own.
#[tokio::test]
async fn command_injection_found_via_id_when_passwd_is_filtered() {
    let port = filtered_origin(
        // A filter that FINs any request carrying the passwd read.
        |t| param(t, "host").contains("/etc/passwd"),
        |t| {
            let host = param(t, "host");
            let cmd = format!("ping -c 1 {host}");
            // A shell runs each `;`/`&`/`|`-separated segment.
            let ran_id = cmd
                .split([';', '&', '|', '\n', '`'])
                .any(|seg| seg.trim().starts_with("id"));
            let mut body = String::from("PING done\n");
            if ran_id {
                body.push_str("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n");
            }
            (200, "text/plain", body)
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let done = scan(
        &engine,
        one_rule_spec(
            port,
            "/vuln/ping?host=example.org",
            "active/command-injection",
        ),
    )
    .await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let finds = active_findings(&engine);
    let f = finds
        .iter()
        .find(|f| f.check_id == "active/command-injection")
        .unwrap_or_else(|| panic!("no command-injection finding: {finds:#?}"));
    assert!(
        f.payload.as_deref().is_some_and(|p| p.contains("id")),
        "the finding should be proven by an id payload: {f:?}"
    );
}

/// Path traversal is detected at the default (medium) strength through
/// `/proc/version` when the target's filter drops every `/etc/passwd` read.
#[tokio::test]
async fn path_traversal_found_via_proc_when_passwd_is_filtered() {
    let port = filtered_origin(
        |t| param(t, "name").contains("etc/passwd"),
        |t| {
            let name = param(t, "name").replace('\\', "/");
            let norm = name.trim_start_matches("file://");
            let mut parts: Vec<&str> = Vec::new();
            for p in norm.split('/') {
                match p {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    p => parts.push(p),
                }
            }
            if parts == ["proc", "version"] {
                (
                    200,
                    "text/plain",
                    "Linux version 2.6.24-16-server (buildd@palmer) #1 SMP\n".into(),
                )
            } else {
                (404, "text/plain", "no such file\n".into())
            }
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let done = scan(
        &engine,
        one_rule_spec(port, "/vuln/file?name=readme.txt", "active/path-traversal"),
    )
    .await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let finds = active_findings(&engine);
    assert!(
        finds.iter().any(|f| f.check_id == "active/path-traversal"),
        "path traversal should be found via /proc/version: {finds:#?}"
    );
}

/// A filter that FINs a specific probe leaves a sample in the summary (reason
/// and request start line), so an operator can see *which* probes the target
/// dropped rather than only a bare failure count.
#[tokio::test]
async fn dropped_probes_are_recorded_in_the_failure_samples() {
    let port = filtered_origin(
        // Drop the passwd read; everything else answers (no finding here).
        |t| param(t, "host").contains("/etc/passwd"),
        |_| (200, "text/plain", "PING done\n".into()),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let done = scan(
        &engine,
        one_rule_spec(
            port,
            "/vuln/ping?host=example.org",
            "active/command-injection",
        ),
    )
    .await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let summary = done.summary.unwrap();
    assert!(summary["failed"].as_u64().unwrap() > 0, "{summary:#}");
    let samples = summary["failure_samples"].as_array().unwrap();
    assert!(
        samples.iter().any(|s| {
            s["reason"].as_str() == Some("closed")
                && s["request"].as_str().unwrap_or("").contains("/vuln/ping")
        }),
        "a dropped passwd probe should be sampled with its request: {summary:#}"
    );
}

/// Verification (scanner verification engine, V4): a finding is re-tested
/// with its proof before it is recorded, through the scan's own limits; the
/// outcome sets its tier, the proof is kept, and the re-test's exchanges are
/// flows of component `verify`. With verification off the tier stays as the
/// rule's confidence gives it.
#[tokio::test]
async fn findings_are_verified_before_they_are_recorded() {
    use oxytalon_core::active::VerifyLevel;
    let (port, _seen) = origin().await;

    // Off: tentative (a Medium-confidence attack finding), no history.
    let dir = tempfile::tempdir().unwrap();
    let off = engine(dir.path(), port);
    let done = scan(
        &off,
        one_rule_spec(port, "/vuln/item?id=1", "active/sql-injection"),
    )
    .await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let f = active_findings(&off);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].tier, oxytalon_model::Tier::Tentative);
    assert!(off.finding(f[0].id).unwrap().verifications.is_empty());
    assert!(
        off.query_flows("component:verify", 100, None, false)
            .unwrap()
            .flows
            .is_empty()
    );

    // Standard: the error proof confirms it.
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = one_rule_spec(port, "/vuln/item?id=1", "active/sql-injection");
    s.verification = VerifyLevel::Standard;
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let summary = done.summary.clone().unwrap();
    assert_eq!(
        summary["verification"]["verdicts"]["confirmed"], 1,
        "{summary}"
    );
    let budget = summary["verification"]["budget"].as_u64().unwrap();
    assert_eq!(budget, limits().max_requests / 5, "{summary}");
    let f = active_findings(&engine);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].tier, oxytalon_model::Tier::Confirmed, "{:?}", f[0]);
    let detail = engine.finding(f[0].id).unwrap();
    let v = &detail.verifications;
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].verifier, "error");
    assert_eq!(v[0].outcome, oxytalon_store::VerifyOutcome::Confirmed);
    assert_eq!(v[0].trigger, oxytalon_store::VerifyTrigger::Scan);
    assert_eq!(v[0].job_id, Some(done.id));
    let verify_flows = engine
        .query_flows("component:verify", 100, None, false)
        .unwrap()
        .flows;
    assert!(!verify_flows.is_empty());
    let ids: Vec<i64> = verify_flows.iter().map(|f| f.id).collect();
    for id in &v[0].flows {
        assert!(ids.contains(id), "{id} not a verify flow: {ids:?}");
    }
    let proof: serde_json::Value = serde_json::from_str(
        &engine
            .finding_proof(f[0].id)
            .unwrap()
            .expect("the proof is kept"),
    )
    .unwrap();
    assert_eq!(proof["kind"]["kind"], "error", "{proof}");
    assert_eq!(proof["point"], "query:id", "{proof}");

    // How to reproduce it: the attack request, what to look for, the
    // control and the verification. A read: nothing is sent.
    let rep = engine.reproduction(f[0].id, true).unwrap();
    assert_eq!(rep.kind, "error", "{rep:?}");
    let q = rep.request.as_ref().expect("the attack request");
    assert!(q.raw.starts_with("GET /vuln/item?id="), "{q:?}");
    assert!(
        q.curl.as_deref().unwrap().starts_with("curl --path-as-is"),
        "{q:?}"
    );
    assert!(!q.redacted);
    assert!(rep.look_for.contains("`query:id`"), "{rep:?}");
    assert!(rep.control.is_some(), "{rep:?}");
    let last = rep.last_verification.as_ref().unwrap();
    assert_eq!(
        (last.outcome.as_str(), last.trigger.as_str()),
        ("confirmed", "scan")
    );
    let json = engine
        .finding_proof_json(&oxytalon_core::reproduce::FindingProofReq {
            finding_id: f[0].id,
            include_credentials: false,
        })
        .unwrap();
    assert_eq!(json["request"]["redacted"], true, "{json}");

    // Reports: the confirmed finding in the body with how to reproduce it;
    // the scan without verification left its finding tentative, so it goes
    // in the appendix unless every tier is asked for.
    use oxytalon_model::Tier;
    use oxytalon_scan::report::Format;
    let md = engine
        .report(
            &me(),
            Format::Markdown,
            &FindingFilter::default(),
            Tier::Likely,
        )
        .unwrap();
    assert_eq!((md.findings, md.below_min_tier), (1, 0));
    assert!(md.content.contains("How to reproduce"), "{}", md.content);
    let md = off
        .report(
            &me(),
            Format::Markdown,
            &FindingFilter::default(),
            Tier::Likely,
        )
        .unwrap();
    assert_eq!((md.findings, md.below_min_tier), (0, 1));
    assert!(md.content.contains("Appendix"), "{}", md.content);
    let sarif = off
        .report(
            &me(),
            Format::Sarif,
            &FindingFilter::default(),
            Tier::Likely,
        )
        .unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&sarif.content).unwrap();
    assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    let all = off
        .report(
            &me(),
            Format::Sarif,
            &FindingFilter::default(),
            Tier::Refuted,
        )
        .unwrap();
    let all: serde_json::Value = serde_json::from_str(&all.content).unwrap();
    assert_eq!(all["runs"][0]["results"][0]["level"], "note", "{all:#}");

    // The plan names the verification and its share of the estimate.
    let mut s = one_rule_spec(port, "/vuln/item?id=1", "active/sql-injection");
    s.verification = VerifyLevel::Standard;
    let prep = engine.prepare_active(&s).unwrap();
    assert!(prep.verify_reserve > 0);
    assert!(
        prep.summary().contains("verification standard"),
        "{}",
        prep.summary()
    );
}

/// A finding the re-test cannot reproduce is kept, refuted: an endpoint that
/// answers every path with the same listing-like page.
#[tokio::test]
async fn a_catch_all_finding_is_refuted_and_kept() {
    use oxytalon_core::active::VerifyLevel;
    let port = catch_all_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let mut s = one_rule_spec(port, "/files/report.pdf", "active/directory-browsing");
    s.verification = VerifyLevel::Standard;
    let done = scan(&engine, s).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let f = active_findings(&engine);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].tier, oxytalon_model::Tier::Refuted, "{:?}", f[0]);
    let v = engine.finding(f[0].id).unwrap().verifications;
    assert_eq!(v[0].verifier, "content");
    assert!(
        v[0].note.as_deref().unwrap_or("").contains("random name"),
        "{v:?}"
    );
}

/// Every path answers 200 with a page that has a "Parent Directory" link
/// (a soft-404 the rule's own not-found check cannot tell apart).
async fn catch_all_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    while let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..end]).to_string();
                        got.drain(..end + 4);
                        let path = head
                            .split(' ')
                            .nth(1)
                            .unwrap_or("/")
                            .split('?')
                            .next()
                            .unwrap_or("/")
                            .to_string();
                        let body = if path.ends_with('/') {
                            "<html><body><h1>Files</h1><a href=\"..\">Parent Directory</a></body></html>"
                                .to_string()
                        } else {
                            format!("<html><body><h1>{path}</h1><p>Welcome</p></body></html>")
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}
