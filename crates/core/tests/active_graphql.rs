//! GraphQL insertion points end to end: a local GraphQL origin reflects a
//! variable unescaped into an HTML-ish error and concatenates an inline
//! argument into a fake SQL error. A captured GraphQL POST is scanned; the
//! reflected-XSS and SQLi findings carry `graphql:var:` / `graphql:arg:`
//! parameters, a safe twin is quiet, and `graphql: false` misses inline args.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const QUERY: &str = "query Q($name: String!) { user(name: $name) { id } search(id: 7) { id } }";

fn me() -> Origin {
    Origin::User("tester".into())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// The value of the first inline `search(id: <literal>)` argument, decoded
/// when it is a GraphQL string literal.
fn inline_search_id(query: &str) -> Option<String> {
    let at = query.find("search(id:")?;
    let rest = query[at + "search(id:".len()..].trim_start();
    if let Some(mut s) = rest.strip_prefix('"') {
        let mut out = String::new();
        while let Some(c) = s.chars().next() {
            s = &s[c.len_utf8()..];
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = s.chars().next()?;
                    s = &s[e.len_utf8()..];
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hex = s.get(..4)?;
                            let n = u32::from_str_radix(hex, 16).ok()?;
                            s = &s[4..];
                            out.push(char::from_u32(n)?);
                        }
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        None
    } else {
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
            .unwrap_or(rest.len());
        (!rest[..end].is_empty()).then(|| rest[..end].to_string())
    }
}

/// What the GraphQL app answers: (status, content type, body).
fn graphql_app(vulnerable: bool, body: &str) -> (u16, &'static str, String) {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return (400, "text/plain", "bad request".into());
    };
    let name = v["variables"]["name"].as_str().unwrap_or("");
    let query = v["query"].as_str().unwrap_or("");
    let shown = if vulnerable {
        name.to_string()
    } else {
        escape_html(name)
    };
    if let Some(id) = inline_search_id(query)
        && (id.contains('\'') || id.contains('"'))
        && vulnerable
    {
        return (
            500,
            "text/html",
            "<html><body><h1>GraphQL error</h1><p>You have an error in your SQL syntax; check the manual \
             that corresponds to your MySQL server version for the right syntax to use</p></body></html>"
                .into(),
        );
    }
    (
        200,
        "text/html",
        format!("<html><body><h1>GraphQL error</h1><p>Unknown user: {shown}</p></body></html>"),
    )
}

/// An HTTP/1.1 origin serving [`graphql_app`]; records every request body.
async fn origin(vulnerable: bool) -> (u16, Seen) {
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
                let body = String::from_utf8_lossy(&buf[head_end..(head_end + len).min(buf.len())])
                    .into_owned();
                seen.lock().unwrap().push(body.clone());
                let (status, ct, out) = graphql_app(vulnerable, &body);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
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

fn policy() -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    for id in ["active/xss-reflected", "active/sql-injection"] {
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

fn spec(port: u16, points: PointOptions) -> ActiveSpec {
    let body = serde_json::json!({
        "query": QUERY,
        "operationName": "Q",
        "variables": {"name": "alice"}
    })
    .to_string();
    let request = format!(
        "POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: request.into_bytes(),
            sni: None,
            http_version: None,
        },
        policy: policy(),
        points,
        limits: limits(),
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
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
            "scan {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn scan(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    wait_done(engine, job.id).await
}

fn active_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_variables_and_inline_arguments_are_attacked_and_safe_twin_is_quiet() {
    // Vulnerable origin: reflected XSS via the variable, SQLi via the inline arg.
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let done = scan(&e, spec(port, PointOptions::default())).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert!(done.refused == 0, "{done:?}");
    assert!(!seen.lock().unwrap().is_empty());
    let finds = active_findings(&e);
    let xss = finds
        .iter()
        .find(|f| f.check_id == "active/xss-reflected")
        .unwrap_or_else(|| panic!("no reflected XSS: {finds:#?}"));
    assert_eq!(xss.param.as_deref(), Some("graphql:var:name"), "{xss:?}");
    let sql = finds
        .iter()
        .find(|f| f.check_id == "active/sql-injection")
        .unwrap_or_else(|| panic!("no SQLi: {finds:#?}"));
    assert_eq!(
        sql.param.as_deref(),
        Some("graphql:arg:search.id"),
        "{sql:?}"
    );

    // Safe twin escapes the variable and never emits the SQL error.
    let (safe_port, _) = origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let safe = engine(dir2.path(), safe_port);
    let done = scan(&safe, spec(safe_port, PointOptions::default())).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let quiet = active_findings(&safe);
    assert!(quiet.is_empty(), "safe twin raised findings: {quiet:#?}");

    // With graphql off, the body falls back to JSON leaves: the inline
    // argument is not found (there is no graphql:arg point).
    let dir3 = tempfile::tempdir().unwrap();
    let old = engine(dir3.path(), port);
    let opts = PointOptions {
        graphql: false,
        ..Default::default()
    };
    let done = scan(&old, spec(port, opts)).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let old_finds = active_findings(&old);
    assert!(
        !old_finds
            .iter()
            .any(|f| f.check_id == "active/sql-injection"
                && f.param.as_deref() == Some("graphql:arg:search.id")),
        "{old_finds:#?}"
    );
    assert!(
        !old_finds.iter().any(|f| f
            .param
            .as_deref()
            .is_some_and(|p| p.starts_with("graphql:"))),
        "{old_finds:#?}"
    );
}
