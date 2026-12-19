//! End-to-end test for the ported active rules (branch phase6/active-rules),
//! separate from the engine's own four rules in `active.rs`.
//!
//! A deliberately vulnerable local origin answers one representative rule per
//! group next to a safe twin that handles the same input correctly:
//!
//! - injection: CRLF / response splitting (`active/crlf-injection`, 40003);
//! - params: open redirect (`active/external-redirect`, 20019);
//! - probes: `.env` leak (`active/env-file`, 40034);
//! - session: reflected host-header injection (`active/host-header`).
//!
//! Every request goes through the engine's scope-checked connector; the origin
//! runs nothing, it only simulates what a vulnerable server would answer.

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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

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
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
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

/// The first value of `name` among the request's header lines (lower-cased name).
fn req_header(head: &[String], name: &str) -> Option<String> {
    head.iter().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// What the app answers: (status, extra header lines, content type, body).
fn app(target: &str, head: &[String]) -> (u16, Vec<(String, String)>, &'static str, String) {
    let path = target.split('?').next().unwrap_or("/");
    let (safe, route) = match path.strip_prefix("/safe") {
        Some(r) => (true, r),
        None => (false, path.strip_prefix("/vuln").unwrap_or(path)),
    };
    // The `.env` leak is probed at the directory root, so match on the suffix.
    if route.ends_with("/.env") || route == "/.env" {
        return if safe {
            (404, vec![], "text/plain", "not found\n".into())
        } else {
            (
                200,
                vec![],
                "text/plain",
                "DB_PASSWORD=hunter2\nAPI_KEY=sk-test-abc\n".into(),
            )
        };
    }
    match route {
        // CRLF / response splitting: the name is echoed into a response header.
        "/header" => {
            let name = param(target, "name");
            let value = if safe {
                name.replace(['\r', '\n'], " ")
            } else {
                name
            };
            (
                200,
                vec![("X-Echo".into(), value)],
                "text/html",
                "<html><body>ok</body></html>".into(),
            )
        }
        // Open redirect: the url parameter becomes the Location unchecked.
        "/redirect" => {
            let url = param(target, "url");
            if safe && !url.starts_with('/') {
                (
                    302,
                    vec![("Location".into(), "/home".into())],
                    "text/html",
                    String::new(),
                )
            } else {
                (
                    302,
                    vec![("Location".into(), url)],
                    "text/html",
                    String::new(),
                )
            }
        }
        // Host-header injection: a forwarding header becomes the host of a link.
        "/account" => {
            let host = if safe {
                "app.test".to_string()
            } else {
                [
                    "x-forwarded-host",
                    "x-host",
                    "x-forwarded-server",
                    "x-original-host",
                ]
                .iter()
                .find_map(|h| req_header(head, h))
                .or_else(|| req_header(head, "host"))
                .unwrap_or_else(|| "app.test".into())
            };
            (
                200,
                vec![],
                "text/html",
                format!("<html><body><a href=\"http://{host}/reset?t=1\">reset</a></body></html>"),
            )
        }
        _ => (404, vec![], "text/plain", "not found\n".into()),
    }
}

/// An HTTP/1.1 origin serving [`app`]; records every request target.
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
                let head_text =
                    String::from_utf8_lossy(&buf[..head_end.saturating_sub(4)]).into_owned();
                let head_lines: Vec<String> = head_text.split("\r\n").map(str::to_string).collect();
                let target = head_lines
                    .first()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("/")
                    .to_string();
                seen.lock().unwrap().push(target.clone());
                let (status, extra, ct, body) = app(&target, &head_lines);
                let mut resp = format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\n");
                for (k, v) in extra {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ));
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let resolver = Resolver::Static([].into());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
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

/// A policy with everything off but the one rule under test.
fn only(rule: &str) -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    p.rules.insert(
        rule.into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    p
}

fn spec(port: u16, target: &str, rule: &str) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
            sni: None,
            http_version: None,
        },
        policy: only(rule),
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

async fn scan(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    assert_eq!(job.kind, "active_scan");
    wait_done(engine, job.id).await
}

#[tokio::test]
async fn each_group_finds_its_bug_and_is_quiet_on_the_safe_twin() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // (vuln path, safe path, rule id, zap alert ref, cwe).
    let cases = [
        (
            "/vuln/header?name=x",
            "/safe/header?name=x",
            "active/crlf-injection",
            "40003",
            113,
        ),
        (
            "/vuln/redirect?url=x",
            "/safe/redirect?url=x",
            "active/external-redirect",
            "20019-1",
            601,
        ),
        ("/vuln/app", "/safe/app", "active/env-file", "40034-1", 215),
        (
            "/vuln/account",
            "/safe/account",
            "active/host-header",
            "100010-1",
            644,
        ),
    ];

    for (vuln, safe, rule, alert_ref, cwe) in cases {
        // The safe twin: no finding.
        let done = scan(&engine, spec(port, safe, rule)).await;
        assert_eq!(done.state, "done", "{rule} on {safe}: {:?}", done.message);
        assert!(done.total > 0, "{rule} on {safe}: no units");
        let safe_f: Vec<_> = active_findings(&engine)
            .into_iter()
            .filter(|f| f.check_id == rule && f.path.starts_with("/safe"))
            .collect();
        assert!(
            safe_f.is_empty(),
            "{rule} false positive on the safe twin: {safe_f:#?}"
        );

        // The vulnerable app: the rule finds its bug.
        let done = scan(&engine, spec(port, vuln, rule)).await;
        assert_eq!(done.state, "done", "{rule} on {vuln}: {:?}", done.message);
        let all = active_findings(&engine);
        let f = all
            .iter()
            .find(|f| f.check_id == rule && f.path.starts_with("/vuln"))
            .unwrap_or_else(|| panic!("{rule} not found on {vuln}: {all:#?}"));
        assert_eq!(f.source, "active");
        assert_eq!(
            f.taxonomy.zap_alert.as_deref(),
            Some(alert_ref),
            "{rule} zap ref"
        );
        assert_eq!(f.taxonomy.cwe, Some(cwe), "{rule} cwe");
        assert_eq!(f.raised_by, "user:tester");
        assert!(f.first_flow_id.is_some(), "{rule}: no evidence flow");
    }
}
