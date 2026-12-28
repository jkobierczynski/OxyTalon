//! A workflow's `finding` step with evidence, end to end (WP5). The lab
//! serves its user list at `/admin` without a login; its safe twin sends
//! the browser to the login page. One workflow checks the page and records
//! a finding with manual steps, more flows, a proof, its own verification
//! and a screenshot of the page; the twin raises nothing. Modes: `create`
//! refuses a finding that exists, `update` one that does not, and a bad
//! proof stores nothing.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope, Tier};
use oxytalon_net::Resolver;
use oxytalon_scan::report::Format;
use oxytalon_store::{FindingFilter, Store};
use oxytalon_workflow::RunStatus;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// `/admin` lists the users (the safe twin redirects to `/login`); other
/// paths are a plain page.
async fn origin(safe: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                let (status, extra, body) = if target.starts_with("/admin") && !safe {
                    (
                        "200 OK",
                        "",
                        "<html><body><h1>User list</h1><ul><li>ann</li><li>bob</li></ul></body></html>",
                    )
                } else if target.starts_with("/admin") {
                    ("302 Found", "Location: /login\r\n", "")
                } else {
                    ("200 OK", "", "<html><body>home</body></html>")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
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

/// The check: fetch `/` and `/admin`; when the user list shows, record it.
fn check(mode: &str, reproduction: &str) -> Value {
    json!({
        "name": "admin-open",
        "max_sends": 2,
        "steps": [
            {"op": "send", "request": "GET / HTTP/1.1\r\nHost: {{target}}\r\n\r\n", "into": "home"},
            {"op": "send", "request": "GET /admin HTTP/1.1\r\nHost: {{target}}\r\n\r\n", "into": "reply"},
            {"op": "stop", "if": {"not": {"var": "reply.body", "contains": "User list"}}},
            {"op": "finding", "check": "admin", "title": "Admin page without login",
             "severity": "high", "flow": "reply", "mode": mode,
             "evidence": "User list",
             "flows": "{{home.flow}}",
             "steps": ["Open {{target}}/admin with no session cookie", "The user list is shown"],
             "reproduction": reproduction,
             "verified": "confirmed",
             "screenshot": "reply",
             "into": "f"},
            {"op": "output", "value": "{{f.id}} {{f.tier}} {{f.new}}"}
        ]
    })
}

const PROOF: &str = r#"{"kind":{"kind":"content","signature":"User list"},"target":"/admin"}"#;

async fn run(e: &Arc<Engine>, port: u16, wf: Value) -> oxytalon_core::workflows::WorkflowRun {
    e.run_workflow(
        &me(),
        WorkflowRunSpec {
            definition: Some(wf),
            url: Some(format!("http://127.0.0.1:{port}")),
            ..WorkflowRunSpec::default()
        },
    )
    .await
    .unwrap()
}

fn workflow_findings(e: &Engine) -> Vec<oxytalon_store::Finding> {
    e.findings(&FindingFilter {
        source: Some("workflow".into()),
        ..FindingFilter::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finding_step_records_steps_proof_verification_and_a_screenshot() {
    let vuln = origin(false).await;
    let safe = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[vuln, safe]);
    let browser = oxytalon_cdp::find(None).is_ok();
    if !browser && std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_some() {
        panic!("no browser found and OXYTALON_REQUIRE_BROWSER is set");
    }

    let r = run(&e, vuln, check("create", PROOF)).await;
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    let found = workflow_findings(&e);
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.check_id, "workflow/admin-open/admin");
    // Its own verification made it confirmed, recorded by the workflow.
    assert_eq!(f.tier, Tier::Confirmed);
    let out = String::from_utf8(r.report.output.clone().unwrap()).unwrap();
    assert_eq!(out, format!("{} confirmed true", f.id));
    let detail = e.finding(f.id).unwrap();
    let v = &detail.verifications[0];
    assert_eq!(v.verifier, "workflow:admin-open");
    assert_eq!(v.outcome.as_str(), "confirmed");
    // Both flows are occurrences.
    assert_eq!(f.occurrences, 2, "{f:?}");
    // Steps and the proof come back as the reproduction.
    let rep = e.reproduction(f.id, true).unwrap();
    assert_eq!(rep.kind, "content");
    assert_eq!(
        rep.steps,
        [
            format!("Open http://127.0.0.1:{vuln}/admin with no session cookie"),
            "The user list is shown".to_string()
        ]
    );
    // The screenshot, when a browser is there; else the run says why.
    let shots = &r.findings[0].attachments;
    if browser {
        assert_eq!(shots.len(), 1, "{:?}", r.findings);
        assert_eq!(rep.attachments.len(), 1);
        let a = e
            .finding_attachment_json(&oxytalon_core::reproduce::FindingAttachmentReq {
                id: shots[0],
                include_credentials: false,
            })
            .unwrap();
        assert_eq!(a["attachment"]["media_type"], "image/png");
        assert_eq!(a["attachment"]["kind"], "screenshot");
        assert!(
            a["data"].as_str().unwrap().starts_with("iVBORw0KGgo"),
            "a PNG"
        );
        let html = e
            .report(&me(), Format::Html, &FindingFilter::default(), Tier::Likely)
            .unwrap()
            .content;
        assert!(html.contains("<img src=\"data:image/png;base64,iVBORw0KGgo"));
    } else {
        assert!(shots.is_empty());
        assert!(
            r.findings[0].notes[0].starts_with("screenshot not taken"),
            "{:?}",
            r.findings
        );
    }
    let md = e
        .report(
            &me(),
            Format::Markdown,
            &FindingFilter::default(),
            Tier::Likely,
        )
        .unwrap()
        .content;
    assert!(md.contains("The user list is shown"), "{md}");
    // The run's audit entry lists the attachments.
    let audit = e.audit(50).unwrap();
    let entry = audit
        .iter()
        .find(|a| a.action == "workflow.run")
        .expect("audited");
    assert_eq!(entry.args["findings"], json!([f.id]));
    assert_eq!(
        entry.args["attachments"].as_array().unwrap().len(),
        shots.len()
    );

    // Mode create refuses a finding that exists; nothing more is stored.
    let r = run(&e, vuln, check("create", PROOF)).await;
    assert!(
        matches!(&r.report.status, RunStatus::Failed { error, .. } if error.contains("already exists")),
        "{:?}",
        r.report.status
    );
    // Upsert and update add to it.
    let r = run(&e, vuln, check("update", PROOF)).await;
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    assert!(String::from_utf8_lossy(r.report.output.as_deref().unwrap()).ends_with("false"));
    assert_eq!(workflow_findings(&e).len(), 1);

    // The safe twin: the check stops, nothing is raised.
    let r = run(&e, safe, check("upsert", PROOF)).await;
    assert_eq!(r.report.status, RunStatus::Completed, "{:?}", r.report);
    assert!(r.findings.is_empty());
    assert_eq!(workflow_findings(&e).len(), 1);

    // An update of a finding that does not exist fails; so does a bad proof,
    // and neither stores anything.
    let update = json!({"name": "admin-open", "max_sends": 1, "steps": [
        {"op": "send", "request": "GET / HTTP/1.1\r\nHost: {{target}}\r\n\r\n", "into": "home"},
        {"op": "finding", "check": "other", "title": "t", "mode": "update"}]});
    let r = run(&e, safe, update).await;
    assert!(
        matches!(&r.report.status, RunStatus::Failed { error, .. } if error.contains("no finding to update")),
        "{:?}",
        r.report.status
    );
    let bad = check(
        "upsert",
        r#"{"kind":{"kind":"boolean","true_template":"x"}}"#,
    );
    let other = origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let e2 = engine(dir2.path(), &[other]);
    let r = run(&e2, other, bad).await;
    assert!(
        matches!(&r.report.status, RunStatus::Failed { error, .. } if error.contains("reproduction")),
        "{:?}",
        r.report.status
    );
    assert!(workflow_findings(&e2).is_empty());
    assert_eq!(workflow_findings(&e).len(), 1);
}
