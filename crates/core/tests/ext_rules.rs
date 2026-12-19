//! Extension active rules (M4c) end to end: an extension's rule runs in an
//! active scan next to the built-in rules, switched by the same policy; its
//! probes go through the scanner (scope, budget, its own max_requests) and
//! its findings are recorded with the manifest's title and severity.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope, Severity};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The request lines the origin received.
type Seen = Arc<Mutex<Vec<String>>>;

const RULE: &str = "ext:errs/server-error";

fn me() -> Origin {
    Origin::User("tester".into())
}

/// `/vuln` answers 500 when the request holds the rule's payload, `/safe`
/// always 200.
async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Seen::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let status =
                    if line.starts_with("GET /vuln") && line.contains(samples::RULE_PAYLOAD) {
                        "500 Internal Server Error"
                    } else {
                        "200 OK"
                    };
                seen.lock().unwrap().push(line);
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        )
                        .as_bytes(),
                    )
                    .await;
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
    e.set_module_loadable(
        &me(),
        Loadable {
            denied: Default::default(),
            allow_unsigned: true,
        },
    )
    .unwrap();
    e.install_extension(
        &me(),
        &samples::rule_manifest("errs"),
        samples::error_rule().into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&me(), "errs", true).unwrap();
    e
}

/// Only the extension's rule.
fn only_ext_rule() -> Policy {
    let mut p = Policy {
        enabled: false,
        ..Policy::default()
    };
    p.rules.insert(
        RULE.into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    p
}

fn spec(host: &str, port: u16, target: &str) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://{host}:{port}"),
            request: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
            sni: None,
            http_version: None,
        },
        policy: only_ext_rule(),
        points: PointOptions::default(),
        limits: ActiveLimits {
            concurrency: 4,
            rate_per_s: 1000.0,
            max_requests: 1000,
            per_host: 1000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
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

fn findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_rule_finds_the_bug_and_not_the_twin() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Listed with the built-in rules, on under the default policy.
    let rules = e.active_rules().unwrap();
    let r = rules.iter().find(|r| r.id == RULE).expect("listed");
    assert!(r.enabled && !r.intrusive && r.scope == "param", "{r:?}");
    assert_eq!(r.category, "injection");
    assert_eq!(r.alerts, [RULE]);
    // The policy can name it.
    e.set_active_policy(&me(), only_ext_rule()).unwrap();

    let plan = e
        .prepare_active(&spec("127.0.0.1", port, "/vuln?q=1&r=2"))
        .unwrap();
    // Two points, two probes each at most, plus the baseline.
    assert_eq!(plan.estimated_requests, 5);

    let done = scan(&e, spec("127.0.0.1", port, "/vuln?q=1&r=2")).await;
    assert_eq!(done.state, "done", "{done:?}");
    let f = findings(&e);
    assert_eq!(f.len(), 2, "{f:#?}");
    for f in &f {
        assert_eq!(f.check_id, RULE);
        assert_eq!(f.title, "Server error on unexpected input");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.payload.as_deref(), Some(samples::RULE_PAYLOAD));
        assert!(f.evidence.flow_id.is_some(), "{f:?}");
    }
    let mut params: Vec<_> = f.iter().filter_map(|f| f.param.clone()).collect();
    params.sort();
    assert_eq!(params, ["query:q", "query:r"]);
    assert!(
        seen.lock().unwrap().iter().any(|l| l.contains("q=zzext")),
        "{:?}",
        seen.lock().unwrap()
    );

    // The safe twin: probes go out, nothing is found.
    let done = scan(&e, spec("127.0.0.1", port, "/safe?q=1")).await;
    assert_eq!(done.state, "done");
    assert_eq!(findings(&e).len(), 2);

    // Disabled, the rule is gone from the list and a policy naming it is
    // refused.
    e.set_extension_enabled(&me(), "errs", false).unwrap();
    assert!(!e.active_rules().unwrap().iter().any(|r| r.id == RULE));
    assert!(e.set_active_policy(&me(), only_ext_rule()).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_rule_cannot_probe_out_of_scope() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // evil.test resolves to the origin but is denied by scope.
    let done = scan(&e, spec("evil.test", port, "/vuln?q=1")).await;
    assert_eq!(done.state, "done");
    assert!(done.refused >= 1, "{done:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "the origin was contacted");
    assert!(findings(&e).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_scan_with_an_extension_rule_waits_for_approval() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let agent = Origin::Agent("scanner".into());
    let held = match e
        .perform(
            &agent,
            Action::ActiveScanStart(Box::new(spec("127.0.0.1", port, "/vuln?q=1"))),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    // One point: two probes and the baseline.
    assert_eq!(held.cost, 3);
    assert!(held.summary.contains("Server error"), "{}", held.summary);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");
    let decided = e.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    wait_done(&e, id).await;
    let f = findings(&e);
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].raised_by, "agent:scanner");
}
