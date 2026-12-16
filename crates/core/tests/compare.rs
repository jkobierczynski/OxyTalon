//! The Comparer end to end: an origin with an IDOR (any logged-in user gets
//! alice's order), an enforced endpoint, and responses that carry dynamic
//! values (request ids, timestamps). Replaying under identities shows the
//! IDOR as "equivalent" and the enforced endpoint as "different"; stored
//! flows compare without sending anything.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_compare::{Aspect, Verdict};
use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::compare::{CompareOptions, IdentitySpec};
use oxytalon_core::jobs::JobSource;
use oxytalon_core::session::{SessionChange, SessionRule, SessionRuleKind};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// The `user` cookie, if any.
fn user(head: &str) -> Option<String> {
    head.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
        .and_then(|l| {
            l[7..]
                .split(';')
                .find_map(|p| p.trim().strip_prefix("user=").map(str::to_string))
        })
}

async fn origin() -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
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
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let who = user(&head);
                let order = format!(
                    r#"{{"order":{{"id":17,"owner":"alice","total":40}},"requestId":"{:08x}-1111-2222-3333-{:012x}","at":"2026-12-07T10:00:{:02}Z"}}"#,
                    n,
                    n,
                    n % 60
                );
                let (status, body) = match (path.as_str(), who.as_deref()) {
                    (_, None) => (401, r#"{"error":"login required"}"#.to_string()),
                    // Broken: any logged-in user gets alice's order.
                    ("/api/orders/17", Some(_)) => (200, order),
                    // Enforced: only alice.
                    ("/api/secure/17", Some("alice")) => (200, order),
                    ("/api/secure/17", Some(_)) => (403, r#"{"error":"forbidden"}"#.to_string()),
                    _ => (404, "{}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nX-Request-Id: r{n}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    // bob: the `user` cookie rewritten to bob.
    e.change_session(&me(), "bob", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "bob",
        SessionChange::SetVariable {
            name: "user".into(),
            value: Some("bob".into()),
        },
    )
    .unwrap();
    e.change_session(
        &me(),
        "bob",
        SessionChange::AddRule(
            SessionRule::parse_spec(SessionRuleKind::Inject, "user=cookie:user").unwrap(),
        ),
    )
    .unwrap();
    e
}

fn spec(port: u16, path: &str) -> IdentitySpec {
    IdentitySpec {
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: user=alice\r\n\r\n"
            )
            .into_bytes(),
            sni: None,
            http_version: None,
        },
        identities: vec!["bob".into(), "unauthenticated".into()],
        baseline: None,
        repeat: 1,
        options: CompareOptions::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identities_show_an_idor_and_an_enforced_endpoint() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Broken: bob gets the same order; only the request id, timestamp and
    // X-Request-Id differ.
    let r = e
        .compare_identities(&me(), spec(port, "/api/orders/17"))
        .await
        .unwrap();
    assert_eq!(r.mode, "identities");
    assert!(
        r.target.starts_with("GET http://127.0.0.1:"),
        "{}",
        r.target
    );
    let labels: Vec<&str> = r.rows.iter().map(|x| x.label.as_str()).collect();
    assert_eq!(labels, ["as captured", "bob", "unauthenticated"]);
    assert_eq!(r.rows[0].status, Some(200));
    assert!(r.rows[0].comparison.is_none());
    let bob = r.rows[1].comparison.as_ref().unwrap();
    assert_eq!(bob.verdict, Verdict::Equivalent, "{}", bob.summary);
    assert!(bob.masked.contains_key("uuid") && bob.masked.contains_key("timestamp"));
    let anon = r.rows[2].comparison.as_ref().unwrap();
    assert_eq!(anon.verdict, Verdict::Different);
    assert!(anon.differs.contains(&Aspect::Status));
    assert_eq!(r.rows[2].status, Some(401));
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    assert!(
        r.rows.iter().all(|x| x.flow_ids.len() == 1),
        "each exchange recorded"
    );

    // Enforced: bob is refused.
    let mut s = spec(port, "/api/secure/17");
    s.identities = vec!["bob".into()];
    s.repeat = 3;
    let r = e.compare_identities(&me(), s).await.unwrap();
    assert_eq!(r.rows[1].status, Some(403));
    assert_eq!(r.rows[1].flow_ids.len(), 3);
    assert_eq!(r.rows[1].times_ms.len(), 3);
    assert!(r.rows[1].median_ms.is_some());
    let c = r.rows[1].comparison.as_ref().unwrap();
    assert_eq!(c.verdict, Verdict::Different);
    assert!(c.summary.contains("status 200 → 403"), "{}", c.summary);

    // Stored flows: alice's response and bob's refusal compare again,
    // without sending anything.
    let before = seen.load(Ordering::SeqCst);
    let ids = [r.rows[0].flow_ids[0], r.rows[1].flow_ids[0]];
    let f = e.compare_flows(&ids, CompareOptions::default()).unwrap();
    assert_eq!(f.mode, "flows");
    assert_eq!(f.rows[0].label, format!("flow #{}", ids[0]));
    assert_eq!(
        f.rows[1].comparison.as_ref().unwrap().verdict,
        Verdict::Different
    );
    assert_eq!(seen.load(Ordering::SeqCst), before);

    // Bad specs are refused before sending.
    let mut s = spec(port, "/api/orders/17");
    s.identities.clear();
    assert!(e.compare_identities(&me(), s).await.is_err());
    let mut s = spec(port, "/api/orders/17");
    s.repeat = 0;
    assert!(e.compare_identities(&me(), s).await.is_err());
    let mut s = spec(port, "/api/orders/17");
    s.options.ignore_patterns = vec!["(".into()];
    assert!(e.compare_identities(&me(), s).await.is_err());
    let mut s = spec(port, "/api/orders/17");
    s.identities = vec!["nobody".into()];
    assert!(
        e.compare_identities(&me(), s).await.is_err(),
        "unknown profile"
    );
    assert!(
        e.compare_flows(&ids[..1], CompareOptions::default())
            .is_err()
    );
}

/// Record a flow with a response, as if captured.
fn stored(e: &Engine, path: &str, body: &str, ms: i64) -> i64 {
    let req = format!("POST {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    let head =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Mon, 07 Dec 2026 10:00:00 GMT\r\n\r\n";
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "shop.test".into(),
        port: 443,
        ip: None,
        http_version: HttpVersion::Http11,
        method: "POST".into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: head.as_bytes().to_vec(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: 1,
        ttfb_ms: Some(ms),
        duration_ms: Some(ms),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

#[tokio::test]
async fn stored_flows_show_username_enumeration() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), 1);
    let page = |msg: &str| {
        format!(
            r#"<html><body><form><input type="hidden" name="csrf" value="{}"></form><p class="msg">{msg}</p></body></html>"#,
            msg.len()
        )
    };
    let invalid = stored(&e, "/login", &page("Invalid username"), 20);
    let invalid2 = stored(&e, "/login", &page("Invalid username"), 25);
    let valid = stored(&e, "/login", &page("Incorrect password"), 1400);
    let r = e
        .compare_flows(&[invalid, invalid2, valid], CompareOptions::default())
        .unwrap();
    assert_eq!(r.rows.len(), 3);
    assert_eq!(
        r.rows[1].comparison.as_ref().unwrap().verdict,
        Verdict::Identical
    );
    let c = r.rows[2].comparison.as_ref().unwrap();
    assert_eq!(c.verdict, Verdict::Different);
    assert!(c.differs.contains(&Aspect::Body) && c.differs.contains(&Aspect::Timing));
    let s = c.structure.as_ref().unwrap();
    assert!(s.same_shape);
    assert_eq!(s.value_changes, 1, "{s:#?}");
    assert_eq!(s.ignored, 1, "the CSRF value");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_comparison_waits_for_approval() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let mut s = spec(port, "/api/orders/17");
    s.repeat = 2;
    let held = match e
        .perform(
            &Origin::Agent("cmp".into()),
            Action::CompareIdentities(Box::new(s)),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "compare.identities");
    assert_eq!(held.cost, 6, "3 identities × 2");
    assert!(
        held.summary.contains("bob, unauthenticated"),
        "{}",
        held.summary
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    let outcome = e.approve(&me(), held.id).await.unwrap().outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    assert_eq!(outcome.result["rows"].as_array().unwrap().len(), 3);
    assert_eq!(seen.load(Ordering::SeqCst), 6);
}
