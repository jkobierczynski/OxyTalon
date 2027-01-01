//! Access-control comparison, end to end: a vulnerable origin with one resource
//! served to everyone (broken) and one that checks the identity (enforced), and
//! an access scan that replays recorded admin flows under a lower-privilege
//! profile. The broken resource is flagged; the enforced one is not.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::access::{
    AccessSpec, AccessVerdict, HorizontalSpec, IdSwap, VerticalSpec, discover_ids,
};
use oxytalon_core::agent::{Action, PolicyMode};
use oxytalon_core::jobs::JobSource;
use oxytalon_core::session::{SessionChange, SessionRule, SessionRuleKind, Trigger};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// The value of the `role` cookie, if any.
fn role(head: &str) -> String {
    head.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
        .and_then(|l| {
            l.split(':')
                .nth(1)?
                .split(';')
                .find_map(|c| c.trim().strip_prefix("role="))
                .map(str::to_string)
        })
        .unwrap_or_default()
}

/// An origin with two protected areas:
/// - `GET /admin` is served to anyone with any session (broken access control).
/// - `GET /settings` is served only when `role=admin` (enforced; 403 otherwise).
///
/// Returns the port.
async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let r = role(&head);
                let (status, body) = if line.starts_with("GET /admin") {
                    // Served regardless of identity: broken.
                    (
                        200,
                        "<h1>Admin panel</h1><p>registered users: alice, bob, carlos</p>",
                    )
                } else if line.starts_with("GET /settings") {
                    if r == "admin" {
                        (
                            200,
                            "<h1>Settings</h1><p>danger zone: delete everything</p>",
                        )
                    } else {
                        (403, "Forbidden")
                    }
                } else {
                    (404, "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// An origin for the horizontal and vertical checks:
/// - `GET /api/orders/{id}`: served to any signed-in identity (broken; the id
///   is never checked against the caller).
/// - `GET /api/notes/{id}`: served only to `role=admin` (enforced).
/// - `GET /admin`: only to `role=admin`, but `POST /admin` serves the same
///   body to anyone (the method is not checked; broken).
async fn idor_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let r = role(&head);
                let id = path.rsplit('/').next().unwrap_or("").to_string();
                let (status, body) = if path.starts_with("/api/orders/") {
                    if r.is_empty() {
                        (403, "sign in".to_string())
                    } else {
                        // Broken: the object is served whatever the id, to
                        // whoever asks, as long as they have a session.
                        (
                            200,
                            format!("order {id}: item 7, total 42.00, buyer listed"),
                        )
                    }
                } else if path.starts_with("/api/notes/") {
                    if r == "admin" {
                        (200, "note: internal passwords rotate nightly".to_string())
                    } else {
                        (403, "Forbidden".to_string())
                    }
                } else if path == "/admin" {
                    if method == "POST" {
                        // Broken: same resource over the unchecked verb.
                        (
                            200,
                            "admin panel metrics: 42 sessions, 3 alerts".to_string(),
                        )
                    } else if r == "admin" {
                        (
                            200,
                            "admin panel metrics: 42 sessions, 3 alerts".to_string(),
                        )
                    } else {
                        (403, "Forbidden".to_string())
                    }
                } else {
                    (404, "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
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
        Resolver::System,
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

/// Record a `GET path` flow with the admin role cookie.
fn record(e: &Engine, port: u16, path: &str) -> i64 {
    record_as(e, port, "GET", path, "role=admin")
}

/// Record a flow with an explicit method and Cookie header.
fn record_as(e: &Engine, port: u16, method: &str, path: &str, cookie: &str) -> i64 {
    let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n\r\n");
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: None,
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: None,
        status: None,
        started_ms: 1,
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaying_admin_flows_as_a_lower_role_flags_only_the_broken_one() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // A lower-privilege identity: it rewrites the `role` cookie to "user".
    e.change_session(&me(), "user", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "user",
        SessionChange::SetVariable {
            name: "role".into(),
            value: Some("user".into()),
        },
    )
    .unwrap();
    e.change_session(
        &me(),
        "user",
        SessionChange::AddRule(
            SessionRule::parse_spec(SessionRuleKind::Inject, "role=cookie:role").unwrap(),
        ),
    )
    .unwrap();

    let admin = record(&e, port, "/admin");
    let settings = record(&e, port, "/settings");

    let report = e
        .access_scan(
            &me(),
            AccessSpec {
                flows: vec![admin, settings],
                profiles: vec!["user".into()],
                baseline_profile: None,
                similarity: 0.0,
                expect_denied: false,
            },
        )
        .await
        .unwrap();

    // The broken /admin resource is flagged; /settings is enforced.
    assert_eq!(report.findings, 1, "{:#?}", report.comparisons);
    let admin_c = report
        .comparisons
        .iter()
        .find(|c| c.flow_id == admin)
        .unwrap();
    assert!(
        matches!(admin_c.verdict, AccessVerdict::SameResource { .. }),
        "admin: {:?}",
        admin_c.verdict
    );
    let settings_c = report
        .comparisons
        .iter()
        .find(|c| c.flow_id == settings)
        .unwrap();
    assert_eq!(settings_c.verdict, AccessVerdict::Enforced);

    // The finding is recorded under the access source.
    let found = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACCESS.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].check_id, "access/broken-access-control");
    assert_eq!(found[0].param.as_deref(), Some("user"));
    // Not told the user should be denied: equal identities may share the
    // page, so the match is Low and unconfirmed.
    assert_eq!(found[0].severity, oxytalon_model::Severity::Low);
    assert_eq!(found[0].confidence, oxytalon_model::Confidence::Low);
    assert!(found[0].title.contains("unconfirmed"), "{}", found[0].title);
    assert_eq!(found[0].tier, oxytalon_model::Tier::Tentative);

    // Told the user should be denied: the same finding is raised to High.
    let again = e
        .access_scan(
            &me(),
            AccessSpec {
                flows: vec![admin],
                profiles: vec!["user".into()],
                baseline_profile: None,
                similarity: 0.0,
                expect_denied: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(again.findings, 0, "the same finding, not a new one");
    let found = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACCESS.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, oxytalon_model::Severity::High);
    assert_eq!(found[0].title, "Broken access control");
    // The expectation is the evidence: likely, with both scans in the
    // finding's history.
    assert_eq!(found[0].tier, oxytalon_model::Tier::Likely);
    let v = e.finding(found[0].id).unwrap().verifications;
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|v| v.verifier == "access-expectation"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_profile_is_an_error() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let admin = record(&e, port, "/admin");
    let err = e
        .access_scan(
            &me(),
            AccessSpec {
                flows: vec![admin],
                profiles: vec!["ghost".into()],
                baseline_profile: None,
                similarity: 0.0,
                expect_denied: false,
            },
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("ghost"), "{}", err.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_builtin_unauthenticated_identity_replays_without_credentials() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let admin = record(&e, port, "/admin");
    let settings = record(&e, port, "/settings");

    let report = e
        .access_scan(
            &me(),
            AccessSpec {
                flows: vec![admin, settings],
                profiles: vec!["unauthenticated".into()],
                baseline_profile: None,
                similarity: 0.0,
                expect_denied: false,
            },
        )
        .await
        .unwrap();

    // /admin is served to anyone: flagged for the anonymous identity.
    // /settings without a session is a plain 403: enforced.
    let admin_c = report
        .comparisons
        .iter()
        .find(|c| c.flow_id == admin)
        .unwrap();
    assert!(
        matches!(admin_c.verdict, AccessVerdict::SameResource { .. }),
        "admin: {:?}",
        admin_c.verdict
    );
    let settings_c = report
        .comparisons
        .iter()
        .find(|c| c.flow_id == settings)
        .unwrap();
    assert_eq!(settings_c.verdict, AccessVerdict::Enforced);
    assert_eq!(report.findings, 1, "{:#?}", report.comparisons);

    // The finding names the built-in identity, and the recorded replay's
    // request really went out without the Cookie header.
    let found = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACCESS.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].param.as_deref(), Some("unauthenticated"));
    let replay = e.get_flow(admin_c.test_flow_id.unwrap(), 0, 0).unwrap();
    let head = String::from_utf8_lossy(&replay.flow.request.head).to_ascii_lowercase();
    assert!(!head.contains("cookie:"), "{head}");
}

#[test]
fn strip_credentials_removes_only_credential_headers() {
    use oxytalon_core::access::strip_credentials;

    // HTTP/1.x: both headers go, everything else stays byte for byte.
    let req = b"GET /admin HTTP/1.1\r\nHost: h\r\nCookie: role=admin\r\nAccept: */*\r\n\
           Authorization: Bearer tok\r\nX-Trace: 1\r\n\r\nbody";
    let out = strip_credentials(req);
    let text = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(
        text,
        "GET /admin HTTP/1.1\r\nHost: h\r\nAccept: */*\r\nX-Trace: 1\r\n\r\nbody"
    );

    // Case-insensitive, bare-LF messages, and headers that only look like it.
    let req = b"GET / HTTP/1.1\nCOOKIE: a\nauthorization: b\nX-Cookieworld: 1\n\n";
    let text = String::from_utf8_lossy(&strip_credentials(req)).into_owned();
    assert_eq!(text, "GET / HTTP/1.1\nX-Cookieworld: 1\n\n");

    // HTTP/2 capture format and a message with no credentials at all.
    let h2 = b":method: GET\r\n:path: /\r\ncookie: a=1\r\n\r\n";
    let text = String::from_utf8_lossy(&strip_credentials(h2)).into_owned();
    assert_eq!(text, ":method: GET\r\n:path: /\r\n\r\n");
    let plain = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    assert_eq!(strip_credentials(plain), plain.to_vec());
}

/// A "user" profile (role cookie rewritten to `user`), as the existing tests use.
fn user_profile(e: &Engine) {
    e.change_session(&me(), "user", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "user",
        SessionChange::SetVariable {
            name: "role".into(),
            value: Some("user".into()),
        },
    )
    .unwrap();
    e.change_session(
        &me(),
        "user",
        SessionChange::AddRule(
            SessionRule::parse_spec(SessionRuleKind::Inject, "role=cookie:role").unwrap(),
        ),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_horizontal_swap_replays_other_identities_object_ids() {
    let port = idor_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    user_profile(&e);

    // Each identity's own request, mined for the other's ids.
    let admins_order = record(&e, port, "/api/orders/101");
    let users_order = record_as(&e, port, "GET", "/api/orders/202", "role=user");
    let admins_note = record(&e, port, "/api/notes/404");
    let users_note = record_as(&e, port, "GET", "/api/notes/505", "role=user");

    // Sanity: the discovery sees the path id in both requests.
    let ids = discover_ids(b"GET /api/orders/101 HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(ids.len(), 1, "{ids:?}");
    assert_eq!(ids[0].value, "101");

    let report = e
        .horizontal_scan(
            &me(),
            HorizontalSpec {
                flow_id: admins_order,
                swaps: vec![IdSwap {
                    profile: "user".into(),
                    source_flows: vec![users_order],
                }],
                similarity: 0.5,
            },
        )
        .await
        .unwrap();

    assert_eq!(report.findings, 1, "{:#?}", report.comparisons);
    let c = &report.comparisons[0];
    assert_eq!(c.slot, "path segment 3");
    assert_eq!(c.was, "101");
    assert_eq!(c.with, "202");
    assert!(
        matches!(c.verdict, AccessVerdict::SameResource { .. }),
        "{:?}",
        c.verdict
    );

    // The enforced route: swapping the same id there is stopped.
    let safe = e
        .horizontal_scan(
            &me(),
            HorizontalSpec {
                flow_id: admins_note,
                swaps: vec![IdSwap {
                    profile: "user".into(),
                    source_flows: vec![users_note],
                }],
                similarity: 0.0,
            },
        )
        .await
        .unwrap();
    assert_eq!(safe.findings, 0, "{:#?}", safe.comparisons);
    assert_eq!(safe.comparisons[0].verdict, AccessVerdict::Enforced);

    // The finding is recorded with the identity that received the object.
    let found = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACCESS.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].check_id, "access/horizontal-idor");
    assert_eq!(found[0].param.as_deref(), Some("user"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vertical_check_flags_an_unchecked_method_for_a_lower_identity() {
    let port = idor_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    user_profile(&e);

    // The admin's GET; the origin serves POST to anyone (the bug).
    let admin_get = record(&e, port, "/admin");

    let report = e
        .vertical_scan(
            &me(),
            VerticalSpec {
                flow_id: admin_get,
                profiles: vec!["user".into()],
                methods: vec!["POST".into()],
                similarity: 0.0,
                expect_denied: true,
            },
        )
        .await
        .unwrap();

    // The route itself is enforced for the user; the verb swap is not.
    assert_eq!(report.comparisons.len(), 2, "{:#?}", report.comparisons);
    let route = report
        .comparisons
        .iter()
        .find(|c| c.method == "route")
        .unwrap();
    assert_eq!(route.verdict, AccessVerdict::Enforced);
    let swap = report
        .comparisons
        .iter()
        .find(|c| c.method == "POST")
        .unwrap();
    assert!(
        matches!(swap.verdict, AccessVerdict::SameResource { .. }),
        "{:?}",
        swap.verdict
    );
    assert_eq!(report.findings, 1);

    let found = e
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACCESS.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].check_id, "access/vertical-escalation");
    assert_eq!(found[0].param.as_deref(), Some("user"));
    assert_eq!(found[0].severity, oxytalon_model::Severity::High);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_horizontal_scan_without_ids_or_sources_is_an_error() {
    let port = idor_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    user_profile(&e);
    let order = record(&e, port, "/api/orders/101");
    let err = e
        .horizontal_scan(
            &me(),
            HorizontalSpec {
                flow_id: order,
                swaps: vec![IdSwap {
                    profile: "user".into(),
                    source_flows: vec![],
                }],
                similarity: 0.0,
            },
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("no flows"), "{}", err.message);
}

/// The kill switch stops an agent's horizontal scan at once: with agents
/// stopped, the scan aborts before any send and records no access flows.
/// Regression for a scan that kept hammering the target after `agent stop`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_horizontal_scan_stops_at_the_kill_switch() {
    let port = idor_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    user_profile(&e);

    let admins_order = record(&e, port, "/api/orders/101");
    let users_order = record_as(&e, port, "GET", "/api/orders/202", "role=user");

    let agent = Origin::Agent("scanner".into());
    e.stop_agents(&me(), "enough").unwrap();

    let err = e
        .horizontal_scan(
            &agent,
            HorizontalSpec {
                flow_id: admins_order,
                swaps: vec![IdSwap {
                    profile: "user".into(),
                    source_flows: vec![users_order],
                }],
                similarity: 0.5,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("kill switch"), "{}", err.message);

    // Nothing was sent: no scan flows recorded under the access component.
    let sent = e
        .query_flows("component=access", 1000, None, false)
        .unwrap();
    assert!(
        sent.flows.is_empty(),
        "the stopped scan still sent {} flows",
        sent.flows.len()
    );

    // A person is never held by the kill switch: the same scan runs.
    let report = e
        .horizontal_scan(
            &me(),
            HorizontalSpec {
                flow_id: admins_order,
                swaps: vec![IdSwap {
                    profile: "user".into(),
                    source_flows: vec![users_order],
                }],
                similarity: 0.5,
            },
        )
        .await
        .unwrap();
    assert_eq!(report.findings, 1, "{:#?}", report.comparisons);
}

/// A horizontal scan charges the agent budget for every candidate id it will
/// replay, times each swap profile's before-macro steps (re-run on each send).
/// Regression for a scan that charged one per source flow and ignored macros.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_horizontal_scan_budgets_its_candidates_and_macros() {
    let port = idor_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    user_profile(&e);

    let admins_order = record(&e, port, "/api/orders/101");
    let users_order = record_as(&e, port, "GET", "/api/orders/202", "role=user");

    // Give the lower identity one before-macro (one step), so each candidate
    // send costs the swap (1) plus the macro step (1).
    e.change_session(
        &me(),
        "user",
        SessionChange::AddMacro {
            name: "login".into(),
            trigger: Trigger::Before,
            steps: vec![JobSource::Flow(users_order)],
            extract: vec![],
        },
    )
    .unwrap();

    let spec = HorizontalSpec {
        flow_id: admins_order,
        swaps: vec![IdSwap {
            profile: "user".into(),
            source_flows: vec![users_order],
        }],
        similarity: 0.5,
    };

    // One baseline, one candidate id, the macro step per candidate = 3.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(2))
        .unwrap();
    let agent = Origin::Agent("scanner".into());
    let err = e
        .perform(&agent, Action::HorizontalScan(Box::new(spec.clone())))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("plans 3 requests"), "{}", err.message);

    // With room for all three, the scan is admitted and runs.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(100))
        .unwrap();
    e.perform(&agent, Action::HorizontalScan(Box::new(spec)))
        .await
        .unwrap();
}
