//! Access-control comparison, end to end: a vulnerable origin with one resource
//! served to everyone (broken) and one that checks the identity (enforced), and
//! an access scan that replays recorded admin flows under a lower-privilege
//! profile. The broken resource is flagged; the enforced one is not.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::access::{AccessSpec, AccessVerdict};
use oxytalon_core::session::{SessionChange, SessionRule, SessionRuleKind};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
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

/// Record an admin `GET path` flow (the privileged identity's request).
fn record(e: &Engine, port: u16, path: &str) -> i64 {
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: role=admin\r\n\r\n");
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: None,
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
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
