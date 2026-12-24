//! Session profile signers end to end: a local API that checks an HMAC
//! signature over method, path, timestamp and body hash. Replay sends signed
//! with the profile's signer (the body follows), AWS SigV4 headers written
//! into the request, signers and their secrets set by people only and never
//! audited, and the proxy's opt-in re-sign stage signing browser requests to
//! the listed hosts after match-and-replace changed them, leaving other hosts
//! alone.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::agent::{Action, PolicyMode};
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::session::{SessionChange, SessionSel, SessionSigner};
use oxytalon_core::{Engine, MatchKind, RuleDirection, RulePart, RuleSpec, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const KEY: &str = "Sign1ng-Key-Value";
const AWS_SECRET: &str = "wJalrXUtnFEMI-K7MDENG-bPxRfiCYEXAMPLEKEY";

#[derive(Default)]
struct Lab {
    /// Every request the lab saw (head and body).
    seen: Mutex<Vec<String>>,
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// The signature the lab expects: HMAC-SHA256 (hex) over
/// `METHOD\nPATH\nTIMESTAMP\nSHA256(body)`.
fn expected(head: &str, body: &[u8]) -> Option<String> {
    let line = head.lines().next()?;
    let mut words = line.split(' ');
    let method = words.next()?;
    let target = words.next()?;
    let path = target.split('?').next()?;
    let ts = header(head, "x-timestamp")?;
    let text = format!(
        "{method}\n{path}\n{ts}\n{}",
        hex::encode(Sha256::digest(body))
    );
    Some(hex::encode(oxytalon_session::signer::hmac_sha256(
        KEY.as_bytes(),
        text.as_bytes(),
    )))
}

async fn lab() -> (u16, Arc<Lab>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let lab = Arc::new(Lab::default());
    let l = lab.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let l = l.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let len: usize = header(&head, "content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                while buf.len() < head_end + len {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = buf[head_end..].to_vec();
                l.seen
                    .lock()
                    .unwrap()
                    .push(format!("{head}{}", String::from_utf8_lossy(&body)));
                let ok = match (header(&head, "x-signature"), expected(&head, &body)) {
                    (Some(got), Some(want)) => got == want,
                    _ => false,
                };
                let (status, text) = if ok {
                    ("200 OK", "signed")
                } else {
                    ("401 Unauthorized", "bad signature")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, lab)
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

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn hmac_signer() -> SessionSigner {
    serde_json::from_str(
        r#"{"type":"hmac","parts":["method","path","timestamp","body_sha256"],
            "header":"X-Signature","timestamp_header":"X-Timestamp"}"#,
    )
    .unwrap()
}

fn secret(e: &Engine, profile: &str, name: &str, value: &str) {
    e.change_session(
        &me(),
        profile,
        SessionChange::SetSecret {
            name: name.into(),
            value: Some(value.into()),
        },
    )
    .unwrap();
}

fn raw_session(e: &Engine, port: u16, name: &str, request: &str) -> String {
    e.create_replay_session(
        &me(),
        Some(name),
        ReplaySource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: request.as_bytes().to_vec(),
            sni: None,
            http_version: None,
        },
    )
    .unwrap()
    .name
}

fn opts(session: &str) -> ReplaySendOptions {
    ReplaySendOptions {
        transform: false,
        update_content_length: false,
        timeout: Some(Duration::from_secs(5)),
        max_bytes: 0,
        session: Some(SessionSel::named(session)),
        settings: None,
    }
}

#[tokio::test]
async fn replay_sends_are_signed_and_the_body_counts() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.change_session(&me(), "signed", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "signed",
        SessionChange::SetSigner(Some(hmac_signer())),
    )
    .unwrap();

    let get = raw_session(
        &e,
        port,
        "get",
        "GET /api/items?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    // No key yet: sent as it is, unsigned.
    let r = e.send_replay(&me(), &get, opts("signed")).await.unwrap();
    assert_eq!(r.flow.status, Some(401));
    assert!(!lab.seen.lock().unwrap()[0].contains("X-Signature"));

    secret(&e, "signed", "signing_key", KEY);
    let r = e.send_replay(&me(), &get, opts("signed")).await.unwrap();
    assert_eq!(r.flow.status, Some(200), "{:?}", lab.seen.lock().unwrap());

    // A body is signed as sent.
    let post = raw_session(
        &e,
        port,
        "post",
        "POST /api/items HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"name\":1}\n",
    );
    let r = e.send_replay(&me(), &post, opts("signed")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    // The flow keeps the request before signing and says it was signed.
    let d = e.get_flow(r.flow.id, 0, 0).unwrap();
    assert!(d.original_request.is_some());
    let hooks = serde_json::to_string(&d.flow.hooks).unwrap();
    assert!(hooks.contains("signed"), "{hooks}");

    // The audit names the signer, never the key.
    let audit = serde_json::to_string(&e.audit(200).unwrap()).unwrap();
    assert!(audit.contains("session.signer.set"));
    assert!(audit.contains("session.secret.set"));
    assert!(!audit.contains(KEY));
    // Nor does the profile.
    let p = serde_json::to_string(&e.get_session("signed").unwrap()).unwrap();
    assert!(!p.contains(KEY));
}

#[tokio::test]
async fn aws_sigv4_headers_are_written_into_the_request() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.change_session(&me(), "aws", SessionChange::Create)
        .unwrap();
    let sg: SessionSigner = serde_json::from_str(
        r#"{"type":"aws_sigv4","access_key_id":"AKIDEXAMPLE","region":"eu-west-1","service":"execute-api"}"#,
    )
    .unwrap();
    e.change_session(&me(), "aws", SessionChange::SetSigner(Some(sg)))
        .unwrap();
    secret(&e, "aws", "aws_secret_key", AWS_SECRET);
    secret(&e, "aws", "aws_session_token", "SESSION-TOKEN-1");
    let s = raw_session(
        &e,
        port,
        "aws-call",
        "GET /prod/items HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    e.send_replay(&me(), &s, opts("aws")).await.unwrap();
    let seen = lab.seen.lock().unwrap().last().cloned().unwrap();
    let auth = header(&seen, "authorization").unwrap();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
        "{seen}"
    );
    assert!(auth.contains("/eu-west-1/execute-api/aws4_request"));
    assert!(auth.contains("SignedHeaders=") && auth.contains("x-amz-security-token"));
    assert!(header(&seen, "x-amz-date").is_some());
    assert_eq!(
        header(&seen, "x-amz-security-token"),
        Some("SESSION-TOKEN-1")
    );
    let audit = serde_json::to_string(&e.audit(200).unwrap()).unwrap();
    assert!(!audit.contains(AWS_SECRET) && !audit.contains("SESSION-TOKEN-1"));
}

#[tokio::test]
async fn only_people_set_signers_and_their_secrets() {
    let (port, _lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.change_session(&me(), "p", SessionChange::Create).unwrap();
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(100))
        .unwrap();
    for change in [
        SessionChange::SetSigner(Some(hmac_signer())),
        SessionChange::SetSigner(None),
        SessionChange::SetResignHosts(vec!["127.0.0.1".into()]),
        SessionChange::SetSecret {
            name: "signing_key".into(),
            value: Some("x".into()),
        },
        SessionChange::SetSecret {
            name: "aws_secret_key".into(),
            value: Some("x".into()),
        },
    ] {
        let err = e
            .perform(
                &bot(),
                Action::SessionChange {
                    profile: "p".into(),
                    change: change.clone(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        let err = e.change_session(&bot(), "p", change).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }
    // Re-sign hosts need a signer; a bad signer is refused.
    let err = e
        .change_session(
            &me(),
            "p",
            SessionChange::SetResignHosts(vec!["127.0.0.1".into()]),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err:?}");
    let bad: SessionSigner = serde_json::from_str(r#"{"type":"hmac","parts":["nope"]}"#).unwrap();
    let err = e
        .change_session(&me(), "p", SessionChange::SetSigner(Some(bad)))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

fn rule(pattern: &str, replacement: &str) -> RuleSpec {
    RuleSpec {
        enabled: true,
        name: "body".into(),
        direction: RuleDirection::Request,
        part: RulePart::Body,
        header_name: None,
        match_kind: MatchKind::Literal,
        pattern: pattern.into(),
        replacement: replacement.into(),
        filter: None,
        update_content_length: true,
        transform: None,
    }
}

async fn through_proxy(proxy: std::net::SocketAddr, request: String) -> String {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn the_proxy_re_signs_requests_to_listed_hosts_after_edits() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.change_session(&me(), "signed", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "signed",
        SessionChange::SetSigner(Some(hmac_signer())),
    )
    .unwrap();
    secret(&e, "signed", "signing_key", KEY);
    e.change_session(
        &me(),
        "signed",
        SessionChange::SetResignHosts(vec!["127.0.0.1".into()]),
    )
    .unwrap();
    e.add_match_replace_rule(&me(), rule("hello", "changed!"))
        .unwrap();
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();

    // A browser request with a stale signature, then edited by a rule: the
    // proxy signs it last, so the API accepts it.
    let req = |host: &str| {
        format!(
            "POST http://{host}:{port}/api/items HTTP/1.1\r\nHost: {host}:{port}\r\nX-Signature: stale\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        )
    };
    let resp = through_proxy(proxy, req("127.0.0.1")).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let seen = lab.seen.lock().unwrap().last().cloned().unwrap();
    assert!(seen.ends_with("changed!"), "{seen}");
    assert_ne!(header(&seen, "x-signature"), Some("stale"));

    // Another host is left alone.
    let resp = through_proxy(proxy, req("localhost")).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    let seen = lab.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(header(&seen, "x-signature"), Some("stale"));

    // Removing the signer stops re-signing.
    e.change_session(&me(), "signed", SessionChange::SetSigner(None))
        .unwrap();
    assert!(
        e.get_session("signed")
            .unwrap()
            .config
            .resign_hosts
            .is_empty()
    );
    let resp = through_proxy(proxy, req("127.0.0.1")).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
}
