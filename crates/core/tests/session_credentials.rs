//! Session profile credentials end to end: a local OAuth 2 authorization
//! server and API. Client-credentials tokens fetched once for many
//! concurrent sends, kept and renewed with the issued refresh token when the
//! API refuses one, token requests recorded masked (or as sent, or not at
//! all), static credentials, scope on the token endpoint, and secrets that
//! only people set and nobody reads back.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use oxytalon_core::agent::{Action, PolicyMode};
use oxytalon_core::jobs::{
    Attack, FuzzSpec, JobLimits, JobResultQuery, JobSource, Markers, PayloadSet, PointSpec,
};
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::session::{SessionChange, SessionCredential, SessionSel};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CLIENT_SECRET: &str = "s3cret-Client-Value";

#[derive(Default)]
struct Lab {
    next: AtomicU64,
    /// Token requests by grant.
    grants: Mutex<Vec<String>>,
    /// The valid access token and the refresh token that may be used.
    access: Mutex<Option<String>>,
    refresh: Mutex<Option<String>>,
    /// expires_in of issued tokens.
    expires_in: AtomicU64,
    api_ok: AtomicU64,
    api_refused: AtomicU64,
    /// Every request the lab saw (head and body), to check what reached it.
    seen: Mutex<Vec<String>>,
    slow_tokens: AtomicBool,
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn form(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

async fn lab() -> (u16, Arc<Lab>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let lab = Arc::new(Lab::default());
    lab.expires_in.store(3600, Ordering::SeqCst);
    let s = lab.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let lab = s.clone();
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
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                lab.seen.lock().unwrap().push(format!("{head}{body}"));
                let line = head.lines().next().unwrap_or_default().to_string();
                let (status, text) = if line.starts_with("POST /oauth/token") {
                    if lab.slow_tokens.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    let grant = form(&body, "grant_type").unwrap_or_default();
                    lab.grants.lock().unwrap().push(grant.clone());
                    let basic = format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD
                            .encode(format!("app:{CLIENT_SECRET}"))
                    );
                    let client_ok = header(&head, "authorization") == Some(basic.as_str());
                    let grant_ok = match grant.as_str() {
                        "client_credentials" => true,
                        "refresh_token" => {
                            let mut r = lab.refresh.lock().unwrap();
                            let ok = r.is_some() && form(&body, "refresh_token") == *r;
                            if ok {
                                *r = None;
                            }
                            ok
                        }
                        _ => false,
                    };
                    if client_ok && grant_ok {
                        let n = lab.next.fetch_add(1, Ordering::SeqCst);
                        let (at, rt) = (format!("AT-{n}-xyz"), format!("RT-{n}-xyz"));
                        *lab.access.lock().unwrap() = Some(at.clone());
                        *lab.refresh.lock().unwrap() = Some(rt.clone());
                        (
                            200,
                            format!(
                                r#"{{"access_token":"{at}","token_type":"Bearer","expires_in":{},"refresh_token":"{rt}","scope":"api"}}"#,
                                lab.expires_in.load(Ordering::SeqCst)
                            ),
                        )
                    } else {
                        (400, r#"{"error":"invalid_grant"}"#.to_string())
                    }
                } else if line.starts_with("GET /api") {
                    let want = lab
                        .access
                        .lock()
                        .unwrap()
                        .clone()
                        .map(|t| format!("Bearer {t}"));
                    if want.is_some() && header(&head, "authorization") == want.as_deref() {
                        lab.api_ok.fetch_add(1, Ordering::SeqCst);
                        (200, "data".to_string())
                    } else {
                        lab.api_refused.fetch_add(1, Ordering::SeqCst);
                        (401, "unauthorized".to_string())
                    }
                } else if line.starts_with("GET /key") {
                    if header(&head, "x-api-key") == Some("K-1") {
                        (200, "keyed".to_string())
                    } else {
                        (401, "no key".to_string())
                    }
                } else {
                    (404, "nothing".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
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

fn oauth(port: u16, extra: &str) -> SessionCredential {
    serde_json::from_str(&format!(
        r#"{{"type":"oauth2","grant":"client_credentials","token_url":"http://127.0.0.1:{port}/oauth/token","client_id":"app","scope":"api"{extra}}}"#
    ))
    .unwrap()
}

/// A profile with a credential and the client secret.
fn profile(e: &Engine, name: &str, cred: SessionCredential) {
    e.change_session(&me(), name, SessionChange::Create)
        .unwrap();
    e.change_session(&me(), name, SessionChange::SetCredential(Some(cred)))
        .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::SetSecret {
            name: "client_secret".into(),
            value: Some(CLIENT_SECRET.into()),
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

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "job {id} hangs");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn flow_text(e: &Engine, id: i64) -> (String, String) {
    let d = e.get_flow(id, 0, 0).unwrap();
    let req = [d.request.head.data.clone(), d.request.body.data.clone()].concat();
    let resp = d
        .response
        .map(|r| [r.head.data, r.body.data].concat())
        .unwrap_or_default();
    (
        String::from_utf8_lossy(&req).into_owned(),
        String::from_utf8_lossy(&resp).into_owned(),
    )
}

const API: &str = "GET /api HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

#[tokio::test]
async fn one_token_serves_concurrent_sends_and_its_request_is_masked() {
    let (port, lab) = lab().await;
    lab.slow_tokens.store(true, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, "api", oauth(port, ""));

    let spec = FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: "GET /api?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                .as_bytes()
                .to_vec(),
            sni: None,
            http_version: None,
        },
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list(
            (0..20).map(|i| format!("{i}").into_bytes()),
        )],
        limits: JobLimits {
            rate_per_s: 1000.0,
            concurrency: 4,
            ..JobLimits::default()
        },
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: Some(SessionSel::named("api")),
        payload_workflow: None,
        ws: None,
    };
    let job = e.start_fuzz(&me(), spec).unwrap();
    let job = wait_done(&e, job.id).await;
    assert_eq!((job.state.as_str(), job.sent, job.errors), ("done", 20, 0));
    let page = e
        .job_results(
            job.id,
            JobResultQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(page.results.iter().all(|r| r.status == Some(200)));
    assert_eq!(lab.api_ok.load(Ordering::SeqCst), 20);
    // Single flight: one token request for twenty concurrent sends.
    assert_eq!(*lab.grants.lock().unwrap(), ["client_credentials"]);

    // All of it belongs to the job, the token request too, so nothing is
    // left for the list of what was sent outside jobs.
    let sends = || e.sends(Default::default()).unwrap().runs;
    assert_eq!(sends(), []);
    raw_session(&e, port, "by-hand", "GET /api HTTP/1.1\r\nHost: x\r\n\r\n");
    e.send_replay(&me(), "by-hand", opts("api")).await.unwrap();
    let runs = sends();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!((runs[0].kind.as_str(), runs[0].requests), ("replay", 1));

    // The token request is recorded, linked, with the secret and the
    // issued tokens masked.
    let mut token_flows = Vec::new();
    for r in &page.results {
        for l in e.session_flow_links(r.flow_id.unwrap()).unwrap() {
            if l.role == "token" {
                token_flows.push(l.flow_id);
            }
        }
    }
    assert_eq!(token_flows.len(), 1, "linked to the send that fetched it");
    let (req, resp) = flow_text(&e, token_flows[0]);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("app:{CLIENT_SECRET}"));
    assert!(
        req.contains("Authorization: Basic «secret:client_secret»"),
        "{req}"
    );
    assert!(!req.contains(&basic) && !req.contains(CLIENT_SECRET));
    assert!(
        req.contains("grant_type=client_credentials&scope=api"),
        "{req}"
    );
    assert!(
        resp.contains(r#""access_token":"«token:access»""#),
        "{resp}"
    );
    assert!(
        !resp.contains("AT-0-xyz") && !resp.contains("RT-0-xyz"),
        "{resp}"
    );
    // The lab did get the real secret.
    assert!(lab.seen.lock().unwrap().iter().any(|s| s.contains(&basic)));

    // Shown: secret names and token details, never values.
    let p = e.get_session("api").unwrap();
    assert_eq!(p.secrets, ["client_secret"]);
    assert!(p.has_token);
    let t = p.state.token.clone().unwrap();
    assert_eq!(
        (t.generation, t.scope.as_deref(), t.has_refresh),
        (1, Some("api"), true)
    );
    let shown = serde_json::to_string(&p).unwrap();
    assert!(
        !shown.contains(CLIENT_SECRET) && !shown.contains("AT-0"),
        "{shown}"
    );
    // The audit log names the secret, never its value.
    let audit = serde_json::to_string(&e.audit(200).unwrap()).unwrap();
    assert!(audit.contains("session.secret.set") && audit.contains("session.credential.set"));
    assert!(!audit.contains(CLIENT_SECRET) && !audit.contains("AT-0"));
}

#[tokio::test]
async fn a_refused_token_is_renewed_with_the_refresh_token_and_sent_again() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, "api", oauth(port, ""));
    let s = raw_session(&e, port, "api-call", API);

    let r = e.send_replay(&me(), &s, opts("api")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    // The server forgets the token: the next send gets a 401, renews with
    // the issued refresh token and goes again.
    *lab.access.lock().unwrap() = Some("revoked".into());
    let r = e.send_replay(&me(), &s, opts("api")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert_eq!(
        *lab.grants.lock().unwrap(),
        ["client_credentials", "refresh_token"]
    );
    let links = e.session_flow_links(r.flow.id).unwrap();
    let roles: Vec<&str> = links.iter().map(|l| l.role.as_str()).collect();
    assert_eq!(roles, ["attempt", "token"], "{links:?}");
    let attempt = e.get_flow(links[0].flow_id, 0, 0).unwrap();
    assert_eq!(attempt.flow.status, Some(401));
    let (req, _) = flow_text(&e, links[1].flow_id);
    assert!(
        req.contains("refresh_token=«secret:refresh_token»"),
        "{req}"
    );
    assert!(!req.contains("RT-0-xyz"));
    assert_eq!(
        e.get_session("api")
            .unwrap()
            .state
            .token
            .unwrap()
            .generation,
        2
    );

    // A refresh token the server no longer takes: back to the grant.
    *lab.refresh.lock().unwrap() = None;
    *lab.access.lock().unwrap() = Some("revoked".into());
    let r = e.send_replay(&me(), &s, opts("api")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert_eq!(
        *lab.grants.lock().unwrap(),
        [
            "client_credentials",
            "refresh_token",
            "refresh_token",
            "client_credentials"
        ]
    );

    // Tokens about to expire are renewed before the send.
    lab.expires_in.store(5, Ordering::SeqCst);
    e.change_session(&bot(), "api", SessionChange::ClearToken)
        .unwrap();
    assert!(!e.get_session("api").unwrap().has_token);
    lab.grants.lock().unwrap().clear();
    for _ in 0..2 {
        let r = e.send_replay(&me(), &s, opts("api")).await.unwrap();
        assert_eq!(r.flow.status, Some(200));
    }
    assert_eq!(
        *lab.grants.lock().unwrap(),
        ["client_credentials", "refresh_token"],
        "5 s is within the 30 s margin: the second send renews before it goes"
    );
}

#[tokio::test]
async fn token_requests_are_kept_as_the_profile_says() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let s = raw_session(&e, port, "api-call", API);

    profile(&e, "as-sent", oauth(port, r#","record":"as_sent""#));
    let r = e.send_replay(&me(), &s, opts("as-sent")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    let links = e.session_flow_links(r.flow.id).unwrap();
    assert_eq!(links.len(), 1);
    let (req, resp) = flow_text(&e, links[0].flow_id);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("app:{CLIENT_SECRET}"));
    assert!(req.contains(&basic), "{req}");
    assert!(resp.contains("AT-0-xyz"));

    profile(&e, "unrecorded", oauth(port, r#","record":"none""#));
    let count = |e: &Engine| e.query_flows("", 1000, None, false).unwrap().flows.len();
    let before = count(&e);
    let r = e.send_replay(&me(), &s, opts("unrecorded")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert!(e.session_flow_links(r.flow.id).unwrap().is_empty());
    assert_eq!(count(&e), before + 1, "only the main flow");
    assert_eq!(lab.grants.lock().unwrap().len(), 2);
}

/// With the key of the stored secrets away, a profile's request is not sent
/// without its credential.
#[tokio::test]
async fn a_profile_whose_secret_cannot_be_read_sends_nothing() {
    let (port, _lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let key = keys.path().join("secret.key");
    e.use_key_file(&key).unwrap();
    profile(&e, "keyed", {
        serde_json::from_str(r#"{"type":"api_key","location":"header","name":"X-Api-Key"}"#)
            .unwrap()
    });
    let set = SessionChange::SetSecret {
        name: "api_key".into(),
        value: Some("K-1".into()),
    };
    e.change_session(&me(), "keyed", set).unwrap();
    let get = "GET /key HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let s = raw_session(&e, port, "key-call", get);
    let used = || {
        let list = e.stored_secrets().unwrap();
        let s = list.into_iter().find(|s| s.secret.name == "api_key");
        s.unwrap().used_ms
    };
    let flows = || e.query_flows("", 1000, None, false).unwrap().flows.len();
    assert_eq!(used(), None);

    e.use_key_file(&keys.path().join("not-there")).unwrap();
    let err = e.send_replay(&me(), &s, opts("keyed")).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains("keyed"), "{err}");
    assert_eq!((flows(), used()), (0, None));

    e.use_key_file(&key).unwrap();
    let r = e.send_replay(&me(), &s, opts("keyed")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert!(used().is_some());
}

#[tokio::test]
async fn static_credentials_scope_and_who_may_set_secrets() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // An API key in a header.
    e.change_session(&me(), "keyed", SessionChange::Create)
        .unwrap();
    let key: SessionCredential =
        serde_json::from_str(r#"{"type":"api_key","location":"header","name":"X-Api-Key"}"#)
            .unwrap();
    e.change_session(&me(), "keyed", SessionChange::SetCredential(Some(key)))
        .unwrap();
    let s = raw_session(
        &e,
        port,
        "key-call",
        "GET /key HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let r = e.send_replay(&me(), &s, opts("keyed")).await.unwrap();
    assert_eq!(r.flow.status, Some(401), "no secret yet: sent without");
    e.change_session(
        &me(),
        "keyed",
        SessionChange::SetSecret {
            name: "api_key".into(),
            value: Some("K-1".into()),
        },
    )
    .unwrap();
    let r = e.send_replay(&me(), &s, opts("keyed")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));

    // Agents may neither set a credential nor a secret, directly or
    // through an approval.
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(100))
        .unwrap();
    for change in [
        SessionChange::SetSecret {
            name: "api_key".into(),
            value: Some("x".into()),
        },
        SessionChange::SetCredential(None),
    ] {
        let err = e
            .perform(
                &bot(),
                Action::SessionChange {
                    profile: "keyed".into(),
                    change: change.clone(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        let err = e.change_session(&bot(), "keyed", change).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }
    assert_eq!(
        e.fetch_session_token(&bot(), "keyed")
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    // Unknown secret names and bad values are refused.
    for (name, value) in [("@access_token", "x"), ("nope", "x"), ("api_key", "a\r\nb")] {
        let err = e
            .change_session(
                &me(),
                "keyed",
                SessionChange::SetSecret {
                    name: name.into(),
                    value: Some(value.into()),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{name}");
    }

    // A token endpoint out of scope is never contacted.
    profile(&e, "far", oauth(port + 1, ""));
    let s = raw_session(&e, port, "api-call", API);
    let err = e.send_replay(&me(), &s, opts("far")).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::OutOfScope, "{err:?}");
    assert!(lab.grants.lock().unwrap().is_empty());
    assert_eq!(
        lab.api_ok.load(Ordering::SeqCst) + lab.api_refused.load(Ordering::SeqCst),
        0
    );

    // A person can test the token; a wrong secret says what went wrong.
    profile(&e, "test", oauth(port, ""));
    let p = e.fetch_session_token(&me(), "test").await.unwrap();
    assert!(p.has_token);
    e.change_session(
        &me(),
        "test",
        SessionChange::SetSecret {
            name: "client_secret".into(),
            value: Some("wrong".into()),
        },
    )
    .unwrap();
    let err = e.fetch_session_token(&me(), "test").await.unwrap_err();
    assert!(err.message.contains("invalid_grant"), "{}", err.message);
    // The rotated refresh token was tried first, then the grant.
    let t = e.get_session("test").unwrap().state.token.unwrap();
    assert!(t.last_error.unwrap().contains("invalid_grant"));
    let audit = serde_json::to_string(&e.audit(200).unwrap()).unwrap();
    assert!(audit.contains("session.token.fetch"));
    assert!(!audit.contains("K-1") && !audit.contains(CLIENT_SECRET));
}
