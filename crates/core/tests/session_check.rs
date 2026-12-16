//! The session check end to end: a local origin with a login, a page that
//! says who is logged in, and a server-side logout. The check finds the
//! profile logged out, the login macro logs it in again, sends then keep
//! working without logging in each time; agents run checks with approval.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::jobs::JobSource;
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::session::{CheckSpec, SessionChange, SessionCheckExpect, SessionSel, Trigger};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct Lab {
    next: AtomicU64,
    live: Mutex<HashSet<String>>,
    logins: AtomicU64,
    checks: AtomicU64,
}

impl Lab {
    /// Log every session out on the server.
    fn logout_all(&self) {
        self.live.lock().unwrap().clear();
    }
}

fn cookie(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("cookie:"))
        .flat_map(|l| l[7..].split(';'))
        .find_map(|p| {
            let (k, v) = p.split_once('=')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
}

/// `POST /login` starts a session (`sid` cookie). `GET /me` answers 200
/// "Logged in" with a live session, else 302 to /login. `GET /data`
/// answers 200 with a live session, else 401.
async fn lab() -> (u16, Arc<Lab>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let lab = Arc::new(Lab::default());
    let s = lab.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let lab = s.clone();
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
                let head = String::from_utf8_lossy(&buf).into_owned();
                let line = head.lines().next().unwrap_or_default().to_string();
                let live =
                    cookie(&head, "sid").is_some_and(|s| lab.live.lock().unwrap().contains(&s));
                let (status, extra, text) = if line.starts_with("POST /login") {
                    lab.logins.fetch_add(1, Ordering::SeqCst);
                    let sid = format!("S{}", lab.next.fetch_add(1, Ordering::SeqCst));
                    lab.live.lock().unwrap().insert(sid.clone());
                    (200, format!("Set-Cookie: sid={sid}; Path=/\r\n"), "welcome")
                } else if line.starts_with("GET /me") {
                    lab.checks.fetch_add(1, Ordering::SeqCst);
                    if live {
                        (200, String::new(), "Logged in")
                    } else {
                        (302, "Location: /login\r\n".to_string(), "")
                    }
                } else if line.starts_with("GET /data") {
                    if live {
                        (200, String::new(), "secret data")
                    } else {
                        (401, String::new(), "log in first")
                    }
                } else {
                    (404, String::new(), "")
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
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

fn raw(port: u16, request: &str) -> JobSource {
    JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: request.as_bytes().to_vec(),
        sni: None,
        http_version: None,
    }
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

fn check(port: u16, every: u32, login: &str) -> SessionChange {
    SessionChange::SetCheck(Some(Box::new(CheckSpec {
        step: raw(port, "GET /me HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        expect: SessionCheckExpect::LoggedIn,
        statuses: vec![200],
        pattern: Some("Logged in".into()),
        every,
        login: login.into(),
    })))
}

/// A profile with a manual login macro and a session check.
fn profile(e: &Engine, port: u16, name: &str, every: u32) {
    e.change_session(&me(), name, SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::AddMacro {
            name: "login".into(),
            trigger: Trigger::Manual,
            steps: vec![raw(
                port,
                "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
            )],
            extract: Vec::new(),
        },
    )
    .unwrap();
    e.change_session(&me(), name, check(port, every, "login"))
        .unwrap();
}

#[tokio::test]
async fn the_check_logs_in_again_when_the_session_is_gone() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, "alice", 1);
    let p = e.get_session("alice").unwrap();
    let c = p.config.check.as_ref().unwrap();
    assert!(c.step.request.starts_with(b"GET /me"));
    assert_eq!(c.login, "login");
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "session.check.set")
    );

    // By hand: logged out (no cookie yet), then logged in again.
    let r = e
        .run_session_check(&me(), "alice", false, None)
        .await
        .unwrap();
    assert_eq!(r.logged_in, Some(false));
    assert_eq!(r.status, Some(302));
    assert!(!r.relogged_in);
    assert_eq!(lab.logins.load(Ordering::SeqCst), 0);
    let r = e
        .run_session_check(&me(), "alice", true, None)
        .await
        .unwrap();
    assert_eq!(r.logged_in, Some(false));
    assert!(r.relogged_in);
    assert_eq!(r.logged_in_after, Some(true));
    assert_eq!(r.steps.len(), 1);
    assert_eq!(lab.logins.load(Ordering::SeqCst), 1);
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "session.check.run")
    );
    let check_flow = e.get_flow(r.flow_id.unwrap(), 0, 0).unwrap();
    assert!(check_flow.flow.hooks.iter().any(|h| h.action == "check"));

    // Sends: the check runs before each (every 1) and finds the session
    // alive, so no new login.
    let data = e
        .create_replay_session(
            &me(),
            Some("data"),
            ReplaySource::Raw {
                url: format!("http://127.0.0.1:{port}"),
                request: b"GET /data HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            },
        )
        .unwrap()
        .name;
    for _ in 0..3 {
        let r = e.send_replay(&me(), &data, opts("alice")).await.unwrap();
        assert_eq!(r.flow.status, Some(200));
    }
    assert_eq!(lab.logins.load(Ordering::SeqCst), 1);

    // The server ends the session: the next check says so, the macro logs
    // in again and the request goes out logged in.
    lab.logout_all();
    let r = e.send_replay(&me(), &data, opts("alice")).await.unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert_eq!(lab.logins.load(Ordering::SeqCst), 2);
    let roles: Vec<String> = e
        .session_flow_links(r.flow.id)
        .unwrap()
        .into_iter()
        .map(|l| l.role)
        .collect();
    assert_eq!(roles, ["check", "macro"]);
}

#[tokio::test]
async fn every_n_spaces_the_checks_and_a_zero_never_checks_by_itself() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, "bob", 3);
    let data = e
        .create_replay_session(
            &me(),
            Some("data"),
            ReplaySource::Raw {
                url: format!("http://127.0.0.1:{port}"),
                request: b"GET /data HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            },
        )
        .unwrap()
        .name;
    for _ in 0..7 {
        e.send_replay(&me(), &data, opts("bob")).await.unwrap();
    }
    // Before requests 1, 4 and 7.
    assert_eq!(lab.checks.load(Ordering::SeqCst), 3);
    assert_eq!(lab.logins.load(Ordering::SeqCst), 1);

    e.change_session(&me(), "bob", check(port, 0, "login"))
        .unwrap();
    for _ in 0..3 {
        e.send_replay(&me(), &data, opts("bob")).await.unwrap();
    }
    assert_eq!(lab.checks.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn the_check_needs_its_login_macro_and_agents_need_approval() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, "carol", 0);

    // A check naming a macro the profile does not have, and removing the
    // check's macro, are refused.
    let err = e
        .change_session(&me(), "carol", check(port, 0, "nope"))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    let err = e
        .change_session(&me(), "carol", SessionChange::RemoveMacro("login".into()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{}", err.message);
    // A profile without a check has none to run.
    e.change_session(&me(), "dave", SessionChange::Create)
        .unwrap();
    assert_eq!(
        e.run_session_check(&me(), "dave", false, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // An agent's check run waits for a person, who sees every request.
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::SessionCheckRun {
                profile: "carol".into(),
                relogin: true,
                snapshot: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("an agent's check waits for approval");
    };
    assert_eq!(a.cost, 3, "the check, the login step and the check again");
    let labels: Vec<&str> = a.extra_requests.iter().map(|r| r.label.as_str()).collect();
    assert_eq!(labels, ["session check", "macro login step 1"]);
    assert_eq!(lab.checks.load(Ordering::SeqCst), 0, "nothing sent yet");
    let done = e.approve(&me(), a.id).await.unwrap();
    let o = done.outcome.unwrap();
    assert!(o.ok, "{}", o.message);
    assert_eq!(lab.checks.load(Ordering::SeqCst), 2);
    assert_eq!(lab.logins.load(Ordering::SeqCst), 1);

    // Setting a check is a change: held for an agent too.
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::SessionChange {
                profile: "carol".into(),
                change: check(port, 5, "login"),
            },
        )
        .await
        .unwrap()
    else {
        panic!("an agent's check change waits for approval");
    };
    assert_eq!(a.action, "session.check.set");
    assert_eq!(a.extra_requests[0].label, "session check");
}
