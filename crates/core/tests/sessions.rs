//! Session handling end to end: a local origin that hands out a session
//! cookie and a fresh CSRF token per page view, and rejects missing session
//! cookies and reused or unknown tokens. Replay, fuzz jobs and races with a
//! session profile; macros before every request and on a 403; flows linked;
//! agents' approvals showing the macro requests; scope on macro steps.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::jobs::{
    Attack, FuzzSpec, JobLimits, JobResultQuery, JobSource, Markers, PayloadSet, PointSpec,
    RaceSpec,
};
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::session::{SessionChange, SessionRule, SessionRuleKind, SessionSel, Trigger};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct Lab {
    next: AtomicU64,
    /// Valid, unused tokens per session.
    tokens: Mutex<HashMap<String, HashSet<String>>>,
    page_views: AtomicU64,
    changed: AtomicU64,
    rejected: AtomicU64,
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

fn form(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

/// `GET /login`: a session cookie (new when the request has none or an
/// unknown one) and a page with a fresh single-use CSRF token.
/// `POST /change-email` needs the session cookie and one of its unused
/// tokens; anything else is 403. `GET /other`: 200, no checks.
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
                let line = head.lines().next().unwrap_or_default().to_string();
                let session = cookie(&head, "session");
                if line.starts_with("GET /login") {
                    // A slow login page: concurrent sends' macros overlap
                    // unless the engine runs them one at a time.
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                let (status, set_cookie, text) = if line.starts_with("GET /login") {
                    lab.page_views.fetch_add(1, Ordering::SeqCst);
                    let mut tokens = lab.tokens.lock().unwrap();
                    let (sid, fresh) = match session.filter(|s| tokens.contains_key(s)) {
                        Some(s) => (s, false),
                        None => {
                            let s = format!("S{}", lab.next.fetch_add(1, Ordering::SeqCst));
                            tokens.insert(s.clone(), HashSet::new());
                            (s, true)
                        }
                    };
                    let token = format!("T{}x", lab.next.fetch_add(1, Ordering::SeqCst));
                    tokens.get_mut(&sid).unwrap().insert(token.clone());
                    (
                        200,
                        fresh.then(|| format!("session={sid}; Path=/; HttpOnly")),
                        format!(
                            "<html><form method=post action=/change-email><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input name=email></form></html>"
                        ),
                    )
                } else if line.starts_with("POST /change-email") {
                    let mut tokens = lab.tokens.lock().unwrap();
                    let ok = match (session, form(&body, "csrf")) {
                        (Some(s), Some(t)) => tokens.get_mut(&s).is_some_and(|set| set.remove(&t)),
                        _ => false,
                    };
                    if ok {
                        lab.changed.fetch_add(1, Ordering::SeqCst);
                        (
                            200,
                            None,
                            format!(
                                "email changed: {}",
                                form(&body, "email").unwrap_or_default()
                            ),
                        )
                    } else {
                        lab.rejected.fetch_add(1, Ordering::SeqCst);
                        (
                            403,
                            None,
                            "invalid or missing CSRF token or session".to_string(),
                        )
                    }
                } else {
                    (200, None, "other".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    set_cookie
                        .map(|c| format!("Set-Cookie: {c}\r\n"))
                        .unwrap_or_default(),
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

const CHANGE: &str = "POST /change-email HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\nemail=a%40b.test&csrf=OLDTOKEN";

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

fn rule(kind: SessionRuleKind, spec: &str) -> SessionRule {
    SessionRule::parse_spec(kind, spec).unwrap()
}

/// A profile: GET /login before every request (extract the token), inject
/// it into the body.
fn csrf_profile(e: &Engine, name: &str, login: &str, trigger: Trigger) {
    e.change_session(&me(), name, SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::AddRule(rule(SessionRuleKind::Inject, "csrf=body:csrf")),
    )
    .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::AddMacro {
            name: "login".into(),
            trigger,
            steps: vec![JobSource::Session(login.into())],
            extract: vec![rule(SessionRuleKind::Extract, "csrf=form:csrf")],
        },
    )
    .unwrap();
}

fn opts(session: Option<&str>) -> ReplaySendOptions {
    ReplaySendOptions {
        transform: false,
        update_content_length: false,
        timeout: Some(Duration::from_secs(5)),
        max_bytes: 0,
        session: session.map(SessionSel::named),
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

#[tokio::test]
async fn replay_with_a_session_gets_a_fresh_token_every_time() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let change = raw_session(&e, port, "change", CHANGE);

    // Without a session: no cookie, a stale token. Refused every time.
    for _ in 0..2 {
        let r = e.send_replay(&me(), &change, opts(None)).await.unwrap();
        assert_eq!(r.flow.status, Some(403));
    }

    csrf_profile(&e, "lab", &login, Trigger::Before);
    let mut mains = Vec::new();
    for i in 0..3 {
        let r = e
            .send_replay(&me(), &change, opts(Some("lab")))
            .await
            .unwrap();
        assert_eq!(r.flow.status, Some(200), "send {i}");
        assert_eq!(r.session_flows.len(), 1);
        mains.push((r.flow.id, r.session_flows[0]));
    }
    assert_eq!(lab.changed.load(Ordering::SeqCst), 3);
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 3);

    // The main flow: sent with the cookie and the fresh token; the session
    // bytes kept as the original; Content-Length fixed; hook notes.
    let (main, step) = mains[2];
    let d = e.get_flow(main, 0, 0).unwrap();
    let sent = [d.request.head.data.clone(), d.request.body.data.clone()].concat();
    let sent = String::from_utf8(sent).unwrap();
    let token = e.get_session("lab").unwrap().state.vars["csrf"]
        .value
        .clone();
    let body = format!("email=a%40b.test&csrf={token}");
    assert_eq!(
        sent,
        format!(
            "POST /change-email HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nCookie: session=S0\r\n\r\n{body}",
            body.len()
        )
    );
    let original = d.original_request.as_ref().expect("original kept");
    assert!(String::from_utf8_lossy(&original.head.data).contains("Content-Length: 30"));
    assert_eq!(original.body.data, b"email=a%40b.test&csrf=OLDTOKEN");
    let hooks: Vec<_> = d
        .flow
        .hooks
        .iter()
        .filter(|h| h.stage == "session")
        .collect();
    assert_eq!(hooks.len(), 1, "{:?}", d.flow.hooks);
    let note = hooks[0].detail.as_deref().unwrap();
    assert!(
        note.contains("ran macro login") && note.contains("inject csrf into body:csrf"),
        "{note}"
    );

    // The macro step: recorded, linked, its own hook note, the jar's cookie.
    let s = e.get_flow(step, 0, 0).unwrap();
    assert_eq!(s.flow.origin, me());
    assert!(s.request.head.data.starts_with(b"GET /login HTTP/1.1"));
    assert!(String::from_utf8_lossy(&s.request.head.data).contains("Cookie: session=S0"));
    assert!(s.flow.hooks.iter().any(|h| h.action == "macro_step"));
    let links = e.session_flow_links(main).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(
        (links[0].flow_id, links[0].main_flow_id),
        (step, Some(main))
    );
    assert_eq!(links[0].role, "macro");
    assert_eq!(links[0].macro_name.as_deref(), Some("login"));

    // Audited: the send names the profile and the macro flows.
    let audit = e.audit(200).unwrap();
    let last = audit
        .iter()
        .rev()
        .find(|a| a.action == "replay.send")
        .unwrap();
    assert_eq!(last.args["profile"], "lab");
    assert_eq!(last.args["session_flows"][0], step);
    for a in ["session.create", "session.rule.add", "session.macro.add"] {
        assert!(audit.iter().any(|x| x.action == a), "{a}");
    }
    // State survives a reopen of the profile view.
    let p = e.get_session("lab").unwrap();
    assert_eq!(p.state.requests, 3);
    assert_eq!(p.state.jar.cookies.len(), 1);
    e.verify_audit().unwrap();
}

#[tokio::test]
async fn fuzz_job_requests_each_get_a_fresh_token() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    csrf_profile(&e, "lab", &login, Trigger::Before);
    let payloads: Vec<Vec<u8>> = (0..20).map(|i| format!("u{i}").into_bytes()).collect();
    let spec = FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: "POST /change-email HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\nemail=§x§&csrf=OLDTOKEN"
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
        sets: vec![PayloadSet::list(payloads)],
        limits: JobLimits {
            rate_per_s: 1000.0,
            concurrency: 4,
            ..JobLimits::default()
        },
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: Some(SessionSel::named("lab")),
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
    assert_eq!(page.results.len(), 20);
    assert!(
        page.results.iter().all(|r| r.status == Some(200)),
        "{:?}",
        page.results.iter().map(|r| r.status).collect::<Vec<_>>()
    );
    assert_eq!(lab.changed.load(Ordering::SeqCst), 20);
    assert_eq!(lab.rejected.load(Ordering::SeqCst), 0);
    // Each main request has its own macro flow.
    for r in &page.results {
        let main = r.flow_id.unwrap();
        let links = e.session_flow_links(main).unwrap();
        assert_eq!(links.len(), 1, "flow {main}");
    }
    assert!(job.config["session"] == "lab");
}

#[tokio::test]
async fn on_403_the_macro_runs_and_the_request_is_sent_once_more() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let change = raw_session(&e, port, "change", CHANGE);
    csrf_profile(
        &e,
        "retry",
        &login,
        Trigger::parse("on-status:403").unwrap(),
    );

    // First send: no cookie, stale token: 403, macro, retry: 200.
    let r = e
        .send_replay(&me(), &change, opts(Some("retry")))
        .await
        .unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert_eq!(r.session_flows.len(), 2, "attempt and macro step");
    let links = e.session_flow_links(r.flow.id).unwrap();
    let roles: Vec<&str> = links.iter().map(|l| l.role.as_str()).collect();
    assert_eq!(roles, ["attempt", "macro"]);
    let attempt = e.get_flow(links[0].flow_id, 0, 0).unwrap();
    assert_eq!(attempt.flow.status, Some(403));
    assert!(attempt.flow.hooks.iter().any(|h| h.action == "retried"));
    assert_eq!(lab.rejected.load(Ordering::SeqCst), 1);

    // The token was used; the next send's first attempt fails again and is
    // retried once: never more than once.
    let r = e
        .send_replay(&me(), &change, opts(Some("retry")))
        .await
        .unwrap();
    assert_eq!(r.flow.status, Some(200));
    assert_eq!(lab.rejected.load(Ordering::SeqCst), 2);
    assert_eq!(lab.changed.load(Ordering::SeqCst), 2);

    // A macro that cannot fix it: the retry also fails, and stops there.
    e.change_session(&me(), "retry", SessionChange::RemoveRule(1))
        .unwrap();
    let r = e
        .send_replay(&me(), &change, opts(Some("retry")))
        .await
        .unwrap();
    assert_eq!(r.flow.status, Some(403));
    assert_eq!(lab.rejected.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn macro_test_run_and_every_n() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let other = raw_session(
        &e,
        port,
        "other",
        "GET /other HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    csrf_profile(&e, "every", &login, Trigger::Every { n: 3 });

    let run = e
        .run_session_macro(&me(), "every", "login", None)
        .await
        .unwrap();
    assert_eq!(run.steps.len(), 1);
    assert_eq!(run.steps[0].status, Some(200));
    assert_eq!(run.extracted.len(), 1);
    assert_eq!(run.extracted[0].variable, "csrf");
    assert_eq!(run.extracted[0].flow_id, run.steps[0].flow_id);
    assert_eq!(run.session.state.vars["csrf"].value, run.extracted[0].value);
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "session.macro.run")
    );

    // every:3 runs before requests 1, 4, 7.
    for _ in 0..7 {
        e.send_replay(&me(), &other, opts(Some("every")))
            .await
            .unwrap();
    }
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 1 + 3);
    assert_eq!(
        e.run_session_macro(&me(), "every", "nope", None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn a_race_with_a_session_shares_one_token() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    csrf_profile(&e, "lab", &login, Trigger::Before);
    let race = RaceSpec {
        transform: false,
        source: JobSource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: CHANGE.as_bytes().to_vec(),
            sni: None,
            http_version: None,
        },
        count: 5,
        markers: Markers::default(),
        payloads: None,
        update_content_length: false,
        timeout_ms: 5000,
        session: Some(SessionSel::named("lab")),
    };
    let job = e.start_race(&me(), race).unwrap();
    let job = wait_done(&e, job.id).await;
    assert_eq!((job.state.as_str(), job.sent), ("done", 5));
    // One macro run; the single-use token works exactly once.
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 1);
    assert_eq!(lab.changed.load(Ordering::SeqCst), 1);
    assert_eq!(lab.rejected.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn agents_see_the_macro_in_one_approval_and_pay_for_it() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let login = raw_session(
        &e,
        port,
        "login-page",
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let change = raw_session(&e, port, "change", CHANGE);
    csrf_profile(&e, "lab", &login, Trigger::Before);
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100))
        .unwrap();

    let send = || Action::ReplaySend {
        session: change.clone(),
        opts: opts(Some("lab")),
        snapshot: None,
    };
    let Performed::Pending(a) = e.perform(&bot(), send()).await.unwrap() else {
        panic!("an agent's send waits for approval");
    };
    assert_eq!(a.cost, 2, "the main request and one macro step");
    assert_eq!(a.extra_requests.len(), 1);
    assert!(a.extra_requests[0].label.contains("macro login"));
    assert!(
        a.extra_requests[0]
            .request
            .starts_with(b"GET /login HTTP/1.1")
    );
    assert!(a.summary.contains("session profile lab"), "{}", a.summary);
    assert_eq!(a.args["session"]["macros"][0]["name"], "login");
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 0, "nothing sent yet");

    // The profile changes after the request: the approved send still runs
    // the macro the person saw.
    e.change_session(&me(), "lab", SessionChange::RemoveMacro("login".into()))
        .unwrap();
    let done = e.approve(&me(), a.id).await.unwrap();
    let o = done.outcome.unwrap();
    assert!(o.ok, "{}", o.message);
    assert_eq!(o.result["flow"]["status"], 200);
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 1);
    assert_eq!(e.agent_policy().usage, [("agent:bot".to_string(), 2)]);
    let flow = e.get_flow(o.flow_id.unwrap(), 0, 0).unwrap();
    assert_eq!(flow.flow.origin, bot());
    let links = e.session_flow_links(flow.flow.id.0).unwrap();
    assert_eq!(
        e.get_flow(links[0].flow_id, 0, 0).unwrap().flow.origin,
        bot()
    );

    // Changing a profile is a state change: held too, then applied.
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::SessionChange {
                profile: "lab".into(),
                change: SessionChange::AddRule(rule(SessionRuleKind::Inject, "csrf=header:X-CSRF")),
            },
        )
        .await
        .unwrap()
    else {
        panic!("an agent's profile change waits for approval");
    };
    assert_eq!(a.action, "session.rule.add");
    assert_eq!(e.get_session("lab").unwrap().config.rules.len(), 1);
    let done = e.approve(&me(), a.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    assert_eq!(e.get_session("lab").unwrap().config.rules.len(), 2);

    // Budget: a fuzz job's cost includes a macro step per request.
    csrf_profile(&e, "lab2", &login, Trigger::Before);
    e.set_agent_policy(&me(), Some(PolicyMode::Auto), Some(29))
        .unwrap();
    let spec = FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Session(change.clone()),
        points: PointSpec::Auto(Vec::new()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list((0..7).map(|i| vec![b'a' + i]))],
        limits: JobLimits::default(),
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: Some(SessionSel::named("lab2")),
        payload_workflow: None,
        ws: None,
    };
    // 2 points x 7 payloads = 14 requests, + 14 macro steps = 28 > 29 - 2 used.
    let err = e
        .perform(&bot(), Action::FuzzStart(Box::new(spec)))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("28"), "{}", err.message);
}

#[tokio::test]
async fn macro_steps_are_scope_checked() {
    let (port, lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // A macro step to 127.0.0.2: out of scope.
    let outside = e
        .create_replay_session(
            &me(),
            Some("outside"),
            ReplaySource::Raw {
                url: format!("http://127.0.0.2:{port}"),
                request: b"GET /login HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            },
        )
        .unwrap();
    let change = raw_session(&e, port, "change", CHANGE);
    csrf_profile(&e, "bad", &outside.name, Trigger::Before);
    let err = e
        .send_replay(&me(), &change, opts(Some("bad")))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OutOfScope);
    assert!(
        err.message.contains("macro login step 1 was refused"),
        "{}",
        err.message
    );
    // Nothing reached the target; the refused step is recorded; the send audited.
    assert_eq!(lab.page_views.load(Ordering::SeqCst), 0);
    assert_eq!(
        lab.changed.load(Ordering::SeqCst) + lab.rejected.load(Ordering::SeqCst),
        0
    );
    let flows = e.query_flows("", 10, None, false).unwrap();
    assert!(
        flows
            .flows
            .iter()
            .any(|f| f.host == "127.0.0.2" && f.error.is_some())
    );
    let audit = e.audit(50).unwrap();
    let a = audit
        .iter()
        .rev()
        .find(|a| a.action == "replay.send")
        .unwrap();
    assert_eq!(a.result, "out_of_scope");
}

#[tokio::test]
async fn tracked_browser_cookies_fill_the_jar() {
    let (port, _lab) = lab().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.change_session(&me(), "browser", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "browser",
        SessionChange::SetTracking(vec!["127.0.0.1".into()]),
    )
    .unwrap();
    let flow = |host: &str, req: &[u8], resp: &[u8], origin: Origin| NewFlow {
        origin,
        scheme: Scheme::Http,
        host: host.into(),
        port,
        ip: None,
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/".into(),
        request: CapturedMessage {
            head: req.to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: resp.to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: 1,
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    };
    e.record_flow(flow(
        "127.0.0.1",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: js=1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nSet-Cookie: session=B1; Path=/\r\n\r\n",
        Origin::Proxy,
    ))
    .unwrap();
    // Other hosts and non-proxy traffic are not tracked.
    e.record_flow(flow(
        "other.test",
        b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nSet-Cookie: x=1\r\n\r\n",
        Origin::Proxy,
    ))
    .unwrap();
    e.record_flow(flow(
        "127.0.0.1",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nSet-Cookie: mine=1\r\n\r\n",
        me(),
    ))
    .unwrap();
    let p = e.get_session("browser").unwrap();
    let names: Vec<&str> = p
        .state
        .jar
        .cookies
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["js", "session"]);

    // Seeding from a flow and clearing.
    let id = e
        .record_flow(flow(
            "127.0.0.1",
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: a=2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            me(),
        ))
        .unwrap();
    e.change_session(&me(), "browser", SessionChange::SetTracking(Vec::new()))
        .unwrap();
    e.change_session(&me(), "browser", SessionChange::ClearJar)
        .unwrap();
    assert!(
        e.get_session("browser")
            .unwrap()
            .state
            .jar
            .cookies
            .is_empty()
    );
    e.change_session(&me(), "browser", SessionChange::SeedJar(id.0))
        .unwrap();
    assert_eq!(
        e.get_session("browser").unwrap().state.jar.cookies[0].name,
        "a"
    );
    // A bad tracked host is refused.
    assert_eq!(
        e.change_session(
            &me(),
            "browser",
            SessionChange::SetTracking(vec!["http://x/".into()])
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidArgument
    );
    e.change_session(&me(), "browser", SessionChange::Delete)
        .unwrap();
    assert_eq!(
        e.get_session("browser").unwrap_err().code,
        ErrorCode::NotFound
    );
    let _ = Outcome::RuleDeleted { id: 0 };
}
