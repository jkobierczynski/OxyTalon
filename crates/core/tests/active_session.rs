//! Active scans under a session profile, against an application that only
//! shows its flaws to somebody who is logged in and that ends sessions while
//! the scan runs: what an attack changes reaches the target, a session that
//! ends is noticed and renewed, and the scan does not log itself out.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel, VerifyLevel};
use oxytalon_core::jobs::JobSource;
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::session::{CheckSpec, SessionChange, SessionCheckExpect, SessionSel, Trigger};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// HS256, `{"sub":"1234567890","name":"John Doe","iat":1516239022}` (jwt.io's
/// example).
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
struct Lab {
    /// Requests a session is good for.
    uses: u64,
    /// Whether a login ends every other session.
    single: bool,
    /// Whether logging in works.
    login_works: bool,
    /// Requests each session still has.
    live: Mutex<HashMap<String, u64>>,
    next: AtomicU64,
    logins: AtomicU64,
    checks: AtomicU64,
    logouts: AtomicU64,
    hits: AtomicU64,
}

impl Lab {
    fn new(uses: u64) -> Self {
        Lab {
            uses,
            single: false,
            login_works: true,
            live: Mutex::default(),
            next: AtomicU64::new(0),
            logins: AtomicU64::new(0),
            checks: AtomicU64::new(0),
            logouts: AtomicU64::new(0),
            hits: AtomicU64::new(0),
        }
    }

    fn use_session(&self, sid: Option<&str>) -> bool {
        let mut live = self.live.lock().unwrap();
        match sid.and_then(|s| live.get_mut(s)) {
            Some(left) if *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }

    /// Status, extra header lines and page of one request.
    fn answer(&self, head: &str) -> (u16, String, String) {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let line = head.lines().next().unwrap_or_default();
        let target = line.split(' ').nth(1).unwrap_or_default();
        let path = target.split('?').next().unwrap_or_default();
        let sid = cookie(head, "sessionid");
        let login = || {
            (
                302,
                "Location: /login\r\n".to_string(),
                "<p>Please log in</p>".to_string(),
            )
        };
        let page = |text: String| (200, String::new(), format!("<html>{text}</html>"));
        match path {
            "/login" if line.starts_with("POST") => {
                let n = self.logins.fetch_add(1, Ordering::SeqCst) + 1;
                if !self.login_works {
                    return (403, String::new(), "<p>Wrong password</p>".into());
                }
                let sid = format!("S{}", self.next.fetch_add(1, Ordering::SeqCst));
                let mut live = self.live.lock().unwrap();
                if self.single {
                    live.clear();
                }
                // The first login (the scan's starting session) is good for
                // `uses` requests, so it runs out mid-scan; a login after that
                // (a re-login the scan drove) is unlimited, so once the scan
                // logs back in it can finish.
                let grant = if n > 1 { u64::MAX } else { self.uses };
                live.insert(sid.clone(), grant);
                (
                    200,
                    format!(
                        "Set-Cookie: sessionid={sid}; Path=/\r\nSet-Cookie: theme=dark; Path=/\r\n"
                    ),
                    "<p>Welcome</p>".into(),
                )
            }
            "/login" => page("<form><input type=\"password\" name=\"p\"></form>".into()),
            "/me" => {
                self.checks.fetch_add(1, Ordering::SeqCst);
                let live = self.live.lock().unwrap();
                match sid.and_then(|s| live.get(&s).copied()) {
                    Some(left) if left > 0 => page("Logged in as Jo".into()),
                    _ => login(),
                }
            }
            "/logout" => {
                self.logouts.fetch_add(1, Ordering::SeqCst);
                if let Some(s) = sid {
                    self.live.lock().unwrap().remove(&s);
                }
                login()
            }
            "/api/profile" => match bearer(head) {
                Some(t) if t == JWT || forged_none(&t) => page("Profile of John Doe".into()),
                _ => (401, String::new(), "<p>No valid token</p>".into()),
            },
            _ if !self.use_session(sid.as_deref()) => login(),
            _ if path.starts_with("/vuln/") => page(format!("Results for {}", q(target))),
            _ if path.starts_with("/safe/") => page(format!("Results for {}", escape(&q(target)))),
            "/theme" => page(format!(
                "<body class=\"x\">Theme {}",
                url_decode(&cookie(head, "theme").unwrap_or_default())
            )),
            "/account" => page("Account of Jo".into()),
            _ => (404, String::new(), "<p>Not found</p>".into()),
        }
    }
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

fn cookie(head: &str, name: &str) -> Option<String> {
    header(head, "cookie")?.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Frameworks percent-decode cookie values; the lab does too so a reflected
/// payload is clean.
fn url_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(n) = u8::from_str_radix(&v[i + 1..i + 3], 16)
        {
            out.push(n);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bearer(head: &str) -> Option<String> {
    header(head, "authorization")?
        .strip_prefix("Bearer ")
        .map(str::to_string)
}

/// The API's flaw: a token that says `"alg":"none"` needs no signature.
fn forged_none(token: &str) -> bool {
    use base64::Engine as _;
    let parts: Vec<&str> = token.split('.').collect();
    let [h, _, ""] = parts[..] else { return false };
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(h)
        .is_ok_and(|h| String::from_utf8_lossy(&h).contains("\"none\""))
}

fn q(target: &str) -> String {
    let raw = target
        .split_once('?')
        .map_or("", |(_, q)| q)
        .split('&')
        .find_map(|p| p.strip_prefix("q="))
        .unwrap_or_default();
    let b = raw.replace('+', " ").into_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn serve(lab: Lab) -> (u16, Arc<Lab>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let lab = Arc::new(lab);
    let s = lab.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let lab = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let (status, extra, text) = lab.answer(&String::from_utf8_lossy(&buf));
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, lab)
}

fn me() -> Origin {
    Origin::User("tester".into())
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

fn source(port: u16, request: &str) -> JobSource {
    JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: request.as_bytes().to_vec(),
        sni: None,
        http_version: None,
    }
}

/// A profile that can log in; with `check`, one that can also tell whether it
/// still is. `check` is `Some(every)`: 0 means the check runs only by hand or
/// on a logged-out answer, a positive number means before every `every`-th
/// unit of a scan.
fn profile(e: &Engine, port: u16, check: Option<u32>) {
    let change = |c| e.change_session(&me(), "jo", c).unwrap();
    change(SessionChange::Create);
    change(SessionChange::AddMacro {
        name: "login".into(),
        trigger: Trigger::Manual,
        steps: vec![source(
            port,
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        )],
        extract: Vec::new(),
    });
    if let Some(every) = check {
        change(SessionChange::SetCheck(Some(Box::new(CheckSpec {
            step: source(port, "GET /me HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            expect: SessionCheckExpect::LoggedIn,
            statuses: vec![],
            pattern: Some("Logged in".into()),
            every,
            login: "login".into(),
        }))));
    }
}

/// Record one request as sent with the profile, as a person browsing would.
async fn visit(e: &Arc<Engine>, port: u16, target: &str, headers: &str) -> i64 {
    let name = e
        .create_replay_session(
            &me(),
            None,
            ReplaySource::Raw {
                url: format!("http://127.0.0.1:{port}"),
                request: format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}\r\n")
                    .into_bytes(),
                sni: None,
                http_version: None,
            },
        )
        .unwrap()
        .name;
    let opts = ReplaySendOptions {
        transform: false,
        update_content_length: false,
        timeout: Some(Duration::from_secs(5)),
        max_bytes: 0,
        session: Some(SessionSel::named("jo")),
        settings: None,
    };
    e.send_replay(&me(), &name, opts).await.unwrap().flow.id
}

fn spec(flows: Vec<i64>, rules: &[&str]) -> ActiveSpec {
    let mut policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    for r in rules {
        policy.rules.insert(
            r.to_string(),
            RuleSetting {
                enabled: Some(true),
                ..Default::default()
            },
        );
    }
    ActiveSpec {
        targets: ActiveTargetSel::Flows(flows),
        policy,
        points: PointOptions {
            cookies: true,
            ..PointOptions::default()
        },
        limits: ActiveLimits {
            concurrency: 4,
            rate_per_s: 1000.0,
            max_requests: 5_000,
            per_host: 5_000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
        record_all: false,
        session: Some(SessionSel::named("jo")),
        found_inputs: false,
        scan_forms: false,
        verification: VerifyLevel::Standard,
        pool: None,
    }
}

async fn scan(e: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let id = e.start_active(&me(), s).unwrap().id;
    let start = Instant::now();
    loop {
        let j = e.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            println!(
                "{}: {}",
                j.state,
                serde_json::to_string(&j.summary).unwrap()
            );
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn findings(e: &Engine) -> Vec<Finding> {
    e.findings(&FindingFilter {
        source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
        ..Default::default()
    })
    .unwrap()
}

fn paths(e: &Engine) -> BTreeSet<String> {
    let f = findings(e);
    for f in &f {
        println!("{} {:?} {:?} {:?}", f.check_id, f.path, f.param, f.tier);
    }
    f.into_iter().map(|f| f.path).collect()
}

const XSS: &str = "active/xss-reflected";

#[tokio::test]
async fn an_attack_on_a_cookie_the_profile_keeps_reaches_the_target() {
    let (port, _) = serve(Lab::new(u64::MAX)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, Some(0));
    e.run_session_check(&me(), "jo", true, None).await.unwrap();
    let flow = visit(&e, port, "/theme", "").await;
    scan(&e, spec(vec![flow], &[XSS])).await;
    assert_eq!(paths(&e), BTreeSet::from(["/theme".to_string()]));
}

#[tokio::test]
async fn a_dropped_session_cookie_stays_dropped() {
    let (port, _) = serve(Lab::new(u64::MAX)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, Some(0));
    e.run_session_check(&me(), "jo", true, None).await.unwrap();
    let flow = visit(&e, port, "/account", "").await;
    scan(&e, spec(vec![flow], &["active/slacker-cookie"])).await;
    paths(&e);
    // `theme` does nothing on this page; `sessionid` is what lets somebody in.
    for f in findings(&e) {
        assert_eq!(f.severity, oxytalon_model::Severity::Info, "{}", f.title);
    }
}

/// The XSS scan of one `/vuln/` target, strictly one unit at a time so the
/// session state is settled when the guard's pre-unit check runs.
fn one_at_a_time(flow: i64) -> ActiveSpec {
    let mut s = spec(vec![flow], &[XSS]);
    s.limits.concurrency = 1;
    s
}

#[tokio::test]
async fn an_active_scan_logged_out_midway_logs_in_again() {
    // The starting session is good for just enough requests to reach the
    // scan's baseline, so it is logged out by the time the first unit runs.
    let (port, lab) = serve(Lab::new(2)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // A check that runs before every unit and logs in again when it says so.
    profile(&e, port, Some(1));
    e.run_session_check(&me(), "jo", true, None).await.unwrap();
    let flow = visit(&e, port, "/vuln/a?q=1", "").await;
    let j = scan(&e, one_at_a_time(flow)).await;
    // The scan noticed the logout and logged in again, so the flaw was still
    // found on the authenticated page.
    assert_eq!(paths(&e), BTreeSet::from(["/vuln/a".to_string()]));
    let relogins = j.summary.as_ref().unwrap()["relogins"].as_u64().unwrap();
    assert!(
        relogins >= 1,
        "expected a re-login, summary {:?}",
        j.summary
    );
    assert!(lab.logins.load(Ordering::SeqCst) >= 2, "logged in again");
}

#[tokio::test]
async fn without_a_check_a_logged_out_scan_finds_nothing() {
    // The same target and the same short-lived session, but a profile with no
    // check: the scan cannot tell it was logged out, so it never logs back in
    // and the flaw on the authenticated page is missed.
    let (port, _) = serve(Lab::new(2)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    profile(&e, port, None);
    e.run_session_macro(&me(), "jo", "login", None)
        .await
        .unwrap();
    let flow = visit(&e, port, "/vuln/a?q=1", "").await;
    let j = scan(&e, one_at_a_time(flow)).await;
    assert!(paths(&e).is_empty(), "nothing is found while logged out");
    assert_eq!(j.summary.as_ref().unwrap()["relogins"].as_u64().unwrap(), 0);
}

#[tokio::test]
async fn a_forged_token_is_sent_in_the_place_of_the_profiles() {
    let (port, _) = serve(Lab::new(u64::MAX)).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let change = |c| e.change_session(&me(), "jo", c).unwrap();
    change(SessionChange::Create);
    change(SessionChange::SetCredential(Some(
        serde_json::from_str(r#"{"type":"bearer"}"#).unwrap(),
    )));
    change(SessionChange::SetSecret {
        name: "token".into(),
        value: Some(JWT.into()),
    });
    let flow = visit(&e, port, "/api/profile", "").await;
    scan(&e, spec(vec![flow], &["active/jwt"])).await;
    let titles: Vec<String> = findings(&e).into_iter().map(|f| f.title).collect();
    println!("{titles:?}");
    assert!(
        titles.iter().any(|t| t.to_lowercase().contains("none")),
        "{titles:?}"
    );
}
