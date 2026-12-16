//! The browser crawl job end to end: a real headless browser in the engine
//! crawls a small single-page app on a local origin through the job's own
//! proxy listener. Clicks, a client route and a GET form are followed, the
//! script-only API is found, the do-not-click list keeps it off "Log out",
//! every request is a flow of the job; a resource on a port out of scope is
//! refused and never reached; the request budget stops the crawl; a session
//! profile's cookie is sent, and when the app logs the crawl out, the
//! profile's on-match macro or session check logs it in again; an agent
//! waits for approval with nothing sent; the module switch refuses it.
//!
//! Skips when no browser is found, unless `OXYTALON_REQUIRE_BROWSER` is set
//! (CI sets it).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::browser_crawl::BrowserCrawlSpec;
use oxytalon_core::jobs::JobSource;
use oxytalon_core::session::{CheckSpec, SessionChange, SessionCheckExpect, SessionSel, Trigger};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_crawl::spa::DoNotClick;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

fn browser_or_skip() -> bool {
    if oxytalon_cdp::find(None).is_ok() {
        return true;
    }
    assert!(
        std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_none(),
        "OXYTALON_REQUIRE_BROWSER is set but no browser was found"
    );
    eprintln!("no Chromium-family browser found; skipping");
    false
}

fn app(other: u16) -> String {
    format!(
        r##"<!doctype html><html><head><title>Shop</title></head><body>
<nav>
  <button id="nav-reports" onclick="show('reports')">Reports</button>
  <a id="nav-settings" href="#/settings">Settings</a>
  <span id="logout" style="cursor:pointer" onclick="location.href='/logout'">Log out</span>
</nav>
<img src="http://127.0.0.1:{other}/pixel.gif" alt="">
<main id="view"></main>
<script>
  function show(v) {{
    const m = document.getElementById('view');
    if (v === 'reports') {{
      m.innerHTML = '<h1>Reports</h1><table><tr><td>2024</td></tr></table>';
      fetch('/api/reports/2024?period=year').then(r => r.json());
    }} else if (v === 'settings') {{
      m.innerHTML = '<h1>Settings</h1><section><p>Theme</p></section>';
    }} else {{
      m.innerHTML = '<h1>Home</h1><form id="search" action="/search" method="get">' +
        '<input name="q" required><button>Search</button></form>';
    }}
  }}
  window.addEventListener('hashchange', route);
  function route() {{ show(location.hash === '#/settings' ? 'settings' : 'home'); }}
  route();
</script></body></html>"##
    )
}

/// The lab. With `cookie`, pages need `Cookie: sid=<cookie>`.
async fn origin(other: u16, cookie: Option<&'static str>) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = c.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                    seen.lock().unwrap().push(target.clone());
                    let authed = cookie.is_none_or(|v| {
                        head.lines().any(|l| {
                            l.to_ascii_lowercase().starts_with("cookie:")
                                && l.contains(&format!("sid={v}"))
                        })
                    });
                    let path = target.split('?').next().unwrap_or("/");
                    let (status, ct, body) = if !authed {
                        (
                            401,
                            "text/html",
                            "<html><body>log in first</body></html>".to_string(),
                        )
                    } else if path == "/" {
                        (200, "text/html", app(other))
                    } else if path == "/search" {
                        (
                            200,
                            "text/html",
                            "<html><head><title>Results</title></head><body><ul><li><a href=\"/\">back</a></li></ul></body></html>"
                                .to_string(),
                        )
                    } else if path.starts_with("/api/") {
                        (200, "application/json", "{}".to_string())
                    } else {
                        (404, "text/plain", "not here".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if c.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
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
        Resolver::Static(Default::default()),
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

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn spec(port: u16) -> BrowserCrawlSpec {
    BrowserCrawlSpec {
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        quiet_ms: 300,
        rate: 100.0,
        // The out-of-scope check below is an image.
        load_assets: true,
        ..Default::default()
    }
}

/// An app whose script names an API it never calls, with an image.
async fn js_origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = c.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                    seen.lock().unwrap().push(target.clone());
                    let path = target.split('?').next().unwrap_or("/");
                    let (status, ct, body) = match path {
                        "/" => (
                            200,
                            "text/html",
                            "<!doctype html><html><head><title>App</title>\
                             <script src=\"/app.js\"></script></head><body>\
                             <img src=\"/logo.png\" alt=\"\"><h1>Welcome</h1></body></html>",
                        ),
                        "/app.js" => (
                            200,
                            "application/javascript",
                            "function archive(year) {\n  return fetch('/api/hidden-report?year=' + year);\n}\n",
                        ),
                        p if p.starts_with("/api/") => (200, "application/json", "{}"),
                        _ => (404, "text/plain", "not here"),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if c.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn js_miner_endpoints_seed_the_crawl_and_assets_are_blocked() {
    if !browser_or_skip() {
        return;
    }
    let (port, seen) = js_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let mut sp = spec(port);
    sp.load_assets = false;
    sp.js_seeds = true;
    let job = e.start_browser_crawl(&me(), sp).unwrap();
    let j = wait_done(&e, job.id).await;
    let s = j.summary.clone().unwrap();
    assert_eq!(j.state, "done", "{j:?}");
    let seen = seen.lock().unwrap().clone();
    // The script was mined (crawler traffic counts as the browser's) and
    // the endpoint it only names was visited.
    assert!(seen.iter().any(|t| t == "/app.js"), "{seen:?}");
    assert!(
        seen.iter().any(|t| t.starts_with("/api/hidden-report")),
        "{seen:?}"
    );
    assert!(s["js_seeds"].as_u64().unwrap() >= 1, "{s}");
    // The crawler's plain-HTTP flows carry absolute targets; the assets
    // JS Miner records from them name their URL once.
    let assets = e
        .js_assets(&oxytalon_store::JsAssetQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(
        assets
            .iter()
            .any(|a| a.url == format!("http://127.0.0.1:{port}/app.js")),
        "{assets:?}"
    );
    assert!(
        assets.iter().all(|a| a.url.matches("://").count() == 1),
        "{assets:?}"
    );
    // Images are blocked in the browser by default.
    assert!(!seen.iter().any(|t| t == "/logo.png"), "{seen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_page_app_is_crawled_in_scope_and_within_the_rules() {
    if !browser_or_skip() {
        return;
    }
    let (other, other_seen) = origin(0, None).await;
    let (port, seen) = origin(other, None).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_browser_crawl(&me(), spec(port)).unwrap();
    assert_eq!(job.kind, "browser_crawl");
    let j = wait_done(&e, job.id).await;
    let s = j.summary.clone().unwrap();
    assert_eq!(j.state, "done", "{j:?}");

    let seen = seen.lock().unwrap().clone();
    // The click's API call, the GET form and nothing the list forbids.
    assert!(
        seen.iter().any(|t| t.starts_with("/api/reports/2024")),
        "{seen:?}"
    );
    assert!(seen.iter().any(|t| t.starts_with("/search?q=")), "{seen:?}");
    assert!(!seen.iter().any(|t| t.starts_with("/logout")), "{seen:?}");
    // The image on a port out of scope: refused, never reached.
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(s["refused"].as_u64().unwrap() >= 1, "{s}");

    let states = s["state_list"].as_array().unwrap();
    assert!(
        states
            .iter()
            .any(|st| st["url"].as_str().unwrap().ends_with("#/settings")),
        "{s}"
    );
    assert!(
        states.iter().any(|st| st["path"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["selector"] == "#nav-reports")),
        "{s}"
    );
    let api = s["endpoint_list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ep| ep["route"] == "/api/reports/{id}")
        .unwrap_or_else(|| panic!("{s}"));
    assert_eq!(api["dynamic"], true);
    assert!(
        s["skipped_list"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["what"].as_str().unwrap().contains("Log out")),
        "{s}"
    );
    // Each element once per state, even when it is clickable two ways.
    let logout = s["skipped_list"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["state"] == 0)
        .count();
    assert_eq!(logout, 1, "{s}");

    // Every request is a flow of the job, labelled with its action.
    let flows = e
        .query_flows("component:crawler", 500, None, false)
        .unwrap()
        .flows;
    assert!(
        flows
            .iter()
            .any(|f| f.path.starts_with("/api/reports/2024")),
        "{flows:?}"
    );
    assert!(
        flows.iter().all(|f| f.origin == me().to_string()),
        "{flows:?}"
    );
    let results = e.job_results(job.id, Default::default()).unwrap();
    assert!(
        results
            .results
            .iter()
            .any(|r| r.payloads.iter().flatten().any(|p| p.contains("Reports"))),
        "{:?}",
        results.results
    );
    // Each result names the whole URL once (plain HTTP goes through the
    // listener in absolute form).
    for r in &results.results {
        let url = r.extra.as_ref().unwrap()["url"].as_str().unwrap();
        // The browser's own start-up requests (refused CONNECTs) are https.
        assert!(
            url.starts_with("http://") || url.starts_with("https://"),
            "{url}"
        );
        assert_eq!(url.matches("://").count(), 1, "{url}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_request_budget_stops_the_crawl() {
    if !browser_or_skip() {
        return;
    }
    let (port, seen) = origin(1, None).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let job = e
        .start_browser_crawl(
            &me(),
            BrowserCrawlSpec {
                max_requests: 2,
                ..spec(port)
            },
        )
        .unwrap();
    let j = wait_done(&e, job.id).await;
    let s = j.summary.unwrap();
    assert!(
        seen.lock().unwrap().len() <= 2,
        "{:?}",
        seen.lock().unwrap()
    );
    assert!(s["requests"].as_u64().unwrap() <= 2, "{s}");
    assert!(
        s["stopped"].as_str().unwrap_or("").contains("budget"),
        "{s}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_profile_logs_the_crawl_in() {
    if !browser_or_skip() {
        return;
    }
    let (port, seen) = origin(1, Some("letmein")).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let head = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=letmein\r\n\r\n");
    let id = e
        .record_flow(NewFlow {
            origin: me(),
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: head.into_bytes(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(200),
            started_ms: oxytalon_store::now_ms(),
            ttfb_ms: Some(1),
            duration_ms: Some(1),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        })
        .unwrap();
    e.change_session(&me(), "lab", SessionChange::Create)
        .unwrap();
    e.change_session(&me(), "lab", SessionChange::SeedJar(id.0))
        .unwrap();

    let job = e
        .start_browser_crawl(
            &me(),
            BrowserCrawlSpec {
                session: Some(SessionSel::named("lab")),
                max_states: 5,
                ..spec(port)
            },
        )
        .unwrap();
    wait_done(&e, job.id).await;
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|t| t.starts_with("/api/reports/2024")),
        "logged in, the app's API is reached: {seen:?}"
    );
}

/// A lab whose sessions end on their own: `POST /login` starts one
/// (`sid` cookie) good for `uses` requests, after which pages answer 401
/// "log in first" like an expired session. Counts logins.
async fn expiring_origin(uses: u32) -> (u16, Seen, Arc<std::sync::atomic::AtomicU64>) {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let logins = Arc::new(AtomicU64::new(0));
    let sessions: Arc<Mutex<HashMap<String, u32>>> = Arc::default();
    let (s, lg) = (seen.clone(), logins.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (seen, logins, sessions) = (s.clone(), lg.clone(), sessions.clone());
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = c.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let method = head.split(' ').next().unwrap_or("GET").to_string();
                    let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                    let path = target.split('?').next().unwrap_or("/").to_string();
                    let sid = head
                        .lines()
                        .filter(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                        .flat_map(|l| l[7..].split(';'))
                        .find_map(|p| p.trim().strip_prefix("sid=").map(str::to_string));
                    let mut extra = String::new();
                    let (status, ct, body) = if method == "POST" && path == "/login" {
                        let n = logins.fetch_add(1, Ordering::SeqCst) + 1;
                        let sid = format!("S{n}");
                        sessions.lock().unwrap().insert(sid.clone(), uses);
                        extra = format!("Set-Cookie: sid={sid}; Path=/\r\n");
                        (200, "text/plain", "welcome".to_string())
                    } else {
                        seen.lock().unwrap().push(target.clone());
                        let authed = sid.is_some_and(|sid| {
                            let mut m = sessions.lock().unwrap();
                            match m.get_mut(&sid) {
                                Some(left) if *left > 0 => {
                                    *left -= 1;
                                    true
                                }
                                _ => false,
                            }
                        });
                        if !authed {
                            (
                                401,
                                "text/html",
                                "<html><body>log in first</body></html>".to_string(),
                            )
                        } else if path == "/" {
                            (200, "text/html", app(1))
                        } else if path == "/me" {
                            (200, "text/plain", "Logged in".to_string())
                        } else if path.starts_with("/api/") {
                            (200, "application/json", "{}".to_string())
                        } else {
                            (404, "text/plain", "not here".to_string())
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\n{extra}Content-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if c.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen, logins)
}

/// A profile that logs in with `POST /login` (the macro's trigger given).
fn login_profile(e: &Engine, port: u16, name: &str, trigger: Trigger) {
    e.change_session(&me(), name, SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        name,
        SessionChange::AddMacro {
            name: "login".into(),
            trigger,
            steps: vec![JobSource::Raw {
                url: format!("http://127.0.0.1:{port}"),
                request: b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
                    .to_vec(),
                sni: None,
                http_version: None,
            }],
            extract: Vec::new(),
        },
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crawl_logged_out_midway_logs_in_again() {
    if !browser_or_skip() {
        return;
    }
    let (port, seen, logins) = expiring_origin(3).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // Logs in before the crawl ("before" runs once at its start) and again
    // whenever a page answers 401.
    login_profile(&e, port, "lab", Trigger::parse("on-status:401").unwrap());

    let job = e
        .start_browser_crawl(
            &me(),
            BrowserCrawlSpec {
                session: Some(SessionSel::named("lab")),
                max_states: 6,
                ..spec(port)
            },
        )
        .unwrap();
    let done = wait_done(&e, job.id).await;
    let summary = done.summary.clone().unwrap_or_default();
    let seen = seen.lock().unwrap().clone();
    let relogins = summary["relogins"].as_u64().unwrap_or(0);
    assert!(relogins >= 1, "the crawl logged in again: {summary}");
    assert!(
        logins.load(std::sync::atomic::Ordering::SeqCst) > relogins.min(1),
        "the login macro ran again"
    );
    assert!(relogins <= oxytalon_core::browser_crawl::MAX_RELOGINS);
    assert!(
        seen.iter().any(|t| t.starts_with("/api/reports/2024")),
        "logged in again, the app's API is reached: {seen:?}"
    );
    assert!(
        summary["relogin_requests"].as_u64().unwrap_or(0) >= relogins,
        "{summary}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_check_keeps_a_crawl_logged_in() {
    if !browser_or_skip() {
        return;
    }
    let (port, seen, logins) = expiring_origin(4).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // No on-match macro: only the check (before every action) notices.
    login_profile(&e, port, "lab", Trigger::Manual);
    e.change_session(
        &me(),
        "lab",
        SessionChange::SetCheck(Some(Box::new(CheckSpec {
            step: JobSource::Raw {
                url: format!("http://127.0.0.1:{port}"),
                request: b"GET /me HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            },
            expect: SessionCheckExpect::LoggedIn,
            statuses: vec![200],
            pattern: None,
            every: 1,
            login: "login".into(),
        }))),
    )
    .unwrap();

    let job = e
        .start_browser_crawl(
            &me(),
            BrowserCrawlSpec {
                session: Some(SessionSel::named("lab")),
                max_states: 6,
                ..spec(port)
            },
        )
        .unwrap();
    let done = wait_done(&e, job.id).await;
    let summary = done.summary.clone().unwrap_or_default();
    let seen = seen.lock().unwrap().clone();
    assert!(
        logins.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the check found the session gone and logged in: {summary}"
    );
    assert!(summary["relogins"].as_u64().unwrap_or(0) >= 1, "{summary}");
    assert!(
        seen.iter().any(|t| t.starts_with("/api/reports/2024")),
        "the app's API is reached: {seen:?}"
    );
    assert!(seen.iter().any(|t| t == "/me"), "the check ran: {seen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_need_approval_and_the_module_and_list_are_guarded() {
    let (port, seen) = origin(1, None).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Preview sends nothing.
    let p = e.preview_browser_crawl(&me(), &spec(port)).unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    // Bad specs.
    let bad = BrowserCrawlSpec {
        seeds: vec!["ftp://x/".into()],
        ..Default::default()
    };
    assert_eq!(
        e.preview_browser_crawl(&me(), &bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An agent's crawl waits, costing its request cap.
    let agent = Origin::Agent("claude".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100_000))
        .unwrap();
    let held = match e
        .perform(
            &agent,
            Action::BrowserCrawlStart(Box::new(BrowserCrawlSpec {
                max_requests: 50,
                ..spec(port)
            })),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "browser_crawl.start");
    assert_eq!(held.cost, 50);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // The do-not-click list: defaults, a person's change, agents refused.
    assert!(
        e.browser_crawl_do_not_click()
            .unwrap()
            .words
            .contains(&"logout".to_string())
    );
    let mine = DoNotClick {
        words: vec!["  Archive ".into()],
    };
    let set = e
        .set_browser_crawl_do_not_click(&me(), Some(mine.clone()))
        .unwrap();
    assert_eq!(set.words, vec!["archive"]);
    assert_eq!(e.browser_crawl_do_not_click().unwrap(), set);
    assert_eq!(
        e.set_browser_crawl_do_not_click(&agent, None)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    e.set_browser_crawl_do_not_click(&me(), None).unwrap();
    assert!(e.browser_crawl_do_not_click().unwrap().words.len() > 10);

    // The module switch.
    e.set_module_enabled(&me(), "crawl.browser", false).unwrap();
    assert_eq!(
        e.preview_browser_crawl(&me(), &spec(port))
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}
