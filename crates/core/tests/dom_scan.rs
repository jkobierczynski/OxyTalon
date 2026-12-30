//! The DOM scan job end to end: a real headless browser in the engine loads a
//! small page on a local origin through the job's own proxy listener, seeds a
//! tracer into the URL fragment, watches it reach `innerHTML`, and confirms the
//! DOM XSS by planting a benign `<oxy-proof>` custom element that parses into
//! the DOM. A safe twin that uses `textContent` stays quiet. An anchor whose
//! `href` is built from the fragment is a confirmed client-side open redirect
//! (the marker host `oxy-redirect.invalid` becomes the destination; it is never
//! contacted), and a twin with a fixed destination stays quiet. A query merged
//! into an object by an unguarded gadget is a confirmed prototype pollution
//! (the harmless tracer appears on `Object.prototype`), and a guarded twin
//! stays quiet. A `message` listener that writes a posted web message into
//! `innerHTML` without checking `event.origin` is a confirmed DOM XSS (source
//! `message`) and a confirmed `dom/postmessage-origin` finding; an
//! origin-checked twin using `textContent` stays quiet. Each page's DOM is
//! snapshotted once and pages with the same tag structure are consolidated as
//! "1 structure, N pages", with a structurally different page kept apart.
//! Preview sends nothing,
//! an agent's scan waits for approval with nothing sent before it, and the
//! module switch refuses the scan.
//!
//! Skips when no browser is found, unless `OXYTALON_REQUIRE_BROWSER` is set
//! (CI sets it).

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::dom_scan::DomScanSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope, Tier};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

const VULN: &str = r##"<!doctype html><html><head><title>Vuln</title></head><body>
<div id="view"></div>
<script>
  var h = location.hash.slice(1);
  document.getElementById('view').innerHTML = decodeURIComponent(h);
</script></body></html>"##;

const SAFE: &str = r##"<!doctype html><html><head><title>Safe</title></head><body>
<div id="view"></div>
<script>
  var h = location.hash.slice(1);
  document.getElementById('view').textContent = decodeURIComponent(h);
</script></body></html>"##;

// A page behind a login: the `innerHTML` sink is served only to a request that
// carries the session cookie; a request without it gets a login wall with no
// sink. So an unauthenticated scan finds nothing and a scan through a session
// profile (whose `before` macro logs in) reaches the vulnerable page.
const GATED: &str = r##"<!doctype html><html><head><title>Gated</title></head><body>
<div id="view"></div>
<script>
  var h = location.hash.slice(1);
  document.getElementById('view').innerHTML = decodeURIComponent(h);
</script></body></html>"##;

const WALL: &str = r##"<!doctype html><html><head><title>Login</title></head><body>
<p>Please log in.</p></body></html>"##;

// Client-side open redirection: the fragment sets an anchor's `href`, so the
// source controls the navigation destination. The href is set but never
// followed, so the browser does not leave the page.
const VULN_REDIR: &str = r##"<!doctype html><html><head><title>Redir</title></head><body>
<a id="go" href="/">go</a>
<script>
  var h = location.hash.slice(1);
  document.getElementById('go').href = decodeURIComponent(h);
</script></body></html>"##;

// The safe twin keeps the destination a fixed same-origin path; the fragment
// never reaches the navigation sink.
const SAFE_REDIR: &str = r##"<!doctype html><html><head><title>SafeRedir</title></head><body>
<a id="go" href="/">go</a>
<script>
  document.getElementById('go').href = '/home';
</script></body></html>"##;

// Prototype pollution: a naive recursive merge of the query string into an
// object follows a key path split on brackets without guarding __proto__ or
// constructor, so `?__proto__[x]=y` (or `constructor[prototype][x]=y`) writes
// onto Object.prototype. This is the classic vulnerable gadget.
const VULN_PROTO: &str = r##"<!doctype html><html><head><title>Proto</title></head><body>
<div id="view">proto</div>
<script>
  function setDeep(obj, path, val) {
    var keys = path.split(/[\[\]]+/).filter(Boolean);
    var cur = obj;
    for (var i = 0; i < keys.length - 1; i++) {
      if (!(keys[i] in cur)) cur[keys[i]] = {};
      cur = cur[keys[i]];
    }
    cur[keys[keys.length - 1]] = val;
  }
  var o = {};
  new URLSearchParams(location.search).forEach(function (v, k) { setDeep(o, k, v); });
</script></body></html>"##;

// postMessage: a web-message handler that writes the message straight into
// innerHTML without checking event.origin, so any page (including an attacker's
// in another tab or frame) can drive it — DOM XSS via postMessage, and a
// missing-origin-check weakness.
const VULN_POSTMSG: &str = r##"<!doctype html><html><head><title>PostMsg</title></head><body>
<div id="view"></div>
<script>
  window.addEventListener('message', function (e) {
    document.getElementById('view').innerHTML = e.data;
  });
</script></body></html>"##;

// The same page on a slow machine: long after its last request ended it is
// still at work, and only then listens. Its handler takes its time too.
const SLOW_POSTMSG: &str = r##"<!doctype html><html><head><title>SlowMsg</title></head><body>
<div id="view"></div>
<script>
  function work(ms) { var end = Date.now() + ms; while (Date.now() < end) {} }
  document.addEventListener('DOMContentLoaded', function () { work(700); });
  window.addEventListener('load', function () {
    window.addEventListener('message', function (e) {
      work(700);
      document.getElementById('view').innerHTML = e.data;
    });
  });
</script></body></html>"##;

// The safe twin validates event.origin and uses textContent, so neither the
// origin-check weakness nor a sink reach applies.
const SAFE_POSTMSG: &str = r##"<!doctype html><html><head><title>SafePostMsg</title></head><body>
<div id="view"></div>
<script>
  window.addEventListener('message', function (e) {
    if (e.origin !== location.origin) return;
    document.getElementById('view').textContent = e.data;
  });
</script></body></html>"##;

// The safe twin guards the dangerous keys, so the prototype is never touched.
const SAFE_PROTO: &str = r##"<!doctype html><html><head><title>SafeProto</title></head><body>
<div id="view">proto</div>
<script>
  function setDeep(obj, path, val) {
    var keys = path.split(/[\[\]]+/).filter(Boolean);
    var cur = obj;
    for (var i = 0; i < keys.length - 1; i++) {
      var k = keys[i];
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return;
      if (!(k in cur)) cur[k] = {};
      cur = cur[k];
    }
    cur[keys[keys.length - 1]] = val;
  }
  var o = {};
  new URLSearchParams(location.search).forEach(function (v, k) { setDeep(o, k, v); });
</script></body></html>"##;

// Served at `/exact` alone: any other path below it is a 404, as on most
// servers.
const EXACT: &str = r##"<!doctype html><html><head><title>Search</title></head><body>
<div id="view"></div>
<script>
  var q = new URLSearchParams(location.search).get('q');
  document.getElementById('view').innerHTML = '<h2>Results for ' + q + '</h2>';
</script></body></html>"##;

// Pages that send themselves elsewhere, each in one of the ways `location`
// has. The first three let the address say where; `/leave-local` puts it in the
// query of a page of its own, and `/leave-fixed` ignores it.
const LEAVE_ASSIGN: &str = r##"<!doctype html><html><body>leaving<script>
  location.assign(new URLSearchParams(location.search).get('next'));
</script></body></html>"##;
const LEAVE_REPLACE: &str = r##"<!doctype html><html><body>leaving<script>
  var to = decodeURIComponent(location.hash.slice(1));
  if (to) setTimeout(function () { location.replace(to); }, 20);
</script></body></html>"##;
const LEAVE_HREF: &str = r##"<!doctype html><html><body>leaving<script>
  location.href = new URLSearchParams(location.search).get('next');
</script></body></html>"##;
const LEAVE_LOCAL: &str = r##"<!doctype html><html><body>leaving<script>
  var next = new URLSearchParams(location.search).get('next');
  location.replace('/home?from=' + encodeURIComponent(next));
</script></body></html>"##;
const LEAVE_FIXED: &str = r##"<!doctype html><html><body>leaving<script>
  location.assign('/home');
</script></body></html>"##;

/// A lab serving the vulnerable `/vuln` page and the safe `/safe` twin, plus the
/// open-redirect pair `/openredir` and `/safe-redir`.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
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
                    let path = target.split(['?', '#']).next().unwrap_or("/");
                    let has_cookie =
                        head.to_lowercase().contains("cookie:") && head.contains("sess=ok");
                    // The session profile's `before` macro posts here; the
                    // reply sets the cookie its jar then carries.
                    if path == "/auth/login" {
                        let resp = "HTTP/1.1 200 OK\r\nSet-Cookie: sess=ok; Path=/\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";
                        if c.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    // Prefix routing: the scan seeds a path segment too, so
                    // `/vuln/<tracer>` must still serve the vulnerable page and
                    // every other path (including path-seeded `/safe/...`) the
                    // safe one, never the vulnerable page by accident.
                    let status = match path.starts_with("/exact/") {
                        true => "404 Not Found",
                        false => "200 OK",
                    };
                    let body = if path == "/exact" {
                        EXACT
                    } else if path.starts_with("/leave-assign") {
                        LEAVE_ASSIGN
                    } else if path.starts_with("/leave-replace") {
                        LEAVE_REPLACE
                    } else if path.starts_with("/leave-href") {
                        LEAVE_HREF
                    } else if path.starts_with("/leave-local") {
                        LEAVE_LOCAL
                    } else if path.starts_with("/leave-fixed") {
                        LEAVE_FIXED
                    } else if path.starts_with("/vuln-proto") {
                        VULN_PROTO
                    } else if path.starts_with("/safe-proto") {
                        SAFE_PROTO
                    } else if path.starts_with("/gated") {
                        if has_cookie { GATED } else { WALL }
                    } else if path.starts_with("/vuln") {
                        VULN
                    } else if path.starts_with("/openredir") {
                        VULN_REDIR
                    } else if path.starts_with("/safe-redir") {
                        SAFE_REDIR
                    } else if path.starts_with("/safe-postmsg") {
                        SAFE_POSTMSG
                    } else if path.starts_with("/slow-postmsg") {
                        SLOW_POSTMSG
                    } else if path.starts_with("/postmsg") {
                        VULN_POSTMSG
                    } else {
                        SAFE
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if c.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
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

/// A profile that logs in (a `before` macro posting to `/auth/login`, which
/// sets the session cookie), so the browser's proxied requests carry it.
fn login_profile(e: &Engine, port: u16) {
    use oxytalon_core::jobs::JobSource;
    use oxytalon_core::session::{SessionChange, Trigger};
    let src = JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: b"POST /auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        sni: None,
        http_version: None,
    };
    e.change_session(&me(), "auth", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "auth",
        SessionChange::AddMacro {
            name: "login".into(),
            trigger: Trigger::Before,
            steps: vec![src],
            extract: Vec::new(),
        },
    )
    .unwrap();
}

fn spec(port: u16, path: &str) -> DomScanSpec {
    DomScanSpec {
        urls: vec![format!("http://127.0.0.1:{port}{path}")],
        quiet_ms: 300,
        rate: 100.0,
        ..Default::default()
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
            start.elapsed() < Duration::from_secs(120),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn dom_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_DOM.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragment_to_inner_html_dom_xss_is_confirmed() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/vuln")).unwrap();
    assert_eq!(job.kind, "dom_scan");
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");
    let s = j.summary.clone().unwrap();
    assert!(s["confirmed"].as_u64().unwrap_or(0) >= 1, "{s}");

    let f = dom_findings(&e);
    let xss = f
        .iter()
        .find(|f| f.check_id == "dom/xss" && f.path == "/vuln")
        .unwrap_or_else(|| panic!("no confirmed dom/xss on /vuln: {f:?}"));
    assert_eq!(xss.tier, Tier::Confirmed, "{xss:?}");
    assert!(
        xss.param
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("fragment"),
        "{xss:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_served_at_one_exact_path_is_scanned() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let job = e
        .start_dom_scan(&me(), spec(port, "/exact?q=rope"))
        .unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");
    let f = dom_findings(&e);
    let xss = f.iter().find(|f| f.check_id == "dom/xss");
    let xss = xss.unwrap_or_else(|| panic!("nothing found: {f:?}"));
    assert_eq!((xss.tier, xss.path.as_str()), (Tier::Confirmed, "/exact"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_safe_twin_stays_quiet() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/safe")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    assert!(
        !f.iter().any(|f| f.path == "/safe"),
        "the textContent twin raised a finding: {f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragment_to_an_anchor_href_is_a_confirmed_open_redirect() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/openredir")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");
    let s = j.summary.clone().unwrap();
    assert!(s["confirmed"].as_u64().unwrap_or(0) >= 1, "{s}");

    let f = dom_findings(&e);
    let redir = f
        .iter()
        .find(|f| f.check_id == "dom/open-redirect" && f.path == "/openredir")
        .unwrap_or_else(|| panic!("no confirmed dom/open-redirect on /openredir: {f:?}"));
    assert_eq!(redir.tier, Tier::Confirmed, "{redir:?}");
    assert!(
        redir
            .param
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("fragment"),
        "{redir:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fixed_destination_twin_raises_no_open_redirect() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/safe-redir")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    assert!(
        !f.iter().any(|f| f.path == "/safe-redir"),
        "the fixed-destination twin raised a finding: {f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_sends_itself_where_its_address_says_is_an_open_redirect() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let mut s = spec(port, "/leave-assign?next=/home");
    for path in [
        "/leave-replace",
        "/leave-href?next=/home",
        "/leave-local?next=/home",
        "/leave-fixed?next=/home",
    ] {
        s.urls.push(format!("http://127.0.0.1:{port}{path}"));
    }
    let job = e.start_dom_scan(&me(), s).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    let mut found: Vec<(&str, &str, Tier)> = f
        .iter()
        .filter(|f| f.check_id == "dom/open-redirect")
        .map(|f| (f.path.as_str(), f.param.as_deref().unwrap_or(""), f.tier))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            ("/leave-assign", "Query:next:location", Tier::Confirmed),
            ("/leave-href", "Query:next:location", Tier::Confirmed),
            // The address decides a part of where it goes, never the site.
            ("/leave-local", "Query:next:location", Tier::Tentative),
            ("/leave-replace", "Fragment:location", Tier::Confirmed),
        ],
        "{f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_that_pollutes_the_prototype_is_confirmed() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/vuln-proto")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");
    let s = j.summary.clone().unwrap();
    assert!(s["confirmed"].as_u64().unwrap_or(0) >= 1, "{s}");

    let f = dom_findings(&e);
    let poll = f
        .iter()
        .find(|f| f.check_id == "dom/prototype-pollution" && f.path == "/vuln-proto")
        .unwrap_or_else(|| panic!("no confirmed dom/prototype-pollution on /vuln-proto: {f:?}"));
    assert_eq!(poll.tier, Tier::Confirmed, "{poll:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_guarded_merge_twin_raises_no_pollution() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/safe-proto")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    assert!(
        !f.iter().any(|f| f.path == "/safe-proto"),
        "the guarded-merge twin raised a finding: {f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_to_inner_html_without_an_origin_check_is_confirmed() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e.start_dom_scan(&me(), spec(port, "/postmsg")).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    // The posted message flowed into innerHTML: a confirmed DOM XSS whose
    // source is the message.
    let xss = f
        .iter()
        .find(|f| f.check_id == "dom/xss" && f.path == "/postmsg")
        .unwrap_or_else(|| panic!("no dom/xss on /postmsg: {f:?}"));
    assert_eq!(xss.tier, Tier::Confirmed, "{xss:?}");
    assert!(
        xss.param
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("message"),
        "{xss:?}"
    );
    // And the listener handled it without checking the origin.
    let pm = f
        .iter()
        .find(|f| f.check_id == "dom/postmessage-origin" && f.path == "/postmsg")
        .unwrap_or_else(|| panic!("no dom/postmessage-origin on /postmsg: {f:?}"));
    assert_eq!(pm.tier, Tier::Confirmed, "{pm:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_reaches_a_page_that_is_slow_to_listen_and_to_answer() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e
        .start_dom_scan(&me(), spec(port, "/slow-postmsg"))
        .unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    for check in ["dom/xss", "dom/postmessage-origin"] {
        let found = f
            .iter()
            .find(|f| f.check_id == check && f.path == "/slow-postmsg")
            .unwrap_or_else(|| panic!("no {check} on /slow-postmsg: {f:?}"));
        assert_eq!(found.tier, Tier::Confirmed, "{found:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_origin_checked_postmessage_twin_stays_quiet() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let job = e
        .start_dom_scan(&me(), spec(port, "/safe-postmsg"))
        .unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    assert!(
        !f.iter().any(|f| f.path == "/safe-postmsg"),
        "the origin-checked textContent twin raised a finding: {f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_need_approval_and_the_module_is_guarded() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Preview sends nothing.
    let p = e.preview_dom_scan(&me(), &spec(port, "/vuln")).unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));

    // Bad spec.
    let bad = DomScanSpec {
        urls: vec!["ftp://x/".into()],
        ..Default::default()
    };
    assert_eq!(
        e.preview_dom_scan(&me(), &bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An agent's scan waits, costing its request cap.
    let agent = Origin::Agent("claude".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(100_000))
        .unwrap();
    let held = match e
        .perform(
            &agent,
            Action::DomScanStart(Box::new(DomScanSpec {
                max_requests: 50,
                ..spec(port, "/vuln")
            })),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "dom_scan.start");
    assert_eq!(held.cost, 50);

    // The module switch.
    e.set_module_enabled(&me(), "dom", false).unwrap();
    assert_eq!(
        e.preview_dom_scan(&me(), &spec(port, "/vuln"))
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_structure_pages_consolidate_and_a_different_one_stands_apart() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // `/safe` and `/vuln` have the same tag structure (a `<div id=view>` with a
    // script) but different text/attributes; `/openredir` differs structurally
    // (an `<a href id>` in place of the div). So the scan should group the
    // snapshots as two structures, one shared by two pages.
    let spec = DomScanSpec {
        urls: vec![
            format!("http://127.0.0.1:{port}/safe"),
            format!("http://127.0.0.1:{port}/vuln"),
            format!("http://127.0.0.1:{port}/openredir"),
        ],
        quiet_ms: 300,
        rate: 100.0,
        ..Default::default()
    };
    let job = e.start_dom_scan(&me(), spec).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let snaps = e.dom_scan_snapshots(job.id, None, 100).unwrap();
    assert_eq!(snaps.len(), 3, "one snapshot per page: {snaps:?}");

    let groups = e.dom_scan_shapes(job.id).unwrap();
    assert_eq!(groups.len(), 2, "two distinct structures: {groups:?}");
    assert_eq!(
        groups[0].pages, 2,
        "the shared template groups two pages: {groups:?}"
    );
    assert_eq!(groups[1].pages, 1, "the odd page stands apart: {groups:?}");

    // The summary reports the counts.
    let summary = j.summary.expect("summary");
    assert_eq!(summary["snapshots"], 3);
    assert_eq!(summary["structures"], 2);

    // The representative's stored DOM is real and its shape string parses into
    // a tree (the pure parser over real captured output).
    let full = e.dom_snapshot(groups[0].example_id).unwrap().unwrap();
    assert!(!full.dom.is_empty(), "the serialized DOM was stored");
    assert!(full.snapshot.dom_size > 0);
    let shape_str = String::from_utf8_lossy(&full.shape);
    let tree = oxytalon_dom::parse_shape(&shape_str).expect("shape parses");
    assert_eq!(tree.tag, "html");
    assert!(tree.count() > 1, "the structure has elements: {shape_str}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_profile_scans_a_page_behind_a_login() {
    if !browser_or_skip() {
        return;
    }
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    // Without a session profile the browser gets the login wall, which has no
    // sink, so the DOM XSS on `/gated` is never reached.
    let plain = e.start_dom_scan(&me(), spec(port, "/gated")).unwrap();
    let j = wait_done(&e, plain.id).await;
    assert_eq!(j.state, "done", "{j:?}");
    assert!(
        !dom_findings(&e).iter().any(|f| f.path == "/gated"),
        "an unauthenticated scan should find nothing on /gated: {:?}",
        dom_findings(&e)
    );

    // With a profile whose `before` macro logs in, the browser's requests carry
    // the session cookie, the gated page serves its `innerHTML` sink, and the
    // fragment DOM XSS is confirmed.
    login_profile(&e, port);
    let mut s = spec(port, "/gated");
    s.session = Some(oxytalon_core::session::SessionSel::named("auth"));
    let job = e.start_dom_scan(&me(), s).unwrap();
    let j = wait_done(&e, job.id).await;
    assert_eq!(j.state, "done", "{j:?}");

    let f = dom_findings(&e);
    let xss = f
        .iter()
        .find(|f| f.check_id == "dom/xss" && f.path == "/gated")
        .unwrap_or_else(|| panic!("no dom/xss on /gated through the profile: {f:?}"));
    assert_eq!(xss.tier, Tier::Confirmed, "{xss:?}");
}
