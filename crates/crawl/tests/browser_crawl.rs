//! The SPA crawl logic driving a real headless browser: the collector script
//! reads a small single-page app, its selectors are clicked, its forms
//! filled, and every state is reached again from its path. Pages are served
//! inside the browser with `Fetch.fulfillRequest`, so nothing leaves this
//! machine.
//!
//! Skips when no browser is found, unless `OXYTALON_REQUIRE_BROWSER` is set
//! (CI sets it).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_cdp::{Event, Events, Headless, HeadlessOptions, Page, base64, find};
use oxytalon_crawl::spa::{
    Action, COLLECTOR_JS, FillValue, Kind, Next, Options, Outcome, Snapshot, Spa, state_key,
};
use serde_json::{Value, json};

const ORIGIN: &str = "http://spa.oxytalon.test";

const APP: &str = r##"<!doctype html><html><head><title>Shop</title></head><body>
<nav>
  <button id="nav-home" onclick="show('home')">Home</button>
  <button id="nav-reports" onclick="show('reports')">Reports</button>
  <a id="nav-settings" href="#/settings">Settings</a>
  <span id="logout" style="cursor:pointer" onclick="location.href='/logout'">Log out</span>
</nav>
<main id="view"></main>
<script>
  function show(v) {
    const m = document.getElementById('view');
    if (v === 'reports') {
      m.innerHTML = '<h1>Reports</h1><table><tr><td>2024</td></tr></table>' +
        '<div role="tab" id="tab-q1" onclick="this.insertAdjacentHTML(\'afterend\', \'<ol><li>Jan</li></ol>\')">Q1</div>';
      fetch('/api/reports/2024?period=year').then(r => r.json());
    } else if (v === 'settings') {
      m.innerHTML = '<h1>Settings</h1><section><p>Theme</p></section>';
    } else {
      m.innerHTML = '<h1>Home</h1><form id="search" action="/search" method="get">' +
        '<input name="q" required><button>Search</button></form>' +
        '<form id="buy" action="/orders" method="post"><input name="qty"><button>Buy</button></form>';
    }
  }
  window.addEventListener('hashchange', route);
  function route() { show(location.hash === '#/settings' ? 'settings' : 'home'); }
  route();
</script></body></html>"##;

/// Forms whose fields shadow the form's own properties (`form.action`,
/// `form.id` are then the `<input>` elements: TWiki's pages have such
/// forms), and an anchor inside inline SVG.
const CLOBBERED: &str = r##"<!doctype html><html><head><title>Docs</title></head><body>
<form action="/view" method="get" onclick="void 0"><input type="hidden" name="action" value="view">
<input name="id" value="1"><input name="topic"><button>Go</button></form>
<svg width="40" height="40"><a href="/svg-link"><rect width="40" height="40"/></a></svg>
<a href="relative">relative</a>
</body></html>"##;

const RESULTS: &str = r##"<!doctype html><html><head><title>Results</title></head><body>
<ul><li><a href="/">back</a></li></ul></body></html>"##;

fn browser_or_skip() -> bool {
    if find(None).is_ok() {
        return true;
    }
    assert!(
        std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_none(),
        "OXYTALON_REQUIRE_BROWSER is set but no browser was found"
    );
    eprintln!("no Chromium-family browser found; skipping");
    false
}

type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

fn serve(page: Page, mut events: Events, seen: Seen) {
    tokio::spawn(async move {
        while let Some(Event { method, params, .. }) = events.recv().await {
            match method.as_str() {
                "Fetch.requestPaused" => {
                    let url = params["request"]["url"].as_str().unwrap_or("").to_string();
                    let path = url.strip_prefix(ORIGIN).unwrap_or("");
                    let (status, ct, body) = if path == "/" || path.starts_with("/#") {
                        (200, "text/html", APP)
                    } else if path == "/docs/clobbered" {
                        (200, "text/html", CLOBBERED)
                    } else if path.starts_with("/search") {
                        (200, "text/html", RESULTS)
                    } else if path.starts_with("/api/") {
                        (200, "application/json", "{}")
                    } else {
                        (404, "text/plain", "not here")
                    };
                    let _ = page
                        .call(
                            "Fetch.fulfillRequest",
                            json!({
                                "requestId": params["requestId"],
                                "responseCode": status,
                                "responseHeaders": [{"name": "Content-Type", "value": ct}],
                                "body": base64(body.as_bytes()),
                            }),
                        )
                        .await;
                }
                "Network.requestWillBeSent" => {
                    seen.lock().unwrap().push((
                        params["request"]["method"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        params["request"]["url"].as_str().unwrap_or("").to_string(),
                        params["type"].as_str().unwrap_or("").to_string(),
                    ));
                }
                _ => {}
            }
        }
    });
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// Do one step in the page, as the engine will.
async fn run(page: &Page, a: &Action) -> Result<(), String> {
    match a {
        Action::Navigate { url } => {
            // A fresh document each time, so a path replays from the start.
            page.navigate("about:blank")
                .await
                .map_err(|e| e.to_string())?;
            page.navigate(url).await.map_err(|e| e.to_string())?;
        }
        Action::Click { selector, .. } => {
            let js = format!(
                "(() => {{ const e = document.querySelector({}); if (!e) return false; e.click(); return true; }})()",
                json!(selector)
            );
            if page.evaluate(&js).await.map_err(|e| e.to_string())? != json!(true) {
                return Err(format!("{selector} not found"));
            }
        }
        Action::Submit {
            form,
            fills,
            button,
        } => {
            for f in fills {
                let set = match &f.value {
                    FillValue::Text(t) | FillValue::Select(t) => format!("e.value = {};", json!(t)),
                    FillValue::Check => "e.checked = true;".to_string(),
                };
                let js = format!(
                    "(() => {{ const e = document.querySelector({}); if (e) {{ {set} }} }})()",
                    json!(f.selector)
                );
                page.evaluate(&js).await.map_err(|e| e.to_string())?;
            }
            let js = match button {
                Some(b) => format!("document.querySelector({}).click()", json!(b)),
                None => format!("document.querySelector({}).requestSubmit()", json!(form)),
            };
            page.evaluate(&js).await.map_err(|e| e.to_string())?;
        }
    }
    settle().await;
    Ok(())
}

async fn snapshot(page: &Page) -> Result<Snapshot, String> {
    let v: Value = page
        .evaluate(COLLECTOR_JS)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

async fn replay(page: &Page, path: &[Action]) -> Result<Snapshot, String> {
    for a in path {
        run(page, a).await?;
    }
    snapshot(page).await
}

#[tokio::test]
async fn a_small_spa_is_crawled_through_a_real_browser() {
    if !browser_or_skip() {
        return;
    }
    let mut b = Headless::launch(HeadlessOptions::default()).await.unwrap();
    let page = b.new_page().await.unwrap();
    let events = b.take_events().unwrap();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    serve(page.clone(), events, Arc::clone(&seen));
    page.call("Network.enable", json!({})).await.unwrap();
    page.call("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]}))
        .await
        .unwrap();

    let mut spa = Spa::new(&[format!("{ORIGIN}/")], Options::default());
    while let Next::Run(task) = spa.step() {
        seen.lock().unwrap().clear();
        let out = match replay(&page, &task.path).await {
            Ok(s) => Outcome::Seen(s),
            Err(e) => Outcome::Failed(e),
        };
        let rec = spa.record(&task, out);
        let reqs = seen.lock().unwrap().clone();
        for (m, u, k) in reqs {
            spa.request(&m, &u, Kind::from_cdp(&k), rec.state, None);
        }
    }
    let report = spa.report();
    let titles: Vec<String> = report
        .states
        .iter()
        .map(|s| format!("{} {}", s.title, s.url))
        .collect();

    assert!(report.failed.is_empty(), "{:?}", report.failed);
    // The reports screen (a button click), its tab (a second click), the
    // settings route (a hash link) and the search results (a GET form).
    let has = |pred: &dyn Fn(&oxytalon_crawl::spa::State) -> bool| report.states.iter().any(pred);
    assert!(
        has(&|s| s
            .path
            .iter()
            .any(|a| matches!(a, Action::Click { selector, .. } if selector == "#nav-reports"))),
        "{titles:?}"
    );
    assert!(has(&|s| s.url.ends_with("#/settings")), "{titles:?}");
    assert!(has(&|s| s.title == "Results"), "{titles:?}");
    assert!(
        has(&|s| s
            .path
            .iter()
            .any(|a| matches!(a, Action::Click { selector, .. } if selector == "#tab-q1"))),
        "{titles:?}"
    );

    // Log out (a pointer-cursor span) and the POST form were left alone.
    assert!(
        report.skipped.iter().any(|s| s.what.contains("Log out")),
        "{:?}",
        report.skipped
    );
    assert!(
        report.skipped.iter().any(|s| s.what.contains("#buy")),
        "{:?}",
        report.skipped
    );
    let api = report
        .endpoints
        .iter()
        .find(|e| e.route == "/api/reports/{id}")
        .expect("the reports API was seen");
    assert!(api.dynamic, "{api:?}");
    assert!(api.params.contains("period"));
    assert!(
        report
            .endpoints
            .iter()
            .all(|e| !e.route.starts_with("/logout") && !e.route.starts_with("/orders")),
        "{:?}",
        report.endpoints
    );

    // Each state is reached again from its path.
    for s in &report.states {
        let again = replay(&page, &s.path).await.unwrap();
        assert_eq!(state_key(&again), s.key, "{} via {:?}", s.url, s.path);
    }

    let closed = b.close().await;
    assert!(closed.profile_removed);
}

#[tokio::test]
async fn shadowed_form_properties_and_svg_anchors_are_read_as_strings() {
    if !browser_or_skip() {
        return;
    }
    let mut b = Headless::launch(HeadlessOptions::default()).await.unwrap();
    let page = b.new_page().await.unwrap();
    let events = b.take_events().unwrap();
    serve(page.clone(), events, Arc::new(Mutex::new(Vec::new())));
    page.call("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]}))
        .await
        .unwrap();
    page.navigate(&format!("{ORIGIN}/docs/clobbered"))
        .await
        .unwrap();
    settle().await;
    let snap = snapshot(&page).await.unwrap();
    let form = &snap.forms[0];
    assert_eq!(form.action, format!("{ORIGIN}/view"));
    assert_eq!(form.id, "");
    let hrefs: Vec<_> = snap
        .elements
        .iter()
        .filter_map(|e| e.href.clone())
        .collect();
    assert!(hrefs.contains(&format!("{ORIGIN}/svg-link")), "{hrefs:?}");
    assert!(
        hrefs.contains(&format!("{ORIGIN}/docs/relative")),
        "{hrefs:?}"
    );
    // The form itself is clickable (onclick); its id is the attribute's.
    assert!(
        snap.elements.iter().all(|e| e.id.is_empty()),
        "{:?}",
        snap.elements
    );
    let _ = b.close().await;
}
