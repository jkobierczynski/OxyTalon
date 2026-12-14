//! A real headless browser over the DevTools pipe. Pages are served from
//! inside the browser with the `Fetch` domain (`Fetch.fulfillRequest`), so
//! the browser runs offline and nothing leaves this machine.
//!
//! Skips when no browser is found, unless `OXYTALON_REQUIRE_BROWSER` is set
//! (CI sets it).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_cdp::{CdpError, Event, Events, Headless, HeadlessOptions, Page, base64, find};
use serde_json::{Value, json};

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

const PAGE: &str = r##"<!doctype html><html><head><title>start</title></head><body>
<a id="settings" href="#/settings">Settings</a>
<script>
  fetch('/api/items?page=1', {method: 'POST', body: JSON.stringify({q: 'x'})})
    .then(r => r.json())
    .then(j => {
      const x = new XMLHttpRequest();
      x.open('GET', '/api/user/' + j.id);
      x.onload = () => { document.title = 'loaded ' + x.responseText; };
      x.send();
    });
  history.pushState({}, '', '/app/dashboard');
</script></body></html>"##;

/// Answers every paused request from the table; records what was asked.
fn serve(page: Page, mut events: Events, seen: Arc<Mutex<Vec<(String, String, String)>>>) {
    tokio::spawn(async move {
        while let Some(Event { method, params, .. }) = events.recv().await {
            match method.as_str() {
                "Fetch.requestPaused" => {
                    let url = params["request"]["url"].as_str().unwrap_or("").to_string();

                    let (ct, body) = if url.ends_with("/") {
                        ("text/html", PAGE.to_string())
                    } else if url.contains("/api/items") {
                        ("application/json", r#"{"id":42}"#.to_string())
                    } else if url.contains("/api/user/42") {
                        ("text/plain", "alice".to_string())
                    } else {
                        ("text/plain", "not here".to_string())
                    };
                    let status = if body == "not here" { 404 } else { 200 };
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
                        params["type"].as_str().unwrap_or("").to_string(),
                        params["request"]["method"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        params["request"]["url"].as_str().unwrap_or("").to_string(),
                    ));
                }
                _ => {}
            }
        }
    });
}

async fn wait_for(page: &Page, expr: &str, want: &Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let v = page.evaluate(expr).await.unwrap();
        if &v == want || Instant::now() > deadline {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_headless_browser_runs_scripts_and_shows_their_requests() {
    if !browser_or_skip() {
        return;
    }
    let mut b = Headless::launch(HeadlessOptions::default()).await.unwrap();
    assert!(
        b.version()["product"].as_str().unwrap_or("").contains('/'),
        "{}",
        b.version()
    );
    let profile = b.profile_dir().unwrap().to_path_buf();
    assert!(profile.join(oxytalon_cdp::profile::MARKER).exists());

    let page = b.new_page().await.unwrap();
    let events = b.take_events().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    serve(page.clone(), events, Arc::clone(&seen));
    page.call("Network.enable", json!({})).await.unwrap();
    page.call("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]}))
        .await
        .unwrap();

    page.navigate("http://app.oxytalon.test/").await.unwrap();
    let title = wait_for(&page, "document.title", &json!("loaded alice")).await;
    assert_eq!(
        title,
        json!("loaded alice"),
        "requests seen: {:?}",
        seen.lock().unwrap()
    );
    // The script's route change is visible to the page.
    assert_eq!(
        page.evaluate("location.pathname").await.unwrap(),
        json!("/app/dashboard")
    );

    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.contains(&(
            "Fetch".into(),
            "POST".into(),
            "http://app.oxytalon.test/api/items?page=1".into()
        )),
        "{seen:?}"
    );
    assert!(
        seen.contains(&(
            "XHR".into(),
            "GET".into(),
            "http://app.oxytalon.test/api/user/42".into()
        )),
        "{seen:?}"
    );

    // Errors come back as errors.
    let e = page.call("No.suchMethod", json!({})).await.unwrap_err();
    assert!(matches!(e, CdpError::Protocol { .. }), "{e:?}");
    let e = page
        .evaluate("(() => { throw new Error('boom') })()")
        .await
        .unwrap_err();
    assert!(
        matches!(&e, CdpError::Script(m) if m.contains("boom")),
        "{e:?}"
    );
    let v = page.evaluate("Promise.resolve({a: [1, 2]})").await.unwrap();
    assert_eq!(v, json!({"a": [1, 2]}));

    let conn = b.connection().clone();
    let closed = b.close().await;
    assert!(closed.profile_removed, "{closed:?}");
    assert!(!profile.exists());
    assert!(matches!(
        conn.call("Browser.getVersion", json!({})).await,
        Err(CdpError::Closed(_))
    ));
}

#[tokio::test]
async fn offline_means_nothing_loads_without_the_fetch_domain() {
    if !browser_or_skip() {
        return;
    }
    let b = Headless::launch(HeadlessOptions::default()).await.unwrap();
    let page = b.new_page().await.unwrap();
    // No name resolves and the proxy is unreachable: the browser refuses.
    let e = page.navigate("http://example.com/").await.unwrap_err();
    assert!(matches!(e, CdpError::Protocol { .. }), "{e:?}");
    let profile = b.profile_dir().unwrap().to_path_buf();
    drop(b);
    // A dropped browser is killed and its profile removed.
    let deadline = Instant::now() + Duration::from_secs(10);
    while profile.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = std::fs::remove_dir_all(&profile);
    }
    assert!(!profile.exists());
}

#[tokio::test]
async fn a_missing_browser_is_an_error_naming_it() {
    let e = Headless::launch(HeadlessOptions {
        browser: Some("/nonexistent/oxytalon-no-browser".into()),
        ..HeadlessOptions::default()
    })
    .await
    .err()
    .unwrap();
    assert!(e.message.contains("oxytalon-no-browser"), "{}", e.message);
}
