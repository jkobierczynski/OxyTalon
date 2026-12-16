//! Content discovery end to end: an engine and a small local site with a
//! catch-all for unknown names under /app/, a forbidden directory, an
//! exposed .env, a backup of a page, a route only named in JavaScript, a
//! reflected parameter and a throttled path. Discovery reports what exists,
//! not the catch-all answers, records every request as a flow (component
//! `discover`), and stays in scope.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::discover::DiscoverSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_discover::List;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, ResultQuery, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

/// (status, extra headers, content type, body) for a request target.
fn site(target: &str, throttled: &mut bool) -> (u16, String, &'static str, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/" => (
            200,
            String::new(),
            "text/html",
            "<html><a href=/index.php>shop</a></html>".into(),
        ),
        "/index.php" => (
            200,
            String::new(),
            "text/html",
            "<html><script src=\"/static/app.js\"></script>Welcome to the shop</html>".into(),
        ),
        "/index.php.bak" => (
            200,
            String::new(),
            "application/octet-stream",
            "<?php $db_pass='x';".into(),
        ),
        "/static/app.js" => (
            200,
            String::new(),
            "application/javascript",
            "fetch('/api/internal/report'); fetch(\"https://elsewhere.test/x\");".into(),
        ),
        "/api/internal/report" => (
            200,
            String::new(),
            "application/json",
            "{\"rows\":[1,2,3]}".into(),
        ),
        "/.env" => (
            200,
            String::new(),
            "text/plain",
            "APP_KEY=base64:abc\nDB_PASSWORD=hunter2".into(),
        ),
        "/admin" => (
            301,
            "Location: /admin/\r\n".into(),
            "text/html",
            String::new(),
        ),
        "/admin/" => (403, String::new(), "text/html", "<h1>Forbidden</h1>".into()),
        "/search.php" => {
            let q = query
                .split('&')
                .find_map(|p| p.strip_prefix("q="))
                .unwrap_or("");
            (
                200,
                String::new(),
                "text/html",
                format!(
                    "<h1>Search</h1><p>Results for {q}</p>{}",
                    // A hidden switch no word list has: only learned names find it.
                    if query.split('&').any(|p| p.starts_with("zzlearned=")) {
                        "<p>internal mode</p>"
                    } else {
                        ""
                    }
                ),
            )
        }
        "/slow" if !*throttled => {
            *throttled = true;
            (
                429,
                "Retry-After: 1\r\n".into(),
                "text/plain",
                "slow down".into(),
            )
        }
        "/slow" => (200, String::new(), "text/plain", "ok now".into()),
        p if p.starts_with("/app/") => (
            200,
            String::new(),
            "text/html",
            format!("<html><h1>Our app</h1><p>Page {p} is not here; try the menu.</p></html>"),
        ),
        "/logout" => (200, String::new(), "text/plain", "bye".into()),
        _ => (404, String::new(), "text/plain", "nope".into()),
    }
}

async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let throttled = Arc::new(Mutex::new(false));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            let throttled = throttled.clone();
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
                let line = String::from_utf8_lossy(buf.split(|b| *b == b'\r').next().unwrap())
                    .into_owned();
                let target = line.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(target.clone());
                let (status, headers, ct, body) = site(&target, &mut throttled.lock().unwrap());
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{headers}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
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

fn spec(port: u16) -> DiscoverSpec {
    DiscoverSpec {
        urls: vec![format!("http://127.0.0.1:{port}/")],
        lists: vec![List::Config, List::Backups],
        words: [
            "admin",
            "index.php",
            "search.php",
            "static",
            "slow",
            "logout",
            "app",
            "app/a",
            "app/b.php",
        ]
        .map(String::from)
        .to_vec(),
        extensions: vec!["php".into()],
        exclude: vec!["/logout".into()],
        rate: 1000.0,
        ..DiscoverSpec::default()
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
            start.elapsed() < Duration::from_secs(90),
            "discovery {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn finds_what_exists_and_not_the_catch_all() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let job = engine.start_discovery(&me(), spec(port)).unwrap();
    assert_eq!(job.kind, "discover");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);

    let results = engine
        .job_results(
            job.id,
            ResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results;
    let found: Vec<(String, String, String)> = results
        .iter()
        .map(|r| {
            let x = r.extra.as_ref().unwrap();
            let url = x["url"].as_str().unwrap();
            let path = url.split_once(&format!(":{port}")).unwrap().1.to_string();
            (
                path,
                x["kind"].as_str().unwrap().to_string(),
                x["class"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let has = |path: &str, kind: &str, class: &str| {
        found
            .iter()
            .any(|(p, k, c)| p == path && k == kind && c == class)
    };
    assert!(has("/.env", "config", "found"), "{found:#?}");
    assert!(has("/admin/", "word", "forbidden"), "{found:#?}");
    assert!(has("/index.php", "word", "found"), "{found:#?}");
    assert!(has("/index.php.bak", "backup", "found"), "{found:#?}");
    assert!(has("/api/internal/report", "route", "found"), "{found:#?}");
    assert!(has("/slow", "word", "found"), "{found:#?}");
    assert!(
        found
            .iter()
            .any(|(p, k, c)| p.starts_with("/search.php?q=") && k == "param" && c == "reflected"),
        "{found:#?}"
    );
    // The catch-all under /app/ answered 200 to everything: /app/ is
    // there, but nothing in it is reported (nor app/a, app/b.php).
    assert!(
        !found
            .iter()
            .any(|(p, _, _)| p.starts_with("/app/") && p != "/app/"),
        "{found:#?}"
    );

    let hits = seen.lock().unwrap().clone();
    // Never the excluded path, never off-site.
    assert!(!hits.iter().any(|t| t.starts_with("/logout")), "{hits:?}");
    assert!(!hits.iter().any(|t| t.contains("elsewhere")), "{hits:?}");
    // The throttled path was tried again after its 429, and asked once
    // more, unchanged, as the baseline of its parameter search.
    assert_eq!(hits.iter().filter(|t| *t == "/slow").count(), 3, "{hits:?}");

    // Every request is a flow tagged `discover`.
    let mut recorded = 0;
    let mut after = None;
    loop {
        let page = engine
            .query_flows("component=discover", 1000, after, false)
            .unwrap();
        recorded += page.flows.len() as u64;
        match page.next_after {
            Some(n) if !page.flows.is_empty() => after = Some(n),
            _ => break,
        }
    }
    assert_eq!(recorded, done.sent, "every request recorded");
    assert_eq!(hits.len() as u64, done.sent);

    let summary = done.summary.unwrap();
    assert!(summary["soft_404"].as_u64().unwrap() > 0, "{summary}");
    assert!(summary["throttled"].as_u64().unwrap() >= 1, "{summary}");
    assert!(summary["lookalikes"].is_array(), "{summary}");

    let audit = engine.audit(50).unwrap();
    assert!(audit.iter().any(|a| a.action == "discover.start"));
}

#[tokio::test]
async fn names_seen_before_are_tried_and_previews_send_nothing() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let preview = engine.preview_discovery(&me(), &spec(port)).unwrap();
    assert_eq!((preview.id, preview.state.as_str()), (0, "preview"));
    assert!(preview.message.unwrap().contains("discover content under"));
    assert!(seen.lock().unwrap().is_empty(), "a preview sends nothing");

    // A first discovery records /index.php; a second one with no words
    // still tries its backups, from the name seen on the host.
    let first = DiscoverSpec {
        lists: Vec::new(),
        words: vec!["index.php".into()],
        params: false,
        ..spec(port)
    };
    let j = engine.start_discovery(&me(), first).unwrap();
    wait_done(&engine, j.id).await;
    // Flows from discovery are not "seen" names, so record one as a crawl would.
    let crawl = oxytalon_core::crawl::CrawlSpec {
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        rate: 1000.0,
        ..Default::default()
    };
    let c = engine.start_crawl(&me(), crawl).unwrap();
    wait_done(&engine, c.id).await;
    seen.lock().unwrap().clear();

    let second = DiscoverSpec {
        lists: vec![List::Backups],
        words: Vec::new(),
        params: false,
        routes: false,
        ..spec(port)
    };
    let j = engine.start_discovery(&me(), second).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done");
    let hits = seen.lock().unwrap().clone();
    assert!(hits.iter().any(|t| t == "/index.php.bak"), "{hits:?}");
}

#[tokio::test]
async fn bad_specs_are_refused() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    for bad in [
        DiscoverSpec {
            urls: vec!["not a url".into()],
            ..spec(port)
        },
        DiscoverSpec {
            urls: Vec::new(),
            ..spec(port)
        },
        DiscoverSpec {
            rate: 0.0,
            ..spec(port)
        },
        DiscoverSpec {
            max_depth: 99,
            ..spec(port)
        },
        DiscoverSpec {
            words: vec!["a\nb".into()],
            ..spec(port)
        },
    ] {
        assert!(engine.start_discovery(&me(), bad).is_err());
    }
}

/// Parameter names found by `job`, as `path?query` targets.
fn param_hits(engine: &Engine, job: i64, port: u16) -> Vec<String> {
    engine
        .job_results(
            job,
            ResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results
        .iter()
        .filter_map(|r| {
            let x = r.extra.as_ref()?;
            (x["kind"] == "param").then(|| {
                let url = x["url"].as_str().unwrap();
                url.split_once(&format!(":{port}")).unwrap().1.to_string()
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parameter_names_learned_from_traffic_are_tried() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let params_only = || DiscoverSpec {
        lists: Vec::new(),
        words: vec!["search.php".into()],
        ..spec(port)
    };

    let j = engine.start_discovery(&me(), params_only()).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let before = param_hits(&engine, j.id, port);
    assert!(
        !before.iter().any(|t| t.contains("zzlearned")),
        "no list has it: {before:?}"
    );

    // The browser saw a link that uses it; the passive worker learns the name.
    let body = r#"<a href="/other?zzlearned=1">x</a>"#;
    engine
        .record_flow(NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            ip: Some("127.0.0.1".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/home".into(),
            request: CapturedMessage {
                head: format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body: body.as_bytes().to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(200),
            started_ms: oxytalon_store::now_ms(),
            ttfb_ms: Some(1),
            duration_ms: Some(2),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        })
        .unwrap();
    assert!(engine.passive_idle(Duration::from_secs(10)).await);

    let j = engine.start_discovery(&me(), params_only()).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let after = param_hits(&engine, j.id, port);
    assert!(
        after
            .iter()
            .any(|t| t.starts_with("/search.php?") && t.contains("zzlearned")),
        "{after:?}"
    );
}

/// A fake SecLists copy: only the files the small lists read.
fn fake_seclists(root: &Path) {
    let web = root.join("Discovery").join("Web-Content");
    std::fs::create_dir_all(web.join("BurpSuite-ParamMiner")).unwrap();
    std::fs::write(web.join("common.txt"), "# comment\nadmin\nnothing-here\n").unwrap();
    std::fs::write(web.join("burp-parameter-names.txt"), "id\nzzlearned\n").unwrap();
    std::fs::write(
        web.join("BurpSuite-ParamMiner").join("lowercase-headers"),
        "x-forwarded-host\n",
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seclists_is_found_in_the_project_directories_and_used() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);
    let sl = tempfile::tempdir().unwrap();
    fake_seclists(sl.path());

    // Only a person names directories; they must be absolute.
    let agent = Origin::Agent("a".into());
    assert_eq!(
        engine
            .set_wordlist_dirs(&agent, vec![sl.path().to_path_buf()])
            .unwrap_err()
            .code,
        oxytalon_model::ErrorCode::PermissionDenied
    );
    assert_eq!(
        engine
            .set_wordlist_dirs(&me(), vec!["relative/sl".into()])
            .unwrap_err()
            .code,
        oxytalon_model::ErrorCode::InvalidArgument
    );
    let s = engine
        .set_wordlist_dirs(&me(), vec![sl.path().to_path_buf()])
        .unwrap();
    assert_eq!(s.dirs, [sl.path().to_path_buf()]);
    let audit = engine.audit(20).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "wordlists.dirs.set"),
        "audited"
    );
    if std::env::var_os("SECLISTS").is_some() {
        return; // $SECLISTS comes first; the rest needs our copy.
    }
    assert_eq!(s.root.as_deref(), Some(sl.path()));
    let small = |k| {
        s.lists
            .iter()
            .find(|l| l.kind == k && l.size == oxytalon_core::wordlists::Size::Small)
            .unwrap()
            .clone()
    };
    assert!(small(oxytalon_core::wordlists::Kind::Content).complete);
    assert!(small(oxytalon_core::wordlists::Kind::Headers).complete);
    // Large params needs a second file this copy lacks.
    assert!(
        !s.lists
            .iter()
            .find(|l| l.kind == oxytalon_core::wordlists::Kind::Params
                && l.size == oxytalon_core::wordlists::Size::Large)
            .unwrap()
            .complete
    );
    assert_eq!(
        engine
            .seclists_words(
                oxytalon_core::wordlists::Kind::Content,
                oxytalon_core::wordlists::Size::Small
            )
            .unwrap(),
        ["admin", "nothing-here"]
    );

    let spec = DiscoverSpec {
        lists: Vec::new(),
        words: vec!["search.php".into()],
        observed: false,
        seclists: Some(oxytalon_core::wordlists::Size::Small),
        ..spec(port)
    };
    let preview = engine.preview_discovery(&me(), &spec).unwrap();
    assert!(
        preview.message.unwrap().contains("SecLists (small)"),
        "the plan says so"
    );
    let j = engine.start_discovery(&me(), spec).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    let hits = seen.lock().unwrap().clone();
    assert!(
        hits.iter().any(|t| t == "/admin/" || t == "/admin"),
        "{hits:?}"
    );
    let params = param_hits(&engine, j.id, port);
    assert!(
        params
            .iter()
            .any(|t| t.starts_with("/search.php?") && t.contains("zzlearned")),
        "{params:?}"
    );
}
