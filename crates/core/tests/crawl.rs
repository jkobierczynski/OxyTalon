//! The crawler end to end: an engine, a small static local site (home page
//! with links, a deeper page, a GET form, a robots.txt that disallows one
//! path and names a sitemap), and the safety rails (scope, depth, page
//! budget, robots, preview). The crawl walks the site through the
//! scope-checked connector and records each page as a flow that replay,
//! fuzzing and scans can start from.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::crawl::CrawlSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

/// What the site answers at `path` (ignoring the query): (status, ct, body).
/// A tiny shop: home links to /a and /b (and offsite + /secret), /a links
/// deeper to /c, a GET form posts to /search, robots.txt blocks /secret.
fn site(path: &str, port: u16) -> (u16, &'static str, String) {
    match path {
        "/" => (
            200,
            "text/html",
            format!(
                "<html><body>\
                 <a href=\"/a\">a</a> <a href=\"/b\">b</a> \
                 <a href=\"/secret\">secret</a> \
                 <a href=\"https://offsite.test/x\">off</a> \
                 <form action=\"/search\" method=\"get\"><input name=\"q\" value=\"hi\"></form>\
                 <a href=\"http://127.0.0.1:{port}/a\">dup</a>\
                 </body></html>"
            ),
        ),
        "/a" => (200, "text/html", "<html><a href=\"/c\">c</a></html>".into()),
        "/b" => (200, "text/html", "<html>b</html>".into()),
        "/c" => (200, "text/html", "<html>c</html>".into()),
        "/search" => (200, "text/html", "<html>results</html>".into()),
        "/secret" => (200, "text/html", "<html>secret</html>".into()),
        "/robots.txt" => (
            200,
            "text/plain",
            "User-agent: *\nDisallow: /secret\n".into(),
        ),
        _ => (404, "text/plain", "nope".into()),
    }
}

async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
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
                let path = target.split('?').next().unwrap_or("/");
                let (status, ct, body) = site(path, port);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    let resolver = Resolver::Static(
        [(
            "offsite.test".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        )]
        .into(),
    );
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    // Only the loopback port is in scope; offsite.test is denied even though
    // it resolves to loopback, so an off-site link is refused, not followed.
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[{{"host":"offsite.test"}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn spec(port: u16) -> CrawlSpec {
    CrawlSpec {
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        rate: 1000.0,
        ..CrawlSpec::default()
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
            start.elapsed() < Duration::from_secs(60),
            "crawl {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// How many recorded flows match a path filter.
fn flows_at(engine: &Engine, path: &str) -> usize {
    engine
        .query_flows(&format!("path={path}"), 0, None, false)
        .unwrap()
        .flows
        .len()
}

#[tokio::test]
async fn walks_links_forms_and_obeys_robots_and_scope() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let job = engine.start_crawl(&me(), spec(port)).unwrap();
    assert_eq!(job.kind, "crawl");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);

    // Every linked page was fetched and recorded as a flow.
    assert_eq!(flows_at(&engine, "/"), 1, "home");
    assert_eq!(flows_at(&engine, "/a"), 1, "linked page a (fetched once)");
    assert_eq!(flows_at(&engine, "/b"), 1, "linked page b");
    assert_eq!(flows_at(&engine, "/c"), 1, "deep page c reached via a");
    assert_eq!(flows_at(&engine, "/search"), 1, "GET form became a request");

    // robots.txt disallows /secret, so it is never fetched.
    let hits = seen.lock().unwrap().clone();
    assert!(
        hits.iter().any(|t| t.starts_with("/robots.txt")),
        "robots.txt read: {hits:?}"
    );
    assert!(
        !hits.iter().any(|t| t.starts_with("/secret")),
        "robots-disallowed path never fetched: {hits:?}"
    );
    // The off-site link (denied by scope) was never contacted.
    assert!(
        !hits.iter().any(|t| t.contains("offsite")),
        "off-site link not followed: {hits:?}"
    );
    assert_eq!(done.sent, 5, "home, a, b, c, search");
}

#[tokio::test]
async fn depth_limit_stops_the_deep_page() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let s = CrawlSpec {
        max_depth: 1,
        ..spec(port)
    };
    let done = wait_done(&engine, engine.start_crawl(&me(), s).unwrap().id).await;
    assert_eq!(done.state, "done");
    assert_eq!(flows_at(&engine, "/a"), 1, "depth 1 reached");
    assert_eq!(flows_at(&engine, "/c"), 0, "depth 2 skipped");
}

#[tokio::test]
async fn page_budget_caps_the_crawl() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let s = CrawlSpec {
        max_pages: 2,
        ..spec(port)
    };
    let done = wait_done(&engine, engine.start_crawl(&me(), s).unwrap().id).await;
    assert_eq!(done.state, "done");
    assert_eq!(done.sent, 2, "stopped at the page budget");
}

#[tokio::test]
async fn preview_sends_nothing() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let preview = engine.preview_crawl(&me(), &spec(port)).unwrap();
    assert_eq!(preview.id, 0);
    assert_eq!(preview.state, "preview");
    assert!(seen.lock().unwrap().is_empty(), "preview contacts nothing");
    assert!(
        engine
            .query_flows("", 0, None, false)
            .unwrap()
            .flows
            .is_empty(),
        "preview records no flows"
    );
}

#[tokio::test]
async fn invalid_seed_is_rejected() {
    let (port, _seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    let s = CrawlSpec {
        seeds: vec!["not-a-url".into()],
        ..spec(port)
    };
    assert!(engine.start_crawl(&me(), s).is_err(), "bad seed refused");
}
