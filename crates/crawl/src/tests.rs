use super::*;

/// Drive a crawl against a fake site: a map of "METHOD /target" to
/// (status, content_type, body). Returns the report.
fn run(seeds: &[&str], opts: Options, site: &[(&str, (u16, &str, &str))]) -> (Report, Vec<String>) {
    let look = |key: &str| -> (u16, String, Vec<u8>) {
        for (k, (s, ct, b)) in site {
            if *k == key {
                return (*s, ct.to_string(), b.as_bytes().to_vec());
            }
        }
        (404, "text/plain".into(), b"not found".to_vec())
    };
    let seeds: Vec<String> = seeds.iter().map(|s| s.to_string()).collect();
    let mut crawl = Crawl::new(&seeds, opts);
    let mut fetched = Vec::new();
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000, "crawl did not terminate");
        match crawl.step() {
            Step::Done => break,
            Step::Robots(u) => {
                let (status, _, body) = look(&format!("GET {}", u.target()));
                let text = if status == 200 {
                    String::from_utf8_lossy(&body).into_owned()
                } else {
                    String::new()
                };
                crawl.set_robots(&u.host, &text);
            }
            Step::Fetch(req) => {
                let key = format!("{} {}", req.method, req.url.target());
                fetched.push(key.clone());
                let (status, ct, body) = look(&key);
                crawl.record(&req, status, &ct, &body);
            }
        }
    }
    (crawl.report(), fetched)
}

const HOME: &str = r#"<html><body>
    <a href="/about">About</a>
    <a href="/products?page=1">Products</a>
    <a href="https://other.test/x">offsite</a>
    <a href="/about">dup</a>
    <a href="mailto:x@y.z">mail</a>
    <form action="/search" method="get"><input name="q" value="test"></form>
    <form action="/login" method="post"><input name="u"><input name="p"></form>
</body></html>"#;

fn site() -> Vec<(&'static str, (u16, &'static str, &'static str))> {
    vec![
        (
            "GET /robots.txt",
            (
                200,
                "text/plain",
                "User-agent: *\nDisallow: /admin\nSitemap: https://shop.test/sitemap.xml",
            ),
        ),
        ("GET /", (200, "text/html", HOME)),
        (
            "GET /about",
            (
                200,
                "text/html",
                "<html><a href='/about/team'>team</a></html>",
            ),
        ),
        ("GET /about/team", (200, "text/html", "<html>team</html>")),
        (
            "GET /products?page=1",
            (
                200,
                "text/html",
                r#"<a href="/products?page=2">next</a> <a href="/admin">admin</a>"#,
            ),
        ),
        ("GET /products?page=2", (200, "text/html", "end")),
        ("GET /search?q=test", (200, "text/html", "results")),
        (
            "GET /sitemap.xml",
            (
                200,
                "application/xml",
                "<urlset><url><loc>https://shop.test/deep</loc></url></urlset>",
            ),
        ),
        ("GET /deep", (200, "text/html", "deep page")),
    ]
}

#[test]
fn crawls_links_forms_robots_and_sitemap() {
    let (report, fetched) = run(&["https://shop.test/"], Options::default(), &site());
    let visited: Vec<&str> = report.visited.iter().map(|v| v.url.as_str()).collect();

    assert!(fetched.contains(&"GET /".to_string()));
    assert!(visited.iter().any(|u| u.ends_with("/about")));
    assert!(visited.iter().any(|u| u.ends_with("/about/team")));
    assert!(visited.iter().any(|u| u.contains("/products?page=2")));
    // GET form became a request.
    assert!(
        visited.iter().any(|u| u.contains("/search?q=test")),
        "{visited:?}"
    );
    // Sitemap from robots.txt was read and its loc fetched.
    assert!(report.robots_hosts.contains(&"shop.test".to_string()));
    assert!(
        visited.iter().any(|u| u.ends_with("/deep")),
        "sitemap loc: {visited:?}"
    );

    // Off-site link excluded (same_host default).
    assert!(
        report
            .excluded
            .iter()
            .any(|e| e.url.contains("other.test") && e.reason.contains("host"))
    );
    // robots.txt disallows /admin.
    assert!(
        report
            .excluded
            .iter()
            .any(|e| e.url.ends_with("/admin") && e.reason == "robots.txt"),
        "{:?}",
        report.excluded
    );
    // POST form not submitted by default, so /login is never fetched.
    assert!(!fetched.iter().any(|k| k.contains("/login")));
}

#[test]
fn depth_limit_is_honoured() {
    let opts = Options {
        max_depth: 1,
        ..Options::default()
    };
    let (report, _) = run(&["https://shop.test/"], opts, &site());
    let visited: Vec<&str> = report.visited.iter().map(|v| v.url.as_str()).collect();
    assert!(visited.iter().any(|u| u.ends_with("/about")), "depth 1 ok");
    // /about/team is depth 2: fetched would be a link off /about (depth 1),
    // so depth 2 > max_depth 1 means it is never queued.
    assert!(
        !visited.iter().any(|u| u.ends_with("/about/team")),
        "depth 2 skipped"
    );
}

#[test]
fn page_budget_stops_the_crawl() {
    let opts = Options {
        max_pages: 2,
        ..Options::default()
    };
    let (report, fetched) = run(&["https://shop.test/"], opts, &site());
    assert_eq!(fetched.len(), 2, "stopped at the budget");
    assert_eq!(report.visited.len(), 2);
}

#[test]
fn post_forms_need_opt_in() {
    let opts = Options {
        submit_forms: true,
        ..Options::default()
    };
    let (_, fetched) = run(&["https://shop.test/"], opts, &site());
    assert!(fetched.iter().any(|k| k == "POST /login"), "{fetched:?}");
}

#[test]
fn robots_can_be_ignored() {
    let opts = Options {
        follow_robots: false,
        ..Options::default()
    };
    let (report, fetched) = run(&["https://shop.test/"], opts, &site());
    // robots.txt is never fetched, and /admin is reached (as a link).
    assert!(!fetched.contains(&"GET /robots.txt".to_string()));
    assert!(fetched.contains(&"GET /admin".to_string()));
    assert!(report.robots_hosts.is_empty());
}

#[test]
fn invalid_seeds_are_reported() {
    let (report, fetched) = run(&["not-a-url"], Options::default(), &site());
    assert!(fetched.is_empty());
    assert_eq!(report.excluded[0].url, "not-a-url");
}
