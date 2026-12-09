use super::*;

/// A canned answer.
struct Page {
    status: u16,
    location: Option<String>,
    ct: &'static str,
    body: String,
}

fn page(status: u16, ct: &'static str, body: &str) -> Page {
    Page {
        status,
        location: None,
        ct,
        body: body.to_string(),
    }
}

fn redirect(to: &str) -> Page {
    Page {
        status: 301,
        location: Some(to.to_string()),
        ct: "text/html",
        body: String::new(),
    }
}

/// Run `d` against `site` until done; returns the requests made.
fn run(d: &mut Discovery, site: impl Fn(&Url) -> Page) -> Vec<Request> {
    let mut sent = Vec::new();
    while let Step::Fetch(req) = d.step() {
        let p = site(&req.url);
        d.record(
            req.id,
            &Response {
                status: Some(p.status),
                location: p.location.as_deref(),
                content_type: p.ct,
                body: p.body.as_bytes(),
                retry_after: None,
            },
        );
        sent.push(req);
        assert!(sent.len() < 200_000, "runaway");
    }
    sent
}

fn words(w: &[&str]) -> Options {
    Options {
        lists: Vec::new(),
        words: w.iter().map(|s| s.to_string()).collect(),
        extensions: vec!["php".into()],
        params: false,
        routes: false,
        ..Options::default()
    }
}

fn base() -> Url {
    Url::parse("http://lab.test/").unwrap()
}

fn found(d: &Discovery) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = d
        .hits()
        .iter()
        .map(|h| (Url::parse(&h.url).unwrap().target(), h.class.clone()))
        .collect();
    v.sort();
    v
}

#[test]
fn finds_files_and_directories_and_recurses() {
    let mut d = Discovery::new(&[base()], words(&["admin", "login", "secret"]));
    let site = |u: &Url| match u.target().as_str() {
        "/" => page(200, "text/html", "home"),
        "/admin" => redirect("/admin/"),
        "/admin/" => page(403, "text/html", "no"),
        "/login.php" => page(200, "text/html", "<form>login</form>"),
        "/admin/secret" => page(401, "text/plain", "auth"),
        "/admin/secret/" => page(401, "text/plain", "auth"),
        _ => page(404, "text/html", "not found"),
    };
    let sent = run(&mut d, site);
    assert_eq!(
        found(&d),
        [
            ("/admin/".to_string(), "forbidden".to_string()),
            ("/admin/secret".into(), "auth".into()),
            ("/admin/secret/".into(), "auth".into()),
            ("/login.php".into(), "found".into()),
        ]
    );
    // Searched /admin/ and /admin/secret/ in turn.
    assert!(
        sent.iter()
            .any(|r| r.url.target() == "/admin/secret/login.php")
    );
    assert_eq!(d.report().directories, 2);
    let r = d.report();
    assert_eq!(r.requests, sent.len());
    assert!(r.fingerprints > 0);
}

#[test]
fn depth_limits_recursion() {
    let mut o = words(&["a"]);
    o.max_depth = 1;
    let mut d = Discovery::new(&[base()], o);
    // Every a/ exists: /a/, /a/a/, /a/a/a/ …
    let site = |u: &Url| {
        let t = u.target();
        if t.trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .all(|s| s == "a")
        {
            page(200, "text/html", &format!("dir {t}"))
        } else {
            page(404, "text/html", "nope")
        }
    };
    let sent = run(&mut d, site);
    let t: Vec<String> = sent.iter().map(|r| r.url.target()).collect();
    assert!(t.contains(&"/a/a/".to_string()), "{t:?} {:?}", d.hits());
    assert!(!sent.iter().any(|r| r.url.target() == "/a/a/a/"));
}

#[test]
fn catch_all_answers_are_not_reported() {
    let mut d = Discovery::new(&[base()], words(&["admin", "about", "real", "zzz"]));
    // Every unknown path: 200 with the same page, the path echoed, a
    // changing token. Only /real.php differs.
    let n = std::cell::Cell::new(0u32);
    let site = |u: &Url| {
        n.set(n.get() + 1);
        if u.target() == "/real.php" {
            return page(
                200,
                "text/html",
                "<h1>Real report</h1><table>rows of data here</table>",
            );
        }
        page(
            200,
            "text/html",
            &format!(
                "<html><h1>Welcome to the shop</h1><p>Sorry, {} was not found.</p><input name=csrf value=\"{:08x}{:08x}\"></html>",
                u.path,
                n.get().wrapping_mul(2_654_435_761),
                n.get()
            ),
        )
    };
    run(&mut d, site);
    let f = found(&d);
    assert!(f.contains(&("/real.php".into(), "found".into())), "{f:?}");
    assert!(f.len() <= 2, "{f:?}"); // "/" may count as found
    assert!(d.report().soft_404 > 5);
}

#[test]
fn redirect_everything_is_not_reported() {
    let mut d = Discovery::new(&[base()], words(&["admin", "about", "panel"]));
    let site = |u: &Url| match u.target().as_str() {
        "/" => page(200, "text/html", "home"),
        "/panel" => redirect("/panel/"),
        "/panel/" => page(200, "text/html", "panel"),
        p => redirect(&format!("/login?next={}", p.trim_start_matches('/'))),
    };
    run(&mut d, site);
    let f = found(&d);
    assert!(f.contains(&("/panel/".into(), "found".into())), "{f:?}");
    assert!(!f.iter().any(|(_, c)| c == "redirect"), "{f:?}");
    assert!(
        !f.iter()
            .any(|(p, _)| p.starts_with("/admin") || p.starts_with("/about")),
        "{f:?}"
    );
}

#[test]
fn config_files_backups_and_observed_names() {
    let mut o = words(&[]);
    o.lists = vec![List::Config, List::Backups];
    o.observed = Observed::from_targets(["/shop/view.php?id=1"]);
    let mut d = Discovery::new(&[Url::parse("http://lab.test/shop/view.php").unwrap()], o);
    let site = |u: &Url| match u.target().as_str() {
        "/shop/view.php" => page(200, "text/html", "view"),
        "/shop/.env" => page(200, "text/plain", "DB_PASSWORD=x"),
        "/shop/.git/HEAD" => page(200, "text/plain", "ref: refs/heads/main"),
        "/shop/view.php.bak" => page(200, "application/octet-stream", "<?php // old"),
        "/shop/view.php~" => page(200, "application/octet-stream", "<?php // older"),
        _ => page(404, "text/html", "missing"),
    };
    run(&mut d, site);
    let f = found(&d);
    for want in [
        "/shop/.env",
        "/shop/.git/HEAD",
        "/shop/view.php.bak",
        "/shop/view.php~",
    ] {
        assert!(f.iter().any(|(p, _)| p == want), "{want}: {f:?}");
    }
    let kinds: HashMap<String, Kind> = d
        .hits()
        .iter()
        .map(|h| (Url::parse(&h.url).unwrap().target(), h.kind))
        .collect();
    assert_eq!(kinds["/shop/.env"], Kind::Config);
    assert_eq!(kinds["/shop/view.php.bak"], Kind::Backup);
}

#[test]
fn routes_in_responses_are_tried() {
    let mut o = words(&["app.js"]);
    o.routes = true;
    let mut d = Discovery::new(&[base()], o);
    let site = |u: &Url| match u.target().as_str() {
        "/" => page(200, "text/html", "<script src=/app.js></script>"),
        "/app.js" => page(
            200,
            "application/javascript",
            "fetch('/api/internal/report?x=1'); const u = `/api/users/${id}`;",
        ),
        "/api/internal/report" => page(200, "application/json", "{\"rows\":[]}"),
        _ => page(404, "text/html", "missing"),
    };
    run(&mut d, site);
    let f = found(&d);
    assert!(
        f.contains(&("/api/internal/report".into(), "found".into())),
        "{f:?}"
    );
    let route = d
        .hits()
        .iter()
        .find(|h| h.url.ends_with("/report"))
        .unwrap();
    assert_eq!(route.kind, Kind::Route);
    assert!(d.report().routes >= 2);
}

#[test]
fn parameters_by_reflection_and_by_change() {
    let mut o = words(&[]);
    o.params = true;
    let mut d = Discovery::new(&[Url::parse("http://lab.test/search.php").unwrap()], o);
    let site = |u: &Url| {
        if u.path != "/search.php" {
            return page(404, "text/html", "missing");
        }
        let q: HashMap<&str, &str> = u
            .query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .collect();
        let mut body = "<h1>Search</h1>".to_string();
        if let Some(v) = q.get("q") {
            body.push_str(&format!("<p>Results for {v}</p>"));
        }
        if q.contains_key("debug") {
            body.push_str(
                "<pre>debug: sql=SELECT * FROM items; time=3ms; cache=miss; user=guest</pre>",
            );
        }
        page(200, "text/html", &body)
    };
    let sent = run(&mut d, site);
    let mut params: Vec<(String, String)> = d
        .hits()
        .iter()
        .filter(|h| h.kind == Kind::Param)
        .map(|h| (h.label.clone(), h.class.clone()))
        .collect();
    params.sort();
    assert_eq!(
        params,
        [
            ("debug".to_string(), "changes_response".to_string()),
            ("q".into(), "reflected".into()),
        ]
    );
    let param_requests = sent.iter().filter(|r| r.kind == Kind::Param).count();
    assert!(param_requests <= PARAM_REQUESTS, "{param_requests}");
    assert_eq!(d.report().params, 2);
}

#[test]
fn unstable_endpoints_are_not_probed_for_parameters() {
    let mut o = words(&[]);
    o.params = true;
    let mut d = Discovery::new(&[Url::parse("http://lab.test/news.php").unwrap()], o);
    let n = std::cell::Cell::new(0u32);
    let site = |u: &Url| {
        n.set(n.get() + 1);
        if u.path != "/news.php" {
            return page(404, "text/html", "missing");
        }
        // A different story on every load.
        let story: String = (0..30)
            .map(|i| format!("w{} ", (n.get() * 7919 + i * 31) % 1000))
            .collect();
        page(200, "text/html", &story)
    };
    let sent = run(&mut d, site);
    // The unchanged request and two controls, then nothing.
    assert_eq!(sent.iter().filter(|r| r.kind == Kind::Param).count(), 3);
    assert!(d.hits().iter().all(|h| h.kind != Kind::Param));
}

#[test]
fn throttling_backs_off_and_retries() {
    let mut d = Discovery::new(&[base()], words(&["x"]));
    let mut throttled = 0;
    let mut sent = 0;
    while let Step::Fetch(req) = d.step() {
        sent += 1;
        let busy = req.url.target() == "/x.php" && throttled < 2;
        let out = d.record(
            req.id,
            &Response {
                status: Some(if busy {
                    429
                } else if req.url.target() == "/x.php" {
                    200
                } else {
                    404
                }),
                location: None,
                content_type: "text/plain",
                body: b"ok",
                retry_after: if busy { Some(120) } else { None },
            },
        );
        if busy {
            throttled += 1;
            assert_eq!(out.backoff_s, Some(60));
        }
    }
    assert_eq!(throttled, 2);
    assert!(sent > 2);
    assert_eq!(found(&d), [("/x.php".to_string(), "found".to_string())]);
    assert_eq!(d.report().throttled, 2);
}

#[test]
fn exclusions_and_budget() {
    let mut o = words(&["admin", "logout", "a", "b", "c"]);
    o.exclude = vec!["/logout".into()];
    let mut d = Discovery::new(&[base()], o.clone());
    let sent = run(&mut d, |_| page(404, "text/plain", ""));
    assert!(!sent.iter().any(|r| r.url.path.starts_with("/logout")));
    assert!(d.report().excluded > 0);

    o.max_requests = 5;
    let mut d = Discovery::new(&[base()], o);
    let sent = run(&mut d, |_| page(404, "text/plain", ""));
    assert_eq!(sent.len(), 5);
    assert!(d.report().stopped.unwrap().contains("budget"));
}

#[test]
fn lost_responses_do_not_stall() {
    let mut d = Discovery::new(&[base()], words(&["a", "b"]));
    let mut n = 0;
    while let Step::Fetch(req) = d.step() {
        n += 1;
        d.record(
            req.id,
            &Response {
                status: None,
                location: None,
                content_type: "",
                body: b"",
                retry_after: None,
            },
        );
        assert!(n < 100);
    }
    assert!(d.hits().is_empty());
}

#[test]
fn lookalike_hits_are_grouped_and_flagged() {
    let names: Vec<String> = (0..12).map(|i| format!("page{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut o = words(&refs);
    o.extensions = Vec::new();
    o.max_depth = 0;
    let mut d = Discovery::new(&[base()], o);
    // No fingerprint catches it (the fingerprint answers 404), but every
    // pageN answers the same "maintenance" page.
    let site = |u: &Url| {
        if u.path.starts_with("/page") && !u.path.ends_with('/') {
            page(
                200,
                "text/html",
                "<h1>Down for maintenance</h1><p>Back soon.</p>",
            )
        } else if u.path == "/" {
            page(
                200,
                "text/html",
                "<h1>Home</h1><p>Welcome to the lab shop, enjoy.</p>",
            )
        } else {
            page(404, "text/plain", "")
        }
    };
    run(&mut d, site);
    let groups = d.lookalikes();
    let big = groups
        .iter()
        .find(|g| g.members.len() == 12)
        .expect("a group of 12");
    assert!(big.likely_false_positive);
    assert_eq!(big.status, Some(200));
}

#[test]
fn name_classes() {
    assert_eq!(class_of("admin/"), "/");
    assert_eq!(class_of("a/b/"), "n/");
    assert_eq!(class_of("index.PHP"), ".php");
    assert_eq!(class_of(".env"), ".");
    assert_eq!(class_of(".env.local"), ".local");
    assert_eq!(class_of("x~"), "~");
    assert_eq!(class_of("README"), "");
    assert_eq!(class_of(".git/HEAD"), "n");
    assert_eq!(name_of_class("n.json", "abc", "de"), "de/abc.json");
    assert_eq!(name_of_class(".", "abc", "de"), ".abc");
    for c in ["/", "n/", ".php", ".", "~", "", "n", "n.json"] {
        assert_eq!(class_of(&name_of_class(c, "abcd", "ef")), c, "{c}");
    }
}

#[test]
fn follow_ups_come_before_the_wordlist() {
    let many: Vec<String> = (0..500).map(|i| format!("word{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut o = words(&refs);
    o.lists = vec![List::Backups];
    o.routes = true;
    o.max_requests = 120;
    let mut d = Discovery::new(&[Url::parse("http://lab.test/index.php").unwrap()], o);
    let site = |u: &Url| match u.target().as_str() {
        "/index.php" => page(200, "text/html", "<script>fetch('/api/hidden')</script>"),
        "/index.php.bak" => page(200, "application/octet-stream", "<?php old"),
        "/api/hidden" => page(200, "application/json", "{}"),
        _ => page(404, "text/plain", "nope"),
    };
    run(&mut d, site);
    let f = found(&d);
    assert!(
        f.contains(&("/index.php.bak".into(), "found".into())),
        "{f:?}"
    );
    assert!(f.contains(&("/api/hidden".into(), "found".into())), "{f:?}");
    assert!(
        d.report().stopped.is_some(),
        "the budget ran out before the wordlist did"
    );
}

#[test]
fn query_only_names_are_skipped() {
    let mut d = Discovery::new(&[base()], words(&["?wsdl", "#top"]));
    let sent = run(&mut d, |_| page(404, "text/plain", ""));
    assert!(sent.iter().all(|r| r.url.query.is_empty()), "{sent:?}");
}

#[test]
fn catch_all_directories_are_left() {
    let many: Vec<String> = (0..400).map(|i| format!("w{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut o = words(&refs);
    o.extensions = Vec::new();
    let mut d = Discovery::new(&[Url::parse("http://lab.test/app/").unwrap()], o);
    let sent = run(&mut d, |u: &Url| {
        page(
            200,
            "text/html",
            &format!("<h1>App</h1><p>{} is not here</p>", u.path),
        )
    });
    assert!(d.hits().is_empty());
    assert_eq!(d.report().catch_all, ["http://lab.test/app/"]);
    assert!(sent.len() < CATCH_ALL + 20, "{}", sent.len());
}
