//! The crawl loop against a simulated single-page app: a function that
//! replays a task's path and returns what the "browser" would see.

use super::*;

const HOME: &str = "https://app.test/";

fn el(kind: ElementKind, tag: &str, selector: &str, text: &str, href: Option<&str>) -> Element {
    Element {
        selector: selector.into(),
        tag: tag.into(),
        kind,
        text: text.into(),
        href: href.map(str::to_string),
        visible: true,
        ..Element::default()
    }
}

fn field(name: &str, ty: &str) -> Field {
    Field {
        selector: format!("[name=\"{name}\"]"),
        tag: "input".into(),
        input_type: ty.into(),
        name: name.into(),
        visible: true,
        ..Field::default()
    }
}

fn home() -> Snapshot {
    Snapshot {
        url: HOME.into(),
        title: "Home".into(),
        shape: "0html,1body,2nav,2main".into(),
        elements: vec![
            el(
                ElementKind::Route,
                "a",
                "#nav-settings",
                "Settings",
                Some("#/settings"),
            ),
            el(
                ElementKind::Button,
                "button",
                "#reports",
                "Open reports",
                None,
            ),
            el(
                ElementKind::Link,
                "a",
                "#logout",
                "Sign out",
                Some("https://app.test/logout"),
            ),
            el(
                ElementKind::Button,
                "button",
                "#del",
                "Delete account",
                None,
            ),
            el(
                ElementKind::Link,
                "a",
                "#ext",
                "Partner",
                Some("https://other.test/"),
            ),
            el(
                ElementKind::Link,
                "a",
                "#mail",
                "Mail us",
                Some("mailto:a@app.test"),
            ),
            el(ElementKind::Link, "a", "#item1", "Item 1", Some("/items/1")),
            el(ElementKind::Link, "a", "#item2", "Item 2", Some("/items/2")),
        ],
        forms: vec![
            FormInfo {
                selector: "#search".into(),
                method: "get".into(),
                action: "https://app.test/search".into(),
                fields: vec![field("q", "search")],
                submit: Some("#search button".into()),
                submit_text: "Search".into(),
                ..FormInfo::default()
            },
            FormInfo {
                selector: "#profile".into(),
                method: "post".into(),
                action: "https://app.test/profile".into(),
                fields: vec![field("nick", "text")],
                submit_text: "Save".into(),
                ..FormInfo::default()
            },
        ],
    }
}

fn panel() -> Snapshot {
    let mut s = home();
    s.shape.push_str(",2section,3table");
    s.elements
        .push(el(ElementKind::Menu, "li", "#tab-monthly", "Monthly", None));
    s
}

fn settings() -> Snapshot {
    Snapshot {
        url: "https://app.test/#/settings".into(),
        title: "Settings".into(),
        shape: "0html,1body,2nav,2form".into(),
        elements: vec![el(ElementKind::Route, "a", "#back", "Home", Some("#/"))],
        forms: vec![],
    }
}

fn item(n: &str) -> Snapshot {
    Snapshot {
        url: format!("https://app.test/items/{n}"),
        title: format!("Item {n}"),
        shape: "0html,1body,2article".into(),
        elements: vec![el(ElementKind::Link, "a", "#home", "Home", Some("/"))],
        forms: vec![],
    }
}

fn results(url: &str) -> Snapshot {
    Snapshot {
        url: url.into(),
        title: "Results".into(),
        shape: "0html,1body,2ul".into(),
        elements: vec![el(
            ElementKind::Link,
            "a",
            "#r1",
            "Item 1",
            Some("/items/1"),
        )],
        forms: vec![],
    }
}

/// What the app shows after `path`, replayed from its first step.
fn browse(path: &[Action]) -> Result<Snapshot, String> {
    let mut cur: Option<Snapshot> = None;
    for a in path {
        cur = Some(match a {
            Action::Navigate { url } => {
                let u = url.as_str();
                if u == HOME || u == "https://app.test/#/" {
                    home()
                } else if u.ends_with("#/settings") {
                    settings()
                } else if let Some(n) = u.strip_prefix("https://app.test/items/") {
                    item(n)
                } else if u.starts_with("https://app.test/search") {
                    results(u)
                } else {
                    return Err(format!("404 {u}"));
                }
            }
            Action::Click { selector, .. } => match (cur.as_ref(), selector.as_str()) {
                (Some(s), "#reports") if s.title == "Home" => panel(),
                (Some(s), "#tab-monthly") if s.title == "Home" => panel(),
                (Some(_), "#del") | (Some(_), "#logout") => panic!("clicked {selector}"),
                (Some(_), other) => return Err(format!("no element {other}")),
                (None, _) => return Err("nothing loaded".into()),
            },
            Action::Submit { form, fills, .. } => {
                assert_ne!(form, "#profile", "a POST form was submitted");
                let q = fills
                    .iter()
                    .find_map(|f| match &f.value {
                        FillValue::Text(t) => Some(t.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                results(&format!("https://app.test/search?q={q}"))
            }
        });
    }
    cur.ok_or_else(|| "empty path".into())
}

fn crawl(opts: Options) -> Spa {
    let mut spa = Spa::new(&[HOME.to_string()], opts);
    while let Next::Run(task) = spa.step() {
        assert_eq!(task.path.last(), Some(&task.action));
        let out = match browse(&task.path) {
            Ok(s) => Outcome::Seen(s),
            Err(e) => Outcome::Failed(e),
        };
        spa.record(&task, out);
    }
    spa
}

fn titles(spa: &Spa) -> Vec<String> {
    spa.states().iter().map(|s| s.title.clone()).collect()
}

#[test]
fn routes_buttons_and_get_forms_are_found() {
    let spa = crawl(Options::default());
    let t = titles(&spa);
    assert!(t.contains(&"Home".to_string()), "{t:?}");
    assert!(t.contains(&"Settings".to_string()), "{t:?}");
    assert!(t.contains(&"Results".to_string()), "{t:?}");
    // The button opened a panel: same URL, another screen.
    assert_eq!(
        spa.states().iter().filter(|s| s.title == "Home").count(),
        2,
        "{t:?}"
    );
    // /items/1 and /items/2 are one route, one state; only the first is visited.
    assert_eq!(
        t.iter().filter(|x| x.starts_with("Item")).count(),
        1,
        "{t:?}"
    );
    // `#/` and `/` with the panel menu: no duplicates.
    let report = spa.report();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.stopped, None);
    assert_eq!(report.left, 0);
}

#[test]
fn do_not_click_and_post_forms_are_skipped_and_reported() {
    let spa = crawl(Options::default());
    let r = spa.report();
    let skipped: Vec<&str> = r.skipped.iter().map(|s| s.what.as_str()).collect();
    assert!(
        skipped.iter().any(|w| w.contains("Sign out")),
        "{skipped:?}"
    );
    assert!(
        skipped.iter().any(|w| w.contains("Delete account")),
        "{skipped:?}"
    );
    assert!(
        r.skipped
            .iter()
            .any(|s| s.what.contains("#profile") && s.reason.contains("POST")),
        "{:?}",
        r.skipped
    );
    // The partner link is off host, the mailto is simply not followed.
    assert!(r.off_host >= 1);
    assert!(
        spa.states()
            .iter()
            .all(|s| s.path.iter().all(|a| !a.label().contains("mailto"))),
    );
}

#[test]
fn post_forms_are_submitted_only_when_allowed_and_not_blocked() {
    // `browse` panics on a submitted #profile: name it in the list so the
    // crawler still keeps away while submit_posts is on.
    let mut opts = Options {
        submit_posts: true,
        ..Options::default()
    };
    opts.do_not_click.words.push("profile".into());
    let spa = crawl(opts);
    assert!(
        spa.report()
            .skipped
            .iter()
            .any(|s| s.what.contains("#profile") && s.reason.contains("profile"))
    );
}

#[test]
fn an_empty_do_not_click_list_clicks_everything() {
    let opts = Options {
        do_not_click: DoNotClick { words: vec![] },
        max_depth: 1,
        ..Options::default()
    };
    let mut spa = Spa::new(&[HOME.to_string()], opts);
    let Next::Run(first) = spa.step() else {
        panic!("no seed task")
    };
    spa.record(&first, Outcome::Seen(home()));
    let mut actions = Vec::new();
    while let Next::Run(t) = spa.step() {
        actions.push(t.action.label());
    }
    assert!(
        actions.iter().any(|a| a.contains("Delete account")),
        "{actions:?}"
    );
    assert!(actions.iter().any(|a| a.contains("logout")), "{actions:?}");
}

#[test]
fn every_state_replays_from_its_path() {
    let spa = crawl(Options::default());
    for s in spa.states() {
        assert!(matches!(s.path.first(), Some(Action::Navigate { .. })));
        let again = browse(&s.path).expect("replays");
        assert_eq!(again.title, s.title, "{:?}", s.path);
        assert_eq!(state_key(&again), s.key, "{:?}", s.path);
    }
    // The panel is reached by a click after the navigation.
    let panel = spa
        .states()
        .iter()
        .find(|s| s.title == "Home" && s.path.len() == 2)
        .expect("panel state");
    assert!(matches!(&panel.path[1], Action::Click { selector, .. } if selector == "#reports"));
    assert_eq!(panel.parent, Some(0));
}

#[test]
fn limits_stop_the_crawl() {
    let spa = crawl(Options {
        max_states: 2,
        ..Options::default()
    });
    assert_eq!(spa.states().len(), 2);
    assert!(
        spa.report()
            .stopped
            .is_some_and(|s| s.contains("max_states"))
    );

    let spa = crawl(Options {
        max_depth: 0,
        ..Options::default()
    });
    assert_eq!(titles(&spa), vec!["Home"]);

    let spa = crawl(Options {
        max_actions_per_state: 1,
        ..Options::default()
    });
    assert_eq!(spa.states()[0].actions, 1);
    assert!(spa.report().capped > 0);

    let mut spa = Spa::new(&[HOME.to_string()], Options::default());
    spa.stop("cancelled");
    assert_eq!(spa.step(), Next::Done);
    assert_eq!(spa.report().stopped.as_deref(), Some("cancelled"));
}

#[test]
fn failures_are_counted_not_fatal() {
    let mut spa = Spa::new(
        &[HOME.to_string(), "https://app.test/missing".to_string()],
        Options::default(),
    );
    while let Next::Run(task) = spa.step() {
        let out = match browse(&task.path) {
            Ok(s) => Outcome::Seen(s),
            Err(e) => Outcome::Failed(e),
        };
        spa.record(&task, out);
    }
    let r = spa.report();
    assert_eq!(r.failed_total, 1);
    assert!(r.failed[0].reason.contains("404"));
    assert!(!r.states.is_empty());
}

#[test]
fn off_host_links_are_followed_only_when_allowed() {
    let mut spa = Spa::new(
        &[HOME.to_string()],
        Options {
            extra_hosts: vec!["OTHER.test".into()],
            max_depth: 1,
            ..Options::default()
        },
    );
    assert_eq!(spa.hosts(), vec!["app.test", "other.test"]);
    let Next::Run(first) = spa.step() else {
        panic!()
    };
    spa.record(&first, Outcome::Seen(home()));
    let mut urls = Vec::new();
    while let Next::Run(t) = spa.step() {
        if let Action::Navigate { url } = t.action {
            urls.push(url);
        }
    }
    assert!(
        urls.iter().any(|u| u.starts_with("https://other.test")),
        "{urls:?}"
    );
    assert_eq!(spa.report().off_host, 0);
}

#[test]
fn script_only_endpoints_are_dynamic() {
    let mut spa = Spa::new(&[HOME.to_string()], Options::default());
    let Next::Run(first) = spa.step() else {
        panic!()
    };
    let rec = spa.record(&first, Outcome::Seen(home()));
    assert!(rec.new);
    let st = rec.state;
    spa.request("GET", "https://app.test/", Kind::Document, st, None);
    spa.request(
        "get",
        "https://app.test/api/users/42?expand=roles",
        Kind::Fetch,
        st,
        Some("https://app.test/app.js"),
    );
    spa.request("GET", "https://app.test/api/users/7", Kind::Xhr, st, None);
    // Fetched by script, but a link on the page points there too.
    spa.request("GET", "https://app.test/items/9", Kind::Fetch, st, None);
    let eps = spa.report().endpoints;
    let users = eps
        .iter()
        .find(|e| e.route == "/api/users/{id}")
        .expect("users endpoint");
    assert!(users.dynamic);
    assert_eq!(users.count, 2);
    assert_eq!(users.method, "GET");
    assert!(users.params.contains("expand"));
    assert_eq!(users.initiator.as_deref(), Some("https://app.test/app.js"));
    assert!(
        !eps.iter()
            .find(|e| e.route == "/items/{id}")
            .unwrap()
            .dynamic
    );
    assert!(!eps.iter().find(|e| e.route == "/").unwrap().dynamic);
}

#[test]
fn the_same_screen_is_one_state() {
    let mut spa = Spa::new(&[HOME.to_string()], Options::default());
    let Next::Run(t) = spa.step() else { panic!() };
    let a = spa.record(&t, Outcome::Seen(home()));
    // Other text, same structure: the same state.
    let mut h = home();
    h.title = "Home (3 unread)".into();
    h.elements[1].text = "Open reports (3)".into();
    let b = spa.record(&t, Outcome::Seen(h));
    assert_eq!(a.state, b.state);
    assert!(!b.new);
    // Another structure on the same URL: a new state.
    let c = spa.record(&t, Outcome::Seen(panel()));
    assert!(c.new);
    assert_ne!(a.state, c.state);
}

#[test]
fn nav_keys_collapse_ids_and_query_values() {
    assert_eq!(
        nav_key("https://a.test/u/42?b=1&a=2&a=3"),
        nav_key("https://a.test/u/7?a=9&b=")
    );
    assert_ne!(
        nav_key("https://a.test/u/42"),
        nav_key("https://a.test/u/42?x=1")
    );
    assert_ne!(
        nav_key("https://a.test/#/settings"),
        nav_key("https://a.test/#/profile")
    );
    assert_eq!(
        nav_key("https://a.test/#/orders/12"),
        nav_key("https://a.test/#/orders/99")
    );
    // A plain fragment is not a route.
    assert_eq!(nav_key("https://a.test/#top"), nav_key("https://a.test/"));
    assert_eq!(nav_key("ftp://a.test/"), None);
}

#[test]
fn hrefs_resolve_with_client_routes() {
    let page = "https://a.test/app/?x=1#/home";
    let base = Url::parse(page);
    assert_eq!(
        resolve_href(base.as_ref(), page, "#/settings").as_deref(),
        Some("https://a.test/app/?x=1#/settings")
    );
    assert_eq!(
        resolve_href(base.as_ref(), page, "../b?y=2").as_deref(),
        Some("https://a.test/b?y=2")
    );
    assert_eq!(resolve_href(base.as_ref(), page, "#top"), None);
    assert_eq!(
        resolve_href(base.as_ref(), page, "javascript:void(0)"),
        None
    );
}

#[test]
fn the_collector_output_deserializes() {
    let json = r##"{
        "url": "https://a.test/#/x", "title": "X", "shape": "0html",
        "elements": [{"selector": "#b", "tag": "button", "kind": "button",
                      "text": "Go", "href": null, "visible": true, "disabled": false,
                      "role": "", "id": "b", "name": "", "extra": 1}],
        "forms": [{"selector": "form", "method": "get", "action": "https://a.test/s",
                   "fields": [{"selector": "#q", "tag": "input", "input_type": "text",
                               "name": "q", "visible": true, "options": []}],
                   "submit": null, "submit_text": ""}]
    }"##;
    let s: Snapshot = serde_json::from_str(json).expect("parses");
    assert_eq!(s.elements[0].kind, ElementKind::Button);
    assert_eq!(s.forms[0].fields[0].name, "q");
    assert!(COLLECTOR_JS.contains("elements"));
    // Actions round-trip as the engine will store paths.
    let a = Action::Submit {
        form: "form".into(),
        fills: vec![Fill {
            selector: "#q".into(),
            value: FillValue::Text("test".into()),
        }],
        button: None,
    };
    let back: Action = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
    assert_eq!(back, a);
}

#[test]
fn extra_seeds_stay_on_the_hosts_and_are_queued_once() {
    let mut spa = Spa::new(&["http://app.test/".to_string()], Options::default());
    assert!(spa.add_seed("http://app.test/api/reports"));
    assert!(!spa.add_seed("http://app.test/api/reports"));
    assert!(!spa.add_seed("http://other.test/x"));
    assert!(!spa.add_seed("not a url"));
    // The seed's page, then the added one, both at depth 0.
    let mut urls = Vec::new();
    while let Next::Run(t) = spa.step() {
        assert_eq!(t.depth, 0);
        if let Action::Navigate { url } = &t.action {
            urls.push(url.clone());
        }
        spa.record(&t, Outcome::Failed("not run".into()));
    }
    assert_eq!(urls, ["http://app.test/", "http://app.test/api/reports"]);
    assert_eq!(spa.report().off_host, 1);
}
