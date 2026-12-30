use std::collections::HashMap;

use super::*;

/// A request as the lab sees it.
struct Seen {
    method: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    cookies: HashMap<String, String>,
    body: String,
    query_count: usize,
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pairs(s: &str, sep: char) -> Vec<(String, String)> {
    s.split(sep)
        .filter(|p| !p.trim().is_empty())
        .map(|p| match p.split_once('=') {
            Some((n, v)) => (decode(n.trim()), decode(v.trim())),
            None => (decode(p.trim()), String::new()),
        })
        .collect()
}

fn see(raw: &[u8]) -> Seen {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap().to_string();
    let target = parts.next().unwrap();
    let q = target.split_once('?').map_or("", |(_, q)| q);
    let qp = pairs(q, '&');
    let mut headers = HashMap::new();
    let mut cookies = HashMap::new();
    for l in lines {
        let (n, v) = l.split_once(':').unwrap();
        let n = n.trim().to_ascii_lowercase();
        if n == "cookie" {
            cookies.extend(pairs(v, ';'));
        }
        headers.insert(n, v.trim().to_string());
    }
    Seen {
        method,
        query_count: qp.len(),
        query: qp.into_iter().collect(),
        headers,
        cookies,
        body: body.to_string(),
    }
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn ok(body: String) -> Answer {
    Answer {
        status: 200,
        headers: vec![
            ("Content-Type".into(), "text/html".into()),
            ("Date".into(), "now".into()),
        ],
        body,
    }
}

/// Run `m` against `site`; returns the probes sent.
fn run(m: &mut Miner, site: impl Fn(&Seen) -> Answer) -> Vec<Probe> {
    let mut sent = Vec::new();
    loop {
        match m.step() {
            Step::Send(p) => {
                let a = site(&see(&p.raw));
                m.record(
                    p.id,
                    &Observation {
                        status: Some(a.status),
                        headers: &a.headers,
                        body: a.body.as_bytes(),
                    },
                );
                sent.push(p);
                assert!(sent.len() < 100_000, "runaway");
            }
            Step::Wait => panic!("waiting with nothing in flight"),
            Step::Done => break,
        }
    }
    sent
}

fn found(m: &Miner) -> Vec<(String, String, &'static str)> {
    let mut v: Vec<_> = m
        .finds()
        .iter()
        .map(|f| (f.location.label(), f.name.clone(), f.signal.as_str()))
        .collect();
    v.sort();
    v
}

const SEARCH: &[u8] =
    b"GET /search?q=shoes HTTP/1.1\r\nHost: lab.test\r\nCookie: session=abc123\r\n\r\n";

/// A shop search page with hidden inputs of every kind.
fn shop(s: &Seen) -> Answer {
    let mut body = format!(
        "<h1>Results for {}</h1><ul><li>shoe</li></ul>",
        s.query.get("q").map(String::as_str).unwrap_or("")
    );
    let mut a_headers = vec![("Content-Type".to_string(), "text/html".to_string())];
    if s.query.contains_key("debug") {
        body.push_str("<pre>sql=SELECT * FROM items</pre>");
    }
    if let Some(cb) = s.query.get("callback") {
        body.push_str(&format!("<script>{cb}(data)</script>"));
    }
    if s.query.get("test").map(String::as_str) == Some("1") {
        body.push_str("<p>test mode</p>");
    }
    if let Some(h) = s.headers.get("x-forwarded-host") {
        body.push_str(&format!("<link href=\"https://{h}/static/app.css\">"));
    }
    if s.headers.contains_key("x-debug") {
        a_headers.push(("X-Debug-Info".into(), "cache=miss".into()));
    }
    if s.cookies.contains_key("beta") {
        body = body.replace("<ul>", "<ul class=new>");
    }
    Answer {
        status: 200,
        headers: a_headers,
        body,
    }
}

#[test]
fn finds_hidden_query_header_and_cookie_inputs() {
    let mut m = Miner::new(SEARCH, &Options::default()).unwrap();
    let sent = run(&mut m, shop);
    assert_eq!(
        found(&m),
        [
            ("cookie".to_string(), "beta".to_string(), "body"),
            ("header".into(), "X-Debug".into(), "headers"),
            ("header".into(), "X-Forwarded-Host".into(), "reflected"),
            ("query".into(), "callback".into(), "reflected"),
            ("query".into(), "debug".into(), "body"),
            ("query".into(), "test".into(), "body"),
        ]
    );
    assert!(sent.len() <= DEFAULT_MAX_REQUESTS, "{}", sent.len());
    // `q` was already there: never mined.
    assert!(
        sent.iter()
            .all(|p| p.location != "query" || !p.label.starts_with("q "))
    );
    let test = m.finds().iter().find(|f| f.name == "test").unwrap();
    assert_eq!(test.value, "1");
    assert_eq!(test.reason, "test changes the response body");
    let hdr = m.finds().iter().find(|f| f.name == "X-Debug").unwrap();
    assert_eq!(hdr.reason, "X-Debug adds the response header x-debug-info");
    // The evidence probe carries the name.
    let p = sent.iter().find(|p| p.id == hdr.probe).unwrap();
    assert!(String::from_utf8_lossy(&p.raw).contains("\r\nX-Debug: "));
    let r = m.report();
    assert_eq!(r.found, 6);
    assert_eq!(r.requests, sent.len());
    assert!(r.skipped.iter().any(|(l, _)| l == "form"));
    assert!(r.skipped.iter().any(|(l, _)| l == "json"));
}

#[test]
fn a_quiet_endpoint_yields_nothing() {
    let mut m = Miner::new(SEARCH, &Options::default()).unwrap();
    run(&mut m, |_| ok("<h1>static</h1>".into()));
    assert!(m.finds().is_empty());
}

#[test]
fn bisection_is_cheap() {
    let names: Vec<String> = (0..200).map(|i| format!("name{i:03}")).collect();
    let opts = Options {
        locations: vec![LocationKind::Query],
        params: names,
        builtin: false,
        values: Vec::new(),
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    let sent = run(&mut m, |s| {
        let mut b = "<p>page</p>".to_string();
        if s.query.contains_key("name137") {
            b.push_str("<p>secret</p>");
        }
        ok(b)
    });
    assert_eq!(found(&m), [("query".into(), "name137".into(), "body")]);
    // Baseline, 2 controls, 2 batches of 100, 7 halvings, 2 confirmations.
    assert!(sent.len() <= 20, "{}", sent.len());
}

#[test]
fn unstable_endpoints_are_left() {
    let n = std::cell::Cell::new(0u32);
    let mut m = Miner::new(SEARCH, &Options::default()).unwrap();
    let sent = run(&mut m, |_| {
        n.set(n.get() + 1);
        let story: String = (0..30)
            .map(|i| format!("w{} ", (n.get() * 7919 + i * 31) % 1000))
            .collect();
        ok(story)
    });
    assert!(m.finds().is_empty());
    // Baseline and two controls per location.
    assert_eq!(sent.len(), 3 * 3);
    assert!(
        m.report().locations.iter().all(|l| l
            .stats
            .stopped
            .as_deref()
            .unwrap()
            .starts_with("unstable"))
    );
}

#[test]
fn dynamic_values_are_masked() {
    let n = std::cell::Cell::new(0u32);
    let mut m = Miner::new(SEARCH, &Options::default()).unwrap();
    run(&mut m, |s| {
        n.set(n.get() + 1);
        let mut b = format!(
            "<p>page</p><input name=csrf_token value=\"a{}f9c2e1d{}\"><span>2026-12-09T19:{:02}:00Z</span>",
            n.get(),
            n.get() * 7,
            n.get() % 60
        );
        if s.query.contains_key("debug") {
            b.push_str("<pre>debug</pre>");
        }
        ok(b)
    });
    assert_eq!(found(&m), [("query".into(), "debug".into(), "body")]);
}

#[test]
fn an_endpoint_that_rejects_unknown_names_is_left() {
    let opts = Options {
        locations: vec![LocationKind::Query],
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    let sent = run(&mut m, |s| {
        if s.query.len() > 1 {
            Answer {
                status: 400,
                headers: vec![],
                body: "unknown parameter".into(),
            }
        } else {
            ok("<p>page</p>".into())
        }
    });
    assert!(m.finds().is_empty());
    let r = m.report();
    assert_eq!(
        r.locations[0].stats.stopped.as_deref(),
        Some("the endpoint answers any unknown name differently")
    );
    // Halved from 100 names to 1: 7 rounds of 2 controls, and the baseline.
    assert!(sent.len() <= 1 + 2 * 8, "{}", sent.len());
}

#[test]
fn batches_shrink_to_what_the_endpoint_accepts() {
    let opts = Options {
        locations: vec![LocationKind::Query],
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    run(&mut m, |s| {
        if s.query_count > 13 {
            return Answer {
                status: 414,
                headers: vec![],
                body: "too many".into(),
            };
        }
        let mut b = "<p>page</p>".to_string();
        if s.query.contains_key("debug") {
            b.push_str("<pre>debug</pre>");
        }
        ok(b)
    });
    assert_eq!(found(&m), [("query".into(), "debug".into(), "body")]);
    // 100 → 50 → 25 → 12 names per request.
    assert_eq!(m.report().locations[0].stats.batch, 12);
}

#[test]
fn an_echoing_endpoint_finds_only_real_changes() {
    let opts = Options {
        locations: vec![LocationKind::Query],
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    run(&mut m, |s| {
        // Echoes every parameter, as many error pages and canonical links do.
        let mut keys: Vec<_> = s.query.iter().collect();
        keys.sort();
        let echo: String = keys.iter().map(|(k, v)| format!("{k}={v} ")).collect();
        let mut b = format!("<p>page</p><p>{echo}</p>");
        if s.query.contains_key("debug") {
            b.push_str(&"<pre>sql=SELECT * FROM items WHERE a = b</pre>".repeat(20));
        }
        ok(b)
    });
    assert_eq!(found(&m), [("query".into(), "debug".into(), "body")]);
    assert!(m.report().locations[0].stats.echoes);
}

#[test]
fn json_bodies_are_mined_per_object() {
    let raw = b"POST /api/profile HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"name\":\"a\",\"address\":{\"city\":\"Ghent\"}}";
    let opts = Options {
        locations: vec![LocationKind::Json],
        params: vec!["isAdmin".into(), "zip".into(), "role".into()],
        builtin: false,
        ..Options::default()
    };
    let mut m = Miner::new(raw, &opts).unwrap();
    let sent = run(&mut m, |s| {
        let v: serde_json::Value = serde_json::from_str(&s.body).unwrap();
        assert_eq!(
            s.headers["content-length"].parse::<usize>().unwrap(),
            s.body.len()
        );
        if v.get("isAdmin").is_some() {
            return Answer {
                status: 403,
                headers: vec![],
                body: "forbidden".into(),
            };
        }
        let mut b = "{\"ok\":true}".to_string();
        if v["address"].get("zip").is_some() {
            b = "{\"ok\":true,\"geo\":\"checked\"}".into();
        }
        ok(b)
    });
    assert_eq!(
        found(&m),
        [
            ("json".into(), "isAdmin".into(), "status"),
            ("json:address".into(), "zip".into(), "body"),
        ]
    );
    assert!(sent.iter().all(|p| see(&p.raw).method == "POST"));
}

#[test]
fn form_bodies_are_mined() {
    let raw = b"POST /signup HTTP/1.1\r\nHost: lab.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nuser=jane";
    let opts = Options {
        locations: vec![LocationKind::Form],
        ..Options::default()
    };
    let mut m = Miner::new(raw, &opts).unwrap();
    run(&mut m, |s| {
        let form: HashMap<_, _> = pairs(&s.body, '&').into_iter().collect();
        assert_eq!(form["user"], "jane");
        assert_eq!(
            s.headers["content-length"].parse::<usize>().unwrap(),
            s.body.len()
        );
        let mut b = "<p>welcome</p>".to_string();
        if form.contains_key("role") {
            b.push_str("<p>role set</p>");
        }
        ok(b)
    });
    assert_eq!(found(&m), [("form".into(), "role".into(), "body")]);
}

#[test]
fn the_budget_holds() {
    let opts = Options {
        max_requests: 25,
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    let sent = run(&mut m, shop);
    assert_eq!(sent.len(), 25);
    assert_eq!(
        m.report().stopped.as_deref(),
        Some("request budget reached (25)")
    );
}

#[test]
fn lost_answers_end_a_location_or_drop_a_name() {
    let opts = Options {
        locations: vec![LocationKind::Query],
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    // The baseline gets no answer: the location ends.
    let Step::Send(p) = m.step() else { panic!() };
    m.record(
        p.id,
        &Observation {
            status: None,
            headers: &[],
            body: b"",
        },
    );
    assert_eq!(m.step(), Step::Done);
}

// Request editing.

#[test]
fn query_names_are_appended_and_encoded() {
    let r = Request::parse(SEARCH).unwrap();
    let out = r.with(
        &Location::Query,
        &[("a b".into(), "1".into()), ("x[y]".into(), "&".into())],
    );
    assert!(out.starts_with(b"GET /search?q=shoes&a%20b=1&x[y]=%26 HTTP/1.1\r\n"));
    let bare = Request::parse(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert!(
        bare.with(&Location::Query, &[("a".into(), "1".into())])
            .starts_with(b"GET /?a=1 HTTP/1.1\r\n")
    );
    // No pairs: the request as it was.
    assert_eq!(r.with(&Location::Query, &[]), SEARCH);
}

#[test]
fn http2_heads_are_edited_in_their_own_format() {
    let raw = b":method: GET\r\n:scheme: https\r\n:authority: lab.test\r\n:path: /a?b=1\r\naccept: */*\r\n\r\n";
    let r = Request::parse(raw).unwrap();
    assert_eq!(r.method(), "GET");
    assert_eq!(r.target(), "/a?b=1");
    let q = String::from_utf8(r.with(&Location::Query, &[("c".into(), "2".into())])).unwrap();
    assert!(q.contains(":path: /a?b=1&c=2\r\n"));
    let h =
        String::from_utf8(r.with(&Location::Header, &[("X-Debug".into(), "1".into())])).unwrap();
    assert!(h.contains("\r\nx-debug: 1\r\n"));
    let c = String::from_utf8(r.with(&Location::Cookie, &[("beta".into(), "1".into())])).unwrap();
    assert!(c.contains("\r\ncookie: beta=1\r\n"));
}

#[test]
fn cookies_join_the_existing_header() {
    let r = Request::parse(SEARCH).unwrap();
    let out = String::from_utf8(r.with(
        &Location::Cookie,
        &[("a".into(), "1".into()), ("b".into(), "2".into())],
    ))
    .unwrap();
    assert!(out.contains("\r\nCookie: session=abc123; a=1; b=2\r\n"));
    assert_eq!(out.matches("Cookie:").count(), 1);
    assert!(r.present(&Location::Cookie).contains("session"));
}

#[test]
fn chunked_and_missing_bodies_are_not_mined() {
    let raw = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    let r = Request::parse(raw).unwrap();
    let (locs, skipped) = r.locations(&[LocationKind::Json, LocationKind::Form]);
    assert!(locs.is_empty());
    assert_eq!(skipped.len(), 2);
    let r = Request::parse(SEARCH).unwrap();
    let (locs, _) = r.locations(&LocationKind::ALL);
    assert_eq!(locs, [Location::Query, Location::Header, Location::Cookie]);
}

#[test]
fn names_that_cannot_go_somewhere_are_left_out() {
    assert!(!Location::Header.accepts("bad name"));
    assert!(!Location::Header.accepts("x:y"));
    assert!(Location::Header.accepts("X-Debug"));
    assert!(!Location::Cookie.accepts("a;b"));
    assert!(Location::Query.accepts("a b"));
    assert!(!Location::Query.accepts("a\nb"));
}

#[test]
fn the_built_in_lists_are_clean() {
    for (list, loc) in [
        (lists::params(), Location::Query),
        (lists::headers(), Location::Header),
        (lists::cookies(), Location::Cookie),
    ] {
        assert!(list.len() > 50);
        for n in &list {
            assert!(loc.accepts(n), "{n:?} in the {} list", loc.label());
        }
    }
}

#[test]
fn bad_requests_are_refused() {
    assert!(Miner::new(b"hello", &Options::default()).is_err());
    assert!(Miner::new(b":method: GET\r\n\r\n", &Options::default()).is_err());
}

// Harvesting.

fn harvested(ex: &harvest::Exchange<'_>) -> Vec<(&'static str, String)> {
    harvest::harvest(ex)
        .into_iter()
        .map(|(k, n)| (k.as_str(), n))
        .collect()
}

#[test]
fn names_are_harvested_from_both_sides_never_values() {
    let ex = harvest::Exchange {
        request_head: b"POST /api/save?ref=home&page=2 HTTP/1.1\r\nHost: lab.test\r\nUser-Agent: x\r\nX-Api-Version: 3\r\nCookie: session=SECRETVALUE; theme=dark\r\nContent-Type: application/json\r\n\r\n",
        request_body: br#"{"user":{"name":"jane","address":{"zip":"9000"}},"tags":[{"label":"a"}]}"#,
        response_head: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: csrf_state=abc; Path=/\r\nX-Request-Trace: 1\r\n\r\n",
        response_body: br#"<form><input type="hidden" name="return_to" value="/x"><select name='country'></select></form>
<a href="/search?q=1&amp;sort=asc">s</a><script>fetch("/api/items?limit=5"); var o = {"debugMode": true};</script>"#,
    };
    let got = harvested(&ex);
    for want in [
        ("param", "ref"),
        ("param", "page"),
        ("param", "user"),
        ("param", "name"),
        ("param", "address"),
        ("param", "zip"),
        ("param", "label"),
        ("param", "return_to"),
        ("param", "country"),
        ("param", "q"),
        ("param", "sort"),
        ("param", "limit"),
        ("param", "debugMode"),
        ("header", "X-Api-Version"),
        ("header", "X-Request-Trace"),
        ("cookie", "session"),
        ("cookie", "theme"),
        ("cookie", "csrf_state"),
    ] {
        assert!(
            got.contains(&(want.0, want.1.to_string())),
            "{want:?} missing from {got:?}"
        );
    }
    // Common headers are not candidates, and no value is ever kept.
    assert!(!got.iter().any(|(_, n)| n == "User-Agent" || n == "Host"));
    for v in ["SECRETVALUE", "jane", "9000", "dark", "abc", "home"] {
        assert!(!got.iter().any(|(_, n)| n.contains(v)), "{v} kept");
    }
}

#[test]
fn http2_heads_and_junk_are_handled() {
    let ex = harvest::Exchange {
        request_head: b":method: GET\r\n:path: /a?x%5B%5D=1&123=2\r\n:authority: lab.test\r\nx-tenant: 7\r\ncookie: a=1\r\n\r\n",
        request_body: b"",
        response_head: b":status: 200\r\ncontent-type: application/json\r\n\r\n",
        response_body: b"not json {",
    };
    let got = harvested(&ex);
    assert!(got.contains(&("param", "x[]".to_string())), "{got:?}");
    assert!(got.contains(&("header", "x-tenant".to_string())), "{got:?}");
    assert!(got.contains(&("cookie", "a".to_string())), "{got:?}");
    // All-digit names say nothing.
    assert!(!got.iter().any(|(_, n)| n == "123"));
}

#[test]
fn harvests_are_bounded() {
    let body: String = (0..5000).map(|i| format!("\"key{i}\":1,")).collect();
    let body = format!("{{{}\"end\":1}}", body);
    let ex = harvest::Exchange {
        request_head: b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        request_body: b"",
        response_head: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
        response_body: body.as_bytes(),
    };
    assert_eq!(harvest::harvest(&ex).len(), harvest::MAX_PER_EXCHANGE);
}

mod seclists {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use crate::wordlists::*;

    #[test]
    fn roots_come_in_order_without_repeats_or_relative_paths() {
        let env = PathBuf::from(if cfg!(windows) { r"C:\sl" } else { "/env/sl" });
        let conf = vec![
            PathBuf::from("relative/sl"),
            env.clone(),
            PathBuf::from(if cfg!(windows) { r"C:\conf" } else { "/conf" }),
        ];
        let home = PathBuf::from(if cfg!(windows) {
            r"C:\Users\t"
        } else {
            "/home/t"
        });
        let r = candidate_roots(Some(&env), &conf, Some(&home));
        assert_eq!(r[0], env);
        assert_eq!(r[1], conf[2]);
        assert!(r.iter().all(|p| p.is_absolute()));
        assert!(r.contains(&home.join("SecLists")));
        let set: HashSet<_> = r.iter().collect();
        assert_eq!(set.len(), r.len());
        if cfg!(unix) {
            assert!(r.contains(&PathBuf::from("/usr/share/seclists")));
        }
    }

    #[test]
    fn every_list_has_files_under_the_marker() {
        for k in Kind::ALL {
            for z in Size::ALL {
                let parts = parts(k, z);
                assert!(!parts.is_empty());
                for p in parts {
                    assert!(p.paths.iter().all(|f| f.starts_with(MARKER)), "{k:?} {z:?}");
                }
            }
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        for z in Size::ALL {
            assert_eq!(Size::parse(&z.as_str().to_uppercase()), Some(z));
        }
        assert_eq!(Size::parse("huge"), None);
        assert_eq!(
            join(Path::new("/r"), "a/b.txt"),
            Path::new("/r").join("a").join("b.txt")
        );
    }

    #[test]
    fn list_files_are_cleaned_and_capped() {
        let text = "# comment\n\nid\n  q  \nid\nhas space\nbad\tx\n";
        let (mut seen, mut out) = (HashSet::new(), Vec::new());
        words_of(text, None, &mut seen, &mut out);
        assert_eq!(out, ["id", "q"]);
        let (mut seen, mut out) = (HashSet::new(), Vec::new());
        words_of("a\nb\nc\n", Some(2), &mut seen, &mut out);
        assert_eq!(out, ["a", "b"]);
        // A second file skips what the first gave.
        words_of("b\nd\n", None, &mut seen, &mut out);
        assert_eq!(out, ["a", "b", "d"]);
    }
}

#[test]
fn framing_headers_are_not_a_signal() {
    // A name that only flips the answer to chunked framing (and the
    // connection header) changes nothing the application decided.
    let mut m = Miner::new(SEARCH, &Options::default()).unwrap();
    run(&mut m, |s| {
        let mut a = ok("<h1>static</h1>".into());
        if s.cookies.contains_key("beta") {
            a.headers
                .push(("Transfer-Encoding".into(), "chunked".into()));
            a.headers.push(("Connection".into(), "close".into()));
        }
        a
    });
    assert_eq!(found(&m), []);
}

fn find(location: &str, name: &str, signal: Signal) -> Find {
    let location = match location {
        "cookie" => Location::Cookie,
        "header" => Location::Header,
        _ => Location::Query,
    };
    Find {
        reason: signal.reason(name),
        location,
        name: name.into(),
        value: "1".into(),
        signal,
        probe: 1,
    }
}

fn report_with(location: &str, found: usize, flaky: usize) -> Report {
    Report {
        found,
        locations: vec![LocationReport {
            location: location.into(),
            stats: Stats {
                found,
                flaky,
                ..Default::default()
            },
        }],
        ..Default::default()
    }
}

#[test]
fn flaky_places_and_shared_effects_make_weak_finds() {
    let hdr = || Signal::Headers {
        added: vec!["x-cache".into()],
        removed: vec![],
    };
    // Ten names with one effect at a place where seven more did not
    // reproduce: every one is weak, for both reasons.
    let finds: Vec<Find> = (0..10)
        .map(|i| find("cookie", &format!("c{i}"), hdr()))
        .collect();
    let weak = weak_finds(&finds, &report_with("cookie", 10, 7));
    assert!(weak.iter().all(Option::is_some), "{weak:?}");
    let why = weak[0].as_deref().unwrap();
    assert!(why.contains("7 of 17") && why.contains("10 names"), "{why}");

    // Flaky alone.
    let finds = vec![
        find("cookie", "a", Signal::Body),
        find("cookie", "b", hdr()),
    ];
    let weak = weak_finds(&finds, &report_with("cookie", 2, 2));
    assert!(
        weak.iter()
            .all(|w| w.as_deref().is_some_and(|w| w.contains("flaky")))
    );

    // A clean place: a few distinct finds, one flaky name, reflected values.
    let finds = vec![
        find("query", "debug", Signal::Body),
        find("query", "test", Signal::Status { from: 200, to: 500 }),
        find("query", "cb", Signal::Reflected { in_headers: false }),
    ];
    assert_eq!(
        weak_finds(&finds, &report_with("query", 3, 1)),
        [None, None, None]
    );

    // Reflected values are never weak, even in a flaky place.
    let finds: Vec<Find> = (0..6)
        .map(|i| {
            find(
                "query",
                &format!("r{i}"),
                Signal::Reflected { in_headers: false },
            )
        })
        .collect();
    assert!(
        weak_finds(&finds, &report_with("query", 6, 6))
            .iter()
            .all(Option::is_none)
    );
}

/// Like [`run`], with a filter that refuses requests holding one of `names`.
fn run_filtered(m: &mut Miner, names: &[&str], site: impl Fn(&Seen) -> Answer) -> usize {
    let mut sent = 0;
    while let Step::Send(p) = m.step() {
        sent += 1;
        let seen = see(&p.raw);
        if names.iter().any(|n| seen.query.contains_key(*n)) {
            m.blocked(p.id);
            continue;
        }
        let a = site(&seen);
        m.record(
            p.id,
            &Observation {
                status: Some(a.status),
                headers: &a.headers,
                body: a.body.as_bytes(),
            },
        );
    }
    sent
}

#[test]
fn a_name_a_filter_refuses_does_not_take_the_others_with_it() {
    let opts = Options {
        params: ["a1", "cmd", "a2", "debug", "a3", "exec", "a4"]
            .map(String::from)
            .to_vec(),
        locations: vec![LocationKind::Query],
        builtin: false,
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    let sent = run_filtered(&mut m, &["cmd", "exec"], shop);
    assert_eq!(found(&m), [("query".into(), "debug".into(), "body")]);
    let mut blocked = m.report().locations[0].stats.blocked.clone();
    blocked.sort();
    assert_eq!(blocked, ["cmd", "exec"]);
    assert!(sent < 40, "{sent}");
}

#[test]
fn an_endpoint_that_is_refused_as_it_is_ends_the_search() {
    let opts = Options {
        params: vec!["debug".into()],
        locations: vec![LocationKind::Query],
        builtin: false,
        ..Options::default()
    };
    let mut m = Miner::new(SEARCH, &opts).unwrap();
    assert_eq!(run_filtered(&mut m, &["q"], shop), 1);
    let r = m.report();
    assert_eq!(
        r.locations[0].stats.stopped.as_deref(),
        Some("the request itself is blocked")
    );
}
