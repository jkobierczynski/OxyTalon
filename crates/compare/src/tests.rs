use super::*;

fn resp<'a>(status: u16, head: &'a str, body: &'a str, ms: i64) -> Response<'a> {
    Response {
        status: Some(status),
        head: head.as_bytes(),
        body: body.as_bytes(),
        time_ms: Some(ms),
    }
}

fn cmp() -> Comparer {
    Comparer::new(Options::default()).unwrap()
}

const JSON_HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 07 Dec 2026 10:00:00 GMT\r\nX-Request-Id: 1\r\n\r\n";
const JSON_HEAD2: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 07 Dec 2026 10:00:07 GMT\r\nX-Request-Id: 2\r\n\r\n";

#[test]
fn identical_and_equivalent() {
    let a = resp(200, JSON_HEAD, r#"{"id":1}"#, 40);
    let c = cmp().compare(&a, &a);
    assert_eq!(c.verdict, Verdict::Identical);
    assert!(c.differs.is_empty());
    assert_eq!(c.summary, "Identical.");

    // Only dynamic values: the date and request id headers, a timestamp, a
    // CSRF token and a request id under a dynamic key.
    let a = resp(
        200,
        JSON_HEAD,
        r#"{"user":"alice","at":"2026-12-07T10:00:00Z","csrf":"q1w2e3r4","requestId":111}"#,
        40,
    );
    let b = resp(
        200,
        JSON_HEAD2,
        r#"{"user":"alice","at":"2026-12-07T10:00:07Z","csrf":"z9x8c7v6","requestId":222}"#,
        55,
    );
    let c = cmp().compare(&a, &b);
    assert_eq!(c.verdict, Verdict::Equivalent, "{c:#?}");
    assert!(c.headers.iter().all(|h| h.ignored));
    assert!(c.summary.starts_with("Equivalent"), "{}", c.summary);
    assert!(c.summary.contains("timestamp"), "{}", c.summary);

    // Strict: nothing is ignored.
    let strict = Comparer::new(Options {
        defaults: false,
        ..Options::default()
    })
    .unwrap();
    let c = strict.compare(&a, &b);
    assert_eq!(c.verdict, Verdict::Different);
    assert!(c.differs.contains(&Aspect::Headers) && c.differs.contains(&Aspect::Body));
}

#[test]
fn an_idor_shows_as_another_users_data() {
    // Bob asks for alice's order and gets it: same shape, other values.
    let a = resp(
        200,
        JSON_HEAD,
        r#"{"order":{"id":17,"owner":"alice","total":40}}"#,
        30,
    );
    let b = resp(
        200,
        JSON_HEAD2,
        r#"{"order":{"id":17,"owner":"alice","total":40}}"#,
        31,
    );
    assert_eq!(cmp().compare(&a, &b).verdict, Verdict::Equivalent);
    // Enforced: 403 with an error body.
    let denied = resp(
        403,
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n",
        r#"{"error":"forbidden"}"#,
        12,
    );
    let c = cmp().compare(&a, &denied);
    assert_eq!(c.verdict, Verdict::Different);
    assert_eq!(c.differs, [Aspect::Status, Aspect::Body, Aspect::Structure]);
    assert!(c.summary.contains("status 200 → 403"), "{}", c.summary);
    let s = c.structure.as_ref().unwrap();
    assert!(
        s.changes
            .iter()
            .any(|x| x.path == "$.error" && x.kind == ChangeKind::Added)
    );
    assert!(
        s.changes
            .iter()
            .any(|x| x.path == "$.order" && x.kind == ChangeKind::Removed)
    );
}

#[test]
fn username_enumeration_differs_in_words_and_timing() {
    let h = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let a = resp(
        200,
        h,
        "<html><body><p>Invalid username</p></body></html>",
        20,
    );
    let b = resp(
        200,
        h,
        "<html><body><p>Incorrect password</p></body></html>",
        1450,
    );
    let c = cmp().compare(&a, &b);
    assert_eq!(c.verdict, Verdict::Different);
    assert!(c.differs.contains(&Aspect::Body));
    assert!(c.differs.contains(&Aspect::Timing), "{c:#?}");
    assert!(!c.differs.contains(&Aspect::Structure), "same tags");
    let s = c.structure.as_ref().unwrap();
    assert_eq!(s.format, Format::Html);
    assert_eq!(s.value_changes, 1);
    assert!(
        c.words
            .segments
            .iter()
            .any(|x| x.op == Op::Remove && x.text.contains("Invalid"))
    );
    let t = c.timing.as_ref().unwrap();
    assert_eq!(t.delta_ms, 1430);
    assert!(
        c.summary.contains("timing 20 ms → 1450 ms"),
        "{}",
        c.summary
    );
    // A small timing gap is not notable at the default threshold.
    let quick = resp(
        200,
        h,
        "<html><body><p>Invalid username</p></body></html>",
        90,
    );
    assert!(!cmp().compare(&a, &quick).differs.contains(&Aspect::Timing));
}

#[test]
fn headers_and_cookies() {
    let a = resp(
        200,
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; HttpOnly\r\nCache-Control: no-store\r\n\r\n",
        "x",
        1,
    );
    let b = resp(
        200,
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=def; HttpOnly\r\nX-Admin: 1\r\n\r\n",
        "x",
        1,
    );
    let c = cmp().compare(&a, &b);
    let get = |n: &str| c.headers.iter().find(|h| h.name == n).unwrap();
    assert!(get("set-cookie").ignored, "only the value differs");
    assert_eq!(get("cache-control").kind, HeaderChangeKind::Removed);
    assert_eq!(get("x-admin").kind, HeaderChangeKind::Added);
    assert_eq!(c.differs, [Aspect::Headers]);
    // A cookie attribute change matters.
    let d = resp(
        200,
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=def\r\nCache-Control: no-store\r\n\r\n",
        "x",
        1,
    );
    assert!(!cmp().compare(&a, &d).headers[0].ignored);
    // Ignore a header by name.
    let o = Comparer::new(Options {
        ignore_headers: vec!["X-Admin".into(), "Cache-Control".into()],
        ..Options::default()
    })
    .unwrap();
    assert_eq!(o.compare(&a, &b).verdict, Verdict::Equivalent);
}

#[test]
fn bytes_and_binary() {
    let a = resp(200, "HTTP/1.1 200 OK\r\n\r\n", "hello world", 1);
    let b = resp(200, "HTTP/1.1 200 OK\r\n\r\n", "hello there world", 1);
    let c = cmp().compare(&a, &b);
    assert_eq!(c.bytes.first_difference, Some(6));
    assert_eq!((c.bytes.common_prefix, c.bytes.common_suffix), (6, 5));
    assert!(c.bytes.b_around.contains("there"));
    let none = Response {
        status: None,
        ..Response::default()
    };
    let c = cmp().compare(&a, &none);
    assert!(c.summary.contains("200 → no response"), "{}", c.summary);
}

#[test]
fn custom_patterns_and_keys() {
    let h = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let a = resp(200, h, r#"{"v":"build-101","seen":3}"#, 1);
    let b = resp(200, h, r#"{"v":"build-102","seen":4}"#, 1);
    assert_eq!(cmp().compare(&a, &b).verdict, Verdict::Different);
    let o = Comparer::new(Options {
        ignore_patterns: vec![r"build-(\d+)".into()],
        ignore_keys: vec!["$.seen".into()],
        ..Options::default()
    })
    .unwrap();
    let c = o.compare(&a, &b);
    assert_eq!(c.verdict, Verdict::Equivalent, "{c:#?}");
    assert!(
        Comparer::new(Options {
            ignore_patterns: vec!["(".into()],
            ..Options::default()
        })
        .is_err()
    );
}

#[test]
fn round_trips_as_json() {
    let a = resp(200, JSON_HEAD, r#"{"a":1}"#, 1);
    let b = resp(201, JSON_HEAD2, r#"{"a":2}"#, 1);
    let c = cmp().compare(&a, &b);
    let back: Comparison = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
    assert_eq!(back, c);
}

#[test]
fn fuzz_responses_cluster_and_the_odd_one_stands_out() {
    const HTML: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    // A search page that reflects the term; one payload breaks the query,
    // one is refused, and every page carries a fresh CSRF token.
    let page = |term: &str, n: u32| {
        format!(
            r#"<html><body><form><input name="csrf_token" value="tok{n:04}x9"></form><h1>Results</h1><p>No results for {term}.</p><p>Try another search.</p></body></html>"#
        )
    };
    let mut bodies: Vec<(u16, String)> = ["shoes", "hats", "socks", "a'b", "bags", "x"]
        .iter()
        .enumerate()
        .map(|(i, t)| (200, page(t, i as u32)))
        .collect();
    bodies[3] = (
        500,
        "<html><body><h1>Error</h1><p>SQL syntax near 'b'</p></body></html>".into(),
    );
    bodies.push((403, "<html><body>Blocked</body></html>".into()));
    let items: Vec<ClusterItem<'_>> = bodies
        .iter()
        .enumerate()
        .map(|(i, (s, b))| ClusterItem {
            key: i as u64,
            response: Response {
                status: Some(*s),
                head: HTML.as_bytes(),
                body: b.as_bytes(),
                time_ms: None,
            },
        })
        .collect();
    let c = cluster::cluster(&cmp(), &items, Some(0), 0.0);
    assert_eq!(c.similarity, cluster::DEFAULT_SIMILARITY);
    assert_eq!(c.clusters.len(), 3, "{c:#?}");
    let normal = &c.clusters[0];
    assert_eq!(normal.members, [0, 1, 2, 4, 5]);
    assert!(normal.reference && normal.vs_reference.is_none());
    assert!((normal.share - 5.0 / 7.0).abs() < 1e-9);
    let error = c.clusters.iter().find(|x| x.status == Some(500)).unwrap();
    assert_eq!(error.members, [3]);
    let v = error.vs_reference.as_ref().unwrap();
    assert_eq!(v.verdict, Verdict::Different);
    assert!(v.differs.contains(&Aspect::Status), "{v:?}");
    assert!(v.summary.contains("200 → 500"), "{}", v.summary);
    assert_eq!(c.reference, Some(0));
    assert!(c.unclustered.is_empty());

    // Without a reference the largest cluster's representative is used;
    // a strict similarity splits the reflected pages apart.
    let strict = cluster::cluster(&cmp(), &items, None, 1.0);
    assert_eq!(strict.reference, Some(0));
    assert_eq!(strict.clusters.len(), 7, "{strict:#?}");
}

#[test]
fn slow_outliers() {
    let times: Vec<(u64, i64)> = vec![(0, 40), (1, 55), (2, 38), (3, 5100), (4, 47), (5, 120)];
    let (median, slow) = cluster::slow(&times, 1000);
    assert_eq!(median, Some(55));
    assert_eq!(slow, [3]);
    assert_eq!(cluster::slow(&times[..2], 1000), (None, vec![]));
    // Everything slow alike: nothing stands out.
    let flat: Vec<(u64, i64)> = (0..10).map(|i| (i, 3000)).collect();
    assert!(cluster::slow(&flat, 1000).1.is_empty());
}
