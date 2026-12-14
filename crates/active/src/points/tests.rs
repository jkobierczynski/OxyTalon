use super::*;

fn s(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap()
}

#[test]
fn query_and_form_points_and_injection() {
    let raw = b"POST /p?a=1&b=x%20y HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nc=3&d=4";
    let pts = points(raw, &PointOptions::default());
    let names: Vec<(&PointKind, &str, &str)> = pts
        .iter()
        .map(|p| (&p.kind, p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (&PointKind::Query, "a", "1"),
            (&PointKind::Query, "b", "x y"),
            (&PointKind::Form, "c", "3"),
            (&PointKind::Form, "d", "4"),
        ]
    );
    let out = s(inject(raw, &pts[1], "<x y>&", true));
    assert!(
        out.starts_with("POST /p?a=1&b=%3Cx+y%3E%26 HTTP/1.1\r\n"),
        "{out}"
    );
    let out = s(inject(raw, &pts[3], "4' OR '1", true));
    assert!(out.ends_with("\r\n\r\nc=3&d=4%27+OR+%271"), "{out}");
    assert!(out.contains("Content-Length: 18\r\n"), "{out}");
    // Unencoded injection is byte-exact.
    let out = s(inject(raw, &pts[0], "a b", false));
    assert!(
        out.starts_with("POST /p?a=a b&b=x%20y HTTP/1.1\r\n"),
        "{out}"
    );
    assert_eq!(pts[0].label(), "query:a");
}

#[test]
fn path_segments_are_opt_in_and_round_trip() {
    let raw = b"GET /api/users/42/profile HTTP/1.1\r\nHost: h\r\n\r\n";
    let opts = PointOptions {
        path: true,
        ..Default::default()
    };
    let pts = points(raw, &opts);
    let names: Vec<(&str, &str)> = pts
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("path[0]", "api"),
            ("path[1]", "users"),
            ("path[2]", "42"),
            ("path[3]", "profile")
        ]
    );
    let out = s(inject(raw, &pts[0], "../etc", true));
    assert!(
        out.starts_with("GET /..%2Fetc/users/42/profile HTTP/1.1\r\n"),
        "{out}"
    );
}

#[test]
fn json_values_nested_and_typed() {
    let raw = b"POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"user\":{\"id\":7,\"tags\":[\"a\",\"b\"]}}";
    let pts = points(raw, &PointOptions::default());
    let names: Vec<(&str, &str)> = pts
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("user.id", "7"),
            ("user.tags[0]", "a"),
            ("user.tags[1]", "b")
        ]
    );
    // Replace a string value, re-encoded as a JSON string.
    let out = s(inject(raw, &pts[1], "x\"y", true));
    assert!(out.contains(r#""tags":["x\"y","b"]"#), "{out}");
    // inject_json can place a non-string type.
    let out = s(inject_json(raw, &pts[0], |_| serde_json::json!(true)).unwrap());
    assert!(out.contains(r#""id":true"#), "{out}");
}

#[test]
fn xml_text_and_attributes() {
    let body = "<order id=\"5\"><item>book</item></order>";
    let raw = format!(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let pts = points(raw.as_bytes(), &PointOptions::default());
    let names: Vec<(&str, &str)> = pts
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(names, [("order.@id", "5"), ("order.item", "book")]);
    let out = s(inject(raw.as_bytes(), &pts[1], "<x>&", true));
    assert!(out.contains("<item>&lt;x&gt;&amp;</item>"), "{out}");
    let out = s(inject(raw.as_bytes(), &pts[0], "a\"b", true));
    assert!(out.contains("<order id=\"a&quot;b\">"), "{out}");
}

#[test]
fn multipart_fields_and_filenames() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nval\r\n--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\ndata\r\n--B--\r\n";
    let raw = format!(
        "POST /u HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let pts = points(raw.as_bytes(), &PointOptions::default());
    let names: Vec<(&PointKind, &str, &str)> = pts
        .iter()
        .map(|p| (&p.kind, p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (&PointKind::Multipart, "field", "val"),
            (&PointKind::Multipart, "file.filename", "a.txt")
        ]
    );
    let out = s(inject(raw.as_bytes(), &pts[0], "<svg>", false));
    assert!(out.contains("\r\n\r\n<svg>\r\n--B"), "{out}");
}

#[test]
fn cookies_and_headers_are_opt_in() {
    let raw =
        b"GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=abc; theme=dark\r\nUser-Agent: curl\r\n\r\n";
    let opts = PointOptions {
        cookies: true,
        headers: vec!["User-Agent".into(), "Referer".into()],
        ..Default::default()
    };
    let pts = points(raw, &opts);
    let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
    assert_eq!(
        labels,
        [
            "cookie:sid",
            "cookie:theme",
            "header:User-Agent",
            "header:Referer"
        ]
    );
    // Referer was absent: its value is empty and injection adds the header.
    let out = s(inject(raw, &pts[3], "http://evil/", false));
    assert!(out.contains("Referer: http://evil/\r\n"), "{out}");
    // Cookie injection keeps the other cookie and escapes separators.
    let out = s(inject(raw, &pts[0], "a b;c", true));
    assert!(
        out.contains("Cookie: sid=a%20b%3Bc; theme=dark\r\n"),
        "{out}"
    );
}

#[test]
fn parameter_names_are_injectable() {
    let raw = b"GET /s?q=1 HTTP/1.1\r\nHost: h\r\n\r\n";
    let opts = PointOptions {
        names: true,
        ..Default::default()
    };
    let pts = points(raw, &opts);
    // The value point, then the name point.
    assert_eq!(pts.len(), 2);
    let name_pt = pts.iter().find(|p| p.kind == PointKind::Name).unwrap();
    assert_eq!(name_pt.label(), "name:query:q");
    let out = s(inject(raw, name_pt, "q[$ne]", true));
    assert!(
        out.starts_with("GET /s?q%5B%24ne%5D=1 HTTP/1.1\r\n"),
        "{out}"
    );
}

#[test]
fn routes_collapse_ids_and_assets() {
    assert_eq!(route("/users/42/x"), "/users/{id}/x");
    assert_eq!(route("/js/app.1a2b.js"), "/js/{asset}");
    assert_eq!(route("http://h/a/b?x=1"), "/a/b");
}

#[test]
fn route_with_query_keeps_router_pages_apart_but_folds_ids() {
    // A router query picks the page: distinct values are distinct targets.
    assert_ne!(
        route_with_query("/index.php?page=login.php"),
        route_with_query("/index.php?page=dns-lookup.php"),
    );
    // ID-like values fold together.
    assert_eq!(
        route_with_query("/users?id=1"),
        route_with_query("/users?id=2"),
    );
    // Order of parameters does not matter.
    assert_eq!(
        route_with_query("/x?a=1&b=login"),
        route_with_query("/x?b=login&a=1"),
    );
    // No query behaves like route().
    assert_eq!(route_with_query("/a/b"), "/a/b");
}

#[test]
fn added_points_inject_hidden_inputs() {
    // A hidden query parameter is appended (and a '?' starts the query when
    // the request has none).
    let p = InsertionPoint::added(PointKind::Query, "debug", "1").unwrap();
    assert_eq!(p.label(), "query:debug");
    let out = s(inject(
        b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
        &p,
        "x'y",
        true,
    ));
    assert!(out.starts_with("GET /a?debug=x%27y HTTP/1.1\r\n"), "{out}");
    let out = s(inject(
        b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n",
        &p,
        "v",
        true,
    ));
    assert!(out.starts_with("GET /a?x=1&debug=v HTTP/1.1\r\n"), "{out}");

    // A hidden form parameter is appended and Content-Length fixed.
    let fp = InsertionPoint::added(PointKind::Form, "role", "1").unwrap();
    let raw = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nx=1";
    let out = s(inject(raw, &fp, "admin", true));
    assert!(out.contains("\r\n\r\nx=1&role=admin"), "{out}");
    assert!(out.contains("Content-Length: 14\r\n"), "{out}");

    // A hidden header is added.
    let hp = InsertionPoint::added(PointKind::Header, "X-Forwarded-Host", "h").unwrap();
    let out = s(inject(
        b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
        &hp,
        "evil.example",
        false,
    ));
    assert!(out.contains("X-Forwarded-Host: evil.example\r\n"), "{out}");

    // A hidden cookie joins an existing Cookie header.
    let cp = InsertionPoint::added(PointKind::Cookie, "beta", "1").unwrap();
    let out = s(inject(
        b"GET /a HTTP/1.1\r\nHost: h\r\nCookie: sid=1\r\n\r\n",
        &cp,
        "on",
        true,
    ));
    assert!(out.contains("Cookie: sid=1; beta=on\r\n"), "{out}");
    // Or starts one when there is none.
    let out = s(inject(
        b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
        &cp,
        "on",
        true,
    ));
    assert!(out.contains("Cookie: beta=on\r\n"), "{out}");

    // Kinds that cannot be added this way are refused.
    assert!(InsertionPoint::added(PointKind::Json, "k", "1").is_none());
    assert!(InsertionPoint::added(PointKind::Path, "k", "1").is_none());
    assert!(InsertionPoint::added(PointKind::Query, "", "1").is_none());
}
