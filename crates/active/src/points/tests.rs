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

fn raw_post(ct: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /graphql HTTP/1.1\r\nHost: h\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn body_of(raw: &[u8]) -> String {
    let i = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    String::from_utf8(raw[i..].to_vec()).unwrap()
}

fn content_length_ok(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    let header = text
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "));
    let body = body_of(raw);
    header.and_then(|v| v.trim().parse::<usize>().ok()) == Some(body.len())
}

#[test]
fn graphql_variables_are_typed_and_round_trip() {
    let body = r#"{"query":"query($input: UserInput, $ids: [Int], $active: Boolean) { search(input: $input, ids: $ids, active: $active) { id } }","operationName":"Q","variables":{"input":{"email":"a@b","tags":["x","y"],"age":7},"ids":[1,2],"active":true}}"#;
    let raw = raw_post("application/json", body);
    let pts = points(&raw, &PointOptions::default());
    let by: std::collections::BTreeMap<String, String> =
        pts.iter().map(|p| (p.label(), p.value.clone())).collect();
    assert_eq!(pts.len(), 7, "{by:#?}");
    assert_eq!(by["graphql:var:input.email"], "a@b");
    assert_eq!(by["graphql:var:input.tags[0]"], "x");
    assert_eq!(by["graphql:var:input.tags[1]"], "y");
    assert_eq!(by["graphql:var:input.age"], "7");
    assert_eq!(by["graphql:var:ids[0]"], "1");
    assert_eq!(by["graphql:var:ids[1]"], "2");
    assert_eq!(by["graphql:var:active"], "true");
    assert!(pts.iter().all(|p| p.kind == PointKind::Graphql));
    assert!(!by.keys().any(|k| k.starts_with("json:")));
    assert!(
        !by.keys()
            .any(|k| k.contains("query") || k.contains("operationName"))
    );

    let email = pts
        .iter()
        .find(|p| p.label() == "graphql:var:input.email")
        .unwrap();
    let out = inject(&raw, email, "x\"y\\z", true);
    assert!(content_length_ok(&out));
    let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
    assert_eq!(v["variables"]["input"]["email"], "x\"y\\z");
    assert_eq!(v["variables"]["input"]["age"], 7);
    assert_eq!(v["variables"]["ids"][1], 2);
    assert_eq!(
        v["query"],
        serde_json::from_str::<Value>(body).unwrap()["query"]
    );

    // inject_json can place a non-string value in a variable slot.
    let age = pts
        .iter()
        .find(|p| p.label() == "graphql:var:input.age")
        .unwrap();
    let out = inject_json(&raw, age, |_| serde_json::json!({"$ne": null})).unwrap();
    assert!(content_length_ok(&out));
    let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
    assert_eq!(
        v["variables"]["input"]["age"],
        serde_json::json!({"$ne": null})
    );
    assert_eq!(v["variables"]["active"], true);
}

#[test]
fn graphql_body_has_no_json_query_or_operation_name_points_and_opt_out_is_old() {
    let body =
        r#"{"query":"query Q { user(id: 5) { id } }","operationName":"Q","variables":{"id":5}}"#;
    let raw = raw_post("application/json", body);
    let pts = points(&raw, &PointOptions::default());
    let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
    assert!(
        labels.contains(&"graphql:arg:user.id".to_string()),
        "{labels:?}"
    );
    assert!(labels.contains(&"graphql:var:id".to_string()), "{labels:?}");
    assert!(!labels.iter().any(|l| l.starts_with("json:")), "{labels:?}");
    assert!(!labels.iter().any(|l| l.contains("query")), "{labels:?}");
    assert!(
        !labels.iter().any(|l| l.contains("operationName")),
        "{labels:?}"
    );

    // graphql: false keeps today's JSON leaves (query, operationName, variables).
    let opts = PointOptions {
        graphql: false,
        ..Default::default()
    };
    let old = points(&raw, &opts);
    let old_labels: Vec<String> = old.iter().map(InsertionPoint::label).collect();
    assert!(
        old_labels.contains(&"json:query".to_string()),
        "{old_labels:?}"
    );
    assert!(
        old_labels.contains(&"json:operationName".to_string()),
        "{old_labels:?}"
    );
    assert!(
        old_labels.iter().any(|l| l.starts_with("json:variables")),
        "{old_labels:?}"
    );
    assert!(old.iter().all(|p| p.kind == PointKind::Json));
}

#[test]
fn graphql_inline_literals_nested_fragments_and_directives() {
    let query = r#"query Q($id: ID!) {
  user(id: 5, name: "bob", score: 1.5, active: true, role: ADMIN,
       filter: {email: "e", age: 3, tags: ["t", 7]}) @include(if: true) {
    posts(first: 10) { title }
    ...Details
  }
}
fragment Details on User { avatar(size: 64, label: "a\nb") }
"#;
    let body = serde_json::json!({"query": query}).to_string();
    let raw = raw_post("application/json", &body);
    let pts = points(&raw, &PointOptions::default());
    let by: std::collections::BTreeMap<String, String> =
        pts.iter().map(|p| (p.label(), p.value.clone())).collect();
    assert_eq!(by["graphql:arg:user.id"], "5");
    assert_eq!(by["graphql:arg:user.name"], "bob");
    assert_eq!(by["graphql:arg:user.score"], "1.5");
    assert_eq!(by["graphql:arg:user.active"], "true");
    assert_eq!(by["graphql:arg:user.role"], "ADMIN");
    assert_eq!(by["graphql:arg:user.filter.email"], "e");
    assert_eq!(by["graphql:arg:user.filter.age"], "3");
    assert_eq!(by["graphql:arg:user.filter.tags[0]"], "t");
    assert_eq!(by["graphql:arg:user.filter.tags[1]"], "7");
    assert_eq!(by["graphql:arg:user.posts.first"], "10");
    assert_eq!(by["graphql:arg:user.avatar.size"], "64");
    assert_eq!(by["graphql:arg:user.avatar.label"], "a\nb");
    assert!(
        !by.keys().any(|k| k.contains("if") || k.contains("include")),
        "directive arguments must be skipped: {by:#?}"
    );
    assert_eq!(pts.len(), 12, "{by:#?}");

    // Injecting any literal writes a GraphQL string literal; the query still
    // lexes and bytes outside the range are untouched.
    assert!(oxytalon_apimodel::graphql::lexer::lex(query).is_ok());
    let name = pts
        .iter()
        .find(|p| p.label() == "graphql:arg:user.name")
        .unwrap();
    let range = match &name.loc {
        Loc::GraphqlArg { range, .. } => range.clone(),
        other => panic!("{other:?}"),
    };
    let payload = "x\"y\\\n\0}{";
    let out = inject(&raw, name, payload, true);
    assert!(content_length_ok(&out));
    let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
    let new_q = v["query"].as_str().unwrap();
    assert!(new_q.starts_with(&query[..range.start]));
    assert!(new_q.ends_with(&query[range.end..]));
    assert!(
        oxytalon_apimodel::graphql::lexer::lex(new_q).is_ok(),
        "{new_q}"
    );
    let toks = oxytalon_apimodel::graphql::lexer::lex(new_q).unwrap();
    assert!(
        toks.iter().any(
            |t| matches!(&t.tok, oxytalon_apimodel::graphql::lexer::Tok::Str(s) if s == payload)
        ),
        "the payload must come back intact"
    );
    // An int literal also becomes a quoted string literal.
    let id = pts
        .iter()
        .find(|p| p.label() == "graphql:arg:user.id")
        .unwrap();
    let out = inject(&raw, id, "1 OR 1", true);
    let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
    let new_q = v["query"].as_str().unwrap();
    assert!(new_q.contains("\"1 OR 1\""), "{new_q}");
    assert!(oxytalon_apimodel::graphql::lexer::lex(new_q).is_ok());
}

#[test]
fn graphql_hostile_payloads_stay_in_the_literal() {
    let query = "query { user(name: \"a\") { id } }";
    let body = serde_json::json!({"query": query}).to_string();
    let raw = raw_post("application/json", &body);
    let pts = points(&raw, &PointOptions::default());
    let p = pts
        .iter()
        .find(|p| p.label() == "graphql:arg:user.name")
        .unwrap();
    for payload in ["\"", "\\", "a\nb", "\u{0}", "}{", "\"\n\\}"] {
        let out = inject(&raw, p, payload, true);
        assert!(content_length_ok(&out));
        let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
        let q = v["query"].as_str().unwrap();
        assert!(
            oxytalon_apimodel::graphql::lexer::lex(q).is_ok(),
            "{payload:?}: {q}"
        );
        let toks = oxytalon_apimodel::graphql::lexer::lex(q).unwrap();
        assert!(
            toks.iter().any(
                |t| matches!(&t.tok, oxytalon_apimodel::graphql::lexer::Tok::Str(s) if s == payload)
            ),
            "{payload:?} did not come back: {q}"
        );
    }
}

#[test]
fn graphql_batches_and_application_graphql_bodies() {
    let body = serde_json::json!([
        {"query": "{ a(x: 1) }"},
        {"query": "{ b(y: 2, s: \"two\") }", "variables": {"z": 9}}
    ])
    .to_string();
    let raw = raw_post("application/json", &body);
    let pts = points(&raw, &PointOptions::default());
    let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
    assert!(
        labels.contains(&"graphql[0]:arg:a.x".to_string()),
        "{labels:?}"
    );
    assert!(
        labels.contains(&"graphql[1]:arg:b.y".to_string()),
        "{labels:?}"
    );
    assert!(
        labels.contains(&"graphql[1]:arg:b.s".to_string()),
        "{labels:?}"
    );
    assert!(
        labels.contains(&"graphql[1]:var:z".to_string()),
        "{labels:?}"
    );
    assert!(
        labels
            .iter()
            .all(|l| l.starts_with("graphql[0]:") || l.starts_with("graphql[1]:")),
        "{labels:?}"
    );

    let p = pts
        .iter()
        .find(|p| p.label() == "graphql[1]:arg:b.y")
        .unwrap();
    let out = inject(&raw, p, "9", true);
    assert!(content_length_ok(&out));
    let v: Value = serde_json::from_slice(body_of(&out).as_bytes()).unwrap();
    assert_eq!(v[0]["query"], "{ a(x: 1) }");
    assert_eq!(v[1]["query"], "{ b(y: \"9\", s: \"two\") }");

    // application/graphql: the whole body is the document (inline args only).
    let gql = "{ user(id: 5, name: \"a\") { id } }";
    let raw = raw_post("application/graphql", gql);
    let pts = points(&raw, &PointOptions::default());
    let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
    assert_eq!(labels, ["graphql:arg:user.id", "graphql:arg:user.name"]);
    let p = pts
        .iter()
        .find(|p| p.label() == "graphql:arg:user.name")
        .unwrap();
    let out = inject(&raw, p, "b\"]", true);
    assert!(content_length_ok(&out));
    let new = body_of(&out);
    assert_eq!(new, "{ user(id: 5, name: \"b\\\"]\") { id } }");
    assert!(oxytalon_apimodel::graphql::lexer::lex(&new).is_ok());
}

#[test]
fn graphql_limits_and_persisted_queries() {
    // Over 1 MiB: the document is skipped (no inline points).
    let big = format!(
        "query {{ user(name: \"{}\") {{ id }} }}",
        "a".repeat(1 << 20)
    );
    let body = serde_json::json!({"query": big}).to_string();
    let raw = raw_post("application/json", &body);
    assert!(points(&raw, &PointOptions::default()).is_empty());

    // At most 256 points.
    let args: Vec<String> = (0..300).map(|i| format!("a{i}: {i}")).collect();
    let query = format!("query {{ f({}) }}", args.join(", "));
    let body = serde_json::json!({"query": query}).to_string();
    let raw = raw_post("application/json", &body);
    let pts = points(&raw, &PointOptions::default());
    assert_eq!(pts.len(), 256, "{} points", pts.len());
    assert!(pts.iter().all(|p| p.kind == PointKind::Graphql));

    // Persisted query: no document points, variables are still attacked.
    let body = serde_json::json!({
        "operationName": "Q",
        "extensions": {"persistedQuery": {"version": 1, "sha256Hash": "abc"}},
        "variables": {"id": 5}
    })
    .to_string();
    let raw = raw_post("application/json", &body);
    let pts = points(&raw, &PointOptions::default());
    let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
    assert_eq!(labels, ["graphql:var:id"]);
    assert_eq!(pts[0].value, "5");
}

fn fragment_storm(levels: usize, literal: bool) -> String {
    let mut doc = String::from("query { ...F0 }\n");
    for level in 0..levels {
        doc.push_str(&format!("fragment F{level} on Query {{ "));
        if level + 1 == levels {
            doc.push_str(if literal { "leaf(x: 1)" } else { "leaf" });
        } else {
            for _ in 0..8 {
                doc.push_str(&format!("...F{} ", level + 1));
            }
        }
        doc.push_str("}\n");
    }
    doc
}

#[test]
fn graphql_fragment_storm_stops_at_the_cap_and_step_budget() {
    // Seven levels of eight spreads is enough to blow up exponentially; ten
    // must still return immediately, both with literals (point cap) and
    // without (step budget).
    for literal in [true, false] {
        let query = fragment_storm(10, literal);
        assert!(query.len() < 1024, "{} bytes", query.len());
        let body = serde_json::json!({"query": query}).to_string();
        let raw = raw_post("application/json", &body);
        let start = std::time::Instant::now();
        let pts = points(&raw, &PointOptions::default());
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs_f64() < 2.0, "walk took {elapsed:?}");
        if literal {
            assert_eq!(pts.len(), 256, "{} points", pts.len());
        } else {
            assert!(pts.is_empty(), "{} points", pts.len());
        }
    }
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

mod protobuf_points {
    use super::*;
    use oxytalon_grpc::raw::{RawValue, decode, put_varint};

    fn tag(n: u32, w: u64, out: &mut Vec<u8>) {
        put_varint(u64::from(n) << 3 | w, out);
    }

    fn string(n: u32, v: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        tag(n, 2, &mut out);
        put_varint(v.len() as u64, &mut out);
        out.extend_from_slice(v);
        out
    }

    fn number(n: u32, v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        tag(n, 0, &mut out);
        put_varint(v, &mut out);
        out
    }

    /// `{1: "alice", 2: 42, 3: {1: "nested", 2: 7}, 4: "a", 4: "b", 5: <bytes>}`
    fn message() -> Vec<u8> {
        let inner = [string(1, b"nested"), number(2, 7)].concat();
        [
            string(1, b"alice"),
            number(2, 42),
            string(3, &inner),
            string(4, b"a"),
            string(4, b"b"),
            string(5, &[0xff, 0x00, 0x01]),
        ]
        .concat()
    }

    fn frame(flags: u8, m: &[u8]) -> Vec<u8> {
        let mut out = vec![flags];
        out.extend_from_slice(&(m.len() as u32).to_be_bytes());
        out.extend_from_slice(m);
        out
    }

    fn h2(ct: &str, body: &[u8]) -> Vec<u8> {
        [
            format!(
                ":method: POST\r\n:scheme: http\r\n:authority: h\r\n:path: /lab.Svc/Get\r\ncontent-type: {ct}\r\nte: trailers\r\n\r\n"
            )
            .as_bytes(),
            body,
        ]
        .concat()
    }

    fn body_of(raw: &[u8]) -> &[u8] {
        split_head_body(raw).1
    }

    /// The message of the first frame of a gRPC body, checking the frame's length.
    fn first_message(body: &[u8]) -> Vec<u8> {
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        assert_eq!(body.len(), 5 + len, "frame length follows the message");
        body[5..].to_vec()
    }

    fn field(fields: &[oxytalon_grpc::raw::Field], n: u32) -> &RawValue {
        &fields.iter().find(|f| f.number == n).unwrap().value
    }

    fn limits() -> oxytalon_grpc::Limits {
        oxytalon_grpc::Limits::default()
    }

    #[test]
    fn grpc_fields_are_points_by_field_number() {
        let raw = h2("application/grpc", &frame(0, &message()));
        let pts = points(&raw, &PointOptions::default());
        let got: Vec<(String, &str)> = pts.iter().map(|p| (p.label(), p.value.as_str())).collect();
        assert_eq!(
            got,
            [
                ("protobuf:1".to_string(), "alice"),
                ("protobuf:2".to_string(), "42"),
                ("protobuf:3.1".to_string(), "nested"),
                ("protobuf:3.2".to_string(), "7"),
                ("protobuf:4[0]".to_string(), "a"),
                ("protobuf:4[1]".to_string(), "b"),
            ]
        );
        assert!(pts.iter().all(|p| p.kind == PointKind::Protobuf));
        // Off, or a body that is not protobuf: none.
        let off = PointOptions {
            protobuf: false,
            ..Default::default()
        };
        assert!(points(&raw, &off).is_empty());
        let text = h2("application/grpc-web-text", &frame(0, &message()));
        assert!(points(&text, &PointOptions::default()).is_empty());
        let json = h2("application/grpc+json", &frame(0, b"{\"a\":1}"));
        assert!(
            points(&json, &PointOptions::default())
                .iter()
                .all(|p| p.kind != PointKind::Protobuf)
        );
    }

    #[test]
    fn injection_rewrites_lengths_and_keeps_other_bytes() {
        let raw = h2("application/grpc+proto", &frame(0, &message()));
        let pts = points(&raw, &PointOptions::default());
        let nested = pts.iter().find(|p| p.name == "3.1").unwrap();
        // A value long enough to grow the length prefixes by a byte.
        let long = "' OR 1=1 --".repeat(20);
        let out = inject(&raw, nested, &long, true);
        assert_eq!(split_head_body(&out).0, split_head_body(&raw).0);
        let m = first_message(body_of(&out));
        let fields = decode(&m, &limits()).unwrap();
        assert_eq!(
            field(&fields, 1),
            &RawValue::String {
                value: "alice".into()
            }
        );
        let RawValue::Message { fields: inner } = field(&fields, 3) else {
            panic!("{fields:?}");
        };
        assert_eq!(
            field(inner, 1),
            &RawValue::String {
                value: long.clone()
            }
        );
        assert!(matches!(field(inner, 2), RawValue::Varint { value: 7, .. }));
        // Bytes after the changed field (fields 4 and 5) are as they were.
        let tail = [
            string(4, b"a"),
            string(4, b"b"),
            string(5, &[0xff, 0x00, 0x01]),
        ]
        .concat();
        assert!(m.ends_with(&tail));

        // The same value again gives the original body back, byte for byte.
        let back = inject(
            &out,
            &points(&out, &PointOptions::default())[2],
            "nested",
            true,
        );
        assert_eq!(back, raw);

        // The second of a repeated field.
        let b = pts.iter().find(|p| p.name == "4[1]").unwrap();
        let out = inject(&raw, b, "<script>", true);
        let m = first_message(body_of(&out));
        assert!(m.ends_with(&[string(4, b"<script>"), string(5, &[0xff, 0x00, 0x01])].concat()));
        assert!(m.starts_with(&[string(1, b"alice"), number(2, 42)].concat()));
    }

    #[test]
    fn number_fields_take_numbers_as_varints_and_text_as_strings() {
        let raw = h2("application/grpc", &frame(0, &message()));
        let pts = points(&raw, &PointOptions::default());
        let n = pts.iter().find(|p| p.name == "2").unwrap();
        let out = inject(&raw, n, "-1", true);
        let fields = decode(&first_message(body_of(&out)), &limits()).unwrap();
        assert!(matches!(
            field(&fields, 2),
            RawValue::Varint { signed: -1, .. }
        ));
        let out = inject(&raw, n, "99999999999", true);
        let fields = decode(&first_message(body_of(&out)), &limits()).unwrap();
        assert!(matches!(
            field(&fields, 2),
            RawValue::Varint {
                value: 99_999_999_999,
                ..
            }
        ));
        let out = inject(&raw, n, "1' AND '1'='1", true);
        let fields = decode(&first_message(body_of(&out)), &limits()).unwrap();
        assert_eq!(
            field(&fields, 2),
            &RawValue::String {
                value: "1' AND '1'='1".into()
            }
        );
        // A nested number too, its message's length fixed.
        let nested = pts.iter().find(|p| p.name == "3.2").unwrap();
        let out = inject(&raw, nested, "x".repeat(200).as_str(), true);
        let fields = decode(&first_message(body_of(&out)), &limits()).unwrap();
        let RawValue::Message { fields: inner } = field(&fields, 3) else {
            panic!("{fields:?}");
        };
        assert_eq!(
            field(inner, 2),
            &RawValue::String {
                value: "x".repeat(200)
            }
        );
    }

    #[test]
    fn several_frames_and_bare_bodies() {
        let second = string(1, b"bob");
        let body = [
            frame(0, &message()),
            frame(1, b"\x1f\x8b compressed"),
            frame(0, &second),
        ]
        .concat();
        let raw = h2("application/grpc-web+proto", &body);
        let pts = points(&raw, &PointOptions::default());
        let labels: Vec<String> = pts.iter().map(InsertionPoint::label).collect();
        assert!(labels.contains(&"protobuf[0]:1".to_string()), "{labels:?}");
        assert_eq!(labels.last().unwrap(), "protobuf[1]:1");
        let bob = pts.last().unwrap();
        assert_eq!(bob.value, "bob");
        let out = inject(&raw, bob, "robert", true);
        let ob = body_of(&out);
        // The first two frames are untouched; the third's prefix follows.
        let keep = frame(0, &message()).len() + frame(1, b"\x1f\x8b compressed").len();
        assert_eq!(&ob[..keep], &body[..keep]);
        assert_eq!(&ob[keep..], frame(0, &string(1, b"robert")).as_slice());

        // A bare message over HTTP/1.1: Content-Length follows.
        let m = message();
        let raw = [
            format!(
                "POST /api HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n",
                m.len()
            )
            .as_bytes(),
            &m,
        ]
        .concat();
        let pts = points(&raw, &PointOptions::default());
        assert_eq!(pts[0].label(), "protobuf:1");
        let out = inject(&raw, &pts[0], "alice-and-more", true);
        let body = body_of(&out);
        assert!(
            s(split_head_body(&out).0.to_vec())
                .contains(&format!("Content-Length: {}\r\n", body.len()))
        );
        assert!(body.starts_with(&string(1, b"alice-and-more")));
    }

    #[test]
    fn bodies_that_do_not_decode_give_no_points_and_stale_points_change_nothing() {
        let raw = h2("application/grpc", &frame(0, b"\xff\xff\xff"));
        assert!(points(&raw, &PointOptions::default()).is_empty());
        let raw = h2("application/grpc", &[0, 0, 0, 0, 50, 1, 2]);
        assert!(points(&raw, &PointOptions::default()).is_empty());
        // A point of one body applied to another body is refused, not guessed.
        let good = h2("application/grpc", &frame(0, &message()));
        let p = points(&good, &PointOptions::default())[2].clone();
        let other = h2("application/grpc", &frame(0, &string(1, b"x")));
        assert_eq!(inject(&other, &p, "y", true), other);
    }
}
