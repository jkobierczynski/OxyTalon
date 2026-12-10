use super::*;

fn rule(id: &str, part: Part, regex: &str, color: Option<&str>) -> Rule {
    Rule {
        id: id.into(),
        name: String::new(),
        group: String::new(),
        part,
        regex: regex.into(),
        capture: 0,
        color: color.map(Into::into),
        when: None,
        finding: false,
        enabled: true,
    }
}

fn ex<'a>(rq: &'a [u8], rqb: &'a [u8], rs: &'a [u8], rsb: &'a [u8]) -> Exchange<'a> {
    Exchange {
        request_head: rq,
        request_body: rqb,
        response_head: rs,
        response_body: rsb,
    }
}

const REQ: &[u8] = b"GET /api/users?debug_mode=1 HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
const RESP: &[u8] =
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/html\r\n\r\n";

#[test]
fn the_defaults_compile_and_have_unique_ids() {
    let d = defaults();
    let c = compile(&d).unwrap();
    assert_eq!(c.len(), d.len());
    assert!(d.len() >= 20);
    for r in &d {
        assert!(!r.group.is_empty() && !r.name.is_empty(), "{}", r.id);
    }
}

#[test]
fn the_defaults_find_what_they_promise() {
    let body = br#"<html><title>x</title>
contact: admin@shop.test, backend at 10.1.2.3 and 172.20.0.5, public 8.8.8.8
<form><input name="f" type="file"></form>
<script>fetch("/api/v2/orders/{id}"); var k = "AKIAABCDEFGHIJKLMNOP"; var t='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig';
config = {"password": "hunter22", "db_secret": "s3cr3t-value"}</script>
<pre>Traceback (most recent call last):
  File "/var/www/app/views.py", line 3</pre>
//# sourceMappingURL=app.js.map
"#;
    let c = compile(&defaults()).unwrap();
    let m = c.run(&ex(REQ, b"", RESP, body), |_| true);
    let vals = |rule: &str| -> Vec<&str> {
        m.hits
            .iter()
            .filter(|h| h.rule == rule)
            .map(|h| h.value.as_str())
            .collect()
    };
    assert_eq!(vals("email"), ["admin@shop.test"]);
    assert_eq!(vals("internal-ip"), ["10.1.2.3", "172.20.0.5"]);
    assert_eq!(vals("aws-access-key"), ["AKIAABCDEFGHIJKLMNOP"]);
    assert_eq!(vals("jwt"), ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig"]);
    assert_eq!(vals("basic-auth"), ["dXNlcjpwYXNz"]);
    assert_eq!(vals("secret-assignment"), ["hunter22", "s3cr3t-value"]);
    assert_eq!(vals("debug-param"), ["debug_mode"]);
    assert_eq!(vals("js-path"), ["/api/v2/orders/{id}"]);
    assert_eq!(vals("server-version"), ["Apache/2.4.49 (Unix)"]);
    assert_eq!(vals("server-path"), ["/var/www/app/views.py"]);
    assert_eq!(vals("file-upload").len(), 1);
    assert_eq!(vals("stack-trace").len(), 1);
    assert_eq!(vals("source-map").len(), 1);
    // AWS keys are red, the strongest colour present.
    assert_eq!(m.color, Some("red"));
    // Where a value was found.
    let basic = m.hits.iter().find(|h| h.rule == "basic-auth").unwrap();
    assert_eq!(basic.part, "request.head");
}

#[test]
fn the_defaults_stay_quiet_on_an_ordinary_page() {
    let body = b"<html><head><title>Welcome</title><link href=\"/static/app.css\"></head>\
<body><p>Version 1.2.3 released on 2026-01-01. Call 555-1234.</p>\
<a href=\"https://example.com/home/news\">news</a></body></html>";
    let req = b"GET / HTTP/1.1\r\nHost: shop.test\r\nAccept: text/html\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let c = compile(&defaults()).unwrap();
    let m = c.run(&ex(req, b"", resp, body), |_| true);
    assert!(m.is_empty(), "{m:?}");
    assert_eq!(m.color, None);
}

#[test]
fn the_strongest_colour_wins_whatever_the_rule_order() {
    let rules = vec![
        rule("b", Part::Any, "blue-thing", Some("blue")),
        rule("o", Part::Any, "orange-thing", Some("Orange")),
        rule("n", Part::Any, "plain", None),
    ];
    let c = compile(&rules).unwrap();
    let m = c.run(&ex(b"", b"blue-thing orange-thing plain", b"", b""), |_| {
        true
    });
    assert_eq!(m.color, Some("orange"));
    assert_eq!(m.rules, ["b", "o", "n"]);
    let m = c.run(&ex(b"", b"plain", b"", b""), |_| true);
    assert_eq!(m.color, None);
    assert_eq!(m.rules, ["n"]);
}

#[test]
fn parts_limit_where_a_rule_looks() {
    let rules = vec![
        rule("rq", Part::RequestBody, "x+", None),
        rule("rh", Part::ResponseHead, "x+", None),
        rule("hd", Part::Head, "x+", None),
    ];
    let c = compile(&rules).unwrap();
    let m = c.run(&ex(b"a", b"xx", b"b", b"xxx"), |_| true);
    assert_eq!(m.rules, ["rq"]);
    assert_eq!(m.hits[0].part, "request.body");
    let m = c.run(&ex(b"xxxx", b"", b"x", b""), |_| true);
    assert_eq!(m.rules, ["rh", "hd"]);
    let hd: Vec<_> = m.hits.iter().filter(|h| h.rule == "hd").collect();
    assert_eq!(hd.len(), 2);
    assert_eq!((hd[0].part, hd[1].part), ("request.head", "response.head"));
}

#[test]
fn values_are_distinct_bounded_and_cut() {
    let mut r = rule("n", Part::Any, r"n(\d+)", None);
    r.capture = 1;
    let c = compile(&[r]).unwrap();
    let body: String = (0..300).map(|i| format!("n{} n{} ", i, i)).collect();
    let m = c.run(&ex(b"", body.as_bytes(), b"", b""), |_| true);
    assert_eq!(m.hits.len(), MAX_VALUES);
    assert_eq!(m.dropped, 100);
    assert_eq!(m.hits[0].value, "0");

    let long = "é".repeat(400);
    let c = compile(&[rule("l", Part::Any, "é+", None)]).unwrap();
    let m = c.run(&ex(b"", long.as_bytes(), b"", b""), |_| true);
    assert!(m.hits[0].value.len() <= MAX_VALUE);
    assert!(m.hits[0].value.chars().all(|c| c == 'é'));
}

#[test]
fn applies_skips_rules() {
    let rules = vec![
        rule("a", Part::Any, "x", None),
        rule("b", Part::Any, "x", None),
    ];
    let c = compile(&rules).unwrap();
    let m = c.run(&ex(b"x", b"", b"", b""), |i| i == 1);
    assert_eq!(m.rules, ["b"]);
}

#[test]
fn disabled_rules_do_not_run() {
    let mut r = rule("a", Part::Any, "x", Some("red"));
    r.enabled = false;
    let c = compile(&[r]).unwrap();
    assert!(c.is_empty());
}

#[test]
fn bad_rules_are_refused_with_their_id() {
    let cases: Vec<(Rule, &str)> = vec![
        (rule("", Part::Any, "x", None), "an id"),
        (rule("Upper", Part::Any, "x", None), "an id"),
        (rule("a", Part::Any, "(", None), "bad regex"),
        (rule("a", Part::Any, "", None), "empty"),
        (rule("a", Part::Any, "x*", None), "empty string"),
        (rule("a", Part::Any, "x", Some("violet")), "unknown colour"),
        (
            rule("a", Part::Any, &"a".repeat(MAX_REGEX + 1), None),
            "longer",
        ),
        (rule("a", Part::Any, r"\w{1000}{1000}", None), "bad regex"),
        (
            Rule {
                capture: 2,
                ..rule("a", Part::Any, "(x)", None)
            },
            "capture group 2",
        ),
    ];
    for (r, want) in cases {
        let e = compile(std::slice::from_ref(&r)).unwrap_err();
        assert!(e.message.contains(want), "{r:?}: {}", e.message);
        assert!(e.message.contains(&format!("{:?}", r.id)), "{}", e.message);
    }
    let twice = vec![
        rule("a", Part::Any, "x", None),
        rule("a", Part::Any, "y", None),
    ];
    assert!(compile(&twice).unwrap_err().message.contains("twice"));
}

#[test]
fn check_normalises() {
    let mut rules = vec![Rule {
        name: "  Spaced ".into(),
        when: Some("   ".into()),
        ..rule(" a ", Part::Any, "x", Some(" Grey "))
    }];
    check(&mut rules).unwrap();
    assert_eq!(rules[0].id, "a");
    assert_eq!(rules[0].name, "Spaced");
    assert_eq!(rules[0].color.as_deref(), Some("gray"));
    assert_eq!(rules[0].when, None);
    let mut none = vec![rule("b", Part::Any, "x", Some("none"))];
    check(&mut none).unwrap();
    assert_eq!(none[0].color, None);
}

#[test]
fn rules_read_and_write_as_json() {
    let r: Rule = serde_json::from_str(
        r#"{"id":"k","regex":"key=(\\w+)","capture":1,"part":"request.head","color":"red"}"#,
    )
    .unwrap();
    assert_eq!(r.part, Part::RequestHead);
    assert!(r.enabled);
    let back = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<Rule>(&back).unwrap(), r);
    assert!(serde_json::from_str::<Rule>(r#"{"id":"k","regex":"x","colour":"red"}"#).is_err());
    for p in Part::ALL {
        assert_eq!(Part::parse(p.as_str()).unwrap(), p);
        let j = serde_json::to_string(&p).unwrap();
        assert_eq!(j, format!("\"{}\"", p.as_str()));
    }
    assert!(Part::parse("cookies").is_err());
}
