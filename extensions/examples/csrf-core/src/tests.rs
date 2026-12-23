use super::*;

const URLENCODED_POST: &str = "POST /account/email HTTP/1.1\r\n\
Host: bank.test\r\n\
Content-Type: application/x-www-form-urlencoded\r\n\
Cookie: session=abc123\r\n\
Content-Length: 29\r\n\r\n\
email=attacker%40evil.test&x=1";

#[test]
fn parses_a_urlencoded_post() {
    let req = parse_request(URLENCODED_POST).unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "/account/email");
    assert_eq!(req.host, "bank.test");
    assert_eq!(
        req.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(req.body, "email=attacker%40evil.test&x=1");
}

#[test]
fn urlencoded_post_becomes_an_auto_posting_form() {
    let req = parse_request(URLENCODED_POST).unwrap();
    let poc = build_poc(&req, "https://bank.test/account/email", &Options::default()).unwrap();
    assert_eq!(poc.technique, "form");
    assert!(
        poc.html
            .contains(r#"<form action="https://bank.test/account/email" method="POST">"#)
    );
    // The percent-encoded value is decoded into the input value, then
    // HTML-escaped (@ stays, the browser re-encodes on submit).
    assert!(
        poc.html
            .contains(r#"<input type="hidden" name="email" value="attacker@evil.test">"#),
        "{}",
        poc.html
    );
    assert!(
        poc.html
            .contains(r#"<input type="hidden" name="x" value="1">"#)
    );
    assert!(poc.html.contains("document.forms[0].submit();"));
    // The Cookie header prompts a SameSite reminder.
    assert!(
        poc.warnings.iter().any(|w| w.contains("SameSite")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn get_request_puts_the_query_into_hidden_inputs() {
    let req =
        parse_request("GET /transfer?to=mallory&amount=1000 HTTP/1.1\r\nHost: bank.test\r\n\r\n")
            .unwrap();
    let poc = build_poc(
        &req,
        "https://bank.test/transfer?to=mallory&amount=1000",
        &Options::default(),
    )
    .unwrap();
    assert_eq!(poc.technique, "form");
    // The action drops the query; the params become inputs.
    assert!(
        poc.html
            .contains(r#"<form action="https://bank.test/transfer" method="GET">"#),
        "{}",
        poc.html
    );
    assert!(poc.html.contains(r#"name="to" value="mallory""#));
    assert!(poc.html.contains(r#"name="amount" value="1000""#));
}

#[test]
fn html_in_a_value_is_escaped() {
    let req = parse_request(
        "POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=%3Cscript%3E",
    )
    .unwrap();
    let poc = build_poc(&req, "https://h.test/x", &Options::default()).unwrap();
    assert!(
        poc.html.contains(r#"value="&lt;script&gt;""#),
        "{}",
        poc.html
    );
    assert!(
        !poc.html.contains("<script>&"),
        "raw markup must not leak into the page"
    );
}

#[test]
fn a_json_body_uses_a_fetch_poc() {
    let req = parse_request(
        "POST /api/user HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\n\r\n{\"role\":\"admin\"}",
    )
    .unwrap();
    let poc = build_poc(&req, "https://api.test/api/user", &Options::default()).unwrap();
    assert_eq!(poc.technique, "fetch");
    assert!(poc.html.contains("fetch("));
    assert!(poc.html.contains(r#"credentials: "include""#));
    assert!(
        poc.html.contains(r#"body: "{\"role\":\"admin\"}""#),
        "{}",
        poc.html
    );
    assert!(
        poc.html.contains(r#""Content-Type": "application/json""#),
        "{}",
        poc.html
    );
    // The CORS caveat is stated.
    assert!(
        poc.warnings.iter().any(|w| w.contains("CORS")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn script_closing_tag_cannot_break_out_of_the_fetch_body() {
    let req = parse_request(
        "POST /api HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\n\r\n{\"x\":\"</script>\"}",
    )
    .unwrap();
    let poc = build_poc(&req, "https://api.test/api", &Options::default()).unwrap();
    assert!(
        !poc.html.contains("</script>\"}"),
        "the literal must be escaped: {}",
        poc.html
    );
    assert!(
        poc.html.contains("\\u003c/script\\u003e") || poc.html.contains("\\u003c\\/script\\u003e"),
        "{}",
        poc.html
    );
}

#[test]
fn a_put_request_cannot_use_a_form() {
    let req = parse_request("PUT /api/item/1 HTTP/1.1\r\nHost: api.test\r\n\r\n").unwrap();
    let poc = build_poc(&req, "https://api.test/api/item/1", &Options::default()).unwrap();
    assert_eq!(poc.technique, "fetch");
    assert!(
        poc.warnings.iter().any(|w| w.contains("PUT")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn an_anti_csrf_token_is_flagged() {
    let req = parse_request(
        "POST /x HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncsrf_token=deadbeef&v=1",
    )
    .unwrap();
    let poc = build_poc(&req, "https://h.test/x", &Options::default()).unwrap();
    assert!(
        poc.warnings
            .iter()
            .any(|w| w.to_lowercase().contains("anti-csrf token")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn multipart_fields_become_inputs_and_a_file_is_noted() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHello\r\n\
--B\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--B--\r\n";
    let raw = format!(
        "POST /upload HTTP/1.1\r\nHost: h.test\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n{body}"
    );
    let req = parse_request(&raw).unwrap();
    let poc = build_poc(&req, "https://h.test/upload", &Options::default()).unwrap();
    assert_eq!(poc.technique, "form");
    assert!(poc.html.contains(r#"enctype="multipart/form-data""#));
    assert!(
        poc.html.contains(r#"name="title" value="Hello""#),
        "{}",
        poc.html
    );
    assert!(poc.html.contains(r#"name="avatar""#));
    assert!(
        poc.warnings.iter().any(|w| w.contains("file")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn no_auto_submit_leaves_a_button_and_no_script_submit() {
    let req = parse_request(URLENCODED_POST).unwrap();
    let poc = build_poc(
        &req,
        "https://bank.test/account/email",
        &Options {
            style: Style::Auto,
            auto_submit: false,
        },
    )
    .unwrap();
    assert!(!poc.html.contains("document.forms[0].submit();"));
    assert!(poc.html.contains(r#"type="submit""#));
}

#[test]
fn forcing_a_form_on_an_impossible_request_falls_back_to_fetch_with_a_note() {
    let req = parse_request("DELETE /api/item/1 HTTP/1.1\r\nHost: api.test\r\n\r\n").unwrap();
    let poc = build_poc(
        &req,
        "https://api.test/api/item/1",
        &Options {
            style: Style::Form,
            auto_submit: true,
        },
    )
    .unwrap();
    assert_eq!(poc.technique, "fetch");
    assert!(
        poc.warnings.iter().any(|w| w.contains("cannot reproduce")),
        "{:?}",
        poc.warnings
    );
}

#[test]
fn an_http2_head_is_read() {
    let raw = ":method: POST\r\n:scheme: https\r\n:authority: h.test\r\n:path: /x\r\ncontent-type: application/x-www-form-urlencoded\r\n\r\na=1";
    let req = parse_request(raw).unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "/x");
    assert_eq!(req.host, "h.test");
    let poc = build_poc(&req, "https://h.test/x", &Options::default()).unwrap();
    assert!(poc.html.contains(r#"name="a" value="1""#), "{}", poc.html);
}

#[test]
fn an_empty_url_is_an_error() {
    let req = parse_request(URLENCODED_POST).unwrap();
    assert!(build_poc(&req, "", &Options::default()).is_err());
}

#[test]
fn forbidden_fetch_headers_are_dropped_and_custom_ones_warned() {
    let req = parse_request(
        "POST /api HTTP/1.1\r\nHost: api.test\r\nCookie: s=1\r\nX-Api-Key: secret\r\nContent-Type: application/json\r\n\r\n{}",
    )
    .unwrap();
    let poc = build_poc(&req, "https://api.test/api", &Options::default()).unwrap();
    // The browser forbids Cookie/Host in fetch headers, so they are not listed.
    assert!(!poc.html.contains("\"Cookie\""), "{}", poc.html);
    assert!(!poc.html.contains("\"Host\""));
    // A custom header is kept but warned about.
    assert!(
        poc.html.contains(r#""X-Api-Key": "secret""#),
        "{}",
        poc.html
    );
    assert!(
        poc.warnings.iter().any(|w| w.contains("custom headers")),
        "{:?}",
        poc.warnings
    );
}
