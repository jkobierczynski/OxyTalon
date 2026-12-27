//! Grep with context on stored flows: matches come back with the bytes
//! around them, in decoded bodies (gzip undone) unless raw, from flows named
//! by id or selected by a query, and paged with skip.

use std::sync::Arc;

use oxytalon_core::flow_search::{SearchPart, SearchSpec};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn flow(target: &str, head_extra: &str, body: Vec<u8>) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "app.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: app.acme.test\r\nCookie: sid=abc\r\n\r\n")
                .into_bytes(),
            body: Vec::new(),
            body_truncated: false, trailers: Vec::new(),
},
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{head_extra}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body,
            body_truncated: false, trailers: Vec::new(),
}),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn page(blob: &str) -> Vec<u8> {
    let mut b = "<p>filler</p>\n".repeat(1500).into_bytes();
    b.extend_from_slice(format!("<pre id=\"out\">{blob}</pre>\n</html>").as_bytes());
    b
}

#[test]
fn a_blob_deep_in_a_gzip_body_comes_back_whole_with_context() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let blob = "dWlkPTMzKHd3dy1kYXRhKQ==".repeat(40);
    let body = page(&blob);
    let plain_len = body.len();
    let gz = oxytalon_http::stored::gzip(&body);
    let id = e
        .record_flow(flow("/lfi", "Content-Encoding: gzip\r\n", gz))
        .unwrap()
        .0;

    let spec = SearchSpec {
        ids: vec![id],
        pattern: r#"<pre id="out">([A-Za-z0-9+/=]+)</pre>"#.into(),
        regex: true,
        group: 1,
        parts: vec![SearchPart::ResponseBody],
        context_bytes: 10,
        ..Default::default()
    };
    let r = e.search_flows(&spec).unwrap();
    assert_eq!(r.total_hits, 1);
    let m = &r.matches[0];
    assert_eq!(m.group.as_deref(), Some(blob.as_bytes()));
    assert_eq!(m.part, "response.body");
    assert_eq!(m.line, 1501);
    assert_eq!(m.before, b"iller</p>\n");
    assert!(m.offset as usize > 20_000 && (m.offset as usize) < plain_len);
    // The offset is in the decoded body, so a decoded read starts there.
    let d = e
        .get_flow_view(id, 14, m.offset, true)
        .unwrap()
        .response
        .unwrap();
    assert_eq!(d.decoded_body.unwrap().data, b"<pre id=\"out\">");

    // Raw, offsets are in the captured bytes (the fixture's gzip stores its
    // data uncompressed, so the text is there, behind the gzip framing).
    let decoded_at = m.offset;
    let raw = e.search_flows(&SearchSpec { raw: true, ..spec }).unwrap();
    assert_eq!(raw.total_hits, 1);
    assert!(raw.matches[0].offset > decoded_at);
}

#[test]
fn a_filter_selects_flows_and_matches_page_across_them() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let a = e
        .record_flow(flow("/a", "", page("TOKEN-1 TOKEN-2")))
        .unwrap()
        .0;
    let b = e.record_flow(flow("/b", "", page("TOKEN-3"))).unwrap().0;
    let _c = e.record_flow(flow("/c", "", page("nothing"))).unwrap().0;

    let spec = SearchSpec {
        filter: "resp.body~\"token-\"".into(),
        pattern: "token-".into(),
        max_matches: 2,
        ..Default::default()
    };
    let r = e.search_flows(&spec).unwrap();
    assert_eq!(r.total_hits, 3);
    assert_eq!(r.flows.len(), 2);
    assert_eq!(r.next_skip, Some(2));
    // Newest first, like flows_query.
    assert_eq!(r.matches[0].flow_id, b);
    assert_eq!(r.matches[1].flow_id, a);
    let rest = e
        .search_flows(&SearchSpec {
            skip: 2,
            ..spec.clone()
        })
        .unwrap();
    assert_eq!(rest.matches.len(), 1);
    assert_eq!(rest.matches[0].matched, b"TOKEN-");
    assert_eq!(rest.matches[0].after[0], b'2');
    assert_eq!(rest.next_skip, None);

    // A limit on flows says it cut the selection.
    let one = e
        .search_flows(&SearchSpec {
            max_flows: 1,
            ..spec.clone()
        })
        .unwrap();
    assert_eq!(one.flows.len(), 1);
    assert!(one.flows_limited);

    // Heads are searched too, and the part is named.
    let h = e
        .search_flows(&SearchSpec {
            ids: vec![a],
            pattern: "sid=abc".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(h.matches.len(), 1);
    assert_eq!(h.matches[0].part, "request.head");
    assert_eq!((h.matches[0].line, h.matches[0].column), (3, 9));
}

#[test]
fn bad_requests_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = e.record_flow(flow("/a", "", page("x"))).unwrap().0;
    let err = |s: SearchSpec| e.search_flows(&s).unwrap_err();
    assert_eq!(
        err(SearchSpec {
            pattern: "x".into(),
            ..Default::default()
        })
        .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        err(SearchSpec {
            ids: vec![id + 100],
            pattern: "x".into(),
            ..Default::default()
        })
        .code,
        ErrorCode::NotFound
    );
    assert!(
        err(SearchSpec {
            ids: vec![id],
            pattern: "a(?=b)".into(),
            regex: true,
            ..Default::default()
        })
        .message
        .contains("look-around")
    );
}

#[test]
fn a_requests_values_are_found_in_its_decoded_response() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let body = b"<p>You searched for <i>shoes&lt;</i> as abc</p>";
    let gz = oxytalon_http::stored::gzip(body);
    let id = e
        .record_flow(flow("/find?q=shoes%3C", "Content-Encoding: gzip\r\n", gz))
        .unwrap()
        .0;
    let r = e
        .flow_reflections(&oxytalon_core::reflections::ReflectionsReq { flow: id })
        .unwrap();
    assert!(r.notes.is_empty(), "{r:?}");
    let q = r
        .reflections
        .iter()
        .find(|r| r.from == ["query:q"])
        .unwrap();
    let p = &q.places[0];
    assert_eq!(&body[p.offset..p.offset + p.length], b"shoes&lt;");
    assert_eq!((p.unescaped.as_str(), &p.escaped[..]), ("", &["html"][..]));
    let c = r.reflections.iter().find(|r| r.value == "abc").unwrap();
    assert_eq!(c.from, ["cookie:sid"]);
    let missing = e
        .flow_reflections(&oxytalon_core::reflections::ReflectionsReq { flow: 99 })
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
}
