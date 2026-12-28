//! The Logger's request table: fields, headers and captured values in
//! columns; saved views, on their own and inside a filter; paging and
//! following; CSV and JSON lines; and who may change the views.

use std::sync::Arc;

use oxytalon_core::log_table::{ExportFormat, ExportReq, LogView, TableReq, ViewChange};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::{Value, json};

fn me() -> Origin {
    Origin::User("tester".into())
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

fn message(head: String, body: &[u8]) -> CapturedMessage {
    CapturedMessage {
        head: head.into_bytes(),
        body: body.to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    }
}

/// A page with a CSRF field, its body gzip-coded.
fn flow(path: &str, status: u16, csrf: &str) -> NewFlow {
    let body = oxytalon_http::stored::gzip(
        format!("<title>Shop</title><input name=\"csrf\" value=\"{csrf}\">").as_bytes(),
    );
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "shop.acme.test".into(),
        port: 8443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: message(
            format!("GET {path} HTTP/1.1\r\nHost: shop.acme.test:8443\r\nCookie: sid=1\r\n\r\n"),
            b"",
        ),
        response: Some(message(
            format!(
                "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\
                 X-Build: =1+1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ),
            &body,
        )),
        status: Some(status),
        started_ms: 1_798_000_000_000,
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn table(e: &Engine, v: Value) -> Value {
    e.logger_table(serde_json::from_value::<TableReq>(v).unwrap())
        .unwrap()
}

fn save(e: &Engine, v: Value) -> Result<Value, oxytalon_model::Error> {
    let v: LogView = serde_json::from_value(v).unwrap();
    e.set_logger_view(&me(), ViewChange::Save(v))
}

fn ids(t: &Value) -> Vec<i64> {
    t["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect()
}

#[test]
fn fields_headers_and_captured_values_fill_the_columns() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&dir.path().join("p"));
    let a = e
        .record_flow(flow("/cart.php?id=1&x=2", 200, "tok-a"))
        .unwrap();
    let b = e.record_flow(flow("/api/v1", 500, "tok-b")).unwrap();
    let t = table(
        &e,
        json!({
            "query": "path~cart",
            "columns": [
                "id", "time", "component", "url", "status", "ext", "params", "req:Cookie",
                "resp:X-Missing",
                {"title": "CSRF", "part": "response", "regex": "name=\"csrf\" value=\"([^\"]+)\""},
                {"title": "Whole", "part": "response.body", "regex": "name=\"(cs)rf\"", "group": 0},
            ],
        }),
    );
    assert_eq!(
        t["rows"][0]["cells"],
        json!([
            a.0,
            "2026-12-23T04:26:40Z",
            "proxy",
            "https://shop.acme.test:8443/cart.php?id=1&x=2",
            200,
            "php",
            2,
            "sid=1",
            null,
            "tok-a",
            "name=\"csrf\""
        ]),
        "{t}"
    );
    assert_eq!(t["columns"][9]["title"], "CSRF");

    // Newest first in pages; and what came after the newest seen.
    let t = table(&e, json!({"limit": 1}));
    assert_eq!((ids(&t), &t["next"]), (vec![b.0], &json!(b.0)));
    let t = table(&e, json!({"limit": 5, "after": b.0}));
    assert_eq!((ids(&t), &t["next"]), (vec![a.0], &Value::Null));
    let c = e.record_flow(flow("/new", 200, "tok-c")).unwrap();
    let t = table(&e, json!({"after": b.0, "oldest_first": true}));
    assert_eq!(ids(&t), [c.0]);
}

#[test]
fn views_are_saved_used_in_filters_and_changed_by_people_only() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&dir.path().join("p"));
    let shop = e.record_flow(flow("/cart", 200, "x")).unwrap();
    let api = e.record_flow(flow("/api/v1", 200, "x")).unwrap();
    let broken = e.record_flow(flow("/api/v2", 500, "x")).unwrap();

    save(
        &e,
        json!({"name": "api", "query": "path~/api OR path~/rest", "columns": ["path"]}),
    )
    .unwrap();
    let v = save(&e, json!({"name": "api-errors", "query": "#api #errors"})).unwrap();
    assert_eq!(v["is_default"], false);
    // The filter typed narrows the view as a whole, not its last term.
    let t = table(
        &e,
        json!({"view": "api", "query": "status=500 OR status=501"}),
    );
    assert_eq!(ids(&t), [broken.0]);
    assert_eq!(t["rows"][0]["cells"], json!(["/api/v2"]));
    assert_eq!(ids(&table(&e, json!({"query": "NOT #api"}))), [shop.0]);
    assert_eq!(
        ids(&table(&e, json!({"query": "#api NOT #errors"}))),
        [api.0]
    );
    assert_eq!(ids(&table(&e, json!({"view": "api-errors"}))), [broken.0]);

    // Nothing that would leave a view unusable is saved.
    let refused = |r: Result<Value, oxytalon_model::Error>, why: &str| {
        let err = r.unwrap_err();
        assert!(err.message.contains(why), "{}", err.message);
    };
    refused(
        save(&e, json!({"name": "api", "query": "#api-errors"})),
        "refers to itself",
    );
    refused(
        save(&e, json!({"name": "x", "query": "status=="})),
        "view \"x\"",
    );
    refused(
        save(&e, json!({"name": "x", "columns": ["nope"]})),
        "\"nope\"",
    );
    refused(save(&e, json!({"name": "Bad Name"})), "a name is");
    refused(
        e.set_logger_view(&me(), ViewChange::Delete("api".into())),
        "no saved view named \"api\"",
    );
    // One query cannot close the parentheses of the other.
    let r = serde_json::from_value(json!({"view": "api", "query": "id=1) OR (id>0"})).unwrap();
    assert_eq!(
        e.logger_table(r).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let agent = Origin::Agent("bot".into());
    for change in [
        ViewChange::Save(LogView {
            name: "mine".into(),
            ..LogView::default()
        }),
        ViewChange::Delete("api".into()),
        ViewChange::Reset,
    ] {
        let err = e.set_logger_view(&agent, change).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }
    e.set_logger_view(&me(), ViewChange::Delete("api-errors".into()))
        .unwrap();
    let v = e.set_logger_view(&me(), ViewChange::Reset).unwrap();
    assert_eq!(v["is_default"], true);
    let audited = e.audit(50).unwrap();
    let changes = audited.iter().filter(|a| a.action == "logger.views.set");
    assert_eq!(changes.count(), 4, "each change once, no refusal");
}

#[test]
fn the_table_exports_as_csv_and_json_lines() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&dir.path().join("p"));
    for i in 0..5 {
        e.record_flow(flow(&format!("/p{i}"), 200, "a,b")).unwrap();
    }
    let export = |format, max| {
        e.logger_export(ExportReq {
            columns: serde_json::from_value(json!([
                "path", "status", "resp:X-Build",
                {"title": "CSRF", "part": "response.body", "regex": "value=\"(.+?)\""},
            ]))
            .unwrap(),
            format,
            max,
            oldest_first: true,
            include_credentials: true,
            ..ExportReq::default()
        })
        .unwrap()
    };
    let v = export(ExportFormat::Csv, 2);
    // A header a spreadsheet would run as a formula is text.
    assert_eq!(
        v["content"],
        "Path,Status,resp:X-Build,CSRF\r\n/p0,200,\"'=1+1\",\"a,b\"\r\n/p1,200,\"'=1+1\",\"a,b\"\r\n"
    );
    assert_eq!((&v["rows"], &v["complete"]), (&json!(2), &json!(false)));
    let v = export(ExportFormat::Jsonl, 0);
    assert_eq!((&v["rows"], &v["complete"]), (&json!(5), &json!(true)));
    let last: Value =
        serde_json::from_str(v["content"].as_str().unwrap().lines().last().unwrap()).unwrap();
    assert_eq!(
        last,
        json!({"Path": "/p4", "Status": 200, "resp:X-Build": "=1+1", "CSRF": "a,b"})
    );
}

#[test]
fn a_saved_filter_stands_for_itself_wherever_flows_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let bad = e.record_flow(flow("/a", 500, "x")).unwrap().0;
    e.record_flow(flow("/b", 200, "y")).unwrap();
    let ids = |q: &str| -> Vec<i64> {
        let page = e.query_flows(q, 0, None, false).unwrap();
        page.flows.iter().map(|f| f.id).collect()
    };
    assert_eq!(ids("#errors"), [bad]);
    assert_eq!(ids("(#errors) AND path:/a"), [bad]);
    // In quotes it is text; a name nobody saved is an error that says so.
    assert!(ids("\"#errors\"").is_empty());
    let err = e.query_flows("#nope", 0, None, false).unwrap_err();
    assert!(err.message.contains("no saved view"), "{}", err.message);
    let live = e.flow_query("#errors").unwrap();
    assert!(e.flow_matches(&live, bad).unwrap());
    // What is kept takes no names: a view changed later would change it.
    let kept = oxytalon_core::parse_query("#errors").unwrap();
    assert!(!e.flow_matches(&kept, bad).unwrap());
}
