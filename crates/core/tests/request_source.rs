//! What a linked browser says sent its requests, over a real proxy: it
//! reaches the flow that carried the label whichever comes first, is told
//! by the handshake key for a WebSocket, never replaces what is stored, and
//! comes from people only.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::request_source::{MAX_REPORTS, SourceKey, SourceReport};
use oxytalon_core::source_code::RequestCodeReq;
use oxytalon_core::{Engine, EventKind, FlowDetail, PAGE_LABEL, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{DomLead, ErrorCode, Origin, RequestSource, Scope, SourceFrame, SourceKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

/// A minified script; the request is sent at `fetch`.
const MIN_JS: &str = "function sign(a){return a+1}function placeOrder(a){var b=sign(a);if(b){fetch(\"/api/order\",{method:\"POST\",body:b})}else{alert(\"no order was placed\")}return b}function other(a){for(var i=0;i<a;i++){sign(i);sign(a)}return a}var ready=1;placeOrder(ready);";

fn answer(kind: &str, body: &str) -> Vec<u8> {
    let n = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{body}")
        .into_bytes()
}

/// Answers a script, a page or `ok`, or accepts a WebSocket and hangs up.
async fn origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let head = head(&mut s).await;
                assert!(!head.to_ascii_lowercase().contains(PAGE_LABEL), "{head}");
                let answer: &[u8] = if head.contains("Upgrade: websocket") {
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                } else if head.contains("/min.js?v=1") {
                    &answer("text/javascript", MIN_JS)
                } else if head.contains("/min.js") {
                    &answer("text/javascript", "// another version")
                } else if head.contains("/shop") {
                    let page = format!("<html>\n<p>é</p><script>{MIN_JS}</script>\n<img src=x>\n");
                    &answer("text/html; charset=utf-8", &page)
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = s.write_all(answer).await;
            });
        }
    });
    addr
}

async fn head(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    while !got.ends_with(b"\r\n\r\n") {
        match s.read_u8().await {
            Ok(b) => got.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8(got).unwrap()
}

struct Lab {
    _dir: tempfile::TempDir,
    engine: Arc<Engine>,
    proxy: SocketAddr,
    origin: SocketAddr,
}

impl Lab {
    async fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let engine = Engine::open(
            &p,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Default::default(),
            "test",
        )
        .unwrap();
        let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
        engine.new_engagement(&me(), "source", scope).unwrap();
        let proxy = engine
            .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
            .await
            .unwrap();
        Lab {
            _dir: dir,
            engine,
            proxy,
            origin: origin().await,
        }
    }

    async fn send(&self, path: &str, headers: &str) {
        let mut s = TcpStream::connect(self.proxy).await.unwrap();
        let o = self.origin;
        let req = format!("GET http://{o}{path} HTTP/1.1\r\nHost: {o}\r\n{headers}\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        assert!(head(&mut s).await.starts_with("HTTP/1.1 "));
    }

    /// The one flow to `path`, once it is there and `ready`.
    async fn flow(&self, path: &str, ready: impl Fn(&FlowDetail) -> bool) -> FlowDetail {
        for _ in 0..500 {
            let q = format!("path:{path}");
            if let Some(f) = self
                .engine
                .query_flows(&q, 1, None, false)
                .unwrap()
                .flows
                .first()
            {
                let d = self.engine.get_flow(f.id, 0, 0).unwrap();
                if ready(&d) {
                    return d;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{path} never came");
    }

    fn tell(&self, actor: &Origin, key: SourceKey, function: &str) -> Result<usize, ErrorCode> {
        let source = RequestSource {
            kind: SourceKind::Script,
            page: "http://a.test/".into(),
            tab: 1,
            stack: vec![SourceFrame {
                function: function.into(),
                url: "http://a.test/app.js".into(),
                line: 3,
                column: 5,
                after: None,
            }],
            ..Default::default()
        };
        self.engine
            .report_request_sources(actor, vec![SourceReport { key, source }])
            .map_err(|e| e.code)
    }
}

fn label(s: &str) -> SourceKey {
    SourceKey::Label(s.into())
}

fn function(f: &FlowDetail) -> &str {
    &f.source.as_ref().unwrap().stack[0].function
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_reaches_the_flow_that_carried_its_label() {
    let lab = Lab::new().await;
    // The flow first.
    lab.send("/one", "X-OxyTalon-Page: t-1\r\n").await;
    lab.flow("/one", |_| true).await;
    // The flow may be stored a moment before it waits for its source.
    let _ = lab.tell(&me(), label("t-1"), "one").unwrap();
    let f = lab.flow("/one", |f| f.source.is_some()).await;
    assert_eq!(function(&f), "one");
    // The report first.
    assert_eq!(lab.tell(&me(), label("t-2"), "two"), Ok(0));
    lab.send("/two", "X-OxyTalon-Page: t-2\r\n").await;
    let f = lab.flow("/two", |f| f.source.is_some()).await;
    assert_eq!(function(&f), "two");
    let found = lab
        .engine
        .query_flows("sent_by~two", 10, None, false)
        .unwrap();
    assert_eq!(found.flows.len(), 1);
    assert_eq!(found.flows[0].tab, Some(1));

    // A WebSocket by its handshake key, accepted or not.
    let shake = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n";
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    assert_eq!(
        lab.tell(&me(), SourceKey::WebSocket(key.into()), "connect"),
        Ok(0)
    );
    lab.send("/ws", &format!("{shake}Sec-WebSocket-Key: {key}\r\n"))
        .await;
    let f = lab.flow("/ws", |f| f.source.is_some()).await;
    assert_eq!(function(&f), "connect");

    // No label, and one nobody spoke about: no source.
    lab.send("/none", "").await;
    lab.send("/unknown", "X-OxyTalon-Page: t-9\r\n").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for path in ["/none", "/unknown"] {
        assert!(lab.flow(path, |_| true).await.source.is_none(), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_persons_browser_speaks_and_nothing_is_replaced() {
    let lab = Lab::new().await;
    lab.tell(&me(), label("t-1"), "first").unwrap();
    lab.send("/one", "X-OxyTalon-Page: t-1\r\n").await;
    lab.flow("/one", |f| f.source.is_some()).await;
    assert_eq!(lab.tell(&me(), label("t-1"), "second"), Ok(0));
    assert_eq!(function(&lab.flow("/one", |_| true).await), "first");

    let agent = Origin::Agent("helper".into());
    lab.send("/two", "X-OxyTalon-Page: t-2\r\n").await;
    assert_eq!(
        lab.tell(&agent, label("t-2"), "agent"),
        Err(ErrorCode::PermissionDenied)
    );
    assert!(lab.flow("/two", |_| true).await.source.is_none());

    // One bad key and none of the call counts; a call has its limit.
    let report = |key| SourceReport {
        key,
        source: RequestSource::default(),
    };
    for reports in [
        vec![report(label("t-2")), report(label("a b"))],
        vec![report(label("t-2")); MAX_REPORTS + 1],
    ] {
        let e = lab.engine.report_request_sources(&me(), reports);
        assert_eq!(e.unwrap_err().code, ErrorCode::InvalidArgument);
    }
    assert!(lab.flow("/two", |_| true).await.source.is_none());

    lab.engine
        .set_module_enabled(&me(), "browser", false)
        .unwrap();
    assert_eq!(
        lab.tell(&me(), label("t-2"), "late"),
        Err(ErrorCode::PermissionDenied)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_windows_are_told_whichever_comes_first() {
    let lab = Lab::new().await;
    let mut events = lab.engine.subscribe();
    let mut told = async |path: &str| {
        let id = lab.flow(path, |f| f.source.is_some()).await.flow.id.0;
        loop {
            let e = tokio::time::timeout(Duration::from_secs(5), events.recv());
            if let EventKind::FlowSourcesKnown { flows } = e.await.unwrap().unwrap().kind {
                assert_eq!(flows.len(), 1);
                assert_eq!((flows[0].id, flows[0].tab), (id, 1));
                assert!(flows[0].sent_by.contains("app.js:3:5"), "{flows:?}");
                break;
            }
        }
    };
    lab.tell(&me(), label("t-1"), "one").unwrap();
    lab.send("/one", "X-OxyTalon-Page: t-1\r\n").await;
    told("/one").await;
    lab.send("/two", "X-OxyTalon-Page: t-2\r\n").await;
    lab.flow("/two", |_| true).await;
    let _ = lab.tell(&me(), label("t-2"), "two").unwrap();
    told("/two").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_code_of_a_call_is_read_from_the_recorded_traffic() {
    let lab = Lab::new().await;
    let o = lab.origin;
    lab.send("/min.js?v=1", "").await;
    lab.flow("/min.js", |_| true).await;
    // The same path, another file.
    lab.send("/min.js?v=2", "").await;
    lab.send("/shop", "").await;
    lab.flow("/shop", |_| true).await;

    let column = MIN_JS.find("fetch(").unwrap() as u32 + 1;
    let inline = "<p>é</p><script>".chars().count() as u32 + column;
    let frame = |url: String, line, column| SourceFrame {
        function: "placeOrder".into(),
        url,
        line,
        column,
        after: None,
    };
    let source = RequestSource {
        kind: SourceKind::Script,
        stack: vec![
            frame(format!("http://{o}/min.js?v=1"), 1, column),
            frame(format!("http://{o}/shop#top"), 2, inline),
            frame(format!("http://{o}/shop"), 3, 1),
            frame(format!("http://{o}/gone.js"), 1, 1),
            frame(format!("http://{o}/shop"), 90, 1),
            frame("blob:http://a.test/1".into(), 1, 1),
            frame(String::new(), 1, 1),
        ],
        ..Default::default()
    };
    let key = label("t-1");
    lab.engine
        .report_request_sources(&me(), vec![SourceReport { key, source }])
        .unwrap();
    lab.send("/api", "X-OxyTalon-Page: t-1\r\n").await;
    let flow = lab.flow("/api", |f| f.source.is_some()).await.flow.id.0;
    let before = lab
        .engine
        .query_flows("", 100, None, false)
        .unwrap()
        .flows
        .len();
    let code = |frame, as_served| {
        lab.engine.request_code_json(RequestCodeReq {
            flow,
            frame,
            as_served,
            lines: 9,
            ..Default::default()
        })
    };
    let at = |v: &serde_json::Value| {
        let text = v["text"].as_str().unwrap();
        text[v["mark"]["at"].as_u64().unwrap() as usize..].to_string()
    };

    // The right one of two files, and the call found again in its new line.
    let v = code(0, false).unwrap();
    assert_eq!(
        (&v["found"], &v["beautified"]),
        (&true.into(), &true.into())
    );
    assert!(at(&v).starts_with("fetch(\"/api/order\""), "{v}");
    let line = v["mark"]["line"].as_u64().unwrap();
    assert!(line > 3 && v["text"].as_str().unwrap().lines().count() <= 9);
    let v = code(0, true).unwrap();
    assert_eq!(
        (&v["beautified"], &v["mark"]["line"]),
        (&false.into(), &1.into())
    );
    assert!(at(&v).starts_with("fetch("));
    // An inline script: only it is laid out.
    let v = code(1, false).unwrap();
    assert!(at(&v).starts_with("fetch("), "{v}");
    assert!(!v["text"].as_str().unwrap().contains("<html>"));
    // A line of the page itself.
    let v = code(2, false).unwrap();
    assert!(at(&v).starts_with("<img"), "{v}");
    // What is not there is said, not an error.
    for (frame, why) in [
        (3, "recorded"),
        (4, "no line 90"),
        (5, "no web address"),
        (6, "no web"),
    ] {
        let v = code(frame, false).unwrap();
        assert_eq!(v["found"], false);
        assert!(v["notes"][0].as_str().unwrap().contains(why), "{v}");
    }
    assert_eq!(code(7, false).unwrap_err().code, ErrorCode::InvalidArgument);
    // Sent by the browser itself.
    let own = SourceReport {
        key: label("t-2"),
        source: RequestSource::default(),
    };
    lab.engine.report_request_sources(&me(), vec![own]).unwrap();
    lab.send("/own", "X-OxyTalon-Page: t-2\r\n").await;
    let own = RequestCodeReq {
        flow: lab.flow("/own", |f| f.source.is_some()).await.flow.id.0,
        ..Default::default()
    };
    let v = lab.engine.request_code_json(own).unwrap();
    let why = v["notes"][0].as_str().unwrap();
    assert!(why.contains("the browser sent this itself"), "{v}");

    // A flow without a source; and nothing was sent for any of this.
    let none = RequestCodeReq {
        flow: lab.flow("/shop", |_| true).await.flow.id.0,
        ..Default::default()
    };
    assert_eq!(
        lab.engine.request_code_json(none).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        lab.engine
            .query_flows("", 100, None, false)
            .unwrap()
            .flows
            .len(),
        before + 1
    );
}

fn lead(source: &str, name: &str, frame: SourceFrame) -> DomLead {
    DomLead {
        page: "http://a.test/hello?name=x".into(),
        tab: 1,
        source: source.into(),
        name: name.into(),
        sink: "innerHTML".into(),
        value: "Hello x-text".into(),
        stack: vec![frame],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leads_are_kept_shown_found_and_cleared() {
    let lab = Lab::new().await;
    let e = &lab.engine;
    lab.send("/min.js?v=1", "").await;
    lab.flow("/min.js", |_| true).await;
    let at_fetch = SourceFrame {
        function: "placeOrder".into(),
        url: format!("http://{}/min.js?v=1", lab.origin),
        line: 1,
        column: MIN_JS.find("fetch(").unwrap() as u32 + 1,
        after: None,
    };
    let query = lead("query", "name", at_fetch.clone());
    let mut events = e.subscribe();
    let told = vec![query.clone(), lead("storage", "token", at_fetch)];
    assert_eq!(e.report_dom_leads(&me(), told).unwrap(), 2);
    // Seen again: counted, not new.
    assert_eq!(e.report_dom_leads(&me(), vec![query]).unwrap(), 0);
    let mut news = Vec::new();
    while let Ok(ev) = events.try_recv() {
        if let EventKind::DomLeadsChanged { new } = ev.kind {
            news.push(new);
        }
    }
    assert_eq!(news, [2, 0]);

    let list = |r: serde_json::Value| {
        e.dom_leads_json(serde_json::from_value(r).unwrap())
            .unwrap()
    };
    let all = list(serde_json::json!({}));
    assert_eq!(all["total"], 2, "{all}");
    let v = list(serde_json::json!({"source": "query"}));
    assert_eq!(
        (&v["total"], &v["leads"][0]["count"]),
        (&1.into(), &2.into())
    );
    let id = v["leads"][0]["id"].as_i64().unwrap();
    assert_eq!(list(serde_json::json!({"id": id}))["leads"], v["leads"]);
    // Storage holds sessions: its text is not kept.
    let v = list(serde_json::json!({"source": "storage"}));
    assert_eq!(v["leads"][0]["value"], "", "{v}");

    let code = |lead| {
        e.request_code_json(RequestCodeReq {
            lead,
            ..Default::default()
        })
    };
    let v = code(id).unwrap();
    let text = v["text"].as_str().unwrap();
    let at = v["mark"]["at"].as_u64().unwrap() as usize;
    assert!(text[at..].starts_with("fetch("), "{v}");
    assert_eq!(code(999).unwrap_err().code, ErrorCode::NotFound);

    let search = serde_json::json!({"search": {"text": "x-text", "kinds": ["lead"]}});
    let found = e
        .global_search(&me(), &serde_json::from_value(search).unwrap())
        .unwrap();
    assert_eq!(found.items.len(), 1);
    let target = serde_json::to_value(&found.items[0].target).unwrap();
    assert_eq!(target, serde_json::json!({"type": "lead", "id": id}));

    assert_eq!(e.clear_dom_leads(&me()).unwrap()["cleared"], 2);
    assert_eq!(list(serde_json::json!({}))["total"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_persons_browser_reports_and_clears_leads() {
    let lab = Lab::new().await;
    let e = &lab.engine;
    let one = || lead("query", "name", SourceFrame::default());
    let agent = Origin::Agent("helper".into());
    let code = |r: Result<usize, oxytalon_model::Error>| r.unwrap_err().code;
    assert_eq!(
        code(e.report_dom_leads(&agent, vec![one()])),
        ErrorCode::PermissionDenied
    );
    let many = vec![one(); oxytalon_core::dom_leads::MAX_LEADS + 1];
    assert_eq!(
        code(e.report_dom_leads(&me(), many)),
        ErrorCode::InvalidArgument
    );
    assert_eq!(e.dom_leads_json(Default::default()).unwrap()["total"], 0);

    e.report_dom_leads(&me(), vec![one()]).unwrap();
    assert_eq!(
        e.clear_dom_leads(&agent).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(e.dom_leads_json(Default::default()).unwrap()["total"], 1);
    e.set_module_enabled(&me(), "browser", false).unwrap();
    assert_eq!(
        code(e.report_dom_leads(&me(), vec![one()])),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        e.dom_leads_json(Default::default()).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
