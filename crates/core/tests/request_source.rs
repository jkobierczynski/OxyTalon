//! What a linked browser says sent its requests, over a real proxy: it
//! reaches the flow that carried the label whichever comes first, is told
//! by the handshake key for a WebSocket, never replaces what is stored, and
//! comes from people only.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::request_source::{MAX_REPORTS, SourceKey, SourceReport};
use oxytalon_core::{Engine, FlowDetail, PAGE_LABEL, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, RequestSource, Scope, SourceFrame, SourceKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

/// Answers `ok`, or accepts a WebSocket and hangs up.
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
