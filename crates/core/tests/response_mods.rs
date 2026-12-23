//! Response modification over a real proxy: HTML toggles on a gzip page
//! (sent decoded, the original kept), non-HTML left alone, per-toggle
//! filters, Secure dropped from cookies, risky toggles confirmed, agents
//! refused, persistence and audit.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::response_mods::{ResponseMod, ResponseMods};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

const PAGE: &str = "<html><head><style>p{}</style><script>alert(1)</script></head>\
<body><form action=/x onsubmit=\"return check()\"><input type=hidden name=role value=user>\
<input name=q maxlength=5 required disabled></form></body></html>";

/// A plain HTTP origin. Every path but `/data` answers the HTML page gzipped
/// with two cookies, `/data` a JSON body that mentions a script, with a
/// Secure cookie.
async fn origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = bytes::BytesMut::new();
                let limits = oxytalon_http::Limits::default();
                while let Ok(Some(head)) =
                    oxytalon_http::io::read_request_head(&mut s, &mut buf, limits).await
                {
                    let path = String::from_utf8_lossy(head.target()).into_owned();
                    let (extra, body) = if path == "/data" {
                        (
                            "Content-Type: application/json\r\nSet-Cookie: t=1; Secure\r\n"
                                .to_string(),
                            br#"{"html":"<script>x</script>"}"#.to_vec(),
                        )
                    } else {
                        (
                            "Content-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\n\
                             Set-Cookie: sid=abc; Path=/; Secure; HttpOnly; SameSite=None\r\n\
                             Set-Cookie: __Host-k=1; Path=/; Secure\r\n"
                                .to_string(),
                            oxytalon_http::stored::gzip(PAGE.as_bytes()),
                        )
                    };
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&body);
                    if s.write_all(&resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn resolver() -> Resolver {
    Resolver::Static([("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()])].into())
}

async fn start(project: &Path) -> (Arc<Engine>, SocketAddr) {
    drop(Store::create(project).unwrap());
    let engine = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver(),
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "mods", scope).unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    (engine, proxy)
}

/// One request through the proxy: the response head and body as the
/// client got them.
async fn get(proxy: SocketAddr, port: u16, path: &str) -> (String, String) {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!("GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = bytes::BytesMut::new();
    let head =
        oxytalon_http::io::read_response_head(&mut c, &mut buf, oxytalon_http::Limits::default())
            .await
            .unwrap()
            .expect("a response");
    let framing = oxytalon_http::response_framing(&head, b"GET").unwrap();
    let mut body = Vec::new();
    oxytalon_http::io::forward_body(
        &mut c,
        &mut buf,
        &mut body,
        framing,
        &mut Vec::new(),
        1 << 20,
    )
    .await
    .unwrap();
    (
        String::from_utf8_lossy(head.raw()).into_owned(),
        String::from_utf8_lossy(&body).into_owned(),
    )
}

async fn flow(e: &Engine, q: &str) -> oxytalon_core::FlowDetail {
    for _ in 0..500 {
        if let Some(f) = e.query_flows(q, 1, None, false).unwrap().flows.first() {
            return e.get_flow(f.id, 0, 0).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow for {q}");
}

/// Let go of the engine and wait until it is gone. Its background workers
/// hold it for a moment while they look for work, and the project stays
/// locked until the last one lets go.
async fn closed(e: Arc<Engine>) {
    let weak = Arc::downgrade(&e);
    drop(e);
    for _ in 0..1000 {
        if weak.strong_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the engine is still in use");
}

fn mods(on: &[(&str, Option<&str>)]) -> ResponseMods {
    ResponseMods {
        mods: on
            .iter()
            .map(|(id, filter)| ResponseMod {
                id: id.to_string(),
                enabled: true,
                filter: filter.map(str::to_string),
            })
            .collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responses_are_modified_as_the_toggles_say() {
    let dir = tempfile::tempdir().unwrap();
    let port = origin().await.port();
    let (e, proxy) = start(dir.path()).await;

    // Everything off: the page passes as sent (still gzipped).
    assert!(e.response_mods().unwrap().is_default);
    let (head, _) = get(proxy, port, "/first").await;
    assert!(head.contains("Content-Encoding: gzip"), "{head}");

    // Risky toggles need a confirmation; agents may not change anything.
    let risky = mods(&[("remove-js", None)]);
    let err = e
        .set_response_mods(&me(), risky.clone(), false)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("remove-js"), "{}", err.message);
    assert_eq!(
        e.set_response_mods(&Origin::Agent("bot".into()), mods(&[]), true)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert!(e.response_mods().unwrap().is_default);

    // The form toggles, CSS and JavaScript on /page only; Secure dropped
    // everywhere.
    e.set_response_mods(
        &me(),
        mods(&[
            ("unhide-hidden", None),
            ("enable-disabled", None),
            ("remove-maxlength", None),
            ("remove-validation", None),
            ("remove-css", Some("path=/page")),
            ("remove-js", Some("path=/page")),
            ("remove-secure", None),
        ]),
        true,
    )
    .unwrap();
    // Already on: changing a filter needs no new confirmation.
    let mut v = e.response_mods().unwrap().mods;
    v.iter_mut().find(|m| m.id == "remove-js").unwrap().filter = Some("path=/page".into());
    e.set_response_mods(&me(), ResponseMods { mods: v }, false)
        .unwrap();

    let (head, body) = get(proxy, port, "/page").await;
    assert!(!head.contains("Content-Encoding"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", body.len())),
        "{head}"
    );
    assert!(
        !body.contains("<script") && !body.contains("<style"),
        "{body}"
    );
    assert!(
        !body.contains("onsubmit") && body.contains("novalidate"),
        "{body}"
    );
    assert!(
        body.contains("type=\"text\" data-oxytalon=\"unhidden\""),
        "{body}"
    );
    assert!(
        !body.contains("maxlength") && !body.contains("required") && !body.contains("disabled"),
        "{body}"
    );
    assert!(
        head.contains("Set-Cookie: sid=abc; Path=/; HttpOnly\r\n"),
        "{head}"
    );
    assert!(
        head.contains("Set-Cookie: __Host-k=1; Path=/; Secure\r\n"),
        "{head}"
    );

    // History keeps what the server sent, and says what changed.
    let f = flow(&e, "path=/page").await;
    let orig = f.original_response.expect("original kept");
    assert!(String::from_utf8_lossy(&orig.head.data).contains("Content-Encoding: gzip"));
    let hook = f
        .flow
        .hooks
        .iter()
        .find(|h| h.stage == "response_mod")
        .expect("hook note");
    assert_eq!(
        (hook.action.as_str(), hook.direction.as_str()),
        ("modified", "response")
    );
    let detail = hook.detail.clone().unwrap();
    assert!(
        detail.contains("remove-js") && detail.contains("remove-secure"),
        "{detail}"
    );

    // /other: the form toggles apply, CSS and JavaScript stay (filters).
    let (_, body) = get(proxy, port, "/other").await;
    assert!(
        body.contains("<script>alert(1)</script>") && body.contains("<style>"),
        "{body}"
    );
    assert!(body.contains("novalidate"), "{body}");

    // JSON is not HTML: the body is untouched, only the cookie changes.
    let (head, body) = get(proxy, port, "/data").await;
    assert_eq!(body, r#"{"html":"<script>x</script>"}"#);
    assert!(head.contains("Set-Cookie: t=1\r\n"), "{head}");

    // Audited (with the risky confirmation), persisted.
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("proxy.response_mods.set"), "{audit}");
    assert!(
        audit.contains("\"risky_confirmed\":[\"remove-js\",\"remove-secure\"]"),
        "{audit}"
    );
    let before = e.response_mods().unwrap().mods;
    e.shutting_down(&Origin::System);
    closed(e).await;
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver(),
        "test",
    )
    .unwrap();
    assert_eq!(e.response_mods().unwrap().mods, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_settings_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (e, _) = start(dir.path()).await;
    for bad in [
        mods(&[("remove-everything", None)]),
        mods(&[("remove-css", None), ("remove-css", None)]),
        mods(&[("remove-css", Some("(path=/a"))]),
    ] {
        assert_eq!(
            e.set_response_mods(&me(), bad, true).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
    assert!(e.response_mods().unwrap().is_default);
}
