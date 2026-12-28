//! Extension traffic hooks (M4b) end to end: the engine's proxy over real
//! sockets with a hook extension. A hook changes and drops messages as its
//! manifest's `[hook]` table selects; scope is checked again on what it
//! returns; a hook that faults fails open, and after five faults within a
//! minute it is suspended until the extension is loaded again.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Each request's raw head as the origin received it.
type Seen = Arc<Mutex<Vec<String>>>;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// An origin that answers `200 ok`, or `418` for `/teapot`, one request
/// per connection.
async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Seen::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let status = if head.starts_with("GET /teapot ") {
                    "418 I'm a teapot"
                } else {
                    "200 OK"
                };
                seen.lock().unwrap().push(head);
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

struct Harness {
    engine: Arc<Engine>,
    proxy: SocketAddr,
    _dir: tempfile::TempDir,
}

/// An engine whose engagement allows `localhost` on 127.0.0.1;
/// `internal-admin` resolves there too but is out of scope by name.
async fn start() -> Harness {
    // Long enough for a machine that runs many tests at once.
    start_with_wait(Duration::from_secs(8)).await
}

async fn start_with_wait(wait: Duration) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let project: &Path = dir.path();
    drop(Store::create(project).unwrap());
    let ip = "127.0.0.1".parse().unwrap();
    let resolver = Resolver::Static(
        [
            ("localhost".to_string(), vec![ip]),
            ("internal-admin".to_string(), vec![ip]),
        ]
        .into(),
    );
    let engine = Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    engine.use_hook_wait(wait);
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"host":"localhost","cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me(), "hooks", scope).unwrap();
    engine
        .set_module_loadable(
            &me(),
            Loadable {
                denied: Default::default(),
                allow_unsigned: true,
            },
        )
        .unwrap();
    let proxy = engine
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    Harness {
        engine,
        proxy,
        _dir: dir,
    }
}

fn install(h: &Harness, id: &str, table: &str, wat: String) {
    h.engine
        .install_extension(
            &me(),
            &samples::hook_manifest(id, table),
            wat.into_bytes(),
            true,
        )
        .unwrap();
    h.engine.set_extension_enabled(&me(), id, true).unwrap();
}

/// GET `path` through the proxy; the status line and the body.
async fn get(h: &Harness, port: u16, path: &str) -> (String, String) {
    let mut c = TcpStream::connect(h.proxy).await.unwrap();
    c.write_all(
        format!(
            "GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out))
        .await
        .expect("a response")
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (
        head.lines().next().unwrap_or_default().to_string(),
        body.to_string(),
    )
}

/// The hook notes of the flow at `path`, once it is recorded.
async fn hooks_at(h: &Harness, path: &str) -> Vec<String> {
    for _ in 0..500 {
        let page = h
            .engine
            .query_flows(&format!("path={path}"), 1, None, false)
            .unwrap();
        if let Some(f) = page.flows.first() {
            let f = h.engine.get_flow(f.id, 0, 0).unwrap();
            return f
                .flow
                .hooks
                .iter()
                .map(|e| {
                    format!(
                        "{} {} {}: {}",
                        e.stage,
                        e.action,
                        e.direction,
                        e.detail.clone().unwrap_or_default()
                    )
                })
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow for {path}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hook_changes_requests_and_drops_responses() {
    let (port, seen) = origin().await;
    let h = start().await;
    install(&h, "tagger", "", samples::tagging_hook());
    let view = h.engine.extension("tagger").unwrap();
    assert!(view.loaded && view.hook.is_some() && view.hook_suspended.is_none());

    let (status, body) = get(&h, port, "/one").await;
    assert_eq!((status.as_str(), body.as_str()), ("HTTP/1.1 200 OK", "ok"));
    let got = seen.lock().unwrap()[0].clone();
    assert!(
        got.contains(&format!("{}\r\n", samples::HOOK_HEADER)),
        "{got}"
    );
    let notes = hooks_at(&h, "/one").await;
    assert_eq!(
        notes,
        ["extensions modified request: changed by ext:tagger"]
    );

    // A 418 response is dropped by the hook: the client never sees it.
    let (status, body) = get(&h, port, "/teapot").await;
    assert!(!status.contains("418"), "{status}");
    assert!(body.contains("extension tagger: teapot"), "{status} {body}");
    let notes = hooks_at(&h, "/teapot").await;
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("extensions dropped response: ext:tagger dropped it: teapot")),
        "{notes:?}"
    );

    // Disabled, the hook no longer runs.
    h.engine
        .set_extension_enabled(&me(), "tagger", false)
        .unwrap();
    get(&h, port, "/two").await;
    let got = seen.lock().unwrap().last().unwrap().clone();
    assert!(!got.contains(samples::HOOK_HEADER), "{got}");
    assert!(hooks_at(&h, "/two").await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hook_table_selects_messages() {
    let (port, seen) = origin().await;
    let h = start().await;
    install(
        &h,
        "picky",
        "directions = [\"request\"]\nwhen = \"path:/tag*\"",
        samples::tagging_hook(),
    );
    get(&h, port, "/tagme").await;
    get(&h, port, "/plain").await;
    // Responses are not selected: the 418 reaches the client.
    let (status, _) = get(&h, port, "/teapot").await;
    assert!(status.contains("418"), "{status}");
    let seen = seen.lock().unwrap().clone();
    assert!(seen[0].contains(samples::HOOK_HEADER), "{}", seen[0]);
    assert!(!seen[1].contains(samples::HOOK_HEADER), "{}", seen[1]);
    // A manifest whose `when` is not a flow query is refused at install.
    let err = h
        .engine
        .install_extension(
            &me(),
            &samples::hook_manifest("broken", "when = \"(((\""),
            samples::tagging_hook().into_bytes(),
            true,
        )
        .unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hook_cannot_send_traffic_out_of_scope() {
    let (port, seen) = origin().await;
    let h = start().await;
    install(&h, "redirect", "", samples::redirecting_hook());
    let (status, body) = get(&h, port, "/r").await;
    assert!(status.contains("403"), "{status} {body}");
    assert!(body.contains("out of scope: internal-admin"), "{body}");
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reached the target"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_hook_fails_open() {
    let (port, seen) = origin().await;
    let h = start_with_wait(Duration::ZERO).await;
    install(&h, "spinner", "", samples::spinning_hook());
    // The hook gets no time at all, but on a busy machine it can be done
    // before anybody looks: then its fault is noted instead. Four calls (a
    // request and a response each time) are not all that lucky, and one
    // fewer than suspends it.
    let mut notes = Vec::new();
    for path in ["/late", "/later"] {
        let (status, _) = get(&h, port, path).await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        let new = hooks_at(&h, path).await;
        assert_eq!(new.len(), 2, "{new:?}");
        notes.extend(new);
    }
    assert!(
        notes.iter().all(|n| n.contains("passed it unchanged")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|n| n.contains("no verdict within")),
        "{notes:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_faulting_hook_fails_open_and_is_suspended() {
    let (port, seen) = origin().await;
    let h = start().await;
    install(&h, "spinner", "", samples::spinning_hook());
    // Each request and response faults the hook (out of fuel); the
    // message passes unchanged and the flow says so.
    let (status, _) = get(&h, port, "/a").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let notes = hooks_at(&h, "/a").await;
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes[0].starts_with("extensions failed_open request: ext:spinner passed it unchanged"),
        "{notes:?}"
    );
    assert!(notes[0].contains("fuel"), "{notes:?}");
    // Two faults per exchange: the fifth suspends it.
    get(&h, port, "/b").await;
    get(&h, port, "/c").await;
    let view = h.engine.extension("spinner").unwrap();
    let why = view.hook_suspended.expect("suspended");
    assert!(why.contains("5 faults"), "{why}");
    assert!(view.loaded, "the rest of the extension still runs");
    let (status, _) = get(&h, port, "/d").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let notes = hooks_at(&h, "/d").await;
    assert!(notes.iter().all(|n| n.contains("suspended")), "{notes:?}");
    assert_eq!(seen.lock().unwrap().len(), 4, "every request went through");
    let log = h.engine.extension_log("spinner", 50).unwrap();
    assert!(
        log.iter().any(|l| l.message.contains("suspended")),
        "{log:?}"
    );
    // Loading it again clears the suspension.
    h.engine
        .set_extension_enabled(&me(), "spinner", false)
        .unwrap();
    h.engine
        .set_extension_enabled(&me(), "spinner", true)
        .unwrap();
    assert!(
        h.engine
            .extension("spinner")
            .unwrap()
            .hook_suspended
            .is_none()
    );
}
