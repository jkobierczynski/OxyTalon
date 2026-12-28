//! Proxy listeners of people: each has their own, what comes through it
//! carries their name, and nobody below the lead touches those of others.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::accounts::Role as Listed;
use oxytalon_core::listeners::ListenerSpec;
use oxytalon_core::{Engine, SystemScopeSource, Whose};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Role, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Two accounts every machine has, which are not the one running the tests.
pub(crate) const ACCOUNTS: [&str; 2] = if cfg!(windows) {
    ["Guest", "DefaultAccount"]
} else {
    ["nobody", "daemon"]
};
pub(crate) const LOCAL: &str = "127.0.0.1:0";

pub(crate) fn owner() -> Origin {
    Origin::User("local".into())
}

pub(crate) fn member(name: &str, role: Role) -> Origin {
    Origin::Member {
        name: name.into(),
        role,
    }
}

pub(crate) fn open(project: &Path) -> Arc<Engine> {
    Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

/// A project with the testers tom and bob.
pub(crate) fn team(project: &Path) -> Arc<Engine> {
    drop(Store::create(project).unwrap());
    let e = open(project);
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&owner(), "team", scope).unwrap();
    for (account, name) in ACCOUNTS.iter().zip(["tom", "bob"]) {
        e.allow_account(&owner(), account, Listed::Tester, name)
            .unwrap();
    }
    e
}

fn row(name: &str, person: Option<&str>) -> ListenerSpec {
    ListenerSpec {
        name: name.into(),
        listen: LOCAL.parse().unwrap(),
        allow_remote: false,
        start_with_daemon: true,
        http1_only: false,
        ca_page: true,
        person: person.map(str::to_string),
    }
}

/// An origin that answers every request, and a WebSocket handshake with 101.
pub(crate) async fn origin() -> SocketAddr {
    let l = TcpListener::bind(LOCAL).await.unwrap();
    let at = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 2048];
                while let Ok(n) = c.read(&mut b).await {
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&b[..n]);
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let ws = head.windows(10).any(|w| w == b"websocket\r");
                    head.clear();
                    let answer: &[u8] = if ws {
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                          Connection: Upgrade\r\n\
                          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    };
                    c.write_all(answer).await.unwrap();
                }
            });
        }
    });
    at
}

/// Ask for `path` through `proxy` and read the whole answer, which can come
/// in several parts; the connection stays open.
async fn get(proxy: SocketAddr, origin: SocketAddr, path: &str, more: &str) -> TcpStream {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\n{more}\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    loop {
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(head) = head {
            let body = String::from_utf8_lossy(&answer[..head])
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if answer.len() >= head + 4 + body {
                return c;
            }
        }
        assert!(c.read_buf(&mut answer).await.unwrap() > 0, "cut short");
    }
}

/// The paths of the flows `query` selects, once there are `n` flows in all.
pub(crate) async fn paths(e: &Engine, n: usize, query: &str) -> Vec<String> {
    let all = |q: &str| e.query_flows(q, 100, None, false).unwrap().flows;
    for _ in 0..200 {
        if all("").len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(all("").len(), n);
    let mut found: Vec<_> = all(query).into_iter().map(|f| f.path).collect();
    found.sort();
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn browser_traffic_has_the_name_of_whose_listener_it_came_through() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let site = origin().await;
    let (tom, bob) = (member("tom", Role::Tester), member("bob", Role::Tester));
    let at = LOCAL.parse().unwrap();

    // Everybody has one at the same time.
    let shared = e.start_proxy(&owner(), at, false).await.unwrap();
    let toms = e.start_proxy(&tom, at, false).await.unwrap();
    e.set_proxy_listeners(&owner(), vec![row("bobs", Some("bob"))])
        .await
        .unwrap();
    e.start_listener(&bob, "bobs").await.unwrap();
    let bobs = e.proxy_listen_of(&bob).unwrap();
    assert_eq!(e.proxy_listen_of(&tom), Some(toms));
    assert_eq!(e.proxy_listen_of(&owner()), Some(shared));
    assert_eq!(e.proxy_listening().len(), 3);

    get(shared, site, "/shared", "").await;
    get(toms, site, "/tom", "").await;
    get(bobs, site, "/bob", "").await;
    let ws = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let open = get(toms, site, "/tom-ws", ws).await;

    assert_eq!(paths(&e, 4, "person:tom").await, ["/tom", "/tom-ws"]);
    assert_eq!(paths(&e, 4, "person:bob").await, ["/bob"]);
    assert_eq!(paths(&e, 4, "NOT person:*").await, ["/shared"]);
    // Whose it is says nothing about the kind of traffic: it is the proxy's.
    assert_eq!(paths(&e, 4, "origin:proxy").await.len(), 4);
    drop(open);
    e.stop_proxy(&owner()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_below_the_lead_touches_a_listener_of_others() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let (tom, lead) = (member("tom", Role::Tester), member("lea", Role::Lead));
    let at: SocketAddr = LOCAL.parse().unwrap();
    let denied = ErrorCode::PermissionDenied;

    // A viewer has none, also one the call says is a viewer only now.
    let no = e.start_proxy(&member("tom", Role::Viewer), at, false).await;
    assert_eq!(no.unwrap_err().code, denied);
    // Nor has somebody the list does not know.
    let no = e.start_proxy(&member("eve", Role::Tester), at, false).await;
    assert_eq!(no.unwrap_err().code, ErrorCode::NotFound);
    // Other computers are for a lead to let in.
    let wide: SocketAddr = "0.0.0.0:0".parse().unwrap();
    for (listen, remote) in [(wide, true), (wide, false), (at, true)] {
        let no = e.start_proxy(&tom, listen, remote).await.unwrap_err();
        assert_eq!(no.code, denied, "{listen} {remote}");
    }
    assert!(e.proxy_listening().is_empty());

    let table = vec![
        row("shared", None),
        row("toms", Some("TOM")),
        row("bobs", Some("bob")),
    ];
    let no = e.set_proxy_listeners(&tom, table.clone()).await;
    assert_eq!(no.unwrap_err().code, denied);
    e.set_proxy_listeners(&lead, table).await.unwrap();
    // The name of the list, however it was typed.
    let rows = e.proxy_listeners().unwrap().listeners;
    assert_eq!(rows[1].spec.person.as_deref(), Some("tom"));

    for name in ["shared", "bobs"] {
        let no = e.start_listener(&tom, name).await.unwrap_err();
        assert_eq!(no.code, denied, "{name}");
        e.start_listener(&lead, name).await.unwrap();
        let no = e.stop_listener(&tom, name).await.unwrap_err();
        assert_eq!(no.code, denied, "{name}");
    }
    e.start_listener(&tom, "toms").await.unwrap();
    for of in [Whose::Shared, Whose::Person("bob")] {
        let no = e.stop_proxy_of(&tom, of).await.unwrap_err();
        assert_eq!(no.code, denied, "{of:?}");
    }
    // Their own only.
    assert!(e.stop_proxy(&tom).await.unwrap());
    let left: Vec<_> = e.proxy_listening().into_iter().map(|l| l.person).collect();
    assert_eq!(left, [None, Some("bob".to_string())]);
    assert!(e.stop_proxy_of(&lead, Whose::Person("bob")).await.unwrap());

    // A row cannot be for somebody who may have none.
    for who in ["eve", "", "local"] {
        let no = e
            .set_proxy_listeners(&lead, vec![row("x", Some(who))])
            .await;
        assert!(no.is_err(), "{who:?}");
    }
    // An agent of the list is no person.
    e.allow_account(&owner(), ACCOUNTS[1], Listed::Agent, "box")
        .unwrap();
    let no = e
        .set_proxy_listeners(&lead, vec![row("x", Some("box"))])
        .await;
    assert!(no.is_err());
    e.stop_proxy(&owner()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_ends_with_the_right_to_have_it() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let site = origin().await;
    let tom = member("tom", Role::Tester);
    let at = LOCAL.parse().unwrap();

    type Change = fn(&Engine);
    let changes: [(&str, Change); 3] = [
        ("a viewer now", |e| {
            e.allow_account(&owner(), ACCOUNTS[0], Listed::Viewer, "tom")
                .unwrap();
        }),
        ("under another name", |e| {
            e.allow_account(&owner(), ACCOUNTS[0], Listed::Tester, "tim")
                .unwrap();
        }),
        ("removed", |e| {
            e.remove_account(&owner(), ACCOUNTS[0]).unwrap();
        }),
    ];
    e.set_proxy_listeners(&owner(), vec![row("bobs", Some("bob"))])
        .await
        .unwrap();
    e.start_listener(&owner(), "bobs").await.unwrap();
    for (what, change) in changes {
        e.allow_account(&owner(), ACCOUNTS[0], Listed::Tester, "tom")
            .unwrap();
        let toms = e.start_proxy(&tom, at, false).await.unwrap();
        let mut held = get(toms, site, "/", "").await;
        change(&e);
        assert_eq!(e.proxy_listen_of(&tom), None, "{what}");
        // The open connection ends too, and no new one is taken.
        let end = tokio::time::timeout(Duration::from_secs(10), held.read(&mut [0u8; 8])).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "{what}: {end:?}");
        assert!(TcpStream::connect(toms).await.is_err(), "{what}");
        // The call that comes after it finds no way back.
        assert!(e.start_proxy(&tom, at, false).await.is_err(), "{what}");
        assert_eq!(e.proxy_listening().len(), 1, "{what}: only bob's is left");
    }

    // A saved row of somebody who left does not start with the daemon.
    e.stop_proxy_of(&owner(), Whose::Person("bob"))
        .await
        .unwrap();
    e.remove_account(&owner(), ACCOUNTS[1]).unwrap();
    e.start_saved_listeners().await;
    assert!(e.proxy_listening().is_empty());
    let log = e.audit(200).unwrap();
    assert!(
        log.iter()
            .any(|l| l.action == "proxy.stop" && l.args["person"] == "tom")
    );
}
