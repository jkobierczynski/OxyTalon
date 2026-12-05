//! WebSocket capture, end to end: a client upgrades through the engine's
//! proxy to an origin that negotiates permessage-deflate and echoes every
//! message compressed. The relay must pass every byte through unchanged
//! (the client decodes the echoes itself), and the engine must store each
//! message, decoded, under the handshake flow.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::{Compress, Compression, FlushCompress};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_http::ws::{Compression as WsCompression, Decoder};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope, WsDirection, WsOpcode};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_store::ws::{WsMessage, WsQuery};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn frame(fin: bool, op: u8, rsv1: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut f = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | op];
    let m = if mask.is_some() { 0x80 } else { 0 };
    assert!(payload.len() < 126);
    f.push(m | payload.len() as u8);
    match mask {
        Some(k) => {
            f.extend_from_slice(&k);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
        }
        None => f.extend_from_slice(payload),
    }
    f
}

/// One permessage-deflate message (context kept across calls).
fn deflate(c: &mut Compress, msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 64);
    c.compress_vec(msg, &mut out, FlushCompress::Sync).unwrap();
    out.truncate(out.len() - 4);
    out
}

/// Read until the end of an HTTP head; returns it and any bytes after it.
async fn read_head(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "closed before the head ended");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return (String::from_utf8_lossy(&buf).into_owned(), rest);
        }
    }
}

/// An origin that accepts the upgrade with permessage-deflate, answers each
/// text message with a compressed "echo: ...", then closes after two.
async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (head, rest) = read_head(&mut s).await;
        assert!(
            head.to_ascii_lowercase().contains("upgrade: websocket"),
            "{head}"
        );
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
              Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        )
        .await
        .unwrap();
        let mut dec = Decoder::new(
            WsDirection::ToServer,
            WsCompression::Deflate { reset: false },
            1 << 20,
        );
        let mut z = Compress::new(Compression::default(), false);
        let mut echoed = 0;
        let mut pending = rest;
        let mut chunk = [0u8; 4096];
        loop {
            for m in dec.feed(&pending, 0) {
                if m.opcode == WsOpcode::Text {
                    let reply = [b"echo: ".as_slice(), &m.payload].concat();
                    s.write_all(&frame(true, 1, true, &deflate(&mut z, &reply), None))
                        .await
                        .unwrap();
                    echoed += 1;
                }
            }
            assert!(dec.failed().is_none(), "{:?}", dec.failed());
            if echoed == 2 {
                s.write_all(&frame(true, 8, false, b"\x03\xe8done", None))
                    .await
                    .unwrap();
                return;
            }
            let n = s.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            pending = chunk[..n].to_vec();
        }
    });
    port
}

async fn engine(dir: &std::path::Path, origin: u16) -> (Arc<Engine>, SocketAddr) {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{origin}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "ws", scope).unwrap();
    let proxy = e
        .start_proxy(&me(), "127.0.0.1:0".parse().unwrap(), false)
        .await
        .unwrap();
    (e, proxy)
}

fn text(m: &WsMessage) -> String {
    String::from_utf8_lossy(&m.payload).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_are_relayed_unchanged_and_stored_decoded() {
    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = engine(dir.path(), port).await;

    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!(
            "GET http://127.0.0.1:{port}/chat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head, rest) = read_head(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");

    // One plain and one compressed message from the client (masked).
    let k = Some([0x11, 0x22, 0x33, 0x44]);
    let mut zc = Compress::new(Compression::default(), false);
    let mut wire = frame(true, 1, false, b"hello", k);
    wire.extend(frame(
        true,
        1,
        true,
        &deflate(&mut zc, b"compressed hello"),
        k,
    ));
    c.write_all(&wire).await.unwrap();

    // The client decodes what the proxy relayed: the bytes must be intact.
    let mut dec = Decoder::new(
        WsDirection::ToClient,
        WsCompression::Deflate { reset: false },
        1 << 20,
    );
    let mut got = dec.feed(&rest, 0);
    let mut chunk = [0u8; 4096];
    while !got.iter().any(|m| m.opcode == WsOpcode::Close) {
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut chunk))
            .await
            .expect("relay stalled")
            .unwrap();
        assert!(n > 0, "closed early");
        got.extend(dec.feed(&chunk[..n], 0));
    }
    let echoes: Vec<String> = got
        .iter()
        .filter(|m| m.opcode == WsOpcode::Text)
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect();
    assert_eq!(echoes, ["echo: hello", "echo: compressed hello"]);
    drop(c);

    // The engine stores the five messages under the handshake flow.
    let start = Instant::now();
    // Wait until every message is stored, then read the counts and messages.
    let (conn, stored) = loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().into_iter().next()
            && conn.messages >= 5
        {
            let stored = e.ws_messages(conn.flow_id, &WsQuery::default()).unwrap();
            break (conn, stored);
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "messages not stored"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(conn.path, "/chat");
    assert_eq!((conn.messages, conn.to_server, conn.to_client), (5, 2, 3));
    let seqs: Vec<i64> = stored.iter().map(|m| m.seq).collect();
    assert_eq!(seqs, [0, 1, 2, 3, 4]);

    let dir_of = |d| -> Vec<&WsMessage> { stored.iter().filter(|m| m.direction == d).collect() };
    let up = dir_of(WsDirection::ToServer);
    assert_eq!(text(up[0]), "hello");
    assert!(!up[0].compressed);
    assert_eq!(text(up[1]), "compressed hello");
    assert!(up[1].compressed && up[1].decode_error.is_none());
    let down = dir_of(WsDirection::ToClient);
    assert_eq!(text(down[0]), "echo: hello");
    assert_eq!(text(down[1]), "echo: compressed hello");
    assert!(down[0].compressed && down[1].compressed);
    assert_eq!(down[2].opcode, WsOpcode::Close);

    // Filters: direction, and payload search.
    let q = WsQuery {
        direction: Some(WsDirection::ToClient),
        contains: Some(b"compressed".to_vec()),
        ..Default::default()
    };
    let hits = e.ws_messages(conn.flow_id, &q).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(text(&hits[0]), "echo: compressed hello");

    // An unknown handshake flow is an error, not an empty list.
    assert!(e.ws_messages(999_999, &WsQuery::default()).is_err());
}

/// A chat origin with permessage-deflate (context kept both ways): reports
/// each text message it decodes, answers it with a compressed
/// "echo: ...", and closes when it gets "bye".
async fn chat_origin() -> (
    u16,
    tokio::sync::mpsc::UnboundedReceiver<Result<String, String>>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (_, rest) = read_head(&mut s).await;
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
              Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        )
        .await
        .unwrap();
        let mut dec = Decoder::new(
            WsDirection::ToServer,
            WsCompression::Deflate { reset: false },
            1 << 20,
        );
        let mut z = Compress::new(Compression::default(), false);
        let mut pending = rest;
        let mut chunk = [0u8; 4096];
        loop {
            for m in dec.feed(&pending, 0) {
                if m.opcode != WsOpcode::Text {
                    continue;
                }
                if let Some(e) = m.decode_error {
                    let _ = tx.send(Err(e));
                    return;
                }
                let got = String::from_utf8_lossy(&m.payload).into_owned();
                let _ = tx.send(Ok(got.clone()));
                let reply = if got == "bye" {
                    frame(true, 8, false, b"\x03\xe8bye", None)
                } else {
                    let echo = format!("echo: {got}");
                    frame(true, 1, true, &deflate(&mut z, echo.as_bytes()), None)
                };
                s.write_all(&reply).await.unwrap();
            }
            if let Some(e) = dec.failed() {
                let _ = tx.send(Err(e.to_string()));
                return;
            }
            let n = s.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            pending = chunk[..n].to_vec();
        }
    });
    (port, rx)
}

/// The next held item, waiting for it.
async fn next_held(e: &Engine) -> oxytalon_core::HeldItem {
    let start = Instant::now();
    loop {
        if let Some(i) = e.intercepted().into_iter().next() {
            return e.intercepted_item(i.id).unwrap();
        }
        assert!(start.elapsed() < Duration::from_secs(10), "nothing held");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Read and decode until a text or close message arrives.
async fn next_message(
    c: &mut TcpStream,
    dec: &mut Decoder,
    queued: &mut Vec<oxytalon_model::NewWsMessage>,
) -> oxytalon_model::NewWsMessage {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = queued
            .iter()
            .position(|m| matches!(m.opcode, WsOpcode::Text | WsOpcode::Close))
        {
            return queued.remove(i);
        }
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut chunk))
            .await
            .expect("relay stalled")
            .unwrap();
        assert!(n > 0, "closed early");
        queued.extend(dec.feed(&chunk[..n], 0));
        assert!(dec.failed().is_none(), "{:?}", dec.failed());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_messages_are_forwarded_edited_and_dropped() {
    let (port, mut heard) = chat_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = engine(dir.path(), port).await;

    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!(
            "GET http://127.0.0.1:{port}/chat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head, rest) = read_head(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");

    // Hold WebSocket messages both ways on this connection.
    e.set_intercept(
        &me(),
        oxytalon_core::InterceptSettings {
            enabled: true,
            filter: Some("path:/chat".into()),
            responses: true,
            websockets: true,
        },
    )
    .unwrap();

    let k = Some([0x11, 0x22, 0x33, 0x44]);
    let mut zc = Compress::new(Compression::default(), false);
    let mut say = async |c: &mut TcpStream, text: &str| {
        let f = frame(true, 1, true, &deflate(&mut zc, text.as_bytes()), k);
        c.write_all(&f).await.unwrap();
    };
    let mut dec = Decoder::new(
        WsDirection::ToClient,
        WsCompression::Deflate { reset: false },
        1 << 20,
    );
    let mut queued = dec.feed(&rest, 0);

    // 1. To the server, forwarded as sent; the echo is edited on its way back.
    say(&mut c, "one").await;
    let up = next_held(&e).await;
    assert!(up.websocket);
    assert_eq!(
        (up.direction.as_str(), up.method.as_str()),
        ("to_server", "text")
    );
    assert!(up.target.ends_with("/chat"), "{}", up.target);
    assert_eq!(up.raw, b"one");
    assert!(
        e.forward_intercepted_as(&me(), up.id, Some(b"x".to_vec()), false, true)
            .is_err(),
        "a WebSocket payload is not forwarded decoded"
    );
    e.forward_intercepted(&me(), up.id, None, false).unwrap();
    assert_eq!(heard.recv().await.unwrap().unwrap(), "one");
    let down = next_held(&e).await;
    assert_eq!(down.direction, "to_client");
    assert_eq!(down.raw, b"echo: one");
    e.forward_intercepted(&me(), down.id, Some(b"EDITED".to_vec()), false)
        .unwrap();
    let m = next_message(&mut c, &mut dec, &mut queued).await;
    assert_eq!(text_of(&m), "EDITED");

    // 2. Edited to the server; the compressed echo after an edit must still
    //    decode on the client (the relay sends it decompressed).
    say(&mut c, "two").await;
    let up = next_held(&e).await;
    assert_eq!(up.raw, b"two");
    e.forward_intercepted(&me(), up.id, Some(b"TWO!".to_vec()), false)
        .unwrap();
    assert_eq!(heard.recv().await.unwrap().unwrap(), "TWO!");
    let down = next_held(&e).await;
    assert_eq!(down.raw, b"echo: TWO!");
    e.forward_intercepted(&me(), down.id, None, false).unwrap();
    let m = next_message(&mut c, &mut dec, &mut queued).await;
    assert_eq!(text_of(&m), "echo: TWO!");

    // 3. After an edit to the server, a forwarded compressed message must
    //    still decode on the server; its echo is dropped.
    say(&mut c, "three").await;
    let up = next_held(&e).await;
    e.forward_intercepted(&me(), up.id, None, false).unwrap();
    assert_eq!(heard.recv().await.unwrap().unwrap(), "three");
    let down = next_held(&e).await;
    assert_eq!(down.raw, b"echo: three");
    e.drop_intercepted(&me(), down.id).unwrap();

    // 4. Dropped to the server: the origin never hears it.
    say(&mut c, "secret").await;
    let up = next_held(&e).await;
    assert_eq!(up.raw, b"secret");
    e.drop_intercepted(&me(), up.id).unwrap();

    // 5. Intercept off: nothing is held; the close comes straight back.
    e.set_intercept(&me(), oxytalon_core::InterceptSettings::default())
        .unwrap();
    say(&mut c, "bye").await;
    assert_eq!(heard.recv().await.unwrap().unwrap(), "bye");
    let m = next_message(&mut c, &mut dec, &mut queued).await;
    assert_eq!(m.opcode, WsOpcode::Close, "the dropped echo never arrived");
    assert!(e.intercepted().is_empty());
    drop(c);

    // What was sent is stored, with the decision and the original payload.
    let start = Instant::now();
    let stored = loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().into_iter().next()
            && conn.messages >= 9
        {
            break e.ws_messages(conn.flow_id, &WsQuery::default()).unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "messages not stored"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let find = |s: &str| {
        stored
            .iter()
            .find(|m| m.payload == s.as_bytes())
            .unwrap_or_else(|| panic!("{s} not stored"))
    };
    let hook = |m: &WsMessage| m.hook.clone().unwrap_or_default();
    assert!(hook(find("one")).starts_with("intercept: forwarded by user:tester"));
    let edited = find("EDITED");
    assert!(
        hook(edited).contains("forwarded_edited"),
        "{}",
        hook(edited)
    );
    assert_eq!(edited.original.as_deref(), Some(b"echo: one".as_slice()));
    assert!(!edited.compressed);
    assert_eq!(find("TWO!").original.as_deref(), Some(b"two".as_slice()));
    assert!(hook(find("echo: three")).contains("dropped"));
    assert!(hook(find("secret")).contains("dropped"));
    assert!(find("bye").hook.is_none());
    assert!(heard.try_recv().is_err(), "the origin heard nothing else");
}

fn text_of(m: &oxytalon_model::NewWsMessage) -> String {
    String::from_utf8_lossy(&m.payload).into_owned()
}
