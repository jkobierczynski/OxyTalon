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
                // Close gracefully: closing with the client's Close frame
                // still unread sends an RST on Windows, which can discard
                // our Close before the proxy reads it.
                let _ = s.shutdown().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while matches!(s.read(&mut chunk).await, Ok(n) if n > 0) {}
                })
                .await;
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

/// An origin for any number of connections: `/denied` gets a 403; otherwise
/// it upgrades with permessage-deflate, answers each text message with a
/// compressed "echo: ...", pings on "ping-me" (reporting the pong), and
/// answers a close.
async fn multi_origin() -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let (head, rest) = read_head(&mut s).await;
                if head.contains("/denied") {
                    let _ = s
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nnope!\n")
                        .await;
                    return;
                }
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
                        let text = String::from_utf8_lossy(&m.payload).into_owned();
                        let _ = tx.send(format!("{} {text}", m.opcode.as_str()));
                        let reply = match m.opcode {
                            WsOpcode::Text if text == "ping-me" => {
                                frame(true, 9, false, b"hi", None)
                            }
                            WsOpcode::Text => {
                                let echo = format!("echo: {text}");
                                frame(true, 1, true, &deflate(&mut z, echo.as_bytes()), None)
                            }
                            WsOpcode::Close => {
                                let _ = s.write_all(&frame(true, 8, false, &m.payload, None)).await;
                                return;
                            }
                            _ => continue,
                        };
                        s.write_all(&reply).await.unwrap();
                    }
                    assert!(dec.failed().is_none(), "{:?}", dec.failed());
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    pending = chunk[..n].to_vec();
                }
            });
        }
    });
    (port, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_captured_handshake_is_replayed_on_a_new_connection() {
    use oxytalon_core::ws::{WsReplaySpec, WsStep};

    let (port, mut heard) = multi_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = engine(dir.path(), port).await;

    // Capture one connection through the proxy.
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
    let (head, _) = read_head(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    drop(c);
    let start = Instant::now();
    let captured = loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().into_iter().next() {
            break conn.flow_id;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "not recorded");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // Replay it with two messages.
    let text = |s: &str| WsStep {
        opcode: WsOpcode::Text,
        payload: s.as_bytes().to_vec(),
    };
    let mut spec = WsReplaySpec::new(captured, vec![text("one"), text("ping-me")]);
    spec.settle = Duration::from_millis(300);
    let r = e.ws_replay(&me(), spec).await.unwrap();
    assert_eq!(r.status, Some(101), "{:?}", r.error);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_ne!(r.flow_id, captured);
    let seen: Vec<(String, String)> = r
        .messages
        .iter()
        .map(|m| {
            let d = if m.direction == WsDirection::ToServer {
                ">"
            } else {
                "<"
            };
            (format!("{d}{}", m.opcode.as_str()), text_of_stored(m))
        })
        .collect();
    let want: Vec<(String, String)> = [
        (">text", "one"),
        ("<text", "echo: one"),
        (">text", "ping-me"),
        ("<ping", "hi"),
        (">pong", "hi"),
        (">close", "\u{3}\u{fffd}"),
        ("<close", "\u{3}\u{fffd}"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(seen, want);
    assert!(
        r.messages[1].compressed,
        "the echo came compressed and was decoded"
    );
    // The origin decoded our uncompressed frames, and got the pong.
    let mut got = Vec::new();
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(500), heard.recv()).await {
        got.push(m);
    }
    assert_eq!(
        got,
        ["text one", "text ping-me", "pong hi", "close \u{3}\u{fffd}"]
    );

    // The new connection is listed and its messages are stored.
    let conns = e.ws_connections(0, 0).unwrap();
    assert_eq!(conns.len(), 2);
    let by: Vec<(i64, &str)> = conns
        .iter()
        .map(|c| (c.flow_id, c.origin.as_str()))
        .collect();
    assert_eq!(by, [(r.flow_id, "user:tester"), (captured, "proxy")]);
    let stored = e.ws_messages(r.flow_id, &WsQuery::default()).unwrap();
    assert_eq!(stored, r.messages);
    let flow = e.get_flow(r.flow_id, 0, 0).unwrap().flow;
    assert_eq!(flow.origin, me());

    // An edited handshake the target refuses: recorded, not an error.
    let raw = format!(
        "GET /denied HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut spec = WsReplaySpec::new(captured, vec![text("never")]);
    spec.settle = Duration::from_millis(200);
    spec.handshake = Some(raw.into_bytes());
    let r = e.ws_replay(&me(), spec).await.unwrap();
    assert_eq!(r.status, Some(403));
    assert!(r.error.as_deref().unwrap_or("").contains("instead of 101"));
    assert!(r.messages.is_empty());

    // An agent's replay waits for a person, who sees the handshake.
    use oxytalon_core::agent::{Action, Performed};
    while heard.try_recv().is_ok() {}
    let agent = Origin::Agent("bot".into());
    let mut spec = WsReplaySpec::new(captured, vec![text("from-agent")]);
    spec.settle = Duration::from_millis(200);
    let held = match e
        .perform(&agent, Action::WsReplay(Box::new(spec)))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "ws.replay");
    assert!(
        held.summary.contains("open a WebSocket"),
        "{}",
        held.summary
    );
    assert!(held.summary.contains("from-agent"), "{}", held.summary);
    assert!(
        held.target
            .as_deref()
            .unwrap()
            .contains(&format!("127.0.0.1:{port}"))
    );
    assert!(
        String::from_utf8_lossy(held.request.as_deref().unwrap()).contains("GET /chat"),
        "the approval shows the handshake"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(heard.try_recv().is_err(), "nothing is sent before approval");
    let decided = e.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let new = outcome.flow_id.expect("the new connection");
    let stored = e.ws_messages(new, &WsQuery::default()).unwrap();
    assert_eq!(text_of_stored(&stored[0]), "from-agent");
    assert_eq!(e.get_flow(new, 0, 0).unwrap().flow.origin, agent);

    // Only text and binary messages are sent.
    let spec = WsReplaySpec::new(
        captured,
        vec![WsStep {
            opcode: WsOpcode::Ping,
            payload: Vec::new(),
        }],
    );
    assert!(e.ws_replay(&me(), spec).await.is_err());
}

fn text_of_stored(m: &WsMessage) -> String {
    String::from_utf8_lossy(&m.payload).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_fuzz_sends_each_payload_on_a_new_connection() {
    use oxytalon_core::jobs::{
        Attack, FuzzSpec, Grep, GrepKind, JobLimits, JobSource, Markers, PayloadSet, PointSpec,
        WsFuzzSpec,
    };

    let (port, heard) = multi_origin().await;
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = engine(dir.path(), port).await;

    // Capture one connection through the proxy: the client's only message
    // is the one the fuzz job would replace.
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
    let (head, _) = read_head(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    // A masked text frame: mask key 0x01020304 over "seed".
    let mask = [1u8, 2, 3, 4];
    let masked: Vec<u8> = b"seed"
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % 4])
        .collect();
    let mut frame = vec![0x81, 0x80 | 4];
    frame.extend_from_slice(&mask);
    frame.extend_from_slice(&masked);
    c.write_all(&frame).await.unwrap();
    // Wait until the proxy has stored the message.
    let start = Instant::now();
    loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().first() {
            let n = e
                .ws_messages(conn.flow_id, &WsQuery::default())
                .unwrap()
                .len();
            if n >= 1 {
                break;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "message not stored"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(c);
    let start = Instant::now();
    let captured = loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().into_iter().next() {
            break conn.flow_id;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "not recorded");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = e.ws_connections(0, 0).unwrap().len();

    // Fuzz the message: every payload on its own connection, after nothing.
    let spec = FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        source: JobSource::Flow(captured),
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list(vec![b"hello".to_vec(), b"exit".to_vec()])],
        limits: JobLimits::default(),
        grep: vec![Grep {
            kind: GrepKind::Literal,
            pattern: "echo: hello".into(),
        }],
        update_content_length: false,
        baseline: false,
        session: None,
        payload_workflow: None,
        ws: Some(WsFuzzSpec {
            settle: Duration::from_millis(300),
            message: Some("§1§".as_bytes().to_vec()),
        }),
    };
    let job = e.start_fuzz(&me(), spec).unwrap();
    assert_eq!(
        job.config["websocket"]["prior_messages"], 0,
        "{}",
        job.config
    );
    let start = Instant::now();
    let done = loop {
        let j = e.get_job(job.id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            break j;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "job stuck");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(done.state.as_str(), "done", "{:?}", done.message);
    assert_eq!(done.sent, 2);

    // Both payloads went out on their own connections and were echoed.
    let results = e
        .job_results(
            job.id,
            oxytalon_core::jobs::JobResultQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(results.results.len(), 2);
    let mut matched = 0;
    for r in &results.results {
        assert_eq!(r.status, Some(101), "{:?}", r.error);
        assert_eq!(r.error, None);
        let replies = r.extra.as_ref().expect("replies")["replies"]
            .as_u64()
            .unwrap();
        assert!(replies >= 1);
        assert!(r.length.unwrap_or(0) > 0);
        matched += usize::from(r.matches.iter().any(|m| m.is_some()));
    }
    assert_eq!(matched, 1, "only the hello payload matched the grep");

    // Two new connections were recorded with their messages.
    assert_eq!(e.ws_connections(0, 0).unwrap().len(), before + 2);

    // Auto points are refused for a WebSocket fuzz.
    let spec = FuzzSpec {
        transform: false,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
        points: PointSpec::Auto(Vec::new()),
        ..FuzzSpec {
            transform: false,
            flag_reflected: false,
            follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
            redirect_cookies: false,
            source: JobSource::Flow(captured),
            points: PointSpec::Markers(Markers::default()),
            attack: Attack::Sniper,
            copies: Vec::new(),
            recursive: None,
            pool: None,
            sets: vec![PayloadSet::list(vec![b"x".to_vec()])],
            limits: JobLimits::default(),
            grep: Vec::new(),
            update_content_length: false,
            baseline: false,
            session: None,
            payload_workflow: None,
            ws: Some(WsFuzzSpec {
                settle: Duration::from_millis(100),
                message: Some("§1§".as_bytes().to_vec()),
            }),
        }
    };
    assert!(e.prepare_fuzz(&spec).is_err());
    drop(heard);
}

/// A WebSocket match-and-replace rule rewrites to-server messages on the
/// way through: the origin sees the replacement, the record keeps the
/// original bytes and a hook note, and other directions pass untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_match_and_replace_rules_rewrite_relayed_messages() {
    use oxytalon_store::{MatchKind, WsRuleDirection, WsRuleSpec};

    let port = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let (e, proxy) = engine(dir.path(), port).await;

    let spec = |enabled: bool| WsRuleSpec {
        enabled,
        name: "swap greeting".into(),
        direction: WsRuleDirection::ToServer,
        match_kind: MatchKind::Literal,
        pattern: "hello".into(),
        replacement: "hola".into(),
        filter: None,
    };
    let rule = e.add_ws_match_replace_rule(&me(), spec(true)).unwrap();
    assert_eq!(rule.position, 1);
    // A rule whose pattern does not compile is refused before it is stored.
    let mut bad = spec(true);
    bad.match_kind = MatchKind::Regex;
    bad.pattern = "(unclosed".into();
    assert!(e.add_ws_match_replace_rule(&me(), bad).is_err());
    assert_eq!(e.ws_match_replace_rules().unwrap().len(), 1);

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

    c.write_all(&frame(true, 1, false, b"hello", Some([7; 4])))
        .await
        .unwrap();
    c.write_all(&frame(true, 1, false, b"hello again", Some([7; 4])))
        .await
        .unwrap();
    c.write_all(&frame(true, 8, false, b"\x03\xe8bye", Some([7; 4])))
        .await
        .unwrap();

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
    drop(c);
    let echoes: Vec<String> = got
        .iter()
        .filter(|m| m.opcode == WsOpcode::Text)
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect();
    assert_eq!(
        echoes,
        ["echo: hola", "echo: hola again"],
        "the origin saw the replacement"
    );

    // The stored to-server message is the replacement, with the original
    // bytes kept and the rule named in the hook note. To-client messages
    // are untouched.
    let start = Instant::now();
    let stored = loop {
        if let Some(conn) = e.ws_connections(0, 0).unwrap().into_iter().next()
            && conn.messages >= 5
        {
            break e.ws_messages(conn.flow_id, &WsQuery::default()).unwrap();
        }
        assert!(start.elapsed() < Duration::from_secs(10), "not stored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let up: Vec<&WsMessage> = stored
        .iter()
        .filter(|m| m.direction == WsDirection::ToServer && m.opcode == WsOpcode::Text)
        .collect();
    assert_eq!(text(up[0]), "hola");
    assert_eq!(up[0].original.as_deref(), Some(b"hello".as_slice()));
    assert_eq!(text(up[1]), "hola again");
    assert_eq!(up[1].original.as_deref(), Some(b"hello again".as_slice()));
    let hook = up[0].hook.as_deref().unwrap_or_default();
    assert!(
        hook.contains("match_replace") && hook.contains("swap greeting"),
        "{hook}"
    );
    let down: Vec<&WsMessage> = stored
        .iter()
        .filter(|m| m.direction == WsDirection::ToClient && m.opcode == WsOpcode::Text)
        .collect();
    assert_eq!(
        text(down[0]),
        "echo: hola",
        "to-client messages are untouched"
    );
    assert!(down[0].hook.is_none() && down[0].original.is_none());

    // Disabling the rule stops the rewriting.
    e.update_ws_match_replace_rule(&me(), rule.id, spec(false))
        .unwrap();
    assert!(!e.ws_match_replace_rules().unwrap()[0].spec.enabled);
    let moved = e.move_ws_match_replace_rule(&me(), rule.id, 1).unwrap();
    assert_eq!(moved.len(), 1);
    e.delete_ws_match_replace_rule(&me(), rule.id).unwrap();
    assert!(e.ws_match_replace_rules().unwrap().is_empty());
}
