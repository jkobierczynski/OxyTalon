//! The client against a fake interactsh server, in process, over loopback.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use super::*;
use crate::crypto::server::{encrypt_item, encrypt_key, parse_public_key};

/// What the fake server holds: like interactsh's storage, per correlation id.
#[derive(Default)]
struct Fake {
    registered: Option<(String, String, rsa::PublicKey)>,
    token_seen: Option<String>,
    queued: Vec<serde_json::Value>,
    /// The AES mode this fake server uses (current interactsh: CTR).
    mode: Option<crate::crypto::Mode>,
    deregistered: bool,
    polls: usize,
}

type Shared = Arc<Mutex<Fake>>;

async fn handle(
    req: hyper::Request<hyper::body::Incoming>,
    fake: Shared,
) -> hyper::Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let auth = req
        .headers()
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string());
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let reply = |status: u16, body: String| {
        let mut r = hyper::Response::new(Full::new(Bytes::from(body)));
        *r.status_mut() = http::StatusCode::from_u16(status).unwrap();
        r
    };
    let mut f = fake.lock().unwrap();
    f.token_seen = auth;
    match path.as_str() {
        "/register" => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let corr = v["correlation-id"].as_str().unwrap().to_string();
            let secret = v["secret-key"].as_str().unwrap().to_string();
            let key = parse_public_key(v["public-key"].as_str().unwrap());
            assert_eq!(corr.len(), CORRELATION_ID_LEN);
            f.registered = Some((corr, secret, key));
            reply(200, r#"{"message":"registration successful"}"#.into())
        }
        "/poll" => {
            f.polls += 1;
            let Some((corr, secret, key)) = f.registered.clone() else {
                return reply(400, r#"{"error":"could not get correlation-id"}"#.into());
            };
            if query != format!("id={corr}&secret={secret}") {
                return reply(401, r#"{"error":"invalid secret"}"#.into());
            }
            let aes: [u8; 32] = rand::random();
            let mode = f.mode.unwrap_or(crate::crypto::Mode::Ctr);
            let data: Vec<String> = f
                .queued
                .drain(..)
                .map(|i| encrypt_item(&aes, i.to_string().as_bytes(), mode))
                .collect();
            let reply_body = serde_json::json!({
                "data": data,
                "extra": null,
                "aes_key": encrypt_key(&key, &aes),
                "tld_data": null,
            });
            reply(200, reply_body.to_string())
        }
        "/deregister" => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let (corr, secret, _) = f.registered.clone().unwrap();
            assert_eq!(v["correlation-id"], corr);
            assert_eq!(v["secret-key"], secret);
            f.deregistered = true;
            reply(200, r#"{"message":"deregistration successful"}"#.into())
        }
        _ => reply(404, String::new()),
    }
}

async fn fake_server() -> (ServerUrl, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let fake = Shared::default();
    let f = fake.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            let f = f.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let f = f.clone();
                    async move { Ok::<_, Infallible>(handle(req, f).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (
        crate::parse_server(&format!("http://{addr}")).unwrap(),
        fake,
    )
}

fn interaction(protocol: &str, unique_id: &str, raw: &str) -> serde_json::Value {
    serde_json::json!({
        "protocol": protocol,
        "unique-id": unique_id,
        "full-id": format!("{unique_id}.extra"),
        "q-type": "A",
        "raw-request": raw,
        "remote-address": "198.51.100.9",
        "timestamp": "2026-12-04T10:00:00.25Z",
    })
}

#[tokio::test]
async fn register_poll_decrypt_route_and_deregister() {
    let (server, fake) = fake_server().await;
    // The first server is unreachable: the client moves on to the next.
    let dead = crate::parse_server("http://127.0.0.1:1").unwrap();
    let c = InteractshClient::connect(&[dead, server.clone()], Some("tok".into()))
        .await
        .unwrap();
    assert_eq!(c.server(), &server);
    assert_eq!(c.provider(), format!("interactsh ({})", server.authority()));
    assert_eq!(fake.lock().unwrap().token_seen.as_deref(), Some("tok"));

    let a = c.register().await.unwrap();
    let b = c.register().await.unwrap();
    assert_eq!(a.id.len(), PROBE_ID_LEN);
    assert_ne!(a.id, b.id);
    assert_eq!(&a.id[..CORRELATION_ID_LEN], &b.id[..CORRELATION_ID_LEN]);
    assert_eq!(a.host, format!("{}.127.0.0.1", a.id));
    assert_eq!(a.url, format!("http://{}", a.host));
    assert!(a.host_carries_id());

    assert!(c.poll(&a).await.unwrap().is_empty());
    {
        let mut f = fake.lock().unwrap();
        f.queued.push(interaction(
            "http",
            &a.id,
            "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        ));
        f.queued
            .push(interaction("dns", &b.id, ";; QUESTION\nx. IN A"));
        f.queued
            .push(interaction("smtp", &a.id.to_uppercase(), "MAIL FROM:<a@b>"));
        // Another client's correlation id: dropped.
        f.queued
            .push(interaction("http", &"z".repeat(PROBE_ID_LEN), "x"));
    }
    let got = c.poll(&a).await.unwrap();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0].kind, InteractionKind::Http);
    assert_eq!(got[0].remote_addr, "198.51.100.9");
    assert!(got[0].raw.starts_with("GET / HTTP/1.1"));
    assert_eq!(
        got[0]
            .at
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
        1_796_378_400_250
    );
    assert_eq!(got[1].kind, InteractionKind::Smtp);
    // b's interaction was fetched by a's poll and kept for b.
    let got = c.poll(&b).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, InteractionKind::Dns);
    assert!(c.poll(&b).await.unwrap().is_empty());

    // An older server (AES-CFB) works the same.
    {
        let mut f = fake.lock().unwrap();
        f.mode = Some(crate::crypto::Mode::Cfb);
        f.queued
            .push(interaction("http", &b.id, "GET /old HTTP/1.1"));
    }
    let got = c.poll(&b).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].raw, "GET /old HTTP/1.1");

    // Many probes: one fetch.
    {
        let mut f = fake.lock().unwrap();
        f.mode = None;
        f.queued.push(interaction("dns", &b.id, "b1"));
        f.queued.push(interaction("http", &a.id, "a1"));
        f.queued.push(interaction("smtp", &b.id, "b2"));
    }
    let polls = fake.lock().unwrap().polls;
    let got = c.poll_many(&[a.clone(), b.clone()]).await.unwrap();
    assert_eq!(fake.lock().unwrap().polls, polls + 1);
    let got: Vec<(&str, &str)> = got
        .iter()
        .map(|(id, i)| (id.as_str(), i.raw.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (a.id.as_str(), "a1"),
            (b.id.as_str(), "b1"),
            (b.id.as_str(), "b2")
        ]
    );
    assert!(c.protocols().contains(&"dns") && c.protocols().contains(&"smtp"));
    assert!(!c.adopt(&a));

    c.close().await;
    assert!(fake.lock().unwrap().deregistered);
    let polls = fake.lock().unwrap().polls;
    assert!(c.poll(&a).await.is_err());
    assert!(c.register().await.is_err());
    assert_eq!(fake.lock().unwrap().polls, polls, "no poll after close");
    // Closing twice is fine.
    c.close().await;
}

#[tokio::test]
async fn registration_failures_are_reported_without_secrets() {
    let dead = crate::parse_server("http://127.0.0.1:1").unwrap();
    let e = InteractshClient::connect(&[dead], Some("s3cret-token".into()))
        .await
        .unwrap_err();
    assert!(
        e.message.contains("no interactsh server accepted"),
        "{}",
        e.message
    );
    assert!(!e.message.contains("s3cret"));
    assert!(InteractshClient::connect(&[], None).await.is_err());
}

#[test]
fn pending_is_bounded() {
    let mut p = Pending::default();
    let i = Interaction {
        kind: InteractionKind::Http,
        remote_addr: String::new(),
        at: SystemTime::now(),
        raw: String::new(),
    };
    for n in 0..MAX_PENDING_PER_ID + 3 {
        p.push(
            "a".into(),
            Interaction {
                raw: n.to_string(),
                ..i.clone()
            },
        );
    }
    let got = p.take("a");
    assert_eq!(got.len(), MAX_PENDING_PER_ID);
    assert_eq!(got[0].raw, "3");
    for n in 0..MAX_PENDING_IDS + 1 {
        p.push(n.to_string(), i.clone());
    }
    assert_eq!(p.by_id.len(), MAX_PENDING_IDS);
    assert!(p.take("0").is_empty());
}
