//! A chain built from captured flows, run against a lab whose tokens and
//! cookies are new on every visit: the captured values are refused, the
//! ones the chain reads on the way are accepted.

use std::path::Path;
use std::sync::{Arc, Mutex};

use oxytalon_core::workflow_chain::ChainReq;
use oxytalon_core::workflows::WorkflowRunSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use oxytalon_workflow::RunStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// `/form` sets a session cookie and shows a form token, `/login` wants
/// both and answers with an access token, `/api/me` wants that one. Every
/// value is good for the newest visit only.
async fn origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let mut visit = 100;
        while let Ok((mut c, _)) = l.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let text = loop {
                match c.read(&mut chunk).await {
                    Ok(0) | Err(_) => break String::from_utf8_lossy(&buf).into_owned(),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
                let t = String::from_utf8_lossy(&buf).into_owned();
                let Some((head, body)) = t.split_once("\r\n\r\n") else {
                    continue;
                };
                let want = head
                    .to_lowercase()
                    .split("content-length: ")
                    .nth(1)
                    .and_then(|r| r.lines().next()?.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= want {
                    break t;
                }
            };
            log.lock().unwrap().push(text.clone());
            let (status, extra, body) = if text.starts_with("GET /form ") {
                visit += 1;
                (
                    200,
                    format!("Set-Cookie: sid=session-{visit}; Path=/\r\n"),
                    format!(
                        "<form><input type=hidden name=csrf value=\"form+token/{visit}\"></form>"
                    ),
                )
            } else if text.starts_with("POST /login ") {
                if text.contains(&format!("sid=session-{visit}"))
                    && text.ends_with(&format!("csrf=form%2Btoken%2F{visit}"))
                {
                    (
                        200,
                        String::new(),
                        format!(r#"{{"auth":{{"access_token":"access-token-{visit}"}}}}"#),
                    )
                } else {
                    (403, String::new(), "stale".into())
                }
            } else if text.contains(&format!("Bearer access-token-{visit}\r\n")) {
                (200, String::new(), "welcome ann".into())
            } else {
                (401, String::new(), "no".into())
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = c.write_all(resp.as_bytes()).await;
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn message(text: &str) -> CapturedMessage {
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    CapturedMessage {
        head: format!("{head}\r\n\r\n").into_bytes(),
        body: body.as_bytes().to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    }
}

fn record(e: &Engine, port: u16, version: HttpVersion, req: &str, resp: &str) -> i64 {
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Http,
        host: "127.0.0.1".into(),
        port,
        ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
        http_version: version,
        method: "GET".into(),
        target: "/".into(),
        request: message(req),
        response: Some(message(resp)),
        status: Some(200),
        started_ms: 1,
        ttfb_ms: Some(1),
        duration_ms: Some(1),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

/// The three requests as a browser made them earlier, on visit 7.
fn captured(e: &Engine, port: u16) -> Vec<i64> {
    vec![
        // As a proxy gets it: an absolute target.
        record(
            e,
            port,
            HttpVersion::Http11,
            &format!(
                "GET http://127.0.0.1:{port}/form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: theme=dark\r\nIf-None-Match: \"x\"\r\n\r\n"
            ),
            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=session-7; Path=/\r\n\r\n<form><input type=hidden name=csrf value=\"form+token/7\"></form>",
        ),
        // Chunked: the chain sends it with a length.
        record(
            e,
            port,
            HttpVersion::Http11,
            &format!(
                "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: theme=dark; sid=session-7\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n1e\r\nuser=ann&csrf=form%2Btoken%2F7\r\n0\r\n\r\n"
            ),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"auth\":{\"access_token\":\"access-token-7\"}}",
        ),
        record(
            e,
            port,
            HttpVersion::Http2,
            &format!(
                ":method: GET\r\n:scheme: http\r\n:authority: 127.0.0.1:{port}\r\n:path: /api/me\r\ncookie: theme=dark\r\ncookie: sid=session-7\r\nauthorization: Bearer access-token-7\r\n\r\n"
            ),
            ":status: 200\r\n\r\nwelcome ann",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_from_flows_carries_fresh_values_from_step_to_step() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let flows = captured(&e, port);

    let chain = e
        .chain_from_flows(&ChainReq {
            flows: flows.clone(),
            name: "login".into(),
        })
        .unwrap();
    // Building sends and saves nothing.
    assert!(seen.lock().unwrap().is_empty());
    assert!(e.workflows().unwrap().is_empty());
    assert_eq!(chain.links.len(), 2, "{:#?}", chain.links);
    assert_eq!((chain.links[0].from, chain.links[0].to), (1, 2));
    assert_eq!((chain.links[1].from, chain.links[1].to), (2, 3));
    assert!(chain.workflow.cookies);
    assert!(
        chain.notes.iter().any(|n| n.contains("HTTP/2")),
        "{:?}",
        chain.notes
    );

    // Saved and run like any workflow, twice: the values are never kept.
    e.save_workflow(&me(), &chain.workflow).unwrap();
    for visit in [101, 102] {
        let run = e
            .run_workflow(
                &me(),
                WorkflowRunSpec {
                    workflow: Some("login".into()),
                    ..WorkflowRunSpec::default()
                },
            )
            .await
            .unwrap();
        let sent = seen.lock().unwrap().split_off(0);
        assert_eq!(
            run.report.status,
            RunStatus::Completed,
            "{:?}\n{sent:#?}",
            run.report
        );
        let status: Vec<_> = run.report.sends.iter().map(|s| s.status).collect();
        assert_eq!(status, [Some(200); 3], "{sent:#?}");
        assert!(sent[0].starts_with("GET /form HTTP/1.1\r\n"), "{sent:#?}");
        assert!(
            sent[1].contains(&format!("sid=session-{visit}")),
            "{sent:#?}"
        );
        assert!(sent[1].contains("theme=dark"), "{sent:#?}");
        assert!(!sent[1].to_lowercase().contains("chunked"), "{sent:#?}");
        assert!(sent.iter().all(|s| !s.contains("-7")), "{sent:#?}");
    }

    // Without the links the lab refuses the captured values.
    let alone = e
        .chain_from_flows(&ChainReq {
            flows: vec![flows[2]],
            name: String::new(),
        })
        .unwrap();
    assert_eq!(alone.workflow.name, "chain");
    let run = e
        .run_workflow(
            &me(),
            WorkflowRunSpec {
                definition: Some(serde_json::to_value(alone.workflow).unwrap()),
                ..WorkflowRunSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run.report.sends[0].status, Some(401));
}

#[tokio::test]
async fn bad_chain_requests_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), 1);
    let ask = |flows: Vec<i64>| {
        e.chain_from_flows(&ChainReq {
            flows,
            name: String::new(),
        })
    };
    assert!(ask(vec![]).is_err());
    assert!(ask(vec![99]).is_err());
    assert!(ask(vec![1; 31]).unwrap_err().message.contains("at most 30"));
}
