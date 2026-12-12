//! API import, end to end: an OpenAPI description pointed at a local origin
//! with a base URL becomes seed flows (unsent, tagged with their
//! operation) that replay as recorded; a HAR keeps its responses; a dry run
//! records nothing; hosts outside scope are reported.

use std::path::Path;
use std::sync::{Arc, Mutex};

use oxytalon_core::import::ImportSpec;
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// An origin that answers `GET /api/v1/pets/1` and records each request line.
async fn origin(seen: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(line.clone());
                let (status, body) = if line.starts_with("GET /api/v1/pets/1 ") {
                    (200, r#"{"id":1,"name":"Rex"}"#)
                } else {
                    (404, "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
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

const SPEC: &str = r#"
openapi: 3.0.3
info: { title: Pets, version: "1" }
servers:
  - url: http://127.0.0.2:1/v1
paths:
  /pets/{petId}:
    get:
      operationId: getPet
      parameters:
        - { name: petId, in: path, required: true, schema: { type: integer } }
      responses: { "200": { description: ok } }
    delete:
      operationId: deletePet
      parameters:
        - { name: petId, in: path, required: true, schema: { type: integer } }
      responses: { "204": { description: gone } }
"#;

fn spec(base_url: Option<String>, dry_run: bool) -> ImportSpec {
    ImportSpec {
        data: SPEC.as_bytes().to_vec(),
        name: "pets.yaml".into(),
        base_url,
        include_unsafe: false,
        dry_run,
        env: Vec::new(),
    }
}

#[tokio::test]
async fn openapi_operations_become_seed_flows_that_replay() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let port = origin(seen.clone()).await;
    let e = engine(dir.path(), port);
    let base = format!("http://127.0.0.1:{port}/api/v1");

    // A dry run reports and records nothing.
    let dry = e
        .import_api(&me(), spec(Some(base.clone()), true))
        .await
        .unwrap();
    assert!(dry.import.is_none());
    assert_eq!(dry.operations.len(), 1);
    assert_eq!(
        dry.operations[0].url,
        format!("http://127.0.0.1:{port}/api/v1/pets/1")
    );
    assert_eq!(dry.skipped.len(), 1, "DELETE is opt-in");
    assert!(dry.out_of_scope.is_empty());
    assert!(e.imports().unwrap().is_empty());
    assert!(e.query_flows("", 10, None, false).unwrap().flows.is_empty());

    // Without the base URL the file's own server is outside scope: reported,
    // still recorded.
    let away = e.import_api(&me(), spec(None, false)).await.unwrap();
    assert_eq!(away.out_of_scope.len(), 1);
    assert_eq!(away.out_of_scope[0].host, "127.0.0.2:1");

    let r = e.import_api(&me(), spec(Some(base), false)).await.unwrap();
    let summary = r.import.clone().unwrap();
    assert_eq!(
        (summary.kind.as_str(), summary.operations, summary.skipped),
        ("openapi", 1, 1)
    );
    let flow_id = r.operations[0].flow_id.unwrap();

    // A seed flow: never sent, tagged with its operation.
    let f = e.get_flow(flow_id, 0, 0).unwrap();
    assert!(f.response.is_none());
    assert_eq!(f.flow.status, None);
    assert_eq!(f.flow.error, None);
    assert_eq!(f.flow.origin, me());
    assert_eq!(f.flow.hooks[0].stage, "import");
    assert_eq!(
        f.flow.hooks[0].detail.as_deref(),
        Some("pets.yaml: getPet: GET /pets/{petId}")
    );
    assert!(seen.lock().unwrap().is_empty(), "importing sends nothing");

    let listed = e.imports().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, summary.id, "newest first");
    let detail = e.import(summary.id).unwrap();
    assert_eq!(detail.operations[0].flow_id, flow_id);

    // Replay starts from it like any flow.
    let session = e
        .create_replay_session(&me(), None, ReplaySource::Flow(flow_id))
        .unwrap();
    let sent = e
        .send_replay(
            &me(),
            &session.name,
            ReplaySendOptions {
                transform: false,
                update_content_length: false,
                timeout: None,
                max_bytes: 0,
                session: None,
                settings: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(sent.flow.status, Some(200));
    let body = &sent.response.unwrap().body.data;
    assert_eq!(body, br#"{"id":1,"name":"Rex"}"#);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["GET /api/v1/pets/1 HTTP/1.1"]
    );

    let audit = e.audit(50).unwrap();
    assert_eq!(
        audit.iter().filter(|a| a.action == "import.create").count(),
        2
    );
}

#[tokio::test]
async fn har_entries_keep_their_responses() {
    let dir = tempfile::tempdir().unwrap();
    let port = origin(Arc::default()).await;
    let e = engine(dir.path(), port);
    let har = format!(
        r#"{{"log": {{"version": "1.2", "creator": {{"name": "test"}}, "entries": [
          {{"startedDateTime": "2024-05-01T10:20:30.123Z", "time": 12,
            "request": {{"method": "GET", "url": "http://127.0.0.1:{port}/account?id=7",
                         "headers": [{{"name": "Cookie", "value": "session=abc"}}]}},
            "response": {{"status": 200, "statusText": "OK",
                          "headers": [{{"name": "Content-Type", "value": "text/html"}}],
                          "content": {{"mimeType": "text/html", "text": "<p>hello</p>"}}}}}}
        ]}}}}"#
    );
    let r = e
        .import_api(
            &me(),
            ImportSpec {
                data: har.into_bytes(),
                name: "session.har".into(),
                ..ImportSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.kind, "har");
    assert_eq!(r.operations[0].status, Some(200));
    let f = e.get_flow(r.operations[0].flow_id.unwrap(), 0, 0).unwrap();
    assert_eq!(f.flow.status, Some(200));
    assert_eq!(f.flow.started_ms, 1_714_558_830_123);
    assert_eq!(f.response.unwrap().body.data, b"<p>hello</p>");
    let req = String::from_utf8(f.request.head.data).unwrap();
    assert!(req.starts_with("GET /account?id=7 HTTP/1.1\r\n"), "{req}");
    assert!(req.contains("Cookie: session=abc\r\n"), "{req}");

    // Nothing usable is an error, not an empty import.
    let err = e
        .import_api(
            &me(),
            ImportSpec {
                data: br#"{"log": {"entries": []}}"#.to_vec(),
                ..ImportSpec::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("nothing to import"), "{err}");
}
