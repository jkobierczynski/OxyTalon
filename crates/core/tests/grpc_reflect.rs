//! API workbench F3b, end to end: a gRPC server's schemas fetched with
//! server reflection over h2c and stored as a `grpc` model; a server
//! without reflection; an out-of-scope server never reached; an agent
//! held with nothing sent; the module switch.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::grpc::GrpcSchemasReq;
use oxytalon_core::grpc_reflect::{GrpcReflectReq, GrpcReflectSpec};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_grpc::reflection::{
    ErrorResponse, FileDescriptorResponse, ListServiceResponse, ServerReflectionRequest,
    ServerReflectionResponse, ServiceResponse, V1, V1ALPHA, request, response,
};
use oxytalon_grpc::{ProtoFile, Schemas};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use prost::Message as _;
use prost_types::FileDescriptorProto;
use tokio::net::TcpListener;

const COMMON: &str = r#"
syntax = "proto3";
package lab.common;
message Id { string value = 1; }
"#;

const SHOP: &str = r#"
syntax = "proto3";
package lab.shop.v1;
import "lab/common.proto";
import "google/protobuf/empty.proto";
message Item { string id = 1; string name = 2; int64 price = 3; }
service Items {
  rpc GetItem(lab.common.Id) returns (Item) {
    option idempotency_level = NO_SIDE_EFFECTS;
  }
  rpc DeleteItem(lab.common.Id) returns (google.protobuf.Empty);
}
"#;

fn me() -> Origin {
    Origin::User("t".into())
}

/// The lab's own files (the standard ones left out, as many servers do).
fn files() -> Vec<FileDescriptorProto> {
    let schemas = Schemas::compile(&[
        ProtoFile {
            name: "lab/shop/v1/shop.proto".into(),
            source: SHOP.into(),
        },
        ProtoFile {
            name: "lab/common.proto".into(),
            source: COMMON.into(),
        },
    ])
    .unwrap();
    prost_types::FileDescriptorSet::decode(schemas.descriptor_set().as_slice())
        .unwrap()
        .file
        .into_iter()
        .filter(|f| !f.name().starts_with("google/"))
        .collect()
}

fn answer(files: &[FileDescriptorProto], req: ServerReflectionRequest) -> ServerReflectionResponse {
    use request::MessageRequest as M;
    use response::MessageResponse as R;
    let not_found = |what: &str| {
        R::ErrorResponse(ErrorResponse {
            error_code: 5,
            error_message: format!("{what} not found"),
        })
    };
    let file = |f: &FileDescriptorProto| {
        R::FileDescriptorResponse(FileDescriptorResponse {
            file_descriptor_proto: vec![f.encode_to_vec()],
        })
    };
    let resp = match req.message_request.clone() {
        Some(M::ListServices(_)) => R::ListServicesResponse(ListServiceResponse {
            service: ["lab.shop.v1.Items", "grpc.reflection.v1.ServerReflection"]
                .iter()
                .map(|n| ServiceResponse {
                    name: n.to_string(),
                })
                .collect(),
        }),
        Some(M::FileContainingSymbol(s)) => {
            let pkg = s.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
            files
                .iter()
                .find(|f| f.package() == pkg)
                .map(file)
                .unwrap_or_else(|| not_found(&s))
        }
        Some(M::FileByFilename(n)) => files
            .iter()
            .find(|f| f.name() == n)
            .map(file)
            .unwrap_or_else(|| not_found(&n)),
        _ => not_found("request"),
    };
    ServerReflectionResponse {
        valid_host: String::new(),
        original_request: Some(req),
        message_response: Some(resp),
    }
}

type Seen = Arc<Mutex<Vec<String>>>;

/// An h2c gRPC server; with `reflection`, it serves `v1` reflection, else
/// answers every call UNIMPLEMENTED (a trailers-only answer).
async fn server(reflection: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let files = Arc::new(files());
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            let files = files.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(c).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let seen = seen.clone();
                    let files = files.clone();
                    tokio::spawn(async move {
                        let path = req.uri().path().to_string();
                        seen.lock().unwrap().push(path.clone());
                        let mut body = req.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            got.extend_from_slice(&chunk);
                        }
                        let served = reflection && path == V1 && got.len() >= 5;
                        if !served {
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "12")
                                .header("grpc-message", "unknown service")
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                            return;
                        }
                        let req = ServerReflectionRequest::decode(&got[5..]).unwrap();
                        let out = answer(&files, req).encode_to_vec();
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        let _ = send.send_data(oxytalon_grpc::frame::frame(0, &out).into(), false);
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn spec(port: u16) -> GrpcReflectSpec {
    GrpcReflectReq {
        url: format!("http://127.0.0.1:{port}"),
        rate: 1000.0,
        ..Default::default()
    }
    .into_spec()
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "grpc_reflect {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn reflection_fetches_the_schemas_and_stores_a_model() {
    let (port, seen) = server(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);

    // A preview sends nothing.
    let p = e.preview_grpc_reflect(&me(), &spec(port)).unwrap();
    assert_eq!(
        (p.id, p.state.as_str(), p.kind.as_str()),
        (0, "preview", "grpc_reflect")
    );
    assert!(p.message.unwrap().contains("reflection"));
    assert!(seen.lock().unwrap().is_empty());

    let j = e.start_grpc_reflect(&me(), spec(port)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let s = done.summary.clone().unwrap();
    assert_eq!(s["reflection"], "v1", "{s}");
    assert_eq!(
        s["requests"], 3,
        "list, the service's file, its import: {s}"
    );
    assert_eq!(s["methods"], 2, "{s}");
    assert_eq!(
        s["files"],
        serde_json::json!(["lab/shop/v1/shop.proto", "lab/common.proto"])
    );
    assert!(s["missing"].as_array().unwrap().is_empty(), "{s}");
    assert!(seen.lock().unwrap().iter().all(|p| p == V1));

    // The stored model: one operation per method, from reflection.
    let api = s["stored_api"].as_i64().expect("a stored model");
    let model = e.api_model(api).unwrap();
    assert_eq!(model.grpc.as_ref().unwrap().source, "reflection");
    let mut keys: Vec<_> = model.operations.iter().map(|o| o.key.clone()).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "POST /lab.shop.v1.Items/DeleteItem",
            "POST /lab.shop.v1.Items/GetItem"
        ]
    );
    let shown = e
        .grpc_schemas_json(&GrpcSchemasReq {
            api: Some(api),
            message: None,
        })
        .unwrap();
    assert!(shown.to_string().contains("lab.shop.v1.Item"), "{shown}");

    // Every request is a grpc flow of the job with a result.
    let results = e.job_results(j.id, Default::default()).unwrap();
    assert_eq!(results.results.len(), 3);
    assert!(results.results.iter().all(|r| r.flow_id.is_some()));
}

#[tokio::test]
async fn a_server_without_reflection_stores_nothing() {
    let (port, seen) = server(false).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);
    let j = e.start_grpc_reflect(&me(), spec(port)).unwrap();
    let done = wait_done(&e, j.id).await;
    let s = done.summary.unwrap();
    assert_eq!(s["requests"], 2, "v1 then v1alpha: {s}");
    assert_eq!(s["stopped"], "the server does not offer reflection");
    assert!(s.get("stored_api").is_none());
    assert_eq!(*seen.lock().unwrap(), [V1, V1ALPHA]);
    assert_eq!(e.apis_json().unwrap()["apis"], serde_json::json!([]));
}

#[tokio::test]
async fn out_of_scope_bad_specs_agents_and_the_module_switch() {
    let (port, seen) = server(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);

    // Another port is out of scope: refused, nothing reaches it.
    let (other, other_seen) = server(true).await;
    let j = e.start_grpc_reflect(&me(), spec(other)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert!(done.refused >= 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());

    // No URL, a bad URL, an unknown profile.
    for bad in [
        GrpcReflectSpec::default(),
        GrpcReflectReq {
            url: "ftp://x".into(),
            ..Default::default()
        }
        .into_spec(),
    ] {
        assert_eq!(
            e.start_grpc_reflect(&me(), bad).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
    let mut s = spec(port);
    s.session = Some(oxytalon_core::session::SessionSel::named("nobody"));
    assert!(e.start_grpc_reflect(&me(), s).is_err());

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("bot".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match e
        .perform(&agent, Action::GrpcReflectStart(Box::new(spec(port))))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "grpc_reflect.start");
    assert_eq!(held.cost, 200, "the cost is the request budget");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // The workbench off refuses it.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert_eq!(
        e.start_grpc_reflect(&me(), spec(port)).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
