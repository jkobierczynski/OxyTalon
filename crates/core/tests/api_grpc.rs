//! API workbench F3, end to end: `.proto` schemas imported as a `grpc`
//! model with HTTP/2 seed requests, gRPC traffic matched to methods with
//! the request fields it set, and captured messages decoded with the
//! stored schemas (or raw without them). Nothing here sends.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::apis::ApiCoverageReq;
use oxytalon_core::grpc::{GrpcDecodeReq, GrpcSchemasReq};
use oxytalon_core::import::ImportSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::json;

const HOST: &str = "grpc.acme.test";

const PROTO: &str = r#"
syntax = "proto3";
package acme.users.v1;

message GetUserRequest { string user_id = 1; bool with_roles = 2; }
message User { string id = 1; string name = 2; repeated string roles = 3; }

service Users {
  rpc GetUser(GetUserRequest) returns (User) {
    option idempotency_level = NO_SIDE_EFFECTS;
  }
  rpc DeleteUser(GetUserRequest) returns (User);
}
"#;

fn me() -> Origin {
    Origin::User("t".into())
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();
    e
}

/// `field 1 = s` (a string) as protobuf, framed.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn string_field(n: u8, s: &str) -> Vec<u8> {
    let mut out = vec![(n << 3) | 2, s.len() as u8];
    out.extend_from_slice(s.as_bytes());
    out
}

fn call(path: &str, request: Vec<u8>, response: Vec<u8>) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: HOST.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http2,
        method: "POST".into(),
        target: path.into(),
        request: CapturedMessage {
            head: format!(
                ":method: POST\r\n:scheme: https\r\n:authority: {HOST}\r\n:path: {path}\r\ncontent-type: application/grpc\r\nte: trailers\r\n\r\n"
            )
            .into_bytes(),
            body: request,
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b":status: 200\r\ncontent-type: application/grpc\r\n\r\n".to_vec(),
            body: response,
            body_truncated: false,
            trailers: b"grpc-status: 5\r\ngrpc-message: user%20gone\r\n\r\n".to_vec(),
        }),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

async fn import(e: &Arc<Engine>, dry_run: bool) -> oxytalon_core::import::ImportReport {
    e.import_api(
        &me(),
        ImportSpec {
            data: PROTO.as_bytes().to_vec(),
            name: "users.proto".into(),
            base_url: Some(format!("https://{HOST}")),
            include_unsafe: false,
            dry_run,
            env: Vec::new(),
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_proto_import_is_a_grpc_model_whose_traffic_is_decoded_and_matched() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    // A dry run stores nothing.
    let dry = import(&e, true).await;
    assert!(dry.api.is_none());
    assert!(dry.api_note.unwrap_or_default().contains("2 operations"));

    let report = import(&e, false).await;
    assert_eq!(report.kind, "grpc");
    let api = report.api.expect("a model");
    assert_eq!(api.kind, "grpc");
    let model = e.api_model(api.id).unwrap();
    assert!(model.grpc.is_some());
    assert!(model.operations[0].safe && !model.operations[1].safe);

    // Seeds are HTTP/2 calls whose body is the example message.
    let seed = report.operations[0].flow_id.expect("seed flow");
    let flow = e.get_flow(seed, 0, 0).unwrap();
    assert_eq!(flow.flow.http_version, HttpVersion::Http2);
    assert_eq!(flow.flow.path, "/acme.users.v1.Users/GetUser");
    let d = e
        .grpc_decode_json(&GrpcDecodeReq {
            flow: Some(seed),
            side: Some("request".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(d["api"], api.id, "{d}");
    let msg = &d["request"]["messages"][0]["json"];
    assert!(msg.get("userId").is_some(), "{d}");
    assert_eq!(d["request"]["type_name"], "acme.users.v1.GetUserRequest");
    assert!(d["response"].is_null());

    // A captured call: its request names the user, the response's
    // trailers carry the status.
    let mut user = string_field(1, "u-1");
    user.extend(string_field(2, "Ann"));
    let id = e
        .record_flow(call(
            "/acme.users.v1.Users/GetUser",
            frame(&string_field(1, "u-42")),
            frame(&user),
        ))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let d = e
        .grpc_decode_json(&GrpcDecodeReq {
            flow: Some(id),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        d["request"]["messages"][0]["json"],
        json!({ "userId": "u-42" }),
        "{d}"
    );
    assert_eq!(
        d["response"]["messages"][0]["json"],
        json!({ "id": "u-1", "name": "Ann" })
    );
    assert_eq!(d["response"]["status"]["code"], 5);
    assert_eq!(d["response"]["status"]["message"], "user gone");
    // Raw, without the schema.
    let raw = e
        .grpc_decode_json(&GrpcDecodeReq {
            flow: Some(id),
            side: Some("request".into()),
            raw: true,
            ..Default::default()
        })
        .unwrap();
    assert!(raw["api"].is_null());
    assert!(raw["request"]["messages"][0]["json"].is_null());
    assert!(
        raw["request"]["messages"][0]["raw_text"]
            .as_str()
            .unwrap()
            .contains("u-42")
    );
    // An inline body.
    use base64::Engine as _;
    let inline = e
        .grpc_decode_json(&GrpcDecodeReq {
            body: Some(base64::engine::general_purpose::STANDARD.encode(frame(&user))),
            path: Some("/acme.users.v1.Users/GetUser".into()),
            request: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(inline["messages"][0]["json"]["name"], "Ann", "{inline}");
    assert_eq!(inline["api"], api.id);

    // Coverage: the method is tested, with the field it set.
    let cov = e
        .api_coverage_json(&ApiCoverageReq {
            id: api.id,
            ..Default::default()
        })
        .unwrap();
    let get = cov["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "POST /acme.users.v1.Users/GetUser")
        .cloned()
        .unwrap();
    let user_id = get["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "userId")
        .cloned()
        .unwrap();
    assert_eq!(user_id["location"], "field");
    assert_eq!(user_id["seen_by"], json!(["proxy"]), "{get}");

    // The schema reads.
    let list = e.grpc_schemas_json(&GrpcSchemasReq::default()).unwrap();
    assert_eq!(list["apis"][0]["id"], api.id);
    assert_eq!(list["apis"][0]["methods"], 2);
    let one = e
        .grpc_schemas_json(&GrpcSchemasReq {
            api: Some(api.id),
            message: None,
        })
        .unwrap();
    assert_eq!(one["services"][0]["name"], "acme.users.v1.Users");
    assert_eq!(one["services"][0]["methods"][0]["safe"], true);
    let ex = e
        .grpc_schemas_json(&GrpcSchemasReq {
            api: Some(api.id),
            message: Some("acme.users.v1.User".into()),
        })
        .unwrap();
    assert!(ex["example"]["roles"].is_array(), "{ex}");
    let err = e
        .grpc_schemas_json(&GrpcSchemasReq {
            api: Some(api.id),
            message: Some("acme.Nope".into()),
        })
        .unwrap_err();
    assert!(err.message.contains("acme.Nope"));

    // Off with the module.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert!(
        e.grpc_decode_json(&GrpcDecodeReq {
            flow: Some(id),
            ..Default::default()
        })
        .is_err()
    );
    assert!(e.grpc_schemas_json(&GrpcSchemasReq::default()).is_err());
}

/// `<@grpc(type)>` turns JSON into a framed message with the stored
/// schemas, in previews and in the requests the tools send; payloads and
/// other tags go inside the JSON.
#[tokio::test]
async fn grpc_tags_encode_json_with_the_stored_schemas() {
    use oxytalon_core::transform::ExpandSpec;

    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let tagged = format!(
        ":method: POST\r\n:scheme: https\r\n:authority: {HOST}\r\n:path: /acme.users.v1.Users/GetUser\r\ncontent-type: application/grpc\r\n\r\n<@grpc(acme.users.v1.GetUserRequest)>{{\"userId\":\"<@d_base64>dTE=</@d_base64>\",\"withRoles\":true}}</@grpc>"
    );
    let expand = |e: &Arc<Engine>| {
        e.transform_expand(ExpandSpec {
            input: tagged.as_bytes().to_vec(),
            request: true,
            ..ExpandSpec::default()
        })
        .unwrap()
    };

    // No schema stored yet: the tag says where one comes from.
    let err = expand(&e).expect_err("no schemas");
    assert_eq!(err.tag.as_deref(), Some("grpc"));
    assert!(err.message.contains("grpc schema add"), "{err}");

    import(&e, false).await;
    let mut message = string_field(1, "u1");
    message.extend_from_slice(&[0x10, 0x01]);
    let want = frame(&message);
    let got = expand(&e).expect("expanded").bytes;
    assert!(got.ends_with(&want), "{got:?}");
    let head = &got[..got.len() - want.len()];
    assert!(head.ends_with(b"\r\n\r\n"));

    // A send expands the same way.
    let sent = e
        .transform_request(tagged.as_bytes())
        .unwrap()
        .expect("has tags");
    assert!(sent.sent.ends_with(&want));
    assert_eq!(sent.tagged, tagged.as_bytes());

    // A type no stored schema has, and content that is not JSON.
    let bad = e
        .transform_expand(ExpandSpec {
            input: b"<@grpc(acme.users.v1.Nope)>{}</@grpc>".to_vec(),
            ..ExpandSpec::default()
        })
        .unwrap()
        .expect_err("unknown type");
    assert!(bad.message.contains("acme.users.v1.Nope"), "{bad}");
    let bad = e
        .transform_expand(ExpandSpec {
            input: b"<@protobuf(acme.users.v1.User)>{\"id\":</@protobuf>".to_vec(),
            ..ExpandSpec::default()
        })
        .unwrap()
        .expect_err("not JSON");
    assert!(bad.message.contains("not JSON"), "{bad}");

    // With the API workbench off the schemas are not used.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert!(expand(&e).is_err());
}
