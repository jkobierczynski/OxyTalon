//! API workbench A3, end to end: traffic is matched to the operations of a
//! stored model by the passive scanner (links, documented parameters,
//! conformance), routes nothing documents are listed, findings with
//! source `api` are raised, traffic captured before the import counts
//! (rematch), and deleting the model forgets its links.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::apis::{ApiCoverageReq, ApiFlowReq, ApiUnmatchedReq};
use oxytalon_core::import::ImportSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, Store};
use serde_json::json;

const HOST: &str = "api.acme.test";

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

fn flow(method: &str, target: &str, extra: &str, status: u16, body: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: HOST.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("{method} {target} HTTP/1.1\r\nHost: {HOST}\r\n{extra}\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false, trailers: Vec::new(),
},
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false, trailers: Vec::new(),
}),
        status: Some(status),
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

const SPEC: &str = r##"
openapi: 3.0.3
info: { title: Pets, version: "1" }
servers: [ { url: "https://api.acme.test/v1" } ]
components:
  securitySchemes:
    key: { type: apiKey, in: header, name: X-Key }
  schemas:
    Pet:
      type: object
      properties: { id: { type: integer }, name: { type: string } }
security: [ { key: [] } ]
paths:
  /pets:
    get:
      operationId: listPets
      security: []
      parameters:
        - { name: limit, in: query, schema: { type: integer } }
        - { name: sort, in: query, schema: { type: string } }
      responses:
        "200":
          description: ok
          content:
            application/json: { schema: { type: array, items: { $ref: "#/components/schemas/Pet" } } }
  /pets/{petId}:
    get:
      operationId: getPet
      parameters:
        - { name: petId, in: path, required: true, schema: { type: integer } }
      responses:
        "200":
          description: ok
          content:
            application/json: { schema: { $ref: "#/components/schemas/Pet" } }
  /users/me:
    get: { operationId: me, responses: { "200": { description: ok } } }
  /orders:
    get: { operationId: orders, responses: { "200": { description: ok } } }
"##;

fn import() -> ImportSpec {
    ImportSpec {
        data: SPEC.as_bytes().to_vec(),
        name: "pets.yaml".into(),
        base_url: Some(format!("https://{HOST}/v1")),
        include_unsafe: false,
        dry_run: false,
        env: Vec::new(),
    }
}

async fn record(e: &Arc<Engine>, f: NewFlow) -> i64 {
    let id = e.record_flow(f).unwrap().0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    id
}

fn op<'a>(cov: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    cov["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == key)
        .unwrap_or_else(|| panic!("{key} not in {cov}"))
}

#[tokio::test]
async fn traffic_is_matched_to_operations_with_conformance_and_unmatched_routes() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    // Captured before the model exists: matched when it is stored.
    record(
        &e,
        flow(
            "GET",
            "/v1/pets?limit=3",
            "",
            200,
            r#"[{"id":1,"name":"a"}]"#,
        ),
    )
    .await;

    let report = e.import_api(&me(), import()).await.unwrap();
    let api = report.api.expect("a model").id;
    assert_eq!(
        report.api_note.as_deref(),
        Some("matched 1 stored flow(s) to the new model")
    );

    // A pet with a field nobody documented, and a status nobody documented.
    let pet7 = record(
        &e,
        flow(
            "GET",
            "/v1/pets/7",
            "",
            200,
            r#"{"id":7,"name":"rex","ssn":"1"}"#,
        ),
    )
    .await;
    record(&e, flow("GET", "/v1/pets/8", "", 418, "{}")).await;
    // Routes the description does not have: one beside operations that
    // need a key, sent without one; one beside nothing; a documented path
    // with another method; a static file (never counted).
    let open = record(&e, flow("GET", "/v1/users/42/tokens", "", 200, "[]")).await;
    record(&e, flow("GET", "/v1/debug/vars", "", 200, "{}")).await;
    record(&e, flow("DELETE", "/v1/pets", "", 405, "")).await;
    record(&e, flow("GET", "/v1/app.js", "", 200, "x")).await;
    // Other hosts are not this API's.
    let mut other = flow("GET", "/v1/x", "", 200, "{}");
    other.host = "www.acme.test".into();
    record(&e, other).await;

    let cov = e
        .api_coverage_json(&ApiCoverageReq {
            id: api,
            ..Default::default()
        })
        .unwrap();
    let t = &cov["totals"];
    assert_eq!(
        (
            t["operations"].as_u64(),
            t["tested"].as_u64(),
            t["untested"].as_u64()
        ),
        (Some(4), Some(2), Some(2)),
        "{cov}"
    );
    assert_eq!(t["coverage_percent"], 50.0);
    let list = op(&cov, "GET /pets");
    assert_eq!(list["hits"], 1);
    let limit = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "limit")
        .unwrap();
    assert_eq!(limit["seen_by"], json!(["proxy"]));
    assert_eq!(limit["attacked"], false);
    let get = op(&cov, "GET /pets/{petId}");
    assert_eq!(get["hits"], 2);
    assert_eq!(get["statuses"], json!({"200": 1, "418": 1}));
    assert_eq!(get["conformance"]["undeclared_fields"], json!(["$.ssn"]));
    assert_eq!(get["conformance"]["undocumented_statuses"], json!([418]));
    assert_eq!(get["components"], json!({"proxy": 2}));

    let untested = e
        .api_coverage_json(&ApiCoverageReq {
            id: api,
            untested_only: true,
            ..Default::default()
        })
        .unwrap();
    let keys: Vec<&str> = untested["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["GET /orders", "GET /users/me"]);

    let un = e
        .api_unmatched_json(&ApiUnmatchedReq {
            id: api,
            ..Default::default()
        })
        .unwrap();
    let routes: Vec<(String, String)> = un["unmatched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                format!(
                    "{} {}",
                    u["method"].as_str().unwrap(),
                    u["route"].as_str().unwrap()
                ),
                u["kind"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(routes.len(), 3, "{un}");
    assert!(routes.contains(&("GET /v1/users/{id}/tokens".into(), "unmatched".into())));
    assert!(routes.contains(&("GET /v1/debug/vars".into(), "unmatched".into())));
    assert!(routes.contains(&("DELETE /pets".into(), "method".into())));

    // One flow: the operation it called, with its parameter and the
    // field nobody declared; an undocumented route; a flow of another host.
    let one = e.api_flow_json(&ApiFlowReq { flow: pet7 }).unwrap();
    let m = &one["matches"][0];
    assert_eq!(m["kind"], "operation", "{one}");
    assert_eq!(m["operation"]["key"], "GET /pets/{petId}");
    assert_eq!(m["api"]["id"], api);
    assert_eq!(m["params"], json!(["path:petId"]));
    assert_eq!(m["conformance"]["undeclared"], json!(["$.ssn"]));
    let route = e.api_flow_json(&ApiFlowReq { flow: open }).unwrap();
    assert_eq!(route["matches"][0]["kind"], "unmatched");
    assert!(route["matches"][0]["operation"].is_null());

    // Findings: the extra field (Info), and the two undocumented
    // endpoints, Medium where its siblings need a key it did not send.
    let found = e
        .findings(&FindingFilter {
            source: Some("api".into()),
            ..Default::default()
        })
        .unwrap();
    let mut got: Vec<(String, String, String)> = found
        .iter()
        .map(|f| {
            (
                f.check_id.clone(),
                f.severity.as_str().to_string(),
                f.path.clone(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "api/undocumented-endpoint".to_string(),
                "info".to_string(),
                "/v1/debug/vars".to_string()
            ),
            (
                "api/undocumented-endpoint".into(),
                "medium".into(),
                "/v1/users/{id}/tokens".into()
            ),
            (
                "api/undocumented-response-field".into(),
                "info".into(),
                "/v1/pets/{petId}".into()
            ),
        ]
    );
    assert!(found.iter().any(|f| f.evidence.flow_id == Some(open)));

    // A rematch rebuilds the same links and is audited.
    let r = e.rematch_api(&me(), api, 0).unwrap();
    assert_eq!(r["matched"], 6, "{r}");
    let again = e
        .api_coverage_json(&ApiCoverageReq {
            id: api,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(again["totals"], cov["totals"]);
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "api.rematch")
    );

    // Deleting the model forgets its links; new traffic links nowhere.
    e.delete_api(&me(), api).unwrap();
    record(&e, flow("GET", "/v1/pets", "", 200, "[]")).await;
    assert!(
        e.api_coverage_json(&ApiCoverageReq {
            id: api,
            ..Default::default()
        })
        .is_err()
    );
}
