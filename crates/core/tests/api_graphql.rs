//! API workbench C1, end to end: a GraphQL schema (SDL) imported as a
//! model with an operation per root field, seed requests that pass
//! arguments as variables, and traffic to the endpoint matched by root
//! field (several per request), with the arguments it was given; root
//! fields the schema lacks are listed as unmatched.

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

const SDL: &str = r#"
type Query {
  user(id: ID!): User
  users(first: Int): [User!]!
}
type Mutation { deleteUser(id: ID!): Boolean }
type User { id: ID! name: String }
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

fn post(body: &str) -> NewFlow {
    let resp = r#"{"data":{}}"#;
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: HOST.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "POST".into(),
        target: "/graphql".into(),
        request: CapturedMessage {
            head: format!(
                "POST /graphql HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false, trailers: Vec::new(),
},
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                resp.len()
            )
            .into_bytes(),
            body: resp.as_bytes().to_vec(),
            body_truncated: false, trailers: Vec::new(),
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

async fn record(e: &Arc<Engine>, f: NewFlow) -> i64 {
    let id = e.record_flow(f).unwrap().0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    id
}

#[tokio::test]
async fn a_graphql_schema_is_a_model_and_traffic_is_matched_by_root_field() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    let report = e
        .import_api(
            &me(),
            ImportSpec {
                data: SDL.as_bytes().to_vec(),
                name: "schema.graphql".into(),
                base_url: Some(format!("https://{HOST}/graphql")),
                include_unsafe: false,
                dry_run: false,
                env: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(report.kind, "graphql");
    let api = report.api.expect("a model");
    // Every root field is an operation; mutations are not seeded.
    assert_eq!(report.operations.len(), 2);
    let model = e.api_model(api.id).unwrap();
    let keys: Vec<&str> = model.operations.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["query user", "query users", "mutation deleteUser"]);
    assert!(model.graphql.is_some());

    // Two root fields in one request, the second with an argument; a
    // batch with a mutation; a field the schema lacks; introspection.
    let both = record(
        &e,
        post(r#"{"query":"query Q($id: ID!) { user(id: $id) { id } users(first: 2) { name } }","variables":{"id":"1"}}"#),
    )
    .await;
    record(
        &e,
        post(r#"[{"query":"mutation { deleteUser(id: 9) }"},{"query":"{ secretStats }"}]"#),
    )
    .await;
    record(&e, post(r#"{"query":"{ __schema { types { name } } }"}"#)).await;

    let cov = e
        .api_coverage_json(&ApiCoverageReq {
            id: api.id,
            ..Default::default()
        })
        .unwrap();
    let t = &cov["totals"];
    assert_eq!(
        (t["operations"].as_u64(), t["tested"].as_u64()),
        (Some(3), Some(3)),
        "{cov}"
    );
    let op = |key: &str| {
        cov["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["key"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("{key} not in {cov}"))
    };
    let users = op("query users");
    let first = users["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "first")
        .cloned()
        .unwrap();
    assert_eq!(first["location"], "argument");
    assert_eq!(first["seen_by"], json!(["proxy"]));
    assert_eq!(op("mutation deleteUser")["hits"], 1);

    // One flow, two operations.
    let f = e.api_flow_json(&ApiFlowReq { flow: both }).unwrap();
    let routes: Vec<&str> = f["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["route"].as_str().unwrap())
        .collect();
    assert_eq!(routes, ["query user", "query users"], "{f}");

    let un = e
        .api_unmatched_json(&ApiUnmatchedReq {
            id: api.id,
            ..Default::default()
        })
        .unwrap();
    let routes: Vec<&str> = un["unmatched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["route"].as_str().unwrap())
        .collect();
    assert_eq!(routes, ["query secretStats"], "{un}");

    // The endpoint itself is not an undocumented endpoint.
    let findings = e
        .findings(&FindingFilter {
            source: Some("api".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.check_id != "api/undocumented-endpoint"),
        "{findings:?}"
    );
}
