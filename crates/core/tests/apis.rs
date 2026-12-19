//! API workbench A2, end to end: an OpenAPI import stores the API model
//! with one row per operation naming the request the import built; the
//! model reads back over the engine's JSON reads; it is a scan target
//! (active, smuggle and template scans take its seed flows or its servers);
//! deleting it is audited and held for an agent; with the module off the
//! import still works and says why no model was stored.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::agent::{Action, Outcome, Performed};
use oxytalon_core::apis::{ApiFilter, GetApiReq};
use oxytalon_core::import::ImportSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32","ports":["9"]}]}"#).unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

const SPEC: &str = r##"
openapi: 3.0.3
info: { title: Pets, version: "2.1" }
servers:
  - url: https://pets.example.com/v1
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
      tags: [pets]
      security: []
      responses: { "200": { description: ok } }
    post:
      operationId: addPet
      tags: [pets]
      requestBody:
        content:
          application/json: { schema: { $ref: "#/components/schemas/Pet" } }
      responses: { "201": { description: made } }
  /pets/{petId}:
    get:
      operationId: getPet
      tags: [pets]
      parameters:
        - { name: petId, in: path, required: true, schema: { type: integer } }
      responses:
        "200":
          description: ok
          content:
            application/json: { schema: { $ref: "#/components/schemas/Pet" } }
    delete:
      operationId: deletePet
      parameters:
        - { name: petId, in: path, required: true, schema: { type: integer } }
      responses: { "204": { description: gone } }
  /users/me:
    get:
      operationId: me
      tags: [users]
      responses: { "200": { description: ok } }
"##;

fn spec(dry_run: bool) -> ImportSpec {
    ImportSpec {
        data: SPEC.as_bytes().to_vec(),
        name: "pets.yaml".into(),
        base_url: Some("http://127.0.0.1:9".into()),
        include_unsafe: false,
        dry_run,
        env: Vec::new(),
    }
}

fn api_target(api: i64, filter: ApiFilter) -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Api { api, filter },
        policy: Default::default(),
        points: Default::default(),
        limits: ActiveLimits::default(),
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    }
}

#[tokio::test]
async fn an_openapi_import_stores_its_model_as_a_scan_target() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    // A dry run stores nothing but says what it would.
    let dry = e.import_api(&me(), spec(true)).await.unwrap();
    assert!(dry.api.is_none());
    assert_eq!(
        dry.api_note.as_deref(),
        Some("would store an API model with 5 operations")
    );
    assert_eq!(e.apis_json().unwrap()["apis"], serde_json::json!([]));

    let report = e.import_api(&me(), spec(false)).await.unwrap();
    let api = report.api.clone().expect("a model is stored");
    // The import skips DELETE (PUT, PATCH and DELETE need include_unsafe),
    // so four operations got a request.
    assert_eq!((api.operations, api.seeded), (5, 4));
    assert_eq!(api.kind, "openapi");
    assert_eq!((api.title.as_str(), api.version.as_str()), ("Pets", "2.1"));
    assert_eq!(api.import_id, report.import.as_ref().map(|i| i.id));

    // Reads: the list with servers (the base URL replaced the file's), and
    // one model with operations naming their seed flows.
    let list = e.apis_json().unwrap();
    assert_eq!(list["apis"][0]["api"]["id"], api.id);
    assert_eq!(list["apis"][0]["servers"][0]["host"], "127.0.0.1");
    assert_eq!(list["apis"][0]["servers"][0]["base_path"], "/v1");
    let one = e
        .api_json(&GetApiReq {
            id: api.id,
            model: true,
            filter: None,
        })
        .unwrap();
    assert_eq!(one["security_schemes"], serde_json::json!(["key"]));
    let ops = one["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 5);
    let by_key = |k: &str| ops.iter().find(|o| o["key"] == k).unwrap().clone();
    let get_pet = by_key("GET /pets/{petId}");
    let seeded = report
        .operations
        .iter()
        .find(|o| o.operation.starts_with("getPet"))
        .unwrap()
        .flow_id;
    assert_eq!(get_pet["seed_flow_id"].as_i64(), seeded);
    assert_eq!(get_pet["auth"], "required");
    assert_eq!(by_key("GET /pets")["auth"], "public");
    assert!(by_key("DELETE /pets/{petId}")["seed_flow_id"].is_null());
    assert_eq!(by_key("DELETE /pets/{petId}")["safe"], false);
    assert!(one["model"]["schemas"]["Pet"].is_object());
    let tagged = e
        .api_json(&GetApiReq {
            id: api.id,
            model: false,
            filter: Some(ApiFilter {
                tags: vec!["users".into()],
                ..ApiFilter::default()
            }),
        })
        .unwrap();
    assert_eq!(tagged["operations"].as_array().unwrap().len(), 1);
    assert!(tagged.get("model").is_none());

    // A scan target: the seed flows of the operations the filter keeps,
    // safe ones unless unsafe ones are included (POST /pets).
    let all = e.api_flow_ids(api.id, &ApiFilter::default()).unwrap();
    assert_eq!(all.len(), 3);
    let with_unsafe = ApiFilter {
        include_unsafe: true,
        ..ApiFilter::default()
    };
    assert_eq!(e.api_flow_ids(api.id, &with_unsafe).unwrap().len(), 4);
    let prepared = e
        .prepare_active(&api_target(
            api.id,
            ApiFilter {
                path: "/pets*".into(),
                ..ApiFilter::default()
            },
        ))
        .unwrap();
    let mut targets: Vec<String> = prepared
        .targets
        .iter()
        .map(|t| {
            String::from_utf8_lossy(&t.request)
                .lines()
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    targets.sort();
    assert_eq!(
        targets,
        ["GET /v1/pets HTTP/1.1", "GET /v1/pets/1 HTTP/1.1"]
    );
    // Smuggle scans resolve the same way.
    let smuggle = oxytalon_core::smuggle::SmuggleSpec {
        targets: ActiveTargetSel::Api {
            api: api.id,
            filter: ApiFilter {
                operations: vec!["me".into()],
                ..ApiFilter::default()
            },
        },
        ..Default::default()
    };
    assert_eq!(e.prepare_smuggle(&smuggle).unwrap().targets.len(), 1);
    // Unsafe operations have no request to scan; a filter that keeps
    // nothing says why.
    let err = e
        .api_flow_ids(
            api.id,
            &ApiFilter {
                operations: vec!["deletePet".into()],
                include_unsafe: true,
                ..ApiFilter::default()
            },
        )
        .unwrap_err();
    assert!(err.message.contains("have no request"), "{}", err.message);
    let err = e
        .api_flow_ids(
            api.id,
            &ApiFilter {
                operations: vec!["deletePet".into()],
                ..ApiFilter::default()
            },
        )
        .unwrap_err();
    assert!(err.message.contains("unsafe operations"), "{}", err.message);
    // Template scans take the servers' base URLs.
    assert_eq!(e.api_base_urls(api.id).unwrap(), ["http://127.0.0.1:9/v1/"]);

    // Deleting: an agent is held for approval under the default policy,
    // a person deletes at once; the import and its flows stay.
    let held = e
        .perform(&bot(), Action::ApiDelete { id: api.id })
        .await
        .unwrap();
    let Performed::Pending(a) = held else {
        panic!("an agent's delete is held");
    };
    assert!(
        a.summary.contains("delete stored API model"),
        "{}",
        a.summary
    );
    let Performed::Done(Outcome::ApiDeleted(gone)) = e
        .perform(&me(), Action::ApiDelete { id: api.id })
        .await
        .unwrap()
    else {
        panic!("a person deletes");
    };
    assert_eq!(gone.id, api.id);
    assert_eq!(
        e.api_flow_ids(api.id, &ApiFilter::default())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let import = e.import(report.import.unwrap().id).unwrap();
    assert_eq!(import.operations.len(), 4);
    let audit = e.audit(200).unwrap();
    for action in ["api.create", "api.delete"] {
        assert!(audit.iter().any(|a| a.action == action), "{action}");
    }
}

#[tokio::test]
async fn with_the_module_off_imports_still_work_without_a_model() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_module_enabled(&me(), "api", false).unwrap();
    let report = e.import_api(&me(), spec(false)).await.unwrap();
    assert!(report.import.is_some());
    assert!(report.api.is_none());
    assert!(
        report
            .api_note
            .as_deref()
            .unwrap()
            .contains("api module is off"),
        "{:?}",
        report.api_note
    );
    assert_eq!(e.apis_json().unwrap_err().code, ErrorCode::PermissionDenied);
    let Err(err) = e.prepare_active(&api_target(1, ApiFilter::default())) else {
        panic!("the api module is off");
    };
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // A HAR or Postman import has no model and no note.
    e.set_module_enabled(&me(), "api", true).unwrap();
    let har = r#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2024-05-01T10:00:00Z","time":1,
        "request":{"method":"GET","url":"http://127.0.0.1:9/x","httpVersion":"HTTP/1.1","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},
        "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":0,"mimeType":"text/plain"},"redirectURL":"","headersSize":-1,"bodySize":0},
        "cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}"#;
    let r = e
        .import_api(
            &me(),
            ImportSpec {
                data: har.as_bytes().to_vec(),
                name: "x.har".into(),
                ..ImportSpec::default()
            },
        )
        .await
        .unwrap();
    assert!(r.api.is_none() && r.api_note.is_none());
}
