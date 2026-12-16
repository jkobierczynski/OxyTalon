//! `oxytalon import` through the real binary: a dry run, an import, then
//! list and show.

use std::path::Path;
use std::process::{Command, Stdio};

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .output()
        .expect("run oxytalon");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

const SPEC: &str = r#"{
  "swagger": "2.0",
  "info": {"title": "Shop", "version": "1"},
  "host": "shop.example.com",
  "paths": {
    "/products/{id}": {
      "get": {"operationId": "getProduct",
              "parameters": [{"in": "path", "name": "id", "type": "integer"}]},
      "delete": {"operationId": "dropProduct",
                 "parameters": [{"in": "path", "name": "id", "type": "integer"}]}
    }
  }
}"#;

#[test]
fn import_cli_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let file = dir.path().join("shop.json");
    std::fs::write(&file, SPEC).unwrap();
    let file = file.to_str().unwrap();

    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "import",
            "add",
            file,
            "--base-url",
            "http://127.0.0.1:9",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["import"].is_null(), "{v}");
    assert_eq!(
        v["data"]["operations"][0]["url"],
        "http://127.0.0.1:9/products/1"
    );
    assert_eq!(
        v["data"]["skipped"][0]["label"],
        "dropProduct: DELETE /products/{id}"
    );

    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "import",
            "add",
            file,
            "--base-url",
            "http://127.0.0.1:9",
            "--include-unsafe",
        ],
    );
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["import"]["id"].as_i64().unwrap();
    assert_eq!(v["data"]["import"]["name"], "shop.json");
    assert_eq!(v["data"]["operations"].as_array().unwrap().len(), 2);
    // No engagement is open, so nothing is in scope yet.
    assert_eq!(v["data"]["out_of_scope"][0]["host"], "127.0.0.1:9");

    let (code, v) = oxy(&p, &["--oneshot", "import", "list"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["imports"][0]["id"], id);
    assert_eq!(v["data"]["imports"][0]["kind"], "swagger");

    let (code, v) = oxy(&p, &["--oneshot", "import", "show", &id.to_string()]);
    assert_eq!(code, 0, "{v}");
    let ops = v["data"]["operations"].as_array().unwrap();
    assert_eq!(ops[1]["operation"], "dropProduct: DELETE /products/{id}");
    let flow = ops[0]["flow_id"].as_i64().unwrap();

    let (code, v) = oxy(&p, &["--oneshot", "flows", "show", &flow.to_string()]);
    assert_eq!(code, 0, "{v}");
    assert!(v.to_string().contains("GET /products/1 HTTP/1.1"), "{v}");

    // The import stored its API model (module `api`, on by default).
    let (code, v) = oxy(&p, &["--oneshot", "api", "list"]);
    assert_eq!(code, 0, "{v}");
    let api = &v["data"]["apis"][0];
    assert_eq!(api["api"]["kind"], "swagger");
    assert_eq!(api["api"]["import_id"], id);
    assert_eq!(api["api"]["operations"], 2);
    assert_eq!(api["servers"][0]["host"], "127.0.0.1");
    let api_id = api["api"]["id"].as_i64().unwrap().to_string();
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "show",
            &api_id,
            "--operation",
            "getProduct",
        ],
    );
    assert_eq!(code, 0, "{v}");
    let ops = v["data"]["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["key"], "GET /products/{id}");
    assert_eq!(ops[0]["seed_flow_id"], flow);
    let (code, v) = oxy(&p, &["--oneshot", "api", "show", &api_id, "--model"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["model"]["title"], "Shop");
    // Coverage: nothing has called the operations yet (seeds have no
    // response), so all are untested; the CSV has a row each.
    let (code, v) = oxy(&p, &["--oneshot", "api", "coverage", &api_id]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["totals"]["operations"], 2, "{v}");
    assert_eq!(v["data"]["totals"]["tested"], 0, "{v}");
    let (code, v) = oxy(&p, &["--oneshot", "api", "coverage", &api_id, "--untested"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["operations"].as_array().unwrap().len(), 2);
    let (code, v) = oxy(&p, &["--oneshot", "api", "unmatched", &api_id]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["unmatched"], serde_json::json!([]), "{v}");
    let (code, v) = oxy(&p, &["--oneshot", "api", "rematch", &api_id]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["api"].as_i64(), api_id.parse().ok(), "{v}");
    // The seed request has no response, so it called nothing yet.
    let (code, v) = oxy(&p, &["--oneshot", "api", "flow", &flow.to_string()]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["matches"], serde_json::json!([]), "{v}");
    // Probing for undocumented endpoints: a preview sends nothing.
    let (code, v) = oxy(
        &p,
        &["--oneshot", "api", "undocumented", &api_id, "--dry-run"],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "api_undocumented", "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["id"], 0, "{v}");
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "undocumented",
            &api_id,
            "--kind",
            "nope",
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "an unknown kind is refused: {v}");
    // A GraphQL scan: a preview sends nothing; an unknown check is refused.
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "graphql-scan",
            "--endpoint",
            "http://127.0.0.1:9/graphql",
            "--mutation-authz",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "graphql_scan", "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert!(
        v["data"]["message"].as_str().unwrap().contains("OPT-IN"),
        "{v}"
    );
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "graphql-scan",
            "--endpoint",
            "http://127.0.0.1:9/graphql",
            "--check",
            "nope",
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "an unknown check is refused: {v}");
    let csv = dir.path().join("coverage.csv");
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "export-coverage",
            &api_id,
            "--out",
            csv.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{v}");
    let text = std::fs::read_to_string(&csv).unwrap();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(
        text.contains("GET /products/{id},GET,/products/{id},getProduct"),
        "{text}"
    );

    // Authorization matrix: policy set/show/mark/clear and a dry run.
    let policy_file = dir.path().join("policy.json");
    std::fs::write(
        &policy_file,
        r#"{"identities":[{"name":"unauthenticated"}],"rules":[{"path":"/products/*","allow":["authenticated"]}]}"#,
    )
    .unwrap();
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "authz",
            "policy",
            "set",
            &api_id,
            "--file",
            policy_file.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["saved"], true, "{v}");
    assert_eq!(v["data"]["identities"][0], "unauthenticated", "{v}");
    let op = &v["data"]["operations"][0];
    assert_eq!(op["key"], "GET /products/{id}");
    assert_eq!(op["expected"]["unauthenticated"]["expect"], "deny", "{v}");
    let (code, v) = oxy(
        &p,
        &["--oneshot", "api", "authz", "policy", "show", &api_id],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["saved"], true, "{v}");
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "authz",
            "policy",
            "mark",
            &api_id,
            "GET /products/{id}",
            "unauthenticated",
            "allow",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["policy"]["marks"][0]["allow"], true, "{v}");
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "api",
            "authz",
            "run",
            &api_id,
            "--identity",
            "unauthenticated",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "api_authz", "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["id"], 0, "{v}");
    let (code, v) = oxy(
        &p,
        &["--oneshot", "api", "authz", "policy", "clear", &api_id],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["saved"], false, "{v}");
    let (code, v) = oxy(
        &p,
        &["--oneshot", "api", "authz", "policy", "show", &api_id],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["saved"], false, "{v}");

    let (code, v) = oxy(&p, &["--oneshot", "api", "rm", &api_id]);
    assert_eq!(code, 0, "{v}");
    let (code, v) = oxy(&p, &["--oneshot", "api", "show", &api_id]);
    assert_ne!(code, 0, "{v}");

    // Not an API description.
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{\"x\": 1}").unwrap();
    let (code, v) = oxy(&p, &["--oneshot", "import", "add", bad.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(v.to_string().contains("not a HAR"), "{v}");
}

#[test]
fn postman_import_cli_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let collection = dir.path().join("lab.json");
    std::fs::write(
        &collection,
        r#"{
      "info": { "name": "Lab", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
      "variable": [{ "key": "token", "value": "collection-token" }],
      "item": [
        { "name": "Admin panel", "request": { "method": "GET", "url": "{{base}}/admin?AdmId={{id}}" } },
        { "name": "Delete", "request": { "method": "DELETE", "url": "{{base}}/user/1" } }
      ]
    }"#,
    )
    .unwrap();
    let env = dir.path().join("env.json");
    std::fs::write(
        &env,
        r#"{"values": [{"key": "base", "value": "http://127.0.0.1:9"},
                        {"key": "id", "value": "42"}]}"#,
    )
    .unwrap();
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "import",
            "add",
            collection.to_str().unwrap(),
            "--env",
            env.to_str().unwrap(),
            "--base-url",
            "http://127.0.0.1:9",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "postman");
    assert_eq!(v["data"]["title"], "Lab");
    let ops = v["data"]["operations"].as_array().unwrap();
    assert_eq!(
        ops.len(),
        1,
        "{}",
        serde_json::to_string(&v["data"]).unwrap()
    );
    assert_eq!(ops[0]["url"], "http://127.0.0.1:9/admin?AdmId=42");
    assert!(
        v["data"]["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["label"] == "Delete")
    );

    // With --include-unsafe the DELETE is kept, and the collection kind is
    // listed.
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "import",
            "add",
            collection.to_str().unwrap(),
            "--env",
            env.to_str().unwrap(),
            "--base-url",
            "http://127.0.0.1:9",
            "--include-unsafe",
        ],
    );
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["import"]["id"].as_i64().unwrap();
    assert_eq!(v["data"]["operations"].as_array().unwrap().len(), 2);
    let (code, v) = oxy(&p, &["--oneshot", "import", "show", &id.to_string()]);
    assert_eq!(code, 0, "{v}");
    let ops = v["data"]["operations"].as_array().unwrap();
    assert!(
        ops.iter()
            .any(|o| o["operation"].as_str().unwrap().contains("DELETE"))
    );
}

#[test]
fn api_infer_cli_reports_no_traffic() {
    // With no captured traffic, `api infer` fails cleanly through the whole
    // RPC path (the model building itself is covered by the core tests).
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let (code, v) = oxy(&p, &["--oneshot", "api", "infer"]);
    assert_ne!(code, 0, "{v}");
    assert!(
        v.to_string().contains("no in-scope captured traffic"),
        "{v}"
    );
}

#[test]
fn grpc_schema_cli_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let protos = dir.path().join("protos");
    std::fs::create_dir_all(protos.join("demo/common")).unwrap();
    std::fs::write(
        protos.join("demo/common/ids.proto"),
        "syntax = \"proto3\";\npackage demo.common;\nmessage Id { string value = 1; }\n",
    )
    .unwrap();
    let svc = protos.join("demo/things.proto");
    std::fs::write(
        &svc,
        "syntax = \"proto3\";\npackage demo;\nimport \"demo/common/ids.proto\";\nmessage Thing { string name = 1; int32 size = 2; }\nservice Things {\n  rpc Get(demo.common.Id) returns (Thing) { option idempotency_level = NO_SIDE_EFFECTS; }\n}\n",
    )
    .unwrap();
    let svc = svc.to_str().unwrap();
    let root = protos.to_str().unwrap();

    // Without the import path, the import is not found.
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "grpc",
            "schema",
            "add",
            svc,
            "--base-url",
            "http://127.0.0.1:9",
        ],
    );
    assert_ne!(code, 0);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("demo/common/ids.proto"),
        "{v}"
    );

    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "grpc",
            "schema",
            "add",
            svc,
            "-I",
            root,
            "--base-url",
            "http://127.0.0.1:9",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "grpc");
    let api = v["data"]["api_id"].as_i64().expect("api id");
    let seed = v["data"]["operations"][0]["flow_id"]
        .as_i64()
        .expect("seed");

    let (code, v) = oxy(&p, &["--oneshot", "grpc", "schema", "list"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["apis"][0]["files"],
        serde_json::json!(["demo/things.proto", "demo/common/ids.proto"])
    );

    let (code, v) = oxy(
        &p,
        &["--oneshot", "grpc", "schema", "show", &api.to_string()],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["services"][0]["methods"][0]["path"],
        "/demo.Things/Get"
    );
    let (_, v) = oxy(
        &p,
        &[
            "--oneshot",
            "grpc",
            "schema",
            "show",
            &api.to_string(),
            "--message",
            "demo.Thing",
        ],
    );
    assert_eq!(v["data"]["example"]["name"], "example", "{v}");

    // The seed's request, decoded with the stored schema.
    let (code, v) = oxy(
        &p,
        &["--oneshot", "grpc", "decode", "--flow", &seed.to_string()],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["request"]["messages"][0]["json"],
        serde_json::json!({ "value": "example" })
    );

    // Server reflection, previewed: nothing is sent.
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "grpc",
            "reflect",
            "http://127.0.0.1:9",
            "--max-requests",
            "20",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["kind"], "grpc_reflect", "{v}");
    assert_eq!(v["data"]["state"], "preview", "{v}");
    assert_eq!(v["data"]["total"], 20, "{v}");

    // A body from a file, raw: field 1 = "hi".
    let body = dir.path().join("body.bin");
    std::fs::write(&body, [0u8, 0, 0, 0, 4, 0x0a, 2, b'h', b'i']).unwrap();
    let (code, v) = oxy(
        &p,
        &[
            "--oneshot",
            "grpc",
            "decode",
            "--body",
            body.to_str().unwrap(),
            "--raw",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert!(
        v["data"]["messages"][0]["raw_text"]
            .as_str()
            .unwrap()
            .contains("hi"),
        "{v}"
    );
}
