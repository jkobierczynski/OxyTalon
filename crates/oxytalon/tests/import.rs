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

    // Not an API description.
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{\"x\": 1}").unwrap();
    let (code, v) = oxy(&p, &["--oneshot", "import", "add", bad.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(v.to_string().contains("not a HAR"), "{v}");
}
