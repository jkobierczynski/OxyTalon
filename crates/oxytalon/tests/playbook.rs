//! `oxytalon playbook ...` end to end: list the built-in playbooks and
//! preview the new-target sweep (a dry run starts nothing, so no browser or
//! live origin is needed).

use std::path::Path;
use std::process::{Command, Stdio};

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn playbook_templates_and_preview_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope =
        serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32","ports":["1-65535"]}]}"#).unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "lab", scope)
        .unwrap();
    let server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..250 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // The catalogue lists the new-target sweep with its step chain.
    let (code, v) = oxy(&p, &["playbook", "templates"]);
    assert_eq!(code, 0, "templates: {v}");
    let sweep = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "new-target-sweep")
        .expect("new-target-sweep listed");
    let steps: Vec<&str> = sweep["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(
        steps,
        [
            "browser crawl",
            "source-map fetch",
            "discovery",
            "param mine",
            "active scan",
            "report"
        ]
    );

    // Running it by name with --dry-run previews the six steps and starts
    // nothing (id 0, state preview).
    let (code, v) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--template",
            "new-target-sweep",
            "--seed",
            "http://127.0.0.1:9/",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "run --dry-run: {v}");
    let job = &v["data"];
    assert_eq!(job["id"], 0);
    assert_eq!(job["state"], "preview");
    let config: serde_json::Value =
        serde_json::from_str(job["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(config["steps"].as_array().unwrap().len(), 6);
    assert_eq!(config["name"], "new-target-sweep");

    // A run with neither a template nor steps is refused by the CLI.
    let (code, _) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--seed",
            "http://127.0.0.1:9/",
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "a run with no template and no steps must fail");

    // The api-assessment template is listed with its API chain.
    let (code, v) = oxy(&p, &["playbook", "templates"]);
    assert_eq!(code, 0, "templates: {v}");
    let api = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "api-assessment")
        .expect("api-assessment listed");
    let api_steps: Vec<&str> = api["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(
        api_steps,
        [
            "api coverage",
            "api undocumented",
            "api authz matrix",
            "active scan",
            "report"
        ]
    );

    // An api-* step with no --api model is refused.
    let (code, _) = oxy(
        &p,
        &["playbook", "run", "--step", "api-rematch", "--dry-run"],
    );
    assert_ne!(code, 0, "an api step with no --api must fail");

    // The multi-role-access template is listed with the crawl-infer-authz chain.
    let (code, v) = oxy(&p, &["playbook", "templates"]);
    assert_eq!(code, 0, "templates: {v}");
    let roles = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "multi-role-access")
        .expect("multi-role-access listed");
    let role_steps: Vec<&str> = roles["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(
        role_steps,
        [
            "crawl as each role",
            "infer API model",
            "api authz matrix",
            "report"
        ]
    );

    // It previews with two --identity roles, four steps, nothing started.
    let (code, v) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--template",
            "multi-role-access",
            "--seed",
            "http://127.0.0.1:9/",
            "--identity",
            "alice",
            "--identity",
            "bob",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "multi-role run --dry-run: {v}");
    let job = &v["data"];
    assert_eq!(job["id"], 0);
    assert_eq!(job["state"], "preview");
    let config: serde_json::Value =
        serde_json::from_str(job["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(config["steps"].as_array().unwrap().len(), 4);
    assert_eq!(config["identities"], serde_json::json!(["alice", "bob"]));

    // The crawl-as-each-role template without --identity is refused.
    let (code, _) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--template",
            "multi-role-access",
            "--seed",
            "http://127.0.0.1:9/",
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "multi-role with no --identity must fail");

    // The infrastructure-sweep template is listed with the smuggler, cache-key
    // and host-header chain.
    let (code, v) = oxy(&p, &["playbook", "templates"]);
    assert_eq!(code, 0, "templates: {v}");
    let infra = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "infrastructure-sweep")
        .expect("infrastructure-sweep listed");
    let infra_steps: Vec<&str> = infra["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(
        infra_steps,
        [
            "request smuggling",
            "param mine",
            "host-header checks",
            "report"
        ]
    );

    // It previews by name: four steps, nothing started.
    let (code, v) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--template",
            "infrastructure-sweep",
            "--seed",
            "http://127.0.0.1:9/",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "infrastructure-sweep run --dry-run: {v}");
    let job = &v["data"];
    assert_eq!(job["id"], 0);
    assert_eq!(job["state"], "preview");
    let config: serde_json::Value =
        serde_json::from_str(job["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(config["steps"].as_array().unwrap().len(), 4);

    // The new step names work spelled out, too.
    let (code, v) = oxy(
        &p,
        &[
            "playbook",
            "run",
            "--step",
            "smuggle",
            "--step",
            "host-header",
            "--seed",
            "http://127.0.0.1:9/",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "explicit smuggle/host-header steps: {v}");
    let config: serde_json::Value =
        serde_json::from_str(v["data"]["config_json"].as_str().unwrap()).unwrap();
    let names: Vec<&str> = config["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["step"].as_str())
        .collect();
    // A report step is appended unless --no-report.
    assert_eq!(names, ["request smuggling", "host-header checks", "report"]);

    server.abort();
}
