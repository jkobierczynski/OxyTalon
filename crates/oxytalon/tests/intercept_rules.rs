//! `oxytalon intercept rules` against a live daemon: the default tables,
//! adding, editing, moving, disabling and removing rows, a bad row refused,
//! the start-up mode, the queue edit fixes, and reset.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;

/// Run the CLI with stdout in a file, not a pipe (see cli.rs).
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out_path = project.join(format!("out-{}.txt", std::process::id()));
    let stdout = std::fs::File::create(&out_path).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdout(stdout)
        .status()
        .expect("run oxytalon");
    let text = std::fs::read_to_string(&out_path).unwrap();
    let json = serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
    (status.code().unwrap_or(-1), json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interception_rules_from_the_cli() {
    // Short: Unix socket paths are limited to about 100 bytes.
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let run = |args: &[&str]| {
        let p = p.clone();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        async move {
            tokio::task::spawn_blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
            .unwrap()
        }
    };

    let (code, out) = run(&["intercept", "rules", "list"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["defaults"], true);
    assert_eq!(
        out["data"]["rules"]["request"][0]["field"],
        "file_extension"
    );

    // Add a row at the top, edit it, move it down, switch it off.
    let (code, out) = run(&[
        "intercept",
        "rules",
        "add",
        "--request",
        "domain",
        r"\.acme\.test$",
        "--at",
        "1",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    let req = &out["data"]["rules"]["request"];
    assert_eq!(req[0]["field"], "domain");
    assert_eq!(req.as_array().unwrap().len(), 4);
    let (code, out) = run(&[
        "intercept",
        "rules",
        "edit",
        "--request",
        "1",
        "--negate",
        "true",
        "--join",
        "or",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["request"][0]["negate"], true);
    let (code, out) = run(&["intercept", "rules", "move", "--request", "1", "--to", "2"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["request"][1]["field"], "domain");
    let (code, out) = run(&["intercept", "rules", "disable", "--request", "2"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["request"][1]["enabled"], false);
    assert_eq!(out["data"]["defaults"], false);

    // A response-only field in the request table is refused by the daemon.
    let (code, out) = run(&["intercept", "rules", "add", "--request", "status", "200"]).await;
    assert_ne!(code, 0, "{out}");
    let (code, out) = run(&["intercept", "rules", "rm", "--request", "9"]).await;
    assert_ne!(code, 0, "{out}");

    // Start-up mode, then reset keeps it.
    let (code, out) = run(&["intercept", "rules", "on-start", "restore"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["on_start"], "restore");
    let (code, out) = run(&["intercept", "rules", "reset"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["on_start"], "restore");
    assert_eq!(out["data"]["rules"]["request"].as_array().unwrap().len(), 3);
    let (code, out) = run(&["intercept", "rules", "on-start", "sometimes"]).await;
    assert_ne!(code, 0, "{out}");

    // Queue edit fixes: on by default, switched off, kept by reset.
    let (code, out) = run(&["intercept", "rules", "edits"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["update_content_length"], true);
    assert_eq!(out["data"]["rules"]["fix_newlines"], true);
    let (code, out) = run(&["intercept", "rules", "edits", "--content-length", "off"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["update_content_length"], false);
    assert_eq!(out["data"]["rules"]["fix_newlines"], true);
    let (code, out) = run(&["intercept", "rules", "reset"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["rules"]["update_content_length"], false);

    // A host or a file type is left out of both tables, once.
    for _ in 0..2 {
        let (code, out) = run(&["intercept", "rules", "skip", "--host", "cdn.test"]).await;
        assert_eq!(code, 0, "{out}");
        // Responses are held only with their request, so need no row.
        for (table, n) in [("request", 1), ("response", 0)] {
            let rows = out["data"]["rules"][table].as_array().unwrap();
            let hits = rows
                .iter()
                .filter(|r| r["condition"].as_str().is_some_and(|c| c.contains("cdn")));
            assert_eq!(hits.count(), n, "{table}: {out}");
        }
    }
    let (code, out) = run(&["intercept", "rules", "skip", "--ext", "pdf"]).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["intercept", "rules", "skip"]).await;
    assert_ne!(code, 0, "{out}");

    // Every change is audited.
    let audit = engine.audit(100).unwrap();
    assert!(
        audit
            .iter()
            .filter(|a| a.action == "intercept.rules.set")
            .count()
            >= 6,
        "{audit:?}"
    );
}
