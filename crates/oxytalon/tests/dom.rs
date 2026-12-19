//! `oxytalon dom` against a live daemon: the DOM-scan client surface reached
//! through the full proto/CLI path. Previews a scan (sends nothing, starts no
//! browser).

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out_path = project.join(format!("out-{}-{n}.txt", std::process::id()));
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
async fn the_dom_scan_preview_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    // The dom module is off by default; enable every module.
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
    let me = Origin::User("t".into());
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me, "dom e2e", scope).unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let p2 = p.clone();
    let run = move |args: Vec<String>| {
        let p = p2.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
            .unwrap()
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    // A dry run exercises the proto/CLI/convert/handler path of the Send-class
    // job without starting a browser or sending anything.
    let (code, out) = run(v(&[
        "dom",
        "scan",
        "http://127.0.0.1/#x",
        "--max-pages",
        "3",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["kind"], "dom_scan");
    assert_eq!(out["data"]["state"], "preview");
    assert_eq!(out["data"]["id"], 0);

    // The snapshot reads: a scan that captured nothing reads back empty (the
    // read path works without a browser).
    let (code, out) = run(v(&["dom", "shapes", "1"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["structures"], 0, "{out}");
    assert_eq!(out["data"]["pages"], 0, "{out}");
    assert!(
        out["data"]["groups"]
            .as_array()
            .is_some_and(|g| g.is_empty()),
        "{out}"
    );
    let (code, out) = run(v(&["dom", "pages", "1"])).await;
    assert_eq!(code, 0, "{out}");
    assert!(
        out["data"]["snapshots"]
            .as_array()
            .is_some_and(|s| s.is_empty()),
        "{out}"
    );

    oxytalon_api::connect(&p)
        .await
        .unwrap()
        .shutdown(oxytalon_api::pb::ShutdownRequest {})
        .await
        .ok();
}
