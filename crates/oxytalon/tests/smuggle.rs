//! `oxytalon smuggle` against a live daemon: the request-smuggling surface
//! reached through the full proto/CLI path. Lists the techniques and previews a
//! scan (sends nothing).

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
async fn the_smuggle_surface_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    // The smuggler module is off by default; enable every module.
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
    engine.new_engagement(&me, "smuggle e2e", scope).unwrap();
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

    // The technique catalogue lists CL.TE, TE.CL, the TE.TE obfuscations and
    // the HTTP/2-downgrade techniques.
    let (code, out) = run(v(&["smuggle", "techniques"])).await;
    assert_eq!(code, 0, "{out}");
    let techs = out["data"]["techniques"].as_array().unwrap();
    assert!(techs.iter().any(|t| t["id"] == "cl.te"));
    assert!(techs.iter().any(|t| t["id"] == "te.cl"));
    assert!(techs.iter().any(|t| t["id"] == "cl.0"));
    assert!(techs.iter().any(|t| t["id"] == "0.cl"));
    assert!(techs.iter().any(|t| t["id"] == "client-desync"));
    assert!(techs.iter().any(|t| t["id"] == "conn-state"));
    assert!(techs.iter().any(|t| t["id"] == "h2.cl"));
    assert!(techs.iter().any(|t| t["id"] == "h2.te"));
    assert!(techs.iter().any(|t| t["id"] == "h2.crlf"));
    assert!(techs.iter().all(|t| t["cwe"] == 444));

    // Write a raw HTTP/1.1 request to a file and preview a scan: exercises the
    // proto/CLI/convert/handler path of the Send-class job, sending nothing.
    let raw = dir.path().join("req.txt");
    std::fs::write(
        &raw,
        b"POST /search HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    let raw_s = raw.to_string_lossy().to_string();
    let (code, out) = run(v(&[
        "smuggle",
        "scan",
        "--target",
        "http://127.0.0.1",
        "--raw",
        &raw_s,
        "--technique",
        "cl.te",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["kind"], "smuggle_scan");
    assert_eq!(out["data"]["state"], "preview");
    assert_eq!(out["data"]["id"], 0);

    oxytalon_api::connect(&p)
        .await
        .unwrap()
        .shutdown(oxytalon_api::pb::ShutdownRequest {})
        .await
        .ok();
}
