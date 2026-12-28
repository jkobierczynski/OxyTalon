//! `oxytalon proxy listeners` against a live daemon: a saved listener
//! starts with the daemon; add, edit, start, stop and remove rows. Also
//! `oxytalon proxy logging` (what History records) and
//! `oxytalon proxy response-mods`, `oxytalon proxy connection` and
//! `oxytalon proxy pwnfox`.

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
async fn proxy_listeners_from_the_cli() {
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
    // A saved row marked to start with the daemon: serving starts it.
    let me = oxytalon_model::Origin::User("tester".into());
    engine
        .set_proxy_listeners(
            &me,
            vec![oxytalon_core::listeners::ListenerSpec {
                name: "boot".into(),
                listen: "127.0.0.1:0".parse().unwrap(),
                allow_remote: false,
                start_with_daemon: true,
                http1_only: false,
                ca_page: true,
                person: None,
            }],
        )
        .await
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

    let (code, out) = run(&["proxy", "listeners", "list"]).await;
    assert_eq!(code, 0, "{out}");
    let boot = &out["data"]["listeners"][0];
    assert_eq!(boot["name"], "boot", "{out}");
    assert!(
        !boot["running"].as_str().unwrap().is_empty(),
        "started with the daemon: {out}"
    );

    let (code, out) = run(&[
        "proxy",
        "listeners",
        "add",
        "h1",
        "--listen",
        "127.0.0.1:0",
        "--http1-only",
        "--no-autostart",
        "--start",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    let h1 = &out["data"]["listeners"][1];
    assert_eq!(h1["http1_only"], true, "{out}");
    assert_eq!(h1["start_with_daemon"], false, "{out}");
    assert!(!h1["running"].as_str().unwrap().is_empty(), "{out}");

    let (code, out) = run(&["proxy", "status"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["listening"].as_array().unwrap().len(),
        2,
        "{out}"
    );

    // A listener of one person: only for somebody on the project's list.
    let ann = [
        "proxy",
        "listeners",
        "add",
        "anns",
        "--listen",
        "127.0.0.1:0",
        "--person",
        "ann",
    ];
    assert_ne!(run(&ann).await.0, 0);
    let account = if cfg!(windows) { "Guest" } else { "nobody" };
    let listed = oxytalon_core::accounts::Role::Tester;
    engine.allow_account(&me, account, listed, "ann").unwrap();
    let (code, out) = run(&ann).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["listeners"][2]["person"], "ann", "{out}");
    let (code, out) = run(&["proxy", "listeners", "start", "anns"]).await;
    assert_eq!(code, 0, "{out}");
    // Their Intercept, apart from the shared one.
    let (code, out) = run(&["intercept", "on", "--person", "ann"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["person"], "ann", "{out}");
    let (_, out) = run(&["intercept", "status", "--person", "ann"]).await;
    assert_eq!(out["data"]["settings"]["enabled"], true, "{out}");
    for own in [
        &["intercept", "status"][..],
        &["intercept", "status", "--shared"],
    ] {
        let (code, out) = run(own).await;
        assert_eq!(
            (code, &out["data"]["settings"]["enabled"]),
            (0, &false.into()),
            "{out}"
        );
    }
    let (code, out) = run(&["intercept", "list", "--person", "ann"]).await;
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["intercept", "drop", "--all", "--person", "ann"]).await;
    assert_eq!(code, 0, "{out}");
    // A message named by its id is whose it is.
    let (code, _) = run(&["intercept", "drop", "1", "--person", "ann"]).await;
    assert_eq!(code, 2);
    let (code, _) = run(&["intercept", "on", "--person", "eve"]).await;
    assert_ne!(code, 0);
    let (code, out) = run(&["intercept", "off", "--person", "ann"]).await;
    assert_eq!(code, 0, "{out}");

    let (code, out) = run(&["proxy", "stop", "--person", "ann"]).await;
    assert_eq!(code, 0, "{out}");
    let (_, out) = run(&["proxy", "listeners", "list"]).await;
    assert_eq!(out["data"]["listeners"][2]["running"], "", "{out}");
    assert_ne!(out["data"]["listeners"][0]["running"], "", "{out}");
    let (code, out) = run(&["proxy", "listeners", "rm", "anns"]).await;
    assert_eq!(code, 0, "{out}");

    let (code, out) = run(&["proxy", "listeners", "edit", "h1", "--http1-only", "off"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["listeners"][1]["http1_only"], false, "{out}");
    let (code, out) = run(&["proxy", "listeners", "stop", "h1"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["listeners"][1]["running"], "", "{out}");
    let (code, _) = run(&["proxy", "listeners", "stop", "h1"]).await;
    assert_ne!(code, 0, "stopping a stopped listener is refused");

    let (code, out) = run(&["proxy", "listeners", "add", "lan", "--listen", "0.0.0.0:0"]).await;
    assert_ne!(
        code, 0,
        "a non-loopback address needs --allow-remote: {out}"
    );

    let (code, out) = run(&["proxy", "listeners", "rm", "boot"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["listeners"].as_array().unwrap().len(),
        1,
        "{out}"
    );
    let (code, out) = run(&["proxy", "status"]).await;
    assert_eq!(
        out["data"]["running"], false,
        "the removed listener stopped: {out}"
    );
    assert_eq!(code, 0);

    // History logging: show, set, pause, resume, reset.
    let (code, out) = run(&["proxy", "logging", "show"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
    assert_eq!(out["data"]["settings"]["record_refused"], true, "{out}");
    let (code, out) = run(&[
        "proxy",
        "logging",
        "set",
        "--record-refused",
        "off",
        "--static",
        "heads",
        "--static-ext",
        ".PNG, svg",
        "--capture-limit",
        "4096",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    let s = &out["data"]["settings"];
    assert_eq!(s["record_refused"], false, "{out}");
    assert_eq!(s["static_assets"], "heads", "{out}");
    assert_eq!(
        s["static_extensions"],
        serde_json::json!(["png", "svg"]),
        "{out}"
    );
    assert_eq!(s["capture_limit"], 4096, "{out}");
    let (code, out) = run(&["proxy", "logging", "pause"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["paused"], true, "{out}");
    assert_eq!(out["data"]["settings"]["static_assets"], "heads", "{out}");
    let (code, out) = run(&["proxy", "logging", "resume"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["paused"], false, "{out}");
    let (code, _) = run(&["proxy", "logging", "set", "--static", "sometimes"]).await;
    assert_ne!(code, 0, "an unknown static-asset mode is refused");
    let (code, out) = run(&["proxy", "logging", "reset"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["record_refused"], true, "{out}");

    // Response modification: list, enable with a filter, risky needs --yes.
    let on = |out: &serde_json::Value, id: &str| {
        out["data"]["mods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .cloned()
            .unwrap()
    };
    let (code, out) = run(&["proxy", "response-mods", "list"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
    let (code, out) = run(&[
        "proxy",
        "response-mods",
        "enable",
        "unhide-hidden",
        "--filter",
        "host=localhost",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(on(&out, "unhide-hidden")["enabled"], true, "{out}");
    assert_eq!(
        on(&out, "unhide-hidden")["filter"],
        "host=localhost",
        "{out}"
    );
    let (code, out) = run(&["proxy", "response-mods", "enable", "remove-js"]).await;
    assert_ne!(code, 0, "a risky toggle needs --yes: {out}");
    let (code, out) = run(&["proxy", "response-mods", "enable", "remove-js", "--yes"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(on(&out, "remove-js")["enabled"], true, "{out}");
    let (code, out) = run(&[
        "proxy",
        "response-mods",
        "filter",
        "unhide-hidden",
        "--clear",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_ne!(
        on(&out, "unhide-hidden")["filter"],
        "host=localhost",
        "{out}"
    );
    let (code, _) = run(&["proxy", "response-mods", "enable", "no-such-mod"]).await;
    assert_ne!(code, 0, "an unknown toggle is refused");
    let (code, out) = run(&["proxy", "response-mods", "reset"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(on(&out, "remove-js")["enabled"], false, "{out}");

    // HTTP version and connections: show, set some switches, reset.
    let (code, out) = run(&["proxy", "connection", "show"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
    let (code, out) = run(&[
        "proxy",
        "connection",
        "set",
        "--http10-requests",
        "on",
        "--close-responses",
        "on",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    let s = &out["data"]["settings"];
    assert_eq!(s["http10_requests"], true, "{out}");
    assert_eq!(s["close_responses"], true, "{out}");
    assert_eq!(s["http10_responses"], false, "{out}");
    let (code, out) = run(&["proxy", "connection", "set", "--close-responses", "off"]).await;
    assert_eq!(code, 0, "{out}");
    let s = &out["data"]["settings"];
    assert_eq!(
        (s["http10_requests"].clone(), s["close_responses"].clone()),
        (true.into(), false.into()),
        "{out}"
    );
    let (code, _) = run(&["proxy", "connection", "set", "--close-requests", "maybe"]).await;
    assert_ne!(code, 0);
    let (code, out) = run(&["proxy", "connection", "reset"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["http10_requests"], false, "{out}");
    // PwnFox: on by default, off, on again.
    let (code, out) = run(&["proxy", "pwnfox", "show"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
    assert_eq!(out["data"]["settings"]["enabled"], true, "{out}");
    let (code, out) = run(&["proxy", "pwnfox", "off"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["enabled"], false, "{out}");
    assert_eq!(out["data"]["is_default"], false, "{out}");
    let (code, out) = run(&["proxy", "pwnfox", "on"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["enabled"], true, "{out}");
    // Collaborator Everywhere: defaults, then edit the lists keeping the other.
    let (code, out) = run(&["proxy", "collab-everywhere", "show"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], true, "{out}");
    let defaults = out["data"]["settings"]["headers"].clone();
    assert!(
        out["data"]["settings"]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h == "X-Forwarded-Host"),
        "{out}"
    );
    // Limit to a host; the header list is kept.
    let (code, out) = run(&[
        "proxy",
        "collab-everywhere",
        "set",
        "--host",
        "*.example.com",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["is_default"], false, "{out}");
    assert_eq!(
        out["data"]["settings"]["hosts"][0], "*.example.com",
        "{out}"
    );
    assert_eq!(out["data"]["settings"]["headers"], defaults, "{out}");
    // Replace the header list; the host filter is kept.
    let (code, out) = run(&[
        "proxy",
        "collab-everywhere",
        "set",
        "--header",
        "Referer",
        "--header",
        "X-Forwarded-For",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["settings"]["headers"],
        serde_json::json!(["Referer", "X-Forwarded-For"]),
        "{out}"
    );
    assert_eq!(
        out["data"]["settings"]["hosts"][0], "*.example.com",
        "{out}"
    );
    // Reset headers to the defaults and clear the host filter.
    let (code, out) = run(&[
        "proxy",
        "collab-everywhere",
        "set",
        "--reset-headers",
        "--clear-hosts",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["headers"], defaults, "{out}");
    assert!(
        out["data"]["settings"]["hosts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{out}"
    );
    // A bad header name is refused.
    let (code, _) = run(&[
        "proxy",
        "collab-everywhere",
        "set",
        "--header",
        "Bad Header",
    ])
    .await;
    assert_ne!(code, 0);
}
