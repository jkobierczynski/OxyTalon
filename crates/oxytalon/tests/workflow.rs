//! `oxytalon workflow ...` end to end: the test serves an engine on the
//! project socket and drives the real binary. A workflow is checked, saved,
//! listed and run against a local origin whose admin page leaks a debug
//! banner; it raises a finding stored with source `workflow`.

use std::path::Path;
use std::process::{Command, Stdio};

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// `/admin` answers with a debug banner; everything else with a plain page.
async fn origin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&got).into_owned();
                let body = if head.starts_with("GET /admin ") {
                    "<html>DEBUG MODE build=4.2.1</html>"
                } else {
                    "<html>hello</html>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

const WORKFLOW: &str = r#"{
  "name": "debug-banner",
  "description": "Look for a debug banner on a path",
  "max_sends": 1,
  "params": {"path": "/"},
  "steps": [
    {"op": "send", "request": "GET {{path}} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "into": "page"},
    {"op": "extract", "from": "page", "regex": "build=([0-9.]+)", "part": "body", "into": "build"},
    {"op": "finding", "if": {"var": "build", "exists": true},
     "check": "banner", "title": "Debug mode on {{path}}", "severity": "medium",
     "evidence": "build={{build}}"},
    {"op": "log", "message": "status {{page.status}}"}
  ]
}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflows_from_the_cli() {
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
    let port = origin().await;
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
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

    let file = dir.path().join("wf.json");
    std::fs::write(&file, WORKFLOW).unwrap();
    let bad = dir.path().join("bad.json");
    std::fs::write(
        &bad,
        r#"{"name":"bad","steps":[{"op":"set","var":"a","value":"{{nope}}"}]}"#,
    )
    .unwrap();
    let ro = dir.path().join("ro.json");
    std::fs::write(
        &ro,
        r#"{"name":"ro","steps":[{"op":"log","message":"{{request.path}}"}]}"#,
    )
    .unwrap();
    // A valid data-flow wire: a set step's string value feeds a log step's
    // message. It lowers to a template, so the check passes.
    let wired = dir.path().join("wired.json");
    std::fs::write(
        &wired,
        r#"{"name":"wired","steps":[{"op":"set","id":"a","var":"u","value":"hi"},{"op":"log","id":"b","message":""}],"connections":[{"from":{"step":"a","port":"value"},"to":{"step":"b","port":"message"}}]}"#,
    )
    .unwrap();
    // A type-incompatible wire: a string value into a url target.
    let badwire = dir.path().join("badwire.json");
    std::fs::write(
        &badwire,
        "{\"name\":\"badwire\",\"steps\":[{\"op\":\"set\",\"id\":\"a\",\"var\":\"u\",\"value\":\"x\"},{\"op\":\"send\",\"id\":\"b\",\"request\":\"GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n\",\"into\":\"r\"}],\"connections\":[{\"from\":{\"step\":\"a\",\"port\":\"value\"},\"to\":{\"step\":\"b\",\"port\":\"target\"}}]}",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let (file, bad, ro, wired, badwire) = (
        file.to_str().unwrap().to_string(),
        bad.to_str().unwrap().to_string(),
        ro.to_str().unwrap().to_string(),
        wired.to_str().unwrap().to_string(),
        badwire.to_str().unwrap().to_string(),
    );
    // Two captured requests: the second carries the token the first got.
    let chain_flows = [
        ("/token", ""),
        ("/use", "Authorization: Bearer tok-4f1c9a77\r\n"),
    ]
    .map(|(path, extra)| {
        engine
            .record_flow(oxytalon_model::NewFlow {
                origin: Origin::Proxy,
                scheme: oxytalon_model::Scheme::Http,
                host: "127.0.0.1".into(),
                port,
                ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
                http_version: oxytalon_model::HttpVersion::Http11,
                method: "GET".into(),
                target: path.into(),
                request: oxytalon_model::CapturedMessage {
                    head: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n")
                        .into_bytes(),
                    body: Vec::new(),
                    body_truncated: false,
                    trailers: Vec::new(),
                },
                response: Some(oxytalon_model::CapturedMessage {
                    head: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n".to_vec(),
                    body: br#"{"token":"tok-4f1c9a77"}"#.to_vec(),
                    body_truncated: false,
                    trailers: Vec::new(),
                }),
                status: Some(200),
                started_ms: 1,
                ttfb_ms: None,
                duration_ms: None,
                tls: None,
                error: None,
                original_request: None,
                original_response: None,
                hooks: Vec::new(),
            })
            .unwrap()
            .0
    });
    blocking(move || {
        let ok = |args: &[&str]| {
            let mut all = vec!["--json"];
            all.extend_from_slice(args);
            let (code, v) = oxy(&p, &all);
            assert_eq!(code, 0, "{args:?}: {v}");
            v["data"].clone()
        };

        // A chain from the two flows: printed, then saved.
        let [a, b] = chain_flows.map(|f| f.to_string());
        let v = ok(&["workflow", "chain", "--flow", &a, "--flow", &b]);
        assert_eq!(v["links"][0]["from"], 1, "{v}");
        assert_eq!(v["workflow"]["cookies"], true, "{v}");
        assert_eq!(v["saved"], false, "{v}");
        assert_eq!(ok(&["workflow", "list"]).as_array().map(Vec::len), Some(0));
        let v = ok(&[
            "workflow",
            "chain",
            "--flow",
            &a,
            "--flow",
            &b,
            "--name",
            "use-token",
            "--save",
        ]);
        assert_eq!(v["saved"], true, "{v}");
        assert_eq!(ok(&["workflow", "list"])[0]["name"], "use-token");
        ok(&["workflow", "rm", "use-token"]);
        let v = ok(&["workflow", "reading", "--flow", &a, "tok-4f1c9a77"]);
        assert_eq!(v["extract"]["json"], "token", "{v}");
        assert_eq!(v["name"], "token", "{v}");

        let v = ok(&["workflow", "check", &file]);
        assert_eq!(v["sends"], true, "{v}");
        // The default execution policy, which the check reports.
        assert_eq!(
            v["policy"]["methods"],
            serde_json::json!(["GET", "HEAD", "OPTIONS"]),
            "{v}"
        );
        assert_eq!(v["policy"]["approval"], "always", "{v}");
        let (code, v) = oxy(&p, &["--json", "workflow", "check", &bad]);
        assert_ne!(code, 0);
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("step 1: unknown variable \"nope\""),
            "{v}"
        );

        ok(&["workflow", "save", &file]);
        let list = ok(&["workflow", "list"]);
        assert_eq!(list[0]["name"], "debug-banner", "{list}");
        let shown = ok(&["workflow", "show", "debug-banner"]);
        assert_eq!(shown["definition"]["max_sends"], 1, "{shown}");

        // The plain page: a send, no finding.
        let r = ok(&["workflow", "run", "debug-banner", "--url", &url]);
        assert_eq!(r["report"]["status"]["state"], "completed", "{r}");
        assert_eq!(r["report"]["sends"][0]["status"], 200, "{r}");
        assert_eq!(r["findings"].as_array().unwrap().len(), 0, "{r}");
        assert_eq!(r["report"]["log"][0], "#4: status 200", "{r}");
        // Every run is a job; --no-wait returns the job at once.
        let job = r["job_id"].to_string();
        let j = ok(&["fuzz", "status", &job]);
        assert_eq!(j["kind"], "workflow_run", "{j}");
        let r = ok(&[
            "workflow",
            "run",
            "debug-banner",
            "--url",
            &url,
            "--no-wait",
        ]);
        assert_eq!(r["job"]["kind"], "workflow_run", "{r}");

        // A trace names every step with what it wrote.
        let r = ok(&["workflow", "run", "debug-banner", "--url", &url, "--trace"]);
        let trace = r["report"]["trace"].as_array().unwrap();
        assert_eq!(
            trace.len() as u64,
            r["report"]["steps_run"].as_u64().unwrap(),
            "{r}"
        );
        assert!(
            trace.iter().any(|t| t["op"] == "send" && t["send"] == 0),
            "{r}"
        );

        // Step by step: paused before the first step, one step, then on
        // to the end.
        let d = ok(&["workflow", "debug", "start", "debug-banner", "--url", &url]);
        assert_eq!(d["status"], "paused", "{d}");
        let id = d["id"].to_string();
        let d = ok(&["workflow", "debug", "step", &id]);
        assert_eq!(d["at"]["step"], 1, "{d}");
        assert_eq!(d["trace"].as_array().unwrap().len(), 1, "{d}");
        let d = ok(&["workflow", "debug", "continue", &id]);
        assert_eq!(d["status"], "finished", "{d}");
        assert_eq!(d["result"]["report"]["status"]["state"], "completed", "{d}");
        let d = ok(&["workflow", "debug", "state", &id, "--since", "1"]);
        assert_eq!(d["trace_from"], 1, "{d}");

        // The admin page, through a parameter: a finding.
        let r = ok(&[
            "workflow",
            "run",
            "debug-banner",
            "--url",
            &url,
            "--var",
            "path=/admin",
        ]);
        assert_eq!(
            r["findings"][0]["check_id"], "workflow/debug-banner/banner",
            "{r}"
        );
        let f = ok(&["findings", "list", "--source", "workflow"]);
        let f = f["findings"].as_array().or(f.as_array()).unwrap().clone();
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0]["title"], "Debug mode on /admin");
        // No attachments on it; an unknown finding or attachment is named.
        let id = f[0]["id"].to_string();
        let a = ok(&["findings", "attachments", &id]);
        assert_eq!(a["attachments"], serde_json::json!([]), "{a}");
        let (code, v) = oxy(&p, &["--json", "findings", "attachments", "999999"]);
        assert_ne!(code, 0, "{v}");
        let (code, v) = oxy(
            &p,
            &["--json", "findings", "attachment", "999999", "--out", "-"],
        );
        assert_ne!(code, 0, "{v}");

        // Unknown parameters fail the run, nothing is sent.
        let r = ok(&[
            "workflow",
            "run",
            "debug-banner",
            "--url",
            &url,
            "--var",
            "nope=1",
        ]);
        assert_eq!(r["report"]["status"]["state"], "failed", "{r}");
        assert_eq!(r["report"]["sends"].as_array().unwrap().len(), 0);

        // Passive hooks: only workflows that never send.
        ok(&["workflow", "save", &ro]);
        let (code, v) = oxy(&p, &["--json", "workflow", "hooks", "add", "debug-banner"]);
        assert_ne!(code, 0);
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("must not send"),
            "{v}"
        );
        let h = ok(&[
            "workflow",
            "hooks",
            "add",
            "ro",
            "--filter",
            "host:127.0.0.1",
        ]);
        assert_eq!(h[0]["workflow"], "ro", "{h}");
        assert_eq!(h[0]["filter"], "host:127.0.0.1", "{h}");
        // `passive` is the command's name, `hooks` an alias.
        let h = ok(&["workflow", "passive", "list"]);
        assert_eq!(h.as_array().unwrap().len(), 1, "{h}");
        let (code, _) = oxy(&p, &["--json", "workflow", "rm", "ro"]);
        assert_ne!(code, 0, "a hooked workflow cannot be deleted");
        let h = ok(&["workflow", "hooks", "rm", "ro"]);
        assert_eq!(h.as_array().unwrap().len(), 0, "{h}");

        // Background triggers: add, switch off, list with state, remove.
        let t = ok(&[
            "workflow",
            "triggers",
            "add",
            "pages",
            "ro",
            "--on",
            "endpoint",
            "--when",
            "host:127.0.0.1",
            "--max-runs-per-hour",
            "5",
        ]);
        let first = &t["triggers"][0];
        assert_eq!(first["id"], "pages", "{t}");
        assert_eq!(first["max_runs_per_hour"], 5, "{t}");
        assert_eq!(first["stale"], false, "{t}");
        assert_eq!(first["actor"], "agent:trigger:pages", "{t}");
        let (code, _) = oxy(&p, &["--json", "workflow", "rm", "ro"]);
        assert_ne!(code, 0, "a triggered workflow cannot be deleted");
        let t = ok(&["workflow", "triggers", "disable", "pages"]);
        assert_eq!(t["triggers"][0]["enabled"], false, "{t}");
        let t = ok(&["workflow", "triggers", "pin"]);
        assert_eq!(t["triggers"][0]["enabled"], false, "{t}");
        let (code, _) = oxy(
            &p,
            &[
                "--json", "workflow", "triggers", "add", "x", "ro", "--on", "job", "--when", "id=1",
            ],
        );
        assert_ne!(code, 0, "`when` is not for job triggers");
        let t = ok(&["workflow", "triggers", "rm", "pages"]);
        assert_eq!(t["triggers"].as_array().unwrap().len(), 0, "{t}");
        ok(&["workflow", "rm", "ro"]);

        // Shell steps: off until a person switches them on.
        assert_eq!(ok(&["workflow", "shell"])["enabled"], false);
        assert_eq!(ok(&["workflow", "shell", "on"])["enabled"], true);
        assert_eq!(ok(&["workflow", "shell", "off"])["enabled"], false);

        // The starter library: list, show a built-in by name, and copy one in.
        let lib = ok(&["workflow", "library"]);
        let names: Vec<&str> = lib
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["name"].as_str().unwrap())
            .collect();
        assert!(names.len() >= 10, "{lib}");
        assert!(names.contains(&"verb-tampering"), "{lib}");
        let shown = ok(&["workflow", "show", "jwt-none"]);
        assert_eq!(shown["name"], "jwt-none", "{shown}");
        ok(&["workflow", "copy", "error-stack-trace"]);
        let list = ok(&["workflow", "list"]);
        assert!(
            list.as_array()
                .unwrap()
                .iter()
                .any(|w| w["name"] == "error-stack-trace"),
            "{list}"
        );
        ok(&["workflow", "rm", "error-stack-trace"]);
        ok(&["workflow", "copy", "verb-tampering", "--as", "my-verbs"]);
        let shown = ok(&["workflow", "show", "my-verbs"]);
        assert_eq!(shown["name"], "my-verbs", "{shown}");
        ok(&["workflow", "rm", "my-verbs"]);

        // The right-click menu lists saved and built-in workflows; the two
        // new starters carry a menu block and are offered on requests.
        let menu = ok(&["workflow", "menu"]);
        let m = menu.as_array().unwrap();
        let entry = |name: &str| m.iter().find(|e| e["name"] == name).cloned();
        let auth = entry("test-authorization").expect("test-authorization in the menu");
        assert_eq!(auth["source"], "builtin", "{menu}");
        assert!(auth["pinned"].as_bool().unwrap(), "{menu}");
        assert!(
            auth["on"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "request"),
            "{menu}"
        );
        assert!(entry("inspect-jwt").is_some(), "{menu}");
        // Filtering to findings keeps only workflows offered there.
        let only = ok(&["workflow", "menu", "--on", "finding"]);
        assert!(
            only.as_array().unwrap().iter().all(|e| e["on"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "finding")),
            "{only}"
        );

        // The port catalogue: every op with its typed ports, and the type
        // lattice a client checks a wire against.
        let ports = ok(&["workflow", "ports"]);
        let op = |name: &str| {
            ports["ops"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["op"] == name)
                .unwrap_or_else(|| panic!("op {name} in catalogue: {ports}"))
                .clone()
        };
        let job = op("job");
        assert!(
            job["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "endpoints" && p["type"] == "endpoints"),
            "{job}"
        );
        let endpoints_ty = ports["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["type"] == "endpoints")
            .expect("endpoints in the lattice")
            .clone();
        assert!(
            endpoints_ty["assignable_to"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "list<json>"),
            "{endpoints_ty}"
        );

        // A valid wire passes the check and the connection is reported.
        let v = ok(&["workflow", "check", &wired]);
        assert_eq!(v["connections"].as_array().unwrap().len(), 1, "{v}");
        // An incompatible wire fails the check, naming the port and type.
        let (code, v) = oxy(&p, &["--json", "workflow", "check", &badwire]);
        assert_ne!(code, 0);
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("b.target") && msg.contains("not compatible"),
            "{v}"
        );

        ok(&["workflow", "rm", "debug-banner"]);
        let (code, _) = oxy(&p, &["--json", "workflow", "show", "debug-banner"]);
        assert_ne!(code, 0);
    })
    .await;

    server.abort();
}
