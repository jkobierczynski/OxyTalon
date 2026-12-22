//! `oxytalon ext` end to end: a bundle directory (manifest and a
//! component in the text format) installed, granted, loaded, run, logged,
//! unloaded and removed through the daemon.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use oxytalon_ext::samples;

/// Run the CLI with stdout and stderr as pipes, as a script or an agent
/// does, failing if it does not return within a minute. A daemon the CLI
/// starts must not inherit those pipes, or reading them would block until
/// the daemon stops (on Windows std's `Command` passes every inheritable
/// handle; the CLI starts the daemon with an explicit handle list).
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let (code, json, _) = oxy_timed(project, args, Duration::from_secs(60));
    (code, json)
}

/// [`oxy`] with a time limit; also returns how long it took.
fn oxy_timed(project: &Path, args: &[&str], limit: Duration) -> (i32, serde_json::Value, Duration) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let what = format!("{args:?}");
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = tx.send(cmd.output());
    });
    let out = rx
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("{what} did not return within {limit:?} (stdout a pipe)"))
        .expect("run oxytalon");
    let took = started.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{what}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json, took)
}

/// A short temporary directory: Unix socket paths are limited to about 100
/// bytes, and macOS's `$TMPDIR` is long.
fn tempdir() -> tempfile::TempDir {
    if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap()
}

struct StopOnDrop<'a>(&'a Path);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let _ = oxy(self.0, &["stop"]);
    }
}

#[test]
fn extensions_end_to_end() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);

    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::manifest("loud", &["payload-generator"], &["log"]),
    )
    .unwrap();
    std::fs::write(bundle.join("loud.wat"), samples::logging_generator()).unwrap();
    let b = bundle.to_str().unwrap();

    // Unsigned bundles are refused until the project allows them.
    let (code, v) = oxy(&p, &["ext", "install", b]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (1, Some("permission_denied")),
        "{v}"
    );
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);

    let (code, v) = oxy(&p, &["ext", "install", b]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["missing_grants"][0], "log", "{v}");
    // Not granted: it does not load.
    assert_eq!(oxy(&p, &["ext", "enable", "loud"]).0, 1);
    assert_eq!(oxy(&p, &["ext", "grant", "loud", "log"]).0, 0);
    let (code, v) = oxy(&p, &["ext", "enable", "loud"]);
    assert_eq!(
        (code, v["data"]["loaded"].as_bool()),
        (0, Some(true)),
        "{v}"
    );

    let (code, v) = oxy(&p, &["ext", "generate", "loud"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["payloads"], serde_json::json!(["abc", "xy"]));
    let (code, v) = oxy(&p, &["ext", "log", "loud"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0]["message"], "hello from wasm", "{v}");

    // It is listed, and shows as a module.
    let (_, v) = oxy(&p, &["ext", "list"]);
    assert_eq!(v["data"][0]["id"], "loud");
    assert_eq!(v["data"][0]["sha256"].as_str().map(str::len), Some(64));
    let (_, v) = oxy(&p, &["modules", "show", "ext:loud"]);
    assert_eq!(v["data"]["kind"], "extension", "{v}");

    assert_eq!(oxy(&p, &["ext", "disable", "loud"]).0, 0);
    assert_eq!(oxy(&p, &["ext", "generate", "loud"]).0, 1, "not loaded");
    let (code, v) = oxy(&p, &["ext", "rm", "loud", "--purge"]);
    assert_eq!(
        (code, v["data"]["purged"].as_bool()),
        (0, Some(true)),
        "{v}"
    );
    assert_eq!(oxy(&p, &["ext", "show", "loud"]).0, 3);

    // A component outside the bundle directory is refused.
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::manifest("loud", &["payload-generator"], &[]).replace("loud.wat", "../x.wat"),
    )
    .unwrap();
    assert_eq!(oxy(&p, &["ext", "install", b]).0, 2);

    let (_, v) = oxy(&p, &["audit"]);
    let actions: Vec<&str> = v["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for a in [
        "extension.install",
        "extension.grant",
        "extension.enable",
        "extension.disable",
        "extension.uninstall",
    ] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
}

#[test]
fn extension_commands_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);

    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::sender_manifest("pinger", "read").replace("pinger.wat", "sender.wat"),
    )
    .unwrap();
    std::fs::write(bundle.join("sender.wat"), samples::sender_command()).unwrap();
    let (code, v) = oxy(&p, &["ext", "install", bundle.to_str().unwrap(), "--grant"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["commands"][0]["name"], "ping", "{v}");
    assert_eq!(v["data"]["commands"][0]["risk"], "read", "{v}");
    assert_eq!(v["data"]["commands"][0]["params"]["type"], "string", "{v}");
    assert_eq!(oxy(&p, &["ext", "enable", "pinger"]).0, 0);

    // A read command cannot send: the extension sees the refusal, the run
    // is reported (ok=false) and audited.
    let (code, v) = oxy(
        &p,
        &[
            "ext",
            "run",
            "pinger",
            "ping",
            "--params",
            "\"http://127.0.0.1:1\"",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["ok"], false, "{v}");
    assert_eq!(v["data"]["error"], "send refused", "{v}");
    assert_eq!(v["data"]["sends"], 1, "{v}");

    let (code, _) = oxy(&p, &["ext", "run", "pinger", "nope"]);
    assert_eq!(code, 3, "unknown command");
    let (code, _) = oxy(&p, &["ext", "run", "pinger", "ping", "--params", "{bad"]);
    assert_eq!(code, 2, "params must be JSON");

    let (_, v) = oxy(&p, &["audit"]);
    let runs = v["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "extension.command")
        .count();
    assert_eq!(runs, 1);
}

#[test]
fn a_traffic_hook_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);

    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::hook_manifest(
            "tagger",
            "directions = [\"request\"]\nwhen = \"host:localhost\"",
        ),
    )
    .unwrap();
    std::fs::write(bundle.join("tagger.wat"), samples::tagging_hook()).unwrap();
    let b = bundle.to_str().unwrap();
    // Installed without --grant, the traffic capability is missing.
    let (code, v) = oxy(&p, &["ext", "install", b]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["missing_grants"][0], "traffic", "{v}");
    assert_eq!(v["data"]["hook"]["directions"][0], "request", "{v}");
    assert_eq!(v["data"]["hook"]["when"], "host:localhost", "{v}");
    assert_eq!(oxy(&p, &["ext", "enable", "tagger"]).0, 1);
    assert_eq!(oxy(&p, &["ext", "grant", "tagger", "traffic"]).0, 0);
    let (code, v) = oxy(&p, &["ext", "enable", "tagger"]);
    assert_eq!(
        (code, v["data"]["loaded"].as_bool()),
        (0, Some(true)),
        "{v}"
    );
    assert_eq!(
        v["data"]["hook"]["suspended"],
        serde_json::Value::Null,
        "{v}"
    );
}

#[test]
fn an_active_rule_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init", "--all-modules"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);

    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::rule_manifest("errs"),
    )
    .unwrap();
    std::fs::write(bundle.join("errs.wat"), samples::error_rule()).unwrap();
    let (code, v) = oxy(&p, &["ext", "install", bundle.to_str().unwrap(), "--grant"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        v["data"]["rules"][0]["rule_id"], "ext:errs/server-error",
        "{v}"
    );
    assert_eq!(v["data"]["rules"][0]["max_requests"], 2, "{v}");
    assert_eq!(oxy(&p, &["ext", "enable", "errs"]).0, 0);
    let (code, v) = oxy(&p, &["active", "rules"]);
    assert_eq!(code, 0, "{v}");
    assert!(
        v["data"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "ext:errs/server-error"),
        "{v}"
    );
}

#[test]
fn extension_views_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);
    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        samples::view_manifest("echo", Some("path:/api*")),
    )
    .unwrap();
    std::fs::write(bundle.join("echo.wat"), samples::view_sample()).unwrap();
    let (code, v) = oxy(&p, &["ext", "install", bundle.to_str().unwrap(), "--grant"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["views"][0]["view_id"], "ext:echo/main", "{v}");
    assert_eq!(v["data"]["views"][1]["when"], "path:/api*", "{v}");
    // Its context actions are listed too.
    let actions = v["data"]["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 2, "{v}");
    let flow = actions.iter().find(|a| a["name"] == "on-flow").unwrap();
    assert_eq!(flow["action_id"], "ext:echo/on-flow", "{v}");
    assert_eq!(flow["command"], "echo", "{v}");
    assert_eq!(flow["target"], "flows", "{v}");
    // Its Decoder transforms are listed too.
    let transforms = v["data"]["transforms"].as_array().unwrap();
    assert_eq!(transforms.len(), 1, "{v}");
    assert_eq!(transforms[0]["transform_id"], "ext:echo/echo-bytes", "{v}");
    assert_eq!(transforms[0]["command"], "echo", "{v}");
    // Its History column and status item are listed too.
    let columns = v["data"]["columns"].as_array().unwrap();
    assert_eq!(columns.len(), 1, "{v}");
    assert_eq!(columns[0]["column_id"], "ext:echo/echo-col", "{v}");
    let statuses = v["data"]["statuses"].as_array().unwrap();
    assert_eq!(statuses.len(), 1, "{v}");
    assert_eq!(statuses[0]["command"], "echo", "{v}");
    assert_eq!(oxy(&p, &["ext", "enable", "echo"]).0, 0);

    // The registry lists the tool views.
    let (_, v) = oxy(&p, &["modules", "show", "ext:echo"]);
    assert!(v.to_string().contains("ext:echo/main"), "{v}");

    let (code, v) = oxy(
        &p,
        &["ext", "view", "echo", "main", "--form", r#"{"q":"typed"}"#],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["title"], "Echo", "{v}");
    assert_eq!(v["data"]["form"]["q"], "hi", "{v}");
    let text = v["data"]["text"].as_str().unwrap();
    assert!(text.contains("== Echo =="), "{text}");
    assert!(text.contains("\"typed\""), "{text}");
    assert_eq!(v["data"]["tree"]["type"], "column", "{v}");

    // A settings view renders like a tool view (no flow, no finding).
    let (code, v) = oxy(&p, &["ext", "view", "echo", "settings"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["title"], "Echo settings", "{v}");
    assert_eq!(v["data"]["kind"], "settings", "{v}");

    // A message view needs a flow, a finding view a finding; the broken
    // view is refused.
    let (code, v) = oxy(&p, &["ext", "view", "echo", "flowtab"]);
    assert_ne!(code, 0, "{v}");
    let (code, v) = oxy(&p, &["ext", "view", "echo", "findingtab"]);
    assert_ne!(code, 0, "{v}");
    assert!(v.to_string().contains("name a finding"), "{v}");
    let (code, v) = oxy(&p, &["ext", "view", "echo", "broken"]);
    assert_ne!(code, 0, "{v}");
    assert!(v.to_string().contains("does not declare"), "{v}");

    // A status item fills from its read command (echo returns `{}`); a
    // History column needs a flow, so an unknown one or none is refused.
    let (code, v) = oxy(&p, &["ext", "cell", "echo", "echo-stat"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["text"], "{}", "{v}");
    let (code, v) = oxy(&p, &["ext", "cell", "echo", "nope", "--flow", "1"]);
    assert_ne!(code, 0, "{v}");
}

#[test]
fn signed_bundles_and_publishers_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    let write = |version: &str| {
        let m =
            samples::manifest("loud", &["payload-generator"], &["log"]).replace("0.1.0", version);
        std::fs::write(bundle.join("oxytalon-extension.toml"), m).unwrap();
    };
    write("1.0.0");
    std::fs::write(bundle.join("loud.wat"), samples::logging_generator()).unwrap();
    let b = bundle.to_str().unwrap();
    let keyfile = dir.path().join("acme.pem");
    let k = keyfile.to_str().unwrap();

    // Making a key and signing need no project: `p` does not exist yet.
    assert_eq!(oxy(&p, &["ext", "verify", b]).0, 3, "not signed yet");
    let (code, v) = oxy(&p, &["ext", "keygen", "--out", k]);
    assert_eq!(code, 0, "{v}");
    let key = v["data"]["key"].as_str().unwrap().to_owned();
    assert_ne!(oxy(&p, &["ext", "keygen", "--out", k]).0, 0, "overwrites");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&keyfile).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let sign = || {
        let (code, v) = oxy(
            &p,
            &["ext", "sign", b, "--key", k, "--publisher", "Acme Labs"],
        );
        assert_eq!(code, 0, "{v}");
    };
    sign();
    let (code, v) = oxy(&p, &["ext", "verify", b]);
    assert_eq!((code, v["data"]["key"].as_str()), (0, Some(&*key)), "{v}");
    assert!(!p.exists());

    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(&p, &["ext", "review", b]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["permissions"][0]["capability"], "log", "{v}");
    assert_eq!(v["data"]["signature"]["trusted"], false, "{v}");
    assert!(v["data"]["refused"].is_string(), "{v}");
    assert_eq!(oxy(&p, &["ext", "install", b]).0, 1);

    let (code, v) = oxy(&p, &["ext", "publishers", "trust", "Acme", &key]);
    assert_eq!((code, v["data"][0]["name"].as_str()), (0, Some("Acme")));
    let (code, v) = oxy(&p, &["ext", "install", b, "--grant"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["signature"]["publisher"], "Acme", "{v}");
    assert_eq!(oxy(&p, &["ext", "enable", "loud"]).0, 0);

    // A manifest edited after signing fails before and in the project.
    write("1.0.1");
    assert_eq!(oxy(&p, &["ext", "verify", b]).0, 1);
    assert_eq!(oxy(&p, &["ext", "install", b]).0, 1);
    // Older versions need saying so.
    write("0.9.0");
    sign();
    let (code, v) = oxy(&p, &["ext", "install", b]);
    assert_ne!(code, 0, "{v}");
    assert_eq!(v["error"]["code"], "conflict", "{v}");
    let (code, v) = oxy(&p, &["ext", "install", b, "--allow-downgrade"]);
    assert_eq!((code, v["data"]["version"].as_str()), (0, Some("0.9.0")));

    let (code, v) = oxy(&p, &["ext", "publishers", "rm", "Acme"]);
    assert_eq!((code, v["data"].as_array().map(Vec::len)), (0, Some(0)));
    let (_, v) = oxy(&p, &["ext", "show", "loud"]);
    assert_eq!(v["data"]["loaded"], false, "{v}");
    assert!(v["data"]["blocked"].is_string(), "{v}");
}

#[test]
fn a_registry_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    let reg = dir.path().join("reg");
    let bundle = reg.join("loud").join("1.0.0");
    std::fs::create_dir_all(&bundle).unwrap();
    let m = samples::manifest("loud", &["payload-generator"], &["log"]).replace("0.1.0", "1.0.0")
        + "\ncategories = [\"fuzzing\"]\n";
    std::fs::write(bundle.join("oxytalon-extension.toml"), m).unwrap();
    std::fs::write(bundle.join("loud.wat"), samples::logging_generator()).unwrap();
    let key = |name: &str| {
        let f = dir.path().join(name).to_str().unwrap().to_owned();
        let (code, v) = oxy(&p, &["ext", "keygen", "--out", &f]);
        assert_eq!(code, 0, "{v}");
        (f, v["data"]["key"].as_str().unwrap().to_owned())
    };
    let ((acme, acme_key), (root, root_key)) = (key("acme.pem"), key("root.pem"));
    let r = reg.to_str().unwrap();
    let build = |more: &[&str]| {
        let mut a = vec!["ext", "registry", "build", r, "--key", &root];
        a.extend(more);
        oxy(&p, &a)
    };

    // Making one needs no project, and lists signed bundles only.
    let (code, v) = build(&["--name", "Lab"]);
    assert_eq!(code, 2, "{v}");
    let b = bundle.to_str().unwrap();
    let (code, v) = oxy(
        &p,
        &["ext", "sign", b, "--key", &acme, "--publisher", "Acme Labs"],
    );
    assert_eq!(code, 0, "{v}");
    let (code, v) = build(&["--name", "Lab"]);
    assert_eq!((code, v["data"]["serial"].as_u64()), (0, Some(1)), "{v}");
    assert_eq!(v["data"]["key"], root_key.as_str(), "{v}");
    assert!(!p.exists());

    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(&p, &["ext", "registry", "add", "lab", r]);
    assert_eq!((code, v["data"]["added"].as_bool()), (0, Some(false)));
    assert_eq!(v["data"]["registry"]["key"], root_key.as_str(), "{v}");
    let (code, v) = oxy(
        &p,
        &["ext", "registry", "add", "lab", r, "--key", &root_key],
    );
    assert_eq!((code, v["data"]["added"].as_bool()), (0, Some(true)), "{v}");

    let (code, v) = oxy(&p, &["ext", "search", "acme", "--category", "fuzzing"]);
    assert_eq!((code, v["data"]["total"].as_u64()), (0, Some(1)), "{v}");
    let x = &v["data"]["extensions"][0];
    assert_eq!(x["latest"]["permissions"][0]["name"], "log", "{v}");
    assert_eq!(x["publisher"]["trusted"], false, "{v}");

    let (_, v) = oxy(&p, &["ext", "search", "--installed"]);
    assert_eq!(v["data"]["total"], 0, "{v}");

    // Installing: the review names what the install is held to.
    let (code, v) = oxy(&p, &["ext", "get", "loud"]);
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["refused"].is_string(), "{v}");
    let (code, v) = oxy(&p, &["ext", "publishers", "trust", "Acme", &acme_key]);
    assert_eq!(code, 0, "{v}");
    let (code, v) = oxy(&p, &["ext", "get", "loud@1.0.0", "--registry", "lab"]);
    assert_eq!(code, 0, "{v}");
    let item = &v["data"]["items"][0];
    assert_eq!(item["permissions"][0]["capability"], "log", "{v}");
    let hash = v["data"]["confirm"].as_str().unwrap().to_owned();
    let install = |hash: &str| {
        let a = ["ext", "get", "loud", "--grant", "--enable", "--confirm"];
        oxy(&p, &[&a[..], &[hash]].concat())
    };
    assert_eq!(install("not-it").0, 1);
    let (code, v) = install(&hash);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["installed"][0]["loaded"], true, "{v}");

    // An update keeps the version it replaces; a pin holds either.
    let next = reg.join("loud").join("1.1.0");
    std::fs::create_dir_all(&next).unwrap();
    let m = samples::manifest("loud", &["payload-generator"], &["log"]).replace("0.1.0", "1.1.0");
    std::fs::write(next.join("oxytalon-extension.toml"), m).unwrap();
    std::fs::write(next.join("loud.wat"), samples::logging_generator()).unwrap();
    let n = next.to_str().unwrap();
    let sign = ["ext", "sign", n, "--key", &acme, "--publisher", "Acme Labs"];
    assert_eq!(oxy(&p, &sign).0, 0);
    assert_eq!(build(&[]).0, 0);
    assert_eq!(oxy(&p, &["ext", "registry", "refresh"]).0, 0);
    let (code, v) = oxy(&p, &["ext", "search", "--installed"]);
    assert_eq!((code, v["data"]["total"].as_u64()), (0, Some(1)), "{v}");
    let x = &v["data"]["extensions"][0]["installed"];
    assert_eq!(x["update"], true, "{v}");
    let (code, v) = oxy(&p, &["ext", "updates"]);
    assert_eq!((code, v["data"]["daily"].as_bool()), (0, Some(false)));
    assert_eq!(v["data"]["updates"][0]["version"], "1.1.0", "{v}");
    let (code, v) = oxy(&p, &["ext", "updates", "on"]);
    assert_eq!((code, v["data"]["daily"].as_bool()), (0, Some(true)), "{v}");
    let (code, v) = oxy(&p, &["ext", "update", "loud"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["items"][0]["change"], "update", "{v}");
    let hash = v["data"]["confirm"].as_str().unwrap().to_owned();
    assert_eq!(oxy(&p, &["ext", "pin", "loud"]).1["data"]["pinned"], true);
    assert_ne!(install(&hash).0, 0);
    assert_eq!(oxy(&p, &["ext", "unpin", "loud"]).0, 0);
    let (code, v) = install(&hash);
    assert_eq!(code, 0, "{v}");
    let (code, v) = oxy(&p, &["ext", "show", "loud"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["previous_version"], "1.0.0", "{v}");
    assert_eq!(v["data"]["source"], "lab", "{v}");
    let (code, v) = oxy(&p, &["ext", "rollback", "loud", "1.0.0"]);
    assert_eq!((code, v["data"]["version"].as_str()), (0, Some("1.0.0")));

    // A withdrawal reaches the project with the next refresh.
    let (code, v) = build(&[
        "--withdraw",
        "loud@1.0.0=leaks tokens",
        "--withdraw",
        "loud@1.1.0=leaks more",
    ]);
    assert_eq!((code, v["data"]["name"].as_str()), (0, Some("Lab")), "{v}");
    let (code, v) = oxy(&p, &["ext", "registry", "refresh"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["results"][0]["state"], "updated", "{v}");
    let (code, v) = oxy(&p, &["ext", "info", "loud"]);
    assert_eq!(code, 0, "{v}");
    let x = &v["data"]["extensions"][0];
    assert_eq!(x["versions"][1]["withdrawn"], "leaks tokens", "{v}");
    assert!(x["latest"].is_null(), "{v}");

    // The installed version stops, until a person lets it run.
    let is_loaded = || {
        let (_, v) = oxy(&p, &["ext", "show", "loud"]);
        v["data"]["loaded"].as_bool().unwrap()
    };
    let (_, v) = oxy(&p, &["ext", "updates"]);
    assert_eq!(v["data"]["withdrawn"][0]["reason"], "leaks tokens", "{v}");
    assert!(!is_loaded());
    assert_eq!(
        oxy(&p, &["ext", "allow-withdrawn", "loud", "1.1.0"]).0,
        1,
        "not the installed one"
    );
    assert_eq!(oxy(&p, &["ext", "allow-withdrawn", "loud", "1.0.0"]).0, 0);
    assert!(is_loaded());
    let undo = ["ext", "allow-withdrawn", "loud", "1.0.0", "--undo"];
    assert_eq!(oxy(&p, &undo).0, 0);
    assert!(!is_loaded());

    let (code, v) = oxy(&p, &["ext", "registry", "rm", "lab"]);
    assert_eq!((code, v["data"].as_array().map(Vec::len)), (0, Some(0)));
    assert_eq!(oxy(&p, &["ext", "info", "loud"]).0, 3);
}

#[test]
fn a_registry_is_checked_before_it_is_signed() {
    let dir = tempdir();
    let p = dir.path().join("p");
    let reg = dir.path().join("reg");
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (acme, root, last) = (path("acme.pem"), path("root.pem"), path("last.index"));
    for k in [&acme, &root] {
        assert_eq!(oxy(&p, &["ext", "keygen", "--out", k]).0, 0);
    }
    let add = |version: &str, manifest: String| {
        let b = reg.join("loud").join(version);
        std::fs::create_dir_all(&b).unwrap();
        let m = manifest.replace("0.1.0", version);
        std::fs::write(b.join("oxytalon-extension.toml"), m).unwrap();
        std::fs::write(b.join("loud.wat"), samples::logging_generator()).unwrap();
        let b = b.to_str().unwrap();
        let a = ["ext", "sign", b, "--key", &acme, "--publisher", "Acme"];
        assert_eq!(oxy(&p, &a).0, 0);
    };
    let r = reg.to_str().unwrap();
    let check = |more: &[&str]| oxy(&p, &[&["ext", "registry", "check", r], more].concat());
    let build = |more: &[&str]| {
        let a = ["ext", "registry", "build", r, "--key", &root];
        oxy(&p, &[&a[..], more].concat())
    };
    let good = || samples::manifest("loud", &["payload-generator"], &["log"]);

    // No key and no project: what the first index would list.
    add("1.0.0", good());
    let (code, v) = check(&[]);
    assert_eq!(code, 0, "{v}");
    let kinds = |v: &serde_json::Value| -> Vec<String> {
        let l = v["data"]["changes"].as_array().unwrap();
        l.iter()
            .map(|c| c["kind"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(kinds(&v), ["new_publisher", "new_extension"]);
    let index = reg.join("oxytalon-registry.index");
    assert!(!index.exists());
    let (code, v) = build(&["--name", "Lab"]);
    assert_eq!((code, kinds(&v).len()), (0, 2), "{v}");
    std::fs::copy(&index, &last).unwrap();
    assert_eq!(kinds(&check(&["--previous", &last]).1).len(), 0);

    // A signed bundle whose manifest hides what the component imports is
    // refused by the check and by the build.
    add(
        "1.1.0",
        samples::manifest("loud", &["payload-generator"], &[]),
    );
    let (code, v) = check(&["--previous", &last]);
    assert_eq!(code, 2, "{v}");
    assert_eq!(build(&[]).0, 2);
    add("1.1.0", good());
    assert_eq!(kinds(&check(&["--previous", &last]).1), ["new_version"]);

    // Changing what is published, signed or not.
    add("1.0.0", good() + "\n# changed\n");
    assert_ne!(check(&["--previous", &last]).0, 0);
    add("1.0.0", good());

    // A proposed change may not bring an index of its own.
    let text = std::fs::read(&index).unwrap();
    let a = ["ext", "registry", "build", r, "--key", &acme, "--name", "X"];
    std::fs::remove_file(&index).unwrap();
    assert_ne!(check(&["--previous", &last]).0, 0, "gone");
    assert_eq!(oxy(&p, &a).0, 0);
    assert_ne!(check(&["--previous", &last]).0, 0, "another key");
    std::fs::write(&index, text).unwrap();

    // Ratings are listed and kept.
    let ratings = path("ratings.json");
    std::fs::write(
        &ratings,
        r#"{"as_of_ms": 9, "extensions": {"loud": {"up": 4, "down": 1, "reviews": 2,
            "url": "https://github.com/o/r/discussions/1"}}}"#,
    )
    .unwrap();
    assert_eq!(build(&["--ratings", &ratings]).0, 0);
    assert_eq!(kinds(&check(&["--previous", &last]).1).len(), 0, "newer");
    assert_eq!(build(&[]).0, 0);
    let text = std::fs::read_to_string(&index).unwrap();
    let key = text.split(' ').nth(1).unwrap();
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(&p, &["ext", "registry", "add", "lab", r, "--key", key]);
    assert_eq!(code, 0, "{v}");
    let (_, v) = oxy(&p, &["ext", "search", "loud"]);
    assert_eq!(v["data"]["extensions"][0]["rating"]["up"], 4, "{v}");

    // A link must not pull in another file of the keeper's computer.
    #[cfg(unix)]
    {
        let wat = reg.join("loud/1.1.0/loud.wat");
        std::fs::remove_file(&wat).unwrap();
        std::os::unix::fs::symlink(&root, &wat).unwrap();
        let (code, v) = check(&[]);
        assert_eq!(code, 2, "{v}");
        assert!(v.to_string().contains("is a link"), "{v}");
    }
}

#[test]
fn settings_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    let manifest = samples::manifest("conf", &["payload-generator"], &[])
        + "\n[[setting]]\nname = \"rounds\"\ntitle = \"Rounds\"\ntype = \"integer\"\n\
           default = 2\nmax = 9\n\n[[setting]]\nname = \"api-key\"\ntitle = \"API key\"\n\
           type = \"secret\"\nrequired = true\n";
    std::fs::write(bundle.join("oxytalon-extension.toml"), manifest).unwrap();
    std::fs::write(bundle.join("conf.wat"), samples::settings_generator()).unwrap();
    let b = bundle.to_str().unwrap();
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["modules", "loadable", "--allow-unsigned"]).0, 0);

    // A person sees what it asks for before installing it.
    let (_, v) = oxy(&p, &["ext", "review", b]);
    assert_eq!(v["data"]["settings"][1]["type"], "secret", "{v}");
    assert_eq!(oxy(&p, &["ext", "install", b]).0, 0);
    let (_, v) = oxy(&p, &["ext", "show", "conf"]);
    assert_eq!(v["data"]["settings_needed"][0], "api-key", "{v}");

    let conf = |more: &[&str]| {
        let mut args = vec!["ext", "settings", "conf"];
        args.extend(more);
        oxy(&p, &args)
    };
    let (code, v) = conf(&["--set", "rounds=5"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["settings"][0]["value"], 5, "{v}");
    let (code, v) = conf(&["--set", "rounds=10"]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (2, Some("invalid_argument")),
        "{v}"
    );
    let (_, v) = conf(&["--unset", "rounds"]);
    assert_eq!(v["data"]["settings"][0]["value"], 2, "{v}");

    // A secret comes from the environment, and no answer repeats it.
    let (code, v) = conf(&["--set", "api-key=hunter2"]);
    assert_ne!(code, 0);
    assert!(!v.to_string().contains("hunter2"), "{v}");
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(&p)
        .args(["ext", "settings", "conf", "--secret", "api-key"])
        .args(["--from-env", "OXY_TEST_KEY"])
        .env("OXY_TEST_KEY", "hunter2")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let (_, v) = conf(&[]);
    assert_eq!(v["data"]["settings"][1]["set"], true, "{v}");
    for v in [
        v,
        oxy(&p, &["ext", "show", "conf"]).1,
        oxy(&p, &["audit", "list"]).1,
    ] {
        assert!(!v.to_string().contains("hunter2"), "{v}");
    }
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(!text.contains("hunter2"), "{text}");
}
