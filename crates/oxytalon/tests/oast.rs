//! `oxytalon oast` through the real binary and daemon: off by default, the
//! interactsh note, a self-hosted listener that a callback reaches while
//! `oast test` polls, and no token in any output.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn cmd(project: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .env_remove("OXYTALON_OAST_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn parse(what: &str, stdout: &[u8], stderr: &[u8]) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(stdout);
    serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{what}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(stderr)
        )
    })
}

/// Run the CLI with pipes (JSON envelope), failing after a minute.
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value, String) {
    let mut c = cmd(project, args);
    let what = format!("{args:?}");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(c.output());
    });
    let out = rx
        .recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("{what} did not return within a minute"))
        .expect("run oxytalon");
    let json = parse(&what, &out.stdout, &out.stderr);
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), json, all)
}

/// A short temporary directory (Unix socket paths are short).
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
fn oast_cli_end_to_end() {
    let dir = tempdir();
    let p = dir.path().join("p");
    // The OAST module is off in a new project unless chosen at setup.
    assert_eq!(oxy(&p, &["init", "--enable", "oast"]).0, 0);

    // Off by default; nothing starts.
    let (code, v, _) = oxy(&p, &["--oneshot", "oast", "status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["settings"]["provider"], "off");
    assert_eq!(v["data"]["running"], false);

    // Interactsh is an explicit, ungated choice; the note says what it means.
    let (code, v, all) = oxy(
        &p,
        &[
            "--oneshot",
            "oast",
            "configure",
            "--provider",
            "interactsh",
            "--token",
            "tok-s3cret",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["token_set"], true);
    assert!(v["data"]["note"].as_str().unwrap().contains("third-party"));
    assert!(!all.contains("s3cret"));
    let (code, v, all) = oxy(&p, &["--oneshot", "oast", "status", "--no-sample"]);
    assert_eq!(code, 0, "{v}");
    assert!(
        v["data"]["settings"]["note"]
            .as_str()
            .unwrap()
            .contains("self-hosted")
    );
    assert!(!all.contains("s3cret"));
    let (_, v, _) = oxy(&p, &["--oneshot", "audit", "--limit", "20"]);
    assert!(v.to_string().contains("oast.configure"));
    assert!(!v.to_string().contains("s3cret"));

    // A public listener needs --allow-remote.
    let (code, v, _) = oxy(
        &p,
        &[
            "--oneshot",
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://oast.example.test",
            "--listen",
            "0.0.0.0:0",
        ],
    );
    assert_ne!(code, 0, "{v}");
    assert_eq!(v["error"]["code"], "permission_denied");

    // Self-hosted, in the daemon.
    let _stop = StopOnDrop(&p);
    let (code, v, _) = oxy(
        &p,
        &[
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://oast.example.test",
            "--listen",
            "127.0.0.1:0",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert!(v["data"].get("note").is_none() || v["data"]["note"].is_null());
    let (code, v, _) = oxy(&p, &["oast", "status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["running"], true, "{v}");
    let bound = v["data"]["listening"].as_str().unwrap().to_string();
    assert!(
        v["data"]["sample"]["url"]
            .as_str()
            .unwrap()
            .starts_with("http://oast.example.test/")
    );

    // `oast test` prints the URL at once, then polls; a request lands.
    let mut child = cmd(&p, &["oast", "test", "--polls", "30", "--interval", "1"])
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    let url = line
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap_or_else(|| panic!("no URL in {line:?}"))
        .to_string();
    let path = url.trim_start_matches("http://oast.example.test");
    let mut s = std::net::TcpStream::connect(&bound).unwrap();
    write!(
        s,
        "GET {path}?q=1 HTTP/1.1\r\nHost: oast.example.test\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(child.wait().unwrap().success(), "{stdout}");
    let v: serde_json::Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(v["data"]["probe"]["url"], url.as_str());
    let got = v["data"]["interactions"].as_array().unwrap();
    assert_eq!(got.len(), 1, "{v}");
    assert_eq!(got[0]["kind"], "http");
    assert!(got[0]["raw"].as_str().unwrap().starts_with("GET /"));

    // Collaborator: a payload tied to nothing that exists is refused; a
    // labelled one is watched, and its callback is listed with the label.
    let (code, v, _) = oxy(&p, &["oast", "new", "--job", "9999"]);
    assert_ne!(code, 0, "{v}");
    assert_eq!(v["error"]["code"], "not_found");
    let (code, v, _) = oxy(&p, &["oast", "new", "--label", "blind xss: support form"]);
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["data"]["live"], true);
    assert_eq!(v["data"]["source"], "manual");
    let url = v["data"]["url"].as_str().unwrap().to_string();
    let path = url.trim_start_matches("http://oast.example.test");
    let mut s = std::net::TcpStream::connect(&bound).unwrap();
    write!(
        s,
        "POST {path}/x HTTP/1.1\r\nHost: oast.example.test\r\nContent-Length: 4\r\n\r\nc=ok"
    )
    .unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    let mut got = serde_json::Value::Null;
    for _ in 0..100 {
        let (code, v, _) = oxy(&p, &["oast", "interactions", "--payload", &id]);
        assert_eq!(code, 0, "{v}");
        if v["data"].as_array().is_some_and(|a| !a.is_empty()) {
            got = v;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let i = &got["data"][0];
    assert_eq!(i["kind"], "http", "{got}");
    assert_eq!(i["label"], "blind xss: support form");
    assert!(i["raw"].as_str().unwrap().ends_with("c=ok"));
    let (code, v, _) = oxy(&p, &["oast", "payloads", "--hit"]);
    assert_eq!(code, 0, "{v}");
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    // This one and `oast test`'s probe (stored and watched too).
    assert_eq!(ids.len(), 2, "{v}");
    assert_eq!(ids[0], id);
    // `oast list` is the same listing.
    let (code, listed, _) = oxy(&p, &["oast", "list", "--hit"]);
    assert_eq!((code, &listed["data"]), (0, &v["data"]), "{listed}");
    let (code, v, _) = oxy(&p, &["oast", "show", &id]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["payload"]["interactions"], 1);
    assert_eq!(v["data"]["interactions"].as_array().unwrap().len(), 1);
    let (_, v, _) = oxy(&p, &["audit", "--limit", "50"]);
    assert!(v.to_string().contains("oast.payload"));

    // Off again: the listener stops.
    let (code, v, _) = oxy(&p, &["oast", "configure", "--provider", "off"]);
    assert_eq!(code, 0, "{v}");
    let (_, v, _) = oxy(&p, &["oast", "status"]);
    assert_eq!(v["data"]["running"], false);
}

/// A DNS A query for `name`.
fn a_query(name: &str) -> Vec<u8> {
    let mut p = vec![0x51, 0x15, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    p
}

#[test]
fn oast_cli_with_a_dns_zone() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init", "--enable", "oast"]).0, 0);

    // DNS settings are checked: the public URL's host must be the zone.
    let (code, v, _) = oxy(
        &p,
        &[
            "--oneshot",
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://elsewhere.test",
            "--listen",
            "127.0.0.1:0",
            "--dns-domain",
            "oast.test",
            "--dns-listen",
            "127.0.0.1:0",
        ],
    );
    assert_ne!(code, 0, "{v}");
    assert_eq!(v["error"]["code"], "invalid_argument");

    let _stop = StopOnDrop(&p);
    let (code, v, _) = oxy(
        &p,
        &[
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://oast.test",
            "--listen",
            "127.0.0.1:0",
            "--dns-domain",
            "oast.test",
            "--dns-listen",
            "127.0.0.1:0",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["dns_domain"], "oast.test");
    let (code, v, _) = oxy(&p, &["oast", "status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["protocols"], serde_json::json!(["dns", "http"]));
    let udp = v["data"]["dns"]["udp"].as_str().unwrap().to_string();
    assert_eq!(v["data"]["dns"]["zone"], "oast.test");
    assert_eq!(
        v["data"]["dns"]["answers"],
        serde_json::json!(["127.0.0.1"])
    );
    assert!(
        v["data"]["sample"]["host"]
            .as_str()
            .unwrap()
            .ends_with(".oast.test")
    );

    // A payload's DNS name is looked up: one dns callback.
    let (code, v, _) = oxy(&p, &["oast", "new", "--label", "blind ssrf"]);
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["id"].as_str().unwrap().to_string();
    let host = v["data"]["host"].as_str().unwrap().to_string();
    assert_eq!(host, format!("{id}.oast.test"));
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.send_to(&a_query(&format!("exfil.{host}")), &udp).unwrap();
    let mut buf = [0u8; 512];
    let n = s.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[127, 0, 0, 1], "resolves to the answer");
    let mut got = serde_json::Value::Null;
    for _ in 0..100 {
        let (code, v, _) = oxy(&p, &["oast", "interactions", "--payload", &id]);
        assert_eq!(code, 0, "{v}");
        if v["data"].as_array().is_some_and(|a| !a.is_empty()) {
            got = v;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let i = &got["data"][0];
    assert_eq!(i["kind"], "dns", "{got}");
    assert_eq!(i["label"], "blind ssrf");
    assert!(
        i["raw"]
            .as_str()
            .unwrap()
            .starts_with(&format!("A? exfil.{host}  udp")),
        "{i}"
    );
    let (code, v, _) = oxy(&p, &["oast", "status", "--no-sample"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["dns"]["matched"], 1, "{v}");

    // `oast test` names the DNS name and looks it up from here (the test
    // zone does not resolve publicly, so the lookup reports an error).
    let (code, v, all) = oxy(&p, &["oast", "test", "--polls", "1", "--interval", "1"]);
    assert_eq!(code, 0, "{v}");
    assert!(all.contains("DNS name: "), "{all}");
    let lookup = &v["data"]["lookup"];
    assert!(
        lookup["name"].as_str().unwrap().ends_with(".oast.test"),
        "{v}"
    );
    let (code, v, _) = oxy(
        &p,
        &[
            "oast",
            "test",
            "--polls",
            "1",
            "--interval",
            "1",
            "--no-lookup",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["lookup"].is_null());
}
