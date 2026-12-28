//! `oxytalon session ...` and `--session-profile` end to end: the test
//! serves an engine on the project socket and drives the real binary
//! against a local origin that hands out a session cookie and a fresh CSRF
//! token per page view and rejects reused tokens.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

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

/// A counter and the unused tokens of each session.
type Tokens = (u64, HashMap<String, HashSet<String>>);

/// `GET /form`: a session cookie (new if none) and a page with a fresh
/// token. `POST /do` needs the cookie and an unused token of that session.
async fn lab() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let tokens: Arc<Mutex<Tokens>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tokens = tokens.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let head_end = loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&got[..head_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().to_string())
                    })
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                while got.len() < head_end + len {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&got[head_end..]).into_owned();
                let sid = head.lines().find_map(|l| {
                    l.strip_prefix("Cookie: ")?
                        .split("; ")
                        .find_map(|p| p.strip_prefix("sid=").map(str::to_string))
                });
                let (status, extra, text) = {
                    let mut t = tokens.lock().unwrap();
                    if head.starts_with("GET /form") {
                        let (sid, fresh) = match sid.filter(|s| t.1.contains_key(s)) {
                            Some(s) => (s, false),
                            None => {
                                t.0 += 1;
                                let s = format!("s{}", t.0);
                                t.1.insert(s.clone(), HashSet::new());
                                (s, true)
                            }
                        };
                        t.0 += 1;
                        let token = format!("tok{}", t.0);
                        t.1.get_mut(&sid).unwrap().insert(token.clone());
                        (
                            200,
                            if fresh {
                                format!("Set-Cookie: sid={sid}; Path=/\r\n")
                            } else {
                                String::new()
                            },
                            format!("<meta name=\"csrf-token\" content=\"{token}\">"),
                        )
                    } else {
                        let tok = body
                            .split('&')
                            .find_map(|p| p.strip_prefix("csrf="))
                            .unwrap_or_default();
                        let ok =
                            sid.is_some_and(|s| t.1.get_mut(&s).is_some_and(|set| set.remove(tok)));
                        if ok {
                            (200, String::new(), "done".to_string())
                        } else {
                            (403, String::new(), "bad token".to_string())
                        }
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_from_the_cli() {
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
    let port = lab().await;
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "lab", scope)
        .unwrap();
    let server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    // The CLI needs the daemon listening.
    for _ in 0..250 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let form = dir.path().join("form.txt");
    std::fs::write(&form, b"GET /form HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let action = dir.path().join("do.txt");
    std::fs::write(
        &action,
        b"POST /do HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 20\r\n\r\nx=\xc2\xa71\xc2\xa7&csrf={{csrf}}",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let pp = p.clone();
    let (f, a, u) = (
        form.to_str().unwrap().to_string(),
        action.to_str().unwrap().to_string(),
        url.clone(),
    );
    blocking(move || {
        let ok = |args: &[&str]| {
            let (code, v) = oxy(&pp, args);
            assert_eq!(code, 0, "{args:?}: {v}");
            v
        };
        ok(&[
            "replay", "new", "--target", &u, "--raw", &f, "--name", "form",
        ]);
        ok(&["replay", "new", "--target", &u, "--raw", &a, "--name", "do"]);
        let v = ok(&["session", "new", "lab"]);
        assert_eq!(v["data"]["name"], "lab");
        // A plain send: no cookie, a placeholder nobody filled: refused.
        let v = ok(&["replay", "send", "do"]);
        assert_eq!(v["data"]["flow"]["status"], 403);

        ok(&[
            "session",
            "macro",
            "add",
            "lab",
            "fetch",
            "--step",
            "replay:form",
            "--trigger",
            "before",
            "--extract",
            "csrf=meta:csrf-token",
        ]);
        for _ in 0..3 {
            let v = ok(&["replay", "send", "do", "--session-profile", "lab"]);
            assert_eq!(v["data"]["flow"]["status"], 200, "{v}");
            assert_eq!(v["data"]["session_flows"].as_array().unwrap().len(), 1);
        }
        let v = ok(&["session", "show", "lab"]);
        let vars = v["data"]["variables"].as_array().unwrap();
        assert_eq!(vars[0]["name"], "csrf");
        assert_eq!(v["data"]["cookies"][0]["name"], "sid");
        assert_eq!(v["data"]["requests"], 3);

        // A fuzz job: every request gets its own token (the § point is
        // filled first, then the profile applies).
        let v = ok(&[
            "fuzz",
            "start",
            "--session",
            "do",
            "--session-profile",
            "lab",
            "--payloads",
            "list:a,b,c,d,e",
            "--rate",
            "100",
            "--wait",
        ]);
        assert_eq!(v["data"]["state"], "done", "{v}");
        let id = v["data"]["id"].as_i64().unwrap().to_string();
        let v = ok(&["fuzz", "results", &id]);
        let rows = v["data"]["results"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|r| r["status"] == 200), "{v}");

        // Macro run and flows; rule add/rm; jar show/clear; var set; track.
        let v = ok(&["session", "macro", "run", "lab", "fetch"]);
        assert_eq!(v["data"]["extracted"][0]["variable"], "csrf");
        let flow = v["data"]["steps"][0]["flow_id"]
            .as_i64()
            .unwrap()
            .to_string();
        let v = ok(&["session", "flows", &flow]);
        assert_eq!(v["data"]["links"][0]["macro"], "fetch");
        let v = ok(&[
            "session",
            "rule",
            "add",
            "lab",
            "--inject",
            "csrf=header:X-CSRF",
        ]);
        assert_eq!(
            v["data"]["rules"][0]["text"],
            "inject csrf into header:X-CSRF"
        );
        ok(&["session", "rule", "rm", "lab", "1"]);
        let v = ok(&["session", "jar", "show", "lab"]);
        assert_eq!(v["data"].as_array().unwrap().len(), 1);
        ok(&["session", "jar", "clear", "lab"]);
        ok(&["session", "var", "set", "lab", "csrf", "stale"]);
        ok(&["session", "track", "lab", "*.lab.test"]);
        let v = ok(&["session", "list"]);
        assert_eq!(v["data"]["profiles"][0]["track_hosts"][0], "*.lab.test");
        assert_eq!(
            v["data"]["profiles"][0]["cookies"]
                .as_array()
                .map_or(0, Vec::len),
            0
        );
        // Errors: unknown profile, bad rule.
        let (code, v) = oxy(&pp, &["replay", "send", "do", "--session-profile", "nope"]);
        assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
        let (code, _) = oxy(
            &pp,
            &["session", "rule", "add", "lab", "--extract", "csrf=body:x"],
        );
        assert_eq!(code, 2);
        // Credentials: set, secrets from the environment, shown by name only.
        let v = ok(&[
            "session",
            "credential",
            "oauth2",
            "lab",
            "--token-url",
            "https://auth.lab.test/oauth/token",
            "--client-id",
            "app",
            "--scope",
            "api",
            "--param",
            "resource=x",
            "--refresh-on",
            "401,403",
            "--record",
            "as-sent",
        ]);
        let cred: serde_json::Value =
            serde_json::from_str(v["data"]["credential_json"].as_str().unwrap()).unwrap();
        assert_eq!(cred["grant"], "client_credentials");
        assert_eq!(cred["refresh_on"], serde_json::json!([401, 403]));
        assert_eq!(cred["record"], "as_sent");
        assert_eq!(cred["extra"][0]["name"], "resource");
        let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
            .arg("--project")
            .arg(&pp)
            .args([
                "--no-start",
                "session",
                "secret",
                "set",
                "lab",
                "client_secret",
                "--from-env",
                "OXY_TEST_SECRET",
            ])
            .env("OXY_TEST_SECRET", "very-secret-value")
            .env("OXYTALON_LOG", "warn")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v = ok(&["session", "credential", "show", "lab"]);
        assert_eq!(v["data"]["secrets"], serde_json::json!(["client_secret"]));
        assert!(!v.to_string().contains("very-secret-value"));
        let (code, _) = oxy(
            &pp,
            &[
                "session",
                "secret",
                "set",
                "lab",
                "nope",
                "--from-env",
                "PATH",
            ],
        );
        assert_eq!(code, 2);
        ok(&["session", "secret", "rm", "lab", "client_secret"]);
        ok(&["session", "credential", "bearer", "lab"]);
        let (code, v) = oxy(&pp, &["session", "token", "fetch", "lab"]);
        assert_eq!(code, 2, "a bearer credential has no token endpoint: {v}");
        ok(&["session", "token", "clear", "lab"]);
        ok(&["session", "sent", "clear", "lab"]);
        let v = ok(&["session", "credential", "rm", "lab"]);
        assert_eq!(
            v["data"]["credential_json"].as_str().unwrap_or_default(),
            ""
        );
        // Signers: HMAC and SigV4 set from flags, shown, re-sign hosts,
        // removed (which stops re-signing).
        let v = ok(&[
            "session",
            "signer",
            "hmac",
            "lab",
            "--parts",
            "method,path,timestamp,body_sha256",
            "--header",
            "X-Signature",
            "--timestamp-header",
            "X-Timestamp",
        ]);
        let sg: serde_json::Value =
            serde_json::from_str(v["data"]["signer_json"].as_str().unwrap()).unwrap();
        assert_eq!(sg["type"], "hmac");
        assert_eq!(sg["header"], "X-Signature");
        assert_eq!(sg["parts"][3], "body_sha256");
        let (code, _) = oxy(
            &pp,
            &["session", "signer", "hmac", "lab", "--parts", "nope"],
        );
        assert_eq!(code, 2);
        let v = ok(&["session", "signer", "resign", "lab", "api.lab.test"]);
        assert_eq!(v["data"]["resign_hosts"][0], "api.lab.test");
        let v = ok(&[
            "session",
            "signer",
            "aws-sigv4",
            "lab",
            "--access-key-id",
            "AKIDEXAMPLE",
            "--region",
            "eu-west-1",
            "--service",
            "execute-api",
        ]);
        let sg: serde_json::Value =
            serde_json::from_str(v["data"]["signer_json"].as_str().unwrap()).unwrap();
        assert_eq!(sg["type"], "aws_sigv4");
        assert_eq!(sg["region"], "eu-west-1");
        let v = ok(&["session", "signer", "show", "lab"]);
        assert_eq!(v["data"]["resign_hosts"][0], "api.lab.test");
        let v = ok(&["session", "signer", "rm", "lab"]);
        assert_eq!(v["data"]["signer_json"].as_str().unwrap_or_default(), "");
        assert!(
            v["data"]["resign_hosts"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
        // The session check: set, shown, run, refused without its macro.
        let v = ok(&[
            "session",
            "check",
            "set",
            "lab",
            "--request",
            "replay:form",
            "--logged-in",
            "--status",
            "200",
            "--match",
            "csrf-token",
            "--every",
            "10",
            "--login",
            "fetch",
        ]);
        assert_eq!(v["data"]["check"]["login"], "fetch");
        assert_eq!(v["data"]["check"]["every"], 10);
        let v = ok(&["session", "check", "run", "lab"]);
        assert_eq!(v["data"]["logged_in"], true, "{v}");
        assert_eq!(v["data"]["status"], 200);
        let (code, _) = oxy(&pp, &["session", "macro", "rm", "lab", "fetch"]);
        assert_eq!(code, 2, "the check still needs the macro");
        let (code, _) = oxy(
            &pp,
            &[
                "session",
                "check",
                "set",
                "lab",
                "--request",
                "replay:form",
                "--login",
                "nope",
                "--status",
                "200",
            ],
        );
        assert_eq!(code, 2);
        let v = ok(&["session", "check", "rm", "lab"]);
        assert!(v["data"]["check"].is_null(), "{v}");
        ok(&["session", "macro", "rm", "lab", "fetch"]);
        ok(&["session", "rm", "lab"]);
        let v = ok(&["audit", "--limit", "200"]);
        assert!(!v.to_string().contains("very-secret-value"));
        let actions: Vec<&str> = v["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["action"].as_str())
            .collect();
        for a in [
            "session.create",
            "session.macro.add",
            "session.macro.run",
            "session.check.set",
            "session.check.run",
            "session.rule.add",
            "session.jar.clear",
            "session.credential.set",
            "session.secret.set",
            "session.token.clear",
            "session.signer.set",
            "session.resign.set",
            "session.delete",
        ] {
            assert!(actions.contains(&a), "{a}: {actions:?}");
        }
    })
    .await;
    server.abort();
}
