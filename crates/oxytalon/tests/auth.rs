//! `oxytalon auth` against a live daemon: the Auth workbench compute surface
//! (JWT, OAuth/OIDC, PKCE, SAML, redirect-URI candidates) reached through the
//! full proto/CLI path. Read-only — nothing is sent to a target.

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

const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_auth_workbench_from_the_cli() {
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
    let me = Origin::User("t".into());
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine.new_engagement(&me, "auth e2e", scope).unwrap();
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

    // JWT: inspect and verify.
    let (code, out) = run(v(&[
        "auth",
        "token",
        "inspect",
        JWT,
        "--verify-key",
        "your-256-bit-secret",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["alg"], "HS256");
    assert_eq!(out["data"]["verified"], true);

    // JWT: mint an alg:none token.
    let (code, out) = run(v(&["auth", "token", "mint", "alg-none", "--token", JWT])).await;
    assert_eq!(code, 0, "{out}");
    assert!(out["data"]["token"].as_str().unwrap().ends_with('.'));

    // PKCE RFC 7636 vector.
    let (code, out) = run(v(&[
        "auth",
        "pkce",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "--challenge",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["check"]["matches"], true);

    // OAuth: an implicit flow raises issues.
    let (code, out) = run(v(&[
        "auth",
        "oauth",
        "--authorize",
        "https://as.example/authorize?response_type=token&client_id=abc&redirect_uri=https://app.example/cb",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["flow_kind"], "implicit");
    assert!(!out["data"]["checks"].as_array().unwrap().is_empty());

    // SAML: inspect an unsigned Response.
    let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r1"><saml:Issuer>https://idp.example</saml:Issuer><saml:Assertion ID="a1"><saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
    let message = oxytalon_auth::saml::encode_post(xml.as_bytes());
    let (code, out) = run(v(&["auth", "saml", "inspect", &message])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["doc"]["kind"], "response");

    // Redirect-URI candidates use the attacker host.
    let (code, out) = run(v(&[
        "auth",
        "redirect",
        "https://app.example/callback",
        "evil.test",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert!(
        out["data"]["mutations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["redirect_uri"]
                .as_str()
                .unwrap_or("")
                .contains("evil.test"))
    );

    // The active redirect-URI scan, previewed (sends nothing): exercises the
    // proto/CLI/convert/handler path of the Send-class job.
    let (code, out) = run(v(&[
        "auth",
        "redirect-scan",
        "https://as.example/authorize?response_type=code&client_id=abc&redirect_uri=https://app.example/cb&state=xyz",
        "evil.test",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["kind"], "oauth_redirect");
    assert_eq!(out["data"]["state"], "preview");
    assert_eq!(out["data"]["id"], 0);

    oxytalon_api::connect(&p)
        .await
        .unwrap()
        .shutdown(oxytalon_api::pb::ShutdownRequest {})
        .await
        .ok();
}
