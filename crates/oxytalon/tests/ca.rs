//! `oxytalon ca` against a live daemon: show, export with the key, import
//! another CA (and a mismatched key refused), and regenerate.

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
async fn the_ca_from_the_cli() {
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

    let (code, out) = run(&["ca", "show"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["imported"], false);
    let first = out["data"]["sha256"].as_str().unwrap().to_string();
    assert_eq!(first.len(), 64);

    // Export with the key: the key file is new and owner-only.
    let cert_out = dir.path().join("exp.pem");
    let key_out = dir.path().join("exp.key.pem");
    // Not without a confirmation.
    let without = ["ca", "export", "--key-out", key_out.to_str().unwrap()];
    let (code, out) = run(&without).await;
    assert_eq!(code, 2, "{out}");
    assert!(!key_out.exists());
    let (code, out) = run(&[
        "ca",
        "export",
        "--out",
        cert_out.to_str().unwrap(),
        "--key-out",
        key_out.to_str().unwrap(),
        "--yes",
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    let key = std::fs::read_to_string(&key_out).unwrap();
    assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // It does not overwrite a file.
    let (code, _) = run(&[
        "ca",
        "export",
        "--out",
        cert_out.to_str().unwrap(),
        "--key-out",
        key_out.to_str().unwrap(),
        "--yes",
    ])
    .await;
    assert_ne!(code, 0);

    // Import another CA's pair.
    let other = tempfile::tempdir().unwrap();
    let theirs = oxytalon_proxy::CertificateAuthority::load_or_create(other.path()).unwrap();
    let cert = other.path().join("ca").join("ca.pem");
    let their_key = other.path().join("ca").join("ca.key.pem");
    let (code, out) = run(&[
        "ca",
        "import",
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        their_key.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["imported"], true);
    let sha: String = theirs
        .cert_sha256()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(out["data"]["sha256"], sha.as_str());
    // A key that does not belong to the certificate is refused.
    let (code, out) = run(&[
        "ca",
        "import",
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key_out.to_str().unwrap(),
        "--yes",
    ])
    .await;
    assert_ne!(code, 0);
    assert_eq!(out["error"]["code"], "invalid_argument", "{out}");

    // Regenerate needs --yes.
    let (code, _) = run(&["ca", "regenerate"]).await;
    assert_ne!(code, 0);
    let (code, out) = run(&["ca", "regenerate", "--yes"]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["imported"], false);
    assert_ne!(out["data"]["sha256"], first.as_str());
    assert_ne!(out["data"]["sha256"], sha.as_str());
    let audit = serde_json::to_string(&engine.audit(50).unwrap()).unwrap();
    for action in ["ca.export_key", "ca.import", "ca.regenerate"] {
        assert!(audit.contains(action), "{action}");
    }
    assert!(!audit.contains("PRIVATE KEY"));
}
