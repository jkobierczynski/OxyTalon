//! Loads the real example components from `extensions/` and exercises them
//! through the host, so the SDK and the examples keep working against this
//! host. The components are built by `extensions/scripts/build.sh` to
//! `extensions/dist/`; this test skips when they are missing, unless
//! `OXYTALON_REQUIRE_EXAMPLES` is set (CI sets it after building them).

use std::collections::BTreeSet;
use std::path::PathBuf;

use oxytalon_ext::{Export, Host, Limits, NoServices, ui};

fn dist(bundle: &str, wasm: &str) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../extensions/dist")
        .join(bundle)
        .join(wasm);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            if std::env::var_os("OXYTALON_REQUIRE_EXAMPLES").is_some() {
                panic!(
                    "{} is missing; run extensions/scripts/build.sh first",
                    path.display()
                );
            }
            eprintln!(
                "skipping: {} not built (run extensions/scripts/build.sh)",
                path.display()
            );
            None
        }
    }
}

/// The SDK's copy of the interface must not drift from the host's.
#[test]
fn wit_copy_matches_host() {
    let host = include_str!("../wit/extension.wit");
    let copy = include_str!("../../../extensions/wit/extension.wit");
    assert_eq!(
        host, copy,
        "extensions/wit/extension.wit drifted from crates/ext/wit/extension.wit; copy it over"
    );
}

#[test]
fn jwt_example_loads_and_works() {
    let Some(bytes) = dist("jwt", "jwt.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports nothing (no WASI, no granted capabilities) and exports the
    // command and ui interfaces the manifest declares.
    let shape = host.shape(&component).unwrap();
    assert!(
        shape.imports.is_empty(),
        "the JWT example should import nothing, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    let mut ext = host
        .load(
            &component,
            &Default::default(),
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // A real token (jwt.io sample, HS256, key "your-256-bit-secret").
    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    // decode
    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"token":"{JWT}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.expect("decode ok");
    assert!(decoded.contains(r#""alg":"HS256""#), "{decoded}");
    assert!(decoded.contains("John Doe"), "{decoded}");
    assert_eq!(out.sends, 0, "a read command sends nothing");

    // sign-hs256 reproduces the original token from the same claims + key
    let params = r#"{"form":{"header":"{\"alg\":\"HS256\",\"typ\":\"JWT\"}","payload":"{\"sub\":\"1234567890\",\"name\":\"John Doe\",\"iat\":1516239022}","key":"your-256-bit-secret"}}"#;
    let out = ext.run_command("sign-hs256", params, None).unwrap();
    let signed = out.result.expect("sign ok");
    assert!(
        signed.contains(JWT),
        "re-sign should reproduce the token: {signed}"
    );

    // forge-none
    let out = ext
        .run_command(
            "forge-none",
            r#"{"form":{"header":"{\"typ\":\"JWT\"}","payload":"{\"admin\":true}"}}"#,
            None,
        )
        .unwrap();
    let forged = out.result.expect("forge ok");
    assert!(forged.contains(r#""source":"forge""#), "{forged}");
    assert!(forged.contains(r#""ok":true"#), "{forged}");

    // The editor view renders a tree the host's vocabulary accepts.
    let tree = ext
        .render("editor", r#"{"form":{"token":""},"result":null}"#)
        .unwrap()
        .expect("editor view ok");
    ui::check(&tree, &["decode", "sign-hs256", "forge-none"]).expect("valid editor tree");

    // After a decode, the clients wrap the command's JSON result as
    // `{"command", "ok": true, "output": <command JSON>}` and pass it back as
    // the `result` object; the view unwraps `output` and shows the claims.
    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"token":"{JWT}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.unwrap();
    let ctx = format!(
        r#"{{"form":{{"token":"{JWT}"}},"result":{{"command":"decode","ok":true,"output":{decoded}}}}}"#
    );
    let tree = ext.render("editor", &ctx).unwrap().expect("editor view ok");
    let node = ui::check(&tree, &["decode", "sign-hs256", "forge-none"]).expect("valid tree");
    let text = ui::to_text(&node);
    assert!(text.contains("John Doe"), "decoded claims shown: {text}");
    assert!(text.contains("HS256"), "alg shown: {text}");

    // The message view decodes a bearer token from a flow's request head.
    let flow = format!(
        r#"{{"flow":{{"request":{{"head":"GET /api HTTP/1.1\r\nAuthorization: Bearer {JWT}\r\n\r\n"}}}}}}"#
    );
    let tree = ext.render("token", &flow).unwrap().expect("token view ok");
    let node = ui::check(&tree, &[]).expect("valid token tree");
    assert!(
        ui::to_text(&node).contains("John Doe"),
        "decoded claims shown"
    );
}
