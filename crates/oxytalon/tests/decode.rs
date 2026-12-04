//! `oxytalon decode` and `oxytalon encode`: local, no project and no daemon.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str], stdin: &[u8]) -> Output {
    // A project that does not exist: nothing may need one.
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(dir.path().join("none"))
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run oxytalon");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn json(args: &[&str], stdin: &[u8]) -> (i32, serde_json::Value) {
    let out = run(args, stdin);
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{args:?}: {e}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), v)
}

#[test]
fn decode_and_encode_without_a_daemon() {
    // A chain, from --text.
    let (code, v) = json(
        &["decode", "base64", "url", "-t", "cSUzRCUzQ3NjcmlwdCUzRQ=="],
        b"",
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["text"], "q=<script>");
    assert_eq!(v["data"]["steps"][0]["op"], "base64 decode");
    // Smart decode guesses the same steps.
    let (_, v) = json(
        &["decode", "--smart", "-t", "cSUzRCUzQ3NjcmlwdCUzRQ=="],
        b"",
    );
    assert_eq!(v["data"]["text"], "q=<script>");
    assert_eq!(v["data"]["steps"].as_array().unwrap().len(), 2);
    // From stdin; binary output as hex in JSON, exact bytes with --raw.
    let (_, v) = json(&["decode", "base64"], b"AAEC/w==\n");
    assert_eq!(v["data"]["hex"], "000102ff");
    let out = run(&["decode", "base64", "--raw"], b"AAEC/w==");
    assert_eq!(out.stdout, [0, 1, 2, 255]);
    // Encode and hash.
    let (_, v) = json(&["encode", "url", "base64url", "-t", "a b&c"], b"");
    assert_eq!(v["data"]["text"], "YSUyMGIlMjZj");
    let (_, v) = json(&["encode", "sha256", "-t", "abc"], b"");
    assert_eq!(
        v["data"]["text"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Invalid input names the step and the byte; exit code 2.
    let (code, v) = json(&["decode", "hex", "base64", "-t", "4142zz"], b"");
    assert_eq!(code, 2);
    assert_eq!(v["error"]["code"], "invalid_argument");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("step 1 (hex decode): at byte 4")
    );
    // One-way and unknown codecs are refused.
    for args in [
        &["decode", "sha256", "-t", "x"][..],
        &["encode", "gzip", "-t", "x"],
        &["decode", "rot13", "-t", "x"],
        &["encode", "--smart", "-t", "x"],
        &["decode", "-t", "x"],
    ] {
        let (code, v) = json(args, b"");
        assert_eq!(code, 2, "{args:?}: {v}");
    }
    // --raw writes nothing but the bytes, errors go to stderr.
    let out = run(&["decode", "hex", "--raw", "-t", "zz"], b"");
    assert!(out.stdout.is_empty());
    assert_eq!(out.status.code(), Some(2));
}
