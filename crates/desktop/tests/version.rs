//! `oxytalon-desktop --version` prints the same version string as the CLI
//! and exits without opening a window.

#[test]
fn version_matches_the_cli_format() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_oxytalon-desktop"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let want = concat!("oxytalon-desktop ", env!("CARGO_PKG_VERSION"));
    assert!(text.trim().starts_with(want), "{text}");
}
