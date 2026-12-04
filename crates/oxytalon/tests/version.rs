//! `oxytalon --version`: the crate version, then the git commit when built
//! from a checkout (crates/oxytalon/build.rs).

#[test]
fn version_shows_crate_version_and_commit() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let line = text.trim();
    let want = concat!("oxytalon ", env!("CARGO_PKG_VERSION"));
    assert!(line.starts_with(want), "{line}");
    let rest = &line[want.len()..];
    // Nothing more (no git), or " (<describe>)".
    assert!(
        rest.is_empty() || (rest.starts_with(" (") && rest.ends_with(')') && rest.len() > 3),
        "{line}"
    );
}
