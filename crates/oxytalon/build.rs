// Sets OXYTALON_VERSION: the crate version plus the git commit, for
// `oxytalon --version` and the desktop app's title (crates/desktop/build.rs
// includes this file).
//
// `0.1.0 (v0.1.0-3-g1a2b3c4d5e6f)` or `0.1.0 (1a2b3c4d5e6f)` when built from a
// git checkout, the plain crate version when git or the repository is missing
// (a source tarball). `OXYTALON_BUILD_COMMIT` overrides the git part, for
// packagers building outside a checkout.
use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

fn main() {
    set_version();
}

pub fn set_version() {
    println!("cargo:rerun-if-env-changed=OXYTALON_BUILD_COMMIT");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let commit = match std::env::var("OXYTALON_BUILD_COMMIT") {
        Ok(c) if !c.trim().is_empty() => Some(c.trim().to_owned()),
        _ => {
            // Only this repository: a source tarball unpacked inside another
            // git checkout must not show that checkout's commit.
            let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default())
                .join("../..")
                .canonicalize()
                .ok();
            let top = git(&["rev-parse", "--show-toplevel"])
                .and_then(|t| PathBuf::from(t).canonicalize().ok());
            if root.is_some() && root == top {
                // Rebuild when HEAD moves: HEAD itself (branch switch,
                // detached checkout) and the branch it points to (new
                // commit). Missing files would make cargo rerun every build.
                if let Some(dir) = git(&["rev-parse", "--absolute-git-dir"]).map(PathBuf::from) {
                    let mut watch = vec![dir.join("HEAD"), dir.join("packed-refs")];
                    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
                        watch.push(dir.join(r));
                    }
                    for p in watch.iter().filter(|p| p.exists()) {
                        println!("cargo:rerun-if-changed={}", p.display());
                    }
                }
                git(&[
                    "describe",
                    "--tags",
                    "--always",
                    "--abbrev=12",
                    "--match",
                    "v*",
                ])
            } else {
                None
            }
        }
    };
    let full = match commit {
        Some(c) => format!("{version} ({c})"),
        None => version,
    };
    println!("cargo:rustc-env=OXYTALON_VERSION={full}");
}
