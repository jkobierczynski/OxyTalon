//! `oxytalon init --encrypt`, and what people are told when the key of a
//! project is not there.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        // A Unix socket needs a short path.
        let mut b = tempfile::Builder::new();
        b.prefix("oxy");
        let dir = if cfg!(unix) {
            b.tempdir_in("/tmp")
        } else {
            b.tempdir()
        };
        Self { dir: dir.unwrap() }
    }

    fn project(&self) -> PathBuf {
        self.dir.path().join("p")
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("secret.key")
    }

    /// The exit code and everything it printed. Output goes to a file: the
    /// daemon it starts must not keep a pipe of this test open.
    fn run(&self, args: &[&str]) -> (i32, String) {
        let path = self.dir.path().join("out");
        let out = std::fs::File::create(&path).unwrap();
        let code = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
            .arg("--project")
            .arg(self.project())
            .args(args)
            .env("OXYTALON_KEY_FILE", self.key())
            .env("OXYTALON_KEY_HOLDER", "key-file")
            .env("OXYTALON_DEFAULTS", self.dir.path().join("none.json"))
            .stdin(std::process::Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .status()
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        (code.code().unwrap_or(-1), text)
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (code, text) = self.run(args);
        assert_eq!(code, 0, "{args:?}: {text}");
        let line = text.lines().find(|l| l.starts_with('{')).unwrap();
        serde_json::from_str::<Value>(line).unwrap()["data"].clone()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.run(&["--no-start", "stop"]);
    }
}

fn has(file: &Path, text: &str) -> bool {
    let bytes = std::fs::read(file).unwrap();
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

#[test]
fn a_project_is_encrypted_with_the_cipher_asked_for() {
    for (args, cipher) in [
        (&["init", "--encrypt"][..], "chacha20-poly1305"),
        (&["init", "--encrypt", "--cipher", "aegis"], "aegis-256"),
    ] {
        let lab = Lab::new();
        let made = lab.ok(args);
        assert_eq!(made["key"]["cipher"], cipher, "{made}");
        assert_eq!(made["key"]["holder"], "key-file");
        lab.ok(&["notes", "add", "a planted title"]);
        let status = lab.ok(&["status"]);
        assert_eq!(status["keys"]["encrypted"], true, "{status}");
        assert_eq!(status["keys"]["cipher"], cipher);
        lab.ok(&["stop"]);
        for f in ["project.db", "data.db"] {
            assert!(!has(&lab.project().join(f), "planted"), "{f}");
        }
    }
}

#[test]
fn a_project_whose_key_is_gone_says_so_and_stays_as_it_is() {
    let lab = Lab::new();
    lab.ok(&["init", "--encrypt"]);
    let data = lab.project().join("data.db");
    let before = std::fs::read(&data).unwrap();
    let aside = lab.dir.path().join("aside");
    std::fs::rename(lab.key(), &aside).unwrap();
    for args in [&["status"][..], &["--oneshot", "status"]] {
        let (code, text) = lab.run(args);
        assert_ne!(code, 0, "{text}");
        assert!(text.contains("this project is encrypted"), "{text}");
        assert!(text.contains("secret.key"), "{text}");
    }
    assert!(!lab.key().exists(), "a new key helps nobody");
    assert_eq!(std::fs::read(&data).unwrap(), before);
    std::fs::rename(&aside, lab.key()).unwrap();
    lab.ok(&["status"]);
}

#[test]
fn a_cipher_is_only_for_a_project_that_is_encrypted() {
    let lab = Lab::new();
    for args in [
        &["init", "--cipher", "aegis-256"][..],
        &["init", "--encrypt", "--cipher", "rot13"],
    ] {
        assert_ne!(lab.run(args).0, 0);
        assert!(!lab.project().join("project.db").exists());
    }
}
