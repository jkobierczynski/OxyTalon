//! Encrypted projects, which `oxytalon init` makes, and what people are told when the key of a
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
        self.run_with(args, "")
    }

    /// The same with `input` on its standard input.
    fn run_with(&self, args: &[&str], input: &str) -> (i32, String) {
        let typed = self.dir.path().join("in");
        std::fs::write(&typed, input).unwrap();
        let path = self.dir.path().join("out");
        let out = std::fs::File::create(&path).unwrap();
        let code = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
            .arg("--project")
            .arg(self.project())
            .args(args)
            .env("OXYTALON_KEY_FILE", self.key())
            .env("OXYTALON_KEY_HOLDER", "key-file")
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("conf"))
            .env("APPDATA", self.dir.path().join("conf"))
            .env("OXYTALON_DEFAULTS", self.dir.path().join("none.json"))
            .stdin(std::fs::File::open(&typed).unwrap())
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
        (&["init"][..], "chacha20-poly1305"),
        (&["init", "--encrypt"], "chacha20-poly1305"),
        (&["init", "--cipher", "aegis"], "aegis-256"),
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

/// Without the key nothing in the directory tells what was done in the
/// project, the log of its daemon included.
#[test]
fn nothing_beside_the_database_can_be_read_either() {
    let run = |init: &[&str]| {
        let lab = Lab::new();
        lab.ok(init);
        lab.ok(&["session", "new", "planted-name"]);
        let new = [
            "replay",
            "new",
            "--name",
            "planted-name",
            "--from-text",
            "-",
        ];
        let (code, text) = lab.run_with(&new, "http://planted.invalid:81/planted");
        assert_eq!(code, 0, "{text}");
        assert_ne!(lab.run(&["replay", "send", "planted-name"]).0, 0);
        lab.ok(&["stop"]);
        let log = lab.project().join("run/daemon.log");
        assert!(has(&log, "INFO"), "it still says what the daemon did");
        let mut found = Vec::new();
        let mut dirs = vec![lab.project()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()) {
                if e.is_dir() {
                    dirs.push(e);
                } else if e.is_file() && has(&e, "planted") {
                    found.push(e);
                }
            }
        }
        found
    };
    assert_eq!(run(&["init"]), Vec::<PathBuf>::new());
    assert!(!run(&["init", "--no-encrypt"]).is_empty());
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

/// With `lines` for the passphrases.
fn typed(lab: &Lab, args: &[&str], lines: &[&str]) -> (i32, String) {
    lab.run_with(&[&["--passphrase-stdin"], args].concat(), &lines.join("\n"))
}

const PASS: &str = "correct horse battery";
const OTHER: &str = "another staple entirely";

#[test]
fn a_project_that_exists_is_encrypted() {
    let lab = Lab::new();
    lab.ok(&["init", "--no-encrypt"]);
    lab.ok(&["notes", "add", "a planted title"]);
    lab.ok(&["session", "new", "alice"]);
    let bearer = ["session", "credential", "bearer", "alice"];
    lab.ok(&bearer);
    let set = ["session", "secret", "set", "alice", "token", "--stdin"];
    assert_eq!(lab.run_with(&set, "planted-token").0, 0);
    let old = ["secrets", "list", "--old-copies"];
    assert_eq!(lab.ok(&old)["secrets"], serde_json::json!([]));
    let db = lab.project().join("project.db");
    let (code, text) = lab.run(&["encrypt"]);
    assert_ne!(code, 0);
    assert!(text.contains("oxytalon stop"), "{text}");
    lab.ok(&["stop"]);
    assert!(has(&db, "planted"));
    // What its daemon wrote while the project could be read.
    let log = lab.project().join("run/daemon.log");
    std::fs::write(&log, "GET /a?planted=1").unwrap();
    let done = lab.ok(&["encrypt", "--cipher", "aegis"]);
    assert_eq!(done["key"]["cipher"], "aegis-256", "{done}");
    assert_eq!(std::fs::read(&log).unwrap_or_default(), b"");
    for f in ["project.db", "data.db"] {
        assert!(!has(&lab.project().join(f), "planted"), "{f}");
    }
    let notes = lab.ok(&["notes", "list"]).to_string();
    assert!(notes.contains("a planted title"), "{notes}");
    let list = lab.ok(&old)["secrets"].to_string();
    assert!(
        list.contains("/token") && list.contains("traffic"),
        "{list}"
    );
    assert!(!list.contains("planted"), "{list}");
    lab.ok(&["stop"]);
    // Once is enough, and a new key is asked for by name.
    assert_ne!(lab.run(&["encrypt"]).0, 0);
    lab.ok(&["encrypt", "--again"]);
    assert_eq!(lab.ok(&["status"])["keys"]["encrypted"], true);
}

#[test]
fn a_project_under_a_passphrase_waits_for_it() {
    let lab = Lab::new();
    lab.ok(&["init", "--no-encrypt"]);
    lab.ok(&["notes", "add", "a planted title"]);
    lab.ok(&["stop"]);
    // Never taken from anywhere but a person or standard input.
    assert_ne!(lab.run(&["encrypt", "passphrase"]).0, 0);
    let (code, text) = typed(&lab, &["encrypt", "passphrase"], &[PASS]);
    assert_eq!(code, 0, "{text}");

    let status = lab.ok(&["status"]);
    assert_eq!(status["keys"]["needs_passphrase"], true, "{status}");
    let (code, text) = lab.run(&["notes", "list"]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("secrets unlock"), "{text}");
    assert!(!text.contains("planted"), "{text}");
    assert_ne!(typed(&lab, &["secrets", "unlock"], &[OTHER]).0, 0);
    assert_ne!(lab.run(&["notes", "list"]).0, 0);
    let (code, text) = typed(&lab, &["secrets", "unlock"], &[PASS]);
    assert_eq!(code, 0, "{text}");
    let notes = lab.ok(&["notes", "list"]).to_string();
    assert!(notes.contains("a planted title"), "{notes}");
    lab.ok(&["stop"]);

    // Another passphrase with a new key; the old one is asked for first.
    let again = ["encrypt", "passphrase", "--again"];
    assert_ne!(typed(&lab, &again, &[OTHER, OTHER]).0, 0);
    let (code, text) = typed(&lab, &again, &[PASS, OTHER]);
    assert_eq!(code, 0, "{text}");
    lab.ok(&["status"]);
    assert_ne!(typed(&lab, &["secrets", "unlock"], &[PASS]).0, 0);
    assert_eq!(typed(&lab, &["secrets", "unlock"], &[OTHER]).0, 0);
    // A locked one stops too.
    lab.ok(&["stop"]);
    lab.ok(&["status"]);
    lab.ok(&["stop"]);
}

#[test]
fn the_owners_lock_holds_for_encrypting_too() {
    let lab = Lab::new();
    lab.ok(&["init", "--no-encrypt"]);
    let (code, text) = typed(&lab, &["lock", "set"], &[PASS]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(typed(&lab, &["stop"], &[PASS]).0, 0);
    let before = std::fs::read(lab.project().join("project.db")).unwrap();
    assert_ne!(lab.run(&["encrypt"]).0, 0);
    assert_ne!(typed(&lab, &["encrypt"], &[OTHER]).0, 0);
    assert_eq!(
        std::fs::read(lab.project().join("project.db")).unwrap(),
        before
    );
    let (code, text) = typed(&lab, &["encrypt"], &[PASS]);
    assert_eq!(code, 0, "{text}");
}

#[test]
fn a_cipher_is_only_for_a_project_that_is_encrypted() {
    let lab = Lab::new();
    for args in [
        &["init", "--no-encrypt", "--cipher", "aegis-256"][..],
        &["init", "--no-encrypt", "--encrypt"],
        &["init", "--cipher", "rot13"],
    ] {
        assert_ne!(lab.run(args).0, 0);
        assert!(!lab.project().join("project.db").exists());
    }
}

#[test]
fn a_recovery_key_opens_it_when_the_key_file_is_gone() {
    let lab = Lab::new();
    lab.ok(&["init", "--encrypt"]);
    lab.ok(&["notes", "add", "a planted title"]);
    let keys = lab.ok(&["status"])["keys"].clone();
    assert!(keys["advice"].as_str().unwrap().contains("recovery-key"));
    let made = lab.ok(&["secrets", "recovery-key"]);
    let key = made["recovery_key"].as_str().unwrap();
    let keys = lab.ok(&["status"])["keys"].clone();
    assert_eq!(keys["recovery_key"], true, "{keys}");
    assert_eq!(keys["advice"], "", "{keys}");
    lab.ok(&["stop"]);

    std::fs::remove_file(lab.key()).unwrap();
    assert_eq!(lab.ok(&["status"])["keys"]["needs_passphrase"], true);
    let (code, text) = lab.run(&["notes", "list"]);
    assert!(code != 0 && text.contains("recovery key"), "{text}");
    let unlock = ["secrets", "unlock", "--recovery-key"];
    assert_ne!(typed(&lab, &unlock, &[PASS]).0, 0);
    let (code, text) = typed(&lab, &unlock, &[key]);
    assert_eq!(code, 0, "{text}");
    let notes = lab.ok(&["notes", "list"]).to_string();
    assert!(notes.contains("a planted title"), "{notes}");
    lab.ok(&["secrets", "key", "key-file"]);
    lab.ok(&["stop"]);
    lab.ok(&["notes", "list"]);
}

/// A backup of a project in use, restored on a computer that has none of its
/// keys.
#[test]
fn a_backup_is_restored_on_another_computer() {
    let (lab, other) = (Lab::new(), Lab::new());
    lab.ok(&["init"]);
    lab.ok(&["notes", "add", "a planted title"]);
    let file = lab.dir.path().join("p.oxybackup");
    let name = file.to_str().unwrap();

    // Nothing could open it: said before there is a file.
    let (code, text) = lab.run(&["backup", name]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("recovery-key"), "{text}");
    assert!(!file.exists());

    let own = "a passphrase of its own";
    let (code, text) = typed(&lab, &["backup", name, "--passphrase"], &[own]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("own passphrase"), "{text}");
    assert!(!text.contains(own), "{text}");
    assert!(!has(&file, "planted"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // It never takes the place of a file.
    let before = std::fs::read(&file).unwrap();
    let (code, text) = typed(&lab, &["backup", name, "--passphrase"], &[own]);
    assert_ne!(code, 0, "{text}");
    assert_eq!(std::fs::read(&file).unwrap(), before);

    let to = other.project();
    let to = to.to_str().unwrap();
    let (code, text) = typed(&other, &["restore", name, to], &["not the passphrase"]);
    assert_ne!(code, 0, "{text}");
    assert!(!other.project().exists());
    for args in [
        &["--oneshot", "restore", name, to][..],
        &["--remote", "ssh://somebody@host/p", "restore", name, to],
    ] {
        // `--remote` and `--project` exclude each other, which `run` gives.
        assert_ne!(typed(&other, args, &[own]).0, 0);
        assert!(!other.project().exists());
    }
    let (code, text) = typed(&other, &["restore", name, to], &[own]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(other.ok(&["status"])["keys"]["encrypted"], true);
    let notes = other.ok(&["notes", "list"]).to_string();
    assert!(notes.contains("a planted title"), "{notes}");
    other.ok(&["stop"]);
    assert!(!has(&other.project().join("data.db"), "planted"));

    // Nor does a restore take the place of a project.
    let data = std::fs::read(other.project().join("data.db")).unwrap();
    let (code, text) = typed(&other, &["restore", name, to], &[own]);
    assert_ne!(code, 0, "{text}");
    assert_eq!(
        std::fs::read(other.project().join("data.db")).unwrap(),
        data
    );
}

/// An encrypted project needs no passphrase for it: its recovery key does.
#[test]
fn a_recovery_key_opens_a_backup() {
    let (lab, other) = (Lab::new(), Lab::new());
    lab.ok(&["init", "--encrypt"]);
    let key = lab.ok(&["secrets", "recovery-key"])["recovery_key"]
        .as_str()
        .unwrap()
        .to_string();
    lab.ok(&["notes", "add", "a planted title"]);
    lab.ok(&["stop"]);
    let file = lab.dir.path().join("p.oxybackup");
    let name = file.to_str().unwrap();
    let made = lab.ok(&["--oneshot", "backup", name]);
    assert_eq!(made["opens_with"], serde_json::json!(["recovery key"]));
    let to = other.project();
    let to = to.to_str().unwrap();
    let (code, text) = typed(&other, &["restore", name, to], &[&key]);
    assert_eq!(code, 0, "{text}");
    let notes = other.ok(&["notes", "list"]).to_string();
    assert!(notes.contains("a planted title"), "{notes}");
}
