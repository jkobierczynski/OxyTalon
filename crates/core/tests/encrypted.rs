//! Projects that are encrypted as a whole. Each test tries to read one
//! without its key: in its files, with another key, or after the key was
//! moved away.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use oxytalon_core::keychain::{Keychain, Refused};
use oxytalon_core::keys::{KEY_FILE, KEYCHAIN, KeyPlace, KeyState, MoveKeyReq, PASSPHRASE};
use oxytalon_core::modules::ModuleChoice;
use oxytalon_core::notes::{NoteWrite, SaveNote};
use oxytalon_core::replay::ReplaySource;
use oxytalon_core::secrets::ForgetReq;
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Cipher, Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, Error, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use serde_json::json;

/// What the project is given, each in another place of it.
const HEAD: &str = "planted-in-a-request-head";
const BODY: &str = "planted-in-a-response-body";
const NOTE: &str = "planted-in-a-note";
const REPLAY: &str = "planted-in-a-replay-session";
const TOKEN: &str = "planted-session-token";

fn me() -> Origin {
    Origin::User("tester".into())
}

#[derive(Default)]
struct Chain {
    entry: Mutex<Option<String>>,
    locked: AtomicBool,
}

impl Chain {
    fn answer(&self) -> Result<std::sync::MutexGuard<'_, Option<String>>, Refused> {
        if self.locked.load(Relaxed) {
            return Err(Refused::Locked("it wants to ask".into()));
        }
        Ok(self.entry.lock().unwrap())
    }
}

impl Keychain for Chain {
    fn place(&self) -> String {
        "the test's keychain".into()
    }
    fn read(&self, _: bool) -> Result<Option<String>, Refused> {
        Ok(self.answer()?.clone())
    }
    fn write(&self, text: &str, _: bool) -> Result<(), Refused> {
        *self.answer()? = Some(text.into());
        Ok(())
    }
    fn delete(&self) -> Result<(), Refused> {
        *self.answer()? = None;
        Ok(())
    }
}

struct Lab {
    dir: tempfile::TempDir,
    chain: Arc<Chain>,
}

impl Lab {
    /// A new encrypted project with its key in a file.
    fn new() -> Self {
        Self::with(Cipher::default())
    }

    fn with(cipher: Cipher) -> Self {
        let lab = Self::empty();
        let (_, _, key) = oxytalon_core::init_encrypted(
            &lab.project(),
            &ModuleChoice::Defaults,
            false,
            cipher,
            KeyPlace::File(lab.file()),
        )
        .unwrap();
        assert_eq!((key.state, key.holder.as_str()), (KeyState::Open, KEY_FILE));
        assert!(key.encrypted);
        assert_eq!(key.cipher, Some(cipher.name()));
        lab
    }

    fn empty() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            chain: Arc::default(),
        }
    }

    fn project(&self) -> PathBuf {
        self.dir.path().join("p")
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("secret.key")
    }

    fn in_chain(&self) -> KeyPlace {
        KeyPlace::Keychain(self.chain.clone(), self.file())
    }

    fn open(&self, place: KeyPlace) -> Result<Arc<Engine>, Error> {
        Engine::open_with(
            &self.project(),
            SystemScopeSource::Fixed(SystemScope::Absent),
            Default::default(),
            "test",
            place,
        )
    }

    fn opened(&self) -> Arc<Engine> {
        self.open(KeyPlace::File(self.file())).unwrap()
    }

    fn refused(&self, place: KeyPlace) -> Error {
        match self.open(place) {
            Ok(_) => panic!("the project opened"),
            Err(e) => e,
        }
    }
}

fn closed(e: Arc<Engine>) {
    let gone = Arc::downgrade(&e);
    drop(e);
    for _ in 0..1000 {
        if gone.strong_count() == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the engine is still in use");
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        if p.is_dir() {
            all.extend(files(&p));
        } else if let Ok(b) = std::fs::read(&p) {
            all.push((p, b));
        }
    }
    all
}

fn has(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// Traffic, a note, a Replay session and a stored secret.
fn fill(e: &Engine) {
    let message = |head: String, body: &str| CapturedMessage {
        head: head.into_bytes(),
        body: body.as_bytes().to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    };
    let flow = e
        .record_flow(NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Https,
            host: "app.acme.test".into(),
            port: 443,
            ip: Some("93.184.216.34".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: message(
                format!("GET / HTTP/1.1\r\nHost: app.acme.test\r\nX-A: {HEAD}\r\n\r\n"),
                "",
            ),
            response: Some(message(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".into(),
                BODY,
            )),
            status: Some(200),
            started_ms: oxytalon_store::now_ms(),
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        })
        .unwrap()
        .0;
    e.create_replay_session_in(&me(), Some(REPLAY), ReplaySource::Flow(flow), "")
        .unwrap();
    let save: SaveNote = serde_json::from_value(json!({ "body": NOTE })).unwrap();
    let Ok(NoteWrite::Add(note)) = save.into_write() else {
        panic!("not an addition")
    };
    e.add_note(&me(), &note).unwrap();
    e.change_session(&me(), "alice", SessionChange::Create)
        .unwrap();
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(TOKEN.into()),
    };
    e.change_session(&me(), "alice", set).unwrap();
}

/// Everything `fill` gave it is there, the traffic found by its body.
fn all_there(e: &Engine) {
    let found = |q: &str| e.query_flows(q, 10, None, false).unwrap().flows.len();
    assert_eq!(found(&format!("resp.body~\"{BODY}\"")), 1);
    assert_eq!(found(&format!("req.head~\"{HEAD}\"")), 1);
    assert_eq!(e.notes(&Default::default()).unwrap().notes.len(), 1);
    assert!(
        e.list_replay_sessions()
            .unwrap()
            .iter()
            .any(|s| s.name == REPLAY)
    );
    assert!(
        e.stored_secrets()
            .unwrap()
            .iter()
            .any(|s| s.id.starts_with("session-profile/"))
    );
}

fn to(holder: &str) -> MoveKeyReq {
    MoveKeyReq {
        holder: holder.into(),
        passphrase: None,
    }
}

#[test]
fn what_it_stores_is_in_no_file_while_it_runs_and_after() {
    for cipher in Cipher::ALL {
        stays_hidden(cipher);
    }
}

fn stays_hidden(cipher: Cipher) {
    let lab = Lab::with(cipher);
    let e = lab.opened();
    fill(&e);
    all_there(&e);
    let look = |when: &str| {
        let all = files(&lab.project());
        assert!(all.iter().any(|f| f.0.ends_with("data.db")));
        for (path, bytes) in &all {
            // What a database in the open would start with, or a name in it.
            let data = path.starts_with(lab.project().join("blobs"))
                || path.to_string_lossy().contains("data.db");
            assert!(!data || !has(bytes, "SQLite format 3"), "{path:?}");
            for planted in [HEAD, BODY, NOTE, REPLAY, TOKEN, "app.acme.test"] {
                assert!(!has(bytes, planted), "{planted} in {path:?} {when}");
            }
        }
    };
    // The write-ahead log is there too now.
    look("while it runs");
    closed(e);
    look("afterwards");
    let e = lab.opened();
    all_there(&e);
    assert_eq!(e.key_status().state, KeyState::Open);
}

#[test]
fn nobody_opens_it_without_its_key() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    closed(e);
    let before = files(&lab.project());

    // No key, another key, and a key file that is cut short.
    let key = std::fs::read(lab.file()).unwrap();
    std::fs::remove_file(lab.file()).unwrap();
    let gone = lab.refused(KeyPlace::File(lab.file()));
    assert_eq!(gone.code, ErrorCode::Conflict, "{gone}");
    assert!(gone.message.contains("secret.key"), "{gone}");
    assert!(!lab.file().exists(), "a missing key is never made anew");
    let other = Lab::new();
    let wrong = lab.refused(KeyPlace::File(other.file()));
    assert_eq!(wrong.code, ErrorCode::Conflict, "{wrong}");
    assert!(!wrong.message.contains("planted"), "{wrong}");
    std::fs::write(lab.file(), &key[..key.len() / 2]).unwrap();
    lab.refused(KeyPlace::File(lab.file()));
    lab.refused(KeyPlace::Keychain(lab.chain.clone(), other.file()));
    // Somebody else's wrapped key in the place of this one's.
    let (stub, own) = (lab.project().join("project.db"), lab.dir.path().join("own"));
    std::fs::rename(&stub, &own).unwrap();
    std::fs::copy(other.project().join("project.db"), &stub).unwrap();
    lab.refused(KeyPlace::File(other.file()));
    std::fs::rename(&own, &stub).unwrap();

    // None of it changed the data, and the right key still opens it.
    for (path, bytes) in before {
        if path.ends_with("data.db") || path.to_string_lossy().contains("blobs") {
            assert!(std::fs::read(&path).unwrap() == bytes, "{path:?}");
        }
    }
    std::fs::write(lab.file(), &key).unwrap();
    all_there(&lab.opened());
}

#[test]
fn an_ordinary_open_of_the_store_gets_nothing() {
    let lab = Lab::new();
    closed(lab.opened());
    let e = oxytalon_store::Store::open(&lab.project()).err().unwrap();
    assert!(e.message.contains("encrypted"), "{e}");
    let plain = oxytalon_core::create_project(&lab.project());
    assert!(plain.is_err(), "it is not replaced by a new one");
    closed(lab.opened());
}

#[test]
fn the_key_moves_between_a_file_and_the_keychain() {
    for cipher in Cipher::ALL {
        moves_its_key(cipher);
    }
}

fn moves_its_key(cipher: Cipher) {
    let lab = Lab::with(cipher);
    let e = lab.open(lab.in_chain()).unwrap();
    fill(&e);
    // Not for an agent.
    let bot = Origin::Agent("bot".into());
    let refused = e.move_secret_key(&bot, &to(KEYCHAIN)).unwrap_err();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    let k = e.move_secret_key(&me(), &to(KEYCHAIN)).unwrap();
    assert_eq!((k.holder.as_str(), k.encrypted), (KEYCHAIN, true));
    assert_eq!(k.cipher, Some(cipher.name()));
    closed(e);

    // The file it was in opens nothing now.
    lab.refused(KeyPlace::File(lab.file()));
    std::fs::rename(lab.file(), lab.dir.path().join("aside")).unwrap();
    let e = lab.open(lab.in_chain()).unwrap();
    all_there(&e);
    closed(e);

    // A locked keychain keeps it shut and loses nothing.
    lab.chain.locked.store(true, Relaxed);
    let e = lab.refused(lab.in_chain());
    assert!(e.message.contains("it wants to ask"), "{e}");
    lab.chain.locked.store(false, Relaxed);

    // And back.
    let e = lab.open(lab.in_chain()).unwrap();
    e.move_secret_key(&me(), &to(KEY_FILE)).unwrap();
    let moves = e.audit(20).unwrap();
    assert!(moves.iter().any(|a| a.action == "secrets.key.move"));
    closed(e);
    *lab.chain.entry.lock().unwrap() = None;
    all_there(&lab.opened());
}

#[test]
fn what_cannot_be_done_yet_is_refused_and_changes_nothing() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let under = MoveKeyReq {
        holder: PASSPHRASE.into(),
        passphrase: Some("correct horse battery".into()),
    };
    assert!(e.move_secret_key(&me(), &under).is_err());
    assert!(e.rotate_secret_key(&me()).is_err());
    closed(e);
    all_there(&lab.opened());
}

#[test]
fn forgetting_every_secret_keeps_the_project() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let all: ForgetReq = serde_json::from_value(json!({ "all": true })).unwrap();
    e.forget_secrets(&me(), &all).unwrap();
    closed(e);
    let e = lab.opened();
    assert_eq!(e.notes(&Default::default()).unwrap().notes.len(), 1);
    // And it takes new ones.
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(TOKEN.into()),
    };
    e.change_session(&me(), "alice", set).unwrap();
}

/// What reads the project beside the engine's own connection has the key too.
#[test]
fn the_passive_scanner_reads_an_encrypted_project() {
    let lab = Lab::new();
    let e = lab.opened();
    let before = e.passive_status().unwrap();
    fill(&e);
    for _ in 0..500 {
        let s = e.passive_status().unwrap();
        if s.scanned + s.skipped > before.scanned + before.skipped {
            assert_eq!(s.errors, 0);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("nothing was scanned");
}

/// Extensions have a connection of their own.
#[test]
fn what_an_extension_keeps_is_encrypted_too() {
    use oxytalon_core::modules::Loadable;
    use oxytalon_ext::samples;
    let lab = Lab::new();
    let e = lab.opened();
    let loadable = Loadable {
        allow_unsigned: true,
        ..Default::default()
    };
    e.set_module_loadable(&me(), loadable).unwrap();
    let m = samples::manifest("loud", &["payload-generator"], &["log"]);
    let wat = samples::logging_generator().into_bytes();
    e.install_extension(&me(), &m, wat, true).unwrap();
    e.set_extension_enabled(&me(), "loud", true).unwrap();
    e.extension_generate("loud", "{}").unwrap();
    let log = e.extension_log("loud", 10).unwrap();
    assert_eq!(log.last().unwrap().message, "hello from wasm");
    for (path, bytes) in files(&lab.project()) {
        assert!(!has(&bytes, "hello from wasm"), "{path:?}");
    }
}
