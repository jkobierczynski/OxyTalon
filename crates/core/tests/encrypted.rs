//! Projects that are encrypted as a whole. Each test tries to read one
//! without its key: in its files, with another key, or after the key was
//! moved away.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use oxytalon_core::encrypt::{EncryptReq, Encrypted, encrypt_project, needs};
use oxytalon_core::keychain::{Keychain, Refused};
use oxytalon_core::keys::{KEY_FILE, KEYCHAIN, KeyPlace, KeyState, MoveKeyReq, PASSPHRASE};
use oxytalon_core::lock::{self, Owner};
use oxytalon_core::modules::ModuleChoice;
use oxytalon_core::notes::{NoteWrite, SaveNote};
use oxytalon_core::replay::ReplaySource;
use oxytalon_core::secrets::{Exposure, ForgetReq};
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Cipher, Engine, Locked, Opening, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, Error, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use serde_json::json;

/// What the project is given, each in another place of it.
pub(crate) const HEAD: &str = "planted-in-a-request-head";
pub(crate) const BODY: &str = "planted-in-a-response-body";
pub(crate) const NOTE: &str = "planted-in-a-note";
pub(crate) const REPLAY: &str = "planted-in-a-replay-session";
pub(crate) const TOKEN: &str = "planted-session-token";

pub(crate) fn me() -> Origin {
    Origin::User("tester".into())
}

#[derive(Default)]
pub(crate) struct Chain {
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

pub(crate) struct Lab {
    pub(crate) dir: tempfile::TempDir,
    chain: Arc<Chain>,
}

impl Lab {
    /// A new encrypted project with its key in a file.
    pub(crate) fn new() -> Self {
        Self::with(Cipher::default())
    }

    pub(crate) fn with(cipher: Cipher) -> Self {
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

    pub(crate) fn empty() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            chain: Arc::default(),
        }
    }

    pub(crate) fn project(&self) -> PathBuf {
        self.dir.path().join("p")
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.dir.path().join("secret.key")
    }

    pub(crate) fn in_chain(&self) -> KeyPlace {
        KeyPlace::Keychain(self.chain.clone(), self.file())
    }

    pub(crate) fn open(&self, place: KeyPlace) -> Result<Arc<Engine>, Error> {
        Engine::open_with(
            &self.project(),
            SystemScopeSource::Fixed(SystemScope::Absent),
            Default::default(),
            "test",
            place,
        )
    }

    pub(crate) fn opened(&self) -> Arc<Engine> {
        self.open(KeyPlace::File(self.file())).unwrap()
    }

    pub(crate) fn refused(&self, place: KeyPlace) -> Error {
        match self.open(place) {
            Ok(_) => panic!("the project opened"),
            Err(e) => e,
        }
    }
}

pub(crate) fn closed(e: Arc<Engine>) {
    let gone = crate::let_go(e);
    for _ in 0..6000 {
        if gone() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the engine is still in use");
}

pub(crate) fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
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

pub(crate) fn has(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// A flow with the planted request head and this response body.
pub(crate) fn flow(body: &str) -> NewFlow {
    let message = |head: String, body: &str| CapturedMessage {
        head: head.into_bytes(),
        body: body.as_bytes().to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    };
    NewFlow {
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
            body,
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
    }
}

/// Traffic, a note, a Replay session and a stored secret.
pub(crate) fn fill(e: &Engine) {
    let flow = e.record_flow(flow(BODY)).unwrap().0;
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
pub(crate) fn all_there(e: &Engine) {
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

pub(crate) const PASS: &str = "correct horse battery";
pub(crate) const OTHER: &str = "another staple entirely";

pub(crate) fn under(passphrase: &str) -> MoveKeyReq {
    MoveKeyReq {
        holder: PASSPHRASE.into(),
        passphrase: Some(passphrase.into()),
    }
}

impl Lab {
    /// A project of the kind every release before this made, filled.
    fn plain() -> Self {
        let lab = Self::empty();
        oxytalon_core::create_project(&lab.project()).unwrap();
        let e = lab.opened();
        fill(&e);
        closed(e);
        lab
    }

    fn encrypt(&self, req: &EncryptReq) -> Result<Encrypted, Error> {
        self.encrypt_as(&me(), req)
    }

    fn encrypt_as(&self, who: &Origin, req: &EncryptReq) -> Result<Encrypted, Error> {
        let owner = Owner::show(who, None, None)?;
        encrypt_project(&self.project(), &owner, req, self.in_chain(), &|_, _| {})
    }

    fn start(&self) -> Opening {
        Engine::start_with(
            &self.project(),
            SystemScopeSource::Fixed(SystemScope::Absent),
            Default::default(),
            "test",
            self.in_chain(),
        )
        .unwrap()
    }

    fn locked(&self) -> Locked {
        match self.start() {
            Opening::Locked(l) => l,
            Opening::Open(_) => panic!("the project opened"),
        }
    }

    /// Opened with a passphrase or the recovery key.
    fn unlocked(&self, with: &str) -> Arc<Engine> {
        self.locked().open(&me(), Some(with)).unwrap()
    }

    /// Nothing that was stored is in a file.
    fn shows_nothing(&self) {
        for (path, bytes) in files(&self.project()) {
            for planted in [HEAD, BODY, NOTE, REPLAY, TOKEN, "app.acme.test"] {
                assert!(!has(&bytes, planted), "{planted} in {path:?}");
            }
        }
    }
}

#[test]
fn a_project_that_exists_is_encrypted_and_nothing_of_it_stays_readable() {
    for cipher in Cipher::ALL {
        let lab = Lab::plain();
        assert!(files(&lab.project()).iter().any(|f| has(&f.1, NOTE)));
        let before = {
            let e = lab.opened();
            let n = e.audit(1000).unwrap().len();
            closed(e);
            n
        };
        let bot = Origin::Agent("bot".into());
        let req = EncryptReq {
            cipher: Some(cipher),
            ..Default::default()
        };
        let no = lab.encrypt_as(&bot, &req).unwrap_err();
        assert_eq!(no.code, ErrorCode::PermissionDenied);
        // Not under a running engine either.
        let e = lab.opened();
        assert_eq!(lab.encrypt(&req).unwrap_err().code, ErrorCode::Conflict);
        closed(e);

        let done = lab.encrypt(&req).unwrap();
        assert_eq!(done.keys.cipher, Some(cipher.name()));
        assert_eq!(done.keys.holder, KEY_FILE, "its secrets' key was there");
        lab.shows_nothing();
        assert!(!lab.project().join(".moving").exists());
        let again = lab.encrypt(&req).unwrap_err();
        assert!(again.message.contains("--again"), "{again}");

        let e = lab.opened();
        all_there(&e);
        e.verify_audit().unwrap();
        let log = e.audit(1000).unwrap();
        assert!(log.len() > before);
        assert!(log.iter().any(|a| a.action == "project.encrypt"));
        closed(e);
        lab.shows_nothing();
    }
}

/// By name, the secrets that older copies of the project may give away.
fn in_old_copies(e: &Engine) -> Vec<(String, i64)> {
    let list = e.stored_secrets().unwrap();
    assert!(!list.is_empty());
    let old = list.iter().flat_map(|s| {
        s.old_copies.iter().map(|c| {
            assert_eq!(c.how, Exposure::Traffic, "it was never stored readable");
            (s.secret.to_string(), c.before_ms)
        })
    });
    old.collect()
}

fn set_token(e: &Engine, value: &str) {
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(value.into()),
    };
    e.change_session(&me(), "alice", set).unwrap();
}

#[test]
fn the_secrets_that_old_copies_may_show_are_named_until_they_are_changed() {
    const NAME: &str = "session-profile/1/token";
    let lab = Lab::plain();
    let e = lab.opened();
    e.regenerate_ca(&me()).unwrap();
    assert_eq!(in_old_copies(&e), [], "it is as readable itself");
    closed(e);
    std::fs::write(lab.project().join("export.csv"), TOKEN).unwrap();
    let done = lab.encrypt(&EncryptReq::default()).unwrap();
    assert_eq!(done.readable, ["export.csv"]);

    let e = lab.opened();
    let old = in_old_copies(&e);
    assert!(old.iter().any(|o| o.0 == NAME), "{old:?}");
    assert!(!old.iter().any(|o| o.0.starts_with("ca/")), "{old:?}");
    closed(e);
    // A new key is not when the traffic stopped being readable.
    let again = EncryptReq {
        again: true,
        ..Default::default()
    };
    lab.encrypt(&again).unwrap();
    let e = lab.opened();
    assert_eq!(in_old_copies(&e), old);
    set_token(&e, "another-token");
    assert!(!in_old_copies(&e).iter().any(|o| o.0 == NAME));
    closed(e);

    // No copy of one that was always encrypted shows anything.
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    closed(e);
    lab.encrypt(&again).unwrap();
    let e = lab.opened();
    assert_eq!(in_old_copies(&e), []);
    closed(e);
}

#[test]
fn a_new_key_leaves_nothing_for_who_had_the_old_one() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    closed(e);
    // Somebody took the key and what it is wrapped in.
    let stub = lab.project().join("project.db");
    let (old_stub, old_key) = (
        std::fs::read(&stub).unwrap(),
        std::fs::read(lab.file()).unwrap(),
    );
    let old = files(&lab.project());
    let req = EncryptReq {
        again: true,
        cipher: Some(Cipher::Aegis),
        ..Default::default()
    };
    let done = lab.encrypt(&req).unwrap();
    assert_eq!(done.keys.cipher, Some(Cipher::Aegis.name()));
    for (path, bytes) in files(&lab.project()) {
        let same = old.iter().any(|o| o.1 == bytes && bytes.len() > 64);
        assert!(!same, "{path:?} is as it was");
    }
    let new_stub = std::fs::read(&stub).unwrap();
    std::fs::write(&stub, old_stub).unwrap();
    std::fs::write(lab.file(), old_key).unwrap();
    lab.refused(KeyPlace::File(lab.file()));
    std::fs::write(&stub, new_stub).unwrap();
    all_there(&lab.opened());
}

#[test]
fn under_a_passphrase_it_waits_for_a_person() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    assert!(e.move_secret_key(&me(), &under("short")).is_err());
    let k = e.move_secret_key(&me(), &under(PASS)).unwrap();
    assert_eq!((k.holder.as_str(), k.state), (PASSPHRASE, KeyState::Open));
    closed(e);
    std::fs::remove_file(lab.file()).unwrap();

    // An engine that cannot wait says what to do, and this one waits.
    let no = lab.refused(KeyPlace::File(lab.file()));
    assert!(no.message.contains("secrets unlock"), "{no}");
    let locked = lab.locked();
    let s = locked.status();
    assert!(s.needs_passphrase && s.encrypted, "{s:?}");
    assert_eq!(s.cipher, Some(Cipher::default().name()));
    // It has the project for itself meanwhile.
    assert_eq!(
        lab.encrypt(&EncryptReq::default()).unwrap_err().code,
        ErrorCode::Conflict
    );
    let bot = Origin::Agent("bot".into());
    let code = |r: Result<Arc<Engine>, Error>| r.err().unwrap().code;
    assert_eq!(
        code(locked.open(&bot, Some(PASS))),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        code(locked.open(&me(), Some(OTHER))),
        ErrorCode::PermissionDenied
    );
    assert_eq!(code(locked.open(&me(), None)), ErrorCode::Conflict);
    let e = locked.open(&me(), Some(PASS)).unwrap();
    drop(locked);
    all_there(&e);
    assert!(!lab.file().exists(), "no key file was made for it");
    let log = e.audit(50).unwrap();
    let un = log.iter().find(|a| a.action == "project.unlock").unwrap();
    let un = serde_json::to_string(un).unwrap();
    assert!(un.contains("wrong_before") && !un.contains(PASS), "{un}");

    // Another passphrase takes the place of the first.
    e.move_secret_key(&me(), &under(OTHER)).unwrap();
    closed(e);
    let locked = lab.locked();
    assert!(locked.open(&me(), Some(PASS)).is_err());
    let e = locked.open(&me(), Some(OTHER)).unwrap();
    drop(locked);
    closed(e);
    for (path, bytes) in files(&lab.project()) {
        assert!(!has(&bytes, PASS) && !has(&bytes, OTHER), "{path:?}");
    }
}

#[test]
fn encrypting_takes_and_gives_passphrases() {
    // A project whose stored secrets were under a passphrase already.
    let lab = Lab::plain();
    let e = lab.opened();
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    closed(e);
    let asks = needs(&lab.project(), lab.in_chain()).unwrap();
    assert!(!asks.encrypted && asks.passphrase, "{asks:?}");
    let no = lab.encrypt(&EncryptReq::default()).unwrap_err();
    assert!(no.message.contains("stored secrets"), "{no}");
    let with = |p: &str| EncryptReq {
        current: Some(p.into()),
        ..Default::default()
    };
    assert!(lab.encrypt(&with(OTHER)).is_err());
    assert!(files(&lab.project()).iter().any(|f| has(&f.1, NOTE)));
    // It stays under it, now as a whole.
    let done = lab.encrypt(&with(PASS)).unwrap();
    assert_eq!(done.keys.holder, PASSPHRASE);
    lab.shows_nothing();
    let asks = needs(&lab.project(), lab.in_chain()).unwrap();
    assert!(asks.encrypted && asks.passphrase, "{asks:?}");

    // A new key under another passphrase, for which the old one is needed.
    let mut req = EncryptReq {
        again: true,
        holder: Some(PASSPHRASE.into()),
        passphrase: Some(OTHER.into()),
        ..Default::default()
    };
    assert!(lab.encrypt(&req).is_err());
    req.current = Some(PASS.into());
    lab.encrypt(&req).unwrap();
    let locked = lab.locked();
    assert!(locked.open(&me(), Some(PASS)).is_err());
    let e = locked.open(&me(), Some(OTHER)).unwrap();
    drop(locked);
    all_there(&e);
    assert!(e.rotate_secret_key(&me()).is_err(), "not while it runs");
    closed(e);
}

#[test]
fn with_the_owners_lock_on_only_the_owner_encrypts() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let lab = Lab::plain();
    let file = lab.dir.path().join("lock.json");
    let show = |p: Option<&str>| Owner::show(&me(), Some(&file), p).map(|_| ());
    assert!(!lock::is_on(Some(&file)));
    show(None).unwrap();
    let e = lab.opened();
    e.use_lock_file(&file, 1000).unwrap();
    rt.block_on(e.set_lock(&me(), None, PASS.into())).unwrap();
    closed(e);
    assert!(lock::is_on(Some(&file)));
    assert_eq!(show(None).unwrap_err().code, ErrorCode::Locked);
    let wrong = show(Some(OTHER)).unwrap_err();
    assert_eq!(wrong.code, ErrorCode::PermissionDenied);
    show(Some(PASS)).unwrap();
    let bot = Origin::Agent("bot".into());
    assert!(Owner::show(&bot, Some(&file), Some(PASS)).is_err());
    // A file that says nothing lets nobody in.
    std::fs::write(&file, "{").unwrap();
    assert!(lock::is_on(Some(&file)));
    assert!(show(Some(PASS)).is_err());
}

#[test]
fn a_keychain_that_wants_to_ask_is_waited_for() {
    let lab = Lab::plain();
    let req = EncryptReq {
        holder: Some(KEYCHAIN.into()),
        ..Default::default()
    };
    lab.encrypt(&req).unwrap();
    lab.chain.locked.store(true, Relaxed);
    let locked = lab.locked();
    assert!(locked.status().can_ask);
    assert!(locked.open(&me(), None).is_err());
    lab.chain.locked.store(false, Relaxed);
    let e = locked.open(&me(), None).unwrap();
    all_there(&e);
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

/// Whoever keeps the key is gone with the computer, and the recovery key
/// opens the project on another one.
#[test]
fn a_recovery_key_opens_it_where_its_key_is_not() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let k = e.key_status();
    assert!(!k.recovery_key && k.advice.is_some(), "{k:?}");
    let bot = Origin::Agent("bot".into());
    let no = e.new_recovery_key(&bot, false).unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);

    let first = e.new_recovery_key(&me(), false).unwrap();
    let k = e.key_status();
    assert!(k.recovery_key && k.advice.is_none(), "{k:?}");
    // It is not lost by asking twice.
    let no = e.new_recovery_key(&me(), false).unwrap_err();
    assert_eq!(no.code, ErrorCode::Conflict);
    let log = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(log.contains("secrets.recovery_key"));
    assert!(!log.contains(&first) && !log.contains(&first.replace('-', "")));
    let key = e.new_recovery_key(&me(), true).unwrap();
    assert_ne!(first, key);
    closed(e);
    for (path, bytes) in files(&lab.project()) {
        for k in [&first, &key] {
            assert!(
                !has(&bytes, k) && !has(&bytes, &k.replace('-', "")),
                "{path:?}"
            );
        }
    }
    // Where its key is, nothing changes.
    closed(lab.opened());

    std::fs::remove_file(lab.file()).unwrap();
    let no = lab.refused(KeyPlace::File(lab.file()));
    assert!(no.message.contains("recovery key"), "{no}");
    let locked = lab.locked();
    assert!(locked.status().needs_passphrase);
    let mut wrong = key.clone();
    let last = if wrong.ends_with('7') { "8" } else { "7" };
    wrong.replace_range(wrong.len() - 1.., last);
    for w in [PASS, &first, &wrong, ""] {
        let no = locked.open(&me(), Some(w)).err().unwrap();
        assert_eq!(no.code, ErrorCode::PermissionDenied, "{w}");
    }
    assert!(locked.open(&bot, Some(&key)).is_err());
    let e = locked.open(&me(), Some(&key.to_lowercase())).unwrap();
    drop(locked);
    all_there(&e);
    assert!(!lab.file().exists(), "no key file was made for it");
    let k = e.key_status();
    assert!(k.problem.unwrap().contains("secrets key"));

    // This computer keeps it from now on, and the recovery key stays.
    let k = e.move_secret_key(&me(), &to(KEY_FILE)).unwrap();
    assert!(k.recovery_key && k.problem.is_none(), "{k:?}");
    closed(e);
    let e = lab.opened();
    all_there(&e);
    closed(e);
    std::fs::remove_file(lab.file()).unwrap();
    closed(lab.unlocked(&key));
}

#[test]
fn a_recovery_key_stands_beside_a_passphrase_and_ends_with_the_key() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let key = e.new_recovery_key(&me(), false).unwrap();
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    closed(e);
    for p in [PASS, &key] {
        let e = lab.unlocked(p);
        all_there(&e);
        closed(e);
    }
    let asks = needs(&lab.project(), lab.in_chain()).unwrap();
    assert!(asks.passphrase && asks.recovery_key, "{asks:?}");
    let old = std::fs::read(lab.project().join("project.db")).unwrap();
    let req = EncryptReq {
        again: true,
        current: Some(key.clone()),
        holder: Some(PASSPHRASE.into()),
        passphrase: Some(OTHER.into()),
        ..Default::default()
    };
    let done = lab.encrypt(&req).unwrap();
    assert!(done.recovery_key_ended && !done.keys.recovery_key);
    assert!(lab.locked().open(&me(), Some(&key)).is_err());
    // Nor with the old readable half, which still has it.
    let stub = lab.project().join("project.db");
    let new = std::fs::read(&stub).unwrap();
    std::fs::write(&stub, old).unwrap();
    assert!(lab.locked().open(&me(), Some(&key)).is_err());
    std::fs::write(&stub, new).unwrap();
    closed(lab.unlocked(OTHER));

    let plain = Lab::plain();
    let e = plain.opened();
    assert!(e.key_status().advice.is_none());
    let no = e.new_recovery_key(&me(), false).unwrap_err();
    assert!(no.message.contains("oxytalon encrypt"), "{no}");
}

/// What an external tool gets as a file, and what one of a daemon that was
/// killed left behind.
#[cfg(unix)]
#[test]
fn an_external_tools_input_does_not_stay_in_the_project() {
    let lab = Lab::new();
    let run = lab.project().join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join("pipe-00000000000000aa.tmp"), BODY).unwrap();
    std::fs::write(run.join("mine.tmp"), "not a tool's").unwrap();
    let e = lab.opened();
    assert!(!run.join("pipe-00000000000000aa.tmp").exists());
    assert!(run.join("mine.tmp").exists());

    let tools = json!([
        {"id": "where", "title": "Where", "args": ["ls", "{file}"]},
        {"id": "read", "title": "Read", "args": ["cat", "{file}"]},
    ]);
    e.set_pipes(&me(), serde_json::from_value(tools).unwrap())
        .unwrap();
    e.set_pipes_allowed(&me(), true).unwrap();
    let out = |tool: &str| {
        // `BODY`, in base64.
        let data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, BODY);
        let req = serde_json::from_value(json!({ "tool": tool, "data": data })).unwrap();
        e.run_pipe(&me(), req).unwrap()["text"].clone()
    };
    assert_eq!(out("read"), BODY);
    let at = PathBuf::from(out("where").as_str().unwrap().trim());
    assert!(!at.exists(), "{}", at.display());
    if cfg!(target_os = "linux") {
        assert!(at.starts_with("/dev/shm"), "{}", at.display());
    }
    closed(e);
    lab.shows_nothing();
}
