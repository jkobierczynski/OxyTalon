//! The list of stored secrets, and forgetting them. Each test plants values
//! and tries to find one again: in the list, in the audit log, or in the
//! project's files after it was forgotten.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};

use oxytalon_core::keychain::{Keychain, Refused};
use oxytalon_core::keys::{KEY_FILE, KEYCHAIN, KeyState, MoveKeyReq, PASSPHRASE};
use oxytalon_core::network::UpstreamInput;
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::secrets::{ForgetReq, SecretKind, SecretMatch, SecretRef};
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};

const PROXY: &str = "planted-proxy-password";
const TOKEN: &str = "planted-session-token";
const VAR: &str = "planted-variable-value";
const OAST: &str = "planted-oast-token";

fn me() -> Origin {
    Origin::User("tester".into())
}

fn open(p: &Path) -> Arc<Engine> {
    Engine::open(
        p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap()
}

struct Lab {
    dir: tempfile::TempDir,
    keys: tempfile::TempDir,
    e: Arc<Engine>,
    /// The client certificate's key, and one line of it.
    key: String,
    key_line: String,
}

impl Lab {
    fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let keys = tempfile::tempdir().unwrap();
        let e = with_key(&dir.path().join("p"), &keys.path().join("secret.key"));
        let rule = |host: &str| UpstreamInput {
            host: host.into(),
            proxy: Some(format!("http://me:{PROXY}@127.0.0.1:3128")),
            keep_password: false,
        };
        e.set_upstream_proxies(&me(), vec![rule("a.test"), rule("*")])
            .unwrap();
        let other = tempfile::tempdir().unwrap();
        oxytalon_proxy::CertificateAuthority::load_or_create(other.path()).unwrap();
        let read = |f: &str| std::fs::read_to_string(other.path().join("ca").join(f)).unwrap();
        let key = read("ca.key.pem");
        e.add_client_cert(&me(), "api.acme.test:443", &read("ca.pem"), &key)
            .unwrap();
        for change in [
            SessionChange::Create,
            SessionChange::SetSecret {
                name: "token".into(),
                value: Some(TOKEN.into()),
            },
            SessionChange::SetVariable {
                name: "csrf".into(),
                value: Some(VAR.into()),
            },
        ] {
            e.change_session(&me(), "alice", change).unwrap();
        }
        e.set_module_enabled(&me(), "oast", true).unwrap();
        // Port 9: nothing answers, so no server is asked for anything.
        let server = OastConfig {
            provider: OastProvider::Interactsh,
            servers: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        e.configure_oast(&me(), server, Some(OAST.into())).unwrap();
        Lab {
            dir,
            keys,
            e,
            key_line: key.lines().nth(1).unwrap().to_string(),
            key,
        }
    }

    fn values(&self) -> [&str; 5] {
        [PROXY, TOKEN, VAR, OAST, &self.key_line]
    }

    fn ids(&self) -> Vec<String> {
        let list = self.e.stored_secrets().unwrap();
        list.into_iter().map(|s| s.id).collect()
    }

    fn forget(&self, req: serde_json::Value) -> oxytalon_core::secrets::Forgotten {
        let req: ForgetReq = serde_json::from_value(req).unwrap();
        self.e.forget_secrets(&me(), &req).unwrap()
    }

    /// The planted values that some file of the project holds.
    fn on_disk(&self) -> Vec<&str> {
        let has = |v: &&str| in_files(self.dir.path(), v);
        self.values().into_iter().filter(has).collect()
    }

    fn listed(&self) -> Vec<String> {
        let mut ids = self.ids();
        ids.retain(|i| !i.starts_with("ca/"));
        ids
    }
}

/// Whether some file below `dir` holds `text`.
fn in_files(dir: &Path, text: &str) -> bool {
    std::fs::read_dir(dir).unwrap().any(|f| {
        let p = f.unwrap().path();
        if p.is_dir() {
            return in_files(&p, text);
        }
        std::fs::read(&p).is_ok_and(|b| b.windows(text.len()).any(|w| w == text.as_bytes()))
    })
}

#[test]
fn every_stored_secret_is_listed_and_no_value_is() {
    let lab = Lab::new();
    let ids = lab.listed();
    assert_eq!(
        ids,
        [
            "upstream-proxy/http://me@127.0.0.1:3128/password",
            "client-certificate/api.acme.test:443/private_key",
            "session-profile/1/@var:csrf",
            "session-profile/1/token",
            "oast/project/token",
        ]
    );
    for id in &ids {
        let r: SecretRef = id.parse().unwrap();
        assert_eq!(&r.to_string(), id);
    }
    assert!("session-profile/1".parse::<SecretRef>().is_err());
    assert!("nothing/1/token".parse::<SecretRef>().is_err());

    let list = lab.e.stored_secrets().unwrap();
    let token = list.iter().find(|s| s.secret.name == "token").unwrap();
    assert_eq!(token.owner_name.as_deref(), Some("alice"));
    assert!(token.set_ms.is_some());
    let shown = serde_json::to_string(&list).unwrap() + &format!("{list:?}");
    for v in lab.values() {
        assert!(!shown.contains(v), "{v} in {shown}");
    }
}

#[test]
fn a_secret_is_in_no_file_and_in_no_audit_entry() {
    let lab = Lab::new();
    // The test would see them: this is a name, which is no secret.
    assert!(in_files(lab.dir.path(), "api.acme.test"));
    assert_eq!(lab.on_disk(), Vec::<&str>::new());

    // A trial changes nothing.
    let trial = lab.forget(serde_json::json!({ "all": true, "dry_run": true }));
    assert_eq!(trial.forgotten.len(), 5);
    assert_eq!(lab.listed(), trial.forgotten);

    let done = lab.forget(serde_json::json!({ "all": true }));
    assert_eq!(done.forgotten, trial.forgotten);
    assert_eq!(done.kept, trial.kept);
    assert!(lab.ids().iter().all(|i| i.starts_with("ca/")));
    assert_eq!(lab.on_disk(), Vec::<&str>::new());

    // What used them is still there, but for the certificate.
    let net = lab.e.network_settings().unwrap();
    assert_eq!(net.upstream.len(), 2);
    assert!(net.upstream.iter().all(|r| !r.has_password));
    assert_eq!(
        net.upstream[0].proxy.as_deref(),
        Some("http://me@127.0.0.1:3128")
    );
    assert!(net.client_certs.is_empty());
    assert!(!lab.e.oast_settings().unwrap().token_set);
    assert!(lab.e.get_session("alice").is_ok());

    let audit = serde_json::to_string(&lab.e.audit(100).unwrap()).unwrap();
    assert!(audit.contains("secrets.forget"), "{audit}");
    for v in lab.values() {
        assert!(!audit.contains(v));
    }
}

#[test]
fn named_ones_and_one_kind_leave_the_others() {
    let lab = Lab::new();
    let before = lab.ids();
    let id = "session-profile/1/token";
    assert_eq!(
        lab.forget(serde_json::json!({ "ids": [id, id] })).forgotten,
        [id]
    );
    // It works with the module off: a secret must not be stuck there.
    lab.e.set_module_enabled(&me(), "oast", false).unwrap();
    let r = lab.forget(serde_json::json!({ "kind": "oast" }));
    assert_eq!(r.forgotten, ["oast/project/token"]);
    let left: Vec<String> = before
        .into_iter()
        .filter(|i| i != id && i != "oast/project/token")
        .collect();
    assert_eq!(lab.ids(), left);

    // The CA's keys are not forgotten, and say what to do instead.
    lab.e.ca_info().unwrap();
    let r = lab.forget(serde_json::json!({ "kind": "ca" }));
    assert!(r.forgotten.is_empty());
    assert_eq!(r.kept.len(), 2);
    assert!(r.kept[0].why.contains("regenerate"), "{:?}", r.kept);
}

#[test]
fn an_agent_forgets_nothing_and_an_unclear_request_neither() {
    let lab = Lab::new();
    let all = ForgetReq {
        all: true,
        ..Default::default()
    };
    let agent = Origin::Agent("bot".into());
    let e = lab.e.forget_secrets(&agent, &all).unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let both = ForgetReq {
        kind: Some(SecretKind::Oast),
        ..all
    };
    for req in [ForgetReq::default(), both] {
        let e = lab.e.forget_secrets(&me(), &req).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
    }
    // One wrong name: nothing is forgotten, not even the right one.
    let req = ForgetReq {
        ids: vec!["session-profile/1/token".into(), "oast/project/x".into()],
        ..Default::default()
    };
    let e = lab.e.forget_secrets(&me(), &req).unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert_eq!(lab.listed().len(), 5);
}

#[test]
fn a_text_is_told_to_be_a_stored_secret() {
    let lab = Lab::new();
    let names = |v: &str| match lab.e.stored_secret_of(v) {
        SecretMatch::Yes(refs) => refs.iter().map(SecretRef::to_string).collect(),
        SecretMatch::No => Vec::new(),
        SecretMatch::Unknown => panic!("readable"),
    };
    assert_eq!(names(TOKEN), ["session-profile/1/token"]);
    assert_eq!(
        names(PROXY).len(),
        1,
        "one password, though two rules use it"
    );
    // A key pasted with other line breaks is the same key.
    let key = lab.key.replace('\n', "\r\n");
    assert_eq!(names(&key).len(), 1);
    assert!(names(&TOKEN[1..]).is_empty());
    assert!(names(VAR).is_empty(), "variables are not looked up");
    lab.forget(serde_json::json!({ "kind": "session-profile" }));
    assert!(names(TOKEN).is_empty(), "forgotten at once");

    // Stored twice, named twice; a short one is not worth a match.
    for (name, value) in [
        ("password", TOKEN),
        ("api_key", OAST),
        ("client_secret", "admin"),
    ] {
        let change = SessionChange::SetSecret {
            name: name.into(),
            value: Some(value.into()),
        };
        lab.e.change_session(&me(), "alice", change).unwrap();
    }
    assert_eq!(names(OAST).len(), 2);
    assert!(names("admin").is_empty());

    // The CA's keys are known too.
    let (_, ca_key) = lab.e.export_ca_key(&me(), true).unwrap();
    assert_eq!(names(&ca_key), ["ca/project/ca_key"]);
}

/// A project whose key file is this test's own.
fn with_key(p: &Path, key: &Path) -> Arc<Engine> {
    let e = open(p);
    e.use_key_file(key).unwrap();
    e
}

/// Close an engine and wait until the project can be opened again.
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

#[test]
fn a_project_without_its_key_gives_nothing_away_and_takes_nothing_in() {
    let lab = Lab::new();
    let p = lab.dir.path().join("p");
    let keys = tempfile::tempdir().unwrap();
    let other = keys.path().join("other.key");
    let ids = lab.ids();
    let fine = lab.e.key_status();
    assert_eq!(fine.state, KeyState::Open);
    assert_eq!(fine.problem, None);

    // The key file of another account, as on a machine the project was
    // copied to: first none at all, then a real one of its own.
    for made in [false, true] {
        if made {
            let q = keys.path().join("q");
            oxytalon_core::create_project(&q).unwrap();
            let e = with_key(&q, &other);
            let set = SessionChange::SetSecret {
                name: "token".into(),
                value: Some("another-secret".into()),
            };
            e.change_session(&me(), "bob", SessionChange::Create)
                .unwrap();
            e.change_session(&me(), "bob", set).unwrap();
            assert!(other.exists());
        }
        lab.e.use_key_file(&other).unwrap();
        assert_eq!(other.exists(), made, "no key is made for old secrets");
        let away = lab.e.key_status();
        assert_eq!(away.state, KeyState::Locked);
        assert!(away.problem.unwrap().contains("key file"));

        // Everything is still named, and nothing is said to be unknown to it.
        // What is in a profile can only be named as a whole.
        let named: Vec<_> = lab
            .ids()
            .iter()
            .map(|i| i.replace("@state", "@var:csrf"))
            .collect();
        assert_eq!(named, ids);
        assert_eq!(lab.e.stored_secret_of(TOKEN), SecretMatch::Unknown);

        // No proxy rule turns into a direct connection.
        let net = lab.e.network_settings().unwrap();
        assert!(
            net.upstream
                .iter()
                .all(|r| r.has_password && r.proxy.is_some())
        );
        assert_eq!(net.client_certs.len(), 1);

        // Nothing is stored unencrypted instead.
        let new = "planted-while-locked";
        let e = lab
            .e
            .change_session(
                &me(),
                "alice",
                SessionChange::SetSecret {
                    name: "password".into(),
                    value: Some(new.into()),
                },
            )
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "{e}");
        let rule = UpstreamInput {
            host: "*".into(),
            proxy: Some(format!("http://me:{new}@127.0.0.1:1")),
            keep_password: false,
        };
        let e = lab.e.set_upstream_proxies(&me(), vec![rule]).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "{e}");
        assert_eq!(lab.e.network_settings().unwrap(), net, "all or nothing");
        assert!(!in_files(lab.dir.path(), new));
    }

    // Put back, everything is as it was.
    lab.e
        .use_key_file(&lab.keys.path().join("secret.key"))
        .unwrap();
    assert_eq!(lab.e.key_status(), fine);
    assert!(matches!(lab.e.stored_secret_of(TOKEN), SecretMatch::Yes(_)));

    // Lost for good: they can still be forgotten, and then new ones set.
    lab.e.use_key_file(&other).unwrap();
    lab.forget(serde_json::json!({ "all": true }));
    assert_eq!(lab.e.key_status().state, KeyState::Unused);
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some("a-new-secret".into()),
    };
    lab.e.change_session(&me(), "alice", set).unwrap();
    assert_eq!(lab.e.key_status().state, KeyState::Open);
    assert!(!in_files(&p, "a-new-secret"));
}

#[test]
fn an_older_project_is_encrypted_when_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    oxytalon_core::create_project(&p).unwrap();
    let e = open(&p);
    e.change_session(&me(), "alice", SessionChange::Create)
        .unwrap();
    closed(e);
    // What an older version wrote.
    let db = rusqlite::Connection::open(p.join("project.db")).unwrap();
    let rules = serde_json::json!([
        { "host": "a.test", "proxy": { "kind": "http", "host": "127.0.0.1", "port": 3128,
          "username": "me", "password": PROXY } },
        { "host": "*", "proxy": null },
    ]);
    let certs = serde_json::json!([
        { "dest": "api.acme.test", "chain_pem": "no matter", "key_pem": VAR },
    ]);
    for (k, v) in [("network.upstream", rules), ("network.client_certs", certs)] {
        db.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            [k, &v.to_string()],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO profile_secrets (profile_id, name, value, updated_ms) VALUES (1, 'token', ?1, 5)",
        [TOKEN],
    )
    .unwrap();
    drop(db);
    let planted = [PROXY, VAR, TOKEN];
    assert!(planted.iter().all(|v| in_files(&p, v)));

    let e = open(&p);
    assert_eq!(e.key_status().state, KeyState::Open);
    assert_eq!(e.key_status().problem, None);
    let of = |v: &str| match e.stored_secret_of(v) {
        SecretMatch::Yes(r) => r[0].to_string(),
        m => panic!("{m:?}"),
    };
    assert_eq!(
        of(PROXY),
        "upstream-proxy/http://me@127.0.0.1:3128/password"
    );
    assert_eq!(of(VAR), "client-certificate/api.acme.test/private_key");
    assert_eq!(of(TOKEN), "session-profile/1/token");
    // The rebuild is the daemon's, a moment after it started.
    for v in planted {
        assert!(!in_files(&p, v), "{v} is still in a file");
    }
}

/// One line of a PEM key.
fn line(pem: &str) -> String {
    pem.lines().nth(1).unwrap().to_string()
}

/// A project with a profile that knows a variable, and a CA.
fn with_login(p: &Path, key: &Path) -> (Arc<Engine>, String) {
    oxytalon_core::create_project(p).unwrap();
    let e = with_key(p, key);
    e.change_session(&me(), "alice", SessionChange::Create)
        .unwrap();
    let set = SessionChange::SetVariable {
        name: "csrf".into(),
        value: Some(VAR.into()),
    };
    e.change_session(&me(), "alice", set).unwrap();
    let (_, ca_key) = e.export_ca_key(&me(), true).unwrap();
    (e, line(&ca_key))
}

#[test]
fn the_keys_of_the_ca_are_in_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let (p, key) = (dir.path().join("p"), dir.path().join("secret.key"));
    let (e, ca_key) = with_login(&p, &key);
    let ca = e.ca_info().unwrap();
    assert!(!p.join("ca/ca.key.pem").exists());
    assert!(!in_files(&p, &ca_key));

    // The same one after a restart, and its replacement after another.
    closed(e);
    let e = with_key(&p, &key);
    assert_eq!(e.ca_info().unwrap(), ca);
    let new = e.regenerate_ca(&me()).unwrap();
    assert_ne!(new.sha256, ca.sha256);
    let (_, new_key) = e.export_ca_key(&me(), true).unwrap();
    closed(e);
    let e = with_key(&p, &key);
    assert_eq!(e.ca_info().unwrap(), new);
    assert!(!in_files(&p, &line(&new_key)));
    let audit = serde_json::to_string(&e.audit(100).unwrap()).unwrap();
    assert!(audit.contains("ca.create") && audit.contains("ca.regenerate"));
    assert!(!audit.contains(&ca_key) && !audit.contains(&line(&new_key)));
}

#[test]
fn a_ca_and_a_profile_that_cannot_be_read_are_neither_used_nor_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let (p, key) = (dir.path().join("p"), dir.path().join("secret.key"));
    let (e, _) = with_login(&p, &key);
    let ca = e.ca_info().unwrap();
    closed(e);

    let e = with_key(&p, &dir.path().join("away.key"));
    // Browsers trust the CA there is: no new one appears.
    assert_eq!(e.ca_info().unwrap_err().code, ErrorCode::Conflict);
    assert!(!p.join("ca").join("ca.key.pem").exists());
    // The profile is listed as what it is, and gets nothing written over it.
    let alice = e.get_session("alice").unwrap();
    assert!(alice.locked.is_some());
    assert_eq!(e.list_sessions().unwrap().len(), 1);
    let set = SessionChange::SetVariable {
        name: "csrf".into(),
        value: Some("other".into()),
    };
    let refused = e.change_session(&me(), "alice", set).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Conflict, "{refused}");
    closed(e);

    // Back again, with everything in it.
    let e = with_key(&p, &key);
    assert_eq!(e.ca_info().unwrap(), ca);
    let alice = e.get_session("alice").unwrap();
    assert_eq!(alice.locked, None);
    assert_eq!(alice.state.vars["csrf"].value, VAR);
    closed(e);

    // Lost for good: forgetting makes room for new ones.
    let e = with_key(&p, &dir.path().join("away.key"));
    let all = ForgetReq {
        all: true,
        ..Default::default()
    };
    let done = e.forget_secrets(&me(), &all).unwrap();
    assert!(done.kept.is_empty(), "{:?}", done.kept);
    assert!(e.stored_secrets().unwrap().is_empty());
    assert_eq!(e.get_session("alice").unwrap().locked, None);
    assert_ne!(e.ca_info().unwrap().sha256, ca.sha256);
}

#[test]
fn a_ca_that_cannot_be_read_can_be_made_anew() {
    let dir = tempfile::tempdir().unwrap();
    let (p, key) = (dir.path().join("p"), dir.path().join("secret.key"));
    let (e, _) = with_login(&p, &key);
    let old = e.ca_info().unwrap();
    closed(e);
    let db = rusqlite::Connection::open(p.join("project.db")).unwrap();
    let hit = db
        .execute(
            "UPDATE secrets SET sealed = zeroblob(length(sealed)) WHERE kind = 'ca'",
            [],
        )
        .unwrap();
    assert_eq!(hit, 2);
    drop(db);

    let e = with_key(&p, &key);
    assert_eq!(e.ca_info().unwrap_err().code, ErrorCode::Conflict);
    let new = e.regenerate_ca(&me()).unwrap();
    assert_ne!(new.sha256, old.sha256);
    assert_eq!(e.ca_info().unwrap(), new);
    closed(e);
    assert_eq!(with_key(&p, &key).ca_info().unwrap(), new);
}

#[test]
fn an_older_projects_ca_is_moved_and_stays_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    oxytalon_core::create_project(&p).unwrap();
    let old = oxytalon_proxy::CertificateAuthority::load_or_create(&p).unwrap();
    let e = open(&p);
    assert_eq!(e.ca_info().unwrap(), old.info(), "browsers still trust it");
    assert!(!p.join("ca").exists());
    assert!(!in_files(&p, &line(&old.key_pem())));
    closed(e);

    // Copied back from somewhere: the same keys go, another CA's are shown
    // and never used.
    let put = |ca: &oxytalon_proxy::CertificateAuthority| {
        std::fs::create_dir_all(p.join("ca")).unwrap();
        std::fs::write(p.join("ca/ca.pem"), ca.cert_pem()).unwrap();
        std::fs::write(p.join("ca/ca.key.pem"), ca.key_pem()).unwrap();
        std::fs::write(p.join("ca/leaf.key.pem"), ca.parts().leaf_key_pem).unwrap();
    };
    put(&old);
    let e = open(&p);
    assert!(!p.join("ca").exists());
    closed(e);
    let other = oxytalon_proxy::CertificateAuthority::create().unwrap();
    put(&other);
    let e = open(&p);
    assert_eq!(e.ca_info().unwrap(), old.info());
    let id = "ca/project/file:ca.key.pem";
    let list = e.stored_secrets().unwrap();
    assert!(list.iter().any(|s| s.id == id && s.keep.is_none()));
    let forget = ForgetReq {
        ids: vec![id.into()],
        ..Default::default()
    };
    assert_eq!(e.forget_secrets(&me(), &forget).unwrap().forgotten, [id]);
    assert!(!p.join("ca/ca.key.pem").exists());
    assert_eq!(e.ca_info().unwrap(), old.info());
}

#[test]
fn an_older_projects_ca_works_until_its_key_is_there() {
    let dir = tempfile::tempdir().unwrap();
    let (p, key) = (dir.path().join("p"), dir.path().join("secret.key"));
    oxytalon_core::create_project(&p).unwrap();
    let e = with_key(&p, &key);
    e.change_session(&me(), "alice", SessionChange::Create)
        .unwrap();
    set_token(&e).unwrap();
    closed(e);
    let old = oxytalon_proxy::CertificateAuthority::load_or_create(&p).unwrap();
    // A project that opens with the key away: not moved, not refused.
    std::fs::rename(&key, dir.path().join("aside")).unwrap();
    let e = with_key(&p, &key);
    assert_eq!(e.key_status().state, KeyState::Locked);
    assert_eq!(e.ca_info().unwrap(), old.info());
    assert!(p.join("ca/ca.key.pem").exists());
    // The key comes back while it runs.
    std::fs::rename(dir.path().join("aside"), &key).unwrap();
    e.use_key_file(&key).unwrap();
    assert_eq!(e.ca_info().unwrap(), old.info());
    assert!(!p.join("ca").exists());
}

/// A keychain as a test wants it.
#[derive(Default)]
struct Chain {
    entry: Mutex<Option<String>>,
    /// There is none, or it asks before it answers.
    absent: AtomicBool,
    asks: AtomicBool,
}

impl Chain {
    fn answer(&self, ask: bool) -> Result<MutexGuard<'_, Option<String>>, Refused> {
        if self.absent.load(Relaxed) {
            return Err(Refused::Absent("none here".into()));
        }
        if self.asks.load(Relaxed) && !ask {
            return Err(Refused::Locked("it wants to ask".into()));
        }
        if ask {
            self.asks.store(false, Relaxed);
        }
        Ok(self.entry.lock().unwrap())
    }
}

impl Keychain for Chain {
    fn place(&self) -> String {
        "the test's keychain".into()
    }
    fn read(&self, ask: bool) -> Result<Option<String>, Refused> {
        Ok(self.answer(ask)?.clone())
    }
    fn write(&self, text: &str, ask: bool) -> Result<(), Refused> {
        *self.answer(ask)? = Some(text.into());
        Ok(())
    }
    fn delete(&self) -> Result<(), Refused> {
        *self.answer(false)? = None;
        Ok(())
    }
}

/// A project on that keychain, and where its key file would be.
struct Chained {
    dir: tempfile::TempDir,
    chain: Arc<Chain>,
}

impl Chained {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        Self {
            dir,
            chain: Arc::default(),
        }
    }
    fn file(&self) -> PathBuf {
        self.dir.path().join("secret.key")
    }
    fn open(&self) -> Arc<Engine> {
        let e = open(&self.dir.path().join("p"));
        e.use_keychain(self.chain.clone(), &self.file()).unwrap();
        e
    }
}

fn set_token(e: &Engine) -> Result<(), oxytalon_model::Error> {
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(TOKEN.into()),
    };
    if e.get_session("alice").is_err() {
        e.change_session(&me(), "alice", SessionChange::Create)?;
    }
    e.change_session(&me(), "alice", set).map(|_| ())
}

fn to(holder: &str) -> MoveKeyReq {
    MoveKeyReq {
        holder: holder.into(),
        passphrase: None,
    }
}

fn under(passphrase: &str) -> MoveKeyReq {
    MoveKeyReq {
        holder: PASSPHRASE.into(),
        passphrase: Some(passphrase.into()),
    }
}

fn reads(e: &Engine) -> bool {
    e.stored_secret_of(TOKEN) != SecretMatch::Unknown
}

#[test]
fn a_keychain_holds_the_key_and_no_file_does() {
    let lab = Chained::new();
    let e = lab.open();
    set_token(&e).unwrap();
    let k = e.key_status();
    assert_eq!((k.state, &*k.holder), (KeyState::Open, KEYCHAIN));
    assert_eq!(
        (k.place.as_deref(), k.problem),
        (Some("the test's keychain"), None)
    );
    let key = lab.chain.entry.lock().unwrap().clone().unwrap();
    assert!(!lab.file().exists() && !in_files(lab.dir.path(), key.trim()));
    assert!(!in_files(lab.dir.path(), TOKEN));

    // It asks from now on: a daemon that starts does not, and waits.
    closed(e);
    lab.chain.asks.store(true, Relaxed);
    let e = lab.open();
    let k = e.key_status();
    assert!(k.state == KeyState::Locked && k.can_ask, "{k:?}");
    assert!(k.problem.unwrap().contains("secrets unlock"));
    assert!(!reads(&e));
    assert_eq!(set_token(&e).unwrap_err().code, ErrorCode::Conflict);
    assert!(
        !lab.file().exists(),
        "a locked keychain is no reason for a file"
    );
    // Only a person lets it ask.
    let agent = Origin::Agent("claude".into());
    let no = e.open_secret_key(&agent, None).unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);
    let no = e.move_secret_key(&agent, &to(KEY_FILE)).unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);
    // A key that is away cannot be moved either.
    assert!(e.move_secret_key(&me(), &to(KEY_FILE)).is_err() && !lab.file().exists());
    assert_eq!(
        e.open_secret_key(&me(), None).unwrap().state,
        KeyState::Open
    );
    assert!(reads(&e));

    // An entry that is gone, is another one or is damaged is never replaced.
    closed(e);
    let other = key.split_at(key.len() - 44).0.to_string() + &"A".repeat(43) + "=";
    for entry in [None, Some(other), Some("junk".to_string())] {
        *lab.chain.entry.lock().unwrap() = entry.clone();
        let e = lab.open();
        assert_eq!(e.key_status().state, KeyState::Locked, "{entry:?}");
        assert!(set_token(&e).is_err() && e.open_secret_key(&me(), None).is_err());
        assert_eq!(*lab.chain.entry.lock().unwrap(), entry);
        closed(e);
    }
    *lab.chain.entry.lock().unwrap() = Some(key);
    assert!(reads(&lab.open()));
}

#[test]
fn a_new_project_uses_the_key_file_only_where_there_is_no_keychain() {
    // One that is locked: nothing is stored, and the person is told.
    let lab = Chained::new();
    lab.chain.asks.store(true, Relaxed);
    let e = lab.open();
    let no = set_token(&e).unwrap_err();
    assert!(
        no.message.contains("secrets unlock") && no.message.contains("key-file"),
        "{no}"
    );
    assert!(!lab.file().exists());
    assert_eq!(
        e.open_secret_key(&me(), None).unwrap().state,
        KeyState::Unused
    );
    set_token(&e).unwrap();
    assert_eq!(e.key_status().holder, KEYCHAIN);

    let lab = Chained::new();
    lab.chain.absent.store(true, Relaxed);
    let e = lab.open();
    set_token(&e).unwrap();
    assert!(e.key_status().holder == KEY_FILE && lab.file().exists());
    // It stays there when a keychain turns up.
    closed(e);
    lab.chain.absent.store(false, Relaxed);
    let e = lab.open();
    assert!(reads(&e) && e.key_status().holder == KEY_FILE);
    assert!(lab.chain.entry.lock().unwrap().is_none());
}

#[test]
fn the_key_moves_between_its_holders() {
    let lab = Chained::new();
    let e = lab.open();
    assert!(e.move_secret_key(&me(), &to("my pocket")).is_err());
    // Chosen before there is a secret.
    let k = e.move_secret_key(&me(), &to(KEY_FILE)).unwrap();
    assert_eq!((k.state, &*k.holder), (KeyState::Open, KEY_FILE));
    set_token(&e).unwrap();
    assert!(lab.chain.entry.lock().unwrap().is_none());

    e.move_secret_key(&me(), &to(KEYCHAIN)).unwrap();
    assert!(reads(&e));
    closed(e);
    // The file has no part in it any more.
    std::fs::remove_file(lab.file()).unwrap();
    let e = lab.open();
    assert!(reads(&e) && e.key_status().problem.is_none());

    // The keychain is gone for good: the daemon that still has the key can
    // write it down elsewhere.
    lab.chain.absent.store(true, Relaxed);
    e.move_secret_key(&me(), &to(KEY_FILE)).unwrap();
    closed(e);
    let e = lab.open();
    assert!(reads(&e));
    let moves: Vec<String> = e
        .audit(100)
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "secrets.key.move")
        .map(|a| a.args["to"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(moves, [KEY_FILE, KEYCHAIN, KEY_FILE]);
}

const PASS: &str = "correct horse battery staple";

#[test]
fn a_key_under_a_passphrase_needs_it_after_every_start() {
    let lab = Chained::new();
    let e = lab.open();
    set_token(&e).unwrap();
    let agent = Origin::Agent("x".into());
    for (who, req) in [
        (&agent, under(PASS)),
        (&me(), under("too short")),
        (&me(), to(PASSPHRASE)),
        (
            &me(),
            MoveKeyReq {
                holder: KEY_FILE.into(),
                passphrase: Some(PASS.into()),
            },
        ),
    ] {
        assert!(e.move_secret_key(who, &req).is_err());
        assert_eq!(e.key_status().holder, KEYCHAIN);
    }
    let k = e.move_secret_key(&me(), &under(PASS)).unwrap();
    assert_eq!((k.state, &*k.holder), (KeyState::Open, PASSPHRASE));
    assert!(reads(&e) && !k.needs_passphrase);
    closed(e);

    // The keychain still has its key; it opens nothing.
    let e = lab.open();
    let k = e.key_status();
    assert_eq!(k.state, KeyState::Locked);
    assert!(k.needs_passphrase && !k.can_ask && !reads(&e));
    assert!(k.problem.unwrap().contains("secrets unlock"));
    assert_eq!(set_token(&e).unwrap_err().code, ErrorCode::Conflict);
    assert!(e.rotate_secret_key(&me()).is_err());
    assert!(e.move_secret_key(&me(), &to(KEYCHAIN)).is_err());
    let try_with = |who: &Origin, p: Option<&str>| e.open_secret_key(who, p);
    assert_eq!(
        try_with(&agent, Some(PASS)).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        try_with(&me(), Some("not the passphrase"))
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let _ = try_with(&me(), None);
    assert!(!reads(&e));
    let k = try_with(&me(), Some(PASS)).unwrap();
    assert!(k.state == KeyState::Open && !k.needs_passphrase && reads(&e));
    set_token(&e).unwrap();
    // A second passphrase takes the place of the first.
    let other = "another passphrase entirely";
    e.move_secret_key(&me(), &under(other)).unwrap();
    let audit = format!("{:?}", e.audit(1000).unwrap());
    assert!(!audit.contains(PASS) && !audit.contains(other));
    closed(e);
    assert!(!in_files(lab.dir.path(), PASS) && !in_files(lab.dir.path(), other));
    let e = lab.open();
    assert!(e.open_secret_key(&me(), Some(PASS)).is_err() && !reads(&e));
    e.open_secret_key(&me(), Some(other)).unwrap();
    assert!(reads(&e));
    // Back to where no passphrase is needed.
    e.move_secret_key(&me(), &to(KEYCHAIN)).unwrap();
    closed(e);
    assert!(reads(&lab.open()));
}

/// Every file of `from`, into the new directory `to`.
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
        let there = to.join(f.file_name());
        match f.file_type().unwrap() {
            t if t.is_dir() => copy(&f.path(), &there),
            t if t.is_file() => {
                std::fs::copy(f.path(), there).unwrap();
            }
            _ => {}
        }
    }
}

#[test]
fn a_project_travels_with_its_secrets_by_passphrase() {
    let here = Chained::new();
    let e = here.open();
    set_token(&e).unwrap();
    closed(e);
    let project = here.dir.path().join("p");
    let there = |with_key: bool| {
        let lab = Chained::new();
        let p = lab.dir.path().join("p");
        std::fs::remove_dir_all(&p).unwrap();
        copy(&project, &p);
        let e = lab.open();
        assert_eq!(e.key_status().state, KeyState::Locked);
        let opened = e.open_secret_key(&me(), Some(PASS));
        assert_eq!(opened.is_ok() && reads(&e), with_key);
        (lab, e)
    };
    // The key is in the keychain here, which the copy lacks.
    there(false);
    let e = here.open();
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    closed(e);
    let (lab, e) = there(true);
    // It moves into that computer's keychain, and this one keeps its own.
    e.move_secret_key(&me(), &to(KEYCHAIN)).unwrap();
    closed(e);
    assert!(reads(&lab.open()));
    let e = here.open();
    assert!(e.key_status().needs_passphrase);
}

#[test]
fn a_new_key_leaves_the_old_one_useless() {
    let lab = Chained::new();
    let e = lab.open();
    assert!(e.rotate_secret_key(&me()).is_err(), "there is none yet");
    set_token(&e).unwrap();
    assert!(e.rotate_secret_key(&Origin::Agent("x".into())).is_err());
    let raw = || rusqlite::Connection::open(lab.dir.path().join("p/project.db")).unwrap();
    let wrapped = || -> Vec<u8> {
        raw()
            .query_row("SELECT wrapped FROM secret_keys", [], |r| r.get(0))
            .unwrap()
    };
    let before = wrapped();
    let r = e.rotate_secret_key(&me()).unwrap();
    assert!(r.secrets >= 1 && r.damaged.is_empty() && reads(&e));
    assert_eq!(r.key.holder, KEYCHAIN);
    assert_ne!(before, wrapped());

    // A damaged one stays, named, and stops nothing.
    e.change_session(&me(), "bob", SessionChange::Create)
        .unwrap();
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some("another-planted-value".into()),
    };
    e.change_session(&me(), "bob", set).unwrap();
    let bob = e.get_session("bob").unwrap().id;
    let n = raw()
        .execute(
            "UPDATE secrets SET sealed = zeroblob(length(sealed))
             WHERE owner = ?1 AND name = 'token'",
            [bob.to_string()],
        )
        .unwrap();
    assert_eq!(n, 1);
    let r = e.rotate_secret_key(&me()).unwrap();
    assert_eq!(r.damaged.len(), 1, "{:?}", r.damaged);
    assert!(r.damaged[0].contains(&format!("/{bob}/token")));
    closed(e);

    // The new key is the one a start finds; with the old one put back,
    // nothing opens.
    let e = lab.open();
    assert_eq!(e.key_status().state, KeyState::Open);
    closed(e);
    raw()
        .execute("UPDATE secret_keys SET wrapped = ?1", [before])
        .unwrap();
    assert!(!reads(&lab.open()));
}

#[test]
fn a_forgotten_passphrase_costs_the_secrets_and_not_the_project() {
    let lab = Chained::new();
    let e = lab.open();
    set_token(&e).unwrap();
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    closed(e);
    let e = lab.open();
    assert!(set_token(&e).is_err());
    let all = ForgetReq {
        all: true,
        ..Default::default()
    };
    e.forget_secrets(&me(), &all).unwrap();
    set_token(&e).unwrap();
    assert!(reads(&e) && e.key_status().holder == KEYCHAIN);
}

#[test]
fn a_prepared_file_cannot_make_a_passphrase_take_forever() {
    let lab = Chained::new();
    let e = lab.open();
    set_token(&e).unwrap();
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    closed(e);
    let c = rusqlite::Connection::open(lab.dir.path().join("p/project.db")).unwrap();
    let salt = "00".repeat(16);
    for how in [
        format!("pbkdf2-sha256:4294967295:{salt}"),
        format!("pbkdf2-sha256:0:{salt}"),
        "scrypt:1:00".to_string(),
    ] {
        c.execute("UPDATE secret_keys SET key_ref = ?1", [how])
            .unwrap();
        let e = lab.open();
        let start = std::time::Instant::now();
        let r = e.open_secret_key(&me(), Some(PASS));
        assert_eq!(r.unwrap_err().code, ErrorCode::Conflict);
        assert!(start.elapsed().as_secs() < 10 && !reads(&e));
        closed(e);
    }
}

#[test]
fn a_reader_never_meets_half_a_change_of_key() {
    let lab = Chained::new();
    let e = lab.open();
    set_token(&e).unwrap();
    let done = AtomicBool::new(false);
    let count = AtomicUsize::new(0);
    std::thread::scope(|s| {
        let reader = s.spawn(|| {
            while !done.load(Relaxed) {
                assert!(reads(&e), "after {} reads", count.load(Relaxed));
                count.fetch_add(1, Relaxed);
            }
        });
        // On a busy machine the reader can start late: go on until it has read
        // while the key changed.
        let mut changes = 0;
        while !reader.is_finished() && (changes < 40 || count.load(Relaxed) < 40) {
            e.rotate_secret_key(&me()).unwrap();
            changes += 1;
        }
        done.store(true, Relaxed);
        reader.join().unwrap();
    });
}

const COOKIE: &str = "planted-cookie-9f3c";
const LOGIN: &str = "planted-login-4711";

/// Every stored secret, in traffic, in a note, in a finding and in an
/// Organizer item, each under a name that says nothing. No export has one,
/// and each has all of them when they are asked for.
#[tokio::test]
async fn no_export_has_a_stored_secret_unless_it_is_asked_for() {
    use base64::Engine as _;
    use oxytalon_core::agent::{Action, Outcome, Performed};
    use oxytalon_core::jobs::JobSource;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};
    use serde_json::{Value, json};

    fn from<T: serde::de::DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    let lab = Lab::new();
    let e = &lab.e;
    // One that is no word, as a session's id is: words are left alone.
    let code = "planted-variable-c0de";
    let set = SessionChange::SetVariable {
        name: "id".into(),
        value: Some(code.into()),
    };
    e.change_session(&me(), "alice", set).unwrap();
    let login = SessionChange::AddMacro {
        name: "login".into(),
        trigger: oxytalon_session::Trigger::Manual,
        steps: vec![JobSource::Raw {
            url: "https://app.acme.test/login".into(),
            request: format!(
                "POST /login HTTP/1.1\r\nHost: app.acme.test\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: 40\r\n\r\nuser=a&password={LOGIN}"
            )
            .into_bytes(),
            sni: None,
            http_version: None,
        }],
        extract: Vec::new(),
    };
    e.change_session(&me(), "alice", login).unwrap();
    let (_, ca_key) = e.export_ca_key(&me(), true).unwrap();
    let ca_line = line(&ca_key);

    let message = |head: String, body: Vec<u8>| CapturedMessage {
        head: head.into_bytes(),
        body,
        body_truncated: false,
        trailers: Vec::new(),
    };
    let flow = |target: String, head: String, body: String, answer: Vec<u8>| NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "app.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "POST".into(),
        request: message(
            format!("POST {target} HTTP/1.1\r\nHost: app.acme.test\r\n{head}\r\n"),
            body.into_bytes(),
        ),
        target,
        response: Some(message(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n".into(),
            answer,
        )),
        status: Some(200),
        started_ms: 1_798_000_000_000,
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    };
    let gzip = |s: &str| oxytalon_http::stored::gzip(s.as_bytes());
    // The jar takes its cookie from traffic.
    let seed = flow(
        "/".into(),
        format!("Cookie: a={COOKIE}\r\n"),
        String::new(),
        gzip("hi"),
    );
    let seed = e.record_flow(seed).unwrap().0;
    e.change_session(&me(), "alice", SessionChange::SeedJar(seed))
        .unwrap();

    let short = [PROXY, TOKEN, OAST, code, COOKIE, LOGIN];
    let all = [&short[..], &[&lab.key_line, &ca_line]].concat();
    let pairs = short
        .iter()
        .enumerate()
        .map(|(i, v)| format!("p{i}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let text = format!(
        "{}\n{}\n{ca_key}",
        short.map(|v| format!("found {v} here")).join("\n"),
        lab.key
    )
    // On Windows a key is made with CRLF, which a note does not take.
    .replace("\r\n", "\n");
    let id = e
        .record_flow(flow(
            format!("/x?{pairs}"),
            format!("X-Note: {}\r\n", short.join(" ")),
            text.clone(),
            gzip(&format!("<title>{TOKEN}</title>{text}")),
        ))
        .unwrap()
        .0;
    let note =
        json!({ "title": format!("About {TOKEN}"), "body": format!("{text}\n[[flow:{id}]]") });
    e.add_note(&me(), &from(note)).unwrap();
    let finding = json!({
        "flow": id, "title": "By hand", "severity": "high",
        "description": text, "evidence": format!("found {TOKEN} here"),
        "steps": short,
    });
    let done = e
        .perform(&me(), Action::FindingAdd(Box::new(from(finding))))
        .await
        .unwrap();
    let Performed::Done(Outcome::Finding(f)) = done else {
        panic!("a finding");
    };
    let attachment = {
        let mut s = oxytalon_store::Store::open(&lab.dir.path().join("p")).unwrap();
        s.add_finding_attachment(&oxytalon_store::attachments::NewAttachment {
            finding_id: f.id,
            kind: "file",
            media_type: "text/plain",
            bytes: text.as_bytes(),
            caption: "",
            flow_id: None,
            actor: &me(),
        })
        .unwrap()
        .id
    };
    let item = json!({ "flow_id": id, "note": text, "title": format!("item {TOKEN}") });
    e.organizer_save(&me(), &from(item)).unwrap();

    let b64 = |s: &str| {
        let bytes = base64::engine::general_purpose::STANDARD.decode(s).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let exports = |include: bool| -> Vec<(&str, String)> {
        let content = |v: Value| v["content"].as_str().unwrap().to_string();
        let mut out = Vec::new();
        for search in [
            json!({ "text": "planted" }),
            json!({ "text": "[a-z]+-[a-z]+-[a-z0-9]+", "mode": "regex", "group": true }),
            json!({ "text": "", "kinds": ["header", "parameter", "cookie"] }),
        ] {
            let r = json!({ "search": search, "include_credentials": include });
            out.push(("search", content(e.search_export(&from(r)).unwrap())));
        }
        let r = json!({
            "search": { "text": "BEGIN PRIVATE KEY", "kinds": ["request"] },
            "messages": true, "include_credentials": include,
        });
        let csv = content(e.search_export(&from(r)).unwrap());
        let row: Vec<&str> = csv.lines().nth(1).unwrap().rsplit(',').collect();
        out.push(("search, request", b64(row[1])));
        out.push(("search, response", b64(row[0])));

        let r = json!({ "include_credentials": include });
        out.push(("notes", e.export_notes(&from(r)).unwrap().content));
        for format in ["csv", "jsonl"] {
            let r = json!({
                "format": format, "include_credentials": include,
                "columns": ["url", "title", "req:X-Note",
                    { "title": "T", "part": "response.body", "regex": "found (.*) here", "group": 1 }],
            });
            out.push(("logger", content(e.logger_export(from(r)).unwrap())));
        }
        for format in ["json", "markdown"] {
            let r = json!({ "format": format, "include_credentials": include });
            out.push(("organizer", e.organizer_export(&from(r)).unwrap().0));
        }
        let r = json!({ "finding_id": f.id, "include_credentials": include });
        out.push(("proof", e.finding_proof_json(&from(r)).unwrap().to_string()));
        let r = json!({ "id": attachment, "include_credentials": include });
        let a = e.finding_attachment_json(&from(r)).unwrap();
        out.push(("attachment", b64(a["data"].as_str().unwrap())));

        let mut spec = oxytalon_core::flow_search::SearchSpec {
            ids: vec![id],
            pattern: "[a-z]+ed-[a-z]+-".into(),
            regex: true,
            hide_credentials: !include,
            ..Default::default()
        };
        for context in [4, 0] {
            spec.context_bytes = context;
            let r = e.search_flows(&spec).unwrap();
            let bytes: Vec<u8> = r
                .matches
                .iter()
                .flat_map(|m| [&m.before[..], &m.matched, &m.after, b"\n"].concat())
                .collect();
            out.push(("grep", String::from_utf8_lossy(&bytes).into_owned()));
            out.push(("grep", r.flows[0].url.clone()));
        }
        let mut page = e.query_flows("", 0, None, false).unwrap();
        let d = if include {
            e.get_flow_view(id, 1 << 20, 0, true).unwrap()
        } else {
            e.hide_in_flows(&mut page.flows);
            e.get_flow_hidden(id, 1 << 20, 0, true).unwrap().0
        };
        out.push(("flows", serde_json::to_string(&page.flows).unwrap()));
        let r = d.response.unwrap();
        for part in [
            d.flow.target.as_bytes(),
            &d.request.head.data,
            &d.request.body.data,
            &r.body.data,
            &r.decoded_body.unwrap().data,
        ] {
            out.push(("flow", String::from_utf8_lossy(part).into_owned()));
        }
        out
    };

    for (what, text) in exports(false) {
        for v in &all {
            assert!(!text.contains(v), "{what} has {v}: {text}");
        }
    }
    let shown = exports(true);
    for v in &all {
        assert!(shown.iter().any(|(_, t)| t.contains(v)), "{v} was planted");
    }
    for what in [
        "search",
        "search, request",
        "notes",
        "logger",
        "organizer",
        "proof",
        "attachment",
        "grep",
        "flows",
        "flow",
    ] {
        let has = |(w, t): &(&str, String)| *w == what && t.contains("planted-");
        assert!(shown.iter().any(has), "{what} has them when asked");
    }

    // Reports hide them always, and no list or log has one either.
    use oxytalon_scan::report::Format;
    // (The log has the title of a note as a person typed it.)
    let mut log = e.audit(1000).unwrap();
    log.retain(|a| a.action != "note.create");
    let mut rest = vec![
        serde_json::to_string(&e.stored_secrets().unwrap()).unwrap(),
        serde_json::to_string(&log).unwrap(),
        serde_json::to_string(&e.status().unwrap()).unwrap(),
    ];
    for format in [Format::Markdown, Format::Html, Format::Json, Format::Sarif] {
        let r = e
            .report(
                &me(),
                format,
                &Default::default(),
                oxytalon_model::Tier::Refuted,
            )
            .unwrap();
        assert!(r.findings > 0);
        rest.push(r.content);
    }
    for text in rest {
        for v in &all {
            assert!(!text.contains(v), "{v} is in {text}");
        }
    }
}

#[test]
fn an_export_says_when_stored_secrets_could_not_be_read() {
    let lab = Lab::new();
    let p = lab.dir.path().join("p");
    let Lab { dir, keys, e, .. } = lab;
    closed(e);
    let e = with_key(&p, &keys.path().join("none.key"));
    let hidden = e.hide_in_flows(&mut []);
    assert!(hidden.notes[0].contains("cannot be read"), "{hidden:?}");
    drop((e, dir));
}
