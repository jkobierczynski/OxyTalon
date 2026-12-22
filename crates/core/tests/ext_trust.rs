//! Signed extensions and trusted publishers (marketplace X1): each test
//! tries to get code running that the project did not agree to. A changed
//! bundle, an unknown publisher, an agent, another publisher's "update", an
//! old release and an edited project database must all fail, and trust must
//! never stand in for a grant.

use std::sync::Arc;

use oxytalon_core::ext_trust::InstallOptions;
use oxytalon_core::extensions::ExtensionView;
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_market::{SecretKey, sign};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn person() -> Origin {
    Origin::User("t".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn open(dir: &std::path::Path) -> Arc<Engine> {
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    open(dir)
}

fn allow_unsigned(e: &Engine, on: bool) {
    let next = Loadable {
        denied: Default::default(),
        allow_unsigned: on,
    };
    e.set_module_loadable(&person(), next).unwrap();
}

/// The manifest of `loud` (a generator that logs) at `version`.
fn manifest(version: &str, capabilities: &[&str]) -> String {
    samples::manifest("loud", &["payload-generator"], capabilities)
        .replace("version = \"0.1.0\"", &format!("version = {version:?}"))
}

fn wat() -> Vec<u8> {
    samples::logging_generator().into_bytes()
}

fn signed(key: &SecretKey, version: &str) -> (String, InstallOptions) {
    let m = manifest(version, &["log"]);
    let s = sign(key, "Acme Labs", "loud", version, &m, &wat()).unwrap();
    let opts = InstallOptions {
        signature: Some(s.to_text()),
        ..Default::default()
    };
    (m, opts)
}

fn install(e: &Engine, key: &SecretKey, version: &str) -> Result<ExtensionView, Error> {
    let (m, o) = signed(key, version);
    e.install_bundle(&person(), &m, wat(), &o)
}

fn trust(e: &Engine, name: &str, key: &SecretKey) {
    e.trust_extension_publisher(&person(), name, &key.public().to_string())
        .unwrap();
}

/// `loud` installed from `key`, granted and running.
fn running(e: &Engine, key: &SecretKey, version: &str) {
    install(e, key, version).unwrap();
    e.grant_extension(&person(), "loud", vec!["log".into()])
        .unwrap();
    assert!(
        e.set_extension_enabled(&person(), "loud", true)
            .unwrap()
            .loaded
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_signature_replaces_allow_unsigned_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let acme = SecretKey::generate().unwrap();

    // A good signature from someone this project does not know is not enough.
    let err = install(&e, &acme, "1.0.0").unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(
        err.message.contains(&acme.public().to_string()),
        "{}",
        err.message
    );

    trust(&e, "Acme", &acme);
    let x = install(&e, &acme, "1.0.0").unwrap();
    let s = x.signature.as_ref().unwrap();
    // The project's own name for the key, not the one the bundle claims.
    assert_eq!((s.publisher.as_str(), s.trusted), ("Acme", true));
    assert_eq!(x.blocked, None);
    // Trust grants nothing: it neither runs nor may be switched on yet.
    assert_eq!(x.missing_grants, vec!["log".to_string()]);
    assert!(!x.loaded && !x.stored.enabled);
    let err = e
        .set_extension_enabled(&person(), "loud", true)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    e.grant_extension(&person(), "loud", vec!["log".into()])
        .unwrap();
    assert!(
        e.set_extension_enabled(&person(), "loud", true)
            .unwrap()
            .loaded
    );
    // An unsigned bundle is still refused beside it.
    let m = samples::manifest("gen", &["payload-generator"], &[]);
    let gen_wat = samples::generator("(i32.const 32)").into_bytes();
    assert_eq!(
        e.install_extension(&person(), &m, gen_wat, true)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_bundle_never_installs() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let acme = SecretKey::generate().unwrap();
    trust(&e, "Acme", &acme);
    // Not even where unsigned bundles are welcome.
    allow_unsigned(&e, true);
    let (m, o) = signed(&acme, "1.0.0");

    let mut other_wat = wat();
    other_wat.push(b'\n');
    let mut other_sig = o.clone();
    other_sig.signature = signed(&acme, "1.0.1").1.signature;
    let mut garbage = o.clone();
    garbage.signature = Some("{}".into());
    let wider = manifest("1.0.0", &["log", "storage"]);
    for (what, m, c, o) in [
        ("component", &m, other_wat, &o),
        ("capabilities", &wider, wat(), &o),
        ("another version's signature", &m, wat(), &other_sig),
        ("not a signature", &m, wat(), &garbage),
    ] {
        assert!(
            e.install_bundle(&person(), m, c.clone(), o).is_err(),
            "{what}"
        );
        assert!(
            e.review_bundle(&person(), m, &c, o.signature.as_deref())
                .is_err(),
            "{what}"
        );
    }
    assert!(e.extensions().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_cannot_change_trust_or_install() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let acme = SecretKey::generate().unwrap();
    let key = acme.public().to_string();
    let denied = |r: Result<(), Error>| {
        assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    };
    denied(
        e.trust_extension_publisher(&bot(), "Acme", &key)
            .map(|_| ()),
    );
    assert!(e.extension_publishers().unwrap().is_empty());
    trust(&e, "Acme", &acme);
    denied(e.remove_extension_publisher(&bot(), "Acme").map(|_| ()));
    let (m, o) = signed(&acme, "1.0.0");
    denied(e.install_bundle(&bot(), &m, wat(), &o).map(|_| ()));
    denied(
        e.review_bundle(&bot(), &m, &wat(), o.signature.as_deref())
            .map(|_| ()),
    );
    assert_eq!(e.extension_publishers().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_must_come_from_the_same_publisher() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (acme, evil) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    trust(&e, "Acme", &acme);
    trust(&e, "Evil", &evil);
    allow_unsigned(&e, true);
    running(&e, &acme, "1.0.0");

    // The publisher's own update keeps its grant and keeps running.
    let x = install(&e, &acme, "1.1.0").unwrap();
    assert!(x.loaded && x.missing_grants.is_empty());

    // Another trusted publisher, and an unsigned bundle, are not updates.
    let err = install(&e, &evil, "2.0.0").unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(
        err.message.contains("Acme") && err.message.contains("Evil"),
        "{}",
        err.message
    );
    let unsigned = manifest("2.0.0", &["log"]);
    assert_eq!(
        e.install_extension(&person(), &unsigned, wat(), false)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let x = e.extension("loud").unwrap();
    assert!(x.loaded && x.stored.version == "1.1.0");

    // Accepted, it starts from nothing: no grant, switched off.
    let (m, mut o) = signed(&evil, "2.0.0");
    let r = e
        .review_bundle(&person(), &m, &wat(), o.signature.as_deref())
        .unwrap();
    assert!(r.publisher_changed && r.confirm == Some("publisher_change"));
    assert!(!r.permissions[0].granted);
    o.accept_publisher_change = true;
    let x = e.install_bundle(&person(), &m, wat(), &o).unwrap();
    assert!(!x.loaded && !x.stored.enabled);
    assert_eq!(x.missing_grants, vec!["log".to_string()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_release_is_not_an_update() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let acme = SecretKey::generate().unwrap();
    trust(&e, "Acme", &acme);
    install(&e, &acme, "1.10.0").unwrap();
    let err = install(&e, &acme, "1.9.0").unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(e.extension("loud").unwrap().stored.version, "1.10.0");
    let (m, mut o) = signed(&acme, "1.9.0");
    o.allow_downgrade = true;
    let x = e.install_bundle(&person(), &m, wat(), &o).unwrap();
    assert_eq!(x.stored.version, "1.9.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusting_a_publisher_stops_only_its_extensions() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (acme, beta) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    trust(&e, "Acme", &acme);
    trust(&e, "Beta", &beta);
    running(&e, &acme, "1.0.0");
    let m = samples::manifest("gen", &["payload-generator"], &[]);
    let gen_wat = samples::generator("(i32.const 32)").into_bytes();
    let s = sign(&beta, "Beta", "gen", "0.1.0", &m, &gen_wat).unwrap();
    let o = InstallOptions {
        signature: Some(s.to_text()),
        ..Default::default()
    };
    e.install_bundle(&person(), &m, gen_wat, &o).unwrap();
    e.set_extension_enabled(&person(), "gen", true).unwrap();
    let p = e.extension_publishers().unwrap();
    assert_eq!(p[0].extensions, vec!["loud".to_string()]);

    e.remove_extension_publisher(&person(), "acme").unwrap();
    let x = e.extension("loud").unwrap();
    assert!(!x.loaded && x.stored.enabled && x.fault.is_none());
    assert!(x.blocked.as_ref().unwrap().contains("does not trust"));
    let s = x.signature.unwrap();
    // Now it is only what the bundle calls itself.
    assert_eq!((s.publisher.as_str(), s.trusted), ("Acme Labs", false));
    assert!(e.extension_generate("loud", "{}").is_err());
    assert!(e.extension("gen").unwrap().loaded);
    let module = |id: &str| e.modules().into_iter().find(|m| m.id == id).unwrap();
    assert!(!module("ext:loud").loadable && module("ext:gen").loadable);
    // A new grant does not bring it back by the side door.
    e.grant_extension(&person(), "loud", vec!["log".into()])
        .unwrap();
    assert!(!e.extension("loud").unwrap().loaded);

    // Trusted again, it goes on as it was; both survive a restart.
    trust(&e, "Acme", &acme);
    assert!(e.extension("loud").unwrap().loaded);
    drop(e);
    let e = open(dir.path());
    assert!(e.extension("loud").unwrap().loaded && e.extension("gen").unwrap().loaded);

    let audit: Vec<String> = e.audit(50).unwrap().into_iter().map(|a| a.action).collect();
    for a in ["extension.publisher.trust", "extension.publisher.remove"] {
        assert!(audit.iter().any(|x| x == a), "{a} in {audit:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edited_database_does_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let acme = SecretKey::generate().unwrap();
    let e = engine(dir.path());
    trust(&e, "Acme", &acme);
    running(&e, &acme, "1.0.0");
    drop(e);
    let db = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "db" || x == "sqlite"))
        .unwrap();
    let other = wat_with_comment();
    let edit = |sql: &str, p: &[&dyn rusqlite::ToSql]| {
        let n = rusqlite::Connection::open(&db)
            .unwrap()
            .execute(sql, p)
            .unwrap();
        assert_eq!(n, 1, "{sql}");
    };
    // Another component with its hash changed to match.
    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(&other))
    };
    edit(
        "UPDATE extensions SET component = ?1, sha256 = ?2",
        &[&other, &sha],
    );
    let e = open(dir.path());
    let x = e.extension("loud").unwrap();
    assert!(!x.loaded);
    assert!(x.fault.unwrap().contains("signature"));
    drop(e);
    // The component back, the parsed manifest changed.
    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(wat()))
    };
    edit(
        "UPDATE extensions SET component = ?1, sha256 = ?2,
         manifest = json_set(manifest, '$.name', 'Another')",
        &[&wat(), &sha],
    );
    let e = open(dir.path());
    assert!(!e.extension("loud").unwrap().loaded);
    drop(e);
    // The signature dropped: then it is an unsigned bundle.
    edit("UPDATE extensions SET signer = NULL, signature = NULL", &[]);
    let e = open(dir.path());
    let x = e.extension("loud").unwrap();
    assert!(!x.loaded && x.blocked.unwrap().contains("unsigned"));
}

fn wat_with_comment() -> Vec<u8> {
    let mut w = wat();
    w.extend_from_slice(b"\n;; changed\n");
    w
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_review_shows_the_permissions_and_stores_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let acme = SecretKey::generate().unwrap();
    let (m, o) = signed(&acme, "1.0.0");
    let review = || {
        e.review_bundle(&person(), &m, &wat(), o.signature.as_deref())
            .unwrap()
    };
    let r = review();
    assert!(r.refused.is_some() && r.confirm.is_none());
    let s = r.signature.unwrap();
    assert_eq!((s.publisher.as_str(), s.trusted), ("Acme Labs", false));
    assert_eq!(s.fingerprint, acme.public().fingerprint());

    trust(&e, "Acme", &acme);
    let r = review();
    assert_eq!((r.refused, r.change), (None, "install"));
    assert_eq!(r.permissions.len(), 1);
    assert_eq!(r.permissions[0].capability, "log");
    assert!(!r.permissions[0].granted);
    assert_eq!(r.provides[0].name, "payload-generator");
    assert!(e.extensions().unwrap().is_empty());

    running(&e, &acme, "0.9.0");
    let r = review();
    assert_eq!(r.change, "update");
    assert!(r.permissions[0].granted);
    assert_eq!(r.installed.unwrap().version, "0.9.0");

    // A command that sends shows its budget.
    let m = samples::sender_manifest("sender", "send");
    allow_unsigned(&e, true);
    let c = samples::sender_command().into_bytes();
    let r = e.review_bundle(&person(), &m, &c, None).unwrap();
    assert!(r.signature.is_none());
    assert_eq!(r.commands[0].risk, "send");
    assert!(r.commands[0].max_sends > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publisher_names_and_keys_stay_unambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (a, b) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    trust(&e, "Acme", &a);
    // A second key cannot take a name in use, in any case.
    let err = e
        .trust_extension_publisher(&person(), "ACME", &b.public().to_string())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    for (name, key) in [("", a.public().to_string()), ("X", "ed25519:AAAA".into())] {
        assert!(e.trust_extension_publisher(&person(), name, &key).is_err());
    }
    // The same key again is a rename.
    trust(&e, "Acme Labs", &a);
    let l = e.extension_publishers().unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].name, "Acme Labs");
    let err = e
        .remove_extension_publisher(&person(), "nobody")
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    let key = a.public().to_string();
    assert!(
        e.remove_extension_publisher(&person(), &key)
            .unwrap()
            .is_empty()
    );
}
