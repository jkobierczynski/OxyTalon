//! Installing from a registry (marketplace X3) and its news afterwards (X5):
//! each test tries to get something installed that the person was not shown,
//! something running that lacks what it needs or was withdrawn, or a
//! registry contacted that nobody asked for.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::ext_install::{InstallPlan, MarketInstallReq};
use oxytalon_core::ext_registry::{AddRegistryReq, RefreshReq, SearchReq};
use oxytalon_core::ext_trust::InstallOptions;
use oxytalon_core::ext_updates::{AllowWithdrawnReq, UpdateCheckReq};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::{Manifest, samples};
use oxytalon_market::index::{Candidate, INDEX_FILE, Index, Publisher, Release, Withdraw, build};
use oxytalon_market::{SecretKey, sha256_hex, sign};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::{Store, now_ms};

fn person() -> Origin {
    Origin::User("t".into())
}

fn component() -> String {
    samples::logging_generator()
}

fn manifest(id: &str, version: &str, more: &str) -> String {
    samples::manifest(id, &["payload-generator"], &["log"]).replace("0.1.0", version) + "\n" + more
}

fn needs(deps: &[(&str, &str)]) -> String {
    let l: Vec<String> = deps.iter().map(|(i, v)| format!("{i} = {v:?}\n")).collect();
    format!("[requires.extensions]\n{}", l.concat())
}

/// A registry in a directory.
struct Lab {
    dir: tempfile::TempDir,
    key: SecretKey,
    acme: SecretKey,
    all: Vec<Candidate>,
    index: Option<Index>,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            key: SecretKey::generate().unwrap(),
            acme: SecretKey::generate().unwrap(),
            all: Vec::new(),
            index: None,
        }
    }

    /// Put a signed bundle into the registry's files, and list it.
    fn put(&mut self, id: &str, version: &str, more: &str) {
        let text = manifest(id, version, more);
        let m = Manifest::parse(&text).unwrap();
        let (path, body) = (format!("{id}/{version}"), component());
        let at = self.dir.path().join(&path);
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("oxytalon-extension.toml"), &text).unwrap();
        std::fs::write(at.join(&m.component), &body).unwrap();
        let sig = sign(&self.acme, "Acme", id, version, &text, body.as_bytes()).unwrap();
        std::fs::write(at.join("oxytalon-extension.sig"), sig.to_text()).unwrap();
        self.all.push(Candidate {
            id: id.into(),
            name: m.name,
            description: m.description,
            categories: Vec::new(),
            publisher: Publisher {
                name: "Acme".into(),
                key: self.acme.public(),
            },
            release: Release {
                version: version.into(),
                path,
                component: m.component,
                manifest_sha256: sha256_hex(text.as_bytes()),
                sha256: sha256_hex(body.as_bytes()),
                size: body.len() as u64,
                permissions: m.capabilities,
                provides: m.provides,
                requires: m.requires,
                released_ms: 0,
                withdrawn: None,
            },
        });
    }

    fn publish(&mut self, withdraw: &[Withdraw]) {
        let all = self.all.clone();
        let i = build(self.index.as_ref(), "Lab", all, withdraw, now_ms(), 30).unwrap();
        self.write(&i);
        self.index = Some(i);
    }

    fn write(&self, i: &Index) {
        std::fs::write(self.dir.path().join(INDEX_FILE), i.sign(&self.key).unwrap()).unwrap();
    }

    async fn add_to(&self, e: &Arc<Engine>, name: &str) {
        let r = AddRegistryReq {
            name: name.into(),
            location: self.dir.path().to_str().unwrap().into(),
            key: Some(self.key.public().to_string()),
        };
        assert!(e.add_extension_registry(&person(), r).await.unwrap().added);
    }

    /// Publish, and let the project read it.
    async fn update(&mut self, e: &Arc<Engine>, withdraw: &[Withdraw]) {
        self.publish(withdraw);
        e.refresh_extension_registries(&person(), RefreshReq { name: None })
            .await
            .unwrap();
    }
}

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

/// A project that knows the registry and trusts Acme.
async fn project(lab: &Lab, dir: &Path) -> Arc<Engine> {
    let e = engine(dir);
    lab.add_to(&e, "lab").await;
    e.trust_extension_publisher(&person(), "Acme", &lab.acme.public().to_string())
        .unwrap();
    e
}

fn ask(id: &str) -> MarketInstallReq {
    MarketInstallReq {
        id: id.into(),
        ..Default::default()
    }
}

fn ask_version(id: &str, version: &str) -> MarketInstallReq {
    MarketInstallReq {
        version: Some(version.into()),
        ..ask(id)
    }
}

async fn review(e: &Arc<Engine>, req: &MarketInstallReq) -> Result<InstallPlan, Error> {
    e.review_market_install(&person(), req).await
}

/// Install what `plan` showed, granted and switched on.
async fn accept(e: &Arc<Engine>, plan: &InstallPlan) -> Result<Vec<String>, Error> {
    let req = MarketInstallReq {
        confirm: plan.confirm.clone(),
        grant: true,
        enable: true,
        ..ask_version(&plan.id, &plan.version)
    };
    Ok(e.market_install(&person(), req).await?.notes)
}

async fn get(e: &Arc<Engine>, req: MarketInstallReq) {
    let plan = review(e, &req).await.unwrap();
    assert_eq!(accept(e, &plan).await.unwrap(), Vec::<String>::new());
}

fn installed(e: &Engine) -> Vec<(String, String)> {
    let all = e.extensions().unwrap();
    all.into_iter()
        .map(|x| (x.stored.id, x.stored.version))
        .collect()
}

fn loaded(e: &Engine, id: &str) -> bool {
    e.extension(id).unwrap().loaded
}

fn actions(e: &Engine) -> Vec<String> {
    let all = e.audit(100).unwrap();
    all.into_iter().map(|a| a.action).collect()
}

fn denied<T>(r: Result<T, Error>, code: ErrorCode) -> String {
    let e = r.err().expect("must be refused");
    assert_eq!(e.code, code, "{}", e.message);
    e.message
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_what_the_review_showed_is_installed() {
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;

    let plan = review(&e, &ask("loud")).await.unwrap();
    let item = &plan.items[0].review;
    assert_eq!((item.change, item.permissions.len()), ("install", 1));
    assert!(plan.refused.is_none() && installed(&e).is_empty());

    // Not by an agent, not unreviewed, not with another hash.
    let with = |confirm: &str| MarketInstallReq {
        confirm: confirm.into(),
        ..ask("loud")
    };
    let bot = Origin::Agent("bot".into());
    let r = e.review_market_install(&bot, &ask("loud")).await;
    denied(r, ErrorCode::PermissionDenied);
    let r = e.market_install(&bot, with(&plan.confirm)).await;
    denied(r, ErrorCode::PermissionDenied);
    denied(
        e.market_install(&person(), with("")).await,
        ErrorCode::InvalidArgument,
    );
    denied(
        e.market_install(&person(), with(&"0".repeat(64))).await,
        ErrorCode::Conflict,
    );

    // A new version published in between is not installed in its place.
    lab.put("loud", "1.1.0", "");
    lab.update(&e, &[]).await;
    let r = e.market_install(&person(), with(&plan.confirm)).await;
    denied(r, ErrorCode::Conflict);

    // Files swapped at the registry are not either, by a person who holds
    // the review of the real ones.
    let file = lab.dir.path().join("loud/1.0.0/oxytalon-extension.toml");
    let real = std::fs::read(&file).unwrap();
    std::fs::write(
        &file,
        manifest("loud", "1.0.0", "").replace("log", "storage"),
    )
    .unwrap();
    denied(accept(&e, &plan).await, ErrorCode::PermissionDenied);
    assert!(installed(&e).is_empty());
    std::fs::write(&file, real).unwrap();

    assert!(accept(&e, &plan).await.unwrap().is_empty());
    let x = e.extension("loud").unwrap();
    assert!(x.loaded);
    assert_eq!(x.stored.version, "1.0.0");
    assert_eq!(x.stored.source.as_deref(), Some("lab"));
    denied(
        review(&e, &ask_version("loud", "1.0.0")).await,
        ErrorCode::Conflict,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_is_not_trust_and_must_tell_the_truth() {
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    // The index says it asks for nothing.
    lab.put("sly", "1.0.0", "");
    lab.all[1].release.permissions.clear();
    lab.put("bad", "1.0.0", "");
    lab.put("old", "1.0.0", "[requires]\noxytalon = \"99.0.0\"\n");
    let bad = Withdraw {
        id: "bad".into(),
        version: "1.0.0".into(),
        reason: "leaks tokens".into(),
    };
    lab.publish(&[bad]);
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    lab.add_to(&e, "lab").await;

    let plan = review(&e, &ask("loud")).await.unwrap();
    assert!(plan.refused.is_some());
    denied(accept(&e, &plan).await, ErrorCode::PermissionDenied);
    denied(review(&e, &ask("sly")).await, ErrorCode::PermissionDenied);
    let why = denied(
        review(&e, &ask_version("bad", "1.0.0")).await,
        ErrorCode::PermissionDenied,
    );
    assert!(why.contains("leaks tokens"), "{why}");
    denied(review(&e, &ask("bad")).await, ErrorCode::NotFound);
    let why = denied(review(&e, &ask("old")).await, ErrorCode::Conflict);
    assert!(why.contains("99.0.0"), "{why}");
    denied(review(&e, &ask("none")).await, ErrorCode::NotFound);
    assert!(installed(&e).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_index_installs_nothing() {
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    review(&e, &ask("loud")).await.unwrap();
    // Time passes: what the project holds was good for one day, two days ago.
    let two_days_ago = now_ms() - 2 * 86_400_000;
    let old = build(None, "Lab", lab.all.clone(), &[], two_days_ago, 1).unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let mut kept = store.extension_registry("lab").unwrap();
    kept.index = old.sign(&lab.key).unwrap();
    store
        .save_extension_registry(&person(), &kept, "test.age", &serde_json::json!({}))
        .unwrap();
    let why = denied(review(&e, &ask("loud")).await, ErrorCode::Conflict);
    assert!(why.contains("expired"), "{why}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_it_needs_comes_with_it_from_the_same_registry() {
    let mut lab = Lab::new();
    lab.put("base", "1.2.0", "");
    lab.put("base", "2.0.0", "");
    lab.put("mid", "1.0.0", &needs(&[("base", "1.1.0")]));
    lab.put(
        "top",
        "1.0.0",
        &needs(&[("mid", "1.0.0"), ("base", "1.0.0")]),
    );
    lab.put("ring-a", "1.0.0", &needs(&[("ring-b", "1.0.0")]));
    lab.put("ring-b", "1.0.0", &needs(&[("ring-a", "1.0.0")]));
    lab.put("lost", "1.0.0", &needs(&[("elsewhere", "1.0.0")]));
    lab.put(
        "split",
        "1.0.0",
        &needs(&[("base", "2.0.0"), ("mid", "1.0.0")]),
    );
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    // Another registry lists what one of them needs.
    let mut other = Lab::new();
    other.put("elsewhere", "1.0.0", "");
    other.put("top", "1.0.0", "");
    other.publish(&[]);
    other.add_to(&e, "other").await;

    let why = denied(review(&e, &ask("lost")).await, ErrorCode::NotFound);
    assert!(why.contains("other registries"), "{why}");
    denied(review(&e, &ask("ring-a")).await, ErrorCode::Conflict);
    denied(review(&e, &ask("split")).await, ErrorCode::Conflict);
    // Two list it: the person says which.
    denied(review(&e, &ask("top")).await, ErrorCode::InvalidArgument);

    let req = MarketInstallReq {
        registry: Some("lab".into()),
        ..ask("top")
    };
    let plan = review(&e, &req).await.unwrap();
    let order: Vec<_> = plan
        .items
        .iter()
        .map(|i| (&*i.review.id, &*i.review.version, i.needed_by.len()))
        .collect();
    let want = [
        ("base", "1.2.0", 2),
        ("mid", "1.0.0", 1),
        ("top", "1.0.0", 0),
    ];
    assert_eq!(order, want);
    let req = MarketInstallReq {
        confirm: plan.confirm.clone(),
        grant: true,
        enable: true,
        ..req
    };
    let done = e.market_install(&person(), req).await.unwrap();
    assert!(done.notes.is_empty(), "{:?}", done.notes);
    assert!(done.installed.iter().all(|x| x.loaded));

    // Without what it needs it stops, however far down; and starts again.
    e.set_extension_enabled(&person(), "base", false).unwrap();
    assert!(!loaded(&e, "mid") && !loaded(&e, "top"));
    let top = e.extension("top").unwrap();
    assert!(top.stored.enabled && top.blocked.is_some());
    e.set_extension_enabled(&person(), "mid", false).unwrap();
    let r = e.set_extension_enabled(&person(), "mid", true);
    denied(r, ErrorCode::Conflict);
    e.set_extension_enabled(&person(), "base", true).unwrap();
    assert!(!loaded(&e, "top"));
    e.set_extension_enabled(&person(), "mid", true).unwrap();
    assert!(loaded(&e, "top"));

    // A version that would stop others says so first.
    let plan = review(&e, &ask_version("base", "2.0.0")).await.unwrap();
    let stops: Vec<&str> = plan.stops.iter().map(|s| &*s.id).collect();
    assert_eq!(stops, ["mid", "top"]);
    accept(&e, &plan).await.unwrap();
    assert!(loaded(&e, "base") && !loaded(&e, "mid") && !loaded(&e, "top"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_refused_dependency_installs_nothing() {
    let mut lab = Lab::new();
    lab.put("base", "1.0.0", "");
    lab.put("base", "1.1.0", "");
    lab.put("side", "1.0.0", "");
    lab.put(
        "top",
        "1.0.0",
        &needs(&[("side", "1.0.0"), ("base", "1.1.0")]),
    );
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    get(&e, ask_version("base", "1.0.0")).await;
    e.pin_extension(&person(), "base", true).unwrap();
    let plan = review(&e, &ask("top")).await.unwrap();
    assert!(plan.refused.as_ref().unwrap().contains("pinned"));
    denied(accept(&e, &plan).await, ErrorCode::Conflict);
    assert_eq!(installed(&e), [("base".into(), "1.0.0".into())]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_module_it_needs_is_part_of_the_gate() {
    let mut lab = Lab::new();
    lab.put("oob", "1.0.0", "[requires]\nmodules = [\"sequencer\"]\n");
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    e.set_module_enabled(&person(), "sequencer", false).unwrap();
    let plan = review(&e, &ask("oob")).await.unwrap();
    assert_eq!(plan.modules_off, ["sequencer"]);
    // Installed, and off until the module is on.
    let notes = accept(&e, &plan).await.unwrap();
    assert!(
        notes.len() == 1 && notes[0].contains("sequencer"),
        "{notes:?}"
    );
    assert!(!e.extension("oob").unwrap().stored.enabled);
    e.set_module_enabled(&person(), "sequencer", true).unwrap();
    e.set_extension_enabled(&person(), "oob", true).unwrap();
    e.set_module_enabled(&person(), "sequencer", false).unwrap();
    assert!(!loaded(&e, "oob"));
    e.set_module_enabled(&person(), "sequencer", true).unwrap();
    assert!(loaded(&e, "oob"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pin_holds_and_a_rollback_brings_no_grants_back() {
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.put("loud", "1.1.0", "");
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    let bot = Origin::Agent("bot".into());
    get(&e, ask_version("loud", "1.0.0")).await;
    denied(
        e.roll_back_extension(&person(), "loud", "0.9.0", false),
        ErrorCode::NotFound,
    );

    denied(
        e.pin_extension(&bot, "loud", true),
        ErrorCode::PermissionDenied,
    );
    assert!(
        e.pin_extension(&person(), "loud", true)
            .unwrap()
            .stored
            .pinned
    );
    let plan = review(&e, &ask("loud")).await.unwrap();
    denied(accept(&e, &plan).await, ErrorCode::Conflict);
    // Nor from files.
    let sig = sign(
        &lab.acme,
        "Acme",
        "loud",
        "1.1.0",
        &manifest("loud", "1.1.0", ""),
        component().as_bytes(),
    );
    let opts = InstallOptions {
        signature: Some(sig.unwrap().to_text()),
        allow_downgrade: true,
        accept_publisher_change: true,
        ..Default::default()
    };
    let r = e.install_bundle(
        &person(),
        &manifest("loud", "1.1.0", ""),
        component().into_bytes(),
        &opts,
    );
    denied(r, ErrorCode::Conflict);
    let s = e.search_marketplace(&SearchReq::default()).unwrap();
    assert!(s.extensions[0].installed.as_ref().unwrap().pinned);
    e.pin_extension(&person(), "loud", false).unwrap();

    get(&e, ask("loud")).await;
    let x = e.extension("loud").unwrap();
    assert_eq!(x.stored.previous.as_deref(), Some("1.0.0"));
    denied(
        e.roll_back_extension(&bot, "loud", "1.0.0", false),
        ErrorCode::PermissionDenied,
    );
    denied(
        e.roll_back_extension(&person(), "loud", "0.9.0", false),
        ErrorCode::Conflict,
    );
    // 1.0.0 had `log`; it was taken away since.
    e.grant_extension(&person(), "loud", Vec::new()).unwrap();
    let x = e
        .roll_back_extension(&person(), "loud", "1.0.0", false)
        .unwrap();
    assert_eq!(x.stored.version, "1.0.0");
    assert!(x.stored.granted.is_empty() && !x.loaded);
    let done = actions(&e);
    for a in ["extension.pin", "extension.unpin", "extension.rollback"] {
        assert!(done.contains(&a.to_string()), "{a}: {done:?}");
    }

    // Going back is an install like any other: not from a publisher the
    // project no longer trusts.
    e.remove_extension_publisher(&person(), "Acme").unwrap();
    denied(
        e.roll_back_extension(&person(), "loud", "1.1.0", false),
        ErrorCode::PermissionDenied,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_version_changed_in_the_database_does_not_come_back() {
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.put("loud", "1.1.0", "");
    lab.publish(&[]);
    let dir = tempfile::tempdir().unwrap();
    let e = project(&lab, dir.path()).await;
    get(&e, ask_version("loud", "1.0.0")).await;
    get(&e, ask("loud")).await;
    let db = rusqlite::Connection::open(dir.path().join("project.db")).unwrap();
    let n = db
        .execute(
            "UPDATE extension_previous SET component = CAST(component || ' ' AS BLOB)",
            [],
        )
        .unwrap();
    assert_eq!(n, 1);
    denied(
        e.roll_back_extension(&person(), "loud", "1.0.0", false),
        ErrorCode::PermissionDenied,
    );
    assert_eq!(installed(&e), [("loud".into(), "1.1.0".into())]);
}

fn withdraw(id: &str, version: &str) -> Withdraw {
    Withdraw {
        id: id.into(),
        version: version.into(),
        reason: "leaks tokens".into(),
    }
}

fn allow(version: &str, allow: bool) -> AllowWithdrawnReq {
    AllowWithdrawnReq {
        id: "loud".into(),
        version: version.into(),
        allow,
    }
}

const HOUR: i64 = 3_600_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_version_stops_and_stays_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.publish(&[]);
    let e = project(&lab, dir.path()).await;
    get(&e, ask("loud")).await;
    assert!(loaded(&e, "loud"));

    lab.update(&e, &[withdraw("loud", "1.0.0")]).await;
    let x = e.extension("loud").unwrap();
    assert!(!x.loaded && x.stored.enabled, "it keeps its switch");
    let why = x.blocked.unwrap();
    assert!(why.contains("lab") && why.contains("leaks tokens"), "{why}");
    let log = e.extension_log("loud", 10).unwrap();
    assert!(log.iter().any(|l| l.message.contains("leaks tokens")));
    assert!(actions(&e).contains(&"extension.withdrawn".to_string()));
    // Neither the switch nor the same bundle from a file starts it.
    let r = e.set_extension_enabled(&person(), "loud", true);
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    let at = lab.dir.path().join("loud/1.0.0");
    let read = |f: &str| std::fs::read_to_string(at.join(f)).unwrap();
    let opts = InstallOptions {
        grant: true,
        signature: Some(read("oxytalon-extension.sig")),
        ..Default::default()
    };
    let text = read("oxytalon-extension.toml");
    let r = e.install_bundle(&person(), &text, component().into(), &opts);
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    // Nor a restart.
    drop(e);
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    assert!(!loaded(&e, "loud"));

    // Only a person lets it run, for the version they saw.
    let bot = Origin::Agent("bot".into());
    let r = e.allow_withdrawn_extension(&bot, &allow("1.0.0", true));
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    let r = e.allow_withdrawn_extension(&person(), &allow("0.9.0", true));
    assert_eq!(r.unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(e.extension_updates().unwrap().attention, 1);
    let v = e
        .allow_withdrawn_extension(&person(), &allow("1.0.0", true))
        .unwrap();
    assert!(v.withdrawn[0].allowed && v.attention == 0 && loaded(&e, "loud"));
    e.allow_withdrawn_extension(&person(), &allow("1.0.0", false))
        .unwrap();
    assert!(!loaded(&e, "loud"));

    // A fixed version runs, and the old one cannot come back.
    lab.put("loud", "1.1.0", "");
    lab.update(&e, &[]).await;
    let v = e.extension_updates().unwrap();
    assert_eq!((v.attention, v.updates[0].version.as_str()), (1, "1.1.0"));
    get(&e, ask("loud")).await;
    assert!(loaded(&e, "loud"));
    let r = e.roll_back_extension(&person(), "loud", "1.0.0", false);
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    assert_eq!(e.extension_updates().unwrap().attention, 0);
}

/// Permission to run a withdrawn bundle is for its bytes, not its number,
/// and a registry can only withdraw what its publisher's key signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_is_for_one_publisher_and_a_permission_for_one_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.publish(&[]);
    let e = project(&lab, dir.path()).await;
    get(&e, ask("loud")).await;
    let mut other = Lab::new();
    other.put("loud", "1.0.0", "");
    other.publish(&[]);
    other.publish(&[withdraw("loud", "1.0.0")]);
    other.add_to(&e, "other").await;
    assert!(loaded(&e, "loud"), "another publisher's loud");

    lab.update(&e, &[withdraw("loud", "1.0.0")]).await;
    e.allow_withdrawn_extension(&person(), &allow("1.0.0", true))
        .unwrap();
    assert!(loaded(&e, "loud"));
    let db = rusqlite::Connection::open(dir.path().join("project.db")).unwrap();
    db.execute("UPDATE extensions SET sha256 = 'other'", [])
        .unwrap();
    assert!(e.extension("loud").unwrap().blocked.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daily_check_is_a_persons_choice_and_installs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new();
    lab.put("loud", "1.0.0", "");
    lab.publish(&[]);
    let e = project(&lab, dir.path()).await;
    get(&e, ask("loud")).await;
    lab.put("loud", "1.1.0", "");
    lab.publish(&[]);

    let later = || now_ms() + 25 * HOUR;
    let none = Vec::<String>::new();
    assert_eq!(e.check_extension_updates(later()).await.unwrap(), none);
    assert!(e.extension_updates().unwrap().updates.is_empty());
    let on = UpdateCheckReq { daily: true };
    let r = e.set_extension_update_check(&Origin::Agent("bot".into()), &on);
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    assert!(e.set_extension_update_check(&person(), &on).unwrap().daily);
    // Read today already.
    assert_eq!(e.check_extension_updates(now_ms()).await.unwrap(), none);
    assert_eq!(e.check_extension_updates(later()).await.unwrap(), ["lab"]);
    let v = e.extension_updates().unwrap();
    let u = &v.updates[0];
    assert_eq!((v.attention, u.installed.as_str()), (1, "1.0.0"));
    assert_eq!((u.version.as_str(), u.new_permissions.len()), ("1.1.0", 0));
    assert_eq!(installed(&e), [("loud".into(), "1.0.0".into())]);
    e.pin_extension(&person(), "loud", true).unwrap();
    let v = e.extension_updates().unwrap();
    assert_eq!((v.attention, v.updates[0].pinned), (0, true));

    // A registry that fails is said so, and not asked again at once.
    std::fs::remove_file(lab.dir.path().join(INDEX_FILE)).unwrap();
    assert_eq!(e.check_extension_updates(later()).await.unwrap(), ["lab"]);
    assert_eq!(e.extension_updates().unwrap().failed[0].registry, "lab");
    let db = rusqlite::Connection::open(dir.path().join("project.db")).unwrap();
    db.execute("UPDATE extension_registries SET fetched_ms = 1", [])
        .unwrap();
    assert_eq!(e.check_extension_updates(now_ms()).await.unwrap(), none);
    e.set_extension_update_check(&person(), &UpdateCheckReq { daily: false })
        .unwrap();
    assert_eq!(e.check_extension_updates(later()).await.unwrap(), none);
}
