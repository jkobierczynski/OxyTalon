//! Projects that released versions of OxyTalon made, opened with the code of
//! today. They are in `compat/projects/`, one per release;
//! `scripts/compat/project.py` made each with that release's own command
//! line, and says what is in it. Every release adds one and none is made
//! again: a failure here means that people would lose something by updating.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oxytalon_core::encrypt::{EncryptReq, database_as_it_is, encrypt_project};
use oxytalon_core::keys::KeyPlace;
use oxytalon_core::lock::Owner;
use oxytalon_core::secrets::{Exposure, SecretKind, SecretMatch, StoredSecret};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::Origin;
use oxytalon_model::scope::SystemScope;
use sha2::{Digest, Sha256};

/// Secrets that `project.py` stored.
const TOKEN: &str = "compat-token-1234567890";
const PROXY_PASSWORD: &str = "compat-proxy-password";

/// Tables of which a later version may hold fewer rows than were there, with
/// the reason.
const MAY_SHRINK: &[(&str, &str)] = &[("profile_secrets", "moved into `secrets`, encrypted")];

#[derive(serde::Deserialize)]
struct Made {
    version: String,
    steps: Vec<String>,
    key: Option<String>,
    files: BTreeMap<String, String>,
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn projects() -> Vec<Made> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/projects");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| {
            let mut text = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap())
                .read_to_string(&mut text)
                .unwrap();
            serde_json::from_str(&text).unwrap()
        })
        .collect()
}

fn unpack(made: &Made, dir: &Path) -> (PathBuf, PathBuf) {
    let bytes = |s: &String| STANDARD.decode(s).unwrap();
    let (project, key) = (dir.join("p"), dir.join("secret.key"));
    for (name, content) in &made.files {
        let path = project.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes(content)).unwrap();
    }
    if let Some(k) = &made.key {
        std::fs::write(&key, bytes(k)).unwrap();
    }
    (project, key)
}

/// What the database has: the tables with their rows, and how it is built.
fn database(project: &Path, key: &Path) -> (BTreeMap<String, i64>, BTreeMap<String, String>) {
    let db = database_as_it_is(project, KeyPlace::File(key.to_path_buf())).unwrap();
    let mut built = BTreeMap::new();
    let mut names = db
        .prepare("SELECT type || ' ' || name, name, sql FROM sqlite_master WHERE sql IS NOT NULL")
        .unwrap();
    let rows = names
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    let mut counts = BTreeMap::new();
    for row in rows {
        let (key, name, sql): (String, String, String) = row.unwrap();
        // The text index keeps its own books in tables of its own.
        if key.starts_with("table ") && !name.contains("_fts") {
            let n = db
                .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |r| {
                    r.get(0)
                })
                .unwrap();
            counts.insert(name, n);
        }
        built.insert(key, sql.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    (counts, built)
}

/// Opens the project, trying again while a worker of the last one still
/// holds it. One from before secrets were encrypted brought no key file and
/// takes the key of the tests.
fn open(project: &Path, key: &Path) -> Arc<Engine> {
    for _ in 0..100 {
        let scope = SystemScopeSource::Fixed(SystemScope::Absent);
        let place = match key.exists() {
            true => KeyPlace::File(key.to_path_buf()),
            false => KeyPlace::Account,
        };
        match Engine::open_with(project, scope, Default::default(), "test", place) {
            Ok(e) => return e,
            Err(e) if e.message.contains("is using this project") => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("{e}"),
        }
    }
    panic!("the project stays in use");
}

/// What each step of `project.py` left, as the engine gives it back: the
/// step, the read and the text that must be in it.
type Check = (&'static str, fn(&Engine) -> String, &'static str);

fn json<T: serde::Serialize>(v: T) -> String {
    serde_json::to_string(&v).unwrap()
}

const READS: &[Check] = &[
    (
        "rule",
        |e| json(e.match_replace_rules().unwrap()),
        "X-Compat: 1",
    ),
    (
        "highlight",
        |e| json(e.highlight_rules().unwrap().rules),
        "\"compat\"",
    ),
    (
        "workflow",
        |e| format!("{:?}", e.workflows().unwrap()),
        "\"compat\"",
    ),
    (
        "passive_workflow",
        |e| format!("{:?}", e.workflow_hooks().unwrap()),
        "compat",
    ),
    (
        "marks",
        |e| {
            format!(
                "{:?}",
                e.query_flows("comment:*", 0, None, false).unwrap().flows
            )
        },
        "compat comment",
    ),
    (
        "replay",
        |e| format!("{:?}", e.list_replay_sessions().unwrap()),
        "\"compat\"",
    ),
    (
        "finding",
        |e| format!("{:?}", e.findings(&Default::default()).unwrap()),
        "Compat finding",
    ),
    (
        "suppress",
        |e| format!("{:?}", e.suppress_rules().unwrap()),
        "compat/*",
    ),
    (
        "session",
        |e| format!("{:?}", e.list_sessions().unwrap()),
        "compat-variable",
    ),
    (
        "note",
        |e| format!("{:?}", e.notes(&Default::default()).unwrap().notes),
        "Compat note",
    ),
    (
        "import",
        |e| format!("{:?}", e.imports().unwrap()),
        "openapi",
    ),
    (
        "intercept_rule",
        |e| format!("{:?}", e.intercept_rules().unwrap()),
        "compat",
    ),
    (
        "listener",
        |e| format!("{:?}", e.proxy_listeners().unwrap()),
        "\"compat\"",
    ),
    (
        "logging",
        |e| format!("{:?}", e.proxy_logging().unwrap()),
        "Heads",
    ),
    (
        "response_mods",
        |e| format!("{:?}", e.response_mods().unwrap()),
        "unhide-hidden",
    ),
    (
        "host",
        |e| format!("{:?}", e.network_settings().unwrap()),
        "compat.test",
    ),
    (
        "upstream",
        |e| format!("{:?}", e.network_settings().unwrap()),
        "127.0.0.1:9",
    ),
    (
        "pane",
        |e| format!("{:?}", e.message_panes().unwrap()),
        "\"Compat\"",
    ),
    (
        "search",
        |e| json(e.saved_searches_json().unwrap()),
        "\"compat\"",
    ),
    (
        "log_view",
        |e| json(e.logger_views().unwrap()),
        "\"compat\"",
    ),
    (
        "organizer",
        |e| format!("{:?}", e.organizer_items(&Default::default()).unwrap()),
        "127.0.0.1",
    ),
    (
        "pool",
        |e| format!("{:?}", e.resource_pools().unwrap()),
        "\"compat\"",
    ),
    (
        "extension",
        |e| format!("{:?}", e.extensions().unwrap()),
        "Compatibility sample",
    ),
];

/// Everything that was put in is still there, and works.
fn check(made: &Made, e: &Engine) {
    let v = &made.version;
    let did = |step: &str| made.steps.iter().any(|s| s == step);
    for (step, read, want) in READS.iter().filter(|(s, ..)| did(s)) {
        let got = read(e);
        assert!(got.contains(want), "{v}, {step}: no {want} in {got}");
    }
    for step in &made.steps {
        let known = READS.iter().any(|(s, ..)| s == step)
            || ["check_off", "credential", "library"].contains(&step.as_str());
        assert!(known, "{v}: nothing looks at the step {step}");
    }
    assert_eq!(
        e.status().unwrap().engagement.unwrap().name,
        "compat",
        "{v}"
    );
    assert!(e.verify_audit().unwrap() > 3, "{v}");

    let flows = e
        .query_flows("component=proxy", 0, None, true)
        .unwrap()
        .flows;
    assert_eq!(flows.len(), 4, "{v}");
    let found = e
        .query_flows("resp.body~\"abc123\"", 0, None, false)
        .unwrap();
    assert!(found.flows.len() >= 2, "{v}: search in bodies");
    let heads = e
        .query_flows("resp.head~\"compat-cookie\"", 0, None, false)
        .unwrap();
    assert!(heads.flows.len() >= 4, "{v}: search in heads");

    // The certificate authority that browsers of this project trust.
    let ca = e.ca_info().unwrap();
    if let Some(pem) = made.files.get("ca/ca.pem") {
        let pem = String::from_utf8(STANDARD.decode(pem).unwrap()).unwrap();
        let der: String = pem.lines().filter(|l| !l.starts_with("--")).collect();
        let sha256 = Sha256::digest(STANDARD.decode(der).unwrap());
        assert_eq!(
            ca.sha256[..],
            sha256[..],
            "{v}: another certificate authority"
        );
    }
    if did("check_off") {
        let checks = e.checks();
        let off = checks.iter().find(|c| c.info.id == "internal-ip").unwrap();
        assert!(!off.enabled, "{v}");
    }
    if did("credential") {
        assert!(
            matches!(e.stored_secret_of(TOKEN), SecretMatch::Yes(_)),
            "{v}: the token"
        );
    }
    if did("upstream") {
        let m = e.stored_secret_of(PROXY_PASSWORD);
        assert!(matches!(m, SecretMatch::Yes(_)), "{v}: the proxy password");
    }
    if did("extension") {
        let x = e.extensions().unwrap();
        assert!(
            x[0].stored.enabled && x[0].loaded && x[0].fault.is_none(),
            "{v}: {:?}",
            x[0]
        );
    }
    // A workflow that could be saved can be saved and run.
    for w in e.workflows().unwrap() {
        if let Err(err) = workflow(&w.definition).compile() {
            panic!("{v}: workflow {}: {err}", w.name);
        }
    }
}

fn workflow(def: &serde_json::Value) -> oxytalon_workflow::Workflow {
    serde_json::from_value(def.clone()).unwrap()
}

#[test]
fn projects_of_every_release_open_with_everything_in_them() {
    let fresh = tempfile::tempdir().unwrap();
    oxytalon_core::create_project(&fresh.path().join("p")).unwrap();
    let (project, key) = (fresh.path().join("p"), fresh.path().join("secret.key"));
    drop(open(&project, &key));
    let (_, built) = database(&project, &key);

    let all = projects();
    assert!(all.len() >= 13, "{}", all.len());
    for made in &all {
        let v = &made.version;
        let dir = tempfile::tempdir().unwrap();
        let (project, key) = unpack(made, dir.path());
        let (before, _) = database(&project, &key);

        let e = open(&project, &key);
        check(made, &e);
        // It can be worked in, not only read.
        e.add_note(
            &me(),
            &serde_json::from_str(r#"{"title":"after","body":"x"}"#).unwrap(),
        )
        .unwrap();
        for w in e.workflows().unwrap() {
            let def = workflow(&w.definition);
            if !def.shells() {
                e.save_workflow(&me(), &def).unwrap();
            }
        }
        e.set_suppress_rules(&me(), e.suppress_rules().unwrap().rules)
            .unwrap();
        drop(e);

        let e = open(&project, &key);
        check(made, &e);
        drop(e);
        let (after, now) = database(&project, &key);
        for (table, n) in before {
            let may = MAY_SHRINK.iter().any(|(t, _)| *t == table);
            let left = after.get(&table).copied();
            assert!(
                may || left >= Some(n),
                "{v}: {table} had {n} rows, now {left:?}"
            );
        }
        // A shipped migration that somebody changed gives older projects
        // another database than new ones.
        assert_eq!(now, built, "{v}");
    }
}

/// A copy from before projects were encrypted, such as an old backup, is
/// treated with `oxytalon encrypt`, by people who may never have opened it
/// with a version that encrypts stored secrets. The projects of later
/// releases are encrypted from the start, and get a new key that way.
#[test]
fn an_old_copy_of_every_release_is_encrypted_with_nothing_left_to_read() {
    let secrets = [
        TOKEN,
        PROXY_PASSWORD,
        "PRIVATE KEY",
        "compat-cookie",
        "abc123",
        "Compat note",
        "compat comment",
    ];
    let mut seen = 0;
    for made in &projects() {
        let v = &made.version;
        let dir = tempfile::tempdir().unwrap();
        let (project, key) = unpack(made, dir.path());
        let readable = found(&project, &secrets);
        let again = project.join("data.db").exists();
        assert!(!again || readable.is_empty(), "{v}: {readable:?}");
        seen += readable.len();

        let owner = Owner::show(&me(), None, None).unwrap();
        let place = KeyPlace::File(key.clone());
        let req = EncryptReq {
            again,
            ..Default::default()
        };
        let done = encrypt_project(&project, &owner, &req, place, &|_, _| {})
            .unwrap_or_else(|e| panic!("{v}: {e}"));
        assert_eq!(found(&project, &secrets), Vec::<String>::new(), "{v}");
        assert_eq!(done.readable, Vec::<String>::new(), "{v}");

        let e = Engine::open_with(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Default::default(),
            "test",
            KeyPlace::File(key),
        )
        .unwrap();
        check(made, &e);
        // Other copies may be around, and have what was stored readable.
        let stored = |s: &StoredSecret| s.old_copies.iter().any(|c| c.how == Exposure::Stored);
        let list = e.stored_secrets().unwrap();
        assert!(!list.is_empty(), "{v}");
        for s in &list {
            let sealed = made.key.is_some();
            assert_eq!(stored(s), !sealed, "{v}: {s:?}");
        }
        // One that is changed is in none of them.
        e.regenerate_ca(&me()).unwrap();
        let list = e.stored_secrets().unwrap();
        let ca = list.iter().filter(|s| s.secret.kind == SecretKind::Ca);
        assert!(ca.clone().count() == 2 && !ca.clone().any(stored), "{v}");
    }
    assert!(seen > 30, "{seen}: the texts are not in the old projects");
}

/// The files below `dir` that have one of `texts` in them.
fn found(dir: &Path, texts: &[&str]) -> Vec<String> {
    let mut list = Vec::new();
    for f in std::fs::read_dir(dir).unwrap() {
        let f = f.unwrap().path();
        if f.is_dir() {
            list.extend(found(&f, texts));
            continue;
        }
        let bytes = std::fs::read(&f).unwrap();
        for t in texts {
            if bytes.windows(t.len()).any(|w| w == t.as_bytes()) {
                list.push(format!("{}: {t}", f.display()));
            }
        }
    }
    list
}

/// `compat/user/` has the files that releases keep for an account, outside
/// every project: the passphrase lock and the defaults for new projects.
#[tokio::test(flavor = "multi_thread")]
async fn files_of_the_account_keep_working() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/user");
    let mut seen = (0, 0);
    for f in std::fs::read_dir(dir).unwrap() {
        let f = f.unwrap().path();
        let name = f.file_name().unwrap().to_str().unwrap().to_owned();
        let t = tempfile::tempdir().unwrap();
        let copy = t.path().join(&name);
        std::fs::copy(&f, &copy).unwrap();
        if name.starts_with("lock-") {
            seen.0 += 1;
            let project = t.path().join("p");
            oxytalon_core::create_project(&project).unwrap();
            let e = open(&project, &t.path().join("secret.key"));
            e.use_lock_file(&copy, 1000).unwrap();
            assert!(e.unlock(&me(), "another passphrase".into()).await.is_err());
            e.unlock(&me(), "a compat passphrase".into())
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        } else {
            seen.1 += 1;
            let db = t.path().join("db");
            let mut store = oxytalon_store::Store::create(&db).unwrap();
            let applied = oxytalon_core::defaults::apply(&mut store, &copy);
            assert!(applied.skipped.is_empty(), "{name}: {applied:?}");
            assert!(applied.applied.len() >= 8, "{name}: {applied:?}");
        }
    }
    assert!(seen.0 > 0 && seen.1 > 0);
}
