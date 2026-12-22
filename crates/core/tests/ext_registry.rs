//! Extension registries (marketplace X2): each test tries to make the
//! project believe an index it should not, contact something nobody asked
//! for, or treat a listing as trust.

use std::path::Path;
use std::sync::{Arc, Mutex};

use oxytalon_core::ext_registry::{
    AddRegistryReq, MarketGetReq, RefreshReq, RegistryView, SearchReq,
};
use oxytalon_core::ext_trust::InstallOptions;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_market::index::{Candidate, INDEX_FILE, Index, Publisher, Release, Withdraw, build};
use oxytalon_market::{SecretKey, sha256_hex, sign};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::{Store, now_ms};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn person() -> Origin {
    Origin::User("t".into())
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

/// The manifest of `id`, a generator that logs.
fn manifest(id: &str, version: &str) -> String {
    samples::manifest(id, &["payload-generator"], &["log"]).replace("0.1.0", version)
}

fn listed(key: &SecretKey, id: &str, version: &str, category: &str) -> Candidate {
    let component = samples::logging_generator();
    Candidate {
        id: id.into(),
        name: format!("The {id}"),
        description: "Makes payloads".into(),
        categories: vec![category.into()],
        publisher: Publisher {
            name: "Acme Labs".into(),
            key: key.public(),
        },
        release: Release {
            version: version.into(),
            path: format!("{id}/{version}"),
            component: "x.wat".into(),
            manifest_sha256: sha256_hex(manifest(id, version).as_bytes()),
            sha256: sha256_hex(component.as_bytes()),
            size: component.len() as u64,
            permissions: vec!["log".into(), "from-the-future".into()],
            provides: vec!["payload-generator".into()],
            requires: Default::default(),
            released_ms: 0,
            withdrawn: None,
        },
    }
}

fn write(dir: &Path, index: &Index, key: &SecretKey) {
    std::fs::write(dir.join(INDEX_FILE), index.sign(key).unwrap()).unwrap();
}

fn add(name: &str, location: &str, key: Option<&SecretKey>) -> AddRegistryReq {
    AddRegistryReq {
        name: name.into(),
        location: location.into(),
        key: key.map(|k| k.public().to_string()),
    }
}

fn serial(r: &[RegistryView]) -> u64 {
    r[0].index.as_ref().unwrap().serial
}

fn actions(e: &Engine) -> Vec<String> {
    let all = e.audit(50).unwrap();
    all.into_iter().map(|a| a.action).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_person_adds_a_registry_and_only_with_its_key() {
    let (project, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let e = engine(project.path());
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let one = vec![listed(&acme, "loud", "1.0.0", "auth")];
    let first = build(None, "Lab", one, &[], now_ms(), 30).unwrap();
    write(files.path(), &first, &root);
    let at = files.path().to_str().unwrap();

    let bot = Origin::Agent("bot".into());
    let r = e
        .add_extension_registry(&bot, add("lab", at, Some(&root)))
        .await;
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);

    // Without a key it only says which one the registry shows.
    let r = e
        .add_extension_registry(&person(), add("lab", at, None))
        .await
        .unwrap();
    assert!(!r.added);
    assert_eq!(r.registry.key, root.public().to_string());
    assert!(e.extension_registries().unwrap().is_empty());
    // With another key it is refused.
    let r = e
        .add_extension_registry(&person(), add("lab", at, Some(&acme)))
        .await;
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    assert!(e.extension_registries().unwrap().is_empty());
    assert!(!actions(&e).contains(&"extension.registry.add".to_string()));

    let r = e
        .add_extension_registry(&person(), add("lab", at, Some(&root)))
        .await
        .unwrap();
    assert!(r.added);
    // A name or an address is used once: replacing the key takes a removal.
    for again in [
        add("lab", "/elsewhere", Some(&acme)),
        add("lab2", at, Some(&acme)),
    ] {
        let r = e.add_extension_registry(&person(), again).await;
        assert!(r.is_err());
    }

    let r = e.refresh_extension_registries(&bot, RefreshReq::default());
    assert_eq!(r.await.unwrap_err().code, ErrorCode::PermissionDenied);
    let r = e.remove_extension_registry(&bot, "lab");
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    assert!(
        e.remove_extension_registry(&person(), "lab")
            .unwrap()
            .is_empty()
    );
    let done = actions(&e);
    for a in ["extension.registry.add", "extension.registry.remove"] {
        assert!(done.contains(&a.to_string()), "{a}: {done:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_takes_only_a_newer_index_from_the_same_key() {
    let (project, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let e = engine(project.path());
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let bundles = || vec![listed(&acme, "loud", "1.0.0", "auth")];
    let first = build(None, "Lab", bundles(), &[], now_ms(), 30).unwrap();
    let gone = Withdraw {
        id: "loud".into(),
        version: "1.0.0".into(),
        reason: "leaks tokens".into(),
    };
    let second = build(Some(&first), "Lab", bundles(), &[gone], now_ms(), 30).unwrap();
    write(files.path(), &first, &root);
    let at = files.path().to_str().unwrap();
    e.add_extension_registry(&person(), add("lab", at, Some(&root)))
        .await
        .unwrap();
    let named = || RefreshReq {
        name: Some("lab".into()),
    };
    let me = person();
    let refresh = || e.refresh_extension_registries(&me, named());
    assert_eq!(refresh().await.unwrap().results[0].state, "unchanged");
    write(files.path(), &second, &root);
    let r = refresh().await.unwrap();
    assert_eq!((r.results[0].state, serial(&r.registries)), ("updated", 2));

    // The old index again would hide the withdrawal.
    write(files.path(), &first, &root);
    let err = refresh().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict, "{}", err.message);
    // So would another one with the same number.
    let twin = build(Some(&first), "Lab", bundles(), &[], now_ms(), 30).unwrap();
    write(files.path(), &twin, &root);
    assert_eq!(refresh().await.unwrap_err().code, ErrorCode::Conflict);
    // A newer one, signed by someone else.
    let third = build(Some(&second), "Lab", bundles(), &[], now_ms(), 30).unwrap();
    write(files.path(), &third, &acme);
    assert_eq!(
        refresh().await.unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    // A newer one that has expired.
    let day = 86_400_000;
    let old = build(Some(&second), "Lab", bundles(), &[], now_ms() - 3 * day, 2).unwrap();
    write(files.path(), &old, &root);
    assert_eq!(refresh().await.unwrap_err().code, ErrorCode::Conflict);
    std::fs::remove_file(files.path().join(INDEX_FILE)).unwrap();
    assert_eq!(refresh().await.unwrap_err().code, ErrorCode::NotFound);

    // Refreshing all reports a failure and goes on; the index is kept.
    let r = e
        .refresh_extension_registries(&person(), RefreshReq::default())
        .await
        .unwrap();
    assert_eq!((r.results[0].state, serial(&r.registries)), ("failed", 2));
    let s = e.search_marketplace(&SearchReq::default()).unwrap();
    assert!(s.extensions[0].latest.is_none(), "still withdrawn");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_index_changed_in_the_database_is_not_used() {
    let (project, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let e = engine(project.path());
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let one = vec![listed(&acme, "loud", "1.0.0", "auth")];
    let first = build(None, "Lab", one, &[], now_ms(), 30).unwrap();
    write(files.path(), &first, &root);
    let at = files.path().to_str().unwrap();
    e.add_extension_registry(&person(), add("lab", at, Some(&root)))
        .await
        .unwrap();
    let db = rusqlite::Connection::open(project.path().join("project.db")).unwrap();
    db.execute(
        "UPDATE extension_registries SET index_text = replace(index_text, 'Makes', 'Fakes')",
        [],
    )
    .unwrap();
    let s = e.search_marketplace(&SearchReq::default()).unwrap();
    assert_eq!(s.total, 0);
    assert!(s.registries[0].error.is_some());
    // A refresh mends it.
    e.refresh_extension_registries(&person(), RefreshReq::default())
        .await
        .unwrap();
    assert_eq!(
        e.search_marketplace(&SearchReq::default()).unwrap().total,
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_shows_trust_and_updates_as_the_project_sees_them() {
    let (project, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let e = engine(project.path());
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let bundles = vec![
        listed(&acme, "loud", "1.0.0", "auth"),
        listed(&acme, "loud", "1.2.0", "auth"),
        listed(&acme, "loud", "2.0.0-beta.1", "auth"),
        listed(&acme, "quiet", "1.0.0", "fuzzing"),
    ];
    let index = build(None, "Lab", bundles, &[], now_ms(), 30).unwrap();
    write(files.path(), &index, &root);
    let at = files.path().to_str().unwrap();
    e.add_extension_registry(&person(), add("lab", at, Some(&root)))
        .await
        .unwrap();
    let find = |query: &str, category: Option<&str>| {
        e.search_marketplace(&SearchReq {
            query: query.into(),
            category: category.map(str::to_owned),
            ..Default::default()
        })
        .unwrap()
    };

    // Listed by a registry this project added, and still not trusted.
    let s = find("loud", None);
    assert_eq!(s.total, 1);
    let x = &s.extensions[0];
    assert_eq!(
        (x.publisher.name.as_str(), x.publisher.trusted),
        ("Acme Labs", false)
    );
    let latest = x.latest.as_ref().unwrap();
    assert_eq!(latest.version, "1.2.0", "a release before a beta");
    assert!(x.installed.is_none());
    // A permission this version does not know is shown, not hidden.
    let unknown = &latest.permissions[1];
    assert_eq!(unknown.name, "from-the-future");
    assert!(unknown.description.contains("not known"));

    let s = find("", Some("fuzzing"));
    assert_eq!((s.total, s.extensions[0].id.as_str()), (1, "quiet"));
    assert_eq!(s.categories.len(), 2, "the other categories stay offered");
    assert_eq!(find("loud quiet", None).total, 0);

    // Trusted under the project's own name, and installed.
    e.trust_extension_publisher(&person(), "Our Acme", &acme.public().to_string())
        .unwrap();
    let m = manifest("loud", "1.0.0");
    let wat = samples::logging_generator().into_bytes();
    let sig = sign(&acme, "Acme Labs", "loud", "1.0.0", &m, &wat).unwrap();
    let opts = InstallOptions {
        signature: Some(sig.to_text()),
        ..Default::default()
    };
    e.install_bundle(&person(), &m, wat, &opts).unwrap();
    let s = find("our", None);
    assert_eq!(s.total, 2, "found by the name people see");
    let x = s.extensions.iter().find(|x| x.id == "loud").unwrap();
    assert!(x.publisher.trusted);
    let i = x.installed.as_ref().unwrap();
    assert!(i.same_publisher && i.update);

    let get = |registry: Option<&str>, id: &str| {
        e.marketplace_extension(&MarketGetReq {
            id: id.into(),
            registry: registry.map(str::to_owned),
        })
    };
    let d = get(None, "loud").unwrap();
    assert_eq!(d.extensions[0].versions.len(), 3);
    assert_eq!(get(None, "nope").unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(
        get(Some("other"), "loud").unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_publishers_extension_is_never_an_update() {
    let (project, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let e = engine(project.path());
    let (root, acme, other) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    e.trust_extension_publisher(&person(), "Acme", &acme.public().to_string())
        .unwrap();
    let m = manifest("loud", "1.0.0");
    let wat = samples::logging_generator().into_bytes();
    let sig = sign(&acme, "Acme Labs", "loud", "1.0.0", &m, &wat).unwrap();
    let opts = InstallOptions {
        signature: Some(sig.to_text()),
        ..Default::default()
    };
    e.install_bundle(&person(), &m, wat, &opts).unwrap();

    let index = build(
        None,
        "Lab",
        vec![listed(&other, "loud", "9.0.0", "auth")],
        &[],
        now_ms(),
        30,
    )
    .unwrap();
    write(files.path(), &index, &root);
    let at = files.path().to_str().unwrap();
    e.add_extension_registry(&person(), add("lab", at, Some(&root)))
        .await
        .unwrap();
    let s = e.search_marketplace(&SearchReq::default()).unwrap();
    let i = s.extensions[0].installed.as_ref().unwrap();
    assert!(!i.same_publisher && !i.update);
}

/// A web server that answers every request with `answer` and keeps the
/// request heads.
async fn web(answer: Arc<Mutex<Vec<u8>>>) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut head = Vec::new();
            let mut buf = [0; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf).await {
                    Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let body = answer.lock().unwrap().clone();
            let _ = s.write_all(&body).await;
            let _ = s.shutdown().await;
        }
    });
    (url, seen)
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_registry_is_contacted_only_when_asked_and_only_there() {
    let project = tempfile::tempdir().unwrap();
    let e = engine(project.path());
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let one = vec![listed(&acme, "loud", "1.0.0", "auth")];
    let index = build(None, "Lab", one, &[], now_ms(), 30).unwrap();
    let answer = Arc::new(Mutex::new(ok(&index.sign(&root).unwrap())));
    let (url, seen) = web(answer.clone()).await;
    let base = format!("{url}/ext/");

    // No engagement is needed: a registry is not a target.
    e.add_extension_registry(&person(), add("web", &base, Some(&root)))
        .await
        .unwrap();
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].starts_with(&format!("GET /ext/{INDEX_FILE} HTTP/1.1\r\n")),
            "{}",
            seen[0]
        );
        // Nothing that tells projects or people apart.
        let headers: Vec<String> = seen[0]
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(n, _)| n.to_lowercase())
            .collect();
        assert_eq!(headers, ["host", "user-agent"]);
    }
    // Reading does not contact it.
    e.search_marketplace(&SearchReq::default()).unwrap();
    e.extension_registries().unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);

    // A redirect is reported, never followed.
    let (elsewhere, other) = web(answer.clone()).await;
    *answer.lock().unwrap() =
        format!("HTTP/1.1 302 Found\r\nLocation: {elsewhere}/x\r\nContent-Length: 0\r\n\r\n")
            .into_bytes();
    let me = person();
    let refresh = || {
        e.refresh_extension_registries(
            &me,
            RefreshReq {
                name: Some("web".into()),
            },
        )
    };
    let err = refresh().await.unwrap_err();
    assert!(err.message.contains(&elsewhere), "{}", err.message);
    assert!(other.lock().unwrap().is_empty());

    // An endless index is cut off, not kept in memory.
    *answer.lock().unwrap() = ok(&"x".repeat((8 << 20) + 1));
    assert!(refresh().await.is_err());
    assert_eq!(serial(&e.extension_registries().unwrap()), 1);
    // None of it is target traffic.
    assert!(e.query_flows("", 10, None, false).unwrap().flows.is_empty());
}
