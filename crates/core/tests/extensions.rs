//! WebAssembly extensions in a project (M3b): installing is person-only and
//! needs unsigned bundles allowed; the component is checked against its
//! manifest; capabilities need a person's grant before it loads; a passive
//! check raises findings on scanned flows; a generator gives payloads; a
//! faulting extension stops alone; unloading and uninstalling keep data.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn person() -> Origin {
    Origin::User("t".into())
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&person(), "acme", scope).unwrap();
    e
}

fn allow_unsigned(e: &Engine, on: bool) {
    e.set_module_loadable(
        &person(),
        Loadable {
            denied: Default::default(),
            allow_unsigned: on,
        },
    )
    .unwrap();
}

fn flow(status: u16) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "www.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/boom".into(),
        request: CapturedMessage {
            head: b"GET /boom HTTP/1.1\r\nHost: www.acme.test\r\n\r\n".to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\n\r\n").into_bytes(),
            body: b"hi".to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(status),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn ext_findings(e: &Engine) -> Vec<oxytalon_store::Finding> {
    e.findings(&FindingFilter {
        source: Some("extension".into()),
        ..Default::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_needs_a_person_and_unsigned_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let m = samples::manifest("gen", &["payload-generator"], &[]);
    let wat = samples::generator("(i32.const 32)").into_bytes();

    // Unsigned bundles are refused until the project allows them.
    let err = e
        .install_extension(&person(), &m, wat.clone(), true)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("unsigned"), "{}", err.message);
    allow_unsigned(&e, true);
    // Agents never install.
    let err = e
        .install_extension(&Origin::Agent("bot".into()), &m, wat.clone(), true)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // The component must match the manifest.
    let liar = samples::manifest("gen", &["passive-check"], &[]);
    assert_eq!(
        e.install_extension(&person(), &liar, wat.clone(), true)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let logs = samples::logging_generator().into_bytes();
    let err = e
        .install_extension(&person(), &m, logs.clone(), true)
        .unwrap_err();
    assert!(err.message.contains("does not ask for"), "{}", err.message);

    let x = e.install_extension(&person(), &m, wat, true).unwrap();
    assert!(!x.stored.enabled && !x.loaded);
    assert_eq!(x.stored.sha256.len(), 64);
    let x = e.set_extension_enabled(&person(), "gen", true).unwrap();
    assert!(x.loaded, "{x:?}");
    assert_eq!(
        e.extension_generate("gen", "{}").unwrap(),
        vec![b"abc".to_vec(), b"xy".to_vec()]
    );
    // It shows in the registry as an extension module.
    let m = e.modules().into_iter().find(|m| m.id == "ext:gen").unwrap();
    assert_eq!(m.kind.as_str(), "extension");
    assert!(m.enabled);

    // Turning unsigned bundles off unloads it.
    allow_unsigned(&e, false);
    assert!(!e.extension("gen").unwrap().loaded);
    assert_eq!(
        e.set_extension_enabled(&person(), "gen", true)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    let audit: Vec<String> = e.audit(50).unwrap().into_iter().map(|a| a.action).collect();
    for a in ["extension.install", "extension.enable", "modules.loadable"] {
        assert!(audit.iter().any(|x| x == a), "{a} in {audit:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_come_first_and_data_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    allow_unsigned(&e, true);
    let m = samples::manifest("loud", &["payload-generator"], &["log"]);
    e.install_extension(
        &person(),
        &m,
        samples::logging_generator().into_bytes(),
        false,
    )
    .unwrap();
    // Asked for log, not granted: it cannot load.
    let err = e
        .set_extension_enabled(&person(), "loud", true)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("log"), "{}", err.message);
    // Agents cannot grant.
    assert_eq!(
        e.grant_extension(&Origin::Agent("bot".into()), "loud", vec!["log".into()])
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    e.grant_extension(&person(), "loud", vec!["log".into()])
        .unwrap();
    e.set_extension_enabled(&person(), "loud", true).unwrap();
    e.extension_generate("loud", "{}").unwrap();
    let log = e.extension_log("loud", 10).unwrap();
    assert_eq!(log.last().unwrap().message, "hello from wasm");

    // An agent loads and unloads under its policy (ask: a person approves).
    let held = e
        .perform(
            &Origin::Agent("bot".into()),
            Action::ExtensionSet {
                id: "loud".into(),
                enabled: false,
            },
        )
        .await
        .unwrap();
    let Performed::Pending(a) = held else {
        panic!("expected approval, got {held:?}");
    };
    e.approve(&person(), a.id).await.unwrap();
    assert!(!e.extension("loud").unwrap().loaded);

    // Uninstalled without purge: the log stays for a reinstall.
    e.uninstall_extension(&person(), "loud", false).unwrap();
    assert_eq!(e.extension("loud").unwrap_err().code, ErrorCode::NotFound);
    e.install_extension(
        &person(),
        &m,
        samples::logging_generator().into_bytes(),
        true,
    )
    .unwrap();
    assert!(!e.extension_log("loud", 10).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passive_check_raises_findings_on_scanned_flows() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    allow_unsigned(&e, true);
    let m = samples::manifest("errors", &["passive-check"], &[]);
    e.install_extension(&person(), &m, samples::status_check().into_bytes(), true)
        .unwrap();
    e.set_extension_enabled(&person(), "errors", true).unwrap();

    e.record_flow(flow(200)).unwrap();
    e.record_flow(flow(500)).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let f = ext_findings(&e);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].check_id, "ext:errors");
    assert_eq!(f[0].title, "server error");
    assert_eq!(f[0].host, "www.acme.test");

    // Survives a restart: enabled extensions load with the engine.
    drop(e);
    let e = Engine::open(
        dir.path(),
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    assert!(e.extension("errors").unwrap().loaded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_faulting_extension_stops_alone() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    allow_unsigned(&e, true);
    let m = samples::manifest("spin", &["payload-generator"], &[]);
    e.install_extension(
        &person(),
        &m,
        samples::generator("(loop (br 0)) (i32.const 32)").into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&person(), "spin", true).unwrap();
    let t = std::time::Instant::now();
    let err = e.extension_generate("spin", "{}").unwrap_err();
    assert!(err.message.contains("fuel"), "{}", err.message);
    assert!(t.elapsed() < Duration::from_secs(20));
    let x = e.extension("spin").unwrap();
    assert!(!x.loaded && x.fault.is_some(), "{x:?}");
    // The daemon goes on: other work is unaffected.
    e.record_flow(flow(200)).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    // Loading it again gives a fresh instance.
    e.set_extension_enabled(&person(), "spin", true).unwrap();
    assert!(e.extension("spin").unwrap().loaded);
}
