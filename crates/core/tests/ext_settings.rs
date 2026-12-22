//! Extension settings (marketplace X6). Each test tries to get a secret out
//! of the project, to have an agent fill in a form, or to have an extension
//! read what was not given to it.

use std::sync::Arc;

use oxytalon_core::ext_settings::{SetSettingsReq, SettingView};
use oxytalon_core::ext_trust::InstallOptions;
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_market::{SecretKey, sign};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::{Value, json};

const TABLES: &str = r#"
[[setting]]
name = "path"
title = "Path"
type = "text"
default = "/api"
max_length = 20

[[setting]]
name = "api-key"
title = "API key"
type = "secret"
required = true

[[setting]]
name = "rounds"
title = "Rounds"
type = "integer"
min = 1
max = 9
"#;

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
    let next = Loadable {
        denied: Default::default(),
        allow_unsigned: true,
    };
    e.set_module_loadable(&person(), next).unwrap();
    e
}

fn manifest(version: &str, tables: &str) -> String {
    samples::manifest("conf", &["payload-generator"], &[])
        .replace("version = \"0.1.0\"", &format!("version = {version:?}"))
        + tables
}

fn install(e: &Engine, version: &str, tables: &str, key: Option<&SecretKey>) {
    let m = manifest(version, tables);
    let wat = samples::settings_generator().into_bytes();
    let opts = InstallOptions {
        signature: key.map(|k| sign(k, "Pub", "conf", version, &m, &wat).unwrap().to_text()),
        accept_publisher_change: true,
        ..Default::default()
    };
    e.install_bundle(&person(), &m, wat, &opts).unwrap();
    e.set_extension_enabled(&person(), "conf", true).unwrap();
}

fn set(e: &Engine, values: Value) -> Result<Vec<SettingView>, oxytalon_model::Error> {
    let req: SetSettingsReq =
        serde_json::from_value(json!({"id": "conf", "values": values})).unwrap();
    e.set_extension_settings(&person(), req).map(|v| v.settings)
}

/// What the extension reads for `name`.
fn reads(e: &Engine, name: &str) -> Option<Value> {
    let p = e.extension_generate("conf", name).ok()?;
    Some(serde_json::from_slice(&p[0]).unwrap())
}

#[test]
fn an_extension_reads_what_a_person_filled_in_at_its_next_call() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, "1.0.0", TABLES, None);
    let x = e.extension("conf").unwrap();
    assert_eq!(x.settings, ["path", "api-key", "rounds"]);
    assert_eq!(x.settings_needed, ["api-key"]);
    assert_eq!(reads(&e, "path"), Some(json!("/api")));
    assert_eq!(reads(&e, "rounds"), None);
    assert_eq!(reads(&e, "api-key"), None);

    let v = set(
        &e,
        json!({"path": "/v2", "rounds": 3, "api-key": "hunter2"}),
    )
    .unwrap();
    assert!(v.iter().all(|s| s.set && !s.needed));
    assert_eq!(reads(&e, "path"), Some(json!("/v2")));
    assert_eq!(reads(&e, "rounds"), Some(json!(3)));
    assert_eq!(reads(&e, "api-key"), Some(json!("hunter2")));
    assert!(e.extension("conf").unwrap().settings_needed.is_empty());
    // Not even with a stored row does it read what it does not declare.
    assert_eq!(reads(&e, "nope"), None);

    set(&e, json!({"path": null})).unwrap();
    assert_eq!(reads(&e, "path"), Some(json!("/api")));
}

#[test]
fn a_secret_is_never_told_again() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, "1.0.0", TABLES, None);
    let shown = |e: &Engine| {
        serde_json::to_string(&(
            e.extension_settings("conf").unwrap(),
            e.extension("conf").unwrap(),
            e.extensions().unwrap(),
        ))
        .unwrap()
    };
    let after = set(&e, json!({"api-key": "hunter2"})).unwrap();
    assert!(
        !serde_json::to_string(&after).unwrap().contains("hunter2"),
        "{after:?}"
    );
    assert!(!shown(&e).contains("hunter2"));
    // An update that calls the same setting a text does not reveal it, nor
    // does the extension get it that way.
    let text = TABLES
        .replace("type = \"secret\"\nrequired = true", "type = \"text\"")
        .replace("API key", "Label");
    install(&e, "1.1.0", &text, None);
    assert!(!shown(&e).contains("hunter2"));
    assert_eq!(reads(&e, "api-key"), None);
    let v = e.extension_settings("conf").unwrap().settings;
    let s = v.iter().find(|s| s.def.name == "api-key").unwrap();
    assert!(!s.set && s.value.is_none() && s.note.is_some());
    // A refusal does not repeat it either, and the audit log has its name.
    install(&e, "1.2.0", TABLES, None);
    let err = set(&e, json!({"api-key": "hunter2\u{7}"})).unwrap_err();
    assert!(!err.message.contains("hunter2"), "{err}");
    drop(e);
    let audit = format!(
        "{:?}",
        Store::open(dir.path())
            .unwrap()
            .audit_entries(1000)
            .unwrap()
    );
    assert!(audit.contains("extension.settings.set") && audit.contains("api-key"));
    assert!(!audit.contains("hunter2"));
}

#[test]
fn another_publisher_does_not_get_the_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let (a, b) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    install(&e, "1.0.0", TABLES, Some(&a));
    let old = e.extension_settings("conf").unwrap().sha256;
    set(&e, json!({"api-key": "hunter2", "path": "/v2"})).unwrap();
    install(&e, "1.0.1", TABLES, Some(&a));
    assert_eq!(reads(&e, "api-key"), Some(json!("hunter2")));
    install(&e, "1.0.2", TABLES, Some(&b));
    assert_eq!(reads(&e, "api-key"), None);
    assert_eq!(reads(&e, "path"), Some(json!("/v2")));
    // Going back to the first publisher's version brings nothing back.
    set(&e, json!({"api-key": "for-b"})).unwrap();
    e.roll_back_extension(&person(), "conf", "1.0.1", true)
        .unwrap();
    e.set_extension_enabled(&person(), "conf", true).unwrap();
    assert_eq!(reads(&e, "api-key"), None);
    // A form filled in for another component is refused.
    let mut req: SetSettingsReq =
        serde_json::from_value(json!({"id": "conf", "values": {"api-key": "x"}, "sha256": "00"}))
            .unwrap();
    let r = e.set_extension_settings(&person(), req.clone());
    assert_eq!(r.unwrap_err().code, ErrorCode::Conflict);
    req.sha256 = Some(old);
    e.set_extension_settings(&person(), req).unwrap();
}

#[test]
fn wrong_values_and_agents_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    install(&e, "1.0.0", TABLES, None);
    for bad in [
        json!({}),
        json!({"nope": "x"}),
        json!({"path": 5}),
        json!({"path": "x".repeat(21)}),
        json!({"rounds": 10}),
        json!({"rounds": "3"}),
        json!({"api-key": ""}),
        // One wrong value refuses the good one beside it.
        json!({"path": "/v2", "rounds": 0}),
    ] {
        let r = set(&e, bad.clone()).unwrap_err();
        assert_eq!(r.code, ErrorCode::InvalidArgument, "{bad}");
    }
    let req = serde_json::from_value(json!({"id": "conf", "values": {"path": "/v2"}})).unwrap();
    let r = e.set_extension_settings(&Origin::Agent("bot".into()), req);
    assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
    let v = e.extension_settings("conf").unwrap().settings;
    assert!(v.iter().all(|s| !s.set));

    // A narrower update: what no longer fits falls back to the default.
    set(&e, json!({"rounds": 9, "path": "/v2"})).unwrap();
    install(&e, "1.1.0", &TABLES.replace("max = 9", "max = 5"), None);
    assert_eq!(reads(&e, "rounds"), None);
    assert_eq!(reads(&e, "path"), Some(json!("/v2")));
}
