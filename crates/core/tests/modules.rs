//! Per-project modules (phase 7, M2): the defaults of a new project, the
//! switches (audited, refused for core modules and unloadable ones), the
//! protected loadable list (never an agent), and a disabled module's calls
//! refused while its data stays.

use std::sync::Arc;

use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::agent::{Action, Outcome, Performed};
use oxytalon_core::modules::{DEFAULT_OFF, Loadable, ModuleChoice};
use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};

fn open(p: &std::path::Path) -> Arc<Engine> {
    Engine::open(
        p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap()
}

fn on(e: &Engine, id: &str) -> bool {
    e.modules().iter().find(|m| m.id == id).unwrap().enabled
}

fn person() -> Origin {
    Origin::User("tester".into())
}

fn active_spec() -> ActiveSpec {
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: "http://127.0.0.1:9/".into(),
            request: b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".to_vec(),
            sni: None,
            http_version: None,
        },
        policy: Default::default(),
        points: Default::default(),
        limits: ActiveLimits::default(),
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_project_starts_with_the_agreed_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let e = open(&p);
    for m in e.modules() {
        let want = m.kind.as_str() == "core" || !DEFAULT_OFF.contains(&m.id.as_str());
        assert_eq!(m.enabled, want, "{}", m.id);
        assert!(m.loadable, "{}", m.id);
    }
    // A disabled module's calls are refused, before anything is planned.
    let Err(err) = e.prepare_active(&active_spec()) else {
        panic!("the active scanner is off");
    };
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err:?}");
    assert!(err.message.contains("scanner.active"), "{}", err.message);
    // OAST is off: the out-of-band backend is never started.
    assert!(e.oast().await.unwrap().is_none());
    // The setup choice is audited.
    let audit = e.audit(50).unwrap();
    assert!(audit.iter().any(|a| a.action == "modules.set"), "{audit:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn choices_at_setup_and_old_projects() {
    let dir = tempfile::tempdir().unwrap();
    let all =
        oxytalon_core::create_project_with(&dir.path().join("a"), &ModuleChoice::All).unwrap();
    let e = open(&all);
    assert!(e.modules().iter().all(|m| m.enabled));
    drop(e);

    let custom = oxytalon_core::create_project_with(
        &dir.path().join("c"),
        &ModuleChoice::Custom([("oast".to_string(), true), ("browser".to_string(), false)].into()),
    )
    .unwrap();
    let e = open(&custom);
    assert!(on(&e, "oast") && !on(&e, "browser") && !on(&e, "scanner.active"));
    drop(e);

    // Unknown and core ids are refused at setup.
    for bad in ["nope", "proxy"] {
        let err = oxytalon_core::create_project_with(
            &dir.path().join(bad),
            &ModuleChoice::Custom([(bad.to_string(), false)].into()),
        )
        .unwrap_err();
        assert!(
            matches!(err.code, ErrorCode::NotFound | ErrorCode::InvalidArgument),
            "{err:?}"
        );
    }

    // A project made before M2 (no module setting) keeps everything on.
    let old = dir.path().join("old");
    drop(oxytalon_store::Store::create(&old).unwrap());
    let e = open(&old);
    assert!(e.modules().iter().all(|m| m.enabled));
    // Switching one off writes down the rest as they were.
    e.set_module_enabled(&person(), "crawl", false).unwrap();
    assert!(!on(&e, "crawl") && on(&e, "scanner.active"));
}

#[tokio::test(flavor = "multi_thread")]
async fn switches_are_audited_published_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let e = open(&p);
    let mut events = e.subscribe();

    let m = e
        .set_module_enabled(&person(), "scanner.active", true)
        .unwrap();
    assert!(m.enabled);
    assert!(e.prepare_active(&active_spec()).is_ok());
    // The number of the saved version comes first.
    let ev = events.recv().await.unwrap();
    assert!(matches!(ev.kind, EventKind::Saved { .. }), "{ev:?}");
    let ev = events.recv().await.unwrap();
    assert!(matches!(ev.kind, EventKind::ModulesChanged), "{ev:?}");
    let last = e.audit(1).unwrap().pop().unwrap();
    assert_eq!(last.action, "modules.set");
    assert_eq!(last.args["module"], "scanner.active");
    assert_eq!(last.args["enabled"], true);

    // Core modules cannot be switched; unknown ones are not found.
    assert_eq!(
        e.set_module_enabled(&person(), "proxy", false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        e.set_module_enabled(&person(), "nope", true)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    e.set_module_enabled(&person(), "sequencer", false).unwrap();
    drop(e);
    let e = open(&p);
    assert!(on(&e, "scanner.active") && !on(&e, "sequencer"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_module_loads_together_with_what_it_requires() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let e = open(&p);
    // Both off by default.
    assert!(!on(&e, "attack-surface") && !on(&e, "discover"));

    // Enabling Attack surface loads Discovery with it, and the cascade is
    // recorded in the audit entry.
    let m = e
        .set_module_enabled(&person(), "attack-surface", true)
        .unwrap();
    assert!(m.enabled);
    assert!(on(&e, "attack-surface") && on(&e, "discover"));
    assert!(e.module_enabled("attack-surface"));
    let last = e.audit(1).unwrap().pop().unwrap();
    assert_eq!(last.args["module"], "attack-surface");
    assert_eq!(last.args["also_enabled"], serde_json::json!(["discover"]));

    // Turning Discovery off takes Attack surface off too (its requirement
    // is unmet), though its own switch is untouched.
    e.set_module_enabled(&person(), "discover", false).unwrap();
    assert!(!e.module_enabled("attack-surface"));
    assert!(!on(&e, "attack-surface"));
    // Turning Discovery back on restores Attack surface from its switch.
    e.set_module_enabled(&person(), "discover", true).unwrap();
    assert!(on(&e, "attack-surface"));

    // A requirement off the loadable list blocks enabling the dependant.
    e.set_module_enabled(&person(), "attack-surface", false)
        .unwrap();
    e.set_module_loadable(
        &person(),
        Loadable {
            denied: ["discover".to_string()].into_iter().collect(),
            allow_unsigned: false,
        },
    )
    .unwrap();
    assert_eq!(
        e.set_module_enabled(&person(), "attack-surface", true)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_loadable_list_is_for_people_only() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project_with(&dir.path().join("p"), &ModuleChoice::All).unwrap();
    let e = open(&p);
    let agent = Origin::Agent("bot".into());

    let deny = Loadable {
        denied: ["scanner.active".to_string()].into(),
        allow_unsigned: false,
    };
    // An agent can never change it.
    let err = e.set_module_loadable(&agent, deny.clone()).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(e.module_loadable().denied.is_empty());

    // A person takes the active scanner off the list: it is off and cannot
    // be switched on, by anyone, until it is put back.
    e.set_module_loadable(&person(), deny).unwrap();
    assert!(!on(&e, "scanner.active"));
    let info = e
        .modules()
        .into_iter()
        .find(|m| m.id == "scanner.active")
        .unwrap();
    assert!(!info.loadable);
    let err = e
        .set_module_enabled(&person(), "scanner.active", true)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert_eq!(e.audit(1).unwrap()[0].action, "modules.loadable");
    // Core modules cannot be denied.
    let err = e
        .set_module_loadable(
            &person(),
            Loadable {
                denied: ["proxy".to_string()].into(),
                allow_unsigned: false,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Put back: the switch it had comes back with it.
    e.set_module_loadable(&person(), Loadable::default())
        .unwrap();
    assert!(on(&e, "scanner.active"));
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_switch_modules_under_their_policy() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let e = open(&p);
    let agent = Origin::Agent("bot".into());

    // Under the default policy (ask) a person approves it first.
    let held = e
        .perform(
            &agent,
            Action::ModuleSet {
                id: "scanner.active".into(),
                enabled: true,
            },
        )
        .await
        .unwrap();
    let Performed::Pending(a) = held else {
        panic!("expected a pending approval, got {held:?}");
    };
    assert!(!on(&e, "scanner.active"));
    e.approve(&person(), a.id).await.unwrap();
    assert!(on(&e, "scanner.active"));

    // An action of a module that is off is refused before it is held.
    e.set_module_enabled(&person(), "scanner.active", false)
        .unwrap();
    let err = e
        .perform(&agent, Action::ActiveScanStart(Box::new(active_spec())))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(e.approvals(true).is_empty());

    // A person's own switch runs directly.
    let done = e
        .perform(
            &person(),
            Action::ModuleSet {
                id: "crawl".into(),
                enabled: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(done, Performed::Done(Outcome::Module(_))));
    assert!(!on(&e, "crawl"));
}
