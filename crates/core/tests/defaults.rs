//! User-level defaults for new projects: a person saves a project's proxy
//! settings to the defaults file, a new project gets a copy of each section
//! (checked like its own settings call; a bad section is skipped on its
//! own), risky toggles and a paused recording never travel, and agents
//! cannot save or clear them.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::defaults::{self, Section};
use oxytalon_core::intercept_rules::{InterceptRules, OnStart};
use oxytalon_core::listeners::ListenerSpec;
use oxytalon_core::response_mods::{ResponseMod, ResponseMods};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::{RuleSpec, Store, WsRuleSpec};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn open(project: &Path) -> Arc<Engine> {
    Engine::open(
        project,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap()
}

fn on(id: &str) -> ResponseMod {
    ResponseMod {
        id: id.into(),
        enabled: true,
        filter: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_project_becomes_the_defaults_of_the_next() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("conf").join("project-defaults.json");
    let first = tmp.path().join("first");
    drop(Store::create(&first).unwrap());
    let e = open(&first);

    // Configure the first project.
    let mut rules = InterceptRules::defaults();
    rules.on_start = OnStart::Restore;
    rules.update_content_length = false;
    e.set_intercept_rules(&me(), rules.clone()).unwrap();
    let rule: RuleSpec = serde_json::from_value(serde_json::json!({
        "enabled": true, "name": "ua", "direction": "request", "part": "header",
        "header_name": "User-Agent", "match_kind": "literal",
        "pattern": "Mozilla", "replacement": "OxyTalon"
    }))
    .unwrap();
    e.add_match_replace_rule(&me(), rule.clone()).unwrap();
    let ws: WsRuleSpec = serde_json::from_value(serde_json::json!({
        "enabled": true, "name": "ws", "direction": "to_server",
        "match_kind": "regex", "pattern": "a+", "replacement": "b"
    }))
    .unwrap();
    e.add_ws_match_replace_rule(&me(), ws.clone()).unwrap();
    let listener = ListenerSpec {
        name: "main".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        start_with_daemon: false,
        http1_only: true,
        ca_page: false,
        person: None,
    };
    e.set_proxy_listeners(&me(), vec![listener.clone()])
        .await
        .unwrap();
    let mut logging = e.proxy_logging().unwrap().settings;
    logging.record_refused = false;
    logging.paused = true;
    e.set_proxy_logging(&me(), logging.clone()).unwrap();
    e.set_response_mods(
        &me(),
        ResponseMods {
            mods: vec![on("unhide-hidden"), on("remove-js")],
        },
        true,
    )
    .unwrap();

    let conn = oxytalon_core::connection::ConnectionSettings {
        http10_requests: true,
        close_responses: true,
        ..Default::default()
    };
    e.set_proxy_connection(&me(), conn).unwrap();
    let suppress: oxytalon_store::SuppressRule = serde_json::from_value(serde_json::json!({
        "id": "csp", "check": "zap/10038", "action": "downgrade", "note": "accepted"
    }))
    .unwrap();
    e.set_suppress_rules(&me(), vec![suppress.clone()]).unwrap();

    // Agents may read, never save or clear.
    let agent = Origin::Agent("bot".into());
    let err = e.save_project_defaults_at(&agent, &file, &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(!file.exists());
    let err = e.clear_project_defaults_at(&agent, &file, &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // A person saves everything.
    let v = e.save_project_defaults_at(&me(), &file, &[]).unwrap();
    assert!(v.exists);
    assert_eq!(v.sections, Section::ALL.to_vec());
    assert!(
        v.notes.iter().any(|n| n.contains("remove-js")),
        "{:?}",
        v.notes
    );
    assert!(
        v.notes.iter().any(|n| n.contains("paused")),
        "{:?}",
        v.notes
    );
    let audit = serde_json::to_string(&e.audit(50).unwrap()).unwrap();
    assert!(audit.contains("defaults.save"), "{audit}");
    e.shutting_down(&Origin::System);
    drop(e);

    // A new project gets a copy of every section.
    let second = tmp.path().join("second");
    let mut store = Store::create(&second).unwrap();
    let applied = defaults::apply(&mut store, &file);
    assert!(applied.found && applied.skipped.is_empty(), "{applied:?}");
    assert_eq!(applied.applied, Section::ALL.to_vec());
    drop(store);
    let n = open(&second);
    assert_eq!(n.intercept_rules().unwrap().rules, rules);
    let mr = n.match_replace_rules().unwrap();
    assert_eq!(mr.len(), 1);
    assert_eq!(mr[0].spec, rule);
    assert_eq!(n.ws_match_replace_rules().unwrap()[0].spec, ws);
    let l = n.proxy_listeners().unwrap();
    assert_eq!(l.listeners[0].spec, listener);
    let lg = n.proxy_logging().unwrap().settings;
    assert!(!lg.record_refused && !lg.paused, "a new project records");
    let mods = n.response_mods().unwrap().mods;
    let enabled = |id: &str| mods.iter().any(|m| m.id == id && m.enabled);
    assert!(enabled("unhide-hidden"));
    assert!(!enabled("remove-js"), "risky toggles never travel");
    assert_eq!(n.proxy_connection().unwrap().settings, conn);
    assert_eq!(n.suppress_rules().unwrap().rules, vec![suppress]);
    let audit = serde_json::to_string(&n.audit(100).unwrap()).unwrap();
    assert!(audit.contains("defaults.apply"), "{audit}");
    // Changing the defaults later changes no project.
    n.clear_project_defaults_at(&me(), &file, &[Section::MatchReplace])
        .unwrap();
    assert_eq!(n.match_replace_rules().unwrap().len(), 1);
    let v = n.project_defaults_at(&file).unwrap();
    assert!(!v.sections.contains(&Section::MatchReplace));
    assert!(v.sections.contains(&Section::Listeners));
    n.clear_project_defaults_at(&me(), &file, &[]).unwrap();
    assert!(!file.exists());
}

#[test]
fn a_bad_section_is_skipped_and_the_rest_applied() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("d.json");
    std::fs::write(
        &file,
        serde_json::json!({
            "version": 1,
            "listeners": [{ "name": "Bad Name", "listen": "127.0.0.1:0" }],
            "match_replace": [{
                "enabled": true, "name": "broken", "direction": "request",
                "part": "body", "match_kind": "regex", "pattern": "(", "replacement": ""
            }],
            "logging": { "record_refused": false },
            "later_feature": { "x": 1 }
        })
        .to_string(),
    )
    .unwrap();
    let project = tmp.path().join("p");
    let mut store = Store::create(&project).unwrap();
    let a = defaults::apply(&mut store, &file);
    assert_eq!(a.applied, vec![Section::Logging]);
    let skipped: Vec<&str> = a.skipped.iter().map(|s| s.section.as_str()).collect();
    assert_eq!(skipped, vec!["match_replace", "listeners"]);
    drop(store);
    let e = open(&project);
    assert!(!e.proxy_logging().unwrap().settings.record_refused);
    assert!(
        e.match_replace_rules().unwrap().is_empty(),
        "nothing half-applied"
    );
    assert!(e.proxy_listeners().unwrap().listeners.is_empty());

    // No file: nothing found, nothing applied.
    let other = tmp.path().join("q");
    let mut store = Store::create(&other).unwrap();
    let a = defaults::apply(&mut store, &tmp.path().join("none.json"));
    assert!(!a.found && a.applied.is_empty() && a.skipped.is_empty());
}
