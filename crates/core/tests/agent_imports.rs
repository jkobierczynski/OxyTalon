//! An agent misled by a target's text must not read the tester's files
//! through the API import: a file outside the folder a person opened waits
//! for approval, in every mode.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::agent::{Approval, Outcome, Performed, PolicyMode};
use oxytalon_core::import::ImportSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

const API: &str = r#"{"openapi":"3.0.0","info":{"title":"Inner","version":"1"},
"servers":[{"url":"http://8.8.8.8"}],"paths":{"/hidden-route":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn agent() -> Origin {
    Origin::Agent("bot".into())
}

fn engine(dir: &Path, mode: PolicyMode) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    e.set_agent_policy(&me(), Some(mode), Some(1000)).unwrap();
    e
}

fn spec(dry_run: bool) -> ImportSpec {
    ImportSpec {
        data: API.as_bytes().to_vec(),
        name: "inner.json".into(),
        dry_run,
        ..Default::default()
    }
}

fn pending(p: Performed) -> Approval {
    match p {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    }
}

async fn import(e: &Arc<Engine>, who: Origin, files: &[&str], dry_run: bool) -> Performed {
    let files = files.iter().map(|f| f.to_string()).collect();
    e.import_api_from(&who, spec(dry_run), files).await.unwrap()
}

#[tokio::test]
async fn a_file_outside_the_folder_waits_for_a_person_in_every_mode() {
    for mode in [PolicyMode::Ask, PolicyMode::Auto] {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(dir.path(), mode);
        // A preview tells as much about the file as an import does.
        for dry_run in [true, false] {
            let a = pending(import(&e, agent(), &["/home/me/inner.json"], dry_run).await);
            assert_eq!(a.action, "api.import");
            assert!(a.summary.contains("/home/me/inner.json"), "{}", a.summary);
            // Nothing of the contents reaches the agent before the decision.
            let shown = serde_json::to_string(&a).unwrap();
            assert!(!shown.contains("hidden-route"), "{shown}");
        }
        assert!(e.imports().unwrap().is_empty(), "nothing is imported yet");
        let id = e.approvals(true)[0].id;
        e.approve(&me(), id).await.unwrap();
    }
}

#[tokio::test]
async fn only_a_person_opens_a_folder_and_only_that_folder_is_free() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), PolicyMode::Auto);
    let err = e
        .set_agent_import_dir(&agent(), Some("/home/me"))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(e.set_agent_import_dir(&me(), Some("/")).is_err());

    e.set_agent_import_dir(&me(), Some("/home/me/apis"))
        .unwrap();
    let free = import(&e, agent(), &["/home/me/apis/a.json"], false).await;
    assert!(matches!(free, Performed::Done(Outcome::Imported(_))));
    for files in [
        &["/home/me/apis-old/a.json"][..],
        &["/home/me/apis/../.env"],
        // One file inside does not cover the other.
        &["/home/me/apis/a.json", "/home/me/.env"],
    ] {
        pending(import(&e, agent(), files, true).await);
    }
    // A person, and text the agent already has, are not asked about.
    let mine = import(&e, me(), &["/home/me/inner.json"], true).await;
    assert!(matches!(mine, Performed::Done(_)));
    assert!(matches!(
        import(&e, agent(), &[], true).await,
        Performed::Done(_)
    ));

    // Changing the mode keeps the folder; closing it asks again.
    let p = e
        .set_agent_policy(&me(), Some(PolicyMode::Ask), None)
        .unwrap();
    assert_eq!(p.policy.import_dir.as_deref(), Some("/home/me/apis"));
    e.set_agent_import_dir(&me(), None).unwrap();
    pending(import(&e, agent(), &["/home/me/apis/a.json"], true).await);
}
