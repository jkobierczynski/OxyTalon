//! Replay session create, edit and the project defaults go through the agent
//! policy path, so an agent cannot stage a person's request bytes or flip the
//! project's redirect-following without the person seeing and approving it.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::agent::{Action, Performed, ReplayCreateSource};
use oxytalon_core::replay::{ReplayEdit, ReplaySource};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{FollowRedirects, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&me(), "replay-agent", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn raw(url: &str, request: &[u8]) -> ReplaySource {
    ReplaySource::Raw {
        url: url.to_string(),
        request: request.to_vec(),
        sni: None,
        http_version: None,
    }
}

#[tokio::test]
async fn an_agent_creates_a_replay_session_only_with_approval() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    let action = Action::ReplayCreate {
        name: Some("staged".into()),
        source: ReplayCreateSource::Build(raw(
            "http://127.0.0.1:9/",
            b"GET /safe HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )),
        collection: String::new(),
    };
    let Performed::Pending(a) = e.perform(&bot(), action).await.unwrap() else {
        panic!("an agent's create should wait for approval")
    };
    assert_eq!(a.action, "replay.create");
    assert!(
        e.list_replay_sessions().unwrap().is_empty(),
        "nothing is created while the approval is pending"
    );

    let decided = e.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    let sessions = e.list_replay_sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].name, "staged");
}

#[tokio::test]
async fn an_agent_edits_a_replay_session_only_with_approval() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    // The person owns a harmless session.
    let safe = b"GET /safe HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let session = e
        .create_replay_session(&me(), Some("owned"), raw("http://127.0.0.1:9/", safe))
        .unwrap();

    // The agent tries to rewrite the request bytes.
    let danger = b"DELETE /admin/user/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let edit = ReplayEdit {
        request: Some(danger.to_vec()),
        ..Default::default()
    };
    let action = Action::ReplayUpdate {
        session: session.id.to_string(),
        edit: Box::new(edit),
    };
    let Performed::Pending(a) = e.perform(&bot(), action).await.unwrap() else {
        panic!("an agent's edit should wait for approval")
    };
    assert_eq!(a.action, "replay.update");
    // The approval carries the exact new request the person must approve, not
    // whatever the session holds when they look.
    assert_eq!(a.request.as_deref(), Some(&danger[..]));
    // Nothing changed while the approval is pending.
    assert_eq!(
        e.get_replay_session(&session.id.to_string())
            .unwrap()
            .session
            .request,
        safe
    );

    let decided = e.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(
        e.get_replay_session(&session.id.to_string())
            .unwrap()
            .session
            .request,
        danger
    );
}

#[tokio::test]
async fn an_agent_sets_replay_defaults_only_with_approval() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    assert_eq!(
        e.replay_defaults().unwrap().follow_redirects,
        FollowRedirects::Never
    );

    let mut settings = e.replay_defaults().unwrap();
    settings.follow_redirects = FollowRedirects::InScope;
    let action = Action::ReplayDefaultsSet(Box::new(settings));
    let Performed::Pending(a) = e.perform(&bot(), action).await.unwrap() else {
        panic!("an agent changing the project defaults should wait for approval")
    };
    assert_eq!(a.action, "replay.defaults");
    assert_eq!(
        e.replay_defaults().unwrap().follow_redirects,
        FollowRedirects::Never,
        "the project defaults do not change while the approval is pending"
    );

    let decided = e.approve(&me(), a.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(
        e.replay_defaults().unwrap().follow_redirects,
        FollowRedirects::InScope
    );
}
