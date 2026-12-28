//! Several people in one project: an approval is only good for the version
//! that was looked at, and what people have open is shown, never trusted.

use oxytalon_core::EventKind;
use oxytalon_core::agent::{Action, ApprovalState, Performed};
use oxytalon_highlight::Rule;
use oxytalon_model::{ErrorCode, Origin, Role};

use crate::listener_people::{member, owner, team};

fn rules(id: &str) -> Vec<Rule> {
    let mut r = oxytalon_highlight::defaults()[0].clone();
    r.id = id.into();
    vec![r]
}

/// An agent asked to replace the rules, a person changed them meanwhile, and
/// then somebody approves what the agent asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_does_not_undo_what_a_person_changed_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let agent = Origin::Agent("a".into());
    let ask = async |id: &str| {
        let asked = Action::HighlightRulesSet(rules(id));
        match e.perform(&agent, asked).await.unwrap() {
            Performed::Pending(a) => a.id,
            Performed::Done(_) => panic!("expected an approval"),
        }
    };
    let id = ask("agents").await;
    e.set_highlight_rules(&owner(), rules("persons")).unwrap();
    let refused = e.approve(&owner(), id).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::Conflict, "{refused}");
    assert!(refused.message.contains("stays pending"), "{refused}");
    assert_eq!(e.highlight_rules().unwrap().rules[0].id, "persons");
    assert_eq!(e.approval(id).unwrap().state, ApprovalState::Pending);

    // Asked again, with the newest version known, it goes.
    let id = ask("agents").await;
    e.approve(&owner(), id).await.unwrap();
    assert_eq!(e.highlight_rules().unwrap().rules[0].id, "agents");
}

#[tokio::test]
async fn only_people_have_something_open_and_only_so_much() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let ann = member("ann", Role::Viewer);
    let mut events = e.subscribe();
    let one = || vec!["replay:1".to_string()];
    e.set_open(&ann, "w1", one()).unwrap();
    assert!(matches!(
        events.recv().await.unwrap().kind,
        EventKind::OpenChanged
    ));
    // Said again, it is no news.
    e.set_open(&ann, "w1", one()).unwrap();
    assert!(events.try_recv().is_err());

    let agent = Origin::Agent("a".into());
    let r = e.set_open(&agent, "w", one()).unwrap_err();
    assert_eq!(r.code, ErrorCode::PermissionDenied);
    for things in [
        vec![String::new()],
        vec!["x".repeat(201)],
        vec!["a\nb".into()],
        (0..17).map(|i| format!("note:{i}")).collect(),
    ] {
        let r = e.set_open(&ann, "w1", things).unwrap_err();
        assert_eq!(r.code, ErrorCode::InvalidArgument);
    }
    assert!(e.set_open(&ann, "", one()).is_err());
    assert_eq!(e.open_now().len(), 1);
    assert_eq!(e.open_now()[0].things, one());
    e.set_open(&ann, "w1", Vec::new()).unwrap();
    assert!(e.open_now().is_empty());
}
