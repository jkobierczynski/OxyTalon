//! What goes on in the server, for the Logger: every call by an agent, with
//! no credential in it, and nothing of what people only read.

use oxytalon_core::EventKind;
use oxytalon_core::activity::{AgentCall, DETAIL_MAX};
use oxytalon_core::logger::TimelineFilter;
use oxytalon_model::{Origin, Role};

use crate::listener_people::{member, owner, team};

fn calls(e: &oxytalon_core::Engine) -> Vec<(String, String, String)> {
    let f = TimelineFilter {
        kinds: vec!["call".into()],
        ..Default::default()
    };
    let page = e.timeline(&f).unwrap();
    page.entries
        .into_iter()
        .map(|e| (e.actor.unwrap_or_default(), e.result, e.summary))
        .collect()
}

fn call(args: &str, result: &str, error: &str) -> AgentCall {
    AgentCall {
        tool: "flows_query".into(),
        args: args.into(),
        result: result.into(),
        error: error.into(),
        duration_ms: 3,
    }
}

#[test]
fn every_call_of_an_agent_is_kept_and_told_live() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(&dir.path().join("p"));
    let mut events = e.subscribe();
    let agent = Origin::Agent("tom/strata".into());

    e.agent_called(&agent, call(r#"{"limit":5}"#, "ok", ""))
        .unwrap();
    let told = std::iter::from_fn(|| events.try_recv().ok())
        .find_map(|ev| match ev.kind {
            EventKind::ServerActivity { kind, name, .. } => Some((ev.actor, kind, name)),
            _ => None,
        })
        .expect("an event");
    let want = ("agent:tom/strata".to_string(), "call", "flows_query".into());
    assert_eq!(told, want);

    // A result nobody knows is no good one, and why comes first.
    e.agent_called(&agent, call("{}", "all fine", "no such flow"))
        .unwrap();
    // People's own reads are not kept, whatever client asks.
    for who in [owner(), member("bob", Role::Lead), Origin::System] {
        e.agent_called(&who, call("{}", "ok", "")).unwrap();
    }
    let all = calls(&e);
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].1, "failed");
    assert!(all[0].2.contains("no such flow | {}"), "{all:?}");
    assert_eq!(all[1].2, r#"flows_query {"limit":5}"#);
}

/// Everybody of the team reads this, and an agent writes it.
#[test]
fn what_an_agent_writes_is_cut_shown_and_without_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(&dir.path().join("p"));
    let agent = Origin::Agent("a".into());
    let secret = "S3cretAbc1defGhi2";
    let args = format!(r#"{{"request":"GET / HTTP/1.1\r\nAuthorization: Bearer {secret}\r\n"}}"#);
    e.agent_called(&agent, call(&args, "ok", "")).unwrap();
    let error = format!("refused: Bearer {secret}");
    e.agent_called(&agent, call("{}", "conflict", &error))
        .unwrap();
    // Where the text is cut, no half of a credential is left either.
    e.agent_called(&agent, call(&"x ".repeat(40_000), "ok", ""))
        .unwrap();
    e.agent_called(&agent, call("a\u{202e}b\u{1b}[2J", "ok", ""))
        .unwrap();
    let all = calls(&e);
    assert_eq!(all.len(), 4);
    for (_, _, text) in &all {
        assert!(!text.contains(secret), "{text}");
        assert!(text.chars().count() < DETAIL_MAX + 50, "{}", text.len());
        assert!(!text.contains(['\u{202e}', '\u{1b}']), "{text:?}");
    }
}
