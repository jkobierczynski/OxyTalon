//! Agents of people: an agent that works for a person may do what they may
//! do and nothing more, and they or a lead decide on what it asks for.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::accounts::Role as Listed;
use oxytalon_core::agent::{Action, Approval, ApprovalState, Outcome, Performed, PolicyMode};
use oxytalon_core::import::ImportSpec;
use oxytalon_core::replay::ReplaySource;
use oxytalon_core::{Engine, InterceptSettings, Whose};
use oxytalon_model::{ErrorCode, Origin, Role};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::listener_people::{ACCOUNTS, LOCAL, member, open, origin, owner, team};

const DENIED: ErrorCode = ErrorCode::PermissionDenied;

fn claude() -> Origin {
    Origin::agent_of("tom", "claude")
}

fn people() -> [Origin; 3] {
    [
        ("tom", Role::Tester),
        ("bob", Role::Tester),
        ("lea", Role::Lead),
    ]
    .map(|(n, r)| member(n, r))
}

fn policy(e: &Engine, mode: PolicyMode) {
    e.set_agent_policy(&owner(), Some(mode), Some(100_000))
        .unwrap();
}

/// A session to delete, which always asks.
fn delete(e: &Engine, name: &str) -> Action {
    let source = ReplaySource::Raw {
        url: "http://127.0.0.1:1".into(),
        request: b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
        sni: None,
        http_version: None,
    };
    let s = e
        .create_replay_session(&owner(), Some(name), source)
        .unwrap();
    Action::ReplayDelete {
        session: s.id.to_string(),
    }
}

fn module(enabled: bool) -> Action {
    Action::ModuleSet {
        id: "discover".into(),
        enabled,
    }
}

async fn held(e: &Arc<Engine>, who: &Origin, action: Action) -> Approval {
    match e.perform(who, action).await.unwrap() {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    }
}

fn sessions(e: &Engine) -> usize {
    e.list_replay_sessions().unwrap().len()
}

#[tokio::test]
async fn an_agent_may_what_its_person_may_and_no_more() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    for mode in [PolicyMode::Auto, PolicyMode::Ask] {
        policy(&e, mode);
        // A tester switches no modules, so their agent does not even ask.
        let no = e.perform(&claude(), module(true)).await.unwrap_err();
        assert_eq!(no.code, DENIED);
        assert!(no.message.contains("tom, a tester"), "{no}");
        // Nor do the agents of somebody who is not on the list.
        let a = delete(&e, &format!("{mode:?}"));
        for stranger in ["eve", "", "TOM"] {
            let who = Origin::agent_of(stranger, "claude");
            let no = e.perform(&who, a.clone()).await.unwrap_err();
            assert_eq!(no.code, DENIED, "{stranger}");
        }
    }
    assert!(e.approvals(false).is_empty());

    // As a lead's it does; as a viewer's it does nothing.
    policy(&e, PolicyMode::Ask);
    let tom_is = |role| e.allow_account(&owner(), ACCOUNTS[0], role, "tom").unwrap();
    tom_is(Listed::Lead);
    held(&e, &claude(), module(true)).await;
    tom_is(Listed::Viewer);
    let no = e.perform(&claude(), delete(&e, "v")).await.unwrap_err();
    assert_eq!(no.code, DENIED);
}

#[tokio::test]
async fn its_person_or_a_lead_decides() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    policy(&e, PolicyMode::Auto);
    let [tom, bob, lead] = people();
    let projects = Origin::Agent("claude".into());

    let one = held(&e, &claude(), delete(&e, "one")).await;
    let two = held(&e, &claude(), delete(&e, "two")).await;
    let of_project = held(&e, &projects, delete(&e, "three")).await;
    let of_bob = Origin::agent_of("bob", "claude");
    for (who, a) in [
        (&bob, &one),
        (&tom, &of_project),
        (&member("tom", Role::Viewer), &one),
        // No agent decides, least of all the one that asks.
        (&claude(), &one),
        (&of_bob, &one),
        (&projects, &of_project),
    ] {
        let no = e.approve(who, a.id).await.unwrap_err();
        assert_eq!(no.code, DENIED, "{who:?} {}", a.id);
        assert_eq!(e.reject(who, a.id, "no").unwrap_err().code, DENIED);
    }
    assert_eq!(sessions(&e), 3);
    assert_eq!(e.approvals(true).len(), 3);

    e.approve(&tom, one.id).await.unwrap();
    e.reject(&tom, two.id, "keep it").unwrap();
    e.approve(&lead, of_project.id).await.unwrap();
    assert_eq!(sessions(&e), 1);
    // The log says who asked and who said yes.
    let log = e.audit(100).unwrap();
    let by = |action: &str| {
        let who = log.iter().filter(|l| l.action == action);
        who.map(|l| l.actor.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(by("approval.approve"), ["user:tom", "user:lea"]);
    assert_eq!(by("approval.reject"), ["user:tom"]);
    assert_eq!(by("replay.delete"), ["agent:tom/claude", "agent:claude"]);
}

/// What an agent asked for while its person had more rights does not wait
/// for somebody to say yes to it later.
#[tokio::test]
async fn what_its_person_lost_ends() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    policy(&e, PolicyMode::Ask);
    let tom_is = |role| e.allow_account(&owner(), ACCOUNTS[0], role, "tom").unwrap();
    let state = |a: &Approval| e.approval(a.id).unwrap().state;

    tom_is(Listed::Lead);
    let switch = held(&e, &claude(), module(true)).await;
    let gone = held(&e, &claude(), delete(&e, "one")).await;
    let bobs = Origin::agent_of("bob", "claude");
    let bobs = held(&e, &bobs, delete(&e, "two")).await;
    tom_is(Listed::Tester);
    assert_eq!(state(&switch), ApprovalState::Rejected);
    assert_eq!(state(&gone), ApprovalState::Pending);
    e.remove_account(&owner(), ACCOUNTS[0]).unwrap();
    assert_eq!(state(&gone), ApprovalState::Rejected);
    assert_eq!(state(&bobs), ApprovalState::Pending);
    assert!(e.approve(&owner(), gone.id).await.is_err());
    assert_eq!(sessions(&e), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_of_an_agent_ends_with_its_person() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    policy(&e, PolicyMode::Auto);
    let site = origin().await;
    let start = async |name: &str| {
        let who = Origin::agent_of(name, "claude");
        let action = Action::FuzzStart(Box::new(crate::jobs::long_fuzz(site.port())));
        match e.perform(&who, action).await.unwrap() {
            Performed::Done(Outcome::Job(j)) => j.id,
            other => panic!("{other:?}"),
        }
    };
    let (toms, bobs) = (start("tom").await, start("bob").await);
    e.allow_account(&owner(), ACCOUNTS[0], Listed::Viewer, "tom")
        .unwrap();
    let live = |id| oxytalon_store::job_state_live(&e.get_job(id).unwrap().state);
    let mut ended = false;
    for _ in 0..400 {
        ended = !live(toms);
        if ended {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ended, "the job goes on");
    assert!(live(bobs));
    e.stop_agents(&owner(), "done").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn its_intercept_is_that_of_its_person() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    policy(&e, PolicyMode::Auto);
    let site = origin().await;
    let [tom, bob, _] = people();
    let on = InterceptSettings {
        enabled: true,
        ..Default::default()
    };
    let mut open = Vec::new();
    for (who, path) in [(&tom, "/tom"), (&bob, "/bob"), (&owner(), "/shared")] {
        let at = LOCAL.parse().unwrap();
        let proxy = e.start_proxy(who, at, false).await.unwrap();
        e.set_intercept(who, on.clone()).unwrap();
        let mut c = TcpStream::connect(proxy).await.unwrap();
        let req = format!("GET http://{site}{path} HTTP/1.1\r\nHost: {site}\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        open.push(c);
    }
    for _ in 0..400 {
        if e.intercepted().len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let id = |path: &str| {
        let all = e.intercepted();
        all.iter().find(|i| i.target.ends_with(path)).unwrap().id
    };
    let drop_it = |id| Action::InterceptDrop { id };
    for path in ["/bob", "/shared"] {
        let no = e.perform(&claude(), drop_it(id(path))).await.unwrap_err();
        assert_eq!(no.code, DENIED, "{path}");
    }
    // Nor has an agent of the project a say in what a person holds.
    let projects = Origin::Agent("claude".into());
    let no = e.perform(&projects, drop_it(id("/tom"))).await.unwrap_err();
    assert_eq!(no.code, DENIED);

    e.perform(&claude(), drop_it(id("/tom"))).await.unwrap();
    let mut b = [0u8; 256];
    let n = open[0].read(&mut b).await.unwrap();
    assert!(!String::from_utf8_lossy(&b[..n]).contains("200 OK"));
    // Its switch is theirs as well.
    let off = Action::InterceptSet(InterceptSettings::default());
    e.perform(&claude(), off).await.unwrap();
    let on = |w| e.intercept_settings_of(&owner(), w).unwrap().1.enabled;
    assert!(!on(Whose::Person("tom")));
    assert!(on(Whose::Person("bob")) && on(Whose::Shared));
    e.drain_intercept(&Origin::System).await;
    e.stop_proxy(&owner()).await.unwrap();
}

/// The folder a person opened for agents is one of the daemon's computer; the
/// agent of somebody else may name a file of the same path on theirs.
#[tokio::test]
async fn a_file_it_imports_always_waits() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    policy(&e, PolicyMode::Auto);
    let apis = if cfg!(windows) { "C:/apis" } else { "/apis" };
    e.set_agent_import_dir(&owner(), Some(apis)).unwrap();
    let spec = ImportSpec {
        data: br#"{"openapi":"3.0.0","info":{"title":"x","version":"1"},"servers":[{"url":"http://127.0.0.1"}],"paths":{"/a":{"get":{"responses":{}}}}}"#.to_vec(),
        name: "x.json".into(),
        dry_run: true,
        ..Default::default()
    };
    let files = vec![format!("{apis}/x.json")];
    let projects = Origin::Agent("claude".into());
    for (who, waits) in [(projects, false), (claude(), true)] {
        let r = e.import_api_from(&who, spec.clone(), files.clone()).await;
        let r = r.unwrap();
        assert_eq!(matches!(r, Performed::Pending(_)), waits, "{who}");
    }
}

/// An account of its own for the agent of a person: the list says whose it
/// is, and it leaves the list with them.
#[tokio::test]
async fn an_account_of_an_agent_goes_with_its_person() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let [of_tom, second] = ACCOUNTS;
    let who = |e: &Engine, account: &str| {
        let list = e.accounts();
        // Windows puts the computer's name in front.
        let short = |a: &str| a.rsplit('\\').next() == Some(account);
        let row = list.iter().find(|a| short(&a.account));
        row.map(|a| a.caller().to_string())
    };
    for nobody in ["eve", ""] {
        let no = e.allow_agent_of(&owner(), second, "claude", nobody);
        assert!(no.is_err(), "{nobody}");
    }
    let tester = &people()[0];
    let no = e.allow_agent_of(tester, second, "claude", "tom");
    assert_eq!(no.unwrap_err().code, DENIED);
    assert_eq!(who(&e, second).as_deref(), Some("user:bob"));

    e.allow_agent_of(&owner(), second, "claude", "tom").unwrap();
    assert_eq!(who(&e, second).as_deref(), Some("agent:tom/claude"));
    // An agent works for a person, not for another agent.
    let no = e.allow_agent_of(&owner(), of_tom, "x", "claude");
    assert!(no.is_err());
    // Allowed again without saying whose, it stays theirs; so it does when
    // they get another name.
    e.allow_account(&owner(), second, Listed::Agent, "claude")
        .unwrap();
    e.allow_account(&owner(), of_tom, Listed::Tester, "thomas")
        .unwrap();
    assert_eq!(who(&e, second).as_deref(), Some("agent:thomas/claude"));
    crate::hooks::closed(e, dir.path()).await;
    let e = open(dir.path());
    assert_eq!(who(&e, second).as_deref(), Some("agent:thomas/claude"));

    e.remove_account(&owner(), of_tom).unwrap();
    assert!(e.accounts().is_empty());
    let log = e.audit(10).unwrap();
    let last = log.iter().find(|l| l.action == "access.account.remove");
    assert!(format!("{:?}", last.unwrap().args).contains("claude"));
}
