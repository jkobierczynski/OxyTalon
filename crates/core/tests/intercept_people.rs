//! Intercept per person: each has a switch and a queue of their own, holding
//! a request stops nobody else, and nobody below the lead decides for others.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::accounts::Role as Listed;
use oxytalon_core::agent::{Action, PolicyMode};
use oxytalon_core::intercept_rules::OnStart;
use oxytalon_core::{Engine, InterceptSettings, Whose};
use oxytalon_model::{ErrorCode, Origin, Role};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::listener_people::{ACCOUNTS, LOCAL, member, open, origin, owner, paths, team};

const DENIED: ErrorCode = ErrorCode::PermissionDenied;

fn on(filter: Option<&str>) -> InterceptSettings {
    InterceptSettings {
        enabled: true,
        filter: filter.map(str::to_string),
        ..Default::default()
    }
}

/// The proxies of the owner, tom and bob, with the origin behind them.
struct Lab {
    shared: SocketAddr,
    tom: SocketAddr,
    bob: SocketAddr,
    site: SocketAddr,
}

async fn lab(e: &Arc<Engine>) -> Lab {
    let at = LOCAL.parse().unwrap();
    let bob = member("bob", Role::Tester);
    Lab {
        shared: e.start_proxy(&owner(), at, false).await.unwrap(),
        tom: e.start_proxy(&tom(), at, false).await.unwrap(),
        bob: e.start_proxy(&bob, at, false).await.unwrap(),
        site: origin().await,
    }
}

fn tom() -> Origin {
    member("tom", Role::Tester)
}

/// Send a request for `path` without waiting for its answer.
async fn send(proxy: SocketAddr, site: SocketAddr, path: &str) -> TcpStream {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://{site}{path} HTTP/1.1\r\nHost: {site}\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    c
}

/// The first line of the answer.
async fn answer(mut c: TcpStream) -> String {
    let mut b = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut b))
        .await
        .expect("no answer: is it held?")
        .unwrap();
    let text = String::from_utf8_lossy(&b[..n]).into_owned();
    text.lines().next().unwrap_or_default().to_string()
}

/// The id of what `person` has held, once it is there.
async fn held(e: &Engine, path: &str) -> u64 {
    for _ in 0..400 {
        if let Some(i) = e.intercepted().iter().find(|i| i.target.ends_with(path)) {
            return i.id;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{path} is not held");
}

#[tokio::test(flavor = "multi_thread")]
async fn holding_a_request_stops_nobody_else() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let l = lab(&e).await;
    e.set_intercept(&tom(), on(None)).unwrap();
    assert!(!e.intercept_settings().enabled);

    let toms = send(l.tom, l.site, "/tom").await;
    let id = held(&e, "/tom").await;
    for (at, path) in [(l.shared, "/shared"), (l.bob, "/bob")] {
        let line = answer(send(at, l.site, path).await).await;
        assert!(line.contains("200"), "{path}: {line}");
    }
    // Everybody sees whose it is; asked for their own, each gets their own.
    let of = |a: &Origin, w: Whose<'_>| {
        let items = e.intercepted_of(a, w).unwrap();
        items.into_iter().map(|i| i.id).collect::<Vec<_>>()
    };
    let bob = member("bob", Role::Tester);
    assert_eq!(of(&tom(), Whose::Caller), [id]);
    assert_eq!(
        of(&member("vera", Role::Viewer), Whose::Person("tom")),
        [id]
    );
    assert!(of(&bob, Whose::Caller).is_empty());
    assert!(of(&owner(), Whose::Caller).is_empty());

    // Switched off by its owner, the queue of the other one stays.
    e.set_intercept(&bob, on(None)).unwrap();
    let bobs = send(l.bob, l.site, "/bob-2").await;
    held(&e, "/bob-2").await;
    e.set_intercept(&tom(), InterceptSettings::default())
        .unwrap();
    assert!(answer(toms).await.contains("200"));
    assert_eq!(e.intercepted().len(), 1);

    // A daemon that stops lets everything go.
    e.drain_intercept(&Origin::System).await;
    assert!(answer(bobs).await.contains("200"));
    assert_eq!(paths(&e, 4, "person:bob").await, ["/bob", "/bob-2"]);
    e.stop_proxy(&owner()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_below_the_lead_decides_for_others() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let l = lab(&e).await;
    let (bob, lead) = (member("bob", Role::Tester), member("lea", Role::Lead));
    e.set_intercept(&tom(), on(None)).unwrap();
    e.set_intercept(&bob, on(None)).unwrap();
    e.set_intercept(&owner(), on(None)).unwrap();
    let toms = send(l.tom, l.site, "/tom").await;
    let id = held(&e, "/tom").await;
    let shared = send(l.shared, l.site, "/shared").await;
    let shared_id = held(&e, "/shared").await;
    let bobs = send(l.bob, l.site, "/bob").await;
    let bobs_id = held(&e, "/bob").await;

    let off = InterceptSettings::default;
    let viewer = member("tom", Role::Viewer);
    for (who, of, id) in [
        (&bob, Whose::Person("tom"), id),
        (&tom(), Whose::Shared, shared_id),
        // The role of the call counts, also for what is theirs.
        (&viewer, Whose::Caller, id),
    ] {
        let no = e.set_intercept_of(who, of, off()).unwrap_err();
        assert_eq!(no.code, DENIED, "{who:?} {of:?}");
        let no = e.forward_intercepted(who, id, None, false).unwrap_err();
        assert_eq!(no.code, DENIED, "{who:?} {of:?}");
        let no = e.drop_intercepted(who, id).unwrap_err();
        assert_eq!(no.code, DENIED, "{who:?} {of:?}");
    }
    // One of others among them, and none is let go, whatever the order.
    for ids in [[bobs_id, id], [id, bobs_id]] {
        let no = e.release_intercepted(&bob, &ids, false).unwrap_err();
        assert_eq!(no.code, DENIED);
    }
    // A name that has no listener has no Intercept either.
    let no = e.set_intercept_of(&lead, Whose::Person("eve"), on(None));
    assert!(no.is_err());
    assert_eq!(e.intercepted().len(), 3);

    // An agent has the shared one; what a person holds is refused at once,
    // not put before somebody to approve.
    let agent = Origin::Agent("ai".into());
    e.set_agent_policy(&owner(), Some(PolicyMode::Ask), None)
        .unwrap();
    let ask = [
        Action::InterceptDrop { id },
        Action::InterceptRelease {
            ids: vec![shared_id, id],
            drop: false,
        },
    ];
    for a in ask {
        let no = e.perform(&agent, a).await.unwrap_err();
        assert_eq!(no.code, DENIED);
    }
    let no = e.set_intercept_of(&agent, Whose::Person("tom"), off());
    assert_eq!(no.unwrap_err().code, DENIED);
    assert!(e.approvals(false).is_empty());
    assert_eq!(e.intercepted().len(), 3);

    // A lead may, and the log says whose it was.
    e.drop_intercepted(&lead, id).unwrap();
    let line = answer(toms).await;
    assert!(!line.contains("200"), "{line}");
    let log = e.audit(50).unwrap();
    let entry = log.iter().find(|l| l.action == "intercept.drop").unwrap();
    assert_eq!(entry.args["person"], "tom");
    e.set_intercept_of(&lead, Whose::Person("bob"), off())
        .unwrap();
    assert!(answer(bobs).await.contains("200"));
    e.stop_proxy(&owner()).await.unwrap();
    assert!(answer(shared).await.contains("200"));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_somebody_gone_had_held_is_never_sent() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    type Change = fn(&Engine);
    let changes: [(&str, Change); 2] = [
        ("a viewer now", |e| {
            e.allow_account(&owner(), ACCOUNTS[0], Listed::Viewer, "tom")
                .unwrap();
        }),
        ("removed", |e| {
            e.remove_account(&owner(), ACCOUNTS[0]).unwrap();
        }),
    ];
    let site = origin().await;
    for (what, change) in changes {
        e.allow_account(&owner(), ACCOUNTS[0], Listed::Tester, "tom")
            .unwrap();
        let at = LOCAL.parse().unwrap();
        let toms = e.start_proxy(&tom(), at, false).await.unwrap();
        e.set_intercept(&tom(), on(None)).unwrap();
        let c = send(toms, site, "/gone").await;
        held(&e, "/gone").await;
        change(&e);
        assert!(e.intercepted().is_empty(), "{what}");
        let mut all = Vec::new();
        let mut c = c;
        let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut all)).await;
        assert!(!String::from_utf8_lossy(&all).contains("200 OK"), "{what}");
        assert!(e.set_intercept(&tom(), on(None)).is_err(), "{what}");
    }
    let answered = e.query_flows("status:200", 10, None, false).unwrap();
    assert!(answered.flows.is_empty());
    // Nor is their switch on again when they come back.
    e.allow_account(&owner(), ACCOUNTS[0], Listed::Tester, "tom")
        .unwrap();
    let (_, s) = e.intercept_settings_of(&tom(), Whose::Caller).unwrap();
    assert!(!s.enabled);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_proxy_and_a_new_start_are_per_person() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let l = lab(&e).await;
    let bob = member("bob", Role::Tester);
    e.set_intercept(&tom(), on(Some("path:/tom"))).unwrap();
    e.set_intercept(&bob, on(None)).unwrap();
    let toms = send(l.tom, l.site, "/tom").await;
    held(&e, "/tom").await;
    let _bobs = send(l.bob, l.site, "/bob").await;
    let id = held(&e, "/bob").await;
    // Only what came through the stopped one goes on.
    e.stop_proxy(&tom()).await.unwrap();
    assert!(answer(toms).await.contains("200"));
    assert_eq!(e.intercepted().len(), 1);
    e.drop_intercepted(&bob, id).unwrap();

    let mut rules = e.intercept_rules().unwrap().rules;
    rules.on_start = OnStart::Restore;
    e.set_intercept_rules(&owner(), rules).unwrap();
    e.drain_intercept(&Origin::System).await;
    e.stop_proxy_of(&owner(), Whose::Person("bob"))
        .await
        .unwrap();
    e.stop_proxy(&owner()).await.unwrap();
    crate::hooks::closed(e, dir.path()).await;
    let e = open(dir.path());
    let (_, s) = e.intercept_settings_of(&tom(), Whose::Caller).unwrap();
    assert_eq!((s.enabled, s.filter.as_deref()), (true, Some("path:/tom")));
    assert!(!e.intercept_settings().enabled);
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_know_whose_traffic_it_is_before_it_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let e = team(dir.path());
    let l = lab(&e).await;
    e.set_intercept(&owner(), on(Some("person:*"))).unwrap();
    e.set_intercept(&tom(), on(Some("person:tom"))).unwrap();
    // No person, so the shared one does not hold it.
    let line = answer(send(l.shared, l.site, "/shared").await).await;
    assert!(line.contains("200"), "{line}");
    let c = send(l.tom, l.site, "/tom").await;
    let id = held(&e, "/tom").await;
    e.forward_intercepted(&tom(), id, None, false).unwrap();
    assert!(answer(c).await.contains("200"));
    for of in [Whose::Shared, Whose::Person("tom"), Whose::Person("bob")] {
        let _ = e.stop_proxy_of(&owner(), of).await;
    }
}
