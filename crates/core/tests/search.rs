//! Global search: one search finds a value in every kind of thing the
//! project holds, says where, follows its cursor to the end, merges
//! repeats, narrows by kind, host and filter, never shows the credentials
//! the project keeps for itself, remembers people's searches only, and
//! raises alerts for new matches of saved searches, which agents cannot
//! change.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::replay::ReplaySource;
use oxytalon_core::search::{
    AlertSelection, GlobalSearchReq, Item, SaveSearchReq, SearchAlertsReq,
};
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::{FlowMark, NewOrganizerItem, Store};
use oxytalon_workflow::Workflow;
use serde_json::{Value, json};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn agent() -> Origin {
    Origin::Agent("bot".into())
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn msg(head: &str, body: &[u8]) -> CapturedMessage {
    CapturedMessage {
        head: head.replace('\n', "\r\n").into_bytes(),
        body: body.to_vec(),
        body_truncated: false,
        trailers: Vec::new(),
    }
}

fn flow(host: &str, target: &str, request: CapturedMessage, response: CapturedMessage) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: String::from_utf8_lossy(&request.head)
            .split(' ')
            .next()
            .unwrap()
            .into(),
        target: target.into(),
        request,
        response: Some(response),
        status: Some(200),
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

fn get(host: &str, target: &str, extra: &str, body: &[u8]) -> NewFlow {
    flow(
        host,
        target,
        msg(
            &format!("GET {target} HTTP/1.1\nHost: {host}\n{extra}\n"),
            b"",
        ),
        msg("HTTP/1.1 200 OK\nContent-Type: text/plain\n\n", body),
    )
}

fn req(v: Value) -> GlobalSearchReq {
    serde_json::from_value(v).unwrap()
}

/// Every result, with calls as short as they can be.
fn all(e: &Engine, search: Value) -> Vec<Item> {
    let mut r = req(json!({"search": search, "budget_ms": 1, "no_history": true}));
    let mut out: Vec<Item> = Vec::new();
    for _ in 0..10_000 {
        let reply = e.global_search(&me(), &r).unwrap();
        for i in reply.items {
            match out.iter_mut().find(|o| o.key == i.key) {
                Some(o) => o.count += i.count,
                None => out.push(i),
            }
        }
        if reply.done {
            assert!(reply.next.is_none());
            // A filter the database decides leaves rows out unread.
            assert!(reply.scanned <= reply.total);
            return out;
        }
        r.cursor = reply.next;
    }
    panic!("the search does not end");
}

fn kinds(items: &[Item]) -> Vec<&str> {
    let mut k: Vec<&str> = items.iter().map(|i| i.kind).collect();
    k.sort_unstable();
    k.dedup();
    k
}

#[test]
fn one_search_finds_every_kind_of_thing() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let add = |f: NewFlow| e.record_flow(f).unwrap().0;
    // {"alg":"none"} . {"sub":"needle"}
    let jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJuZWVkbGUifQ.";
    let url = add(get("a.test", "/needle/list?x=1", "", b""));
    let other = add(flow(
        "b.test",
        "/post?q=%6eeedle",
        msg(
            &format!(
                "POST /post?q=%6eeedle HTTP/1.1\nHost: b.test\nX-Trace: needle\nCookie: a=1; sid=needle\nAuthorization: Bearer {jwt}\nContent-Type: application/json\n\n"
            ),
            br#"{"user":{"name":"needle"}}"#,
        ),
        msg(
            "HTTP/1.1 200 OK\nContent-Type: application/octet-stream\nSet-Cookie: t=needle; Path=/\n\n",
            b"\x00\xffneedle\x01",
        ),
    ));
    let mark = FlowMark {
        comment: Some("a needle here".into()),
        highlight: None,
    };
    e.mark_flows(&me(), &[url], &mark).unwrap();
    e.save_workflow(
        &me(),
        &Workflow::from_json(
            br#"{"name":"w1","description":"needle","steps":[{"op":"output","value":"x"}]}"#,
        )
        .unwrap(),
    )
    .unwrap();
    e.create_replay_session(&me(), Some("needle-session"), ReplaySource::Flow(url))
        .unwrap();
    e.organizer_save(
        &me(),
        &NewOrganizerItem {
            flow_id: Some(url),
            note: Some("needle note".into()),
            ..Default::default()
        },
    )
    .unwrap();

    let items = all(&e, json!({"text": "NEEDLE"}));
    let found = kinds(&items);
    for k in [
        "url",
        "header",
        "parameter",
        "cookie",
        "request",
        "response",
        "comment",
        "workflow",
        "organizer",
        "replay",
    ] {
        assert!(found.contains(&k), "{k} is missing from {found:?}");
    }
    let of = |k: &str| items.iter().filter(|i| i.kind == k).collect::<Vec<_>>();
    let cookies: Vec<&str> = of("cookie")
        .iter()
        .map(|i| i.matches[0].field.as_str())
        .collect();
    for c in [
        "Cookie: sid",
        "Set-Cookie: t",
        "Authorization (JWT decoded)",
    ] {
        assert!(cookies.contains(&c), "{c}: {cookies:?}");
    }
    let params: Vec<&str> = of("parameter")
        .iter()
        .map(|i| i.matches[0].field.as_str())
        .collect();
    assert!(
        params.contains(&"query q") && params.contains(&"json user.name"),
        "{params:?}"
    );
    // The percent-encoded name is found in the URL as well.
    assert_eq!(of("url").len(), 2);
    let r = of("response")[0];
    assert_eq!(r.target["id"], other);
    assert_eq!(
        (r.matches[0].offset, r.matches[0].before.as_str()),
        (2, "\\x00\\xff")
    );

    // Bytes, patterns, case, kinds, host and filter.
    let hex = all(&e, json!({"text": "00 ff 6e ??", "mode": "hex"}));
    assert_eq!((hex.len(), hex[0].kind), (1, "response"));
    assert!(all(&e, json!({"text": "NEEDLE", "case_sensitive": true})).is_empty());
    let re = all(
        &e,
        json!({"text": "sid=n\\w+", "mode": "regex", "kinds": ["cookie"]}),
    );
    assert_eq!(
        (re.len(), re[0].matches[0].text.as_str()),
        (1, "sid=needle")
    );
    let host = all(
        &e,
        json!({"text": "needle", "host": "A.te", "kinds": ["url", "header"]}),
    );
    assert_eq!(host.len(), 1);
    // One filter SQL decides alone and one asked per flow agree.
    for f in ["host:b.test", "host:b.test AND req.body~~\"needle\""] {
        let q = all(
            &e,
            json!({"text": "needle", "filter": f, "kinds": ["url", "comment"]}),
        );
        assert_eq!(
            (q.len(), q[0].target["id"].as_i64()),
            (1, Some(other)),
            "{f}"
        );
    }
    for bad in [
        json!({"text": ""}),
        json!({"text": "x*", "mode": "regex"}),
        json!({"text": "x", "kinds": ["nope"]}),
        json!({"text": "x", "filter": "((("}),
    ] {
        let err = e
            .global_search(&me(), &req(json!({"search": bad})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{bad}");
    }
}

#[test]
fn repeats_are_one_result_and_kinds_stop_at_their_limit() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for i in 0..120 {
        e.record_flow(get(
            "a.test",
            &format!("/p{i}"),
            "X-Env: staging\n",
            b"same page",
        ))
        .unwrap();
    }
    let items = all(&e, json!({"text": "staging"}));
    assert_eq!(
        (items.len(), items[0].kind, items[0].count),
        (1, "header", 120)
    );
    // The newest is the one opened.
    assert_eq!(items[0].target["id"], 120);
    // One page's text on 120 URLs is 120 results.
    let r = e
        .global_search(
            &me(),
            &req(json!({"search": {"text": "same page"}, "per_kind": 7})),
        )
        .unwrap();
    assert_eq!(
        (r.items.len(), r.limited.as_slice()),
        (7, &["response".to_string()][..])
    );
    assert!(r.done);
}

#[test]
fn stored_credentials_are_never_searched() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.change_session(&me(), "alice", SessionChange::Create)
        .unwrap();
    let secret = SessionChange::SetSecret {
        name: "token".into(),
        value: Some("sup3r-s3cret-value".into()),
    };
    e.change_session(&me(), "alice", secret).unwrap();
    assert!(all(&e, json!({"text": "sup3r-s3cret"})).is_empty());
}

#[test]
fn people_have_a_history_and_agents_leave_none() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(get("a.test", "/x", "", b"")).unwrap();
    let r = req(json!({"search": {"text": "a.test"}}));
    e.global_search(&agent(), &r).unwrap();
    assert_eq!(e.search_history_json().unwrap()["history"], json!([]));
    e.global_search(&me(), &r).unwrap();
    e.global_search(&me(), &r).unwrap();
    let h = e.search_history_json().unwrap();
    assert_eq!(h["history"].as_array().unwrap().len(), 1, "{h}");
    assert_eq!(h["history"][0]["results"], 1, "{h}");
    let err = e.clear_search_history(&agent(), &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    e.clear_search_history(&me(), &[]).unwrap();
    assert_eq!(e.search_history_json().unwrap()["history"], json!([]));
}

#[tokio::test]
async fn a_saved_search_alerts_on_new_matches_only() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(get("a.test", "/old-key", "", b"")).unwrap();
    let save: SaveSearchReq = serde_json::from_value(
        json!({"name": "keys", "search": {"text": "-key", "kinds": ["url"]}, "alert": true}),
    )
    .unwrap();
    let err = e.save_search(&agent(), &save).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let mut events = e.subscribe();
    let s = e.save_search(&me(), &save).unwrap();
    e.record_flow(get("a.test", "/new-key", "", b"")).unwrap();
    e.record_flow(get("a.test", "/new-key", "", b"")).unwrap();
    e.record_flow(get("a.test", "/other", "", b"")).unwrap();
    let new = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let EventKind::SearchAlert { search_id, new, .. } =
                &events.recv().await.unwrap().kind
            {
                assert_eq!(*search_id, s.id);
                return *new;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(new, 1);
    let list = |unseen| {
        e.search_alerts_json(&SearchAlertsReq {
            unseen,
            ..Default::default()
        })
        .unwrap()
    };
    let a = list(true);
    assert_eq!(a["alerts"].as_array().unwrap().len(), 1, "{a}");
    assert_eq!(a["alerts"][0]["item"]["kind"], "url", "{a}");
    assert!(
        a["alerts"][0]["item"]["title"]
            .as_str()
            .unwrap()
            .contains("/new-key"),
        "{a}"
    );
    let every = AlertSelection::default();
    let err = e
        .resolve_search_alerts(&agent(), &every, false)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    e.resolve_search_alerts(&me(), &every, false).unwrap();
    assert_eq!(list(true)["alerts"], json!([]));
    e.delete_saved_search(&me(), s.id).unwrap();
    assert_eq!(list(false)["alerts"], json!([]));
    let audit = e.audit(50).unwrap();
    for op in ["search.save", "search.delete"] {
        assert!(audit.iter().any(|x| x.action == op), "{op}");
    }
}
