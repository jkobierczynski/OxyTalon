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

fn in_scope(e: &Engine, host: &str) {
    let scope = serde_json::from_value(json!({"allow": [{"host": host}]}));
    e.new_engagement(&me(), "acme", scope.unwrap()).unwrap();
}

fn html(host: &str, target: &str, body: &str) -> NewFlow {
    flow(
        host,
        target,
        msg(&format!("GET {target} HTTP/1.1\nHost: {host}\n\n"), b""),
        msg(
            "HTTP/1.1 200 OK\nContent-Type: text/html\nServer: lab\n\n",
            body.as_bytes(),
        ),
    )
}

const PAGE: &str = "<html>\n<!-- TODO remove /old -->\n<a href=\"/shop?id=1&amp;x=2\">s</a>\n\
    <a href=\"https://api.other.test:8443/v1/users\">o</a>\n\
    <script>// key rotates\nvar s = 'needle';</script></html>";

#[test]
fn comments_scripts_links_and_parameters_are_listed_without_a_text() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let one = e.record_flow(html("a.test", "/p?q=1", PAGE)).unwrap().0;
    e.record_flow(html("a.test", "/p?q=2", PAGE)).unwrap();
    let titles = |search: Value| -> Vec<String> {
        let mut t: Vec<String> = all(&e, search).into_iter().map(|i| i.title).collect();
        t.sort();
        t
    };
    assert_eq!(
        titles(json!({"kinds": ["code_comment"]})),
        ["TODO remove /old", "key rotates"]
    );
    assert_eq!(
        titles(json!({"kinds": ["link"]})),
        [
            "https://a.test/shop?id=1&x=2",
            "https://api.other.test:8443/v1/users"
        ]
    );
    assert_eq!(titles(json!({"kinds": ["parameter"]})).len(), 1);
    assert_eq!(
        titles(json!({"kinds": ["header"]})),
        ["Content-Type: text/html", "HTTP/1.1 200 OK", "Server: lab"]
    );

    // With a text: in the comments only, and where it is written.
    let c = all(&e, json!({"text": "todo", "kinds": ["code_comment"]}));
    assert_eq!((c.len(), c[0].count, c[0].status), (1, 2, Some(200)));
    let h = &c[0].matches[0];
    assert_eq!((h.field.as_str(), h.line), ("HTML comment", 2));
    assert_eq!(h.offset as usize, PAGE.find("TODO").unwrap());
    assert_eq!(c[0].target["part"], "response.body");
    assert_eq!(c[0].target["find"], "TODO remove /old");
    assert!(all(&e, json!({"text": "todo", "kinds": ["script"]})).is_empty());

    // A search that names no kind finds the text once, in the response.
    assert_eq!(
        kinds(&all(&e, json!({"text": "rotates"}))),
        ["response"],
        "parts of a response are searched when named"
    );

    // The history keeps what was listed.
    e.global_search(
        &me(),
        &req(json!({"search": {"kinds": ["link", "script"]}})),
    )
    .unwrap();
    let h = e.search_history_json().unwrap();
    assert_eq!(h["history"][0]["spec"]["kinds"], json!(["link", "script"]));

    for bad in [
        json!({"text": "", "kinds": ["response"]}),
        json!({"text": "", "kinds": ["link", "websocket"]}),
        json!({"text": "a", "invert": true}),
        json!({"text": "a", "invert": true, "kinds": ["cookie"]}),
        json!({"invert": true, "kinds": ["url"]}),
        json!({"text": "", "mode": "url"}),
        json!({"text": "/path", "mode": "url"}),
        json!({"text": "a.test", "mode": "url", "kinds": ["response"]}),
    ] {
        let err = e
            .global_search(&me(), &req(json!({"search": bad})))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{bad}: {err:?}");
    }
    assert!(one > 0);
}

#[test]
fn references_to_a_host_or_folder_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(html("a.test", "/p", PAGE)).unwrap();
    let mut moved = get("b.test", "/r", "", b"");
    moved.response = Some(msg(
        "HTTP/1.1 302 Found\nLocation: https://other.test/v1/x\n\n",
        b"",
    ));
    e.record_flow(moved).unwrap();
    let n = |text: &str| all(&e, json!({"text": text, "mode": "url"})).len();
    assert_eq!(n("api.other.test"), 1);
    assert_eq!(n("https://api.other.test:8443/v1/"), 1);
    assert_eq!(n("*.other.test"), 2);
    assert_eq!(n("other.test"), 1);
    assert_eq!(n("api.other.test:443"), 0);
    assert_eq!(n("http://api.other.test"), 0);
    // A host is a whole one, and it is not looked for in a path.
    assert_eq!(n("ther.test"), 0);
    assert_eq!(n("api.other"), 0);
    assert_eq!(n("a.test/sh"), 1);
}

#[test]
fn messages_without_a_text_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(html("a.test", "/with", "has the csrf_token in it"))
        .unwrap();
    let without = e.record_flow(html("a.test", "/without", "nope")).unwrap().0;
    let mut refused = html("a.test", "/refused", "");
    refused.response = None;
    e.record_flow(refused).unwrap();
    let i = all(
        &e,
        json!({"text": "CSRF_token", "kinds": ["response"], "invert": true}),
    );
    assert_eq!(i.len(), 1, "{i:?}");
    assert_eq!(i[0].target["id"], without);
    // None of the parts named may have it.
    let i = all(
        &e,
        json!({"text": "with", "kinds": ["response", "url"], "invert": true}),
    );
    assert!(i.is_empty(), "{i:?}");
}

#[test]
fn equal_values_are_grouped_with_their_places() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for (host, target) in [("a.test", "/1"), ("a.test", "/2"), ("b.test", "/1")] {
        e.record_flow(html(host, target, "id-11 id-22 id-11"))
            .unwrap();
    }
    e.record_flow(html("c.test", "/1", "id-22")).unwrap();
    let r = e
        .global_search(
            &me(),
            &req(json!({"search": {
                "text": r"id-\d+", "mode": "regex", "kinds": ["response"], "group": true,
            }, "budget_ms": 20_000})),
        )
        .unwrap();
    let mut found: Vec<(&str, usize, usize)> = r
        .items
        .iter()
        .map(|i| {
            let hosts: std::collections::HashSet<_> = i.places.iter().map(|p| &p.host).collect();
            (i.value.as_str(), i.places.len(), hosts.len())
        })
        .collect();
    found.sort_unstable();
    assert_eq!(found, [("id-11", 3, 2), ("id-22", 4, 3)]);
    assert_eq!(r.counts["response"], 2);
    let first = &r.items[0].places[0];
    assert_eq!(first.target["type"], "flow");
    assert!(first.hit.is_some());

    let csv = e
        .search_export(
            &serde_json::from_value(json!({"search": {
                "text": r"id-\d+", "mode": "regex", "kinds": ["response"], "group": true,
            }, "messages": true}))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        (csv["rows"].as_u64(), csv["complete"].as_bool()),
        (Some(7), Some(true))
    );
    let text = csv["content"].as_str().unwrap();
    assert_eq!(text.lines().count(), 8);
    assert!(text.starts_with("kind,value,match,"), "{text}");
    assert!(text.contains(",https://b.test/1,b.test,200,"), "{text}");
    // `GET /1 HT` and `HTTP/1.1` in Base64.
    assert!(
        text.contains("R0VUIC8xIEhU") && text.contains("SFRUUC8xLjEg"),
        "{text}"
    );
    // What a target wrote cannot run as a formula.
    e.record_flow(html("f.test", "/", "<!-- =cmd()|x -->"))
        .unwrap();
    let csv = e
        .search_export(
            &serde_json::from_value(json!({"search": {"kinds": ["code_comment"]}})).unwrap(),
        )
        .unwrap();
    let text = csv["content"].as_str().unwrap();
    assert!(text.contains("\"'=cmd()|x\""), "{text}");
}

#[test]
fn a_search_goes_on_with_what_came_in_since() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let look = |since: &Value| {
        let mut r =
            json!({"search": {"text": "needle", "kinds": ["response"]}, "budget_ms": 20_000});
        if !since.is_null() {
            r["since"] = since.clone();
        }
        let r = e.global_search(&me(), &req(r)).unwrap();
        assert!(r.done);
        (r.items.len(), serde_json::to_value(&r.marks).unwrap())
    };
    e.record_flow(html("a.test", "/1", "needle")).unwrap();
    let (n, marks) = look(&Value::Null);
    assert_eq!(n, 1);
    assert_eq!(look(&marks).0, 0);
    e.record_flow(html("a.test", "/2", "needle")).unwrap();
    e.record_flow(html("a.test", "/3", "no")).unwrap();
    let (n, marks) = look(&marks);
    assert_eq!(n, 1);
    assert_eq!(look(&marks).0, 0);
    // Asking again and again leaves one entry in the history.
    let h = e.search_history_json().unwrap();
    assert_eq!(h["history"].as_array().unwrap().len(), 1);
    assert_eq!(h["history"][0]["uses"], 1);
}

#[test]
fn a_search_in_scope_leaves_other_hosts_out() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    in_scope(&e, "a.test");
    e.record_flow(html("a.test", "/1", "needle")).unwrap();
    e.record_flow(html("b.test", "/1", "needle")).unwrap();
    let mut refused = html("a.test", "/2", "needle");
    refused.ip = None;
    e.record_flow(refused).unwrap();
    let hosts = |s: Value| -> Vec<String> {
        all(&e, s)
            .into_iter()
            .map(|i| i.target["id"].to_string())
            .collect()
    };
    assert_eq!(
        hosts(json!({"text": "needle", "kinds": ["response"]})).len(),
        3
    );
    assert_eq!(
        hosts(json!({"text": "needle", "in_scope": true, "kinds": ["response"]})),
        ["1"]
    );
}

#[test]
fn a_result_seen_again_after_a_pause_counts_once() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    for _ in 0..300 {
        e.record_flow(html("a.test", "/same", "needle")).unwrap();
    }
    let mut r = req(json!({"search": {"text": "needle", "kinds": ["response"]}, "budget_ms": 1}));
    loop {
        let reply = e.global_search(&me(), &r).unwrap();
        if reply.done {
            assert_eq!(reply.counts["response"], 1);
            break;
        }
        // As a client sends it back.
        let next = serde_json::to_value(reply.next).unwrap();
        r.cursor = serde_json::from_value(next).unwrap();
    }
}
