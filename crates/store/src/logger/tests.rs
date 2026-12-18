use super::*;
use crate::flows::Page;
use crate::{Query, SessionFlowLink, SessionTarget};
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

fn me() -> Origin {
    Origin::User("t".into())
}

fn flow(origin: Origin, target: &str, status: Option<u16>, started_ms: i64) -> NewFlow {
    NewFlow {
        origin,
        scheme: Scheme::Http,
        host: "lab.test".into(),
        port: 80,
        ip: None,
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: lab.test\r\n\r\n").into_bytes(),
            body: vec![],
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: status.map(|s| CapturedMessage {
            head: format!("HTTP/1.1 {s} X\r\n\r\n").into_bytes(),
            body: b"ok".to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status,
        started_ms,
        ttfb_ms: None,
        duration_ms: Some(3),
        tls: None,
        error: status
            .is_none()
            .then(|| "out of scope: 10.0.0.1 not allowed".into()),
        original_request: None,
        original_response: None,
        hooks: vec![],
    }
}

fn job_result(job_id: i64, seq: u64, flow_id: i64, payload: &str) -> crate::JobResult {
    crate::JobResult {
        job_id,
        seq,
        flow_id: Some(flow_id),
        payloads: vec![Some(payload.into())],
        status: Some(500),
        length: Some(2),
        time_ms: Some(1),
        words: Some(1),
        lines: Some(1),
        matches: vec![],
        anomalies: vec!["status".into()],
        error: None,
        refused: false,
        extra: None,
        outcome: None,
    }
}

fn query(s: &Store, q: &str) -> Vec<i64> {
    s.flow_reader()
        .unwrap()
        .query(
            &Query::parse(q).unwrap(),
            Page {
                after: None,
                limit: 100,
                oldest_first: true,
            },
        )
        .unwrap()
        .iter()
        .map(|f| f.id)
        .collect()
}

/// A proxy flow, a fuzz job's result sent as bob, a replay send, a macro
/// flow and a refused request.
fn setup(s: &mut Store) -> (i64, i64, i64, i64, i64, i64) {
    let proxied = s
        .insert_flow(&flow(Origin::Proxy, "/login", Some(200), 1_000))
        .unwrap()
        .0;
    let job = s
        .create_job(
            &me(),
            "fuzz",
            "http://lab.test:80",
            b"GET / HTTP/1.1\r\n\r\n",
            &serde_json::json!({ "session": "bob" }),
            1,
            "fuzz.start",
            &serde_json::json!({}),
        )
        .unwrap();
    let fuzzed = s
        .insert_flow(&flow(me(), "/item?id=1'", Some(500), 2_000))
        .unwrap()
        .0;
    s.insert_job_result(&job_result(job.id, 7, fuzzed, "1'"))
        .unwrap();
    let macro_flow = s
        .insert_flow(&flow(
            Origin::Agent("bot".into()),
            "/csrf",
            Some(200),
            3_000,
        ))
        .unwrap()
        .0;
    let replayed = s
        .insert_flow(&flow(
            Origin::Agent("bot".into()),
            "/admin",
            Some(403),
            3_100,
        ))
        .unwrap()
        .0;
    s.link_session_flows(&[SessionFlowLink {
        flow_id: macro_flow,
        main_flow_id: Some(replayed),
        profile_id: 1,
        profile: "admin".into(),
        macro_name: Some("login".into()),
        step: Some(1),
        role: "macro".into(),
    }])
    .unwrap();
    let session = s
        .create_replay_session(
            &me(),
            "probe-admin",
            &SessionTarget {
                scheme: Scheme::Http,
                host: "lab.test".into(),
                port: 80,
                sni: None,
                http_version: HttpVersion::Http11,
            },
            b"GET /admin HTTP/1.1\r\n\r\n",
            None,
        )
        .unwrap();
    s.record_replay_send_with(
        &Origin::Agent("bot".into()),
        &session,
        replayed,
        "ok",
        Some(&serde_json::json!({ "profile": "admin" })),
    )
    .unwrap();
    let refused = s
        .insert_flow(&flow(Origin::Proxy, "/x", None, 4_000))
        .unwrap()
        .0;
    (proxied, job.id, fuzzed, macro_flow, replayed, refused)
}

#[test]
fn flows_are_tagged_with_who_sent_them() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let (proxied, job, fuzzed, macro_flow, replayed, refused) = setup(&mut s);
    assert_eq!(query(&s, "component:proxy"), [proxied, refused]);
    assert_eq!(query(&s, "component:fuzz"), [fuzzed]);
    assert_eq!(query(&s, &format!("job={job}")), [fuzzed]);
    assert_eq!(query(&s, "identity:bob"), [fuzzed]);
    assert_eq!(query(&s, "test~\"1'\""), [fuzzed]);
    assert_eq!(
        query(&s, "component:macro AND identity:admin"),
        [macro_flow]
    );
    assert_eq!(query(&s, "component:replay"), [replayed]);
    // The replayed request was sent as the profile its macro ran for.
    assert_eq!(query(&s, "identity:admin"), [macro_flow, replayed]);
    assert_eq!(query(&s, "test:probe-admin"), [replayed]);
    // An explicit tag keeps what is already set.
    s.tag_flow(fuzzed, &FlowSource::new("compare").identity(Some("x")))
        .unwrap();
    assert_eq!(query(&s, "component:fuzz"), [fuzzed]);
}

#[test]
fn the_timeline_merges_and_filters_every_kind() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let (_, job, fuzzed, _, replayed, refused) = setup(&mut s);
    let page = s.timeline(&TimelineFilter::default()).unwrap();
    let kinds: std::collections::BTreeSet<&str> =
        page.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["action", "job", "request"].into_iter().collect(),
        "{page:#?}"
    );
    // Newest first.
    assert!(page.entries.windows(2).all(|w| w[0].ts_ms >= w[1].ts_ms));

    let only = |f: TimelineFilter| -> Vec<(String, i64)> {
        s.timeline(&f)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.kind, e.id))
            .collect()
    };
    // Identity: requests and jobs only.
    assert_eq!(
        only(TimelineFilter {
            identity: Some("bob".into()),
            ..Default::default()
        }),
        [("job".into(), job), ("request".into(), fuzzed)]
    );
    // Origin agent: its requests and its audited actions.
    let agent = only(TimelineFilter {
        origin: Some("agent".into()),
        ..Default::default()
    });
    assert!(agent.contains(&("request".into(), replayed)), "{agent:?}");
    assert!(agent.iter().any(|(k, _)| k == "action"), "{agent:?}");
    assert!(agent.iter().all(|(k, _)| k == "request" || k == "action"));
    // Result: a status class, and refused.
    assert_eq!(
        only(TimelineFilter {
            result: Some("5xx".into()),
            ..Default::default()
        }),
        [("request".into(), fuzzed)]
    );
    assert_eq!(
        only(TimelineFilter {
            result: Some("refused".into()),
            kinds: vec!["request".into()],
            ..Default::default()
        }),
        [("request".into(), refused)]
    );
    // Endpoint and component.
    assert_eq!(
        only(TimelineFilter {
            endpoint: Some("/admin".into()),
            component: Some("replay".into()),
            ..Default::default()
        }),
        [("request".into(), replayed)]
    );
    let e = &s
        .timeline(&TimelineFilter {
            kinds: vec!["request".into()],
            component: Some("fuzz".into()),
            ..Default::default()
        })
        .unwrap()
        .entries[0];
    assert_eq!(e.endpoint.as_deref(), Some("http://lab.test/item"));
    assert_eq!(e.test.as_deref(), Some("#7 1'"));
    assert_eq!(e.result, "5xx");
    assert_eq!(e.summary, "GET http://lab.test/item → 500");

    // Paging: two at a time covers everything once, in order.
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let p = s
            .timeline(&TimelineFilter {
                limit: 2,
                cursor: cursor.clone(),
                ..Default::default()
            })
            .unwrap();
        seen.extend(p.entries.iter().map(|e| e.cursor.clone()));
        match p.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    let all: Vec<String> = page.entries.iter().map(|e| e.cursor.clone()).collect();
    assert_eq!(seen, all);
    // A page filled from one kind still says there is more.
    let requests = s
        .timeline(&TimelineFilter {
            kinds: vec!["request".into()],
            limit: 2,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(requests.entries.len(), 2);
    assert!(requests.next.is_some());
    // Following: only what is newer than the latest entry.
    let latest = page.latest.clone().unwrap();
    let newer = s
        .timeline(&TimelineFilter {
            cursor: Some(latest.clone()),
            newer: true,
            ..Default::default()
        })
        .unwrap();
    assert!(newer.entries.is_empty());
    assert_eq!(newer.latest.as_deref(), Some(latest.as_str()));
    let later = s
        .insert_flow(&flow(Origin::Proxy, "/late", Some(200), i64::MAX / 2))
        .unwrap()
        .0;
    let newer = s
        .timeline(&TimelineFilter {
            cursor: Some(latest),
            newer: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(newer.entries.len(), 1);
    assert_eq!(newer.entries[0].id, later);
    assert!(
        s.timeline(&TimelineFilter {
            kinds: vec!["nope".into()],
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn a_trace_follows_a_flow_to_its_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let (_, job, fuzzed, _, replayed, _) = setup(&mut s);
    s.conn
        .execute(
            "INSERT INTO findings (dedup_key, check_id, title, severity, severity_rank, confidence,
               scheme, host, port, path, url, description, remediation, evidence_json,
               raised_by, first_flow_id, created_ms, updated_ms, source)
             VALUES ('k1', 'active/sql-injection', 'SQL Injection', 'high', 3, 'medium',
               'http', 'lab.test', 80, '/item', 'http://lab.test/item?id=1', 'd', 'r', '[]',
               'user:t', ?1, 2500, 2500, 'active')",
            [fuzzed],
        )
        .unwrap();
    let t = s.trace_flow(fuzzed).unwrap();
    assert_eq!(t.request.component.as_deref(), Some("fuzz"));
    assert_eq!(t.job.as_ref().unwrap().id, job);
    assert_eq!(t.job.as_ref().unwrap().seq, Some(7));
    assert_eq!(t.findings.len(), 1);
    assert!(t.findings[0].first);
    let stages: Vec<&str> = t.steps.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        stages,
        ["request", "analysis", "response", "finding"],
        "{:#?}",
        t.steps
    );
    assert!(t.steps[0].text.contains("fuzz job"), "{}", t.steps[0].text);
    assert!(
        t.steps[3].text.contains("raised finding"),
        "{}",
        t.steps[3].text
    );

    // A replayed flow: its macro, its replay session, the audited send.
    let t = s.trace_flow(replayed).unwrap();
    assert_eq!(t.replay.as_ref().unwrap().name, "probe-admin");
    assert_eq!(t.session.len(), 1);
    assert!(
        t.actions
            .iter()
            .any(|a| a.summary.starts_with("replay.send"))
    );
    assert!(t.steps.iter().any(|s| s.stage == "session"));
    assert!(t.steps.iter().any(|s| s.text == "no finding on this flow"));

    // The finding shows on the timeline, filtered by test (its check).
    let f = s
        .timeline(&TimelineFilter {
            test: Some("sql".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(f.entries[0].kind, "finding");
    assert_eq!(f.entries[0].result, "high");
    assert_eq!(f.entries[0].component.as_deref(), Some("active"));
    assert!(s.trace_flow(9999).is_err());
}
