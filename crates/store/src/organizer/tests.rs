use super::*;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};

fn me() -> Origin {
    Origin::User("t".into())
}

fn flow(method: &str, target: &str, port: u16, status: u16) -> NewFlow {
    NewFlow {
        origin: me(),
        scheme: Scheme::Http,
        host: "lab.test".into(),
        port,
        ip: None,
        http_version: HttpVersion::Http11,
        method: method.into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("{method} {target} HTTP/1.1\r\nHost: lab.test\r\n\r\n").into_bytes(),
            body: vec![],
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!("HTTP/1.1 {status} X\r\n\r\n").into_bytes(),
            body: b"ok".to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(status),
        started_ms: 1,
        ttfb_ms: None,
        duration_ms: Some(1),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: vec![],
    }
}

fn finding(s: &Store, flow_id: i64) -> i64 {
    s.conn
        .execute(
            "INSERT INTO findings (dedup_key, check_id, title, severity, severity_rank, confidence,
               scheme, host, port, path, url, description, remediation, evidence_json,
               raised_by, first_flow_id, created_ms, updated_ms)
             VALUES ('k1', 'active/sql-injection', 'SQL Injection', 'high', 3, 'medium',
               'http', 'lab.test', 80, '/item', 'http://lab.test/item?id=1', 'd', 'r', '[]',
               'system', ?1, 1, 1)",
            [flow_id],
        )
        .unwrap();
    s.conn.last_insert_rowid()
}

fn new_flow(flow_id: i64) -> NewOrganizerItem {
    NewOrganizerItem {
        flow_id: Some(flow_id),
        ..Default::default()
    }
}

#[test]
fn save_a_flow_with_links_tags_and_a_note() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let f = s
        .insert_flow(&flow("GET", "/item?id=1", 80, 200))
        .unwrap()
        .0;
    let saved = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                flow_id: Some(f),
                tags: vec!["IDOR".into(), "  idor ".into()],
                collections: vec!["Item access".into()],
                links: vec![OrganizerLink {
                    kind: "identity".into(),
                    value: "alice".into(),
                }],
                note: Some("alice sees item 1".into()),
                status: Some("in-progress".into()),
                highlight: Some("Red".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(saved.created);
    let i = &saved.item;
    assert_eq!(i.kind, "flow");
    assert_eq!(i.title, "GET http://lab.test/item?id=1 → 200");
    assert_eq!(i.tags, ["idor"]);
    assert_eq!(i.collections, ["Item access"]);
    assert_eq!(i.status, "in_progress");
    assert_eq!(i.highlight.as_deref(), Some("red"));
    assert_eq!(i.notes, 1);
    assert_eq!(
        (i.method.as_deref(), i.url.as_deref(), i.http_status),
        (Some("GET"), Some("http://lab.test/item?id=1"), Some(200))
    );
    // The endpoint is found from the flow, without the query.
    assert_eq!(
        i.links,
        [
            OrganizerLink {
                kind: "endpoint".into(),
                value: "http://lab.test/item".into()
            },
            OrganizerLink {
                kind: "identity".into(),
                value: "alice".into()
            },
        ]
    );
    let detail = s.organizer_item(i.id).unwrap();
    assert_eq!(detail.notes[0].text, "alice sees item 1");
    assert_eq!(detail.notes[0].author, "user:t");
    let audit = s.audit_entries(10).unwrap();
    let actions: Vec<&str> = audit.iter().map(|a| a.action.as_str()).collect();
    assert!(actions.contains(&"organizer.collection.create"));
    let last = audit.last().unwrap();
    assert_eq!(last.action, "organizer.save");
    // The note's text is not in the audit log, only its length.
    assert_eq!(last.args["note_chars"], 17);
    assert!(!last.args.to_string().contains("alice sees"));
}

#[test]
fn saving_again_merges_into_the_same_item() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let f = s.insert_flow(&flow("POST", "/login", 8180, 302)).unwrap().0;
    let a = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                tags: vec!["auth".into()],
                ..new_flow(f)
            },
        )
        .unwrap();
    assert_eq!(a.item.title, "POST http://lab.test:8180/login → 302");
    let b = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                tags: vec!["login".into()],
                collections: vec!["Tomcat".into()],
                title: Some("Tomcat login".into()),
                note: Some("second look".into()),
                ..new_flow(f)
            },
        )
        .unwrap();
    assert!(!b.created);
    assert_eq!(b.item.id, a.item.id);
    assert_eq!(b.item.title, "Tomcat login");
    assert_eq!(b.item.tags, ["auth", "login"]);
    assert_eq!(b.item.collections, ["Tomcat"]);
    assert_eq!(b.item.notes, 1);
    // The endpoint link is not added twice.
    assert_eq!(
        b.item.links.iter().filter(|l| l.kind == "endpoint").count(),
        1
    );
}

#[test]
fn findings_and_results_are_saved_with_their_links() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let f = s
        .insert_flow(&flow("GET", "/item?id=1'", 80, 500))
        .unwrap()
        .0;
    let fid = finding(&s, f);
    let item = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                finding_id: Some(fid),
                ..Default::default()
            },
        )
        .unwrap()
        .item;
    assert_eq!(item.kind, "finding");
    assert_eq!(item.flow_id, Some(f));
    assert_eq!(item.severity.as_deref(), Some("high"));
    assert_eq!(item.title, "[high] SQL Injection at http://lab.test/item");
    let kinds: Vec<(&str, &str)> = item
        .links
        .iter()
        .map(|l| (l.kind.as_str(), l.value.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("endpoint", "http://lab.test/item"),
            ("finding", fid.to_string().as_str()),
            ("vulnerability", "active/sql-injection"),
        ]
    );

    let job = s
        .create_job(
            &me(),
            "fuzz",
            "http://lab.test:80 HTTP/1.1",
            b"GET / HTTP/1.1\r\n\r\n",
            &serde_json::json!({}),
            1,
            "fuzz.start",
            &serde_json::json!({}),
        )
        .unwrap();
    s.insert_job_result(&crate::jobs::JobResult {
        job_id: job.id,
        seq: 3,
        flow_id: Some(f),
        payloads: vec![Some("1'".into())],
        status: Some(500),
        length: Some(2),
        time_ms: Some(1),
        words: Some(1),
        lines: Some(1),
        matches: vec![],
        anomalies: vec![],
        error: None,
        refused: false,
        extra: None,
        outcome: None,
    })
    .unwrap();
    let r = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                job_id: Some(job.id),
                job_seq: Some(3),
                links: vec![OrganizerLink {
                    kind: "finding".into(),
                    value: fid.to_string(),
                }],
                ..Default::default()
            },
        )
        .unwrap()
        .item;
    assert_eq!(r.kind, "result");
    assert_eq!(
        (r.job_id, r.job_seq, r.flow_id),
        (Some(job.id), Some(3), Some(f))
    );
    assert_eq!(
        r.title,
        format!(
            "fuzz job {} #3 [1'] GET http://lab.test/item?id=1' → 500",
            job.id
        )
    );
    // Both the finding item and the result linked to it are found by the finding.
    let by_finding = s
        .organizer_items(&OrganizerFilter {
            finding_id: Some(fid),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_finding.len(), 2);

    // Bad references.
    let err = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                job_id: Some(job.id),
                job_seq: Some(99),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    let err = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                flow_id: Some(f),
                finding_id: Some(fid),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    let err = s
        .save_organizer_item(
            &me(),
            &NewOrganizerItem {
                links: vec![OrganizerLink {
                    kind: "finding".into(),
                    value: "999".into(),
                }],
                ..new_flow(f)
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[test]
fn filters() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let a = s.insert_flow(&flow("GET", "/orders/1", 80, 200)).unwrap().0;
    let b = s.insert_flow(&flow("GET", "/orders/2", 80, 200)).unwrap().0;
    let c = s.insert_flow(&flow("GET", "/admin", 80, 403)).unwrap().0;
    let save = |s: &mut Store, f: i64, tag: &str, coll: &str, who: &str| {
        s.save_organizer_item(
            &me(),
            &NewOrganizerItem {
                tags: vec![tag.into()],
                collections: vec![coll.into()],
                links: vec![
                    OrganizerLink {
                        kind: "identity".into(),
                        value: who.into(),
                    },
                    OrganizerLink {
                        kind: "vulnerability".into(),
                        value: "CWE-639".into(),
                    },
                ],
                ..new_flow(f)
            },
        )
        .unwrap()
        .item
        .id
    };
    let ia = save(&mut s, a, "idor", "Orders", "alice");
    let ib = save(&mut s, b, "idor", "Orders", "bob");
    let ic = save(&mut s, c, "authz", "Admin", "bob");
    s.update_organizer_item(
        &me(),
        ic,
        &OrganizerChange {
            status: Some("done".into()),
            note: Some("403 for bob: enforced".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let ids = |f: OrganizerFilter| -> Vec<i64> {
        let mut v: Vec<i64> = s
            .organizer_items(&f)
            .unwrap()
            .iter()
            .map(|i| i.id)
            .collect();
        v.sort();
        v
    };
    assert_eq!(ids(OrganizerFilter::default()), [ia, ib, ic]);
    let coll = |c: &str| OrganizerFilter {
        collection: Some(c.into()),
        ..Default::default()
    };
    assert_eq!(ids(coll("Orders")), [ia, ib]);
    assert_eq!(
        ids(OrganizerFilter {
            tag: Some("IDOR".into()),
            ..Default::default()
        }),
        [ia, ib]
    );
    assert_eq!(
        ids(OrganizerFilter {
            identity: Some("bob".into()),
            ..Default::default()
        }),
        [ib, ic]
    );
    assert_eq!(
        ids(OrganizerFilter {
            endpoint: Some("/orders/".into()),
            ..Default::default()
        }),
        [ia, ib]
    );
    assert_eq!(
        ids(OrganizerFilter {
            vulnerability: Some("cwe-639".into()),
            ..Default::default()
        }),
        [ia, ib, ic]
    );
    assert_eq!(
        ids(OrganizerFilter {
            status: Some("done".into()),
            ..Default::default()
        }),
        [ic]
    );
    // Text search reaches notes.
    assert_eq!(
        ids(OrganizerFilter {
            text: Some("enforced".into()),
            ..Default::default()
        }),
        [ic]
    );
    // A literal % is not a wildcard.
    assert!(
        ids(OrganizerFilter {
            text: Some("%".into()),
            ..Default::default()
        })
        .is_empty()
    );
    assert_eq!(
        s.organizer_tags().unwrap(),
        [("authz".to_string(), 1), ("idor".to_string(), 2)]
    );
    assert_eq!(
        s.organizer_link_values("identity").unwrap(),
        [("alice".to_string(), 1), ("bob".to_string(), 2)]
    );
    // The most recently changed item comes first.
    let all = s.organizer_items(&OrganizerFilter::default()).unwrap();
    assert_eq!(all[0].id, ic);
    let page = s
        .organizer_items(&OrganizerFilter {
            limit: 1,
            offset: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.len(), 1);
}

#[test]
fn changes_collections_and_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let f = s.insert_flow(&flow("GET", "/x", 80, 200)).unwrap().0;
    let id = s.save_organizer_item(&me(), &new_flow(f)).unwrap().item.id;

    // Validation.
    for c in [
        OrganizerChange {
            status: Some("maybe".into()),
            ..Default::default()
        },
        OrganizerChange {
            highlight: Some("purple".into()),
            ..Default::default()
        },
        OrganizerChange {
            add_tags: vec!["two words".into()],
            ..Default::default()
        },
        OrganizerChange {
            add_links: vec![OrganizerLink {
                kind: "host".into(),
                value: "x".into(),
            }],
            ..Default::default()
        },
        OrganizerChange {
            title: Some("  ".into()),
            ..Default::default()
        },
        OrganizerChange::default(),
    ] {
        let err = s.update_organizer_item(&me(), id, &c).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{c:?}");
    }
    // A failed change leaves nothing half done.
    assert!(s.organizer_item(id).unwrap().item.tags.is_empty());

    let c = s
        .create_organizer_collection(&me(), "Report", Some("for the client"))
        .unwrap();
    assert_eq!(
        (c.items, c.description.as_deref()),
        (0, Some("for the client"))
    );
    assert_eq!(
        s.create_organizer_collection(&me(), "Report", None)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let item = s
        .update_organizer_item(
            &me(),
            id,
            &OrganizerChange {
                add_collections: vec!["Report".into(), "Triage".into()],
                highlight: Some("green".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(item.collections, ["Report", "Triage"]);
    let item = s
        .update_organizer_item(
            &me(),
            id,
            &OrganizerChange {
                remove_collections: vec!["Triage".into()],
                highlight: Some("none".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((item.collections.len(), item.highlight), (1, None));

    let renamed = s
        .update_organizer_collection(&me(), "Report", Some("Final report"), Some(""))
        .unwrap();
    assert_eq!(
        (renamed.name.as_str(), renamed.description, renamed.items),
        ("Final report", None, 1)
    );
    let names: Vec<String> = s
        .organizer_collections()
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(names, ["Final report", "Triage"]);

    // Deleting a collection keeps its items.
    s.delete_organizer_collection(&me(), "Final report")
        .unwrap();
    assert!(s.organizer_item(id).unwrap().item.collections.is_empty());
    assert_eq!(
        s.delete_organizer_collection(&me(), "Final report")
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // Deleting an item removes its tags, links and notes; the flow stays.
    s.update_organizer_item(
        &me(),
        id,
        &OrganizerChange {
            add_tags: vec!["x".into()],
            add_collections: vec!["Triage".into()],
            note: Some("n".into()),
            ..Default::default()
        },
    )
    .unwrap();
    s.delete_organizer_item(&me(), id).unwrap();
    assert_eq!(s.organizer_item(id).unwrap_err().code, ErrorCode::NotFound);
    assert!(s.organizer_tags().unwrap().is_empty());
    assert_eq!(s.organizer_collection("Triage").unwrap().items, 0);
    let left: i64 = s
        .conn
        .query_row(
            "SELECT (SELECT count(*) FROM organizer_links) + (SELECT count(*) FROM organizer_notes)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    assert!(s.flow_reader().unwrap().flow(f).is_ok());
    assert_eq!(s.audit_entries(1).unwrap()[0].action, "organizer.delete");
    assert_eq!(
        s.organizer_item_ids(&[id]).unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[test]
fn endpoint_urls() {
    assert_eq!(endpoint_url("http", "a.test", 80, "/p"), "http://a.test/p");
    assert_eq!(
        endpoint_url("https", "a.test", 443, "p"),
        "https://a.test/p"
    );
    assert_eq!(
        endpoint_url("http", "a.test", 8180, "/"),
        "http://a.test:8180/"
    );
    assert_eq!(endpoint_url("http", "::1", 8080, "/"), "http://[::1]:8080/");
}
