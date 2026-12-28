//! The Organizer end to end on an engine: save flows as items, annotate,
//! link and collect them, compare two items with the Comparer, export a
//! collection as Markdown and JSON, and an agent's delete held for a
//! person's approval.

use std::sync::Arc;

use oxytalon_compare::Verdict;
use oxytalon_core::agent::{Action, Outcome, Performed};
use oxytalon_core::organizer::{
    CollectionChange, ExportFormat, ExportSpec, NewOrganizerItem, OrganizerChange, OrganizerFilter,
    OrganizerLink,
};
use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

/// Record a flow with a JSON response, as if captured.
fn stored(e: &Engine, path: &str, cookie: &str, body: &str) -> i64 {
    let req = format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\nCookie: user={cookie}\r\n\r\n");
    e.record_flow(NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "shop.test".into(),
        port: 443,
        ip: None,
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: path.into(),
        request: CapturedMessage {
            head: req.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n".to_vec(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: 1,
        ttfb_ms: Some(5),
        duration_ms: Some(5),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

fn link(kind: &str, value: &str) -> OrganizerLink {
    OrganizerLink {
        kind: kind.into(),
        value: value.into(),
    }
}

#[tokio::test]
async fn organize_compare_export_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let mut events = e.subscribe();
    let alice = stored(
        &e,
        "/api/orders/17",
        "alice",
        r#"{"order":{"id":17,"owner":"alice"},"requestId":"0a1b2c3d-1111-2222-3333-444455556666"}"#,
    );
    let bob = stored(
        &e,
        "/api/orders/17",
        "bob",
        r#"{"order":{"id":17,"owner":"alice"},"requestId":"9f8e7d6c-1111-2222-3333-777788889999"}"#,
    );

    // Save both into a collection, with identities and a vulnerability.
    let save = |flow: i64, who: &str| NewOrganizerItem {
        flow_id: Some(flow),
        tags: vec!["IDOR".into()],
        collections: vec!["orders idor".into()],
        links: vec![link("identity", who), link("vulnerability", "CWE-639")],
        note: Some(format!("{who} reads order 17")),
        ..Default::default()
    };
    let a = e.organizer_save(&me(), &save(alice, "alice")).unwrap();
    assert!(a.created);
    assert_eq!(a.item.title, "GET https://shop.test/api/orders/17 → 200");
    assert_eq!(a.item.tags, ["idor"]);
    assert!(
        a.item
            .links
            .contains(&link("endpoint", "https://shop.test/api/orders/17"))
    );
    let mut announced = false;
    while let Ok(ev) = events.try_recv() {
        if let EventKind::OrganizerChanged { item: Some(id), .. } = ev.kind {
            announced |= id == a.item.id;
        }
    }
    assert!(announced);
    let b = e.organizer_save(&me(), &save(bob, "bob")).unwrap();
    // Saving again adds to the same item.
    let again = e
        .organizer_save(
            &me(),
            &NewOrganizerItem {
                flow_id: Some(bob),
                tags: vec!["confirmed".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!again.created);
    assert_eq!(again.item.id, b.item.id);
    assert_eq!(again.item.tags, ["confirmed", "idor"]);

    // Annotate: status, highlight, a second note.
    let updated = e
        .organizer_update(
            &me(),
            b.item.id,
            &OrganizerChange {
                status: Some("in-progress".into()),
                highlight: Some("red".into()),
                note: Some("bob is another customer: broken object level authorization".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated.status, "in_progress");
    assert_eq!(updated.highlight.as_deref(), Some("red"));
    assert_eq!(updated.notes, 2);

    // Filters and the overview.
    let by_identity = e
        .organizer_items(&OrganizerFilter {
            identity: Some("bob".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_identity.len(), 1);
    assert_eq!(by_identity[0].id, b.item.id);
    let o = e.organizer_overview().unwrap();
    assert_eq!(o.collections.len(), 1);
    assert_eq!(o.collections[0].items, 2);
    assert_eq!(o.vulnerabilities[0].value, "CWE-639");
    assert_eq!(o.vulnerabilities[0].items, 2);

    // Compare the two: the same order, only the request id differs.
    let r = e
        .organizer_compare(&[a.item.id, b.item.id], Default::default())
        .unwrap();
    assert_eq!(r.rows.len(), 2);
    assert_eq!(
        r.rows[1].comparison.as_ref().unwrap().verdict,
        Verdict::Equivalent
    );

    // An item without a flow cannot be compared.
    let c = e
        .organizer_collection_change(
            &me(),
            &CollectionChange::Create {
                name: "report".into(),
                description: Some("for the client".into()),
            },
        )
        .unwrap();
    assert_eq!(c.items, 0);
    let filled = e
        .organizer_collection_change(
            &me(),
            &CollectionChange::Add {
                name: "report".into(),
                items: vec![b.item.id],
            },
        )
        .unwrap();
    assert_eq!(filled.items, 1);

    // Export the collection.
    let spec = |format| ExportSpec {
        filter: OrganizerFilter {
            collection: Some("orders idor".into()),
            ..Default::default()
        },
        format,
        ..Default::default()
    };
    let (md, n, hidden) = e.organizer_export(&spec(ExportFormat::Markdown)).unwrap();
    assert_eq!(n, 2);
    assert!(md.starts_with("# orders idor\n"), "{md}");
    assert!(md.contains("- **Status:** in_progress"), "{md}");
    assert!(md.contains("- **Identity:** bob"), "{md}");
    assert!(md.contains("Cookie: user=[redacted, 3 chars]"), "{md}");
    assert!(hidden.unwrap().credentials > 0);
    let whole = ExportSpec {
        include_credentials: true,
        ..spec(ExportFormat::Markdown)
    };
    let (whole, _, hidden) = e.organizer_export(&whole).unwrap();
    assert!(whole.contains("Cookie: user=bob") && hidden.is_none());
    assert!(md.contains("```http\nHTTP/1.1 200 OK"), "{md}");
    assert!(md.contains("broken object level authorization"), "{md}");
    let (json, _, _) = e.organizer_export(&spec(ExportFormat::Json)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["collection"]["name"], "orders idor");
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    // In the order the evidence was saved.
    assert_eq!(v["items"][0]["id"], a.item.id);
    assert_eq!(v["items"][1]["note_log"].as_array().unwrap().len(), 2);
    assert!(
        v["items"][0]["response"]
            .as_str()
            .unwrap()
            .contains("\"owner\":\"alice\"")
    );
    let (bare, _, _) = e
        .organizer_export(&ExportSpec {
            no_exchanges: true,
            ..spec(ExportFormat::Json)
        })
        .unwrap();
    assert!(!bare.contains("Cookie: user="));

    // An agent saves and annotates freely; its delete waits for a person.
    let agent = Origin::Agent("triage".into());
    e.organizer_update(
        &agent,
        a.item.id,
        &OrganizerChange {
            add_tags: vec!["agent-checked".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let r = e
        .perform(&agent, Action::OrganizerDelete { id: a.item.id })
        .await
        .unwrap();
    let Performed::Pending(ap) = r else {
        panic!("expected approval")
    };
    assert_eq!(ap.action, "organizer.delete");
    assert!(e.organizer_item(a.item.id).is_ok());
    let decided = e.approve(&me(), ap.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(
        e.organizer_item(a.item.id).err().unwrap().code,
        ErrorCode::NotFound
    );
    // The flow it saved stays.
    assert!(e.get_flow(alice, 0, 0).is_ok());

    // A person deletes a collection directly; its items stay.
    match e
        .perform(
            &me(),
            Action::OrganizerDeleteCollection {
                name: "report".into(),
            },
        )
        .await
        .unwrap()
    {
        Performed::Done(Outcome::OrganizerDeleted { collection, .. }) => {
            assert_eq!(collection.as_deref(), Some("report"))
        }
        o => panic!("{o:?}"),
    }
    assert!(e.organizer_item(b.item.id).is_ok());

    // Every change is audited under who made it; note text is not copied.
    let audit = e.audit(200).unwrap();
    let actions: Vec<(&str, &str)> = audit
        .iter()
        .filter(|a| a.action.starts_with("organizer."))
        .map(|a| (a.action.as_str(), a.actor.as_str()))
        .collect();
    assert!(actions.contains(&("organizer.update", "agent:triage")));
    assert!(actions.contains(&("organizer.delete", "agent:triage")));
    assert!(actions.contains(&("organizer.collection.delete", "user:tester")));
    assert!(
        !audit
            .iter()
            .any(|a| a.args.to_string().contains("another customer"))
    );
}
