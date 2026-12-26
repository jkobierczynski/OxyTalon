//! The notebook and Replay collections: a reference names what it stands
//! for and shows from the other side, agents write and add but change or
//! delete nothing without a person, a change based on an old text is
//! refused, and the audit log never holds a note's words.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::notes::{
    AddNotePicture, ExportNotes, MoveReplaySessions, NoteEdit, NoteFilter, NoteRef, NoteWrite,
    NotesExport, RefKind, SaveNote,
};
use oxytalon_core::replay::{ReplayEdit, ReplaySource};
use oxytalon_core::search::GlobalSearchReq;
use oxytalon_core::{Engine, EventKind, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, ErrorCode, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::{Value, json};

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

fn engine(dir: &Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn flow() -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "app.acme.test".into(),
        port: 8443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "POST".into(),
        target: "/login".into(),
        request: CapturedMessage {
            head: b"POST /login HTTP/1.1\r\nHost: app.acme.test:8443\r\n\r\n".to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: None,
        status: None,
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

/// As a client's `SaveNote` that only adds.
fn add(e: &Engine, who: &Origin, v: Value) -> oxytalon_core::notes::Note {
    let s: SaveNote = serde_json::from_value(v).unwrap();
    let Ok(NoteWrite::Add(s)) = s.into_write() else {
        panic!("not an addition")
    };
    e.add_note(who, &s).unwrap()
}

fn about(kind: RefKind, id: i64) -> NoteFilter {
    NoteFilter {
        mentions: Some(NoteRef { kind, id }),
        ..Default::default()
    }
}

#[tokio::test]
async fn notes_refer_to_what_the_project_holds() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let mut events = e.subscribe();
    let f = e.record_flow(flow()).unwrap().0;
    let r = e
        .create_replay_session_in(&me(), Some("login"), ReplaySource::Flow(f), "Auth")
        .unwrap();
    assert_eq!(r.collection, "Auth");

    let text = format!(
        "Lockout after 5 tries in [[flow:{f}|the login]], see [[replay:{}]] and [[flow:999]].",
        r.id
    );
    let n = add(
        &e,
        &me(),
        json!({"title": "Lockout", "folder": "acme/auth", "body": text}),
    );
    let id = n.summary.id;
    let second = add(&e, &bot(), json!({"body": format!("After [[note:{id}]]")}));

    // Named after its first line, without the markup.
    assert_eq!(second.summary.title, format!("After note #{id}"));

    let d = e.note(id).unwrap();
    let titles: Vec<_> = d.refs.iter().map(|r| r.title.as_deref()).collect();
    assert_eq!(
        titles,
        [
            Some("POST https://app.acme.test:8443/login"),
            Some("login"),
            None
        ]
    );
    assert_eq!(d.mentioned_by[0].id, second.summary.id);
    // From the other side.
    for on in [about(RefKind::Flow, f), about(RefKind::Replay, r.id)] {
        let list = e.notes(&on).unwrap();
        assert_eq!(list.notes.len(), 1, "{on:?}");
        assert_eq!(list.notes[0].id, id);
    }
    assert!(
        e.notes(&about(RefKind::Finding, f))
            .unwrap()
            .notes
            .is_empty()
    );

    // The export reads without the project.
    let NotesExport {
        content: md,
        notes: n,
        ..
    } = e.export_notes(&ExportNotes::default()).unwrap();
    assert_eq!(n, 2);
    assert!(
        md.contains(&format!(
            "the login (flow #{f}: POST https://app.acme.test:8443/login)"
        )),
        "{md}"
    );
    assert!(
        md.contains("(flow #999: not in the project any more)"),
        "{md}"
    );
    assert!(!md.contains("[["), "{md}");

    // The project's search finds them.
    let req: GlobalSearchReq =
        serde_json::from_value(json!({"search": {"text": "Lockout after", "kinds": ["note"]}}))
            .unwrap();
    let found = e.global_search(&me(), &req).unwrap();
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].target, json!({"type": "note", "id": id}));

    let mut told = Vec::new();
    while let Ok(ev) = events.try_recv() {
        if let EventKind::NotesChanged { id } = ev.kind {
            told.push(id);
        }
    }
    assert_eq!(told, [id, second.summary.id]);
}

#[tokio::test]
async fn an_agent_adds_to_notes_but_changes_none_without_a_person() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let n = add(
        &e,
        &me(),
        json!({"title": "Plan", "body": "my s3cret plan"}),
    );
    let id = n.summary.id;
    let n = add(&e, &bot(), json!({"id": id, "append": "tried it"}));
    assert_eq!(n.body, "my s3cret plan\ntried it\n");
    assert_eq!(n.summary.updated_by, "agent:bot");

    let edit = NoteEdit {
        body: Some("gone".into()),
        revision: Some(n.summary.revision),
        ..Default::default()
    };
    let held = |p: Performed| match p {
        Performed::Pending(a) => a,
        Performed::Done(_) => panic!("ran without a person"),
    };
    let change = Action::NoteEdit { id, edit };
    let first = held(e.perform(&bot(), change.clone()).await.unwrap());
    let stale = held(e.perform(&bot(), change).await.unwrap());
    let delete = held(e.perform(&bot(), Action::NoteDelete { id }).await.unwrap());
    assert_eq!(e.note(id).unwrap().note.body, n.body, "nothing changed yet");

    // Approved once, the second was based on a text that is no longer there.
    let done = e.approve(&me(), first.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    assert_eq!(e.note(id).unwrap().note.body, "gone");
    let done = e.approve(&me(), stale.id).await.unwrap().outcome.unwrap();
    assert!(!done.ok, "{done:?}");
    e.reject(&me(), delete.id, "no").unwrap();
    assert!(e.note(id).is_ok());

    let conflict = e
        .edit_note(
            &me(),
            id,
            &NoteEdit {
                body: Some("mine".into()),
                revision: Some(1),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::Conflict);

    e.delete_note(&me(), id).unwrap();
    assert_eq!(e.note(id).unwrap_err().code, ErrorCode::NotFound);
    let audit = e.audit(100).unwrap();
    for action in ["note.create", "note.append", "note.update", "note.delete"] {
        assert!(audit.iter().any(|a| a.action == action), "{action}");
    }
    assert!(!format!("{audit:?}").contains("s3cret"), "{audit:?}");
}

/// A 1 × 1 PNG image.
const DOT: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

#[tokio::test]
async fn notes_show_pictures_and_take_them_along_in_an_export() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let png = |data: &str| AddNotePicture { data: data.into() };
    let p = e.add_note_picture(&bot(), &png(DOT)).unwrap();
    assert_eq!((p.width, p.height), (1, 1));
    assert_eq!(e.note_picture(p.id).unwrap().data, DOT);
    for bad in ["", "not base64!", "R0lGODlhAQABAAAAACw="] {
        assert!(e.add_note_picture(&me(), &png(bad)).is_err(), "{bad}");
    }

    let n = add(
        &e,
        &me(),
        json!({"title": "Login", "body": format!("before [[picture:{}|a [x] of] it]] after [[picture:99]]", p.id)}),
    );
    // `[` cannot be in a label, so the first is text; this one shows it.
    let n = add(
        &e,
        &me(),
        json!({"id": n.summary.id, "append": format!("[[picture:{0}|the form]] [[picture:{0}]]", p.id)}),
    );
    let refs = e.note(n.summary.id).unwrap().refs;
    assert_eq!(refs.len(), 2, "{refs:?}");
    assert_eq!(refs[0].title, None);
    assert_eq!(refs[1].title.as_deref(), Some("1 × 1, 1 KiB"));

    let export = |pictures: Option<&str>| {
        e.export_notes(&ExportNotes {
            pictures: pictures.map(Into::into),
            ..Default::default()
        })
    };
    let x = export(Some("my notes")).unwrap();
    let file = format!("picture-{}.png", p.id);
    assert!(
        x.content.contains(&format!(
            "![the form](<my notes/{file}>) ![picture](<my notes/{file}>)"
        )),
        "{}",
        x.content
    );
    assert!(
        x.content
            .contains("(picture #99: not in the project any more)")
    );
    assert_eq!(x.pictures.len(), 1);
    assert_eq!(x.pictures[0].file, file);
    let x = export(None).unwrap();
    assert!(x.content.contains("the form (picture #") && x.pictures.is_empty());
    for bad in ["", "a/b", "..\\x", "a>b"] {
        assert!(export(Some(bad)).is_err(), "{bad}");
    }

    let audit = format!("{:?}", e.audit(10).unwrap());
    assert!(audit.contains("note.picture.add"), "{audit}");
    assert!(!audit.contains(&DOT[..20]), "{audit}");
}

#[tokio::test]
async fn replay_sessions_move_between_collections() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let f = e.record_flow(flow()).unwrap().0;
    let ids: Vec<i64> = ["a", "b", "c"]
        .iter()
        .map(|n| {
            e.create_replay_session(&me(), Some(n), ReplaySource::Flow(f))
                .unwrap()
                .id
        })
        .collect();
    let mv = |sessions: &[i64], from: Option<&str>, to: &str| {
        e.move_replay_sessions(
            &me(),
            &MoveReplaySessions {
                sessions: sessions.to_vec(),
                from: from.map(Into::into),
                to: to.into(),
            },
        )
    };
    let now = || -> Vec<String> {
        ids.iter()
            .map(|id| {
                e.get_replay_session(&id.to_string())
                    .unwrap()
                    .session
                    .collection
            })
            .collect()
    };
    assert_eq!(mv(&ids[..2], None, " Auth ").unwrap(), 2);
    assert_eq!(now(), ["Auth", "Auth", ""]);
    // A whole collection under a new name is a rename.
    assert_eq!(mv(&[], Some("Auth"), "Login").unwrap(), 2);
    assert_eq!(now(), ["Login", "Login", ""]);
    assert_eq!(mv(&ids[..1], None, "").unwrap(), 1);
    assert_eq!(now(), ["", "Login", ""]);
    // All or nothing.
    assert!(mv(&[ids[2], 999], None, "X").is_err());
    assert_eq!(now(), ["", "Login", ""]);
    assert!(mv(&[], None, "X").is_err());

    let edit = ReplayEdit {
        note: Some("role swap, 403 as bob".into()),
        ..Default::default()
    };
    let s = e.update_replay_session(&me(), "a", edit).unwrap();
    assert_eq!(s.note, "role swap, 403 as bob");
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "replay.move")
    );
}
