//! Asking a linked browser what an open page holds: the engine passes
//! questions and answers on, keeps nothing, gives values to people only, and
//! nobody waits for a browser that is gone.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::page_state::{Asked, PageStateReq, PageValueReq};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::page_state::{
    BrowserTab, ConsoleEntry, PageAnswer, PageAsk, PageState, StateArea, StateEntry, StateKey,
    StateValue,
};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use serde_json::json;
use tokio::sync::mpsc::Receiver;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn agent() -> Origin {
    Origin::Agent("a1".into())
}

fn open(dir: &tempfile::TempDir) -> Arc<Engine> {
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let scope = SystemScopeSource::Fixed(SystemScope::Absent);
    Engine::open(&p, scope, Default::default(), "test").unwrap()
}

fn key(name: &str) -> StateKey {
    StateKey {
        area: StateArea::LocalStorage,
        of: "https://a.test".into(),
        path: String::new(),
        name: name.into(),
    }
}

/// A browser with one tab, numbered `tab` and loaded at `loaded_ms`, whose
/// page keeps a token and logged it.
fn browser(engine: &Arc<Engine>, tab: u32, loaded_ms: i64) -> tokio::task::JoinHandle<()> {
    let mut asks = engine.attach_browser(&me(), "Chrome/1").unwrap();
    let engine = engine.clone();
    tokio::spawn(async move {
        while let Some(Asked { id, ask }) = asks.recv().await {
            let said = match ask {
                PageAsk::Tabs => PageAnswer::Tabs(vec![BrowserTab {
                    tab,
                    url: "https://a.test/".into(),
                    title: "A\nshop".into(),
                    loaded_ms,
                }]),
                PageAsk::State { .. } => PageAnswer::State(PageState {
                    entries: vec![StateEntry {
                        key: key("token"),
                        size: 9,
                        cookie: None,
                    }],
                    console: vec![ConsoleEntry {
                        level: "log".into(),
                        kind: "console".into(),
                        text: "token: abcdef0123456789".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                PageAsk::Value { entry, .. } if entry == key("token") => {
                    PageAnswer::Value(StateValue::of("the-value".into()))
                }
                PageAsk::Value { .. } => PageAnswer::Failed("it is no longer there".into()),
                _ => PageAnswer::Failed("this browser never pauses".into()),
            };
            engine.answer_browser(&me(), id, said).unwrap();
        }
    })
}

fn value(browser: Option<u32>, name: &str) -> PageValueReq {
    PageValueReq {
        browser,
        tab: 1,
        entry: key(name),
    }
}

#[tokio::test]
async fn a_page_is_shown_and_its_values_are_for_people() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let v = engine.page_state_json(Default::default()).await.unwrap();
    assert_eq!(
        v,
        json!({ "browsers": [], "tabs": [], "shown": null, "notes": [] })
    );

    let first = browser(&engine, 1, 10);
    let v = engine.page_state_json(Default::default()).await.unwrap();
    assert_eq!(v["tabs"][0]["title"], "Ashop", "{v}");
    let shown = &v["shown"];
    assert_eq!((&shown["browser"], &shown["tab"]), (&json!(1), &json!(1)));
    assert_eq!(shown["entries"][0]["name"], "token");
    assert_eq!(shown["console"][0]["about"], json!(["secret"]));
    let all = v.to_string();
    assert!(
        !all.contains("the-value") && !all.contains("0123456789"),
        "{all}"
    );

    let got = engine.page_value_json(&me(), value(None, "token")).await;
    assert_eq!(got.unwrap()["value"], "the-value");
    let e = engine.page_value_json(&me(), value(None, "gone")).await;
    assert!(e.unwrap_err().message.contains("no longer there"));
    let e = engine.page_value_json(&agent(), value(None, "token")).await;
    assert_eq!(e.unwrap_err().code, ErrorCode::PermissionDenied);

    // Another browser: the page loaded last is shown, and a value needs to
    // know which of the two.
    let _second = browser(&engine, 3, 20);
    let v = engine.page_state_json(Default::default()).await.unwrap();
    assert_eq!(
        (&v["shown"]["browser"], &v["shown"]["tab"]),
        (&json!(2), &json!(3))
    );
    let one = PageStateReq {
        browser: Some(1),
        ..Default::default()
    };
    let v = engine.page_state_json(one).await.unwrap();
    assert_eq!(v["shown"]["browser"], 1);
    let e = engine.page_value_json(&me(), value(None, "token")).await;
    assert_eq!(e.unwrap_err().code, ErrorCode::InvalidArgument);
    let no_tab = PageStateReq {
        tab: Some(9),
        ..Default::default()
    };
    let e = engine.page_state_json(no_tab).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);

    first.abort();
    let _ = first.await;
    let v = engine.page_state_json(Default::default()).await.unwrap();
    assert_eq!(v["browsers"], json!([{ "browser": 2, "name": "Chrome/1" }]));
    let e = engine.page_value_json(&me(), value(Some(1), "token")).await;
    assert_eq!(e.unwrap_err().code, ErrorCode::NotFound);
}

#[tokio::test]
async fn agents_do_not_speak_for_a_browser_and_the_module_gates_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let e = engine.attach_browser(&agent(), "x").unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let said = PageAnswer::Tabs(Vec::new());
    let e = engine.answer_browser(&agent(), 1, said).unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    engine.set_module_enabled(&me(), "browser", false).unwrap();
    let e = engine.attach_browser(&me(), "x").unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let e = engine
        .page_state_json(Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
}

/// A browser that closes with a question open ends the wait at once.
#[tokio::test]
async fn nobody_waits_for_a_browser_that_closed() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let mut asks: Receiver<Asked> = engine.attach_browser(&me(), "x").unwrap();
    let closes = async {
        let asked = asks.recv().await.unwrap();
        drop(asks);
        asked.id
    };
    let who = me();
    let ask = engine.page_value_json(&who, value(None, "token"));
    let both = async { tokio::join!(ask, closes) };
    let (e, id) = tokio::time::timeout(Duration::from_secs(5), both)
        .await
        .expect("still waiting");
    assert_eq!(e.unwrap_err().code, ErrorCode::NotFound);
    // Its answer, too late, is dropped.
    let late = PageAnswer::Value(StateValue::of("x".into()));
    engine.answer_browser(&me(), id, late).unwrap();
}
