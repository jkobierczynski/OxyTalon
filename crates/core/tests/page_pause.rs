//! Pausing pages of linked browsers: every browser gets the place under one
//! number, a stop is found without guessing, people alone pause, go on and
//! read values, and no value is left behind.

use std::sync::{Arc, Mutex};

use oxytalon_core::page_pause::{PausedValuesReq, SetPauseReq};
use oxytalon_core::page_state::Asked;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::page_state::{PageAnswer, PageAsk};
use oxytalon_model::pause::{PageStop, PausePoint, Pauses, StopCall, Variable};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, ErrorCode, Origin};
use serde_json::{Value, json};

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

/// A browser that stands still at each place at once. As a real one, it drops a
/// place that is for once when it does; here only one with `at-once` in it.
fn browser(engine: &Arc<Engine>) -> tokio::task::JoinHandle<()> {
    let mut asks = engine.attach_browser(&me(), "Chrome/1").unwrap();
    let engine = engine.clone();
    let held = Mutex::new(Pauses::default());
    tokio::spawn(async move {
        while let Some(Asked { id, ask }) = asks.recv().await {
            let said = {
                let mut p = held.lock().unwrap();
                match &ask {
                    PageAsk::Pause { at } => {
                        let number = p.stops.len() as u32 + 1;
                        p.stops.push(stop(number, at));
                        if !format!("{:?}", at.on).contains("at-once") {
                            p.points.push(at.clone());
                        }
                    }
                    PageAsk::Unpause { point } => {
                        p.points.retain(|q| point.is_some_and(|n| n != q.point))
                    }
                    PageAsk::Continue { stop } => {
                        p.stops.retain(|s| stop.is_some_and(|n| n != s.stop))
                    }
                    _ => {}
                }
                match ask_values(&ask) {
                    Some(v) => PageAnswer::Variables(vec![v]),
                    None => PageAnswer::Pauses(p.clone()),
                }
            };
            engine.answer_browser(&me(), id, said).unwrap();
        }
    })
}

fn stop(stop: u32, at: &PausePoint) -> PageStop {
    PageStop {
        stop,
        tab: 1,
        since_ms: 5,
        at: at.clone(),
        request: String::new(),
        calls: vec![StopCall::default()],
    }
}

fn ask_values(ask: &PageAsk) -> Option<Variable> {
    let PageAsk::Variables { stop, frame } = ask else {
        return None;
    };
    Some(Variable {
        name: format!("{stop}/{frame}"),
        value: "the-key".into(),
        ..Default::default()
    })
}

fn req(v: Value) -> SetPauseReq {
    serde_json::from_value(v).unwrap()
}

async fn set(engine: &Engine, v: Value) -> Result<Value, Error> {
    engine.set_page_pause_json(&me(), req(v)).await
}

fn values(browser: Option<u32>, stop: Option<u32>, frame: u32) -> PausedValuesReq {
    PausedValuesReq {
        browser,
        stop,
        frame,
    }
}

#[tokio::test]
async fn a_place_that_stops_a_page_at_once_still_has_its_number() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let _browser = browser(&engine);
    let pause = json!({ "do": "pause", "at": { "on": "request", "contains": "/at-once" } });
    for number in 1..=2 {
        let v = set(&engine, pause.clone()).await.unwrap();
        assert_eq!(v["points"], json!([]), "{v}");
        assert_eq!(v["added"], number, "{v}");
    }
}

#[tokio::test]
async fn a_place_goes_to_every_browser_and_its_stops_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let orders = json!({ "on": "request", "contains": "/api/orders?key=in-the-query" });
    let pause = json!({ "do": "pause", "at": orders });
    let e = set(&engine, pause.clone()).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound, "{e}");
    let v = engine.page_pauses_json().await.unwrap();
    assert_eq!(
        v,
        json!({ "browsers": [], "points": [], "stops": [], "notes": [] })
    );

    let _first = browser(&engine);
    let v = set(&engine, pause).await.unwrap();
    assert_eq!(
        (&v["added"], &v["points"][0]["keep"]),
        (&json!(1), &json!(false))
    );
    let got = engine
        .paused_values_json(&me(), values(None, None, 2))
        .await
        .unwrap();
    assert_eq!(got["variables"][0]["name"], "1/2");
    assert_eq!(got["variables"][0]["value"], "the-key");

    // A second browser: the next place has a number neither has used, and
    // which stop is meant must be said.
    let _second = browser(&engine);
    let code = json!({ "on": "code", "url": "https://a.test/a.js", "line": 3, "column": 0 });
    let v = set(&engine, json!({ "do": "pause", "at": code, "keep": true }))
        .await
        .unwrap();
    assert_eq!(v["added"], 2, "{v}");
    let points = v["points"].as_array().unwrap();
    assert_eq!(points.len(), 2, "{v}");
    assert_eq!(points[1]["text"], "https://a.test/a.js:3");
    assert_eq!(v["stops"].as_array().unwrap().len(), 3, "{v}");
    let ask = async |b, s| engine.paused_values_json(&me(), values(b, s, 0)).await;
    for vague in [(None, None), (None, Some(1)), (Some(1), None)] {
        let e = ask(vague.0, vague.1).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{vague:?}");
    }
    assert_eq!(ask(Some(2), None).await.unwrap()["stop"], 1);
    assert_eq!(ask(None, Some(2)).await.unwrap()["browser"], 1);
    let e = ask(None, Some(9)).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);

    let one = json!({ "do": "continue", "browser": 2, "stop": 1 });
    let v = set(&engine, one).await.unwrap();
    assert_eq!(v["stops"].as_array().unwrap().len(), 2, "{v}");
    let v = set(&engine, json!({ "do": "continue" })).await.unwrap();
    assert_eq!(v["stops"], json!([]));
    let e = set(&engine, json!({ "do": "unpause", "point": 7 })).await;
    assert_eq!(e.unwrap_err().code, ErrorCode::NotFound);
    let v = set(&engine, json!({ "do": "unpause", "point": 1 })).await;
    assert_eq!(v.unwrap()["points"].as_array().unwrap().len(), 1);
    let v = set(&engine, json!({ "do": "unpause" })).await.unwrap();
    assert_eq!(v["points"], json!([]));

    // The audit log says who paused where, and holds no value.
    let log = format!("{:?}", engine.audit(100).unwrap());
    for has in [
        "browser.pause",
        "browser.unpause",
        "browser.continue",
        "/api/orders",
    ] {
        assert!(log.contains(has), "no {has} in {log}");
    }
    assert!(
        !log.contains("the-key") && !log.contains("in-the-query"),
        "{log}"
    );
}

#[tokio::test]
async fn pausing_and_values_are_for_people() {
    let dir = tempfile::tempdir().unwrap();
    let engine = open(&dir);
    let _b = browser(&engine);
    let any = json!({ "do": "pause", "at": { "on": "request", "contains": "" } });
    set(&engine, any.clone()).await.unwrap();
    for change in [
        any.clone(),
        json!({ "do": "unpause" }),
        json!({ "do": "continue" }),
    ] {
        let e = engine.set_page_pause_json(&agent(), req(change)).await;
        assert_eq!(e.unwrap_err().code, ErrorCode::PermissionDenied);
    }
    let e = engine
        .paused_values_json(&agent(), Default::default())
        .await;
    assert_eq!(e.unwrap_err().code, ErrorCode::PermissionDenied);
    let v = engine.page_pauses_json().await.unwrap();
    assert_eq!(v["stops"].as_array().unwrap().len(), 1, "{v}");

    for bad in [
        json!({ "do": "pause" }),
        json!({ "do": "pause", "at": { "on": "request", "contains": "x" }, "flow": 1 }),
        json!({ "do": "pause", "at": { "on": "code", "url": "", "line": 1, "column": 0 } }),
    ] {
        let e = set(&engine, bad.clone()).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{bad}");
    }
    let e = set(&engine, json!({ "do": "pause", "flow": 99 })).await;
    assert_eq!(e.unwrap_err().code, ErrorCode::NotFound);

    engine.set_module_enabled(&me(), "browser", false).unwrap();
    let e = engine.page_pauses_json().await.unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let e = set(&engine, any).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
}
