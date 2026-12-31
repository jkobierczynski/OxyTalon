//! Stopping a page of the linked browser at a chosen request or place in its
//! code, reading what the code holds there, and letting it go on.
//!
//! Without a place to stop at, nothing can stop a page: the debugger is on
//! for call stacks only and passes over every pause. With one, a page could
//! freeze itself (a `debugger` line), so a stop that is not ours goes on at
//! once, unless the person has the browser's own dev tools open, which such a
//! stop may belong to.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use oxytalon_cdp::{Connection, Event};
use oxytalon_model::page_state::{PageAnswer, PageAsk};
use oxytalon_model::pause::{
    PAUSES_MAX, PageStop, PauseOn, PausePoint, Pauses, StopCall, VARIABLE_VALUE_MAX, VARIABLES_MAX,
    Variable,
};
use oxytalon_model::source::SourceFrame;
use serde_json::{Value, json};

use crate::source::{frames, place, text};

/// How long a page may take over a command about pausing.
const COMMAND: Duration = Duration::from_secs(4);
/// Scripts whose address is remembered, per page.
const MAX_SCRIPTS: usize = 20_000;
/// Shown over a stopped page.
const MESSAGE: &str = "Paused by OxyTalon";

/// `this` as JSON, or its bytes as hex; it must not change the page.
const READ: &str = "function(max) {
  if (this instanceof ArrayBuffer || ArrayBuffer.isView(this)) {
    const b = this instanceof ArrayBuffer ? new Uint8Array(this)
      : new Uint8Array(this.buffer, this.byteOffset, this.byteLength);
    let s = '';
    for (let i = 0; i < b.length && s.length < max; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }
  return JSON.stringify(this).slice(0, max);
}";

/// A page, frame or worker.
#[derive(Default)]
struct Session {
    /// It was set up; until then its attaching sees to it.
    ready: bool,
    /// The browser's own dev tools.
    devtools: bool,
    /// Pauses are not passed over.
    armed: bool,
    /// The points told to it, with the browser's id for a place in code.
    placed: BTreeMap<u32, (PauseOn, Option<String>)>,
    /// Script ids and their addresses.
    scripts: HashMap<String, String>,
}

struct Stop {
    session: String,
    shown: PageStop,
    /// The browser's own words on each call whose values can be read.
    calls: Vec<Value>,
}

/// A command for a session.
#[derive(Debug, PartialEq)]
pub(crate) struct Step {
    method: &'static str,
    params: Value,
    /// The point it places.
    point: Option<u32>,
}

/// What an event asks for.
#[derive(Debug, PartialEq)]
pub(crate) enum Do {
    /// This session stopped for no reason of ours.
    Resume(String),
    /// This session stands still, as the person asked.
    Stopped(String),
}

#[derive(Default)]
pub(crate) struct Held {
    sessions: HashMap<String, Session>,
    points: Vec<PausePoint>,
    stops: BTreeMap<u32, Stop>,
    last_stop: u32,
}

/// The end of the id the browser gives a place in code.
fn id_end(on: &PauseOn) -> Option<String> {
    match on {
        PauseOn::Code { url, line, column } => Some(format!(
            ":{}:{}:{url}",
            line.saturating_sub(1),
            column.saturating_sub(1)
        )),
        PauseOn::Request { .. } => None,
    }
}

impl Held {
    /// Take in what the browser tells. `tab`: of the event's session.
    pub fn event(&mut self, ev: &Event, tab: u32, now_ms: i64) -> Option<Do> {
        let p = &ev.params;
        match ev.method.as_str() {
            "Target.attachedToTarget" => {
                let id = p["sessionId"].as_str()?;
                let url = p["targetInfo"]["url"].as_str().unwrap_or("");
                let s = Session {
                    devtools: crate::link::is_devtools(url),
                    ..Default::default()
                };
                self.sessions.insert(id.to_string(), s);
                return None;
            }
            "Target.detachedFromTarget" => {
                let id = p["sessionId"].as_str()?;
                self.sessions.remove(id);
                self.go(id);
                return None;
            }
            _ => {}
        }
        let session = ev.session_id.as_deref()?;
        match ev.method.as_str() {
            "Debugger.scriptParsed" => {
                let s = self.sessions.get_mut(session)?;
                let url = text(&p["url"]);
                if !url.is_empty() && s.scripts.len() < MAX_SCRIPTS {
                    s.scripts.insert(text(&p["scriptId"]), url);
                }
                None
            }
            "Runtime.executionContextsCleared" => {
                self.sessions.get_mut(session)?.scripts.clear();
                self.go(session);
                None
            }
            "Debugger.resumed" => {
                self.go(session);
                None
            }
            "Debugger.paused" => {
                self.go(session);
                let Some(at) = self.point_of(p) else {
                    // One of the dev tools' own, perhaps.
                    let theirs = self.sessions.values().any(|s| s.devtools);
                    return (!theirs).then(|| Do::Resume(session.to_string()));
                };
                self.points.retain(|q| q.point != at.point || q.keep);
                self.last_stop += 1;
                let shown = PageStop {
                    stop: self.last_stop,
                    tab,
                    since_ms: now_ms,
                    at,
                    request: text(&p["data"]["url"]),
                    calls: self.calls(session, p),
                };
                let stop = Stop {
                    session: session.to_string(),
                    shown,
                    calls: p["callFrames"].as_array().cloned().unwrap_or_default(),
                };
                self.stops.insert(self.last_stop, stop);
                Some(Do::Stopped(session.to_string()))
            }
            _ => None,
        }
    }

    fn go(&mut self, session: &str) {
        self.stops.retain(|_, s| s.session != session);
    }

    /// Which of our points stopped a page.
    fn point_of(&self, p: &Value) -> Option<PausePoint> {
        if let Some(text) = p["data"]["breakpointURL"].as_str() {
            let on = |q: &&PausePoint| matches!(&q.on, PauseOn::Request { contains } if contains == text);
            return self.points.iter().find(on).cloned();
        }
        let hit = p["hitBreakpoints"].as_array()?;
        let mut hit = hit.iter().filter_map(Value::as_str);
        hit.find_map(|id| {
            let mut points = self.points.iter();
            points.find(|q| id_end(&q.on).is_some_and(|end| id.ends_with(&end)))
        })
        .cloned()
    }

    /// The calls of a stopped page. The browser names their script by id.
    fn calls(&self, session: &str, p: &Value) -> Vec<StopCall> {
        let scripts = self.sessions.get(session).map(|s| &s.scripts);
        let calls = p["callFrames"].as_array().map_or(&[][..], Vec::as_slice);
        let mut out: Vec<StopCall> = calls
            .iter()
            .map(|c| {
                let (at, start) = (&c["location"], &c["functionLocation"]);
                let id = at["scriptId"].as_str().unwrap_or("");
                StopCall {
                    frame: SourceFrame {
                        function: text(&c["functionName"]),
                        url: scripts.and_then(|s| s.get(id)).cloned().unwrap_or_default(),
                        line: place(&at["lineNumber"]),
                        column: place(&at["columnNumber"]),
                        after: None,
                    },
                    readable: true,
                    start_line: place(&start["lineNumber"]),
                    start_column: place(&start["columnNumber"]),
                }
            })
            .collect();
        let mut earlier = frames(&p["asyncStackTrace"]);
        if let Some(f) = earlier.first_mut() {
            f.after
                .get_or_insert_with(|| match text(&p["asyncStackTrace"]["description"]) {
                    d if d.is_empty() => "async".into(),
                    d => d,
                });
        }
        out.extend(earlier.into_iter().map(|frame| StopCall {
            frame,
            ..Default::default()
        }));
        out
    }

    /// What `session` must be told so that it stops where asked, and nowhere
    /// else. They count as told from here on.
    fn steps(&mut self, session: &str) -> Vec<Step> {
        let Some(s) = self.sessions.get_mut(session).filter(|s| !s.devtools) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut step = |method, params, point| {
            out.push(Step {
                method,
                params,
                point,
            })
        };
        let points = &self.points;
        s.placed.retain(|id, (on, told)| {
            let keep = points.iter().any(|p| p.point == *id && p.on == *on);
            if !keep {
                match (&*on, told) {
                    (PauseOn::Request { contains }, _) => {
                        let params = json!({ "url": contains });
                        step("DOMDebugger.removeXHRBreakpoint", params, None);
                    }
                    (_, Some(id)) => {
                        let params = json!({ "breakpointId": id });
                        step("Debugger.removeBreakpoint", params, None);
                    }
                    _ => {}
                }
            }
            keep
        });
        for p in points {
            if s.placed.contains_key(&p.point) {
                continue;
            }
            s.placed.insert(p.point, (p.on.clone(), None));
            match &p.on {
                PauseOn::Request { contains } => step(
                    "DOMDebugger.setXHRBreakpoint",
                    json!({ "url": contains }),
                    None,
                ),
                PauseOn::Code { url, line, column } => step(
                    "Debugger.setBreakpointByUrl",
                    json!({
                        "url": url,
                        "lineNumber": line.saturating_sub(1),
                        "columnNumber": column.saturating_sub(1),
                    }),
                    Some(p.point),
                ),
            }
        }
        if s.armed == points.is_empty() {
            s.armed = !points.is_empty();
            let params = json!({ "skip": !s.armed });
            step("Debugger.setSkipAllPauses", params, None);
        }
        out
    }

    /// The browser's id for a place `steps` told of.
    fn placed(&mut self, session: &str, point: u32, reply: &Value) {
        let placed = self.sessions.get_mut(session);
        if let Some((_, id)) = placed.and_then(|s| s.placed.get_mut(&point)) {
            *id = reply["breakpointId"].as_str().map(str::to_string);
        }
    }

    fn add(&mut self, at: PausePoint) -> Result<(), String> {
        at.on.check()?;
        if let Some(p) = self.points.iter_mut().find(|p| p.on == at.on) {
            p.keep |= at.keep;
            return Ok(());
        }
        if self.points.len() >= PAUSES_MAX {
            return Err(format!("a browser stops at {PAUSES_MAX} places at most"));
        }
        self.points.retain(|p| p.point != at.point);
        self.points.push(at);
        Ok(())
    }

    fn shown(&self) -> Pauses {
        Pauses {
            points: self.points.clone(),
            stops: self.stops.values().map(|s| s.shown.clone()).collect(),
        }
    }

    fn stopped(&self, stop: u32) -> Result<&Stop, String> {
        let gone = || format!("stop {stop} is over: the page went on");
        self.stops.get(&stop).ok_or_else(gone)
    }
}

#[derive(Default)]
pub(crate) struct Pauser {
    held: Mutex<Held>,
    /// One change of what pages are told at a time, so none overtakes another.
    arming: tokio::sync::Mutex<()>,
}

impl Pauser {
    pub fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Set up a new page before it runs. It was told already that pauses are
    /// passed over. The commands are sent in order at the first poll.
    pub async fn prepare(&self, conn: &Connection, session: &str) {
        let steps = self.held().steps(session);
        self.tell(conn, session, steps).await;
    }

    /// The page is set up: see to what changed in the meantime.
    pub async fn ready(&self, conn: &Connection, session: &str) {
        if let Some(s) = self.held().sessions.get_mut(session) {
            s.ready = true;
        }
        self.arm(conn).await;
    }

    async fn tell(&self, conn: &Connection, session: &str, steps: Vec<Step>) {
        all(steps.into_iter().map(|s| async move {
            // A worker does not know request points, and a page may be gone.
            let r = conn
                .call_in(Some(session), s.method, s.params, COMMAND)
                .await;
            if let (Some(point), Ok(r)) = (s.point, r) {
                self.held().placed(session, point, &r);
            }
        }))
        .await;
    }

    /// Bring every page in line with the points there are.
    pub async fn arm(&self, conn: &Connection) {
        let _one = self.arming.lock().await;
        let todo: Vec<(String, Vec<Step>)> = {
            let mut held = self.held();
            let ready = held.sessions.iter().filter(|(_, s)| s.ready);
            let ids: Vec<String> = ready.map(|(id, _)| id.clone()).collect();
            let steps = ids.into_iter().map(|id| {
                let steps = held.steps(&id);
                (id, steps)
            });
            steps.filter(|(_, steps)| !steps.is_empty()).collect()
        };
        all(todo
            .into_iter()
            .map(|(id, steps)| async move { self.tell(conn, &id, steps).await }))
        .await;
    }

    /// Do what an event asked for.
    pub async fn act(&self, conn: &Connection, what: Do) {
        match what {
            Do::Resume(session) => {
                let _ = conn
                    .call_in(Some(&session), "Debugger.resume", json!({}), COMMAND)
                    .await;
            }
            Do::Stopped(session) => {
                // The point may have been for once.
                self.arm(conn).await;
                overlay(conn, &session, true).await;
                // It went on while the message was put up.
                let still = self.held().stops.values().any(|s| s.session == session);
                if !still {
                    overlay(conn, &session, false).await;
                }
            }
        }
    }

    pub async fn answer(&self, conn: &Connection, ask: PageAsk) -> Result<PageAnswer, String> {
        match ask {
            PageAsk::Pause { at } => {
                self.held().add(at)?;
                self.arm(conn).await;
            }
            PageAsk::Unpause { point } => {
                self.held()
                    .points
                    .retain(|p| point.is_some_and(|id| id != p.point));
                self.arm(conn).await;
            }
            PageAsk::Continue { stop } => self.go_on(conn, stop).await?,
            PageAsk::Variables { stop, frame } => {
                return self.variables(conn, stop, frame).await;
            }
            _ => {}
        }
        Ok(PageAnswer::Pauses(self.held().shown()))
    }

    async fn go_on(&self, conn: &Connection, stop: Option<u32>) -> Result<(), String> {
        let on: Vec<(u32, String)> = {
            let held = self.held();
            match stop {
                Some(n) => vec![(n, held.stopped(n)?.session.clone())],
                None => {
                    let all = held.stops.iter();
                    all.map(|(n, s)| (*n, s.session.clone())).collect()
                }
            }
        };
        let done = all(on.iter().map(|(_, session)| async move {
            overlay(conn, session, false).await;
            conn.call_in(Some(session), "Debugger.resume", json!({}), COMMAND)
                .await
        }))
        .await;
        for ((stop, _), r) in on.iter().zip(done) {
            r.map_err(|e| format!("the page does not go on: {e}"))?;
            // This stop only: the page may have stopped again already, before
            // the answer was read, and it would stand still unseen.
            self.held().stops.remove(stop);
        }
        Ok(())
    }

    /// What one call holds: its own names first, then those around it.
    async fn variables(
        &self,
        conn: &Connection,
        stop: u32,
        frame: u32,
    ) -> Result<PageAnswer, String> {
        let (session, frame) = {
            let held = self.held();
            let s = held.stopped(stop)?;
            let i = frame as usize;
            if i >= s.shown.calls.len() {
                let n = s.shown.calls.len();
                return Err(format!("stop {stop} has {n} calls; there is no call {i}"));
            }
            let frame = s.calls.get(i).cloned().ok_or(
                "the values of an earlier task are gone; only the calls above it still run",
            )?;
            (s.session.clone(), frame)
        };
        let mut found: Vec<(String, String, Value)> = Vec::new();
        let this = &frame["this"];
        for (i, scope) in frame["scopeChain"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let kind = text(&scope["type"]);
            // Everything the browser itself offers.
            if kind == "global" {
                continue;
            }
            let params = json!({
                "objectId": scope["object"]["objectId"],
                "ownProperties": true,
                "generatePreview": true,
            });
            let r = conn
                .call_in(Some(&session), "Runtime.getProperties", params, COMMAND)
                .await
                .map_err(|e| format!("its values cannot be read: {e}"))?;
            for v in r["result"].as_array().into_iter().flatten() {
                let (name, value) = (text(&v["name"]), &v["value"]);
                // An inner name hides an outer one of the same name.
                let hidden = found.iter().any(|(_, n, _)| *n == name);
                if value.is_null() || value["type"] == "function" || hidden {
                    continue;
                }
                found.push((kind.clone(), name, value.clone()));
            }
            // An object's own method keeps its keys there.
            if i == 0 && this["type"] == "object" && this["className"] != "Window" {
                found.push((kind, "this".into(), this.clone()));
            }
        }
        found.truncate(VARIABLES_MAX);
        let session = &session;
        let read = all(found.into_iter().map(|(scope, name, v)| async move {
            let (value, cut) = value_of(conn, session, &v).await;
            Variable {
                scope,
                name,
                kind: kind_of(&v),
                value,
                cut,
            }
        }))
        .await;
        Ok(PageAnswer::Variables(read))
    }
}

/// Say over a page why it stands still, or take that away again.
async fn overlay(conn: &Connection, session: &str, on: bool) {
    let set = |method: &'static str, params: Value| {
        let call = conn.call_in(Some(session), method, params, COMMAND);
        async move {
            let _ = call.await;
        }
    };
    let message = "Overlay.setPausedInDebuggerMessage";
    if on {
        tokio::join!(
            biased;
            set("DOM.enable", json!({})),
            set("Overlay.enable", json!({})),
            set(message, json!({ "message": MESSAGE })),
        );
    } else {
        tokio::join!(
            biased;
            set(message, json!({})),
            set("Overlay.disable", json!({})),
            set("DOM.disable", json!({})),
        );
    }
}

fn kind_of(v: &Value) -> String {
    match v["subtype"].as_str() {
        Some("null") => "null".into(),
        _ => match v["className"].as_str() {
            Some(c) if v["type"] == "object" => c.into(),
            _ => text(&v["type"]),
        },
    }
}

/// A value as text, and whether it is cut.
async fn value_of(conn: &Connection, session: &str, v: &Value) -> (String, bool) {
    let plain = matches!(
        v["subtype"].as_str(),
        None | Some("array" | "typedarray" | "arraybuffer" | "dataview")
    );
    if let (true, Some(id)) = (
        plain,
        v["objectId"].as_str().filter(|_| v["type"] == "object"),
    ) {
        let params = json!({
            "objectId": id,
            "functionDeclaration": READ,
            // One more, which tells that it is cut.
            "arguments": [{ "value": VARIABLE_VALUE_MAX + 1 }],
            "returnByValue": true,
            "throwOnSideEffect": true,
            "silent": true,
        });
        let r = conn
            .call_in(Some(session), "Runtime.callFunctionOn", params, COMMAND)
            .await;
        // Nothing in it that JSON writes: the browser's own view says more.
        if let Ok(r) = r
            && let Some(s) = r["result"]["value"].as_str().filter(|s| *s != "{}")
        {
            return (s.to_string(), s.len() > VARIABLE_VALUE_MAX);
        }
    }
    shown(v)
}

/// A value in the words the browser gave with it.
fn shown(v: &Value) -> (String, bool) {
    if let Some(s) = v["value"].as_str() {
        return (s.to_string(), false);
    }
    if v["type"] == "undefined" {
        return ("undefined".into(), false);
    }
    let preview = &v["preview"];
    let mut parts: Vec<String> = Vec::new();
    for p in preview["properties"].as_array().into_iter().flatten() {
        let value = match p["value"].as_str() {
            Some(s) if p["type"] == "string" => json!(s).to_string(),
            Some(s) => s.to_string(),
            None => text(&p["type"]),
        };
        parts.push(format!("{}: {value}", text(&p["name"])));
    }
    for e in preview["entries"].as_array().into_iter().flatten() {
        let side = |v: &Value| match v["description"].as_str() {
            Some(s) if v["type"] == "string" => json!(s).to_string(),
            _ => text(&v["description"]),
        };
        parts.push(match &e["key"] {
            Value::Null => side(&e["value"]),
            k => format!("{} => {}", side(k), side(&e["value"])),
        });
    }
    let name = match v["description"].as_str() {
        Some(d) => d.to_string(),
        None => v["value"].to_string(),
    };
    if parts.is_empty() {
        return (name, false);
    }
    let cut = preview["overflow"] == true;
    let more = if cut { ", ..." } else { "" };
    (format!("{name} {{ {}{more} }}", parts.join(", ")), cut)
}

/// Run them together, each started in turn, and give what they gave in the
/// same order.
async fn all<F: Future>(each: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut each: Vec<_> = each.into_iter().map(|f| (Box::pin(f), None)).collect();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for (f, out) in &mut each {
            if out.is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(o) => *out = Some(o),
                    std::task::Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    each.into_iter().filter_map(|(_, out)| out).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "https://a.test/app.js";

    fn ev(session: &str, method: &str, params: Value) -> Event {
        Event {
            method: method.into(),
            params,
            session_id: (!session.is_empty()).then(|| session.into()),
        }
    }

    fn attached(held: &mut Held, session: &str, url: &str) {
        let params = json!({ "sessionId": session, "targetInfo": { "type": "page", "url": url } });
        assert_eq!(
            held.event(&ev("", "Target.attachedToTarget", params), 0, 0),
            None
        );
    }

    fn code(point: u32, line: u32) -> PausePoint {
        PausePoint {
            point,
            on: PauseOn::Code {
                url: APP.into(),
                line,
                column: 5,
            },
            keep: false,
        }
    }

    fn request(point: u32, contains: &str, keep: bool) -> PausePoint {
        PausePoint {
            point,
            on: PauseOn::Request {
                contains: contains.into(),
            },
            keep,
        }
    }

    fn paused(session: &str, hit: &str) -> Event {
        let call = json!({
            "functionName": "send",
            "location": { "scriptId": "9", "lineNumber": 1, "columnNumber": 4 },
            "functionLocation": { "scriptId": "9", "lineNumber": 0, "columnNumber": 13 },
        });
        let earlier = json!({
            "description": "await",
            "callFrames": [{ "functionName": "go", "url": APP, "lineNumber": 7, "columnNumber": 0 }],
        });
        ev(
            session,
            "Debugger.paused",
            json!({ "callFrames": [call], "hitBreakpoints": [hit], "asyncStackTrace": earlier }),
        )
    }

    fn asked_for(session: &str, text: &str) -> Event {
        let data = json!({ "breakpointURL": text, "url": "https://a.test/api/orders" });
        ev(
            session,
            "Debugger.paused",
            json!({ "callFrames": [], "reason": "XHR", "data": data }),
        )
    }

    fn methods(steps: &[Step]) -> Vec<&str> {
        steps.iter().map(|s| s.method).collect()
    }

    #[test]
    fn pages_are_told_only_what_changed() {
        let mut h = Held::default();
        attached(&mut h, "p", "https://a.test/");
        attached(&mut h, "d", "devtools://devtools/x.html");
        assert!(h.steps("p").is_empty(), "no point, nothing to tell");
        h.add(code(1, 2)).unwrap();
        h.add(request(2, "/api", true)).unwrap();
        assert!(h.steps("d").is_empty(), "the dev tools are left alone");
        let told = h.steps("p");
        assert_eq!(
            methods(&told),
            [
                "Debugger.setBreakpointByUrl",
                "DOMDebugger.setXHRBreakpoint",
                "Debugger.setSkipAllPauses"
            ]
        );
        assert_eq!(
            told[0].params,
            json!({ "url": APP, "lineNumber": 1, "columnNumber": 4 })
        );
        assert_eq!(told[2].params, json!({ "skip": false }));
        assert!(h.steps("p").is_empty());
        h.placed("p", 1, &json!({ "breakpointId": format!("1:1:4:{APP}") }));
        // The same place again is the same point.
        h.add(code(3, 2)).unwrap();
        assert_eq!(h.points.len(), 2);
        h.points.clear();
        let told = h.steps("p");
        assert_eq!(
            methods(&told),
            [
                "Debugger.removeBreakpoint",
                "DOMDebugger.removeXHRBreakpoint",
                "Debugger.setSkipAllPauses"
            ]
        );
        assert_eq!(told[2].params, json!({ "skip": true }));
    }

    #[test]
    fn a_page_stops_once_or_each_time() {
        let mut h = Held::default();
        attached(&mut h, "p", "https://a.test/");
        let parsed = json!({ "scriptId": "9", "url": APP });
        h.event(&ev("p", "Debugger.scriptParsed", parsed), 1, 0);
        h.add(code(1, 2)).unwrap();
        h.add(request(2, "/api", true)).unwrap();

        let hit = format!("1:1:4:{APP}");
        let got = h.event(&paused("p", &hit), 3, 42);
        assert_eq!(got, Some(Do::Stopped("p".into())));
        let s = h.shown();
        assert_eq!(s.points, [request(2, "/api", true)], "once is over");
        let stop = &s.stops[0];
        assert_eq!((stop.stop, stop.tab, stop.since_ms), (1, 3, 42));
        let [send, go] = &stop.calls[..] else {
            panic!("{:?}", stop.calls)
        };
        assert_eq!(send.frame.to_string(), format!("send ({APP}:2:5)"));
        assert_eq!(
            (send.readable, send.start_line, send.start_column),
            (true, 1, 14)
        );
        assert_eq!(
            (go.readable, go.frame.after.as_deref()),
            (false, Some("await"))
        );

        h.event(&ev("p", "Debugger.resumed", json!({})), 1, 0);
        assert!(h.shown().stops.is_empty());
        for n in 2..4 {
            assert_eq!(
                h.event(&asked_for("p", "/api"), 1, 0),
                Some(Do::Stopped("p".into()))
            );
            let s = h.shown();
            assert_eq!((s.stops.len(), s.stops[0].stop, s.points.len()), (1, n, 1));
            assert_eq!(s.stops[0].request, "https://a.test/api/orders");
        }
        // A page that is left or closed stands still no more.
        h.event(
            &ev("p", "Runtime.executionContextsCleared", json!({})),
            1,
            0,
        );
        assert!(h.shown().stops.is_empty());
        h.event(&asked_for("p", "/api"), 1, 0);
        let gone = json!({ "sessionId": "p" });
        h.event(&ev("", "Target.detachedFromTarget", gone), 1, 0);
        assert!(h.shown().stops.is_empty());
    }

    #[test]
    fn a_page_cannot_freeze_itself() {
        let mut h = Held::default();
        attached(&mut h, "p", "https://a.test/");
        h.add(request(1, "/api", false)).unwrap();
        // A `debugger` line, and a place that is ours no longer.
        for hit in ["", "1:1:4:https://a.test/other.js"] {
            assert_eq!(
                h.event(&paused("p", hit), 1, 0),
                Some(Do::Resume("p".into()))
            );
        }
        assert_eq!(
            h.event(&asked_for("p", "/else"), 1, 0),
            Some(Do::Resume("p".into()))
        );
        // With the dev tools open it may be the person's own.
        attached(&mut h, "d", "devtools://devtools/x.html");
        assert_eq!(h.event(&paused("p", ""), 1, 0), None);
        assert!(h.shown().stops.is_empty());
        assert_eq!(h.points.len(), 1);
    }

    /// A page that goes on may stop again before the browser's answer to
    /// "go on" is read: that stop is kept, or nobody could end it.
    #[tokio::test]
    async fn a_page_that_stops_again_at_once_is_still_shown() {
        use std::io::{BufRead, BufReader, Write};
        for which in [Some(1), None] {
            let pauser = std::sync::Arc::new(Pauser::default());
            {
                let mut h = pauser.held();
                attached(&mut h, "p", "https://a.test/");
                h.add(request(1, "/api", true)).unwrap();
                h.event(&asked_for("p", "/api"), 1, 0);
            }
            let (from_us, to_browser) = std::io::pipe().unwrap();
            let (from_browser, mut to_us) = std::io::pipe().unwrap();
            let page = pauser.clone();
            std::thread::spawn(move || {
                for msg in BufReader::new(from_us).split(0) {
                    let Ok(msg) = msg else { break };
                    let v: Value = serde_json::from_slice(&msg).unwrap();
                    if v["method"] == "Debugger.resume" {
                        let mut h = page.held();
                        h.event(&ev("p", "Debugger.resumed", json!({})), 1, 0);
                        h.event(&asked_for("p", "/api"), 1, 0);
                    }
                    let reply = json!({ "id": v["id"], "result": {} });
                    if write!(to_us, "{reply}\0").is_err() {
                        break;
                    }
                }
            });
            let (conn, _events) = Connection::start(from_browser, to_browser);
            pauser.go_on(&conn, which).await.unwrap();
            let stops = pauser.held().shown().stops;
            assert_eq!(stops.iter().map(|s| s.stop).collect::<Vec<_>>(), [2]);
        }
    }

    #[test]
    fn values_without_json_are_shown_in_the_browsers_words() {
        assert_eq!(
            shown(&json!({ "type": "string", "value": "a\nb" })).0,
            "a\nb"
        );
        assert_eq!(shown(&json!({ "type": "undefined" })).0, "undefined");
        assert_eq!(
            shown(&json!({ "type": "object", "subtype": "null", "value": null })).0,
            "null"
        );
        assert_eq!(
            shown(&json!({ "type": "bigint", "description": "12n" })).0,
            "12n"
        );
        let map = json!({
            "type": "object", "subtype": "map", "className": "Map", "description": "Map(1)",
            "preview": {
                "overflow": true,
                "properties": [{ "name": "size", "type": "number", "value": "1" }],
                "entries": [{
                    "key": { "type": "string", "description": "k\"" },
                    "value": { "type": "number", "description": "2" },
                }],
            },
        });
        assert_eq!(
            shown(&map),
            (r#"Map(1) { size: 1, "k\"" => 2, ... }"#.into(), true)
        );
        assert_eq!(kind_of(&map), "Map");
    }
}
