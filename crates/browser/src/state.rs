//! What the pages of a linked browser hold ([`oxytalon_model::page_state`]):
//! the daemon asks over a stream the link keeps open, and the link asks the
//! browser. Only console messages are kept here, because the browser tells
//! them once; storage and cookies are read when somebody asks.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxytalon_api::{Client, pb};
use oxytalon_cdp::{CdpError, Connection, Event};
use oxytalon_model::SourceFrame;
use oxytalon_model::page_state::{
    BrowserTab, CONSOLE_MAX, ConsoleEntry, CookieFlags, PageAnswer, PageAsk, PageState, StateArea,
    StateEntry, StateKey, StateValue,
};
use serde_json::{Value, json};

use crate::live::has_document;
use crate::pause::Pauser;
use crate::source::{frames, place, text};

/// How long the browser may take over one answer. Less than the daemon
/// waits, so that it hears why.
const ANSWER: Duration = Duration::from_secs(8);
/// How long the browser may take to forget its cache.
const CLEAR: Duration = Duration::from_secs(3);
/// How long until a daemon that does not take the link is asked again.
const AGAIN: Duration = Duration::from_secs(3);

/// The tabs of the browser.
#[derive(Default)]
pub(crate) struct Tabs {
    tabs: BTreeMap<u32, Tab>,
    /// Pages and frames with a process of their own: their session and tab.
    documents: HashMap<String, u32>,
}

struct Tab {
    session: String,
    /// The browser's own id of it.
    target: String,
    loaded_ms: i64,
    console: VecDeque<ConsoleEntry>,
    /// Messages let go of.
    dropped: u64,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl Tabs {
    /// Take in an event of tab `tab` (0: of no tab in particular).
    pub(crate) fn event(&mut self, ev: &Event, tab: u32) {
        let p = &ev.params;
        match ev.method.as_str() {
            "Target.attachedToTarget" => {
                let info = &p["targetInfo"];
                let kind = info["type"].as_str().unwrap_or("");
                let session = text(&p["sessionId"]);
                if tab == 0 || !has_document(kind) {
                    return;
                }
                self.documents.insert(session.clone(), tab);
                if kind == "page" {
                    self.tabs.insert(
                        tab,
                        Tab {
                            session,
                            target: text(&info["targetId"]),
                            loaded_ms: now_ms(),
                            console: VecDeque::new(),
                            dropped: 0,
                        },
                    );
                }
            }
            "Target.detachedFromTarget" => {
                let session = p["sessionId"].as_str().unwrap_or("");
                if let Some(tab) = self.documents.remove(session)
                    && self.tabs.get(&tab).is_some_and(|t| t.session == session)
                {
                    self.tabs.remove(&tab);
                }
            }
            // Another page in the tab: the old one's messages go with it.
            "Runtime.executionContextsCleared" => {
                if let Some(t) = self.tabs.get_mut(&tab)
                    && ev.session_id.as_deref() == Some(t.session.as_str())
                {
                    t.console.clear();
                    t.dropped = 0;
                    t.loaded_ms = now_ms();
                }
            }
            _ => {
                if let Some(t) = self.tabs.get_mut(&tab)
                    && let Some(entry) = message(ev)
                {
                    t.keep(entry);
                }
            }
        }
    }

    /// The sessions with documents in a tab, the page's own first.
    fn documents(&self, tab: u32) -> Vec<String> {
        let Some(page) = self.tabs.get(&tab) else {
            return Vec::new();
        };
        let frames = self
            .documents
            .iter()
            .filter(|(s, t)| **t == tab && **s != page.session)
            .map(|(s, _)| s.clone());
        std::iter::once(page.session.clone())
            .chain(frames)
            .collect()
    }
}

impl Tab {
    /// A message written again only counts; one too many pushes out the
    /// oldest that is neither an error nor a warning, else the oldest.
    fn keep(&mut self, mut entry: ConsoleEntry) {
        let same = |e: &ConsoleEntry| {
            (&e.level, &e.kind, &e.text, e.stack.first())
                == (&entry.level, &entry.kind, &entry.text, entry.stack.first())
        };
        if let Some(i) = self.console.iter().position(same)
            && let Some(old) = self.console.remove(i)
        {
            entry.count = entry.count.saturating_add(old.count);
        } else if self.console.len() >= CONSOLE_MAX {
            let quiet = |e: &ConsoleEntry| !matches!(e.level.as_str(), "error" | "warning");
            let i = self.console.iter().position(quiet).unwrap_or(0);
            self.console.remove(i);
            self.dropped += 1;
        }
        self.console.push_back(entry);
    }
}

/// The console message an event is about.
fn message(ev: &Event) -> Option<ConsoleEntry> {
    let p = &ev.params;
    let (level, kind, text, stack) = match ev.method.as_str() {
        "Runtime.exceptionThrown" => {
            let d = &p["exceptionDetails"];
            let mut stack = frames(&d["stackTrace"]);
            if stack.is_empty() {
                stack = vec![SourceFrame {
                    url: text(&d["url"]),
                    line: place(&d["lineNumber"]),
                    column: place(&d["columnNumber"]),
                    ..Default::default()
                }];
            }
            let what = match &d["exception"] {
                Value::Null => String::new(),
                e => argument(e),
            };
            let text = format!("{} {what}", text(&d["text"]));
            ("error", "exception".to_string(), text, stack)
        }
        "Runtime.consoleAPICalled" => {
            let level = match p["type"].as_str()? {
                "error" | "assert" => "error",
                "warning" => "warning",
                "info" => "info",
                "debug" => "debug",
                // Tables, counters and timers included; not the commands
                // that only change how the console looks.
                "clear" | "endGroup" | "profile" | "profileEnd" => return None,
                _ => "log",
            };
            let args = p["args"].as_array().map_or(&[][..], Vec::as_slice);
            (
                level,
                "console".into(),
                written(args),
                frames(&p["stackTrace"]),
            )
        }
        "Log.entryAdded" => {
            let e = &p["entry"];
            let level = match e["level"].as_str()? {
                "error" => "error",
                "warning" => "warning",
                "info" => "info",
                _ => "debug",
            };
            let kind = text(&e["source"]);
            let url = text(&e["url"]);
            let mut said = text(&e["text"]);
            let mut stack = frames(&e["stackTrace"]);
            if kind == "network" {
                // The address is that of what did not load.
                said = format!("{said} {url}");
            } else if stack.is_empty() && !url.is_empty() {
                stack = vec![SourceFrame {
                    url,
                    line: place(&e["lineNumber"]),
                    ..Default::default()
                }];
            }
            (level, kind, said, stack)
        }
        _ => return None,
    };
    let entry = ConsoleEntry {
        ts_ms: now_ms(),
        level: level.into(),
        kind,
        text: text.trim().into(),
        count: 1,
        stack,
        about: Vec::new(),
    }
    .bounded();
    (!entry.text.is_empty()).then_some(entry)
}

/// What `console.log` shows for its arguments: `%s` and its like in the
/// first take the next ones in.
fn written(args: &[Value]) -> String {
    let mut rest = args.iter();
    let mut out = String::new();
    if let Some(first) = args.first().and_then(|a| a["value"].as_str()) {
        rest.next();
        let mut parts = first.split('%');
        out.push_str(parts.next().unwrap_or(""));
        for part in parts {
            let kind = part.chars().next();
            match kind {
                // Only colours the text.
                Some('c') if rest.len() > 0 => {
                    rest.next();
                    out.push_str(&part[1..]);
                }
                Some('s' | 'd' | 'i' | 'f' | 'o' | 'O') if rest.len() > 0 => {
                    out.push_str(&rest.next().map(argument).unwrap_or_default());
                    out.push_str(&part[1..]);
                }
                _ => {
                    out.push('%');
                    out.push_str(part);
                }
            }
        }
    }
    for a in rest {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&argument(a));
    }
    out
}

/// One value a script wrote, as text.
fn argument(a: &Value) -> String {
    let fields = a["preview"]["properties"].as_array();
    match (&a["value"], fields) {
        (Value::String(s), _) => s.clone(),
        (Value::Null, Some(fields)) if a["subtype"] != "error" => {
            let list = a["preview"]["subtype"] == "array";
            let fields: Vec<String> = fields
                .iter()
                .map(|f| {
                    let value = f["value"].as_str().unwrap_or("...");
                    match f["name"].as_str() {
                        Some(name) if !list => format!("{name}: {value}"),
                        _ => value.to_string(),
                    }
                })
                .collect();
            let more = if a["preview"]["overflow"] == true {
                ", ..."
            } else {
                ""
            };
            let (open, close) = if list { ('[', ']') } else { ('{', '}') };
            format!("{open}{}{more}{close}", fields.join(", "))
        }
        (Value::Null, _) => {
            let d = [&a["unserializableValue"], &a["description"], &a["type"]];
            let d = d.iter().find_map(|v| v.as_str()).unwrap_or("");
            // An error's description ends with its stack, which is told
            // apart from it.
            let d = d.split("\n    at ").next().unwrap_or("");
            if a["subtype"] == "null" { "null" } else { d }.to_string()
        }
        (v, _) => v.to_string(),
    }
}

/// One thing a page keeps, with its value.
struct Kept {
    key: StateKey,
    value: String,
    cookie: Option<CookieFlags>,
}

/// Whose storage a browser's storage key is: an origin. A frame of another
/// site has storage of its own for each site it is shown in.
fn storage_of(key: &str) -> String {
    match key.split_once("/^0") {
        Some((origin, site)) => format!("{origin} in {site}"),
        None => key.trim_end_matches('/').into(),
    }
}

/// The storage and cookies of a tab's page and its frames, and what could not
/// be read.
async fn kept(
    conn: &Connection,
    sessions: &[String],
) -> Result<(Vec<Kept>, Vec<String>), CdpError> {
    let mut out: Vec<Kept> = Vec::new();
    let mut notes = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for session in sessions {
        let ask = |method: &'static str, params: Value| {
            conn.call_in(Some(session), method, params, ANSWER)
        };
        let tree = match ask("Page.getFrameTree", json!({})).await {
            Ok(t) => t,
            // A frame that went away meanwhile; the page itself must answer.
            Err(CdpError::Protocol { .. }) if session != &sessions[0] => continue,
            Err(e) => return Err(e),
        };
        let mut todo = vec![&tree["frameTree"]];
        while let Some(node) = todo.pop() {
            todo.extend(node["childFrames"].as_array().into_iter().flatten());
            let url = text(&node["frame"]["url"]);
            if url.starts_with("http") && !urls.contains(&url) {
                urls.push(url);
            }
            let frame = json!({ "frameId": node["frame"]["id"] });
            // Frames without an origin (`data:`, sandboxed) have no storage.
            let Ok(key) = ask("Storage.getStorageKeyForFrame", frame).await else {
                continue;
            };
            let key = text(&key["storageKey"]);
            if key.is_empty() || seen.contains(&key) {
                continue;
            }
            for (area, local) in [
                (StateArea::LocalStorage, true),
                (StateArea::SessionStorage, false),
            ] {
                let id = json!({ "storageId": { "storageKey": key, "isLocalStorage": local } });
                match ask("DOMStorage.getDOMStorageItems", id).await {
                    Ok(items) => {
                        for item in items["entries"].as_array().into_iter().flatten() {
                            out.push(Kept {
                                key: StateKey {
                                    area,
                                    of: storage_of(&key),
                                    path: String::new(),
                                    name: text(&item[0]),
                                }
                                .bounded(),
                                value: text(&item[1]),
                                cookie: None,
                            });
                        }
                    }
                    Err(CdpError::Protocol { message, .. }) => {
                        notes.push(format!("the storage of {key} was not read: {message}"));
                    }
                    Err(e) => return Err(e),
                }
            }
            seen.push(key);
        }
    }
    let cookies = conn
        .call_in(
            Some(&sessions[0]),
            "Network.getCookies",
            json!({ "urls": urls }),
            ANSWER,
        )
        .await?;
    for c in cookies["cookies"].as_array().into_iter().flatten() {
        out.push(Kept {
            key: StateKey {
                area: StateArea::Cookie,
                of: text(&c["domain"]),
                path: text(&c["path"]),
                name: text(&c["name"]),
            }
            .bounded(),
            value: text(&c["value"]),
            cookie: Some(CookieFlags {
                http_only: c["httpOnly"] == true,
                secure: c["secure"] == true,
                same_site: text(&c["sameSite"]),
                expires_ms: c["expires"]
                    .as_f64()
                    .filter(|_| c["session"] != true)
                    .map(|s| (s * 1000.0) as i64),
            }),
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok((out, notes))
}

/// Who holds the tabs: the link's own state, behind its lock.
pub(crate) trait HasTabs: Send + Sync + 'static {
    fn with<T>(&self, f: impl FnOnce(&Tabs) -> T) -> T;
    fn pauses(&self) -> &Pauser;
}

async fn answer(
    conn: &Connection,
    tabs: &impl HasTabs,
    ask: PageAsk,
) -> Result<PageAnswer, String> {
    let told = |e: CdpError| e.to_string();
    let sessions = |tab| match tabs.with(|t| t.documents(tab)) {
        s if s.is_empty() => Err(format!("tab {tab} is closed")),
        s => Ok(s),
    };
    Ok(match ask {
        PageAsk::Pauses
        | PageAsk::Pause { .. }
        | PageAsk::Unpause { .. }
        | PageAsk::Continue { .. }
        | PageAsk::Variables { .. } => tabs.pauses().answer(conn, ask).await?,
        PageAsk::Tabs => {
            let targets = conn
                .call("Target.getTargets", json!({}))
                .await
                .map_err(told)?;
            let infos = targets["targetInfos"].as_array();
            let infos = infos.map_or(&[][..], Vec::as_slice);
            PageAnswer::Tabs(tabs.with(|t| {
                t.tabs
                    .iter()
                    .filter_map(|(n, t)| {
                        let info = infos.iter().find(|i| i["targetId"] == t.target.as_str())?;
                        let url = text(&info["url"]);
                        (!crate::link::is_devtools(&url)).then(|| BrowserTab {
                            tab: *n,
                            url,
                            title: text(&info["title"]),
                            loaded_ms: t.loaded_ms,
                        })
                    })
                    .collect()
            }))
        }
        PageAsk::Open { url } => {
            // A page the browser kept would never reach the proxy, which is
            // where the stored message takes its place.
            if let Some(session) = tabs.with(|t| t.tabs.values().next().map(|t| t.session.clone()))
            {
                let what = "Network.clearBrowserCache";
                let _ = conn.call_in(Some(&session), what, json!({}), CLEAR).await;
            }
            let tab = json!({ "url": url });
            conn.call("Target.createTarget", tab).await.map_err(told)?;
            PageAnswer::Opened
        }
        PageAsk::State { tab } => {
            let (all, notes) = kept(conn, &sessions(tab)?).await.map_err(told)?;
            let (console, more_console) = tabs.with(|t| {
                t.tabs.get(&tab).map_or_else(Default::default, |t| {
                    (t.console.iter().cloned().collect(), t.dropped)
                })
            });
            PageAnswer::State(PageState {
                entries: all
                    .into_iter()
                    .map(|k| StateEntry {
                        key: k.key,
                        size: k.value.len() as u64,
                        cookie: k.cookie,
                    })
                    .collect(),
                console,
                more_console,
                notes,
                ..Default::default()
            })
        }
        PageAsk::Value { tab, entry } => {
            let (all, _) = kept(conn, &sessions(tab)?).await.map_err(told)?;
            let found = all.into_iter().find(|k| k.key == entry);
            let found = found.ok_or("it is no longer there")?;
            PageAnswer::Value(StateValue::of(found.value))
        }
    })
}

/// Answer the daemon's questions for as long as the browser runs. A daemon
/// that stops, or that does not take the link now, is asked again; one that
/// does not know the question is left alone.
pub(crate) async fn serve(conn: Connection, tabs: std::sync::Arc<impl HasTabs>, client: Client) {
    let version = conn.call("Browser.getVersion", json!({})).await;
    let name = version.map(|v| text(&v["product"])).unwrap_or_default();
    while !conn.is_closed() {
        let mut c = client.clone();
        let name = name.clone();
        match c.attach_browser(pb::AttachBrowserRequest { name }).await {
            Ok(asks) => {
                let mut asks = asks.into_inner();
                while let Ok(Some(asked)) = asks.message().await {
                    let (conn, tabs, client) = (conn.clone(), tabs.clone(), client.clone());
                    tokio::spawn(async move { reply(&conn, &*tabs, client, asked).await });
                }
            }
            Err(s) if s.code() == tonic::Code::Unimplemented => return,
            Err(_) => {}
        }
        tokio::time::sleep(AGAIN).await;
    }
}

async fn reply(conn: &Connection, tabs: &impl HasTabs, mut client: Client, asked: pb::BrowserAsk) {
    let said = match serde_json::from_str(&asked.json) {
        Ok(ask) => match tokio::time::timeout(ANSWER, answer(conn, tabs, ask)).await {
            Ok(a) => a,
            Err(_) => Err(
                "the page does not answer; one that shows a dialog or runs a long script cannot"
                    .into(),
            ),
        },
        Err(_) => Err("the browser's link is older than the daemon and does not know this".into()),
    };
    let said = said.unwrap_or_else(PageAnswer::Failed).bounded();
    let mut send = async |a: &PageAnswer| {
        let json = serde_json::to_string(a).unwrap_or_default();
        client
            .answer_browser(pb::AnswerBrowserRequest { id: asked.id, json })
            .await
    };
    // Too large to send, say: whoever asked should not wait for nothing.
    if let Err(s) = send(&said).await {
        let _ = send(&PageAnswer::Failed(format!("not sent: {:?}", s.code()))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(session: &str, method: &str, params: Value) -> Event {
        Event {
            method: method.into(),
            params,
            session_id: (!session.is_empty()).then(|| session.into()),
        }
    }

    fn attached(session: &str, kind: &str) -> Event {
        let info = json!({ "type": kind, "targetId": format!("t-{session}") });
        ev(
            "",
            "Target.attachedToTarget",
            json!({ "sessionId": session, "targetInfo": info }),
        )
    }

    fn log(session: &str, level: &str, text: &str) -> Event {
        let args = json!([{ "type": "string", "value": text }]);
        ev(
            session,
            "Runtime.consoleAPICalled",
            json!({ "type": level, "args": args }),
        )
    }

    #[test]
    fn a_tab_keeps_its_page_s_messages_until_another_page_loads() {
        let mut t = Tabs::default();
        t.event(&attached("p", "page"), 1);
        t.event(&attached("f", "iframe"), 1);
        t.event(&attached("w", "shared_worker"), 0);
        assert_eq!(t.documents(1), ["p", "f"]);
        t.event(&log("p", "log", "a"), 1);
        t.event(&log("f", "log", "b"), 1);
        t.event(&log("w", "log", "c"), 0);
        t.event(&log("p", "log", "a"), 1);
        let said = |t: &Tabs| -> Vec<(String, u32)> {
            let c = t.tabs[&1].console.iter();
            c.map(|e| (e.text.clone(), e.count)).collect()
        };
        assert_eq!(said(&t), [("b".into(), 1), ("a".into(), 2)]);
        // A frame that loads leaves the page's messages alone.
        t.event(&ev("f", "Runtime.executionContextsCleared", json!({})), 1);
        assert_eq!(said(&t).len(), 2);
        t.event(&ev("p", "Runtime.executionContextsCleared", json!({})), 1);
        assert!(said(&t).is_empty());
        t.event(
            &ev("", "Target.detachedFromTarget", json!({ "sessionId": "p" })),
            0,
        );
        assert!(t.documents(1).is_empty() && t.tabs.is_empty());
    }

    #[test]
    fn a_frame_s_storage_names_the_site_it_is_in() {
        assert_eq!(storage_of("https://a.test/"), "https://a.test");
        assert_eq!(
            storage_of("https://pay.test:8443/^0https://a.test"),
            "https://pay.test:8443 in https://a.test"
        );
    }

    #[test]
    fn chatter_does_not_push_out_errors() {
        let mut t = Tabs::default();
        t.event(&attached("p", "page"), 1);
        t.event(&log("p", "error", "bad"), 1);
        for n in 0..CONSOLE_MAX * 2 {
            t.event(&log("p", "log", &format!("n {n}")), 1);
        }
        let tab = &t.tabs[&1];
        assert_eq!(tab.console.len(), CONSOLE_MAX);
        assert_eq!(tab.console[0].text, "bad");
        assert_eq!(tab.dropped, CONSOLE_MAX as u64 + 1);
    }

    #[test]
    fn messages_read_as_the_console_shows_them() {
        let s = |v: &str| json!({ "type": "string", "value": v });
        let object = json!({ "type": "object", "description": "Object", "preview": {
            "overflow": true, "properties": [{ "name": "id", "type": "number", "value": "7" }],
        }});
        let null = json!({ "type": "object", "subtype": "null", "value": null });
        for (args, want) in [
            (
                vec![s("%cHi%c %s!"), s("color:red"), s(""), s("Ann"), s("x")],
                "Hi Ann! x",
            ),
            (
                vec![s("100% of %d"), json!({ "type": "number", "value": 3 })],
                "100% of 3",
            ),
            (vec![s("no more %s")], "no more %s"),
            (vec![s("user"), object], "user {id: 7, ...}"),
            (vec![null, json!({ "type": "undefined" })], "null undefined"),
        ] {
            assert_eq!(written(&args), want);
        }
        let thrown = json!({ "exceptionDetails": {
            "text": "Uncaught", "url": "https://a.test/a.js", "lineNumber": 0, "columnNumber": 9,
            "exception": { "type": "object", "subtype": "error",
                "description": "TypeError: x is not a function\n    at go (https://a.test/a.js:1:10)" },
        }});
        let e = message(&ev("p", "Runtime.exceptionThrown", thrown)).unwrap();
        assert_eq!(e.text, "Uncaught TypeError: x is not a function");
        assert_eq!((e.stack[0].line, e.stack[0].column), (1, 10));
        let entry = json!({ "entry": { "source": "network", "level": "error",
            "text": "Failed to load resource:", "url": "https://a.test/x" }});
        let e = message(&ev("p", "Log.entryAdded", entry)).unwrap();
        assert_eq!(e.text, "Failed to load resource: https://a.test/x");
        assert!(e.stack.is_empty());
    }
}
