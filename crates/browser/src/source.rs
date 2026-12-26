//! What in a page sent each request of a linked browser.
//!
//! The browser says it in an event of its own (`Network.requestWillBeSent`),
//! before or after the request comes by to be labelled. Both name the
//! browser's id of the request, and here they meet ([`Requests`]). What they
//! make together goes to the daemon in small batches ([`report`]), which
//! stores it with the flow that carried the label. All of it is the page's
//! word about itself: cut to size here and again by the daemon.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use oxytalon_api::{convert, pb};
use oxytalon_cdp::Event;
use oxytalon_dom::live::LIVE_NAME;
use oxytalon_model::source::SOURCE_FRAMES_MAX;
use oxytalon_model::{RequestSource, SourceFrame, SourceKind};
use serde_json::Value;
use tokio::sync::mpsc;

/// Requests remembered; the oldest go first.
const MAX_REQUESTS: usize = 5000;
/// Labels that may wait for one request.
const MAX_LABELS: usize = 32;
/// Reports that may wait to be sent; more are dropped, never the browser
/// held up.
pub(crate) const MAX_UNSENT: usize = 5000;
/// Reports in one call: as many of the largest as fit in one message.
const BATCH: usize = 25;
/// How long reports are collected before they are sent.
const COLLECT: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Request {
    source: Option<RequestSource>,
    /// Labels given before the browser said what sent the request, and
    /// whether each followed a redirect.
    labels: Vec<(String, bool)>,
    /// Preflights the browser announced before this request, which wait to
    /// name its code.
    preflights: Vec<String>,
}

/// The browser's requests, by its own ids, and its tabs.
#[derive(Default)]
pub(crate) struct Requests {
    by_id: HashMap<String, Request>,
    order: VecDeque<String>,
    /// The tab each attached page, frame and worker belongs to.
    tabs: HashMap<String, u32>,
    last_tab: u32,
}

/// One report, ready to send.
fn about(label: String, redirected: bool, source: &RequestSource) -> pb::SourceReport {
    pb::SourceReport {
        request: Some(pb::source_report::Request::Label(label)),
        source: Some(convert::request_source_to_pb(RequestSource {
            redirected,
            ..source.clone()
        })),
    }
}

impl Requests {
    fn entry(&mut self, id: &str) -> &mut Request {
        if !self.by_id.contains_key(id) {
            self.order.push_back(id.to_string());
            if self.order.len() > MAX_REQUESTS
                && let Some(old) = self.order.pop_front()
            {
                self.by_id.remove(&old);
            }
        }
        self.by_id.entry(id.to_string()).or_default()
    }

    /// The request the browser calls `id` goes out with `label`.
    /// `redirected`: once more, to where its answer sent it.
    pub(crate) fn labelled(
        &mut self,
        id: &str,
        label: String,
        redirected: bool,
    ) -> Option<pb::SourceReport> {
        let r = self.entry(id);
        if let Some(s) = &r.source {
            return Some(about(label, redirected, s));
        }
        if r.labels.len() < MAX_LABELS {
            r.labels.push((label, redirected));
        }
        None
    }

    /// Take in an event; what can be told now comes back.
    pub(crate) fn event(&mut self, ev: &Event) -> Vec<pb::SourceReport> {
        let p = &ev.params;
        let id = p["requestId"].as_str().unwrap_or("");
        match ev.method.as_str() {
            "Target.attachedToTarget" => {
                let kind = p["targetInfo"]["type"].as_str().unwrap_or("");
                let tab = match kind {
                    "page" => {
                        self.last_tab += 1;
                        self.last_tab
                    }
                    // These serve any number of tabs.
                    "service_worker" | "shared_worker" => 0,
                    _ => self.tab(ev.session_id.as_deref()),
                };
                if let Some(s) = p["sessionId"].as_str() {
                    self.tabs.insert(s.to_string(), tab);
                }
            }
            "Target.detachedFromTarget" => {
                self.tabs.remove(p["sessionId"].as_str().unwrap_or(""));
            }
            "Network.requestWillBeSent" if !id.is_empty() => {
                // A redirect is announced again under the same id, with the
                // answer as its cause; what sent the first request counts.
                if self.entry(id).source.is_some() {
                    return Vec::new();
                }
                let init = &p["initiator"];
                if init["type"] == "preflight" {
                    // The browser asks on behalf of another request, whose
                    // page and code are the ones to name. It may announce
                    // that one later.
                    let of = init["requestId"].as_str().unwrap_or("");
                    if of.is_empty() || of == id {
                        return self.sent_by(id, preflight(RequestSource::default()));
                    }
                    let of = self.entry(of);
                    if let Some(s) = of.source.clone() {
                        return self.sent_by(id, preflight(s));
                    }
                    if of.preflights.len() < MAX_LABELS {
                        of.preflights.push(id.to_string());
                    }
                    return Vec::new();
                }
                let source = self.source(ev);
                let mut told = self.sent_by(id, source.clone());
                for asked in std::mem::take(&mut self.entry(id).preflights) {
                    told.extend(self.sent_by(&asked, preflight(source.clone())));
                }
                return told;
            }
            "Network.webSocketCreated" if !id.is_empty() => {
                let source = self.source(ev);
                self.entry(id).source = Some(source);
            }
            "Network.webSocketWillSendHandshakeRequest" => {
                let key = p["request"]["headers"].as_object().and_then(|h| {
                    h.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                        .and_then(|(_, v)| v.as_str())
                });
                let source = self.by_id.get(id).and_then(|r| r.source.clone());
                if let (Some(key), Some(source)) = (key, source) {
                    return vec![pb::SourceReport {
                        request: Some(pb::source_report::Request::WebsocketKey(key.into())),
                        source: Some(convert::request_source_to_pb(source)),
                    }];
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// Keep what sent the request `id`, and tell it for the labels that
    /// waited for it.
    fn sent_by(&mut self, id: &str, source: RequestSource) -> Vec<pb::SourceReport> {
        let r = self.entry(id);
        let told = std::mem::take(&mut r.labels)
            .into_iter()
            .map(|(l, redirected)| about(l, redirected, &source))
            .collect();
        r.source = Some(source);
        told
    }

    pub(crate) fn tab(&self, session: Option<&str>) -> u32 {
        session
            .and_then(|s| self.tabs.get(s))
            .copied()
            .unwrap_or_default()
    }

    /// What an event says sent its request.
    fn source(&self, ev: &Event) -> RequestSource {
        let init = &ev.params["initiator"];
        let kind = match init["type"].as_str().unwrap_or("") {
            "preload" | "SignedExchange" => SourceKind::Preload,
            k => SourceKind::from_name(k),
        };
        RequestSource {
            kind,
            url: text(&init["url"]),
            line: place(&init["lineNumber"]),
            page: text(&ev.params["documentURL"]),
            tab: self.tab(ev.session_id.as_deref()),
            redirected: false,
            stack: frames(&init["stack"]),
        }
        .bounded()
    }
}

/// What sent a preflight: the browser, for the request `of` sent.
fn preflight(of: RequestSource) -> RequestSource {
    RequestSource {
        kind: SourceKind::Preflight,
        ..of
    }
}

pub(crate) fn text(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// A line or column, which the browser counts from 0; 0 when it gave none.
pub(crate) fn place(v: &Value) -> u32 {
    v.as_u64()
        .and_then(|n| u32::try_from(n + 1).ok())
        .unwrap_or(0)
}

/// The calls of a stack trace, newest first, through the earlier tasks that
/// led to it (`await`, timers, promises).
pub(crate) fn frames(stack: &Value) -> Vec<SourceFrame> {
    let mut out: Vec<SourceFrame> = Vec::new();
    let mut part = stack;
    // Tasks without calls of their own make no frame, so they are counted.
    for task in 0..SOURCE_FRAMES_MAX {
        let calls = part["callFrames"].as_array().map_or(&[][..], Vec::as_slice);
        // The watching script's own calls are not the page's.
        let calls = calls.iter().filter(|c| c["url"] != LIVE_NAME);
        for (i, c) in calls.enumerate() {
            if out.len() == SOURCE_FRAMES_MAX {
                return out;
            }
            out.push(SourceFrame {
                function: text(&c["functionName"]),
                url: text(&c["url"]),
                line: place(&c["lineNumber"]),
                column: place(&c["columnNumber"]),
                after: (task > 0 && i == 0).then(|| match text(&part["description"]) {
                    d if d.is_empty() => "async".into(),
                    d => d,
                }),
            });
        }
        part = &part["parent"];
        if part.is_null() {
            break;
        }
    }
    out
}

/// Send what the browser tells to the daemon as it comes, until the link
/// ends. What cannot be delivered is dropped: the traffic is recorded without
/// it.
pub(crate) async fn report<T, R>(
    mut told: mpsc::Receiver<T>,
    mut send: impl AsyncFnMut(Vec<T>) -> Result<R, tonic::Status>,
) {
    let mut batch = Vec::new();
    while told.recv_many(&mut batch, BATCH).await > 0 {
        if batch.len() < BATCH {
            tokio::time::sleep(COLLECT).await;
            while batch.len() < BATCH
                && let Ok(r) = told.try_recv()
            {
                batch.push(r);
            }
        }
        let sent = send(std::mem::take(&mut batch)).await;
        // An older daemon does not know the call.
        if matches!(sent, Err(e) if e.code() == tonic::Code::Unimplemented) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(session: &str, method: &str, params: Value) -> Event {
        Event {
            method: method.into(),
            params,
            session_id: (!session.is_empty()).then(|| session.into()),
        }
    }

    fn attached(parent: &str, session: &str, kind: &str) -> Event {
        ev(
            parent,
            "Target.attachedToTarget",
            json!({ "sessionId": session, "targetInfo": { "type": kind, "url": "" } }),
        )
    }

    fn sent(session: &str, id: &str, initiator: Value) -> Event {
        ev(
            session,
            "Network.requestWillBeSent",
            json!({ "requestId": id, "documentURL": "https://a.test/", "initiator": initiator }),
        )
    }

    fn script(name: &str) -> Value {
        json!({ "type": "script", "stack": {
            "callFrames": [{ "functionName": name, "url": "https://a.test/app.js",
                             "lineNumber": 11, "columnNumber": 6 }],
            "parent": { "description": "await", "callFrames": [
                { "functionName": "checkout", "url": "https://a.test/app.js",
                  "lineNumber": 0, "columnNumber": 0 },
                { "functionName": "", "url": "https://a.test/app.js",
                  "lineNumber": 1, "columnNumber": 1 }] } } })
    }

    fn told(r: &pb::SourceReport) -> (String, RequestSource) {
        let key = match r.request.as_ref().unwrap() {
            pb::source_report::Request::Label(l) => l.clone(),
            pb::source_report::Request::WebsocketKey(k) => format!("ws {k}"),
        };
        let s = convert::request_source_from_pb(r.source.clone().unwrap());
        (key, s)
    }

    #[test]
    fn a_label_and_what_the_browser_says_meet_in_either_order() {
        let mut r = Requests::default();
        r.event(&attached("", "S1", "page"));
        assert_eq!(r.labelled("1", "t-1".into(), false), None);
        let out = r.event(&sent("S1", "1", script("sign")));
        assert_eq!(out.len(), 1);
        let (label, s) = told(&out[0]);
        assert_eq!(label, "t-1");
        assert_eq!(s.sent_by(), "sign (https://a.test/app.js:12:7)");
        assert_eq!((s.page.as_str(), s.tab), ("https://a.test/", 1));
        let after: Vec<_> = s.stack.iter().map(|f| f.after.as_deref()).collect();
        assert_eq!(after, [None, Some("await"), None]);
        // Announced first.
        assert!(r.event(&sent("S1", "2", script("load"))).is_empty());
        let (label, s) = told(&r.labelled("2", "t-2".into(), false).unwrap());
        assert_eq!(
            (label.as_str(), s.stack[0].function.as_str()),
            ("t-2", "load")
        );
    }

    #[test]
    fn a_redirect_and_a_preflight_name_the_code_behind_them() {
        let mut r = Requests::default();
        r.event(&sent("S1", "1", script("sign")));
        // The browser gives the redirect's cause as the parser.
        assert!(
            r.event(&sent("S1", "1", json!({ "type": "parser" })))
                .is_empty()
        );
        let (_, s) = told(&r.labelled("1", "t-2".into(), true).unwrap());
        assert_eq!((s.redirected, s.stack[0].function.as_str()), (true, "sign"));

        r.event(&sent(
            "S1",
            "p",
            json!({ "type": "preflight", "requestId": "1" }),
        ));
        let (_, s) = told(&r.labelled("p", "t-3".into(), false).unwrap());
        assert_eq!((s.kind, s.redirected), (SourceKind::Preflight, false));
        assert_eq!(s.stack[0].function, "sign");
        // Asked on behalf of a request the browser does not name.
        r.event(&sent("S1", "q", json!({ "type": "preflight" })));
        let (_, s) = told(&r.labelled("q", "t-4".into(), false).unwrap());
        assert_eq!(s.sent_by(), "browser (CORS preflight)");
    }

    /// Chrome announces a preflight before or after the request it is for.
    #[test]
    fn a_preflight_announced_first_waits_for_its_request() {
        let ask = json!({ "type": "preflight", "requestId": "1" });
        // Labelled before the request is announced, and after.
        for early in [true, false] {
            let mut r = Requests::default();
            assert!(r.event(&sent("S1", "p", ask.clone())).is_empty());
            if early {
                assert_eq!(r.labelled("p", "t-p".into(), false), None);
            }
            let mut out = r.event(&sent("S1", "1", script("ask")));
            if !early {
                assert!(out.is_empty());
                out.extend(r.labelled("p", "t-p".into(), false));
            }
            assert_eq!(out.len(), 1);
            let (label, s) = told(&out[0]);
            assert_eq!((label.as_str(), s.kind), ("t-p", SourceKind::Preflight));
            assert_eq!(s.stack[0].function, "ask");
            // The request itself is still told as its own.
            let (_, s) = told(&r.labelled("1", "t-1".into(), false).unwrap());
            assert_eq!(s.kind, SourceKind::Script);
        }
    }

    #[test]
    fn tabs_are_counted_and_shared_by_their_frames_and_workers() {
        let mut r = Requests::default();
        r.event(&attached("", "P1", "page"));
        r.event(&attached("P1", "F1", "iframe"));
        r.event(&attached("F1", "W1", "worker"));
        r.event(&attached("P1", "SW", "service_worker"));
        r.event(&attached("", "P2", "page"));
        for (session, tab) in [
            ("P1", 1),
            ("F1", 1),
            ("W1", 1),
            ("SW", 0),
            ("P2", 2),
            ("?", 0),
        ] {
            r.event(&sent(session, session, json!({ "type": "other" })));
            let (_, s) = told(&r.labelled(session, "t".into(), false).unwrap());
            assert_eq!(s.tab, tab, "{session}");
            assert_eq!(s.sent_by(), "browser");
        }
        r.event(&ev(
            "",
            "Target.detachedFromTarget",
            json!({ "sessionId": "P2" }),
        ));
        assert_eq!(r.tab(Some("P2")), 0);
    }

    #[test]
    fn a_websocket_is_told_by_its_handshake_key() {
        let mut r = Requests::default();
        let shake = ev(
            "S1",
            "Network.webSocketWillSendHandshakeRequest",
            json!({ "requestId": "w", "request": { "headers": { "sec-websocket-key": "k==" } } }),
        );
        assert!(r.event(&shake).is_empty());
        r.event(&ev(
            "S1",
            "Network.webSocketCreated",
            json!({ "requestId": "w", "url": "wss://a.test/", "initiator": script("connect") }),
        ));
        let (key, s) = told(&r.event(&shake)[0]);
        assert_eq!(
            (key.as_str(), s.stack[0].function.as_str()),
            ("ws k==", "connect")
        );
    }

    #[test]
    fn a_page_cannot_fill_the_memory() {
        let mut r = Requests::default();
        for i in 0..MAX_REQUESTS + 5 {
            r.labelled(&i.to_string(), "t".into(), false);
        }
        assert_eq!((r.by_id.len(), r.order.len()), (MAX_REQUESTS, MAX_REQUESTS));
        for _ in 0..100 {
            r.labelled("5000", "t".into(), false);
        }
        assert_eq!(r.by_id["5000"].labels.len(), MAX_LABELS);
        // A chain of tasks without an end, and calls without an end.
        let mut deep = json!({ "callFrames": [] });
        for _ in 0..90 {
            deep = json!({ "callFrames": [{ "functionName": "f" }, {}], "parent": deep });
        }
        assert_eq!(frames(&deep).len(), SOURCE_FRAMES_MAX);
        assert!(frames(&Value::Null).is_empty());
        assert_eq!(place(&json!(-1)), 0);
        assert_eq!(place(&json!(u64::from(u32::MAX))), 0);
    }
}
