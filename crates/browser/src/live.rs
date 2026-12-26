//! What a linked browser's pages do with text from outside them
//! ([`oxytalon_dom::live`]): which page an event of the browser is about, and
//! the leads that come of it, on their way to the daemon.

use std::collections::HashMap;

use oxytalon_api::{convert, pb};
use oxytalon_cdp::Event;
use oxytalon_dom::live::{LIVE_BINDING, LIVE_JS, MAX_CODE, Watched};
use oxytalon_model::{DomLead, SourceFrame};
use serde_json::{Value, json};

use crate::source::{frames, text};

/// The commands that put the watching script in a page, in order. The first
/// makes the second and third count.
pub(crate) fn setup() -> [(&'static str, Value); 3] {
    [
        ("Page.enable", json!({})),
        ("Runtime.addBinding", json!({ "name": LIVE_BINDING })),
        (
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": LIVE_JS }),
        ),
    ]
}

/// Whether a target shows documents: only there does the script run.
pub(crate) fn has_document(kind: &str) -> bool {
    matches!(kind, "page" | "iframe")
}

/// A page or frame with a process of its own.
struct Page {
    /// The browser's id of its outermost frame.
    frame: String,
    watched: Watched,
}

/// Code the page made from text, whose text must be asked for.
#[derive(Debug, PartialEq)]
pub(crate) struct Made {
    pub session: String,
    pub script: String,
    stack: Vec<SourceFrame>,
}

/// What an event came to.
#[derive(Debug, PartialEq)]
pub(crate) enum Heard {
    Lead(String, DomLead),
    Made(Made),
}

/// The pages of the browser, by the session they are attached in.
#[derive(Default)]
pub(crate) struct Pages(HashMap<String, Page>);

impl Pages {
    pub(crate) fn event(&mut self, ev: &Event) -> Option<Heard> {
        let p = &ev.params;
        match ev.method.as_str() {
            "Target.attachedToTarget" => {
                let info = &p["targetInfo"];
                if has_document(info["type"].as_str().unwrap_or("")) {
                    self.0.insert(
                        text(&p["sessionId"]),
                        Page {
                            frame: text(&info["targetId"]),
                            watched: Watched::default(),
                        },
                    );
                }
                return None;
            }
            "Target.detachedFromTarget" => {
                self.0.remove(p["sessionId"].as_str().unwrap_or(""));
                return None;
            }
            _ => {}
        }
        let session = ev.session_id.as_deref()?;
        let page = self.0.get_mut(session)?;
        let lead = match ev.method.as_str() {
            "Runtime.executionContextsCleared" => {
                page.watched.clear();
                None
            }
            "Runtime.bindingCalled" if p["name"] == LIVE_BINDING => {
                page.watched.told(p["payload"].as_str().unwrap_or(""))
            }
            // Code without an address or a name of its own was made from
            // text while the page ran.
            "Debugger.scriptParsed"
                if p["url"] == ""
                    && p["hasSourceURL"] != true
                    && p["executionContextAuxData"]["isDefault"] != false
                    && p["length"].as_u64().is_some_and(|n| n <= MAX_CODE as u64) =>
            {
                return page.watched.wants_code().then(|| {
                    Heard::Made(Made {
                        session: session.into(),
                        script: text(&p["scriptId"]),
                        stack: frames(&p["stackTrace"]),
                    })
                });
            }
            // The page's own code sends the whole page elsewhere. Asked
            // before the page is left, so its text is still known.
            "Network.requestWillBeSent"
                if p["type"] == "Document"
                    && p["initiator"]["type"] == "script"
                    && p["redirectResponse"].is_null()
                    && p["frameId"] == page.frame.as_str() =>
            {
                let url =
                    text(&p["request"]["url"]) + p["request"]["urlFragment"].as_str().unwrap_or("");
                page.watched.went_to(&url, frames(&p["initiator"]["stack"]))
            }
            _ => None,
        };
        lead.map(|l| Heard::Lead(session.into(), l))
    }

    /// The text of code a page made.
    pub(crate) fn code(&mut self, made: Made, code: &str) -> Option<DomLead> {
        self.0
            .get_mut(&made.session)?
            .watched
            .code(code, made.stack)
    }
}

/// A lead of the browser's tab `tab`, ready to send.
pub(crate) fn lead(tab: u32, l: DomLead) -> pb::DomLead {
    convert::dom_lead_to_pb(DomLead { tab, ..l })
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

    fn pages() -> Pages {
        let mut p = Pages::default();
        for (session, kind) in [("s1", "page"), ("w1", "worker")] {
            let info = json!({ "type": kind, "targetId": "F1" });
            let params = json!({ "sessionId": session, "targetInfo": info });
            assert_eq!(p.event(&ev("", "Target.attachedToTarget", params)), None);
        }
        p
    }

    fn values(session: &str) -> Event {
        let payload = json!({ "kind": "values", "page": "https://a.test/?next=/home",
                              "values": [["query", "next", "/home"]] });
        ev(
            session,
            "Runtime.bindingCalled",
            json!({ "name": LIVE_BINDING, "payload": payload.to_string() }),
        )
    }

    fn sent(frame: &str, by: &str) -> Event {
        ev(
            "s1",
            "Network.requestWillBeSent",
            json!({ "type": "Document", "frameId": frame, "initiator": { "type": by },
                    "request": { "url": "https://a.test/home" } }),
        )
    }

    #[test]
    fn a_page_that_sends_itself_to_outside_text_is_a_lead() {
        let mut p = pages();
        assert_eq!(p.event(&values("s1")), None);
        assert_eq!(p.event(&sent("F1", "other")), None);
        assert_eq!(p.event(&sent("inner frame", "script")), None);
        let Some(Heard::Lead(session, l)) = p.event(&sent("F1", "script")) else {
            panic!("no lead");
        };
        assert_eq!((session.as_str(), l.sink.as_str()), ("s1", "location"));
        assert_eq!(lead(3, l).tab, 3);
        // Forgotten with the page.
        p.event(&values("s1"));
        p.event(&ev("s1", "Runtime.executionContextsCleared", json!({})));
        assert_eq!(p.event(&sent("F1", "script")), None);
    }

    #[test]
    fn only_code_made_while_running_is_asked_for() {
        let parsed = |url: &str, named: bool, length: usize| {
            ev(
                "s1",
                "Debugger.scriptParsed",
                json!({ "scriptId": "7", "url": url, "hasSourceURL": named, "length": length }),
            )
        };
        let mut p = pages();
        // Nothing from outside to compare it with.
        assert_eq!(p.event(&parsed("", false, 10)), None);
        p.event(&values("s1"));
        for no in [
            parsed("https://a.test/a.js", false, 10),
            parsed("", true, 10),
            parsed("", false, MAX_CODE + 1),
        ] {
            assert_eq!(p.event(&no), None);
        }
        let Some(Heard::Made(m)) = p.event(&parsed("", false, 10)) else {
            panic!("not asked for");
        };
        assert_eq!((m.session.as_str(), m.script.as_str()), ("s1", "7"));
        assert_eq!(p.code(m, "go('/home')").unwrap().sink, "eval");
    }

    #[test]
    fn workers_and_other_bindings_are_passed_over() {
        let mut p = pages();
        assert_eq!(p.event(&values("w1")), None);
        assert_eq!(p.0.len(), 1);
        let other = json!({ "name": "theirs", "payload": "{}" });
        assert_eq!(p.event(&ev("s1", "Runtime.bindingCalled", other)), None);
        let gone = json!({ "sessionId": "s1" });
        p.event(&ev("", "Target.detachedFromTarget", gone));
        assert!(p.0.is_empty());
    }
}
