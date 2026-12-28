//! What pages open in linked managed browsers hold right now: storage names,
//! cookies, and what went wrong in their scripts.
//!
//! The daemon does not reach a browser itself: the process that holds a
//! browser's link attaches here ([`Engine::attach_browser`]), is handed the
//! questions, and answers them ([`Engine::answer_browser`]). The daemon only
//! passes an answer on to whoever asked.
//!
//! **Nothing of it is stored, logged or put on the event bus.** Values may be
//! logins: they are left out of the state, and one is given only when a
//! person asks for that entry ([`Engine::page_value_json`]). Secrets written
//! to the console are hidden in the same way.

use std::collections::HashMap;
use std::time::Duration;

use oxytalon_model::page_state::{BrowserTab, PageAnswer, PageAsk, PageState, StateKey};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_scan::console;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::Engine;

/// How long a browser may take to answer.
const ANSWER: Duration = Duration::from_secs(10);
/// Questions that may wait for one browser.
const WAITING: usize = 32;
/// Most browsers linked at once.
const MAX_BROWSERS: usize = 50;

/// A question on its way to the browser, with the number its answer names.
#[derive(Debug)]
pub struct Asked {
    pub id: u64,
    pub ask: PageAsk,
}

struct Linked {
    number: u32,
    name: String,
    asks: mpsc::Sender<Asked>,
}

/// The browsers attached, and who waits for an answer.
#[derive(Default)]
pub(crate) struct Browsers {
    linked: Vec<Linked>,
    last_number: u32,
    last_ask: u64,
    waiting: HashMap<u64, oneshot::Sender<PageAnswer>>,
}

/// `GetPageState`: which tab. Neither: the one whose page loaded last.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PageStateReq {
    /// The browser's number, from the answer; needed only when several are
    /// open.
    pub browser: Option<u32>,
    pub tab: Option<u32>,
    /// List every console message, not only those that matter for security.
    pub all_console: bool,
}

/// `GetPageValue`: the value of one entry of a tab's state.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageValueReq {
    #[serde(default)]
    pub browser: Option<u32>,
    pub tab: u32,
    pub entry: StateKey,
}

/// Takes a question back when its asker stops waiting, however that comes.
struct Waiting<'a>(&'a Engine, u64);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.browsers().waiting.remove(&self.1);
    }
}

/// Says of each console message why it matters, hides the secrets in it and
/// puts what matters first. The rest is only counted unless `all` is set.
fn judge_console(s: &mut PageState, page: &str, all: bool) {
    let mut ranked: Vec<_> = std::mem::take(&mut s.console)
        .into_iter()
        .map(|mut c| {
            let topics = console::topics(&c.kind, &c.level, &c.text, page);
            c.about = topics.iter().map(|t| t.as_str().to_string()).collect();
            c.text = console::redact(&c.text);
            for f in &mut c.stack {
                f.url = console::redact(&f.url);
            }
            (topics.first().copied(), c)
        })
        .collect();
    if !all {
        let before = ranked.len();
        ranked.retain(|(top, _)| top.is_some());
        s.quiet_console = (before - ranked.len()) as u64;
    }
    // By topic, then the newest first.
    ranked.sort_by_key(|(top, c)| (top.is_none(), *top, std::cmp::Reverse(c.ts_ms)));
    s.console = ranked.into_iter().map(|(_, c)| c).collect();
}

fn no_tab(tab: Option<u32>) -> Error {
    let what = match tab {
        Some(t) => format!("no tab {t} in a linked browser"),
        None => "no page is open in a linked browser".into(),
    };
    Error::new(ErrorCode::NotFound, what)
}

impl Engine {
    fn browsers(&self) -> std::sync::MutexGuard<'_, Browsers> {
        self.browsers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The holder of a browser's link offers to answer questions about its
    /// pages, for as long as it keeps the receiver.
    pub fn attach_browser(
        &self,
        actor: &Origin,
        name: &str,
    ) -> Result<mpsc::Receiver<Asked>, Error> {
        crate::agent::person_only(actor, oxytalon_model::Role::Tester, "link a browser")?;
        self.require_module("browser")?;
        let mut b = self.browsers();
        b.linked.retain(|l| !l.asks.is_closed());
        if b.linked.len() >= MAX_BROWSERS {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{MAX_BROWSERS} browsers are linked already"),
            ));
        }
        let (asks, rx) = mpsc::channel(WAITING);
        b.last_number += 1;
        let number = b.last_number;
        b.linked.push(Linked {
            number,
            name: name.chars().filter(|c| !c.is_control()).take(100).collect(),
            asks,
        });
        Ok(rx)
    }

    /// The answer to question `id`. One nobody waits for any more is dropped.
    pub fn answer_browser(&self, actor: &Origin, id: u64, answer: PageAnswer) -> Result<(), Error> {
        crate::agent::person_only(actor, oxytalon_model::Role::Tester, "say what a page holds")?;
        if let Some(tx) = self.browsers().waiting.remove(&id) {
            let _ = tx.send(answer.bounded());
        }
        Ok(())
    }

    /// The linked browsers: number and name.
    pub(crate) fn linked_browsers(&self) -> Vec<(u32, String)> {
        let mut b = self.browsers();
        b.linked.retain(|l| !l.asks.is_closed());
        b.linked
            .iter()
            .map(|l| (l.number, l.name.clone()))
            .collect()
    }

    pub(crate) async fn ask_browser(&self, number: u32, ask: PageAsk) -> Result<PageAnswer, Error> {
        let gone = || Error::new(ErrorCode::NotFound, format!("browser {number} is closed"));
        let (tx, rx) = oneshot::channel();
        let (asks, id) = {
            let mut b = self.browsers();
            let asks = b
                .linked
                .iter()
                .find(|l| l.number == number)
                .map(|l| l.asks.clone())
                .ok_or_else(gone)?;
            b.last_ask += 1;
            let id = b.last_ask;
            b.waiting.insert(id, tx);
            (asks, id)
        };
        let _waiting = Waiting(self, id);
        let answer = async {
            asks.send(Asked { id, ask }).await.map_err(|_| gone())?;
            tokio::select! {
                a = rx => a.map_err(|_| gone()),
                _ = asks.closed() => Err(gone()),
            }
        };
        match tokio::time::timeout(ANSWER, answer).await {
            Ok(Ok(PageAnswer::Failed(why))) => Err(Error::new(ErrorCode::Conflict, why)),
            Ok(a) => a,
            Err(_) => Err(Error::new(
                ErrorCode::Conflict,
                "the browser did not answer in time; a page showing a dialog or running a long \
                 script cannot",
            )),
        }
    }

    /// The tabs of every linked browser (or one), each with its browser.
    async fn browser_tabs(
        &self,
        browsers: &[(u32, String)],
    ) -> (Vec<(u32, BrowserTab)>, Vec<String>) {
        let mut tabs = Vec::new();
        let mut notes = Vec::new();
        for (number, _) in browsers {
            match self.ask_browser(*number, PageAsk::Tabs).await {
                Ok(PageAnswer::Tabs(t)) => tabs.extend(t.into_iter().map(|t| (*number, t))),
                Ok(_) => notes.push(format!("browser {number} gave another answer")),
                // Closed since it was listed.
                Err(e) if e.code == ErrorCode::NotFound => {}
                Err(e) => notes.push(format!("browser {number}: {}", e.message)),
            }
        }
        (tabs, notes)
    }

    /// `GetPageState`: the tabs of the linked browsers, and what the page in
    /// one of them holds, without values. A read of the running browser:
    /// nothing is sent to a target, stored or audited.
    pub async fn page_state_json(&self, r: PageStateReq) -> Result<Value, Error> {
        self.require_module("browser")?;
        let browsers = self.linked_browsers();
        let (tabs, mut notes) = self.browser_tabs(&browsers).await;
        let shown = tabs
            .iter()
            .filter(|(b, t)| {
                r.browser.is_none_or(|want| want == *b) && r.tab.is_none_or(|want| want == t.tab)
            })
            .max_by_key(|(_, t)| t.loaded_ms);
        let mut out = json!({
            "browsers": browsers
                .iter()
                .map(|(n, name)| json!({ "browser": n, "name": name }))
                .collect::<Vec<_>>(),
            "tabs": tabs
                .iter()
                .map(|(b, t)| {
                    let mut v = json!(t);
                    v["browser"] = json!(b);
                    v
                })
                .collect::<Vec<_>>(),
            "shown": null,
        });
        match shown {
            Some((number, tab)) => {
                match self
                    .ask_browser(*number, PageAsk::State { tab: tab.tab })
                    .await?
                {
                    PageAnswer::State(mut s) => {
                        judge_console(&mut s, &tab.url, r.all_console);
                        let mut v = json!(s);
                        v["browser"] = json!(number);
                        v["tab"] = json!(tab.tab);
                        v["url"] = json!(tab.url);
                        v["title"] = json!(tab.title);
                        out["shown"] = v;
                    }
                    _ => notes.push(format!("browser {number} gave another answer")),
                }
            }
            None if r.browser.is_some() || r.tab.is_some() => return Err(no_tab(r.tab)),
            None => {}
        }
        out["notes"] = json!(notes);
        Ok(out)
    }

    /// `GetPageValue`: one value, for a person who asked to see it. It may
    /// be a login, so agents get none here.
    pub async fn page_value_json(&self, actor: &Origin, r: PageValueReq) -> Result<Value, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "read values from a page's storage and cookies",
        )?;
        self.require_module("browser")?;
        let browsers = self.linked_browsers();
        let number = match r.browser {
            Some(n) => n,
            None => match browsers.as_slice() {
                [(n, _)] => *n,
                [] => return Err(no_tab(Some(r.tab))),
                _ => {
                    return Err(Error::invalid(
                        "several linked browsers are open: say which (browser)",
                    ));
                }
            },
        };
        let ask = PageAsk::Value {
            tab: r.tab,
            entry: r.entry.bounded(),
        };
        match self.ask_browser(number, ask).await? {
            PageAnswer::Value(v) => Ok(json!(v)),
            _ => Err(Error::internal("the browser gave another answer")),
        }
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::page_state::ConsoleEntry;

    use super::*;

    #[test]
    fn console_messages_that_matter_come_first_and_hide_their_secrets() {
        let entry = |ts_ms, level: &str, kind: &str, text: &str| ConsoleEntry {
            ts_ms,
            level: level.into(),
            kind: kind.into(),
            text: text.into(),
            ..Default::default()
        };
        let state = || PageState {
            console: vec![
                entry(1, "log", "console", "session token s3cr3tvalue99"),
                entry(2, "log", "console", "cart loaded"),
                entry(
                    3,
                    "error",
                    "exception",
                    "Uncaught TypeError: x is undefined",
                ),
                entry(4, "error", "exception", "Uncaught RangeError: y"),
            ],
            ..Default::default()
        };
        let mut s = state();
        judge_console(&mut s, "https://a.test/", false);
        let times: Vec<i64> = s.console.iter().map(|c| c.ts_ms).collect();
        assert_eq!((times, s.quiet_console), (vec![1, 4, 3], 1));
        assert_eq!(s.console[0].about, ["secret"]);
        assert!(!s.console[0].text.contains("s3cr3tvalue99"));
        let mut s = state();
        judge_console(&mut s, "https://a.test/", true);
        assert_eq!((s.console.len(), s.quiet_console), (4, 0));
        assert!(s.console[3].about.is_empty());
    }
}
