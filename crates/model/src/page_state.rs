//! What a page open in a linked managed browser holds right now: the names in
//! its storage, its cookies, and what went wrong in its scripts. It is asked
//! of the running browser each time and never stored. Values are left out:
//! one is asked for by its [`StateKey`] when a person wants to see it.
//!
//! All of it is the page's own words, cleaned and bounded by
//! [`PageAnswer::bounded`].

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::pause::{PausePoint, Pauses, VARIABLES_MAX, Variable};
use crate::source::{SOURCE_NAME_MAX, SourceFrame, bounded_stack, clean, clean_url};

/// Most tabs listed.
pub const TABS_MAX: usize = 200;
/// Most storage entries and cookies listed for one tab.
pub const STATE_ENTRIES_MAX: usize = 1000;
/// Most console messages kept for one tab.
pub const CONSOLE_MAX: usize = 300;
/// Longest console message, in bytes.
pub const CONSOLE_TEXT_MAX: usize = 2000;
/// Most calls kept of a console message's stack.
pub const CONSOLE_FRAMES_MAX: usize = 3;
/// Longest name of an entry, in bytes.
pub const STATE_NAME_MAX: usize = 500;
/// Longest value shown, in bytes.
pub const STATE_VALUE_MAX: usize = 256 * 1024;

/// A question for a linked browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum PageAsk {
    Tabs,
    State {
        tab: u32,
    },
    Value {
        tab: u32,
        entry: StateKey,
    },
    /// Where pages stop, and which stand still.
    Pauses,
    /// Stop at one more place.
    Pause {
        at: PausePoint,
    },
    /// Stop there no more; `None`: nowhere.
    Unpause {
        point: Option<u32>,
    },
    /// Let a stopped page go on; `None`: every one.
    Continue {
        stop: Option<u32>,
    },
    /// What a call of a stopped page holds; 0 is the newest call.
    Variables {
        stop: u32,
        frame: u32,
    },
    /// Open an address in a new tab, past the browser's cache.
    Open {
        url: String,
    },
}

/// Its answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageAnswer {
    Tabs(Vec<BrowserTab>),
    State(PageState),
    Value(StateValue),
    /// Also the answer to a change of them.
    Pauses(Pauses),
    Variables(Vec<Variable>),
    Opened,
    /// Why there is none.
    Failed(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserTab {
    /// Counted from 1 in each launch, as in History.
    pub tab: u32,
    pub url: String,
    pub title: String,
    /// When its page was last loaded.
    pub loaded_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateArea {
    LocalStorage,
    SessionStorage,
    Cookie,
}

/// Which entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StateKey {
    pub area: StateArea,
    /// The origin of the storage, or the domain of the cookie.
    pub of: String,
    /// The path of a cookie.
    #[serde(default)]
    pub path: String,
    pub name: String,
}

/// An entry without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEntry {
    #[serde(flatten)]
    pub key: StateKey,
    /// Of the value, in bytes.
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<CookieFlags>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CookieFlags {
    pub http_only: bool,
    pub secure: bool,
    /// `Strict`, `Lax`, `None`, or empty when the site did not say.
    pub same_site: String,
    /// `None`: until the browser closes.
    pub expires_ms: Option<i64>,
}

/// Something the page's scripts or the browser wrote to the console.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleEntry {
    pub ts_ms: i64,
    /// `error`, `warning`, `info`, `log` or `debug`.
    pub level: String,
    /// `exception`, `console`, or the browser's own word (`network`,
    /// `security`, ...).
    pub kind: String,
    pub text: String,
    /// How often it was written; `ts_ms` is the last time.
    pub count: u32,
    /// Why it matters for security (`oxytalon_scan::console`), the most
    /// important first; empty: nothing known. The daemon fills it in.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub about: Vec<String>,
    /// The calls that led there, the newest first.
    pub stack: Vec<SourceFrame>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PageState {
    pub entries: Vec<StateEntry>,
    /// Entries there are beyond those listed.
    pub more_entries: u64,
    /// The oldest first; the daemon puts what matters first.
    pub console: Vec<ConsoleEntry>,
    /// Messages that were let go of to make room.
    pub more_console: u64,
    /// Messages nothing is known about, left out by the daemon.
    pub quiet_console: u64,
    /// What could not be read, and why.
    pub notes: Vec<String>,
}

/// The value of one entry. It may be a login, so it does not show in debug
/// output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateValue {
    pub value: String,
    /// Of the whole value, in bytes.
    pub size: u64,
    /// Only the first [`STATE_VALUE_MAX`] bytes are here.
    pub cut: bool,
}

impl fmt::Debug for StateValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StateValue({} bytes)", self.size)
    }
}

impl StateValue {
    pub fn of(mut value: String) -> StateValue {
        let size = value.len() as u64;
        value.truncate(value.floor_char_boundary(STATE_VALUE_MAX));
        StateValue {
            cut: (value.len() as u64) < size,
            value,
            size,
        }
    }
}

impl StateKey {
    /// Cleaned and cut. An entry is asked for by the name it was listed
    /// under, so both sides compare names in this form.
    pub fn bounded(self) -> StateKey {
        StateKey {
            of: clean(&self.of, STATE_NAME_MAX),
            path: clean(&self.path, STATE_NAME_MAX),
            name: clean(&self.name, STATE_NAME_MAX),
            ..self
        }
    }
}

impl ConsoleEntry {
    pub fn bounded(mut self) -> ConsoleEntry {
        self.stack.truncate(CONSOLE_FRAMES_MAX);
        // Lines of a message become one.
        let text: String = self
            .text
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .collect();
        ConsoleEntry {
            level: clean(&self.level, SOURCE_NAME_MAX),
            kind: clean(&self.kind, SOURCE_NAME_MAX),
            text: clean(&text, CONSOLE_TEXT_MAX),
            stack: bounded_stack(self.stack),
            about: Vec::new(),
            ..self
        }
    }
}

impl PageAnswer {
    /// Cleaned of control characters (values excepted, which are shown as
    /// they are) and cut to size.
    pub fn bounded(self) -> PageAnswer {
        let line = |s: &str| clean(s, STATE_NAME_MAX);
        match self {
            PageAnswer::Tabs(tabs) => PageAnswer::Tabs(
                tabs.into_iter()
                    .take(TABS_MAX)
                    .map(|t| BrowserTab {
                        url: clean_url(&t.url),
                        title: line(&t.title),
                        ..t
                    })
                    .collect(),
            ),
            PageAnswer::State(s) => {
                let more = s.entries.len().saturating_sub(STATE_ENTRIES_MAX);
                let old = s.console.len().saturating_sub(CONSOLE_MAX);
                PageAnswer::State(PageState {
                    more_entries: s.more_entries.saturating_add(more as u64),
                    more_console: s.more_console.saturating_add(old as u64),
                    entries: s
                        .entries
                        .into_iter()
                        .take(STATE_ENTRIES_MAX)
                        .map(|e| StateEntry {
                            key: e.key.bounded(),
                            size: e.size,
                            cookie: e.cookie.map(|c| CookieFlags {
                                same_site: clean(&c.same_site, SOURCE_NAME_MAX),
                                ..c
                            }),
                        })
                        .collect(),
                    console: s
                        .console
                        .into_iter()
                        .skip(old)
                        .map(ConsoleEntry::bounded)
                        .collect(),
                    quiet_console: 0,
                    notes: s.notes.iter().take(20).map(|n| line(n)).collect(),
                })
            }
            PageAnswer::Value(v) => {
                let cut = StateValue::of(v.value);
                PageAnswer::Value(StateValue {
                    cut: v.cut || cut.cut,
                    size: v.size.max(cut.size),
                    value: cut.value,
                })
            }
            PageAnswer::Pauses(p) => PageAnswer::Pauses(p.bounded()),
            PageAnswer::Variables(v) => PageAnswer::Variables(
                v.into_iter()
                    .take(VARIABLES_MAX)
                    .map(Variable::bounded)
                    .collect(),
            ),
            PageAnswer::Opened => PageAnswer::Opened,
            PageAnswer::Failed(why) => PageAnswer::Failed(line(&why)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> StateEntry {
        StateEntry {
            key: StateKey {
                area: StateArea::Cookie,
                of: "a.test".into(),
                path: "/".into(),
                name: name.into(),
            },
            size: 3,
            cookie: Some(CookieFlags::default()),
        }
    }

    #[test]
    fn answers_are_cut_to_size() {
        let state = PageState {
            entries: vec![entry(&format!("s\r\n{}", "é".repeat(5000))); STATE_ENTRIES_MAX + 5],
            console: (0..CONSOLE_MAX as i64 + 3)
                .map(|ts_ms| ConsoleEntry {
                    ts_ms,
                    text: format!("one\n{}", "x".repeat(CONSOLE_TEXT_MAX)),
                    stack: vec![SourceFrame::default(); 500],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let PageAnswer::State(s) = PageAnswer::State(state).bounded() else {
            panic!()
        };
        assert_eq!((s.entries.len(), s.more_entries), (STATE_ENTRIES_MAX, 5));
        let name = &s.entries[0].key.name;
        assert!(name.starts_with("sé") && name.len() <= STATE_NAME_MAX);
        // The newest messages stay.
        assert_eq!((s.console.len(), s.more_console), (CONSOLE_MAX, 3));
        assert_eq!(s.console[0].ts_ms, 3);
        assert!(s.console[0].text.starts_with("one x"));
        assert_eq!(s.console[0].text.len(), CONSOLE_TEXT_MAX);
        assert_eq!(s.console[0].stack.len(), CONSOLE_FRAMES_MAX);
    }

    #[test]
    fn a_value_is_cut_at_a_character_and_stays_out_of_debug_output() {
        let v = StateValue::of("secret".into());
        assert_eq!((v.value.as_str(), v.size, v.cut), ("secret", 6, false));
        assert_eq!(
            format!("{:?}", PageAnswer::Value(v)),
            "Value(StateValue(6 bytes))"
        );
        let long = StateValue::of(format!("x{}", "é".repeat(STATE_VALUE_MAX)));
        assert!(long.cut && long.value.len() < STATE_VALUE_MAX && long.value.ends_with('é'));
        let size = long.size;
        let PageAnswer::Value(again) = PageAnswer::Value(long).bounded() else {
            panic!()
        };
        assert_eq!((again.size, again.cut), (size, true));
    }

    #[test]
    fn questions_and_answers_survive_the_wire() {
        let ask = PageAsk::Value {
            tab: 2,
            entry: entry("sid").key,
        };
        let json = serde_json::to_string(&ask).unwrap();
        assert_eq!(serde_json::from_str::<PageAsk>(&json).unwrap(), ask);
        for a in [
            PageAnswer::Tabs(vec![BrowserTab::default()]),
            PageAnswer::State(PageState {
                entries: vec![entry("sid")],
                ..Default::default()
            }),
            PageAnswer::Value(StateValue::of("v".into())),
            PageAnswer::Opened,
            PageAnswer::Failed("gone".into()),
        ] {
            let json = serde_json::to_string(&a).unwrap();
            assert_eq!(serde_json::from_str::<PageAnswer>(&json).unwrap(), a);
        }
    }
}
