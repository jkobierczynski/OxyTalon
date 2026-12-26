//! Live DOM: what the linked managed browser's pages do with text from
//! outside them while a person browses.
//!
//! [`LIVE_JS`] runs in every page and says two things over [`LIVE_BINDING`]
//! ([`Told`]): the outside text the page has, and a call that made markup or
//! an address of it. Two kinds of calls it cannot watch without breaking
//! pages, so the browser tells those: code made from text (`eval`, `new
//! Function`, a timer given a string) and a page that sends itself elsewhere
//! (`location`). [`Watched`] compares them with the same outside text.
//!
//! What comes out is a [`DomLead`]: the page really did this with ordinary
//! text. Whether it can be abused is for a DOM scan to show.

use std::collections::HashSet;

use oxytalon_model::{DomLead, SourceFrame};
use serde::Deserialize;

/// The script, injected before any page script. It observes and changes
/// nothing.
pub const LIVE_JS: &str = include_str!("live.js");
/// The function it tells over (`Runtime.addBinding`); the script takes it off
/// the page before the page's own code runs.
pub const LIVE_BINDING: &str = "__oxlive";
/// The name the script goes by in call stacks.
pub const LIVE_NAME: &str = "oxytalon-live";

/// Outside values remembered per page, and the longest.
const MAX_VALUES: usize = 500;
const MAX_VALUE: usize = 8 << 10;
/// Longest message of the script that is read.
const MAX_TOLD: usize = 2 << 20;
/// Pieces of made code compared per page.
const MAX_CODES: usize = 200;
/// Longest piece of made code compared, in bytes.
pub const MAX_CODE: usize = 64 << 10;
/// Text kept around a value, in bytes.
const BEFORE: usize = 100;
const WINDOW: usize = 500;

/// Text a page has from outside: where from, its name there, and the text.
type Outside = (String, String, String);

/// What the script says.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Told {
    Values {
        page: String,
        values: Vec<Outside>,
    },
    Reach {
        page: String,
        source: String,
        name: String,
        sink: String,
        value: String,
        stack: String,
    },
}

/// One page (with the frames that share its process) and its outside text.
#[derive(Debug, Default)]
pub struct Watched {
    page: String,
    values: Vec<Outside>,
    codes: usize,
    said: HashSet<(String, String, String, String)>,
}

impl Watched {
    /// Another page is shown: the last one's text is forgotten.
    pub fn clear(&mut self) {
        *self = Watched::default();
    }

    /// Take in what the script said. What is no message of the script is
    /// passed over.
    pub fn told(&mut self, payload: &str) -> Option<DomLead> {
        if payload.len() > MAX_TOLD {
            return None;
        }
        match serde_json::from_str(payload).ok()? {
            Told::Values { page, values } => {
                self.page = page;
                let room = MAX_VALUES.saturating_sub(self.values.len());
                self.values.extend(
                    values
                        .into_iter()
                        .filter(|(_, _, v)| v.len() <= MAX_VALUE)
                        .take(room),
                );
                None
            }
            Told::Reach {
                page,
                source,
                name,
                sink,
                value,
                stack,
            } => Some(
                DomLead {
                    page,
                    tab: 0,
                    source,
                    name,
                    sink,
                    value,
                    stack: read_stack(&stack),
                }
                .bounded(),
            ),
        }
    }

    /// Whether the next piece of code this page makes is worth reading.
    /// Counts it.
    pub fn wants_code(&mut self) -> bool {
        self.codes += 1;
        !self.values.is_empty() && self.codes <= MAX_CODES
    }

    /// The page made code of `text`.
    pub fn code(&mut self, text: &str, stack: Vec<SourceFrame>) -> Option<DomLead> {
        self.used("eval", text, stack, in_text)
    }

    /// The page sent itself to `url`.
    pub fn went_to(&mut self, url: &str, stack: Vec<SourceFrame>) -> Option<DomLead> {
        if url == self.page {
            return None;
        }
        // What the code wrote may have been the path only.
        let local = origin(&self.page)
            .and_then(|o| url.strip_prefix(o))
            .filter(|p| p.starts_with('/'))
            .map(str::to_string);
        self.used("location", url, stack.clone(), in_address)
            .or_else(|| self.used("location", &local?, stack, in_address))
    }

    fn used(
        &mut self,
        sink: &str,
        text: &str,
        mut stack: Vec<SourceFrame>,
        find: fn(&str, &str) -> Option<usize>,
    ) -> Option<DomLead> {
        stack.retain(|f| f.url != LIVE_NAME);
        let (at, (source, name, _)) = self
            .values
            .iter()
            .find_map(|v| find(text, &v.2).map(|at| (at, v)))?;
        let from = text.floor_char_boundary(at.saturating_sub(BEFORE));
        let to = text.floor_char_boundary(from + WINDOW);
        let lead = DomLead {
            page: self.page.clone(),
            tab: 0,
            source: source.clone(),
            name: name.clone(),
            sink: sink.into(),
            value: text[from..to].to_string(),
            stack,
        }
        .bounded();
        let key = (
            lead.sink.clone(),
            lead.source.clone(),
            lead.name.clone(),
            lead.code(),
        );
        self.said.insert(key).then_some(lead)
    }
}

/// `https://a.test:8443` of an address there.
fn origin(url: &str) -> Option<&str> {
    let start = url.find("://")? + 3;
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    Some(&url[..end])
}

/// Where `text` uses the value `v`: it is all of it, or in it and long or
/// odd enough not to be there by chance. `live.js` has the same rule.
fn in_text(text: &str, v: &str) -> Option<usize> {
    if text == v {
        return (v.len() >= 3).then_some(0);
    }
    let plain = v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if v.len() < if plain { 6 } else { 4 } || (plain && text.len() > 300) {
        return None;
    }
    text.find(v)
}

/// The value `v` decides where the address `text` leads. `live.js` has the
/// same rule.
fn in_address(text: &str, v: &str) -> Option<usize> {
    let v = v.trim();
    let absolute = v.starts_with("//") || v.split_once("://").is_some_and(|(s, _)| !s.is_empty());
    let path = v.len() > 1 && v.starts_with('/');
    let rest = text.strip_prefix(v)?;
    (absolute || path && (rest.is_empty() || rest.starts_with(['?', '#', '&']))).then_some(0)
}

/// The calls in a stack as the browser's JavaScript engine writes it, newest
/// first, without the watching script's own.
fn read_stack(stack: &str) -> Vec<SourceFrame> {
    let mut out: Vec<SourceFrame> = Vec::new();
    let mut waited = false;
    for line in stack.lines() {
        let Some(call) = line.trim_start().strip_prefix("at ") else {
            continue;
        };
        let (call, is_async) = match call.strip_prefix("async ") {
            Some(c) => (c, true),
            None => (call, false),
        };
        let (function, place) = match call.strip_suffix(')').and_then(|c| c.split_once(" (")) {
            Some((f, p)) => (f, p),
            None => ("", call),
        };
        // Code made by `eval` has no address: the call to `eval` has, in
        // `eval at run (https://a.test/a.js:1:2), <anonymous>:1:1`.
        let place = match place.strip_prefix("eval at ") {
            Some(p) => p
                .rsplit_once(" (")
                .and_then(|(_, p)| p.split_once(')'))
                .map_or("", |(p, _)| p),
            None => place,
        };
        let (url, line, column) = read_place(place);
        if url == LIVE_NAME {
            continue;
        }
        out.push(SourceFrame {
            function: function.into(),
            url: match url {
                "<anonymous>" | "native code" => String::new(),
                u => u.into(),
            },
            line,
            column,
            after: (is_async && !waited).then(|| "await".into()),
        });
        waited |= is_async;
    }
    out
}

/// `https://a.test/a.js:12:7` as an address, line and column.
fn read_place(place: &str) -> (&str, u32, u32) {
    let number = |s: &str| s.parse::<u32>().ok();
    if let Some((rest, column)) = place.rsplit_once(':')
        && let Some(column) = number(column)
        && let Some((url, line)) = rest.rsplit_once(':')
        && let Some(line) = number(line)
    {
        return (url, line, column);
    }
    (place, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watched(page: &str, values: &[(&str, &str, &str)]) -> Watched {
        let mut w = Watched::default();
        let msg = serde_json::json!({ "kind": "values", "page": page, "values": values });
        assert_eq!(w.told(&msg.to_string()), None);
        w
    }

    #[test]
    fn the_script_only_watches() {
        for never in ["alert(", "<script", "document.cookie", "fetch(", "eval("] {
            assert!(!LIVE_JS.contains(never), "{never}");
        }
        assert!(LIVE_JS.contains(LIVE_BINDING));
        assert!(
            LIVE_JS
                .trim_end()
                .ends_with(&format!("sourceURL={LIVE_NAME}"))
        );
    }

    #[test]
    fn a_stack_is_read_without_the_scripts_own_calls() {
        let s = read_stack(
            "Error\n    at stack (oxytalon-live:1:9)\n\
             \x20   at HTMLDivElement.set [as innerHTML] (oxytalon-live:4:2)\n\
             \x20   at show (https://a.test/app.js:2:42)\n\
             \x20   at Array.forEach (<anonymous>)\n\
             \x20   at eval (eval at run (https://a.test/b.js:3:4), <anonymous>:1:1)\n\
             \x20   at async load (https://a.test/app.js:9:3)\n\
             \x20   at async https://a.test/app.js:10:3\n",
        );
        let text: Vec<String> = s.iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "show (https://a.test/app.js:2:42)",
                "Array.forEach",
                "eval (https://a.test/b.js:3:4)",
                "load (https://a.test/app.js:9:3)",
                "(anonymous) (https://a.test/app.js:10:3)",
            ]
        );
        let after: Vec<_> = s.iter().filter_map(|f| f.after.as_deref()).collect();
        assert_eq!(after, ["await"]);
        assert!(read_stack("nonsense\nat").is_empty());
    }

    #[test]
    fn code_and_addresses_are_compared_with_the_outside_text() {
        let page = "https://a.test/p?cb=go(1)&next=/home&x=on";
        let mut w = watched(
            page,
            &[
                ("query", "cb", "go(1)"),
                ("query", "next", "/home"),
                ("query", "to", "https://b.test"),
                ("query", "x", "on"),
            ],
        );
        let l = w.code("run(go(1))", Vec::new()).unwrap();
        assert_eq!((l.sink.as_str(), l.name.as_str()), ("eval", "cb"));
        assert_eq!((l.page.as_str(), l.value.as_str()), (page, "run(go(1))"));
        // Said once, and never for a short word.
        assert_eq!(w.code("run(go(1))", Vec::new()), None);
        assert_eq!(w.code("turn on the light", Vec::new()), None);

        let l = w.went_to("https://a.test/home?b=1", Vec::new()).unwrap();
        assert_eq!((l.sink.as_str(), l.name.as_str()), ("location", "next"));
        let l = w.went_to("https://b.test/", Vec::new()).unwrap();
        assert_eq!(l.name, "to");
        for no in ["https://a.test/homes", "https://a.test/x?u=/home", page] {
            assert_eq!(w.went_to(no, Vec::new()), None, "{no}");
        }
        w.clear();
        assert_eq!(w.code("go(1)", Vec::new()), None);
        assert!(!w.wants_code());
    }

    #[test]
    fn storage_text_and_nonsense_go_nowhere() {
        let mut w = watched("https://a.test/", &[("storage", "t", "secret-token")]);
        assert_eq!(w.code("secret-token", Vec::new()).unwrap().value, "");
        for bad in ["", "{}", "[]", r#"{"kind":"values"}"#, r#"{"kind":"x"}"#] {
            assert_eq!(w.told(bad), None);
        }
        for _ in 0..MAX_CODES {
            assert!(w.wants_code());
        }
        assert!(!w.wants_code());
    }
}
