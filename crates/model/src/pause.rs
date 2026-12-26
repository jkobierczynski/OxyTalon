//! Pausing a page open in a linked managed browser: where it stops
//! ([`PausePoint`]), where it stands now ([`PageStop`]) and the values the
//! stopped code holds ([`Variable`]). All of it lives in the browser's link;
//! nothing is stored.
//!
//! What a page says here is its own word, cleaned and bounded by
//! [`Pauses::bounded`] and [`Variable::bounded`].

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::page_state::{STATE_NAME_MAX, TABS_MAX};
use crate::source::{SOURCE_FRAMES_MAX, SOURCE_NAME_MAX, SourceFrame, bounded_stack};
use crate::source::{clean, clean_url};

/// Most places a browser stops at.
pub const PAUSES_MAX: usize = 50;
/// Longest text looked for in an address, in bytes.
pub const PAUSE_TEXT_MAX: usize = 2000;
/// Most values given of one call.
pub const VARIABLES_MAX: usize = 200;
/// Longest value given, in bytes.
pub const VARIABLE_VALUE_MAX: usize = 32 * 1024;

/// What stops a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "snake_case")]
pub enum PauseOn {
    /// A script is about to send a request (fetch or XMLHttpRequest) whose
    /// address contains this. Empty: any request.
    Request { contains: String },
    /// This place in a script is about to run.
    Code {
        url: String,
        /// From 1.
        line: u32,
        #[serde(default)]
        column: u32,
    },
}

impl PauseOn {
    /// Whether a browser can be told to stop there.
    pub fn check(&self) -> Result<(), String> {
        let bad = |s: &str| s.len() > PAUSE_TEXT_MAX || s.chars().any(char::is_control);
        match self {
            PauseOn::Request { contains } if bad(contains) => Err(format!(
                "the text to look for is at most {PAUSE_TEXT_MAX} bytes, without control characters"
            )),
            PauseOn::Code { url, .. } if url.is_empty() || bad(url) => Err(format!(
                "a place in a script needs its address, at most {PAUSE_TEXT_MAX} bytes"
            )),
            PauseOn::Code { line: 0, .. } => Err("lines count from 1".into()),
            _ => Ok(()),
        }
    }

    fn bounded(self) -> PauseOn {
        match self {
            PauseOn::Request { contains } => PauseOn::Request {
                contains: clean(&contains, PAUSE_TEXT_MAX),
            },
            PauseOn::Code { url, line, column } => PauseOn::Code {
                url: clean(&url, PAUSE_TEXT_MAX),
                line,
                column,
            },
        }
    }
}

impl fmt::Display for PauseOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PauseOn::Request { contains } if contains.is_empty() => write!(f, "any request"),
            PauseOn::Request { contains } => write!(f, "request with {contains} in its address"),
            PauseOn::Code { url, line, column } if *column > 0 => {
                write!(f, "{url}:{line}:{column}")
            }
            PauseOn::Code { url, line, .. } => write!(f, "{url}:{line}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausePoint {
    pub point: u32,
    #[serde(flatten)]
    pub on: PauseOn,
    /// Stop there each time, until it is taken away. Otherwise only once.
    #[serde(default)]
    pub keep: bool,
}

/// One call of a stopped script.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StopCall {
    #[serde(flatten)]
    pub frame: SourceFrame,
    /// Its values can be read; those of an earlier task are gone.
    pub readable: bool,
    /// Where its function starts, from 1; 0: not known.
    pub start_line: u32,
    pub start_column: u32,
}

/// A page that stands still.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageStop {
    /// Counted from 1 in each browser.
    pub stop: u32,
    pub tab: u32,
    pub since_ms: i64,
    /// What stopped it.
    pub at: PausePoint,
    /// The address about to be asked for, when a request stopped it.
    #[serde(default)]
    pub request: String,
    /// The newest first.
    pub calls: Vec<StopCall>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pauses {
    pub points: Vec<PausePoint>,
    pub stops: Vec<PageStop>,
}

/// A value the stopped code holds. It may be a key or a login, so it does
/// not show in debug output.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Variable {
    /// `local`, `block`, `closure`, `script`, `module`, ...
    pub scope: String,
    pub name: String,
    /// `string`, `number`, `object`, `Uint8Array`, ...
    pub kind: String,
    /// Text as it is, objects as JSON where they can be written so, bytes as
    /// hex.
    pub value: String,
    /// Only the start of it is here.
    pub cut: bool,
}

impl fmt::Debug for Variable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Variable({} {} {})", self.scope, self.kind, self.name)
    }
}

impl Pauses {
    pub fn bounded(self) -> Pauses {
        let point = |p: PausePoint| PausePoint {
            on: p.on.bounded(),
            ..p
        };
        Pauses {
            points: self
                .points
                .into_iter()
                .take(PAUSES_MAX)
                .map(point)
                .collect(),
            stops: self
                .stops
                .into_iter()
                .take(TABS_MAX)
                .map(|s| PageStop {
                    at: point(s.at),
                    request: clean_url(&s.request),
                    calls: s
                        .calls
                        .into_iter()
                        .take(SOURCE_FRAMES_MAX)
                        .map(StopCall::bounded)
                        .collect(),
                    ..s
                })
                .collect(),
        }
    }
}

impl StopCall {
    fn bounded(self) -> StopCall {
        StopCall {
            frame: bounded_stack(vec![self.frame]).pop().unwrap_or_default(),
            ..self
        }
    }
}

impl Variable {
    /// Its value is kept as it is, but cut to size.
    pub fn bounded(mut self) -> Variable {
        let whole = self.value.len();
        let end = self.value.floor_char_boundary(VARIABLE_VALUE_MAX);
        self.value.truncate(end);
        Variable {
            scope: clean(&self.scope, SOURCE_NAME_MAX),
            name: clean(&self.name, STATE_NAME_MAX),
            kind: clean(&self.kind, SOURCE_NAME_MAX),
            cut: self.cut || self.value.len() < whole,
            value: self.value,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_cannot_flood_what_is_told_of_it() {
        let long = "x".repeat(40_000);
        let frame = SourceFrame {
            function: format!("a\u{1b}[31m{long}"),
            url: format!("https://a.test/{long}"),
            ..Default::default()
        };
        let at = PausePoint {
            point: 1,
            on: PauseOn::Request {
                contains: long.clone(),
            },
            keep: false,
        };
        let stop = PageStop {
            stop: 1,
            tab: 1,
            since_ms: 0,
            at: at.clone(),
            request: long.clone(),
            calls: vec![
                StopCall {
                    frame,
                    ..Default::default()
                };
                SOURCE_FRAMES_MAX + 1
            ],
        };
        let p = Pauses {
            points: vec![at; 500],
            stops: vec![stop; TABS_MAX + 1],
        }
        .bounded();
        assert_eq!((p.points.len(), p.stops.len()), (PAUSES_MAX, TABS_MAX));
        let s = &p.stops[0];
        assert_eq!(s.calls.len(), SOURCE_FRAMES_MAX);
        assert!(!s.calls[0].frame.function.contains('\u{1b}'));
        assert!(serde_json::to_string(s).unwrap().len() < 400_000);

        let v = Variable {
            value: long,
            name: "k\0ey".into(),
            ..Default::default()
        }
        .bounded();
        assert_eq!((v.value.len(), v.cut), (VARIABLE_VALUE_MAX, true));
        assert_eq!(v.name, "key");
        assert!(!format!("{v:?}").contains("xxx"));
    }

    #[test]
    fn pause_points_read_and_are_checked() {
        let p: PausePoint = serde_json::from_str(
            r#"{"point":3,"on":"code","url":"https://a.test/a.js","line":2,"keep":true}"#,
        )
        .unwrap();
        assert_eq!(p.on.to_string(), "https://a.test/a.js:2");
        assert!(p.on.check().is_ok());
        let code = |url: &str, line| PauseOn::Code {
            url: url.into(),
            line,
            column: 0,
        };
        let request = |contains: &str| PauseOn::Request {
            contains: contains.into(),
        };
        assert!(request("").check().is_ok());
        for bad in [
            code("", 1),
            code("a.js", 0),
            request("a\nb"),
            request(&"x".repeat(3000)),
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }
}
