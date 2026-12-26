//! What in a page made a browser send a request, as a linked managed browser
//! tells it. Script names, functions and addresses are the page's own words:
//! untrusted text, cleaned and bounded by [`RequestSource::bounded`].

use serde::{Deserialize, Serialize};

/// Most calls kept of one call stack.
pub const SOURCE_FRAMES_MAX: usize = 50;
/// Longest address kept, in bytes.
pub const SOURCE_URL_MAX: usize = 2048;
/// Longest function name (or reason of an asynchronous step), in bytes.
pub const SOURCE_NAME_MAX: usize = 200;

/// What kind of thing in the browser made the request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Running code; the call stack says which.
    Script,
    /// The page's HTML or CSS (`url` and `line` say where).
    Parser,
    /// A preload the page or its server asked for.
    Preload,
    /// The question a browser asks before a cross-origin request.
    Preflight,
    /// The browser itself or the person using it: an address typed, a link
    /// followed, a favicon.
    #[default]
    Other,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Script => "script",
            SourceKind::Parser => "parser",
            SourceKind::Preload => "preload",
            SourceKind::Preflight => "preflight",
            SourceKind::Other => "other",
        }
    }

    /// The kind of that name; anything unknown is [`SourceKind::Other`].
    pub fn from_name(s: &str) -> SourceKind {
        [
            SourceKind::Script,
            SourceKind::Parser,
            SourceKind::Preload,
            SourceKind::Preflight,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
        .unwrap_or_default()
    }
}

/// One call of a call stack.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceFrame {
    /// Empty: a function without a name, or code outside any function.
    pub function: String,
    pub url: String,
    /// From 1; 0: not known.
    pub line: u32,
    pub column: u32,
    /// Set on the first call of an earlier task: what the calls above it
    /// waited for (`await`, `setTimeout`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// What made a request. All of it is optional: a browser does not know
/// everything about every request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestSource {
    pub kind: SourceKind,
    /// The document that asked, for [`SourceKind::Parser`].
    pub url: String,
    /// Its line, from 1; 0: not known.
    pub line: u32,
    /// The address of the page it was sent from.
    pub page: String,
    /// The browser tab, counted from 1 in each launch; 0: no tab (a service
    /// worker).
    pub tab: u32,
    /// The request follows a redirect: the rest is about the first request.
    pub redirected: bool,
    /// The newest call first.
    pub stack: Vec<SourceFrame>,
}

/// `s` without control characters and cut to `max` bytes.
pub(crate) fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// An address to keep: `data:` addresses hold whole files, so only their
/// type is.
pub(crate) fn clean_url(s: &str) -> String {
    let s = match s.split_once(',') {
        Some((head, _)) if head.starts_with("data:") => head,
        _ => s,
    };
    clean(s, SOURCE_URL_MAX)
}

/// A call stack within the limits of this module.
pub(crate) fn bounded_stack(stack: Vec<SourceFrame>) -> Vec<SourceFrame> {
    stack
        .into_iter()
        .take(SOURCE_FRAMES_MAX)
        .map(|f| SourceFrame {
            function: clean(&f.function, SOURCE_NAME_MAX),
            url: clean_url(&f.url),
            after: f.after.map(|a| clean(&a, SOURCE_NAME_MAX)),
            ..f
        })
        .collect()
}

impl RequestSource {
    /// Cleaned of control characters and cut to the limits of this module.
    pub fn bounded(self) -> RequestSource {
        RequestSource {
            url: clean_url(&self.url),
            page: clean_url(&self.page),
            stack: bounded_stack(self.stack),
            ..self
        }
    }

    /// One line on what sent the request: `sign (https://a.test/app.js:12:7)`
    /// for code, `https://a.test/:3` for HTML, else the kind.
    pub fn sent_by(&self) -> String {
        if let Some(f) = self.stack.first() {
            return f.to_string();
        }
        match self.kind {
            SourceKind::Parser | SourceKind::Script if !self.url.is_empty() => {
                if self.line > 0 {
                    format!("{}:{}", self.url, self.line)
                } else {
                    self.url.clone()
                }
            }
            SourceKind::Preflight => "browser (CORS preflight)".into(),
            SourceKind::Other => "browser".into(),
            k => k.as_str().into(),
        }
    }
}

impl std::fmt::Display for SourceFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.function.as_str() {
            "" => "(anonymous)",
            n => n,
        };
        match (self.url.as_str(), self.line) {
            ("", _) => f.write_str(name),
            (url, 0) => write!(f, "{name} ({url})"),
            (url, line) => write!(f, "{name} ({url}:{line}:{})", self.column),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(function: &str, url: &str, line: u32, column: u32) -> SourceFrame {
        SourceFrame {
            function: function.into(),
            url: url.into(),
            line,
            column,
            after: None,
        }
    }

    #[test]
    fn one_line_says_what_sent_it() {
        let mut s = RequestSource {
            kind: SourceKind::Script,
            stack: vec![frame("sign", "https://a.test/app.js", 12, 7)],
            ..Default::default()
        };
        assert_eq!(s.sent_by(), "sign (https://a.test/app.js:12:7)");
        s.stack = vec![frame("", "https://a.test/app.js", 1, 1)];
        assert_eq!(s.sent_by(), "(anonymous) (https://a.test/app.js:1:1)");
        s.stack = vec![frame("eval", "", 1, 1)];
        assert_eq!(s.sent_by(), "eval");
        let html = RequestSource {
            kind: SourceKind::Parser,
            url: "https://a.test/".into(),
            line: 3,
            ..Default::default()
        };
        assert_eq!(html.sent_by(), "https://a.test/:3");
        assert_eq!(RequestSource::default().sent_by(), "browser");
        for k in ["script", "parser", "preload", "preflight", "other"] {
            assert_eq!(SourceKind::from_name(k).as_str(), k);
        }
        assert_eq!(SourceKind::from_name("FedCM"), SourceKind::Other);
    }

    #[test]
    fn a_page_cannot_make_it_large_or_break_lines() {
        let s = RequestSource {
            url: "data:text/html,<b>secret</b>".into(),
            page: format!("https://a.test/{}", "é".repeat(SOURCE_URL_MAX)),
            stack: vec![
                SourceFrame {
                    after: Some("x\u{1b}[31m".into()),
                    ..frame(&format!("f\r\n{}", "n".repeat(5000)), "u\0rl", 1, 1)
                };
                500
            ],
            ..Default::default()
        }
        .bounded();
        assert_eq!(s.url, "data:text/html");
        assert!(s.page.len() <= SOURCE_URL_MAX && s.page.ends_with('é'));
        assert_eq!(s.stack.len(), SOURCE_FRAMES_MAX);
        let f = &s.stack[0];
        assert_eq!(f.function.len(), SOURCE_NAME_MAX);
        assert!(!f.function.contains(['\r', '\n']));
        assert_eq!((f.url.as_str(), f.after.as_deref()), ("url", Some("x[31m")));
    }
}
