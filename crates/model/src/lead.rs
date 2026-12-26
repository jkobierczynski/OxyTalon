//! What a page did with text from outside it while a person browsed, as a
//! linked managed browser tells it: a value from the address, a message or
//! storage that became markup, code or an address. A lead, not a finding:
//! nothing was tried. All of it is the page's own words, cleaned and bounded
//! by [`DomLead::bounded`].

use serde::{Deserialize, Serialize};

use crate::source::{SOURCE_NAME_MAX, SourceFrame, bounded_stack, clean, clean_url};

/// Longest text kept of what a call was given, in bytes.
pub const LEAD_VALUE_MAX: usize = 1000;

/// One use of outside text in a call that makes something of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomLead {
    /// The address of the page (or frame).
    pub page: String,
    /// The browser tab, counted from 1 in each launch.
    pub tab: u32,
    /// Where the text came from: `query`, `fragment`, `window_name`,
    /// `referrer`, `message` or `storage`.
    pub source: String,
    /// Its name there: a parameter, a field of the message, a storage key.
    pub name: String,
    /// What it ended up in: `innerHTML`, `eval`, `location`, `a.href`, ...
    pub sink: String,
    /// The text the call was given, the part around the value. Empty for
    /// text from storage, which holds sessions and tokens.
    pub value: String,
    /// The calls that led there, the newest first.
    pub stack: Vec<SourceFrame>,
}

impl DomLead {
    /// Cleaned of control characters and cut to size.
    pub fn bounded(self) -> DomLead {
        // Lines of markup become one.
        let value: String = self
            .value
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .collect();
        DomLead {
            page: clean_url(&self.page),
            tab: self.tab,
            value: match self.source.as_str() {
                "storage" => String::new(),
                _ => clean(&value, LEAD_VALUE_MAX),
            },
            source: clean(&self.source, SOURCE_NAME_MAX),
            name: clean(&self.name, SOURCE_NAME_MAX),
            sink: clean(&self.sink, SOURCE_NAME_MAX),
            stack: bounded_stack(self.stack),
        }
    }

    /// The page without its query and fragment: the values in them change
    /// while the code stays the same.
    pub fn page_place(&self) -> &str {
        self.page.split(['?', '#']).next().unwrap_or_default()
    }

    /// The host of the page, without its port.
    pub fn page_host(&self) -> &str {
        let rest = self.page_place().split_once("://").map_or("", |p| p.1);
        let authority = rest.split('/').next().unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or_default(),
            None => host.split(':').next().unwrap_or_default(),
        }
    }

    /// The code that made the call, in one line; empty when not known.
    pub fn code(&self) -> String {
        self.stack
            .first()
            .map(ToString::to_string)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leads_are_cut_and_never_hold_storage() {
        let l = DomLead {
            page: "https://a.test/cart?x=1#y".into(),
            source: "query".into(),
            name: "q\u{0}".into(),
            value: format!("<b>\n\t{}", "é".repeat(5000)),
            stack: vec![SourceFrame::default(); 500],
            ..Default::default()
        }
        .bounded();
        assert_eq!(
            (l.name.as_str(), l.page_place()),
            ("q", "https://a.test/cart")
        );
        assert_eq!(l.page_host(), "a.test");
        for (page, host) in [("http://u@[::1]:80/x", "::1"), ("about:blank", "")] {
            let l = DomLead {
                page: page.into(),
                ..Default::default()
            };
            assert_eq!(l.page_host(), host);
        }
        assert!(l.value.starts_with("<b>  é") && l.value.len() <= LEAD_VALUE_MAX);
        assert_eq!(l.stack.len(), crate::source::SOURCE_FRAMES_MAX);
        let l = DomLead {
            source: "storage".into(),
            name: "token".into(),
            value: "secret".into(),
            ..Default::default()
        }
        .bounded();
        assert_eq!((l.name.as_str(), l.value.as_str()), ("token", ""));
    }
}
