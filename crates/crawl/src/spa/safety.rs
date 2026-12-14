//! What the browser crawler must not click or submit.
//!
//! The list is a project-wide setting (decided with Jurgen 2026-12-14):
//! every browser crawl of the project uses it. An element or form whose
//! visible text, id, name, `aria-label`, link or form action matches a word
//! is skipped and listed in the report with the word that matched, so it can
//! be allowed. Words match whole words (case-insensitive), so `delete`
//! catches "Delete account" and `/user/delete` but not "undeleted".

use serde::{Deserialize, Serialize};

use oxytalon_model::Error;

use super::snapshot::{Element, FormInfo};

/// Words at most.
pub const MAX_WORDS: usize = 500;
/// Characters per word at most.
pub const MAX_WORD: usize = 64;

/// The default list: actions that end the session, destroy data, spend
/// money or send messages to people.
pub const DEFAULT_WORDS: &[&str] = &[
    // Ending the session.
    "logout",
    "log out",
    "log-out",
    "signout",
    "sign out",
    "sign-out",
    "logoff",
    "log off",
    // Destroying or changing data for good.
    "delete",
    "remove",
    "destroy",
    "erase",
    "purge",
    "drop",
    "wipe",
    "truncate",
    "reset",
    "deactivate",
    "disable account",
    "close account",
    "terminate",
    "revoke",
    "ban",
    // Money.
    "checkout",
    "check out",
    "pay",
    "purchase",
    "buy",
    "order now",
    "place order",
    "subscribe",
    "unsubscribe",
    "cancel subscription",
    "donate",
    "transfer",
    "withdraw",
    // Messages to other people.
    "send invite",
    "invite",
    "send email",
    "send message",
    "publish",
    "post comment",
    // Leaving the crawl.
    "download",
    "print",
];

/// The do-not-click list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoNotClick {
    /// Lower case words or phrases.
    pub words: Vec<String>,
}

impl Default for DoNotClick {
    fn default() -> Self {
        DoNotClick {
            words: DEFAULT_WORDS.iter().map(|w| w.to_string()).collect(),
        }
    }
}

impl DoNotClick {
    /// Lower-case, trim and check the list.
    pub fn normalized(mut self) -> Result<DoNotClick, Error> {
        if self.words.len() > MAX_WORDS {
            return Err(Error::invalid(format!(
                "the do-not-click list holds at most {MAX_WORDS} words"
            )));
        }
        for w in &mut self.words {
            *w = w.trim().to_lowercase();
            if w.is_empty() || w.chars().count() > MAX_WORD || w.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "do-not-click word {w:?}: 1 to {MAX_WORD} characters, no control characters"
                )));
            }
        }
        self.words.sort();
        self.words.dedup();
        Ok(self)
    }

    /// The first word found in `text`, as a whole word.
    pub fn matches_text(&self, text: &str) -> Option<&str> {
        let hay = words_of(text);
        if hay.is_empty() {
            return None;
        }
        self.words
            .iter()
            .find(|w| {
                let needle = words_of(w);
                !needle.is_empty() && contains_words(&hay, &needle)
            })
            .map(String::as_str)
    }

    /// Why an element must not be clicked, if it must not.
    pub fn element(&self, e: &Element) -> Option<String> {
        for (what, text) in [
            ("text", e.text.as_str()),
            ("id", e.id.as_str()),
            ("name", e.name.as_str()),
            ("link", e.href.as_deref().unwrap_or("")),
        ] {
            if let Some(w) = self.matches_text(text) {
                return Some(format!("its {what} matches \"{w}\""));
            }
        }
        None
    }

    /// Why a form must not be submitted, if it must not.
    pub fn form(&self, f: &FormInfo) -> Option<String> {
        for (what, text) in [
            ("button", f.submit_text.as_str()),
            ("id", f.id.as_str()),
            ("name", f.name.as_str()),
            ("action", f.action.as_str()),
        ] {
            if let Some(w) = self.matches_text(text) {
                return Some(format!("its {what} matches \"{w}\""));
            }
        }
        None
    }
}

/// Split into lower-case words: letters and digits; everything else
/// (spaces, `-`, `_`, `/`, `.`, camel-case boundaries) separates.
fn words_of(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            cur.extend(c.to_lowercase());
        } else {
            prev_lower = false;
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn contains_words(hay: &[String], needle: &[String]) -> bool {
    // A one-word entry also matches that word joined with others into one
    // token written together ("logout" in "btnlogout" does not count, but
    // "log out" also matches the token "logout").
    if hay.windows(needle.len()).any(|w| w == needle) {
        return true;
    }
    if needle.len() > 1 {
        let joined = needle.concat();
        return hay.contains(&joined);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(text: &str, href: Option<&str>) -> Element {
        Element {
            text: text.into(),
            href: href.map(Into::into),
            ..Element::default()
        }
    }

    #[test]
    fn whole_words_in_text_ids_and_links() {
        let d = DoNotClick::default();
        assert!(d.element(&el("Log out", None)).is_some());
        assert!(d.element(&el("Logout", None)).is_some());
        assert!(d.element(&el("Delete account", None)).is_some());
        assert!(
            d.element(&el("", Some("https://a.test/user/delete?id=3")))
                .is_some()
        );
        let mut by_id = el("x", None);
        by_id.id = "btnSignOut".into();
        assert!(
            d.element(&by_id).unwrap().contains("sign out"),
            "{:?}",
            d.element(&by_id)
        );
        // Not inside other words.
        for ok in [
            "Undeleted items",
            "Payment history",
            "Removal policy",
            "Settings",
            "Orders",
        ] {
            assert!(d.element(&el(ok, None)).is_none(), "{ok}");
        }
    }

    #[test]
    fn forms_by_button_and_action() {
        let d = DoNotClick::default();
        let f = FormInfo {
            submit_text: "Place order".into(),
            ..FormInfo::default()
        };
        assert!(d.form(&f).is_some());
        let f = FormInfo {
            action: "https://a.test/account/deactivate".into(),
            submit_text: "Continue".into(),
            ..FormInfo::default()
        };
        assert!(d.form(&f).is_some());
        let f = FormInfo {
            action: "https://a.test/search".into(),
            submit_text: "Search".into(),
            ..FormInfo::default()
        };
        assert!(d.form(&f).is_none());
    }

    #[test]
    fn the_list_is_checked_and_normalized() {
        let d = DoNotClick {
            words: vec![" Archive ".into(), "archive".into(), "Logout".into()],
        }
        .normalized()
        .unwrap();
        assert_eq!(d.words, vec!["archive", "logout"]);
        assert!(
            DoNotClick {
                words: vec![" ".into()]
            }
            .normalized()
            .is_err()
        );
        assert!(
            DoNotClick {
                words: vec!["a\nb".into()]
            }
            .normalized()
            .is_err()
        );
        assert!(
            DoNotClick {
                words: vec!["x".into(); MAX_WORDS + 1]
            }
            .normalized()
            .is_err()
        );
        DoNotClick::default().normalized().unwrap();
    }
}
