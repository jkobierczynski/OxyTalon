//! Settings an extension declares (`[[setting]]` tables of the manifest):
//! what each is called, what it may be and what it is until a person sets
//! it. Clients draw the form from this and the extension reads the values
//! through the `settings` import. Everything a person gives is checked here,
//! and checked again when it is read, since an update may declare the same
//! name differently.

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most settings one extension may declare.
pub const MAX_SETTINGS: usize = 40;
/// Longest text or secret, in characters, a manifest may allow.
pub const MAX_LENGTH: usize = 20_000;
/// Longest text or secret when the manifest does not say.
const DEFAULT_LENGTH: usize = 1000;
/// Most choices a choice setting offers.
const MAX_OPTIONS: usize = 50;
/// Most lines of a list.
const MAX_LINES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingKind {
    Text,
    /// A whole number.
    Integer,
    /// On or off.
    Switch,
    /// One of `options`.
    Choice,
    /// Lines of text.
    List,
    /// Text that is stored and given to the extension, and never shown
    /// again: clients only learn whether it is set.
    Secret,
}

impl SettingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SettingKind::Text => "text",
            SettingKind::Integer => "integer",
            SettingKind::Switch => "switch",
            SettingKind::Choice => "choice",
            SettingKind::List => "list",
            SettingKind::Secret => "secret",
        }
    }
}

/// One setting (`[[setting]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The field's label.
    pub title: String,
    #[serde(rename = "type")]
    pub kind: SettingKind,
    #[serde(default)]
    pub description: String,
    /// The value until a person sets one. Not for secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    /// Clients ask the person to fill it in; the extension still runs
    /// without it. Not together with a default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    /// Text and secret: may hold line breaks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multiline: bool,
    /// Text, list lines and secret: the most characters (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl SettingDef {
    pub fn secret(&self) -> bool {
        self.kind == SettingKind::Secret
    }

    fn wrong(&self, why: impl std::fmt::Display) -> Error {
        Error::invalid(format!("setting {}: {why}", self.name))
    }

    /// Check the table itself; its name and texts are checked with the
    /// manifest's others.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        use SettingKind::{Choice, Integer, List, Secret, Text};
        let only = |given: bool, key: &str, kinds: &[SettingKind]| {
            if given && !kinds.contains(&self.kind) {
                Err(self.wrong(format!(
                    "{key} does not go with type {}",
                    self.kind.as_str()
                )))
            } else {
                Ok(())
            }
        };
        only(self.multiline, "multiline", &[Text, Secret])?;
        only(
            self.max_length.is_some(),
            "max_length",
            &[Text, List, Secret],
        )?;
        only(self.min.is_some(), "min", &[Integer])?;
        only(self.max.is_some(), "max", &[Integer])?;
        only(!self.options.is_empty(), "options", &[Choice])?;
        if self.max_length.is_some_and(|n| n == 0 || n > MAX_LENGTH) {
            return Err(self.wrong(format!("max_length is 1 to {MAX_LENGTH}")));
        }
        if matches!((self.min, self.max), (Some(a), Some(b)) if a > b) {
            return Err(self.wrong("min is above max"));
        }
        if self.kind == Choice {
            let ok = |o: &String| {
                !o.trim().is_empty()
                    && o.chars().count() <= 100
                    && !o.chars().any(char::is_control)
                    && self.options.iter().filter(|x| *x == o).count() == 1
            };
            if self.options.is_empty()
                || self.options.len() > MAX_OPTIONS
                || !self.options.iter().all(ok)
            {
                return Err(self.wrong(format!(
                    "options: 1 to {MAX_OPTIONS} different ones of at most 100 characters"
                )));
            }
        }
        match &self.default {
            Some(_) if self.secret() => {
                Err(self.wrong("a secret has no default: everyone could read it in the manifest"))
            }
            Some(_) if self.required => {
                Err(self.wrong("required and a default exclude each other"))
            }
            Some(v) => self.check(v),
            None => Ok(()),
        }
    }

    /// Check a value for this setting.
    pub fn check(&self, v: &Value) -> Result<(), Error> {
        let text = |s: &str, lines: bool| {
            let max = self.max_length.unwrap_or(DEFAULT_LENGTH);
            if s.chars().count() > max {
                return Err(self.wrong(format!("at most {max} characters")));
            }
            let bad = |c: char| c.is_control() && !(lines && matches!(c, '\n' | '\r' | '\t'));
            if s.chars().any(bad) {
                return Err(self.wrong(if lines {
                    "no control characters"
                } else {
                    "one line, no control characters"
                }));
            }
            Ok(())
        };
        match self.kind {
            SettingKind::Text => {
                let s = v.as_str().ok_or_else(|| self.wrong("a text"))?;
                text(s, self.multiline)
            }
            SettingKind::Secret => {
                // Never repeats what was given.
                let s = v.as_str().ok_or_else(|| self.wrong("a text"))?;
                if s.is_empty() {
                    return Err(self.wrong("a secret is not empty; clear it instead"));
                }
                text(s, self.multiline)
            }
            SettingKind::Integer => {
                let n = v.as_i64().ok_or_else(|| self.wrong("a whole number"))?;
                if self.min.is_some_and(|m| n < m) {
                    return Err(self.wrong(format!("at least {}", self.min.unwrap_or(n))));
                }
                if self.max.is_some_and(|m| n > m) {
                    return Err(self.wrong(format!("at most {}", self.max.unwrap_or(n))));
                }
                Ok(())
            }
            SettingKind::Switch => v
                .as_bool()
                .map(|_| ())
                .ok_or_else(|| self.wrong("true or false")),
            SettingKind::Choice => {
                let s = v.as_str().unwrap_or_default();
                if self.options.iter().any(|o| o == s) {
                    Ok(())
                } else {
                    Err(self.wrong(format!("one of: {}", self.options.join(", "))))
                }
            }
            SettingKind::List => {
                let l = v.as_array().ok_or_else(|| self.wrong("a list of texts"))?;
                if l.len() > MAX_LINES {
                    return Err(self.wrong(format!("at most {MAX_LINES} lines")));
                }
                l.iter().try_for_each(|x| {
                    let s = x.as_str().ok_or_else(|| self.wrong("a list of texts"))?;
                    text(s, false)
                })
            }
        }
    }

    /// What the extension gets for this setting, given what is stored
    /// (`secret`: it was stored as one). A stored value that no longer fits
    /// what the manifest declares does not count, and neither does one that
    /// was a secret when it was given and is not any more.
    pub fn value(&self, stored: Option<(&Value, bool)>) -> Option<Value> {
        stored
            .filter(|(v, secret)| *secret == self.secret() && self.check(v).is_ok())
            .map(|(v, _)| v.clone())
            .or_else(|| self.default.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn def(toml: &str) -> Result<SettingDef, Error> {
        let d: SettingDef = toml::from_str(&format!("name = \"x\"\ntitle = \"X\"\n{toml}"))
            .map_err(|e| Error::invalid(e.to_string()))?;
        d.validate()?;
        Ok(d)
    }

    #[test]
    fn tables_are_checked() {
        for ok in [
            "type = \"text\"\ndefault = \"a\"\nmax_length = 5",
            "type = \"integer\"\nmin = 1\nmax = 9\ndefault = 3",
            "type = \"switch\"\ndefault = true",
            "type = \"choice\"\noptions = [\"a\", \"b\"]\ndefault = \"b\"",
            "type = \"list\"\ndefault = [\"a\", \"b\"]",
            "type = \"secret\"\nrequired = true\nmultiline = true",
        ] {
            def(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "",
            "type = \"password\"",
            "type = \"text\"\ndefault = 5",
            "type = \"text\"\nmin = 1",
            "type = \"text\"\noptions = [\"a\"]",
            "type = \"text\"\nmax_length = 0",
            "type = \"text\"\ndefault = \"a\"\nrequired = true",
            "type = \"integer\"\nmin = 5\nmax = 1",
            "type = \"integer\"\nmax = 5\ndefault = 6",
            "type = \"integer\"\ndefault = 1.5",
            "type = \"switch\"\nmultiline = true",
            "type = \"choice\"",
            "type = \"choice\"\noptions = [\"a\", \"a\"]",
            "type = \"choice\"\noptions = [\"a\"]\ndefault = \"b\"",
            "type = \"secret\"\ndefault = \"hunter2\"",
            "type = \"text\"\nsecret = true",
        ] {
            assert!(def(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn values_are_checked_and_a_secret_is_never_repeated() {
        let t = def("type = \"text\"\nmax_length = 3").unwrap();
        assert!(t.check(&json!("äöü")).is_ok(), "characters, not bytes");
        assert!(t.check(&json!("abcd")).is_err());
        assert!(t.check(&json!("a\nb")).is_err());
        assert!(t.check(&json!(null)).is_err());
        let l = def("type = \"list\"").unwrap();
        assert!(l.check(&json!(["a", ""])).is_ok());
        assert!(l.check(&json!(["a", 1])).is_err());
        let s = def("type = \"secret\"\nmax_length = 5").unwrap();
        for bad in [json!("hunter2"), json!("a\u{7}"), json!(["hunter2"])] {
            let e = s.check(&bad).unwrap_err().message;
            assert!(!e.contains("hunter2"), "{e}");
        }
        assert!(s.check(&json!("")).is_err());
    }

    #[test]
    fn what_was_a_secret_is_not_handed_on_as_a_text() {
        let text = def("type = \"text\"\ndefault = \"d\"").unwrap();
        let v = json!("key");
        assert_eq!(text.value(Some((&v, false))), Some(v.clone()));
        assert_eq!(text.value(Some((&v, true))), Some(json!("d")));
        assert_eq!(text.value(Some((&json!(5), false))), Some(json!("d")));
        assert_eq!(text.value(None), Some(json!("d")));
        let secret = def("type = \"secret\"").unwrap();
        assert_eq!(secret.value(Some((&v, true))), Some(v));
        assert_eq!(secret.value(None), None);
    }
}
