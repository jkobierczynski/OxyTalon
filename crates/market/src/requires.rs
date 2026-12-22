//! What an extension needs to be there: other extensions, built-in modules,
//! a version of OxyTalon.
//!
//! The same table is in the manifest (`[requires]`) and in a registry's
//! index. A requirement gives nothing: an extension cannot call the ones it
//! requires, and shares none of their permissions.

use std::collections::BTreeMap;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Version;

/// Extensions, and modules, one extension may require.
pub const MAX_REQUIRES: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requires {
    /// The oldest version of OxyTalon it works with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oxytalon: Option<String>,
    /// Built-in modules that must be on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
    /// Extensions that must be on: id to the oldest version that will do
    /// ([`Version::serves`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, String>,
    /// Kinds of requirement this version does not know. Never met.
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

impl Requires {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the table of extension `id` can be used. Unknown kinds are
    /// the caller's question: a manifest may not have any, an index may.
    pub fn check(&self, id: &str) -> Result<(), Error> {
        let bad = |what: String| Err(Error::invalid(format!("requires: {what}")));
        if self.modules.len() > MAX_REQUIRES || self.extensions.len() > MAX_REQUIRES {
            return bad(format!("at most {MAX_REQUIRES} of each kind"));
        }
        // Module ids may have dots (`scanner.active`).
        let module = |m: &String| {
            (1..=60).contains(&m.len())
                && m.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.')
                })
        };
        if let Some(m) = self.modules.iter().find(|m| !module(m)) {
            return bad(format!("{m:?} is not a module id"));
        }
        if let Some(x) = self
            .extensions
            .keys()
            .find(|x| *x == id || !crate::index::slug(x, 40))
        {
            return bad(format!("{x:?} is not the id of another extension"));
        }
        for v in self.oxytalon.iter().chain(self.extensions.values()) {
            v.parse::<Version>()?;
        }
        Ok(())
    }

    /// Why this version of OxyTalon will not do.
    pub fn too_new_for(&self, running: &Version) -> Option<String> {
        if let Some(kind) = self.unknown.keys().next() {
            return Some(format!(
                "has a requirement this version of OxyTalon does not know ({kind:.40})"
            ));
        }
        let min = self.oxytalon.as_deref()?;
        match min.parse::<Version>() {
            Ok(v) if *running >= v => None,
            _ => Some(format!("needs OxyTalon {min} or later")),
        }
    }

    /// The first required extension that `version_of` (an id's version, if
    /// it is there) does not serve.
    pub fn lacks<'a>(&self, version_of: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
        self.extensions.iter().find_map(|(id, min)| {
            let have = version_of(id);
            if have.is_some_and(|h| serves(h, min)) {
                return None;
            }
            Some(match have {
                Some(h) => format!("needs {id} {min} or a later compatible version, not {h}"),
                None => format!("needs the extension {id} ({min} or later)"),
            })
        })
    }
}

/// [`Version::serves`] on text; what is no version serves nothing.
pub fn serves(have: &str, min: &str) -> bool {
    matches!((have.parse::<Version>(), min.parse::<Version>()), (Ok(h), Ok(m)) if h.serves(&m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_compatible_version_serves() {
        for (have, min, ok) in [
            ("1.2.0", "1.2.0", true),
            ("1.10.0", "1.2.0", true),
            ("1.1.9", "1.2.0", false),
            ("2.0.0", "1.2.0", false),
            ("0.3.4", "0.3.1", true),
            ("0.4.0", "0.3.1", false),
            ("1.2.0-beta.1", "1.2.0", false),
            ("dev", "1.2.0", false),
        ] {
            assert_eq!(serves(have, min), ok, "{have} for {min}");
        }
    }

    #[test]
    fn what_is_not_known_is_never_met() {
        let v = |s: &str| s.parse::<Version>().unwrap();
        let r: Requires = serde_json::from_str(r#"{"oxytalon":"0.8.0","kernel":"6"}"#).unwrap();
        assert!(r.too_new_for(&v("9.0.0")).unwrap().contains("kernel"));
        let r: Requires = serde_json::from_str(r#"{"oxytalon":"0.8.0"}"#).unwrap();
        assert!(r.too_new_for(&v("0.7.1")).is_some());
        assert!(r.too_new_for(&v("0.8.0")).is_none());
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"oxytalon":"0.8.0"}"#
        );
    }

    #[test]
    fn bad_tables_are_refused() {
        for bad in [
            r#"{"oxytalon":"new"}"#,
            r#"{"modules":["A b"]}"#,
            r#"{"extensions":{"me":"1.0.0"}}"#,
            r#"{"extensions":{"../x":"1.0.0"}}"#,
            r#"{"extensions":{"x":"^1"}}"#,
        ] {
            let r: Requires = serde_json::from_str(bad).unwrap();
            assert!(r.check("me").is_err(), "{bad}");
        }
        let r: Requires =
            serde_json::from_str(r#"{"modules":["scanner.active"],"extensions":{"x":"1.0.0"}}"#)
                .unwrap();
        r.check("me").unwrap();
        assert!(r.lacks(|_| None).is_some());
        assert!(r.lacks(|_| Some("1.4.0")).is_none());
    }
}
