//! Payload groups: the built-in starter library (`oxytalon_fuzz::library`)
//! and the payload groups that loaded extensions provide, listed and
//! resolved behind one interface.
//!
//! A group is named by an id: a built-in group is its bare id (`xss`,
//! `sqli`); an extension group is `ext:<extension>` or
//! `ext:<extension>/<name>`. [`Engine::resolve_payload_sources`] fills every
//! [`oxytalon_fuzz::Source::Library`] in a fuzz or race spec with its
//! payload bytes before the spec is planned, so the Fuzzer, the Intruder and
//! the "Insert payload" menu all draw the same list, and a continued job
//! reproduces the same payloads.

use oxytalon_fuzz::Source;
use oxytalon_fuzz::library;
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use crate::Engine;
use crate::extensions::MODULE_PREFIX;

/// Most payloads an extension group yields when its own cap is 0.
pub const DEFAULT_EXT_MAX: u32 = 10_000;

impl Engine {
    /// Every payload group a person can pick now: the built-ins, then the
    /// groups of each loaded extension. Built-in groups carry their size;
    /// an extension group's size is not known without running it.
    pub fn payload_groups(&self) -> Result<Value, Error> {
        let mut groups: Vec<Value> = library::GROUPS
            .iter()
            .map(|g| {
                json!({
                    "id": g.id,
                    "title": g.title,
                    "description": g.description,
                    "source": "builtin",
                    "count": g.items.len(),
                })
            })
            .collect();
        for x in self.extensions()? {
            if !x.loaded {
                continue;
            }
            for p in &x.payloads {
                groups.push(json!({
                    "id": format!("{MODULE_PREFIX}{}/{}", x.stored.id, p.name),
                    "title": p.title,
                    "description": p.description,
                    "source": "extension",
                    "extension": x.stored.id,
                    "extension_name": x.stored.name,
                    "params": p.params,
                }));
            }
        }
        Ok(json!({ "groups": groups }))
    }

    /// One group with its payloads. Resolves built-in and extension groups
    /// the same way the fuzzer does. `limit` caps how many payloads come
    /// back (0 means the group's own cap).
    pub fn payload_group(&self, id: &str, limit: u32) -> Result<Value, Error> {
        let items = self.resolve_payload_group(id, "", limit)?;
        let title = self.group_title(id);
        Ok(json!({
            "id": id,
            "title": title,
            "count": items.len(),
            "payloads": items.iter().map(|p| payload_value(p)).collect::<Vec<_>>(),
        }))
    }

    fn group_title(&self, id: &str) -> String {
        if let Some(g) = library::group(id) {
            return g.title.into();
        }
        if let Some((ext, name)) = split_ext(id)
            && let Ok(x) = self.extension(ext)
            && let Some(p) = x.payloads.iter().find(|p| p.name == name)
        {
            return p.title.clone();
        }
        id.to_string()
    }

    /// The payloads of one group. `params_override`, when not empty, replaces
    /// an extension group's stored params; `limit`, when not 0, caps the
    /// count (else the group's own cap). A built-in group ignores both but
    /// the count cap.
    pub fn resolve_payload_group(
        &self,
        id: &str,
        params_override: &str,
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, Error> {
        if let Some(g) = library::group(id) {
            let mut items = g.values();
            if limit > 0 {
                items.truncate(limit as usize);
            }
            return Ok(items);
        }
        let Some((ext, name)) = split_ext(id) else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no payload group {id:?}; see `oxytalon payloads list`"),
            ));
        };
        let x = self.extension(ext)?;
        if !x.loaded {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("extension {ext:?} is not loaded (oxytalon ext enable {ext})"),
            ));
        }
        // A bare `ext:<id>` runs the generator with the override or `{}`.
        let (params, cap) = if name.is_empty() {
            (params_override.to_string(), limit)
        } else {
            let p = x.payloads.iter().find(|p| p.name == name).ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("extension {ext:?} has no payload group {name:?}"),
                )
            })?;
            let params = if params_override.is_empty() {
                if p.params.is_empty() {
                    "{}".to_string()
                } else {
                    p.params.clone()
                }
            } else {
                params_override.to_string()
            };
            let cap = if limit > 0 {
                limit
            } else if p.max > 0 {
                p.max
            } else {
                0
            };
            (params, cap)
        };
        let mut items = self.extension_generate(ext, &params)?;
        let cap = if cap > 0 { cap } else { DEFAULT_EXT_MAX };
        items.truncate(cap as usize);
        Ok(items)
    }

    /// Fill every [`Source::Library`] in these payload sets with its bytes,
    /// in place. Idempotent: a source already resolved (items filled) is
    /// left alone, so an extension generator runs at most once per spec.
    pub fn resolve_payload_sources(
        &self,
        sets: &mut [oxytalon_fuzz::PayloadSet],
    ) -> Result<(), Error> {
        for set in sets {
            for src in &mut set.sources {
                if let Source::Library {
                    group,
                    params,
                    items,
                } = src
                    && items.is_empty()
                {
                    *items = self.resolve_payload_group(group, params, 0)?;
                }
            }
        }
        Ok(())
    }
}

/// `ext:<id>` or `ext:<id>/<name>` split into the extension id and the group
/// name (empty for the bare form). `None` for a non-extension id.
fn split_ext(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix(MODULE_PREFIX)?;
    Some(match rest.split_once('/') {
        Some((ext, name)) => (ext, name),
        None => (rest, ""),
    })
}

/// A payload as a string, or as hex when it is not UTF-8.
fn payload_value(p: &[u8]) -> Value {
    match std::str::from_utf8(p) {
        Ok(s) => json!(s),
        Err(_) => json!({ "hex": p.iter().map(|b| format!("{b:02x}")).collect::<String>() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_extension_ids() {
        assert_eq!(split_ext("xss"), None);
        assert_eq!(split_ext("ext:payloads"), Some(("payloads", "")));
        assert_eq!(
            split_ext("ext:payloads/custom"),
            Some(("payloads", "custom"))
        );
    }
}
