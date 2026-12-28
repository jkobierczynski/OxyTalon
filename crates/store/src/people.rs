//! Which person a flow is of.
//!
//! What a tool sent carries the caller in its origin. Browser traffic comes
//! through a proxy listener instead, and has the name of the person whose
//! listener that is; the shared listeners of a project have none.

use oxytalon_model::Origin;

pub(crate) const MIGRATION: &str = "ALTER TABLE flows ADD COLUMN person TEXT;";

/// The SQL of a flow's person. [`person_of`] says the same of an origin.
macro_rules! person_sql {
    () => {
        "COALESCE(person, CASE WHEN substr(origin, 1, 5) = 'user:' \
         THEN replace(substr(origin, 6), '@remote', '') END)"
    };
}
pub(crate) use person_sql;

/// The person who sent something with a tool, by the name in the records:
/// somebody is the same person from another computer. `None` for agents,
/// browser traffic and OxyTalon itself.
pub fn person_of(origin: &Origin) -> Option<String> {
    let o = origin.to_string();
    o.strip_prefix("user:").map(|n| n.replace("@remote", ""))
}
