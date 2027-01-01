//! When each thing that people edit was last changed, and by whom.
//!
//! Several people work on one project, so a save has to be told apart from a
//! save over somebody else's newer version. A *thing* is a setting (its key)
//! or an item (`replay:3`, `workflow:login`, `rule:7`...). Every change gets
//! the next number of one counter for the whole project: a client that read a
//! thing when the counter stood at `n` has its newest version as long as the
//! thing's own number is not above `n`.

use oxytalon_model::{Error, Origin};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::{Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = "CREATE TABLE versions (
    thing      TEXT PRIMARY KEY,
    seq        INTEGER NOT NULL,
    changed_by TEXT NOT NULL,
    changed_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX versions_seq ON versions (seq);";

/// The working scope.
pub const WORKING_SCOPE: &str = "scope.working";

/// Settings that OxyTalon keeps for itself; nobody edits them.
const INTERNAL: &[&str] = &[
    "passive.rescan_cursor",
    "intercept.last",
    "intercept.last.people",
    "lock.seen",
    "lock.notice",
    "secrets.rebuild",
    "ca",
    "schema.oldest_reader",
];

/// The last change of a thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub thing: String,
    pub seq: u64,
    /// Who changed it, as the audit log names them.
    pub by: String,
    pub changed_ms: i64,
}

/// Is told of every change once it is stored, while the store is in use: it
/// must not call the store.
pub type OnChange = Box<dyn Fn(&Change) + Send>;

/// Note a change in the transaction that makes it. Pass the result to
/// [`Store::tell`] after the commit.
pub(crate) fn changed(
    tx: &Transaction<'_>,
    actor: &Origin,
    thing: impl Into<String>,
) -> Result<Change, Error> {
    let (thing, by, changed_ms) = (thing.into(), actor.to_string(), now_ms());
    let seq: i64 = tx
        .query_row(
            "INSERT INTO versions (thing, seq, changed_by, changed_ms)
             VALUES (?1, 1 + coalesce((SELECT max(seq) FROM versions), 0), ?2, ?3)
             ON CONFLICT(thing) DO UPDATE SET seq = excluded.seq,
                changed_by = excluded.changed_by, changed_ms = excluded.changed_ms
             RETURNING seq",
            params![thing, by, changed_ms],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(Change {
        thing,
        seq: seq as u64,
        by,
        changed_ms,
    })
}

/// [`changed`] for a setting; `None` for those nobody edits.
pub(crate) fn setting_changed(
    tx: &Transaction<'_>,
    actor: &Origin,
    key: &str,
) -> Result<Option<Change>, Error> {
    if INTERNAL.contains(&key) {
        return Ok(None);
    }
    changed(tx, actor, key).map(Some)
}

impl Store {
    /// Have `f` told of every change from now on.
    pub fn on_change(&mut self, f: OnChange) {
        self.on_change = Some(f);
    }

    pub(crate) fn tell(&self, changes: impl IntoIterator<Item = Change>) {
        if let Some(f) = &self.on_change {
            changes.into_iter().for_each(|c| f(&c));
        }
    }

    /// The last change of `thing`; `None` when it was never changed.
    pub fn last_change(&self, thing: &str) -> Result<Option<Change>, Error> {
        self.conn
            .query_row(
                "SELECT thing, seq, changed_by, changed_ms FROM versions WHERE thing = ?1",
                [thing],
                |r| {
                    Ok(Change {
                        thing: r.get(0)?,
                        seq: r.get::<_, i64>(1)? as u64,
                        by: r.get(2)?,
                        changed_ms: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)
    }

    /// The number of the newest change of anything; 0 without one.
    pub fn change_counter(&self) -> Result<u64, Error> {
        self.conn
            .query_row("SELECT coalesce(max(seq), 0) FROM versions", [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|n| n as u64)
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ReplayUpdate;
    use crate::replay::{SessionRef, SessionTarget};

    fn user(n: &str) -> Origin {
        Origin::User(n.into())
    }

    #[test]
    fn every_change_has_the_next_number_and_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let told = Arc::new(Mutex::new(Vec::new()));
        let t = told.clone();
        s.on_change(Box::new(move |c| t.lock().unwrap().push(c.clone())));
        let before = s.change_counter().unwrap();
        let v = serde_json::json!([]);
        s.set_setting(&user("ann"), "highlight.rules", &v, "x", &v)
            .unwrap();
        s.set_setting(&user("bob"), "panes.defs", &v, "x", &v)
            .unwrap();
        s.remove_setting(&user("bob"), "highlight.rules", "x", &v)
            .unwrap();
        s.set_setting(&user("bob"), "intercept.last", &v, "x", &v)
            .unwrap();
        let c = s.last_change("highlight.rules").unwrap().unwrap();
        assert_eq!((c.seq, c.by.as_str()), (before + 3, "user:bob"));
        assert_eq!(s.change_counter().unwrap(), before + 3);
        assert_eq!(s.last_change("intercept.last").unwrap(), None);
        let told = told.lock().unwrap();
        assert_eq!(told.len(), 3);
        assert_eq!(told[2], c);
    }

    #[test]
    fn a_replay_session_is_a_thing_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let target = SessionTarget {
            scheme: oxytalon_model::Scheme::Http,
            host: "a.test".into(),
            port: 80,
            sni: None,
            http_version: oxytalon_model::HttpVersion::Http11,
        };
        let mut new = |n: &str| {
            s.create_replay_session(&user("ann"), n, &target, b"GET / HTTP/1.1\r\n\r\n", None)
                .unwrap()
                .id
        };
        let (a, b) = (new("a"), new("b"));
        let thing = |id| format!("replay:{id}");
        assert_eq!(s.last_change(&thing(a)).unwrap(), None);
        s.update_replay_session(
            &user("ann"),
            &SessionRef::Id(a),
            &ReplayUpdate {
                note: Some("mine".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let first = s.last_change(&thing(a)).unwrap().unwrap();
        assert_eq!(first.by, "user:ann");
        assert_eq!(s.last_change(&thing(b)).unwrap(), None);
        // A change that fails is none.
        let taken = ReplayUpdate {
            name: Some("b".into()),
            ..Default::default()
        };
        s.update_replay_session(&user("bob"), &SessionRef::Id(a), &taken)
            .unwrap_err();
        assert_eq!(s.last_change(&thing(a)).unwrap(), Some(first));
        s.move_replay_sessions(&user("bob"), &[a, b], None, "Login")
            .unwrap();
        // Where they are listed is not what somebody edits.
        assert_eq!(s.last_change(&thing(b)).unwrap(), None);
        let list = s.last_change("replay.sessions").unwrap().unwrap();
        assert_eq!(list.by, "user:bob");
        s.delete_replay_session(&user("bob"), &SessionRef::Id(b))
            .unwrap();
        assert_eq!(s.last_change(&thing(b)).unwrap().unwrap().by, "user:bob");
    }
}
