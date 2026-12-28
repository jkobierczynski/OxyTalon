//! Replay sessions: a named request (raw bytes) with its target, and the
//! history of its sends. Each send is a flow; `replay_sends` links them.
//! Creating, changing and deleting a session, and every send, are audited.

use oxytalon_model::{Error, ErrorCode, HttpVersion, Origin, ReplaySettings, Scheme};
use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use crate::versions::changed;
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE replay_sessions (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    scheme        TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    sni           TEXT,
    http_version  TEXT NOT NULL,
    request       BLOB NOT NULL,
    source_flow   INTEGER,
    created_ms    INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL
);
CREATE TABLE replay_sends (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES replay_sessions (id) ON DELETE CASCADE,
    flow_id     INTEGER NOT NULL REFERENCES flows (id),
    sent_ms     INTEGER NOT NULL
);
CREATE INDEX replay_sends_session ON replay_sends (session_id, id);
"#;

/// Per-session request options (JSON); NULL follows the project defaults.
pub(crate) const SETTINGS_MIGRATION: &str = r#"
ALTER TABLE replay_sessions ADD COLUMN settings TEXT;
"#;

/// Deleted sessions, kept so that one closed by mistake can be opened again.
/// They are in a table of their own: nothing that lists, searches or names
/// sessions sees them. `sends` is a JSON list of `[flow, sent_ms]`.
pub(crate) const CLOSED_MIGRATION: &str = r#"
CREATE TABLE replay_closed (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    scheme        TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    sni           TEXT,
    http_version  TEXT NOT NULL,
    request       BLOB NOT NULL,
    source_flow   INTEGER,
    created_ms    INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL,
    settings      TEXT,
    collection    TEXT NOT NULL,
    note          TEXT NOT NULL,
    sends         TEXT NOT NULL,
    closed_seq    INTEGER NOT NULL,
    closed_ms     INTEGER NOT NULL
);
"#;

/// Closed sessions kept; closing more forgets the oldest.
pub const CLOSED_MAX: usize = 50;

/// What a session and a closed one have in common, as stored.
const KEPT: &str = "id, name, scheme, host, port, sni, http_version, request, source_flow, \
    created_ms, updated_ms, settings, collection, note";

/// Longest session name.
pub const SESSION_NAME_MAX: usize = 64;

/// A session by id or by name. Names are never all digits, so a string of
/// digits is always an id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRef {
    Id(i64),
    Name(String),
}

impl SessionRef {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if s.is_empty() {
            return Err(Error::invalid("name a replay session (its name or id)"));
        }
        Ok(match s.parse::<i64>() {
            Ok(id) if s.bytes().all(|b| b.is_ascii_digit()) => SessionRef::Id(id),
            _ => SessionRef::Name(s.to_string()),
        })
    }
}

impl std::fmt::Display for SessionRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionRef::Id(id) => write!(f, "{id}"),
            SessionRef::Name(n) => f.write_str(n),
        }
    }
}

/// Check a session name: 1 to 64 of `A-Z a-z 0-9 . _ -`, not all digits.
pub fn validate_session_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= SESSION_NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.bytes().all(|b| b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "invalid session name {name:?}: use 1-{SESSION_NAME_MAX} letters, digits, '.', '_' or '-', not only digits"
        )))
    }
}

/// Where a session's request goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SessionTarget {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub http_version: HttpVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplaySession {
    pub id: i64,
    pub name: String,
    pub target: SessionTarget,
    /// The request as raw bytes. Empty in listings; see `request_len`.
    #[serde(skip)]
    pub request: Vec<u8>,
    pub request_len: u64,
    /// The flow the session was created from.
    pub source_flow: Option<i64>,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub send_count: u64,
    /// The session's own request options; `None` follows the project
    /// defaults.
    pub settings: Option<ReplaySettings>,
    /// The collection it is in; empty for none. A collection exists while
    /// a session is in it.
    pub collection: String,
    /// A person's or an agent's own words about it.
    pub note: String,
}

/// A deleted session that can still be opened again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClosedSession {
    #[serde(flatten)]
    pub session: ReplaySession,
    pub closed_ms: i64,
}

/// One send of a session: the flow it produced, with its outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplaySend {
    pub flow_id: i64,
    pub sent_ms: i64,
    pub status: Option<u16>,
    pub duration_ms: Option<i64>,
    pub error: Option<String>,
}

/// Changes to a session; `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayUpdate {
    pub name: Option<String>,
    pub request: Option<Vec<u8>>,
    pub target: Option<SessionTarget>,
    /// `Some(None)` returns the session to the project defaults.
    pub settings: Option<Option<ReplaySettings>>,
    /// Empty takes the session out of its collection.
    pub collection: Option<String>,
    /// Empty clears it.
    pub note: Option<String>,
}

fn scheme_from(s: &str) -> rusqlite::Result<Scheme> {
    match s {
        "http" => Ok(Scheme::Http),
        "https" => Ok(Scheme::Https),
        _ => Err(corrupt("scheme", s)),
    }
}

fn version_from(s: &str) -> rusqlite::Result<HttpVersion> {
    match s {
        "HTTP/1.0" => Ok(HttpVersion::Http10),
        "HTTP/1.1" => Ok(HttpVersion::Http11),
        "HTTP/2" => Ok(HttpVersion::Http2),
        _ => Err(corrupt("http version", s)),
    }
}

fn corrupt(what: &str, v: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        format!("stored {what} {v:?} is not valid").into(),
    )
}

const COLS: &str = "s.id, s.name, s.scheme, s.host, s.port, s.sni, s.http_version, \
    s.source_flow, s.created_ms, s.updated_ms, length(s.request), \
    (SELECT count(*) FROM replay_sends r WHERE r.session_id = s.id), s.settings, \
    s.collection, s.note";

/// [`COLS`] of a closed session, then when it was closed.
const CLOSED_COLS: &str = "s.id, s.name, s.scheme, s.host, s.port, s.sni, s.http_version, \
    s.source_flow, s.created_ms, s.updated_ms, length(s.request), json_array_length(s.sends), \
    s.settings, s.collection, s.note, s.closed_ms";

fn session(r: &Row<'_>) -> rusqlite::Result<ReplaySession> {
    Ok(ReplaySession {
        id: r.get(0)?,
        name: r.get(1)?,
        target: SessionTarget {
            scheme: scheme_from(&r.get::<_, String>(2)?)?,
            host: r.get(3)?,
            port: r.get(4)?,
            sni: r.get(5)?,
            http_version: version_from(&r.get::<_, String>(6)?)?,
        },
        request: Vec::new(),
        source_flow: r.get(7)?,
        created_ms: r.get(8)?,
        updated_ms: r.get(9)?,
        request_len: r.get::<_, i64>(10)?.max(0) as u64,
        send_count: r.get::<_, i64>(11)?.max(0) as u64,
        settings: r
            .get::<_, Option<String>>(12)?
            .map(|t| serde_json::from_str(&t).map_err(|_| corrupt("settings", &t)))
            .transpose()?,
        collection: r.get(13)?,
        note: r.get(14)?,
    })
}

fn target_url(t: &SessionTarget) -> String {
    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    format!("{}://{host}:{}", t.scheme.as_str(), t.port)
}

fn not_found(r: &SessionRef) -> Error {
    Error::new(ErrorCode::NotFound, format!("no replay session {r}"))
}

fn name_taken(e: rusqlite::Error, name: &str) -> Error {
    match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
        {
            Error::new(
                ErrorCode::Conflict,
                format!("a replay session named {name:?} already exists"),
            )
        }
        e => db_err(e),
    }
}

impl Store {
    /// `base` if no session has that name, otherwise `base-2`, `base-3`, ...
    pub fn unique_replay_name(&self, base: &str) -> Result<String, Error> {
        let taken = |n: &str| -> Result<bool, Error> {
            self.conn
                .query_row("SELECT 1 FROM replay_sessions WHERE name = ?1", [n], |_| {
                    Ok(())
                })
                .optional()
                .map(|r| r.is_some())
                .map_err(db_err)
        };
        if !taken(base)? {
            return Ok(base.to_string());
        }
        for i in 2.. {
            let n = format!("{base}-{i}");
            if !taken(&n)? {
                return Ok(n);
            }
        }
        unreachable!("an unused name exists")
    }

    pub fn create_replay_session(
        &mut self,
        actor: &Origin,
        name: &str,
        target: &SessionTarget,
        request: &[u8],
        source_flow: Option<i64>,
    ) -> Result<ReplaySession, Error> {
        validate_session_name(name)?;
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            // Never the id of a closed session: that one gets it back.
            "INSERT INTO replay_sessions (id, name, scheme, host, port, sni, http_version, request,
                source_flow, created_ms, updated_ms)
             VALUES (1 + max(coalesce((SELECT max(id) FROM replay_sessions), 0),
                             coalesce((SELECT max(id) FROM replay_closed), 0)),
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                name,
                target.scheme.as_str(),
                target.host,
                target.port,
                target.sni,
                target.http_version.as_str(),
                request,
                source_flow,
                now
            ],
        )
        .map_err(|e| name_taken(e, name))?;
        let id = tx.last_insert_rowid();
        append_audit_tx(
            &tx,
            actor,
            "replay.create",
            &serde_json::json!({
                "session_id": id,
                "name": name,
                "target": target_url(target),
                "http_version": target.http_version,
                "source_flow": source_flow,
                "request_len": request.len(),
            }),
            "ok",
        )?;
        let change = changed(&tx, actor, "replay.sessions")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        self.replay_session(&SessionRef::Id(id))
    }

    /// All sessions without their request bytes, the one last sent or changed
    /// first.
    pub fn replay_sessions(&self) -> Result<Vec<ReplaySession>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM replay_sessions s \
                 ORDER BY max(s.updated_ms, coalesce((SELECT max(r.sent_ms) \
                     FROM replay_sends r WHERE r.session_id = s.id), 0)) DESC, s.id DESC"
            ))
            .map_err(db_err)?;
        let rows = stmt.query_map([], session).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// One session with its request bytes.
    pub fn replay_session(&self, r: &SessionRef) -> Result<ReplaySession, Error> {
        let (cond, arg) = match r {
            SessionRef::Id(id) => ("s.id = ?1", rusqlite::types::Value::Integer(*id)),
            SessionRef::Name(n) => ("s.name = ?1", rusqlite::types::Value::Text(n.clone())),
        };
        self.conn
            .query_row(
                &format!("SELECT {COLS}, s.request FROM replay_sessions s WHERE {cond}"),
                [arg],
                |row| {
                    let mut s = session(row)?;
                    s.request = row.get(15)?;
                    Ok(s)
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(r))
    }

    /// A session's sends, oldest first.
    pub fn replay_sends(&self, session_id: i64) -> Result<Vec<ReplaySend>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT r.flow_id, r.sent_ms, f.status, f.duration_ms, f.error
                 FROM replay_sends r JOIN flows f ON f.id = r.flow_id
                 WHERE r.session_id = ?1 ORDER BY r.id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([session_id], |r| {
                Ok(ReplaySend {
                    flow_id: r.get(0)?,
                    sent_ms: r.get(1)?,
                    status: r.get(2)?,
                    duration_ms: r.get(3)?,
                    error: r.get(4)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn update_replay_session(
        &mut self,
        actor: &Origin,
        r: &SessionRef,
        u: &ReplayUpdate,
    ) -> Result<ReplaySession, Error> {
        if let Some(n) = &u.name {
            validate_session_name(n)?;
        }
        let before = self.replay_session(r)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut parts = Vec::new();
        if let Some(n) = &u.name {
            tx.execute(
                "UPDATE replay_sessions SET name = ?1 WHERE id = ?2",
                params![n, before.id],
            )
            .map_err(|e| name_taken(e, n))?;
            parts.push("name");
        }
        if let Some(req) = &u.request {
            tx.execute(
                "UPDATE replay_sessions SET request = ?1 WHERE id = ?2",
                params![req, before.id],
            )
            .map_err(db_err)?;
            parts.push("request");
        }
        if let Some(t) = &u.target {
            tx.execute(
                "UPDATE replay_sessions SET scheme = ?1, host = ?2, port = ?3, sni = ?4,
                    http_version = ?5 WHERE id = ?6",
                params![
                    t.scheme.as_str(),
                    t.host,
                    t.port,
                    t.sni,
                    t.http_version.as_str(),
                    before.id
                ],
            )
            .map_err(db_err)?;
            parts.push("target");
        }
        if let Some(settings) = &u.settings {
            if let Some(s) = settings {
                s.validate()?;
            }
            let text = settings
                .as_ref()
                .map(|s| serde_json::to_string(s).map_err(|e| Error::internal(e.to_string())))
                .transpose()?;
            tx.execute(
                "UPDATE replay_sessions SET settings = ?1 WHERE id = ?2",
                params![text, before.id],
            )
            .map_err(db_err)?;
            parts.push("settings");
        }
        if let Some(c) = &u.collection {
            tx.execute(
                "UPDATE replay_sessions SET collection = ?1 WHERE id = ?2",
                params![crate::notes::replay_collection(c)?, before.id],
            )
            .map_err(db_err)?;
            parts.push("collection");
        }
        if let Some(n) = &u.note {
            let n = n.trim();
            if n.len() > crate::COMMENT_MAX {
                return Err(Error::invalid(format!(
                    "a session's note is at most {} bytes",
                    crate::COMMENT_MAX
                )));
            }
            tx.execute(
                "UPDATE replay_sessions SET note = ?1 WHERE id = ?2",
                params![n, before.id],
            )
            .map_err(db_err)?;
            parts.push("note");
        }
        tx.execute(
            "UPDATE replay_sessions SET updated_ms = ?1 WHERE id = ?2",
            params![now_ms(), before.id],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "replay.update",
            &serde_json::json!({
                "session_id": before.id,
                "name": u.name.as_deref().unwrap_or(&before.name),
                "previous_name": u.name.as_ref().map(|_| &before.name),
                "changed": parts,
                "target": u.target.as_ref().map(target_url),
                "request_len": u.request.as_ref().map(Vec::len),
                "settings": u.settings.as_ref().map(|s| match s {
                    Some(s) => serde_json::json!(s),
                    None => serde_json::json!("defaults"),
                }),
            }),
            "ok",
        )?;
        // Where it is listed is no part of what somebody edits.
        let list = u.name.is_some() || u.collection.is_some();
        let own = parts.iter().any(|p| *p != "collection");
        let mut changes = Vec::new();
        if own {
            changes.push(changed(&tx, actor, format!("replay:{}", before.id))?);
        }
        if list {
            changes.push(changed(&tx, actor, "replay.sessions")?);
        }
        tx.commit().map_err(db_err)?;
        self.tell(changes);
        self.replay_session(&SessionRef::Id(before.id))
    }

    /// Close a session: it and its send links leave the project, and the
    /// newest [`CLOSED_MAX`] closed ones are kept to be opened again. The
    /// flows stay in history.
    pub fn delete_replay_session(
        &mut self,
        actor: &Origin,
        r: &SessionRef,
    ) -> Result<ReplaySession, Error> {
        let s = self.replay_session(r)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            &format!(
                "INSERT INTO replay_closed ({KEPT}, sends, closed_seq, closed_ms)
                 SELECT {KEPT},
                    (SELECT json_group_array(json_array(flow_id, sent_ms)) FROM
                        (SELECT flow_id, sent_ms FROM replay_sends WHERE session_id = ?1
                         ORDER BY id)),
                    1 + coalesce((SELECT max(closed_seq) FROM replay_closed), 0), ?2
                 FROM replay_sessions WHERE id = ?1"
            ),
            params![s.id, now_ms()],
        )
        .map_err(db_err)?;
        tx.execute("DELETE FROM replay_sessions WHERE id = ?1", [s.id])
            .map_err(db_err)?;
        tx.execute(
            "DELETE FROM replay_closed WHERE id NOT IN
                (SELECT id FROM replay_closed ORDER BY closed_seq DESC LIMIT ?1)",
            [CLOSED_MAX as i64],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "replay.delete",
            &serde_json::json!({ "session_id": s.id, "name": s.name, "sends": s.send_count }),
            "ok",
        )?;
        let changes = [
            changed(&tx, actor, format!("replay:{}", s.id))?,
            changed(&tx, actor, "replay.sessions")?,
        ];
        tx.commit().map_err(db_err)?;
        self.tell(changes);
        Ok(s)
    }

    /// The closed sessions that can be opened again, the one closed last
    /// first, without their request bytes.
    pub fn closed_replay_sessions(&self) -> Result<Vec<ClosedSession>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {CLOSED_COLS} FROM replay_closed s ORDER BY s.closed_seq DESC"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ClosedSession {
                    session: session(r)?,
                    closed_ms: r.get(15)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Open a closed session again (`None`: the one closed last), with its
    /// id, its sends and, unless another session has it now, its name.
    pub fn reopen_replay_session(
        &mut self,
        actor: &Origin,
        r: Option<&SessionRef>,
    ) -> Result<ReplaySession, Error> {
        let closed = self.closed_replay_sessions()?;
        let found = closed.into_iter().find(|c| match r {
            None => true,
            Some(SessionRef::Id(id)) => c.session.id == *id,
            Some(SessionRef::Name(n)) => c.session.name == *n,
        });
        let Some(old) = found.map(|c| c.session) else {
            return Err(Error::new(
                ErrorCode::NotFound,
                match r {
                    Some(r) => format!("no closed replay session {r}"),
                    None => "no closed replay session to open again".into(),
                },
            ));
        };
        let mut base = old.name.clone();
        // Room for the number a taken name gets.
        base.truncate(SESSION_NAME_MAX - 4);
        let name = match self.unique_replay_name(&old.name)? {
            n if n == old.name => n,
            _ => self.unique_replay_name(&base)?,
        };
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            &format!(
                "INSERT INTO replay_sessions ({KEPT})
                 SELECT {} FROM replay_closed WHERE id = ?1",
                KEPT.replacen("name", "?2", 1)
            ),
            params![old.id, name],
        )
        .map_err(|e| name_taken(e, &name))?;
        tx.execute(
            "INSERT INTO replay_sends (session_id, flow_id, sent_ms)
             SELECT ?1, f.id, json_extract(j.value, '$[1]')
             FROM replay_closed c, json_each(c.sends) j
             JOIN flows f ON f.id = json_extract(j.value, '$[0]')
             WHERE c.id = ?1 ORDER BY j.key",
            [old.id],
        )
        .map_err(db_err)?;
        tx.execute("DELETE FROM replay_closed WHERE id = ?1", [old.id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "replay.reopen",
            &serde_json::json!({
                "session_id": old.id,
                "name": name,
                "previous_name": (name != old.name).then_some(&old.name),
            }),
            "ok",
        )?;
        let change = changed(&tx, actor, "replay.sessions")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        self.replay_session(&SessionRef::Id(old.id))
    }

    /// Delete closed sessions for good: the one named, or all. Returns how
    /// many went.
    pub fn forget_closed_replay_sessions(
        &mut self,
        actor: &Origin,
        id: Option<i64>,
    ) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let n = tx
            .execute(
                "DELETE FROM replay_closed WHERE ?1 IS NULL OR id = ?1",
                [id],
            )
            .map_err(db_err)?;
        if let Some(id) = id
            && n == 0
        {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no closed replay session {id}"),
            ));
        }
        if n > 0 {
            append_audit_tx(
                &tx,
                actor,
                "replay.forget_closed",
                &serde_json::json!({ "session_id": id, "sessions": n }),
                "ok",
            )?;
        }
        tx.commit().map_err(db_err)?;
        Ok(n)
    }

    /// Link a send's flow to its session and audit the send. `result` is
    /// `ok`, or the error code when the send did not complete.
    pub fn record_replay_send(
        &mut self,
        actor: &Origin,
        session: &ReplaySession,
        flow_id: i64,
        result: &str,
    ) -> Result<(), Error> {
        self.record_replay_send_with(actor, session, flow_id, result, None)
    }

    /// [`Self::record_replay_send`] with more audit arguments (the session
    /// profile used and the flows its macros sent).
    pub fn record_replay_send_with(
        &mut self,
        actor: &Origin,
        session: &ReplaySession,
        flow_id: i64,
        result: &str,
        extra: Option<&serde_json::Value>,
    ) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO replay_sends (session_id, flow_id, sent_ms) VALUES (?1, ?2, ?3)",
            params![session.id, flow_id, now_ms()],
        )
        .map_err(db_err)?;
        let mut args = serde_json::json!({
            "session_id": session.id,
            "name": session.name,
            "flow_id": flow_id,
            "target": target_url(&session.target),
            "http_version": session.target.http_version,
        });
        if let Some(serde_json::Value::Object(m)) = extra {
            for (k, v) in m {
                args[k] = v.clone();
            }
        }
        crate::logger::tag_flow(
            &tx,
            flow_id,
            &crate::FlowSource {
                component: "replay".into(),
                job_id: None,
                identity: extra
                    .and_then(|e| e["profile"].as_str())
                    .map(str::to_string),
                test: Some(session.name.clone()),
                person: None,
            },
        )?;
        append_audit_tx(&tx, actor, "replay.send", &args, result)?;
        tx.commit().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, NewFlow};

    fn target() -> SessionTarget {
        SessionTarget {
            scheme: Scheme::Https,
            host: "a.test".into(),
            port: 443,
            sni: None,
            http_version: HttpVersion::Http11,
        }
    }

    fn flow() -> NewFlow {
        NewFlow {
            origin: Origin::User("t".into()),
            scheme: Scheme::Https,
            host: "a.test".into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                ..Default::default()
            },
            response: None,
            status: None,
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: Some(5),
            tls: None,
            error: Some("refused".into()),
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    #[test]
    fn session_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let raw = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

        assert_eq!(s.unique_replay_name("login").unwrap(), "login");
        let a = s
            .create_replay_session(&me, "login", &target(), raw, Some(7))
            .unwrap();
        assert_eq!(
            (a.id, a.name.as_str(), a.request_len),
            (1, "login", raw.len() as u64)
        );
        assert_eq!(a.request, raw);
        assert_eq!(a.source_flow, Some(7));
        assert_eq!(s.unique_replay_name("login").unwrap(), "login-2");
        let e = s
            .create_replay_session(&me, "login", &target(), raw, None)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
        for bad in ["", "12", "has space", &"x".repeat(65)] {
            let e = s
                .create_replay_session(&me, bad, &target(), raw, None)
                .unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{bad:?}");
        }
        s.create_replay_session(&me, "other", &target(), b"x", None)
            .unwrap();

        // By name or id; digits are always an id.
        assert_eq!(SessionRef::parse("12").unwrap(), SessionRef::Id(12));
        assert_eq!(
            SessionRef::parse("v2").unwrap(),
            SessionRef::Name("v2".into())
        );
        assert_eq!(s.replay_session(&SessionRef::Id(1)).unwrap().name, "login");
        assert_eq!(
            s.replay_session(&SessionRef::Name("nope".into()))
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );

        // Edit, rename, retarget.
        let mut t = target();
        t.port = 8443;
        t.http_version = HttpVersion::Http2;
        let u = s
            .update_replay_session(
                &me,
                &SessionRef::Name("login".into()),
                &ReplayUpdate {
                    name: Some("login-v2".into()),
                    request: Some(b"POST / HTTP/1.1\r\n\r\n".to_vec()),
                    target: Some(t.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(u.name, "login-v2");
        assert_eq!(u.settings, None, "new sessions follow the defaults");

        // Own settings, then back to the defaults.
        let own = ReplaySettings {
            http2_reuse: true,
            follow_redirects: oxytalon_model::FollowRedirects::OnSite,
            ..Default::default()
        };
        let set = |s: &mut Store, v: Option<ReplaySettings>| {
            s.update_replay_session(
                &me,
                &SessionRef::Name("login-v2".into()),
                &ReplayUpdate {
                    settings: Some(v),
                    ..Default::default()
                },
            )
        };
        assert_eq!(set(&mut s, Some(own.clone())).unwrap().settings, Some(own));
        assert_eq!(
            s.replay_sessions()
                .unwrap()
                .iter()
                .find(|x| x.id == 1)
                .unwrap()
                .settings
                .as_ref()
                .map(|x| x.http2_reuse),
            Some(true)
        );
        assert_eq!(set(&mut s, None).unwrap().settings, None);
        let bad = ReplaySettings {
            stream_timeout_ms: u32::MAX,
            ..Default::default()
        };
        assert_eq!(
            set(&mut s, Some(bad)).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(u.request, b"POST / HTTP/1.1\r\n\r\n");
        assert_eq!(u.target, t);
        let e = s
            .update_replay_session(
                &me,
                &SessionRef::Id(1),
                &ReplayUpdate {
                    name: Some("other".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);

        // Sends link flows; the listing counts them.
        let f = s.insert_flow(&flow()).unwrap();
        s.record_replay_send(&me, &u, f.0, "out_of_scope").unwrap();
        let sends = s.replay_sends(u.id).unwrap();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].flow_id, f.0);
        assert_eq!(sends[0].error.as_deref(), Some("refused"));
        let list = s.replay_sessions().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().find(|x| x.id == 1).unwrap().send_count, 1);
        assert!(
            list.iter().all(|x| x.request.is_empty()),
            "listings leave out the bytes"
        );

        // Delete drops the session and its links, not the flow.
        let d = s
            .delete_replay_session(&me, &SessionRef::Name("login-v2".into()))
            .unwrap();
        assert_eq!(d.id, 1);
        assert!(s.replay_sends(1).unwrap().is_empty());
        assert_eq!(s.replay_sessions().unwrap().len(), 1);
        assert!(s.flow_reader().unwrap().flow(f.0).is_ok());

        let actions: Vec<(String, String)> = s
            .audit_entries(20)
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.result))
            .collect();
        let replay: Vec<(&str, &str)> = actions
            .iter()
            .filter(|(a, _)| a.starts_with("replay."))
            .map(|(a, r)| (a.as_str(), r.as_str()))
            .collect();
        assert_eq!(
            replay,
            [
                ("replay.create", "ok"),
                ("replay.create", "ok"),
                ("replay.update", "ok"),
                ("replay.update", "ok"),
                ("replay.update", "ok"),
                ("replay.send", "out_of_scope"),
                ("replay.delete", "ok"),
            ]
        );
        s.verify_audit().unwrap();
    }

    #[test]
    fn a_closed_session_opens_again_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let by_id = SessionRef::Id;
        let a = s
            .create_replay_session(&me, "login", &target(), b"GET / HTTP/1.1\r\n\r\n", Some(7))
            .unwrap();
        s.update_replay_session(
            &me,
            &by_id(a.id),
            &ReplayUpdate {
                collection: Some("Auth".into()),
                note: Some("works as bob".into()),
                settings: Some(Some(ReplaySettings::default())),
                ..Default::default()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let f = s.insert_flow(&flow()).unwrap();
            let full = s.replay_session(&by_id(a.id)).unwrap();
            s.record_replay_send(&me, &full, f.0, "ok").unwrap();
        }
        let before = s.replay_session(&by_id(a.id)).unwrap();
        let sends = s.replay_sends(a.id).unwrap();
        s.delete_replay_session(&me, &by_id(a.id)).unwrap();
        // Gone for everything that asks for sessions; its name is free.
        assert!(s.replay_sessions().unwrap().is_empty());
        assert!(s.replay_session(&by_id(a.id)).is_err());
        let closed = s.closed_replay_sessions().unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!((closed[0].session.id, closed[0].session.send_count), (1, 2));

        // A new session never takes the id of a closed one.
        let b = s
            .create_replay_session(&me, "login", &target(), b"x", None)
            .unwrap();
        assert_eq!(b.id, 2);
        let back = s.reopen_replay_session(&me, None).unwrap();
        assert_eq!(back.name, "login-2");
        assert_eq!(
            back,
            ReplaySession {
                name: "login-2".into(),
                ..before
            }
        );
        assert_eq!(s.replay_sends(a.id).unwrap(), sends);
        assert!(s.closed_replay_sessions().unwrap().is_empty());
        let e = s.reopen_replay_session(&me, None).unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        s.verify_audit().unwrap();
    }

    #[test]
    fn closed_sessions_are_bounded_and_can_be_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        for i in 0..CLOSED_MAX + 2 {
            let x = s
                .create_replay_session(&me, &format!("s{i}"), &target(), b"x", None)
                .unwrap();
            s.delete_replay_session(&me, &SessionRef::Id(x.id)).unwrap();
        }
        let closed = s.closed_replay_sessions().unwrap();
        assert_eq!(closed.len(), CLOSED_MAX);
        assert_eq!(closed[0].session.name, format!("s{}", CLOSED_MAX + 1));
        assert_eq!(closed.last().unwrap().session.name, "s2");
        let named = SessionRef::Name("s5".into());
        assert_eq!(
            s.reopen_replay_session(&me, Some(&named)).unwrap().name,
            "s5"
        );
        let id = closed[0].session.id;
        assert_eq!(s.forget_closed_replay_sessions(&me, Some(id)).unwrap(), 1);
        assert!(s.forget_closed_replay_sessions(&me, Some(id)).is_err());
        assert_eq!(
            s.forget_closed_replay_sessions(&me, None).unwrap(),
            CLOSED_MAX - 2
        );
        assert!(s.closed_replay_sessions().unwrap().is_empty());
        s.verify_audit().unwrap();
    }

    #[test]
    fn the_session_last_sent_or_changed_is_listed_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("local".into());
        for n in ["a", "b", "c"] {
            s.create_replay_session(&me, n, &target(), b"x", None)
                .unwrap();
        }
        let at = |s: &Store, id: i64, ms: i64| {
            s.conn
                .execute(
                    "UPDATE replay_sessions SET updated_ms = ?1 WHERE id = ?2",
                    [ms, id],
                )
                .unwrap();
        };
        let order =
            |s: &Store| -> Vec<i64> { s.replay_sessions().unwrap().iter().map(|x| x.id).collect() };
        for id in 1..=3 {
            at(&s, id, 10);
        }
        assert_eq!(order(&s), [3, 2, 1], "the newest first when used alike");
        at(&s, 2, 20);
        assert_eq!(order(&s), [2, 3, 1], "a change brings it up");
        let a = s.replay_session(&SessionRef::Id(1)).unwrap();
        let f = s.insert_flow(&flow()).unwrap();
        s.record_replay_send(&me, &a, f.0, "ok").unwrap();
        assert_eq!(order(&s), [1, 2, 3], "and so does a send");
    }
}
