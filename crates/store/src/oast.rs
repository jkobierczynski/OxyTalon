//! OAST settings (migration 13): one row with the provider's configuration
//! as JSON and, apart from it, the interactsh server token. The token is
//! never part of the JSON, an audit entry or an API reply; the project
//! directory is owner-only, like the CA key beside it.
//!
//! The Collaborator (migration 17): every OAST payload minted (by a person,
//! an agent or an active scan) with what it belongs to (a flow, a job, a
//! finding, the rule and request that carried it), and every callback it
//! received. A payload stays watched after its scan ends, so a late
//! callback is still recorded against the attempt that caused it.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::vault::{self, SecretId};
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE oast_config (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    config_json  TEXT NOT NULL,
    token        TEXT,
    updated_ms   INTEGER NOT NULL
);
"#;

pub(crate) const COLLABORATOR_MIGRATION: &str = r#"
CREATE TABLE oast_payloads (
    id            TEXT PRIMARY KEY,
    created_ms    INTEGER NOT NULL,
    created_by    TEXT NOT NULL,
    source        TEXT NOT NULL,
    label         TEXT,
    note          TEXT,
    url           TEXT NOT NULL,
    host          TEXT NOT NULL,
    provider      TEXT NOT NULL,
    flow_id       INTEGER,
    job_id        INTEGER,
    finding_id    INTEGER,
    rule_id       TEXT,
    target        TEXT,
    param         TEXT,
    pending_json  TEXT,
    watched       INTEGER NOT NULL,
    delivered     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX oast_payloads_job ON oast_payloads (job_id);
CREATE INDEX oast_payloads_watched ON oast_payloads (watched, created_ms);
CREATE TABLE oast_interactions (
    id           INTEGER PRIMARY KEY,
    payload_id   TEXT NOT NULL REFERENCES oast_payloads (id),
    kind         TEXT NOT NULL,
    remote_addr  TEXT NOT NULL,
    at_ms        INTEGER NOT NULL,
    received_ms  INTEGER NOT NULL,
    late         INTEGER NOT NULL,
    raw          TEXT NOT NULL
);
CREATE INDEX oast_interactions_payload ON oast_interactions (payload_id, id);
"#;

/// Where a payload came from.
pub const OAST_SOURCE_MANUAL: &str = "manual";
pub const OAST_SOURCE_ACTIVE: &str = "active";
/// Payloads Collaborator Everywhere mints automatically per (host, header)
/// as it rides proxied traffic. Like active-scan payloads they are not
/// audited (one per host and header would be noise) and their callbacks are
/// handled by the watcher (so marked `late`).
pub const OAST_SOURCE_EVERYWHERE: &str = "everywhere";

/// A payload to store.
#[derive(Debug, Clone, Default)]
pub struct NewOastPayload {
    /// The probe id (unique per backend).
    pub id: String,
    pub source: String,
    pub label: Option<String>,
    pub note: Option<String>,
    pub url: String,
    pub host: String,
    /// The backend that minted it, e.g. `interactsh (oast.fun)`.
    pub provider: String,
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
    pub finding_id: Option<i64>,
    /// Active scans: the rule, the request (`GET https://...`) and the
    /// insertion point that carried the payload.
    pub rule_id: Option<String>,
    pub target: Option<String>,
    pub param: Option<String>,
    /// Polled by the Collaborator's watcher (else by its scan only).
    pub watched: bool,
}

/// A stored payload with its callback count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OastPayload {
    pub id: String,
    pub created_ms: i64,
    pub created_by: String,
    pub source: String,
    pub label: Option<String>,
    pub note: Option<String>,
    pub url: String,
    pub host: String,
    pub provider: String,
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub rule_id: Option<String>,
    pub target: Option<String>,
    pub param: Option<String>,
    pub watched: bool,
    /// A finding is raised on the first callback (an active scan's check
    /// that was still waiting when the scan ended).
    pub finding_pending: bool,
    pub interactions: u64,
    pub last_ms: Option<i64>,
}

/// A callback to store.
#[derive(Debug, Clone)]
pub struct NewOastInteraction {
    pub kind: String,
    pub remote_addr: String,
    pub at_ms: i64,
    /// Arrived after the scan that sent the payload stopped polling it.
    pub late: bool,
    pub raw: String,
}

/// A stored callback with what its payload belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OastInteraction {
    pub id: i64,
    pub payload_id: String,
    pub kind: String,
    pub remote_addr: String,
    pub at_ms: i64,
    pub received_ms: i64,
    /// From the payload's creation to the callback.
    pub delay_ms: i64,
    pub late: bool,
    pub label: Option<String>,
    pub source: String,
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub rule_id: Option<String>,
    pub target: Option<String>,
    pub param: Option<String>,
    /// Untrusted: whatever the caller sent.
    pub raw: String,
}

/// Which payloads to list, newest first.
#[derive(Debug, Clone, Default)]
pub struct OastPayloadFilter {
    pub job_id: Option<i64>,
    pub flow_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub source: Option<String>,
    /// Only payloads that received a callback.
    pub hit: bool,
    pub limit: usize,
}

/// Which callbacks to list: oldest first after `after_id`, else the newest.
#[derive(Debug, Clone, Default)]
pub struct OastInteractionFilter {
    pub payload_id: Option<String>,
    pub job_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub kind: Option<String>,
    pub after_id: Option<i64>,
    pub limit: usize,
}

/// Most rows one list returns.
pub const MAX_OAST_LIST: usize = 1000;

const PAYLOAD: &str = "SELECT p.id, p.created_ms, p.created_by, p.source, p.label, p.note, p.url,
       p.host, p.provider, p.flow_id, p.job_id, p.finding_id, p.rule_id, p.target, p.param,
       p.watched, p.pending_json IS NOT NULL,
       (SELECT count(*) FROM oast_interactions i WHERE i.payload_id = p.id),
       (SELECT max(i.at_ms) FROM oast_interactions i WHERE i.payload_id = p.id)
  FROM oast_payloads p";

fn payload_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OastPayload> {
    Ok(OastPayload {
        id: r.get(0)?,
        created_ms: r.get(1)?,
        created_by: r.get(2)?,
        source: r.get(3)?,
        label: r.get(4)?,
        note: r.get(5)?,
        url: r.get(6)?,
        host: r.get(7)?,
        provider: r.get(8)?,
        flow_id: r.get(9)?,
        job_id: r.get(10)?,
        finding_id: r.get(11)?,
        rule_id: r.get(12)?,
        target: r.get(13)?,
        param: r.get(14)?,
        watched: r.get(15)?,
        finding_pending: r.get(16)?,
        interactions: r.get::<_, i64>(17)? as u64,
        last_ms: r.get(18)?,
    })
}

const INTERACTION: &str =
    "SELECT i.id, i.payload_id, i.kind, i.remote_addr, i.at_ms, i.received_ms,
       i.at_ms - p.created_ms, i.late, p.label, p.source, p.flow_id, p.job_id, p.finding_id,
       p.rule_id, p.target, p.param, i.raw
  FROM oast_interactions i JOIN oast_payloads p ON p.id = i.payload_id";

fn interaction_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OastInteraction> {
    Ok(OastInteraction {
        id: r.get(0)?,
        payload_id: r.get(1)?,
        kind: r.get(2)?,
        remote_addr: r.get(3)?,
        at_ms: r.get(4)?,
        received_ms: r.get(5)?,
        delay_ms: r.get(6)?,
        late: r.get(7)?,
        label: r.get(8)?,
        source: r.get(9)?,
        flow_id: r.get(10)?,
        job_id: r.get(11)?,
        finding_id: r.get(12)?,
        rule_id: r.get(13)?,
        target: r.get(14)?,
        param: r.get(15)?,
        raw: r.get(16)?,
    })
}

fn limit(n: usize) -> i64 {
    n.clamp(1, MAX_OAST_LIST) as i64
}

/// The stored OAST settings.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredOast {
    pub config: serde_json::Value,
    pub token: Option<String>,
}

const TOKEN: SecretId<'static> = SecretId {
    kind: vault::OAST,
    owner: vault::PROJECT,
    name: vault::OAST_TOKEN,
};

impl std::fmt::Debug for StoredOast {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredOast")
            .field("config", &self.config)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl Store {
    /// The project's OAST settings; `None` until configured (OAST is off).
    pub fn oast_config(&self) -> Result<Option<StoredOast>, Error> {
        let Some(config) = self.oast_config_json()? else {
            return Ok(None);
        };
        let token = self.use_secret(&TOKEN)?;
        Ok(Some(StoredOast { config, token }))
    }

    /// The OAST settings without the token. Works without the key.
    pub fn oast_config_json(&self) -> Result<Option<serde_json::Value>, Error> {
        self.conn
            .query_row(
                "SELECT config_json FROM oast_config WHERE id = 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
            .map(|json| {
                serde_json::from_str(&json)
                    .map_err(|e| Error::internal(format!("stored OAST settings are corrupt: {e}")))
            })
            .transpose()
    }

    /// Whether a token is stored. Works without the key.
    pub fn oast_token_set(&self) -> Result<bool, Error> {
        self.has_secret(&TOKEN)
    }

    /// Replace the OAST settings and audit it as `oast.configure` with
    /// `audit_args` (which must not hold the token), in one transaction.
    pub fn set_oast_config(
        &mut self,
        actor: &Origin,
        stored: &StoredOast,
        audit_args: &serde_json::Value,
    ) -> Result<(), Error> {
        let sealed = match &stored.token {
            Some(t) => Some(self.seal(&TOKEN, t)?),
            None => None,
        };
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO oast_config (id, config_json, token, updated_ms) VALUES (1, ?1, NULL, ?2)
             ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json,
                 token = NULL, updated_ms = excluded.updated_ms",
            params![stored.config.to_string(), now_ms()],
        )
        .map_err(db_err)?;
        match sealed {
            Some(s) => vault::put(&tx, &TOKEN, &s, now_ms())?,
            None => {
                vault::delete(&tx, &TOKEN)?;
            }
        }
        append_audit_tx(&tx, actor, "oast.configure", audit_args, "ok")?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(())
    }
}

impl Store {
    /// Store a payload. One minted by a person or an agent is audited as
    /// `oast.payload` (an active scan's are part of its job).
    pub fn insert_oast_payload(&mut self, actor: &Origin, p: &NewOastPayload) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO oast_payloads (id, created_ms, created_by, source, label, note, url, host,
                 provider, flow_id, job_id, finding_id, rule_id, target, param, watched)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                p.id,
                now_ms(),
                actor.to_string(),
                p.source,
                p.label,
                p.note,
                p.url,
                p.host,
                p.provider,
                p.flow_id,
                p.job_id,
                p.finding_id,
                p.rule_id,
                p.target,
                p.param,
                p.watched
            ],
        )
        .map_err(db_err)?;
        if p.source != OAST_SOURCE_ACTIVE && p.source != OAST_SOURCE_EVERYWHERE {
            let args = serde_json::json!({
                "id": p.id, "label": p.label, "flow_id": p.flow_id,
                "job_id": p.job_id, "finding_id": p.finding_id,
            });
            append_audit_tx(&tx, actor, "oast.payload", &args, "ok")?;
        }
        tx.commit().map_err(db_err)
    }

    pub fn oast_payload(&self, id: &str) -> Result<OastPayload, Error> {
        self.conn
            .query_row(&format!("{PAYLOAD} WHERE p.id = ?1"), [id], payload_row)
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no OAST payload {id:?}")))
    }

    /// Payloads, newest first.
    pub fn oast_payloads(&self, f: &OastPayloadFilter) -> Result<Vec<OastPayload>, Error> {
        let mut sql = format!("{PAYLOAD} WHERE 1 = 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        for (col, v) in [
            ("job_id", f.job_id),
            ("flow_id", f.flow_id),
            ("finding_id", f.finding_id),
        ] {
            if let Some(v) = v {
                args.push(v.into());
                sql.push_str(&format!(" AND p.{col} = ?{}", args.len()));
            }
        }
        if let Some(s) = &f.source {
            args.push(s.clone().into());
            sql.push_str(&format!(" AND p.source = ?{}", args.len()));
        }
        if f.hit {
            sql.push_str(
                " AND EXISTS (SELECT 1 FROM oast_interactions i WHERE i.payload_id = p.id)",
            );
        }
        args.push(limit(f.limit).into());
        sql.push_str(&format!(
            " ORDER BY p.created_ms DESC, p.rowid DESC LIMIT ?{}",
            args.len()
        ));
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        st.query_map(rusqlite::params_from_iter(args), payload_row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// The newest watched payloads (`url`, `host`, `id` are all a backend
    /// needs to poll them again).
    pub fn watched_oast_payloads(&self, n: usize) -> Result<Vec<OastPayload>, Error> {
        let mut st = self
            .conn
            .prepare(&format!(
                "{PAYLOAD} WHERE p.watched = 1 ORDER BY p.created_ms DESC, p.rowid DESC LIMIT ?1"
            ))
            .map_err(db_err)?;
        st.query_map([n as i64], payload_row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// Hand a payload to the watcher; with `pending`, the finding (JSON) to
    /// raise on its first callback.
    pub fn watch_oast_payload(&self, id: &str, pending: Option<&str>) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE oast_payloads SET watched = 1, pending_json = coalesce(?2, pending_json)
                 WHERE id = ?1",
                params![id, pending],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Take the finding waiting for a payload's first callback, once.
    pub fn take_oast_pending(&mut self, id: &str) -> Result<Option<String>, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let pending: Option<String> = tx
            .query_row(
                "SELECT pending_json FROM oast_payloads WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .flatten();
        if pending.is_some() {
            tx.execute(
                "UPDATE oast_payloads SET pending_json = NULL WHERE id = ?1",
                [id],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(pending)
    }

    /// Read the finding waiting for a payload's callback, without clearing
    /// it (unlike [`Self::take_oast_pending`]). Collaborator Everywhere needs
    /// to know a flow is recorded before it consumes the pending finding, so
    /// a callback that arrives before its injecting flow is stored is not
    /// lost.
    pub fn oast_peek_pending(&self, id: &str) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT pending_json FROM oast_payloads WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
            .map(Option::flatten)
    }

    /// Link a payload to the flow that carried it, once (the first flow
    /// Collaborator Everywhere injected it into). Leaves an existing link
    /// alone.
    pub fn set_oast_flow(&self, id: &str, flow_id: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE oast_payloads SET flow_id = ?2 WHERE id = ?1 AND flow_id IS NULL",
                params![id, flow_id],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Link a payload to the finding its callback confirmed.
    pub fn set_oast_finding(&self, id: &str, finding_id: i64) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE oast_payloads SET finding_id = ?2 WHERE id = ?1",
                params![id, finding_id],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Store callbacks for a payload; returns their ids.
    pub fn insert_oast_interactions(
        &mut self,
        payload_id: &str,
        items: &[NewOastInteraction],
    ) -> Result<Vec<i64>, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut ids = Vec::with_capacity(items.len());
        {
            let mut st = tx
                .prepare(
                    "INSERT INTO oast_interactions (payload_id, kind, remote_addr, at_ms, received_ms, late, raw)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(db_err)?;
            let received = now_ms();
            for i in items {
                st.execute(params![
                    payload_id,
                    i.kind,
                    i.remote_addr,
                    i.at_ms,
                    received,
                    i.late,
                    i.raw
                ])
                .map_err(db_err)?;
                ids.push(tx.last_insert_rowid());
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(ids)
    }

    /// Callbacks: oldest first after `after_id`, else the newest `limit`
    /// (still oldest first).
    pub fn oast_interactions(
        &self,
        f: &OastInteractionFilter,
    ) -> Result<Vec<OastInteraction>, Error> {
        let mut sql = format!("{INTERACTION} WHERE 1 = 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(id) = &f.payload_id {
            args.push(id.clone().into());
            sql.push_str(&format!(" AND i.payload_id = ?{}", args.len()));
        }
        for (col, v) in [("job_id", f.job_id), ("finding_id", f.finding_id)] {
            if let Some(v) = v {
                args.push(v.into());
                sql.push_str(&format!(" AND p.{col} = ?{}", args.len()));
            }
        }
        if let Some(k) = &f.kind {
            args.push(k.clone().into());
            sql.push_str(&format!(" AND i.kind = ?{}", args.len()));
        }
        let newest = f.after_id.is_none();
        if let Some(a) = f.after_id {
            args.push(a.into());
            sql.push_str(&format!(" AND i.id > ?{}", args.len()));
        }
        args.push(limit(f.limit).into());
        sql.push_str(&format!(
            " ORDER BY i.id {} LIMIT ?{}",
            if newest { "DESC" } else { "ASC" },
            args.len()
        ));
        let mut st = self.conn.prepare(&sql).map_err(db_err)?;
        let mut out: Vec<OastInteraction> = st
            .query_map(rusqlite::params_from_iter(args), interaction_row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        if newest {
            out.reverse();
        }
        Ok(out)
    }

    /// The callbacks of a payload not yet handed out by [`Self::oast_deliver`]'s
    /// caller, and mark them handed out.
    pub fn oast_deliver(&mut self, payload_id: &str) -> Result<Vec<OastInteraction>, Error> {
        let delivered: i64 = self
            .conn
            .query_row(
                "SELECT delivered FROM oast_payloads WHERE id = ?1",
                [payload_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no OAST payload {payload_id:?}"),
                )
            })?;
        let out = self.oast_interactions(&OastInteractionFilter {
            payload_id: Some(payload_id.to_string()),
            after_id: Some(delivered),
            limit: MAX_OAST_LIST,
            ..Default::default()
        })?;
        if let Some(last) = out.last() {
            self.conn
                .execute(
                    "UPDATE oast_payloads SET delivered = ?2 WHERE id = ?1",
                    params![payload_id, last.id],
                )
                .map_err(db_err)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_audit_without_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        assert_eq!(s.oast_config().unwrap(), None);
        let me = Origin::User("t".into());
        let stored = StoredOast {
            config: serde_json::json!({ "provider": "interactsh" }),
            token: Some("s3cret".into()),
        };
        let args = serde_json::json!({ "provider": "interactsh", "token_set": true });
        s.set_oast_config(&me, &stored, &args).unwrap();
        assert_eq!(s.oast_config().unwrap(), Some(stored.clone()));
        assert!(!format!("{stored:?}").contains("s3cret"));
        let off = StoredOast {
            config: serde_json::json!({ "provider": "off" }),
            token: None,
        };
        s.set_oast_config(&me, &off, &serde_json::json!({}))
            .unwrap();
        assert_eq!(s.oast_config().unwrap(), Some(off));
        let audit = s.audit_entries(10).unwrap();
        assert_eq!(audit.last().unwrap().action, "oast.configure");
        assert!(audit.iter().all(|e| !e.args.to_string().contains("s3cret")));
        s.verify_audit().unwrap();
    }

    #[test]
    fn collaborator_payloads_and_callbacks() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        let me = Origin::User("t".into());
        let p = |id: &str, source: &str, job: Option<i64>| NewOastPayload {
            id: id.into(),
            source: source.into(),
            label: Some(format!("L{id}")),
            url: format!("http://{id}.oast.test"),
            host: format!("{id}.oast.test"),
            provider: "test".into(),
            job_id: job,
            watched: source == OAST_SOURCE_MANUAL,
            ..Default::default()
        };
        s.insert_oast_payload(&me, &p("a", OAST_SOURCE_MANUAL, None))
            .unwrap();
        s.insert_oast_payload(&me, &p("b", OAST_SOURCE_ACTIVE, Some(7)))
            .unwrap();
        assert!(
            s.insert_oast_payload(&me, &p("a", OAST_SOURCE_MANUAL, None))
                .is_err()
        );
        let audited: Vec<_> = s
            .audit_entries(10)
            .unwrap()
            .into_iter()
            .filter(|e| e.action == "oast.payload")
            .collect();
        assert_eq!(audited.len(), 1, "only the manual payload is audited");

        let w: Vec<_> = s
            .watched_oast_payloads(10)
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(w, ["a"]);
        s.watch_oast_payload("b", Some(r#"{"x":1}"#)).unwrap();
        assert_eq!(s.watched_oast_payloads(10).unwrap().len(), 2);
        assert!(s.oast_payload("b").unwrap().finding_pending);
        assert_eq!(
            s.take_oast_pending("b").unwrap().as_deref(),
            Some(r#"{"x":1}"#)
        );
        assert_eq!(s.take_oast_pending("b").unwrap(), None, "taken once");
        s.set_oast_finding("b", 3).unwrap();

        let hit = |kind: &str, raw: &str, late| NewOastInteraction {
            kind: kind.into(),
            remote_addr: "198.51.100.1".into(),
            at_ms: now_ms() + 5,
            late,
            raw: raw.into(),
        };
        let ids = s
            .insert_oast_interactions("a", &[hit("dns", "q1", false), hit("http", "GET /", false)])
            .unwrap();
        s.insert_oast_interactions("b", &[hit("smtp", "MAIL", true)])
            .unwrap();
        assert!(
            s.insert_oast_interactions("zz", &[hit("dns", "", false)])
                .is_err()
        );

        let all = s
            .oast_interactions(&OastInteractionFilter {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            all.iter().map(|i| i.raw.as_str()).collect::<Vec<_>>(),
            ["GET /", "MAIL"]
        );
        assert_eq!(all[1].job_id, Some(7));
        assert_eq!(all[1].finding_id, Some(3));
        assert!(all[1].late && all[1].delay_ms >= 0);
        let after = s
            .oast_interactions(&OastInteractionFilter {
                after_id: Some(ids[0]),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(after.len(), 2);
        let job = s
            .oast_interactions(&OastInteractionFilter {
                job_id: Some(7),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(job.len(), 1);
        let dns = s
            .oast_interactions(&OastInteractionFilter {
                kind: Some("dns".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dns.len(), 1);

        let listed = s
            .oast_payloads(&OastPayloadFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            listed.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(listed[1].interactions, 2);
        assert!(listed[1].last_ms.is_some());
        let by_job = s
            .oast_payloads(&OastPayloadFilter {
                job_id: Some(7),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_job.len(), 1);

        assert_eq!(s.oast_deliver("a").unwrap().len(), 2);
        assert!(s.oast_deliver("a").unwrap().is_empty());
        s.insert_oast_interactions("a", &[hit("http", "again", false)])
            .unwrap();
        assert_eq!(s.oast_deliver("a").unwrap()[0].raw, "again");
        assert_eq!(
            s.oast_deliver("nope").unwrap_err().code,
            ErrorCode::NotFound
        );
        s.verify_audit().unwrap();
    }
}
