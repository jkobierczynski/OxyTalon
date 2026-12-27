//! Finding evidence beyond flows (migration 38): attachments (page
//! screenshots and files, their bytes content-addressed in the blob store)
//! and the numbered manual steps that reproduce a finding.
//!
//! Like findings themselves these are derived from a run (a workflow's
//! `finding` step), so the writes are not audited here: the run's own audit
//! entry lists what it attached.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::blob::BlobStore;
use crate::{Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE finding_attachments (
    id          INTEGER PRIMARY KEY,
    finding_id  INTEGER NOT NULL REFERENCES findings(id),
    kind        TEXT NOT NULL,
    media_type  TEXT NOT NULL,
    blob_hash   TEXT NOT NULL,
    size        INTEGER NOT NULL,
    caption     TEXT NOT NULL DEFAULT '',
    flow_id     INTEGER,
    actor       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    UNIQUE (finding_id, blob_hash)
);
CREATE INDEX finding_attachments_finding ON finding_attachments (finding_id);
ALTER TABLE findings ADD COLUMN steps_json TEXT;
"#;

/// Attachments kept per finding: past it the oldest go (their blobs stay
/// until blob garbage collection exists).
pub const MAX_ATTACHMENTS: usize = 20;
/// Largest attachment.
pub const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
/// Most manual steps, and the longest step.
pub const MAX_STEPS: usize = 50;
pub const MAX_STEP_LEN: usize = 2000;
/// Longest caption.
pub const MAX_CAPTION: usize = 500;

/// Kinds of attachment.
pub const KINDS: &[&str] = &["screenshot", "file"];

/// An attachment to record.
pub struct NewAttachment<'a> {
    pub finding_id: i64,
    /// `screenshot` or `file`.
    pub kind: &'a str,
    pub media_type: &'a str,
    pub bytes: &'a [u8],
    pub caption: &'a str,
    /// The flow it was taken from, when there is one.
    pub flow_id: Option<i64>,
    pub actor: &'a Origin,
}

/// A stored attachment (its bytes are in the blob store).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attachment {
    pub id: i64,
    pub finding_id: i64,
    pub kind: String,
    pub media_type: String,
    pub blob_hash: String,
    pub size: i64,
    pub caption: String,
    pub flow_id: Option<i64>,
    pub actor: String,
    pub created_ms: i64,
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Attachment> {
    Ok(Attachment {
        id: r.get("id")?,
        finding_id: r.get("finding_id")?,
        kind: r.get("kind")?,
        media_type: r.get("media_type")?,
        blob_hash: r.get("blob_hash")?,
        size: r.get("size")?,
        caption: r.get("caption")?,
        flow_id: r.get("flow_id")?,
        actor: r.get("actor")?,
        created_ms: r.get("created_ms")?,
    })
}

const COLS: &str =
    "id, finding_id, kind, media_type, blob_hash, size, caption, flow_id, actor, created_ms";

fn not_found(id: i64) -> Error {
    Error::new(ErrorCode::NotFound, format!("no finding with id {id}"))
}

impl Store {
    /// Attach bytes to a finding. The same bytes attached again keep one row
    /// (its caption updated). Keeps the newest [`MAX_ATTACHMENTS`].
    pub fn add_finding_attachment(&mut self, a: &NewAttachment<'_>) -> Result<Attachment, Error> {
        if !KINDS.contains(&a.kind) {
            return Err(Error::invalid(format!(
                "unknown attachment kind {:?} (one of {})",
                a.kind,
                KINDS.join(", ")
            )));
        }
        if a.bytes.is_empty() {
            return Err(Error::invalid("an attachment cannot be empty"));
        }
        if a.bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(Error::invalid(format!(
                "an attachment is at most {MAX_ATTACHMENT_BYTES} bytes"
            )));
        }
        let caption: String = a.caption.trim().chars().take(MAX_CAPTION).collect();
        let hash = BlobStore::new(&self.dir).put(a.bytes)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT id FROM findings WHERE id = ?1",
                [a.finding_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if exists.is_none() {
            return Err(not_found(a.finding_id));
        }
        tx.execute(
            "INSERT INTO finding_attachments
               (finding_id, kind, media_type, blob_hash, size, caption, flow_id, actor, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(finding_id, blob_hash) DO UPDATE SET
               caption = excluded.caption, created_ms = excluded.created_ms",
            params![
                a.finding_id,
                a.kind,
                a.media_type,
                hash,
                a.bytes.len() as i64,
                caption,
                a.flow_id,
                a.actor.to_string(),
                now_ms(),
            ],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM finding_attachments WHERE finding_id = ?1 AND id NOT IN
               (SELECT id FROM finding_attachments WHERE finding_id = ?1
                ORDER BY created_ms DESC, id DESC LIMIT ?2)",
            params![a.finding_id, MAX_ATTACHMENTS as i64],
        )
        .map_err(db_err)?;
        let att = tx
            .query_row(
                &format!(
                    "SELECT {COLS} FROM finding_attachments WHERE finding_id = ?1 AND blob_hash = ?2"
                ),
                params![a.finding_id, hash],
                row,
            )
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(att)
    }

    /// A finding's attachments, oldest first.
    pub fn finding_attachments(&self, finding_id: i64) -> Result<Vec<Attachment>, Error> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM finding_attachments WHERE finding_id = ?1 ORDER BY id"
            ))
            .map_err(db_err)?;
        st.query_map([finding_id], row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)
    }

    /// One attachment and its bytes.
    pub fn finding_attachment(&self, id: i64) -> Result<(Attachment, Vec<u8>), Error> {
        let att = self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM finding_attachments WHERE id = ?1"),
                [id],
                row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::new(ErrorCode::NotFound, format!("no attachment with id {id}"))
            })?;
        let bytes = BlobStore::new(&self.dir).get(&att.blob_hash)?;
        Ok((att, bytes))
    }

    /// Link more flows to a finding as occurrences (each once; flows that do
    /// not exist are refused). Returns how many were new.
    pub fn link_finding_flows(&mut self, finding_id: i64, flows: &[i64]) -> Result<usize, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let added = Self::link_flows_tx(&tx, finding_id, flows)?;
        tx.commit().map_err(db_err)?;
        Ok(added)
    }

    /// [`Self::link_finding_flows`] in the caller's transaction.
    pub(crate) fn link_flows_tx(
        tx: &rusqlite::Transaction<'_>,
        finding_id: i64,
        flows: &[i64],
    ) -> Result<usize, Error> {
        let now = now_ms();
        let exists: Option<i64> = tx
            .query_row("SELECT id FROM findings WHERE id = ?1", [finding_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?;
        if exists.is_none() {
            return Err(not_found(finding_id));
        }
        let mut added = 0;
        for &flow in flows {
            let known: Option<i64> = tx
                .query_row("SELECT id FROM flows WHERE id = ?1", [flow], |r| r.get(0))
                .optional()
                .map_err(db_err)?;
            if known.is_none() {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("no flow with id {flow}"),
                ));
            }
            let linked = tx
                .execute(
                    "INSERT OR IGNORE INTO finding_occurrences (finding_id, flow_id, seen_ms)
                     VALUES (?1, ?2, ?3)",
                    params![finding_id, flow, now],
                )
                .map_err(db_err)?
                == 1;
            if linked {
                added += 1;
                tx.execute(
                    "UPDATE findings SET occurrences = occurrences + 1,
                        first_flow_id = coalesce(min(first_flow_id, ?2), ?2),
                        last_flow_id = coalesce(max(last_flow_id, ?2), ?2),
                        updated_ms = ?3
                     WHERE id = ?1",
                    params![finding_id, flow, now],
                )
                .map_err(db_err)?;
            }
        }
        Ok(added)
    }

    /// Replace a finding's manual reproduction steps (empty clears them).
    pub fn set_finding_steps(&self, finding_id: i64, steps: &[String]) -> Result<(), Error> {
        let json = steps_json(steps)?;
        let n = self
            .conn
            .execute(
                "UPDATE findings SET steps_json = ?2 WHERE id = ?1",
                params![finding_id, json],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(not_found(finding_id));
        }
        Ok(())
    }

    /// A finding's manual reproduction steps.
    pub fn finding_steps(&self, finding_id: i64) -> Result<Vec<String>, Error> {
        let json: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT steps_json FROM findings WHERE id = ?1",
                [finding_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match json {
            None => Err(not_found(finding_id)),
            Some(None) => Ok(Vec::new()),
            Some(Some(j)) => serde_json::from_str(&j).map_err(|e| Error::internal(e.to_string())),
        }
    }
}

/// Reproduction steps as they are stored; `None` when there are none.
pub(crate) fn steps_json(steps: &[String]) -> Result<Option<String>, Error> {
    if steps.len() > MAX_STEPS {
        return Err(Error::invalid(format!("at most {MAX_STEPS} steps")));
    }
    let steps: Vec<String> = steps
        .iter()
        .map(|s| s.trim().chars().take(MAX_STEP_LEN).collect::<String>())
        .filter(|s| !s.is_empty())
        .collect();
    (!steps.is_empty())
        .then(|| serde_json::to_string(&steps))
        .transpose()
        .map_err(|e| Error::internal(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::FindingFlow;
    use oxytalon_model::{Confidence, Dedup, Evidence, Issue, Location, Scheme, Severity};

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        (dir, s)
    }

    fn finding(s: &mut Store) -> i64 {
        let issue = Issue {
            check_id: "workflow/w/x".into(),
            title: "x".into(),
            severity: Severity::Low,
            confidence: Confidence::Medium,
            dedup: Dedup::Path,
            param: None,
            description: String::new(),
            remediation: String::new(),
            evidence: Evidence {
                flow_id: None,
                location: Location::ResponseBody,
                start: None,
                end: None,
                excerpt: String::new(),
            },
            taxonomy: Default::default(),
        };
        let f = FindingFlow {
            id: 0,
            scheme: Scheme::Https,
            host: "app.test",
            port: 443,
            path: "/",
            started_ms: 1,
        };
        s.record_workflow_issues(&f, &[issue], &Origin::System)
            .unwrap()[0]
            .finding_id
    }

    #[test]
    fn attachments_are_kept_once_and_capped() {
        let (_d, mut s) = store();
        let id = finding(&mut s);
        let me = Origin::System;
        let add = |s: &mut Store, b: &[u8], c: &str| {
            s.add_finding_attachment(&NewAttachment {
                finding_id: id,
                kind: "screenshot",
                media_type: "image/png",
                bytes: b,
                caption: c,
                flow_id: Some(7),
                actor: &me,
            })
        };
        let a = add(&mut s, b"png-1", "first").unwrap();
        let again = add(&mut s, b"png-1", "renamed").unwrap();
        assert_eq!(a.id, again.id);
        assert_eq!(again.caption, "renamed");
        let (meta, bytes) = s.finding_attachment(a.id).unwrap();
        assert_eq!(bytes, b"png-1");
        assert_eq!(meta.flow_id, Some(7));
        for i in 0..MAX_ATTACHMENTS + 3 {
            add(&mut s, format!("png-x{i}").as_bytes(), "").unwrap();
        }
        assert_eq!(s.finding_attachments(id).unwrap().len(), MAX_ATTACHMENTS);
        assert!(add(&mut s, b"", "").is_err());
        assert!(
            s.add_finding_attachment(&NewAttachment {
                finding_id: id + 99,
                kind: "screenshot",
                media_type: "image/png",
                bytes: b"x",
                caption: "",
                flow_id: None,
                actor: &me,
            })
            .is_err()
        );
    }

    #[test]
    fn steps_are_replaced_and_cleared() {
        let (_d, mut s) = store();
        let id = finding(&mut s);
        assert!(s.finding_steps(id).unwrap().is_empty());
        s.set_finding_steps(
            id,
            &["Log in as alice".into(), " ".into(), "Open /admin".into()],
        )
        .unwrap();
        assert_eq!(
            s.finding_steps(id).unwrap(),
            ["Log in as alice", "Open /admin"]
        );
        s.set_finding_steps(id, &[]).unwrap();
        assert!(s.finding_steps(id).unwrap().is_empty());
        assert!(s.set_finding_steps(id + 9, &[]).is_err());
    }
}
