//! Jobs (fuzz runs, races) and their results.
//!
//! A job row holds its kind, state, configuration and counters; each sent
//! (or refused) request adds a result row with its metrics. A result links
//! to the flow that recorded the exchange, so results keep metadata only:
//! the bytes live once, in the flow and the blob store.
//!
//! Starting, pausing, resuming, cancelling and finishing a job are audited
//! by the engine; results are records of traffic, like flows, and are not.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::types::Value as SqlValue;
use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use crate::flows::FlowReader;
use crate::query::{self, Query};
use crate::{Store, append_audit_tx, db_err, now_ms};

/// Migration 7, after the findings tables (migration 6).
pub(crate) const MIGRATION: &str = r#"
CREATE TABLE jobs (
    id            INTEGER PRIMARY KEY,
    kind          TEXT NOT NULL,
    actor         TEXT NOT NULL,
    state         TEXT NOT NULL,
    target        TEXT NOT NULL,
    request       BLOB NOT NULL,
    config_json   TEXT NOT NULL,
    total         INTEGER NOT NULL,
    sent          INTEGER NOT NULL DEFAULT 0,
    refused       INTEGER NOT NULL DEFAULT 0,
    errors        INTEGER NOT NULL DEFAULT 0,
    created_ms    INTEGER NOT NULL,
    started_ms    INTEGER,
    finished_ms   INTEGER,
    message       TEXT,
    summary_json  TEXT
);
CREATE TABLE job_results (
    id            INTEGER PRIMARY KEY,
    job_id        INTEGER NOT NULL REFERENCES jobs (id),
    seq           INTEGER NOT NULL,
    flow_id       INTEGER REFERENCES flows (id),
    payloads_json TEXT NOT NULL,
    status        INTEGER,
    length        INTEGER,
    time_ms       INTEGER,
    words         INTEGER,
    lines         INTEGER,
    matched       INTEGER NOT NULL DEFAULT 0,
    matches_json  TEXT,
    anomalies     TEXT,
    error         TEXT,
    refused       INTEGER NOT NULL DEFAULT 0,
    extra_json    TEXT
);
CREATE UNIQUE INDEX job_results_seq ON job_results (job_id, seq);
CREATE INDEX job_results_flow ON job_results (flow_id);
"#;

/// Migration 36: what became of each request (`job_results.outcome`:
/// `tested`, `failed`, `throttled`, `unreachable`, `not_sent`, `refused`;
/// NULL for job kinds that do not say) and what a fuzz job needs to be
/// continued after it ended (`jobs.resume_json`). Results stored before are
/// given an outcome from what they hold; an old 429 was a throttled answer,
/// not a test.
pub(crate) const OUTCOME_MIGRATION: &str = r#"
ALTER TABLE job_results ADD COLUMN outcome TEXT;
UPDATE job_results SET outcome = CASE
    WHEN refused THEN 'refused'
    WHEN status = 429 THEN 'throttled'
    WHEN status IS NOT NULL THEN 'tested'
    WHEN error IS NOT NULL AND flow_id IS NULL THEN 'not_sent'
    WHEN error IS NOT NULL THEN 'failed'
    ELSE 'tested'
END
WHERE job_id IN (SELECT id FROM jobs WHERE kind = 'fuzz');
ALTER TABLE jobs ADD COLUMN resume_json TEXT;
CREATE INDEX job_results_outcome ON job_results (job_id, outcome);
"#;

/// Outcomes that mean "never tested, try again": continuing a job sends
/// these again.
pub const RETRY_OUTCOMES: [&str; 2] = ["throttled", "unreachable"];

/// Job states. `interrupted` is set on jobs that were queued, running or
/// paused when the daemon stopped.
pub const JOB_STATES: [&str; 7] = [
    "queued",
    "running",
    "paused",
    "done",
    "cancelled",
    "failed",
    "interrupted",
];

/// Whether a job in this state can still change.
pub fn job_state_live(state: &str) -> bool {
    matches!(state, "queued" | "running" | "paused")
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobRecord {
    pub id: i64,
    /// `fuzz` or `race`.
    pub kind: String,
    /// Who started it (`user:NAME`, `agent:NAME`); the origin of its flows.
    pub actor: String,
    pub state: String,
    /// `scheme://host:port HTTP/x`.
    pub target: String,
    /// The base request; for a fuzz job with its insertion points marked.
    #[serde(skip)]
    pub request: Vec<u8>,
    pub request_len: u64,
    pub config: serde_json::Value,
    /// Requests the job plans to send (after caps).
    pub total: u64,
    /// Requests sent (refused ones not included).
    pub sent: u64,
    /// Requests refused by scope: never sent.
    pub refused: u64,
    /// Requests that failed on the wire (connection, timeout, bad response).
    pub errors: u64,
    pub created_ms: i64,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    /// Why it stopped (stop condition, cancel, failure).
    pub message: Option<String>,
    /// Kind-specific summary (baseline, race timing).
    pub summary: Option<serde_json::Value>,
}

/// Counters and state written while a job runs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobProgress {
    pub state: String,
    pub sent: u64,
    pub refused: u64,
    pub errors: u64,
    pub total: u64,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    pub message: Option<String>,
    pub summary: Option<serde_json::Value>,
}

/// One request of a job.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobResult {
    pub job_id: i64,
    /// 0-based request index (0 is the baseline when the job sends one).
    pub seq: u64,
    pub flow_id: Option<i64>,
    /// The payload put in each insertion point (`null` for the default), as text.
    pub payloads: Vec<Option<String>>,
    pub status: Option<u16>,
    /// Response body length in bytes, as captured.
    pub length: Option<u64>,
    /// Exchange time in milliseconds.
    pub time_ms: Option<i64>,
    pub words: Option<u64>,
    pub lines: Option<u64>,
    /// Per grep rule, the match (or extract), or `null`.
    pub matches: Vec<Option<String>>,
    /// `status` and/or `length` when they differ from the baseline.
    pub anomalies: Vec<String>,
    pub error: Option<String>,
    pub refused: bool,
    /// Kind-specific data (race timing).
    pub extra: Option<serde_json::Value>,
    /// What became of the request (fuzz jobs): `tested`, `failed` (sent,
    /// no answer), `throttled`, `unreachable`, `not_sent` or `refused`.
    /// `None` for job kinds that do not say.
    pub outcome: Option<String>,
}

/// Columns results can be sorted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultSort {
    #[default]
    Seq,
    Status,
    Length,
    Time,
    Words,
    Lines,
}

impl ResultSort {
    pub fn parse(s: &str) -> Result<Self, Error> {
        Ok(match s {
            "" | "seq" => ResultSort::Seq,
            "status" => ResultSort::Status,
            "length" => ResultSort::Length,
            "time" | "time_ms" => ResultSort::Time,
            "words" => ResultSort::Words,
            "lines" => ResultSort::Lines,
            _ => {
                return Err(Error::invalid(format!(
                    "cannot sort results by {s:?}; use seq, status, length, time, words or lines"
                )));
            }
        })
    }

    fn column(self) -> &'static str {
        match self {
            ResultSort::Seq => "r.seq",
            ResultSort::Status => "r.status",
            ResultSort::Length => "r.length",
            ResultSort::Time => "r.time_ms",
            ResultSort::Words => "r.words",
            ResultSort::Lines => "r.lines",
        }
    }
}

/// Which results to list.
#[derive(Debug, Clone, Default)]
pub struct ResultQuery {
    /// A flow query evaluated on each result's flow (results without a flow,
    /// refused ones, never match a non-empty query).
    pub filter: Option<Query>,
    pub sort: ResultSort,
    pub descending: bool,
    pub offset: u64,
    pub limit: usize,
    /// Only results with an anomaly hint.
    pub anomalies_only: bool,
    /// Only results where a grep rule matched.
    pub matched_only: bool,
    /// Only results with one of these outcomes (empty: any).
    pub outcomes: Vec<String>,
}

/// A page of results.
#[derive(Debug, Clone, Serialize)]
pub struct ResultPage {
    pub results: Vec<JobResult>,
    /// Results matching the query, when it could be counted without
    /// reading bodies.
    pub total_matching: Option<u64>,
}

/// Most result rows read to confirm a body query.
pub const MAX_RESULT_SCAN: usize = 200_000;

const JOB_COLS: &str = "id, kind, actor, state, target, length(request), config_json, total, sent, \
    refused, errors, created_ms, started_ms, finished_ms, message, summary_json";

fn json_col(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<serde_json::Value>> {
    Ok(r.get::<_, Option<String>>(i)?
        .and_then(|s| serde_json::from_str(&s).ok()))
}

fn job(r: &Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: r.get(0)?,
        kind: r.get(1)?,
        actor: r.get(2)?,
        state: r.get(3)?,
        target: r.get(4)?,
        request: Vec::new(),
        request_len: r.get::<_, i64>(5)?.max(0) as u64,
        config: json_col(r, 6)?.unwrap_or_default(),
        total: r.get::<_, i64>(7)?.max(0) as u64,
        sent: r.get::<_, i64>(8)?.max(0) as u64,
        refused: r.get::<_, i64>(9)?.max(0) as u64,
        errors: r.get::<_, i64>(10)?.max(0) as u64,
        created_ms: r.get(11)?,
        started_ms: r.get(12)?,
        finished_ms: r.get(13)?,
        message: r.get(14)?,
        summary: json_col(r, 15)?,
    })
}

const RESULT_COLS: &str = "r.job_id, r.seq, r.flow_id, r.payloads_json, r.status, r.length, \
    r.time_ms, r.words, r.lines, r.matches_json, r.anomalies, r.error, r.refused, r.extra_json, r.outcome";

fn result(r: &Row<'_>) -> rusqlite::Result<JobResult> {
    let list = |i: usize| -> rusqlite::Result<Vec<Option<String>>> {
        Ok(r.get::<_, Option<String>>(i)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default())
    };
    let opt_u64 = |i: usize| -> rusqlite::Result<Option<u64>> {
        Ok(r.get::<_, Option<i64>>(i)?.map(|v| v.max(0) as u64))
    };
    Ok(JobResult {
        job_id: r.get(0)?,
        seq: r.get::<_, i64>(1)?.max(0) as u64,
        flow_id: r.get(2)?,
        payloads: list(3)?,
        status: r.get(4)?,
        length: opt_u64(5)?,
        time_ms: r.get(6)?,
        words: opt_u64(7)?,
        lines: opt_u64(8)?,
        matches: list(9)?,
        anomalies: r
            .get::<_, Option<String>>(10)?
            .map(|s| s.split(',').map(str::to_string).collect())
            .unwrap_or_default(),
        error: r.get(11)?,
        refused: r.get(12)?,
        extra: json_col(r, 13)?,
        outcome: r.get(14)?,
    })
}

fn not_found(id: i64) -> Error {
    Error::new(ErrorCode::NotFound, format!("no job {id}"))
}

impl Store {
    /// Create a job (state `queued`) and audit its start in one transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_job(
        &mut self,
        actor: &Origin,
        kind: &str,
        target: &str,
        request: &[u8],
        config: &serde_json::Value,
        total: u64,
        audit_action: &str,
        audit_args: &serde_json::Value,
    ) -> Result<JobRecord, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO jobs (kind, actor, state, target, request, config_json, total, created_ms)
             VALUES (?1, ?2, 'queued', ?3, ?4, ?5, ?6, ?7)",
            params![
                kind,
                actor.to_string(),
                target,
                request,
                config.to_string(),
                total as i64,
                now_ms()
            ],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        let mut args = audit_args.clone();
        if let Some(m) = args.as_object_mut() {
            m.insert("job_id".into(), id.into());
        }
        append_audit_tx(&tx, actor, audit_action, &args, "ok")?;
        tx.commit().map_err(db_err)?;
        self.job(id)
    }

    /// One job with its request bytes.
    pub fn job(&self, id: i64) -> Result<JobRecord, Error> {
        self.conn
            .query_row(
                &format!("SELECT {JOB_COLS}, request FROM jobs WHERE id = ?1"),
                [id],
                |r| {
                    let mut j = job(r)?;
                    j.request = r.get(16)?;
                    Ok(j)
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// Jobs, newest first, without request bytes.
    pub fn jobs(&self, limit: usize) -> Result<Vec<JobRecord>, Error> {
        self.jobs_before(limit, None)
    }

    /// Jobs with an id below `before` (all when `None`), newest first.
    pub fn jobs_before(&self, limit: usize, before: Option<i64>) -> Result<Vec<JobRecord>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {JOB_COLS} FROM jobs WHERE id < ?2 ORDER BY id DESC LIMIT ?1"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit as i64, before.unwrap_or(i64::MAX)], job)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn update_job(&self, id: i64, p: &JobProgress) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE jobs SET state = ?1, sent = ?2, refused = ?3, errors = ?4, total = ?5,
                    started_ms = ?6, finished_ms = ?7, message = ?8, summary_json = ?9
                 WHERE id = ?10",
                params![
                    p.state,
                    p.sent as i64,
                    p.refused as i64,
                    p.errors as i64,
                    p.total as i64,
                    p.started_ms,
                    p.finished_ms,
                    p.message,
                    p.summary.as_ref().map(|s| s.to_string()),
                    id
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn insert_job_result(&self, r: &JobResult) -> Result<(), Error> {
        let json = |v: &Vec<Option<String>>| serde_json::to_string(v).unwrap_or_default();
        self.conn
            .execute(
                "INSERT INTO job_results (job_id, seq, flow_id, payloads_json, status, length,
                    time_ms, words, lines, matched, matches_json, anomalies, error, refused,
                    extra_json, outcome)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16)",
                params![
                    r.job_id,
                    r.seq as i64,
                    r.flow_id,
                    json(&r.payloads),
                    r.status,
                    r.length.map(|v| v as i64),
                    r.time_ms,
                    r.words.map(|v| v as i64),
                    r.lines.map(|v| v as i64),
                    r.matches.iter().any(Option::is_some),
                    (!r.matches.is_empty()).then(|| json(&r.matches)),
                    (!r.anomalies.is_empty()).then(|| r.anomalies.join(",")),
                    r.error,
                    r.refused,
                    r.extra.as_ref().map(|e| e.to_string()),
                    r.outcome,
                ],
            )
            .map_err(db_err)?;
        if let Some(flow) = r.flow_id {
            crate::logger::tag_job_flow(&self.conn, flow, r.job_id, r.seq, &r.payloads)?;
        }
        Ok(())
    }

    /// Keep what continuing this job needs (written once, at start).
    pub fn set_job_resume(&self, id: i64, resume: &str) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE jobs SET resume_json = ?1 WHERE id = ?2",
                params![resume, id],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// What continuing this job needs, if it was kept.
    pub fn job_resume(&self, id: i64) -> Result<Option<String>, Error> {
        self.conn
            .query_row("SELECT resume_json FROM jobs WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// How many of a job's results have each outcome (NULL as `""`).
    pub fn job_outcome_counts(&self, id: i64) -> Result<Vec<(String, u64)>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT coalesce(outcome, ''), count(*) FROM job_results WHERE job_id = ?1
                 GROUP BY 1 ORDER BY 1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The request indexes of a job that are done: every result but the
    /// [`RETRY_OUTCOMES`].
    pub fn job_seqs_done(&self, id: i64) -> Result<Vec<u64>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq FROM job_results WHERE job_id = ?1
                 AND coalesce(outcome, '') NOT IN ('throttled', 'unreachable') ORDER BY seq",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([id], |r| Ok(r.get::<_, i64>(0)?.max(0) as u64))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Reopen a finished job to send what it has not tested yet: drop its
    /// [`RETRY_OUTCOMES`] results, count the rest again, set it `queued`,
    /// and audit `audit_action` with `audit_args` (plus `job_id` and
    /// `dropped`), in one transaction. Returns the job and the results
    /// dropped.
    pub fn continue_job(
        &mut self,
        actor: &Origin,
        id: i64,
        audit_action: &str,
        audit_args: &serde_json::Value,
    ) -> Result<(JobRecord, u64), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let state: String = tx
            .query_row("SELECT state FROM jobs WHERE id = ?1", [id], |r| r.get(0))
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))?;
        if job_state_live(&state) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("job {id} is {state}; it can be continued once it has ended"),
            ));
        }
        let dropped = tx
            .execute(
                "DELETE FROM job_results WHERE job_id = ?1
                 AND outcome IN ('throttled', 'unreachable')",
                [id],
            )
            .map_err(db_err)? as u64;
        tx.execute(
            "UPDATE jobs SET state = 'queued', finished_ms = NULL, message = NULL,
                sent = (SELECT count(*) FROM job_results WHERE job_id = ?1 AND NOT refused),
                refused = (SELECT count(*) FROM job_results WHERE job_id = ?1 AND refused),
                errors = (SELECT count(*) FROM job_results WHERE job_id = ?1 AND NOT refused
                    AND outcome IN ('failed', 'unreachable'))
             WHERE id = ?1",
            [id],
        )
        .map_err(db_err)?;
        let mut args = audit_args.clone();
        if let Some(m) = args.as_object_mut() {
            m.insert("job_id".into(), id.into());
            m.insert("dropped".into(), dropped.into());
        }
        append_audit_tx(&tx, actor, audit_action, &args, "ok")?;
        tx.commit().map_err(db_err)?;
        Ok((self.job(id)?, dropped))
    }

    /// Mark jobs left live by a previous daemon as `interrupted`, audited.
    /// Returns their ids.
    pub fn interrupt_jobs(&mut self) -> Result<Vec<i64>, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let ids: Vec<i64> = {
            let mut stmt = tx
                .prepare("SELECT id FROM jobs WHERE state IN ('queued', 'running', 'paused')")
                .map_err(db_err)?;
            let rows = stmt.query_map([], |r| r.get(0)).map_err(db_err)?;
            rows.collect::<Result<_, _>>().map_err(db_err)?
        };
        if !ids.is_empty() {
            tx.execute(
                "UPDATE jobs SET state = 'interrupted', finished_ms = ?1,
                    message = 'the daemon stopped while the job was live'
                 WHERE state IN ('queued', 'running', 'paused')",
                [now_ms()],
            )
            .map_err(db_err)?;
            append_audit_tx(
                &tx,
                &Origin::System,
                "job.interrupted",
                &serde_json::json!({ "job_ids": ids }),
                "ok",
            )?;
        }
        tx.commit().map_err(db_err)?;
        Ok(ids)
    }
}

/// What [`Store::delete_jobs`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JobsDeleted {
    /// The jobs removed, with their results.
    pub deleted: Vec<i64>,
    /// Live jobs a "remove all" left alone (cancel them first).
    pub skipped_live: Vec<i64>,
}

impl Store {
    /// Remove jobs and their results, audited `job.delete` in the same
    /// transaction. `ids` names the jobs (each must exist and be finished);
    /// `None` removes every finished job and reports the live ones it left.
    /// With `owner`, only jobs that actor started are touched (an agent's
    /// own). The flows the jobs recorded stay: they are traffic records.
    /// Organizer items filed from a result keep their flow and lose the
    /// link to the job.
    pub fn delete_jobs(
        &mut self,
        actor: &Origin,
        ids: Option<&[i64]>,
        owner: Option<&str>,
    ) -> Result<JobsDeleted, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut out = JobsDeleted::default();
        {
            let mut row = tx
                .prepare("SELECT state, actor FROM jobs WHERE id = ?1")
                .map_err(db_err)?;
            match ids {
                Some(ids) => {
                    for &id in ids {
                        let (state, by): (String, String) = row
                            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
                            .optional()
                            .map_err(db_err)?
                            .ok_or_else(|| not_found(id))?;
                        if owner.is_some_and(|o| o != by) {
                            return Err(Error::permission_denied(format!(
                                "job {id} was started by {by}; an agent can only remove its own jobs"
                            )));
                        }
                        if job_state_live(&state) {
                            return Err(Error::new(
                                ErrorCode::Conflict,
                                format!("job {id} is {state}; cancel it before removing it"),
                            ));
                        }
                        if !out.deleted.contains(&id) {
                            out.deleted.push(id);
                        }
                    }
                }
                None => {
                    let mut all = tx
                        .prepare("SELECT id, state, actor FROM jobs ORDER BY id")
                        .map_err(db_err)?;
                    let rows = all
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        })
                        .map_err(db_err)?;
                    for r in rows {
                        let (id, state, by) = r.map_err(db_err)?;
                        if owner.is_some_and(|o| o != by) {
                            continue;
                        }
                        if job_state_live(&state) {
                            out.skipped_live.push(id);
                        } else {
                            out.deleted.push(id);
                        }
                    }
                }
            }
            let mut unlink = tx
                .prepare(
                    "UPDATE organizer_items SET job_id = NULL, job_seq = NULL WHERE job_id = ?1",
                )
                .map_err(db_err)?;
            let mut results = tx
                .prepare("DELETE FROM job_results WHERE job_id = ?1")
                .map_err(db_err)?;
            let mut job = tx
                .prepare("DELETE FROM jobs WHERE id = ?1")
                .map_err(db_err)?;
            for &id in &out.deleted {
                unlink.execute([id]).map_err(db_err)?;
                results.execute([id]).map_err(db_err)?;
                job.execute([id]).map_err(db_err)?;
            }
        }
        append_audit_tx(
            &tx,
            actor,
            "job.delete",
            &serde_json::json!({
                "all": ids.is_none(),
                "job_ids": out.deleted,
                "skipped_live": out.skipped_live,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(out)
    }
}

impl FlowReader {
    /// One job result by its seq, if any.
    pub fn job_result(&self, job_id: i64, seq: u64) -> Result<Option<JobResult>, Error> {
        self.conn
            .prepare(&format!(
                "SELECT {RESULT_COLS} FROM job_results r WHERE r.job_id = ?1 AND r.seq = ?2"
            ))
            .and_then(|mut st| st.query_row(params![job_id, seq as i64], result).optional())
            .map_err(db_err)
    }

    /// A page of a job's results.
    pub fn job_results(&self, job_id: i64, q: &ResultQuery) -> Result<ResultPage, Error> {
        let compiled = q
            .filter
            .as_ref()
            .filter(|f| f.expr.is_some())
            .map(query::compile)
            .transpose()?;
        let mut params: Vec<SqlValue> = compiled
            .as_ref()
            .map(|c| c.params.clone())
            .unwrap_or_default();
        let mut param = |v: SqlValue| {
            params.push(v);
            format!("?{}", params.len())
        };
        let mut cond = format!("r.job_id = {}", param(SqlValue::Integer(job_id)));
        if q.anomalies_only {
            cond.push_str(" AND r.anomalies IS NOT NULL");
        }
        if q.matched_only {
            cond.push_str(" AND r.matched = 1");
        }
        if !q.outcomes.is_empty() {
            let list: Vec<String> = q
                .outcomes
                .iter()
                .map(|o| param(SqlValue::Text(o.clone())))
                .collect();
            cond.push_str(&format!(" AND r.outcome IN ({})", list.join(", ")));
        }
        if let Some(c) = &compiled {
            cond.push_str(&format!(
                " AND r.flow_id IN (SELECT id FROM flows WHERE {})",
                c.candidates()
            ));
        }
        let exact = compiled.as_ref().is_none_or(|c| c.exact());
        let dir = if q.descending { "DESC" } else { "ASC" };
        // Missing values sort last either way; ties in request order.
        let col = q.sort.column();
        let order = format!("{col} IS NULL, {col} {dir}, r.seq ASC");
        let limit = q.limit.max(1);
        let sql_limit = if exact {
            format!(
                " LIMIT {} OFFSET {}",
                param(SqlValue::Integer(limit as i64)),
                param(SqlValue::Integer(q.offset as i64))
            )
        } else {
            String::new()
        };
        let sql = format!(
            "SELECT {RESULT_COLS} FROM job_results r WHERE {cond} ORDER BY {order}{sql_limit}"
        );
        let bind = |stmt: &mut rusqlite::Statement<'_>, params: &[SqlValue]| -> Result<(), Error> {
            for (i, v) in params.iter().enumerate() {
                if let Some(idx) = stmt
                    .parameter_index(&format!("?{}", i + 1))
                    .map_err(db_err)?
                {
                    stmt.raw_bind_parameter(idx, v).map_err(db_err)?;
                }
            }
            Ok(())
        };
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        bind(&mut stmt, &params)?;
        let mut rows = stmt.raw_query();
        let mut out = Vec::new();
        let mut skipped = 0u64;
        let mut scanned = 0usize;
        while let Some(row) = rows.next().map_err(db_err)? {
            let r = result(row).map_err(db_err)?;
            if !exact {
                scanned += 1;
                if scanned > MAX_RESULT_SCAN {
                    return Err(Error::invalid(format!(
                        "the filter reads bodies and matched too few of the first {MAX_RESULT_SCAN} results; narrow it with fields that need no body (status, path...)"
                    )));
                }
                let c = compiled.as_ref().expect("a body filter");
                let Some(flow) = r.flow_id else { continue };
                if !self.matches_compiled(c, flow)? {
                    continue;
                }
                if skipped < q.offset {
                    skipped += 1;
                    continue;
                }
            }
            out.push(r);
            if out.len() >= limit {
                break;
            }
        }
        drop(rows);
        let total_matching = if exact {
            let count_sql = format!("SELECT count(*) FROM job_results r WHERE {cond}");
            let mut stmt = self.conn.prepare(&count_sql).map_err(db_err)?;
            bind(&mut stmt, &params)?;
            let mut rows = stmt.raw_query();
            let n: i64 = match rows.next().map_err(db_err)? {
                Some(r) => r.get(0).map_err(db_err)?,
                None => 0,
            };
            Some(n.max(0) as u64)
        } else {
            None
        };
        Ok(ResultPage {
            results: out,
            total_matching,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};

    fn flow(status: u16, body: &[u8]) -> NewFlow {
        NewFlow {
            origin: Origin::User("t".into()),
            scheme: Scheme::Http,
            host: "h.test".into(),
            port: 80,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                body: vec![],
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: format!("HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\n\r\n")
                    .into_bytes(),
                body: body.to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(status),
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: Some(1),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: vec![],
        }
    }

    fn res(
        job_id: i64,
        seq: u64,
        flow_id: Option<i64>,
        status: Option<u16>,
        length: u64,
    ) -> JobResult {
        JobResult {
            job_id,
            seq,
            flow_id,
            payloads: vec![Some(format!("p{seq}")), None],
            status,
            length: Some(length),
            time_ms: Some(seq as i64),
            words: Some(1),
            lines: Some(1),
            matches: vec![(seq == 2).then(|| "hit".to_string())],
            anomalies: if seq == 1 {
                vec!["status".into()]
            } else {
                vec![]
            },
            error: None,
            refused: flow_id.is_none(),
            extra: None,
            outcome: None,
        }
    }

    #[test]
    fn jobs_results_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let job = store
            .create_job(
                &me,
                "fuzz",
                "http://h.test:80 HTTP/1.1",
                b"GET /\xc2\xa71\xc2\xa7 HTTP/1.1\r\n\r\n",
                &serde_json::json!({ "attack": "sniper" }),
                4,
                "fuzz.start",
                &serde_json::json!({ "total": 4 }),
            )
            .unwrap();
        assert_eq!(
            (job.state.as_str(), job.total, job.request_len),
            ("queued", 4, 23)
        );
        let audit = store.audit_entries(10).unwrap();
        let last = audit.last().unwrap();
        assert_eq!(
            (last.action.as_str(), &last.args["job_id"]),
            ("fuzz.start", &job.id.into())
        );

        let f1 = store.insert_flow(&flow(200, b"aaaa")).unwrap().0;
        let f2 = store.insert_flow(&flow(500, b"stack trace")).unwrap().0;
        let f3 = store.insert_flow(&flow(200, b"ok")).unwrap().0;
        for r in [
            res(job.id, 0, Some(f1), Some(200), 4),
            res(job.id, 1, Some(f2), Some(500), 11),
            res(job.id, 2, Some(f3), Some(200), 2),
            res(job.id, 3, None, None, 0),
        ] {
            store.insert_job_result(&r).unwrap();
        }
        // Duplicate sequence numbers are refused.
        assert!(
            store
                .insert_job_result(&res(job.id, 3, None, None, 0))
                .is_err()
        );
        store
            .update_job(
                job.id,
                &JobProgress {
                    state: "running".into(),
                    sent: 3,
                    refused: 1,
                    total: 4,
                    started_ms: Some(5),
                    ..Default::default()
                },
            )
            .unwrap();

        let reader = store.flow_reader().unwrap();
        let page = |q: ResultQuery| {
            let p = reader.job_results(job.id, &q).unwrap();
            (
                p.results.iter().map(|r| r.seq).collect::<Vec<_>>(),
                p.total_matching,
            )
        };
        let q = |f: &str| ResultQuery {
            filter: Some(Query::parse(f).unwrap()),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(
            page(ResultQuery {
                limit: 10,
                ..Default::default()
            }),
            (vec![0, 1, 2, 3], Some(4))
        );
        assert_eq!(
            page(ResultQuery {
                sort: ResultSort::Length,
                descending: true,
                limit: 2,
                offset: 1,
                ..Default::default()
            }),
            (vec![0, 2], Some(4))
        );
        // Missing values sort last in both directions.
        assert_eq!(
            page(ResultQuery {
                sort: ResultSort::Status,
                limit: 10,
                ..Default::default()
            })
            .0,
            [0, 2, 1, 3]
        );
        assert_eq!(page(q("status>=500")), (vec![1], Some(1)));
        // A body query is confirmed against the stored bytes; no count.
        assert_eq!(page(q("resp.body~trace")), (vec![1], None));
        assert_eq!(
            page(ResultQuery {
                offset: 1,
                ..q("resp.body!~trace")
            }),
            (vec![2], None)
        );
        assert_eq!(
            page(ResultQuery {
                anomalies_only: true,
                limit: 10,
                ..Default::default()
            })
            .0,
            [1]
        );
        assert_eq!(
            page(ResultQuery {
                matched_only: true,
                limit: 10,
                ..Default::default()
            })
            .0,
            [2]
        );
        let one = reader
            .job_results(
                job.id,
                &ResultQuery {
                    limit: 1,
                    offset: 2,
                    ..Default::default()
                },
            )
            .unwrap()
            .results
            .remove(0);
        assert_eq!(one.matches, [Some("hit".to_string())]);
        assert_eq!(one.payloads, [Some("p2".to_string()), None]);

        // A restart marks live jobs interrupted, audited.
        assert_eq!(store.interrupt_jobs().unwrap(), [job.id]);
        assert_eq!(store.job(job.id).unwrap().state, "interrupted");
        assert!(store.interrupt_jobs().unwrap().is_empty());
        assert_eq!(store.jobs(10).unwrap().len(), 1);
        assert_eq!(store.job(99).unwrap_err().code, ErrorCode::NotFound);
        store.verify_audit().unwrap();
    }

    #[test]
    fn jobs_are_removed_with_their_results_but_not_their_flows() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let agent = Origin::Agent("a".into());
        let mk = |store: &mut Store, by: &Origin, state: &str| {
            let j = store
                .create_job(
                    by,
                    "fuzz",
                    "http://h.test:80 HTTP/1.1",
                    b"GET / HTTP/1.1\r\n\r\n",
                    &serde_json::json!({}),
                    1,
                    "fuzz.start",
                    &serde_json::json!({}),
                )
                .unwrap();
            store
                .update_job(
                    j.id,
                    &JobProgress {
                        state: state.into(),
                        ..Default::default()
                    },
                )
                .unwrap();
            j.id
        };
        let done = mk(&mut store, &me, "done");
        let live = mk(&mut store, &me, "running");
        let agents = mk(&mut store, &agent, "cancelled");
        let other = mk(&mut store, &me, "failed");
        let f = store.insert_flow(&flow(200, b"x")).unwrap().0;
        store
            .insert_job_result(&res(done, 0, Some(f), Some(200), 1))
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO organizer_items (created_ms, created_by, updated_ms, kind, flow_id,
                    job_id, job_seq, title) VALUES (1, 'user:t', 1, 'result', ?1, ?2, 0, 'r')",
                params![f, done],
            )
            .unwrap();

        // Named jobs: a live one, an unknown one and someone else's are refused.
        let code = |r: Result<JobsDeleted, Error>| r.unwrap_err().code;
        assert_eq!(
            code(store.delete_jobs(&me, Some(&[live]), None)),
            ErrorCode::Conflict
        );
        assert_eq!(
            code(store.delete_jobs(&me, Some(&[999]), None)),
            ErrorCode::NotFound
        );
        assert_eq!(
            code(store.delete_jobs(&agent, Some(&[done]), Some("agent:a"))),
            ErrorCode::PermissionDenied
        );
        let r = store.delete_jobs(&me, Some(&[done]), None).unwrap();
        assert_eq!(r.deleted, vec![done]);
        assert_eq!(
            code(store.job(done).map(|_| JobsDeleted::default())),
            ErrorCode::NotFound
        );
        let reader = store.flow_reader().unwrap();
        assert!(
            reader
                .job_results(
                    done,
                    &ResultQuery {
                        limit: 10,
                        ..Default::default()
                    }
                )
                .unwrap()
                .results
                .is_empty()
        );
        // The flow and the organizer item stay; the item lost its job.
        assert!(store.flow_reader().unwrap().flow(f).is_ok());
        let linked: Option<i64> = store
            .conn
            .query_row("SELECT job_id FROM organizer_items", [], |r| r.get(0))
            .unwrap();
        assert_eq!(linked, None);

        // An agent's "all" touches only its own jobs.
        let r = store.delete_jobs(&agent, None, Some("agent:a")).unwrap();
        assert_eq!(r.deleted, vec![agents]);
        // "All" leaves live jobs and says so.
        let r = store.delete_jobs(&me, None, None).unwrap();
        assert_eq!((r.deleted, r.skipped_live), (vec![other], vec![live]));
        assert_eq!(store.jobs(10).unwrap().len(), 1);
        let last = store.audit_entries(100).unwrap().pop().unwrap();
        assert_eq!(last.action, "job.delete");
        assert_eq!(last.args["skipped_live"], serde_json::json!([live]));
    }
}
