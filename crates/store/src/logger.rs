//! The Logger's store side: which component sent each flow (with its job,
//! identity and test), and one timeline over everything the daemon keeps
//! (flows, audited actions, findings, jobs, OAST callbacks, calls by agents
//! and the daemon's own log), with a trace of one flow from request to finding.
//!
//! Nothing here is a second copy of an event: the timeline is read from
//! the tables that already hold each kind, so it survives restarts and
//! costs nothing while nobody looks.

use oxytalon_model::{Error, ErrorCode};
use rusqlite::{Connection, OptionalExtension, params_from_iter, types::Value as SqlValue};
use serde::{Deserialize, Serialize};

use crate::{Store, db_err};

/// Migration 19: who sent each flow, filled for flows already stored from
/// the tables that link them (job results, replay sends, session macros,
/// imports) and from the origin (the proxy).
pub(crate) const MIGRATION: &str = r#"
ALTER TABLE flows ADD COLUMN component TEXT;
ALTER TABLE flows ADD COLUMN job_id INTEGER;
ALTER TABLE flows ADD COLUMN identity TEXT;
ALTER TABLE flows ADD COLUMN test TEXT;
CREATE INDEX flows_component ON flows (component, id);
CREATE INDEX flows_job ON flows (job_id);
CREATE INDEX flows_identity ON flows (identity);
CREATE INDEX audit_log_ts ON audit_log (ts_ms);
CREATE INDEX findings_created ON findings (created_ms);
UPDATE flows SET
    component = (SELECT CASE j.kind WHEN 'active_scan' THEN 'active'
                     WHEN 'template_scan' THEN 'template' ELSE j.kind END
                 FROM job_results r JOIN jobs j ON j.id = r.job_id WHERE r.flow_id = flows.id),
    job_id = (SELECT r.job_id FROM job_results r WHERE r.flow_id = flows.id),
    identity = (SELECT CASE WHEN json_valid(j.config_json)
                    THEN json_extract(j.config_json, '$.session') END
                FROM job_results r JOIN jobs j ON j.id = r.job_id WHERE r.flow_id = flows.id),
    test = (SELECT '#' || r.seq || COALESCE(' ' || (SELECT group_concat(value, ' | ')
                FROM json_each(CASE WHEN json_valid(r.payloads_json) THEN r.payloads_json ELSE '[]' END)
                WHERE value IS NOT NULL), '')
            FROM job_results r WHERE r.flow_id = flows.id)
WHERE id IN (SELECT flow_id FROM job_results WHERE flow_id IS NOT NULL);
UPDATE flows SET component = 'replay',
    test = (SELECT s.name FROM replay_sends r JOIN replay_sessions s ON s.id = r.session_id
            WHERE r.flow_id = flows.id)
WHERE component IS NULL AND id IN (SELECT flow_id FROM replay_sends);
UPDATE flows SET component = 'macro',
    identity = (SELECT profile FROM session_flows WHERE flow_id = flows.id),
    test = (SELECT macro || COALESCE(' step ' || step, '') FROM session_flows WHERE flow_id = flows.id)
WHERE component IS NULL AND id IN (SELECT flow_id FROM session_flows WHERE role = 'macro');
UPDATE flows SET identity = (SELECT profile FROM session_flows WHERE main_flow_id = flows.id LIMIT 1)
WHERE identity IS NULL AND id IN (SELECT main_flow_id FROM session_flows WHERE main_flow_id IS NOT NULL);
UPDATE flows SET component = 'import',
    test = (SELECT operation FROM import_flows WHERE flow_id = flows.id)
WHERE component IS NULL AND id IN (SELECT flow_id FROM import_flows);
UPDATE flows SET component = 'proxy' WHERE component IS NULL AND origin = 'proxy';
"#;

/// Components that send or record flows.
pub const FLOW_COMPONENTS: [&str; 17] = [
    "proxy",
    "replay",
    "fuzz",
    "race",
    "active",
    "template",
    "crawl",
    "discover",
    "sequencer",
    "access",
    "compare",
    "websocket",
    "macro",
    "import",
    "workflow",
    "miner",
    "verify",
];

/// What the timeline holds, in the order entries with the same time sort.
pub const LOG_KINDS: [&str; 7] = [
    "request", "finding", "callback", "job", "action", "call", "server",
];

/// Most entries per page.
pub const MAX_LOG_PAGE: usize = 1000;
/// Longest `test` label kept on a flow.
pub const MAX_TEST_LABEL: usize = 200;

/// Who sent a flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSource {
    pub component: String,
    pub job_id: Option<i64>,
    /// The session profile or identity it was sent as.
    pub identity: Option<String>,
    /// The test case: a payload, a rule, a replay session, a macro step.
    pub test: Option<String>,
    /// Whose proxy listener it came through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
}

impl FlowSource {
    pub fn new(component: &str) -> Self {
        Self {
            component: component.into(),
            ..Default::default()
        }
    }
    pub fn identity(mut self, i: Option<&str>) -> Self {
        self.identity = i.map(str::to_string);
        self
    }
    pub fn test(mut self, t: Option<&str>) -> Self {
        self.test = t.map(str::to_string);
        self
    }
    pub fn person(mut self, p: Option<&str>) -> Self {
        self.person = p.map(str::to_string);
        self
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max - 1).collect();
    t.push('…');
    t
}

/// The component of a job kind.
pub fn job_component(kind: &str) -> &str {
    match kind {
        "active_scan" => "active",
        "template_scan" => "template",
        "param_mine" => "miner",
        k => k,
    }
}

/// Tag a flow with who sent it; values already set are kept, and an empty
/// component leaves it for a later tag. A main request's retried first attempt gets the same source.
pub(crate) fn tag_flow(conn: &Connection, flow_id: i64, s: &FlowSource) -> Result<(), Error> {
    let test = s.test.as_deref().map(|t| clip(t, MAX_TEST_LABEL));
    conn.execute(
        "UPDATE flows SET component = COALESCE(component, NULLIF(?2, '')), job_id = COALESCE(job_id, ?3),
            identity = COALESCE(identity, ?4), test = COALESCE(test, ?5),
            person = COALESCE(person, ?6)
         WHERE id = ?1 OR id IN (SELECT flow_id FROM session_flows
                                 WHERE main_flow_id = ?1 AND role = 'attempt')",
        rusqlite::params![flow_id, s.component, s.job_id, s.identity, test, s.person],
    )
    .map_err(db_err)?;
    Ok(())
}

/// A job result's flow: the job's component and identity, the test case.
pub(crate) fn tag_job_flow(
    conn: &Connection,
    flow_id: i64,
    job_id: i64,
    seq: u64,
    payloads: &[Option<String>],
) -> Result<(), Error> {
    let (kind, session): (String, Option<String>) = conn
        .query_row(
            "SELECT kind, CASE WHEN json_valid(config_json)
                 THEN json_extract(config_json, '$.session') END FROM jobs WHERE id = ?1",
            [job_id],
            |r| Ok((r.get(0)?, r.get::<_, Option<SqlValue>>(1)?.and_then(text))),
        )
        .optional()
        .map_err(db_err)?
        .unwrap_or_default();
    let shown: Vec<&str> = payloads.iter().flatten().map(String::as_str).collect();
    let mut test = format!("#{seq}");
    if !shown.is_empty() {
        test.push(' ');
        test.push_str(&shown.join(" | "));
    }
    tag_flow(
        conn,
        flow_id,
        &FlowSource {
            component: job_component(&kind).to_string(),
            job_id: Some(job_id),
            identity: session,
            test: Some(test),
            person: None,
        },
    )
}

fn text(v: SqlValue) -> Option<String> {
    match v {
        SqlValue::Text(t) => Some(t),
        _ => None,
    }
}

/// One timeline entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    pub ts_ms: i64,
    /// `request`, `finding`, `callback`, `job` or `action`.
    pub kind: String,
    /// The row's id in its kind: a flow, finding, interaction, job or audit
    /// entry id.
    pub id: i64,
    /// Who: `proxy`, `user:NAME`, `agent:NAME`, `system`.
    pub actor: Option<String>,
    /// What produced it: a flow's component, a finding's source, a job's
    /// kind, an action's area (`replay`, `organizer`, `approval`, ...).
    pub component: Option<String>,
    pub identity: Option<String>,
    pub test: Option<String>,
    pub job_id: Option<i64>,
    pub flow_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub endpoint: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub duration_ms: Option<i64>,
    /// A request's status class (`2xx`...), `error` or `refused`; an
    /// action's result; a finding's severity; a job's state; `late` or
    /// `on time` for a callback.
    pub result: String,
    pub summary: String,
    /// The paging cursor of this entry.
    pub cursor: String,
}

/// Which entries. Every filter given must match; a filter a kind does not
/// have leaves that kind out (an identity filter shows requests and jobs).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineFilter {
    /// Only these kinds (default all).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// `proxy`, `system`, `user`, `agent` (any of them), or `user:NAME`,
    /// `agent:NAME`.
    pub origin: Option<String>,
    pub component: Option<String>,
    pub identity: Option<String>,
    /// Text in a request's test label or a finding's check id.
    pub test: Option<String>,
    pub job_id: Option<i64>,
    /// Text in the endpoint (host, path or URL).
    pub endpoint: Option<String>,
    /// `2xx`..`5xx`, a status code, `ok`, `error`, `refused`, `failed`, a
    /// severity, a job state or `late`.
    pub result: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    /// Entries older than this cursor (the next page); with `newer`,
    /// entries newer than it (oldest first, for following).
    pub cursor: Option<String>,
    #[serde(default)]
    pub newer: bool,
    /// 0 means 100.
    #[serde(default)]
    pub limit: usize,
}

/// A page of the timeline, newest first (oldest first when following).
#[derive(Debug, Clone, Serialize)]
pub struct TimelinePage {
    pub entries: Vec<LogEntry>,
    /// The cursor for the next page (older), when there may be more.
    pub next: Option<String>,
    /// The cursor to follow from: the newest entry seen.
    pub latest: Option<String>,
}

fn rank(kind: &str) -> usize {
    LOG_KINDS.iter().position(|k| *k == kind).unwrap_or(0)
}

fn cursor_of(ts: i64, kind: &str, id: i64) -> String {
    format!("{ts}:{kind}:{id}")
}

fn parse_cursor(c: &str) -> Result<(i64, usize, i64), Error> {
    let bad = || Error::invalid(format!("invalid cursor {c:?} (TS:KIND:ID)"));
    let mut it = c.splitn(3, ':');
    let ts = it.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let kind = it.next().ok_or_else(bad)?;
    if !LOG_KINDS.contains(&kind) {
        return Err(bad());
    }
    let id = it.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    Ok((ts, rank(kind), id))
}

/// A request's result from its status and error.
pub fn request_result(status: Option<u16>, error: Option<&str>) -> String {
    match (status, error) {
        (Some(s), _) => format!("{}xx", s / 100),
        (None, Some(e)) if e.contains("out of scope") => "refused".into(),
        (None, Some(_)) => "error".into(),
        (None, None) => "no response".into(),
    }
}

/// SQL conditions and parameters for one source.
pub(crate) struct Q {
    conds: Vec<String>,
    pub(crate) params: Vec<SqlValue>,
}

impl Q {
    pub(crate) fn new() -> Self {
        Self {
            conds: Vec::new(),
            params: Vec::new(),
        }
    }
    pub(crate) fn p(&mut self, v: impl Into<SqlValue>) -> String {
        self.params.push(v.into());
        format!("?{}", self.params.len())
    }
    pub(crate) fn and(&mut self, c: String) {
        self.conds.push(c);
    }
    pub(crate) fn where_sql(&self) -> String {
        if self.conds.is_empty() {
            "1".into()
        } else {
            self.conds.join(" AND ")
        }
    }
}

/// `actor` matches the origin filter.
pub(crate) fn origin_cond(q: &mut Q, col: &str, origin: &str) {
    let o = origin.trim().to_ascii_lowercase();
    match o.as_str() {
        "user" | "agent" => {
            let p = q.p(format!("{o}:%"));
            q.and(format!("lower({col}) LIKE {p}"));
        }
        _ => {
            let p = q.p(o);
            q.and(format!("lower({col}) = {p}"));
        }
    }
}

pub(crate) fn contains(q: &mut Q, expr: &str, needle: &str) {
    let p = q.p(needle.to_lowercase());
    q.and(format!("instr(lower(COALESCE({expr}, '')), {p}) > 0"));
}

/// The time and cursor bounds for a source of rank `r`.
fn bounds(q: &mut Q, ts: &str, id: &str, r: usize, f: &TimelineFilter) -> Result<(), Error> {
    if let Some(s) = f.since_ms {
        let p = q.p(s);
        q.and(format!("{ts} >= {p}"));
    }
    if let Some(u) = f.until_ms {
        let p = q.p(u);
        q.and(format!("{ts} <= {p}"));
    }
    if let Some(c) = &f.cursor {
        let (t, cr, cid) = parse_cursor(c)?;
        let pt = q.p(t);
        // Newest first: (ts desc, rank asc, id desc). "After" the cursor in
        // that order is older; following asks for the other side.
        let cond = match (f.newer, r.cmp(&cr)) {
            (false, std::cmp::Ordering::Greater) => format!("{ts} <= {pt}"),
            (false, std::cmp::Ordering::Less) => format!("{ts} < {pt}"),
            (false, std::cmp::Ordering::Equal) => {
                let pi = q.p(cid);
                format!("({ts} < {pt} OR ({ts} = {pt} AND {id} < {pi}))")
            }
            (true, std::cmp::Ordering::Greater) => format!("{ts} > {pt}"),
            (true, std::cmp::Ordering::Less) => format!("{ts} >= {pt}"),
            (true, std::cmp::Ordering::Equal) => {
                let pi = q.p(cid);
                format!("({ts} > {pt} OR ({ts} = {pt} AND {id} > {pi}))")
            }
        };
        q.and(cond);
    }
    Ok(())
}

const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

impl Store {
    /// Tag a flow with who sent it (values already set are kept).
    pub fn tag_flow(&self, flow_id: i64, source: &FlowSource) -> Result<(), Error> {
        tag_flow(&self.conn, flow_id, source)
    }

    /// The component of a job's requests.
    pub fn component_of_job(&self, job: i64) -> Result<String, Error> {
        let kind: Option<String> = self
            .conn
            .query_row("SELECT kind FROM jobs WHERE id = ?1", [job], |r| r.get(0))
            .optional()
            .map_err(db_err)?;
        Ok(job_component(&kind.unwrap_or_default()).to_string())
    }

    /// The timeline: requests, findings, OAST callbacks, jobs and audited
    /// actions, newest first, filtered.
    pub fn timeline(&self, f: &TimelineFilter) -> Result<TimelinePage, Error> {
        let limit = match f.limit {
            0 => 100,
            n => n.min(MAX_LOG_PAGE),
        };
        for k in &f.kinds {
            if !LOG_KINDS.contains(&k.as_str()) {
                return Err(Error::invalid(format!(
                    "unknown kind {k:?} (one of {})",
                    LOG_KINDS.join(", ")
                )));
            }
        }
        // One more than a page from each source tells whether there is more.
        let wanted = |k: &str| f.kinds.is_empty() || f.kinds.iter().any(|x| x == k);
        let mut all = Vec::new();
        if wanted("request") {
            all.extend(self.log_requests(f, limit + 1)?);
        }
        if wanted("finding") {
            all.extend(self.log_findings(f, limit + 1)?);
        }
        if wanted("callback") {
            all.extend(self.log_callbacks(f, limit + 1)?);
        }
        if wanted("job") {
            all.extend(self.log_jobs(f, limit + 1)?);
        }
        if wanted("action") {
            all.extend(self.log_actions(f, limit + 1)?);
        }
        for kind in ["call", "server"] {
            if wanted(kind) {
                all.extend(self.log_server(kind, f, limit + 1)?);
            }
        }
        let key = |e: &LogEntry| (e.ts_ms, std::cmp::Reverse(rank(&e.kind)), e.id);
        if f.newer {
            all.sort_by_key(key);
        } else {
            all.sort_by_key(|e| std::cmp::Reverse(key(e)));
        }
        let more = all.len() > limit;
        all.truncate(limit);
        let latest = if f.newer {
            all.last().map(|e| e.cursor.clone()).or(f.cursor.clone())
        } else {
            all.first().map(|e| e.cursor.clone())
        };
        let next = (!f.newer && more)
            .then(|| all.last().map(|e| e.cursor.clone()))
            .flatten();
        Ok(TimelinePage {
            entries: all,
            next,
            latest,
        })
    }

    fn run(
        &self,
        sql: &str,
        q: &Q,
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<LogEntry>,
    ) -> Result<Vec<LogEntry>, Error> {
        let mut stmt = self.conn.prepare(sql).map_err(db_err)?;
        let rows = stmt
            .query_map(params_from_iter(q.params.iter()), map)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    fn log_requests(&self, f: &TimelineFilter, limit: usize) -> Result<Vec<LogEntry>, Error> {
        let mut q = Q::new();
        bounds(&mut q, "started_ms", "id", rank("request"), f)?;
        let component = "COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END)";
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "origin", o);
        }
        if let Some(c) = &f.component {
            let p = q.p(c.to_ascii_lowercase());
            q.and(format!("{component} = {p}"));
        }
        if let Some(i) = &f.identity {
            let p = q.p(i.clone());
            q.and(format!("identity = {p}"));
        }
        if let Some(t) = &f.test {
            contains(&mut q, "test", t);
        }
        if let Some(j) = f.job_id {
            let p = q.p(j);
            q.and(format!("job_id = {p}"));
        }
        if let Some(e) = &f.endpoint {
            contains(&mut q, "scheme || '://' || host || ':' || port || path", e);
        }
        if let Some(r) = &f.result {
            let r = r.trim().to_ascii_lowercase();
            let cond = match r.as_str() {
                "ok" => "status BETWEEN 200 AND 399".to_string(),
                "error" => {
                    "status IS NULL AND COALESCE(instr(error, 'out of scope'), 0) = 0".into()
                }
                "refused" => "status IS NULL AND instr(error, 'out of scope') > 0".into(),
                c if c.len() == 3 && c.ends_with("xx") && c.as_bytes()[0].is_ascii_digit() => {
                    let d = i64::from(c.as_bytes()[0] - b'0');
                    format!("status / 100 = {d}")
                }
                c => match c.parse::<u16>() {
                    Ok(n) => format!("status = {n}"),
                    Err(_) => return Ok(Vec::new()),
                },
            };
            q.and(cond);
        }
        let sql = format!(
            "SELECT id, started_ms, origin, {component}, identity, test, job_id, scheme, host,
                port, path, method, status, duration_ms, error
             FROM flows WHERE {} ORDER BY started_ms {o}, id {o} LIMIT {}",
            q.where_sql(),
            limit + 1,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let scheme: String = r.get(7)?;
            let host: String = r.get(8)?;
            let port: u16 = r.get(9)?;
            let path: String = r.get(10)?;
            let method: String = r.get(11)?;
            let status: Option<u16> = r.get(12)?;
            let error: Option<String> = r.get(14)?;
            let endpoint = crate::endpoint_url(&scheme, &host, port, &path);
            let outcome = match (status, &error) {
                (Some(s), _) => s.to_string(),
                (None, Some(e)) => clip(e, 120),
                (None, None) => "no response".into(),
            };
            Ok(LogEntry {
                ts_ms: ts,
                kind: "request".into(),
                id,
                actor: r.get(2)?,
                component: r.get(3)?,
                identity: r.get(4)?,
                test: r.get(5)?,
                job_id: r.get(6)?,
                flow_id: Some(id),
                finding_id: None,
                summary: format!("{method} {endpoint} → {outcome}"),
                endpoint: Some(endpoint),
                method: Some(method),
                status,
                duration_ms: r.get(13)?,
                result: request_result(status, error.as_deref()),
                cursor: cursor_of(ts, "request", id),
            })
        })
    }

    fn log_findings(&self, f: &TimelineFilter, limit: usize) -> Result<Vec<LogEntry>, Error> {
        if f.identity.is_some() || f.job_id.is_some() {
            return Ok(Vec::new());
        }
        let mut q = Q::new();
        bounds(&mut q, "created_ms", "id", rank("finding"), f)?;
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "raised_by", o);
        }
        if let Some(c) = &f.component {
            let p = q.p(c.to_ascii_lowercase());
            q.and(format!("COALESCE(source, 'passive') = {p}"));
        }
        if let Some(t) = &f.test {
            contains(&mut q, "check_id", t);
        }
        if let Some(e) = &f.endpoint {
            contains(&mut q, "url", e);
        }
        if let Some(r) = &f.result {
            let r = r.trim().to_ascii_lowercase();
            if !SEVERITIES.contains(&r.as_str()) {
                return Ok(Vec::new());
            }
            let p = q.p(r);
            q.and(format!("severity = {p}"));
        }
        let sql = format!(
            "SELECT id, created_ms, raised_by, COALESCE(source, 'passive'), check_id, url,
                severity, title, first_flow_id, occurrences, status
             FROM findings WHERE {} ORDER BY created_ms {o}, id {o} LIMIT {}",
            q.where_sql(),
            limit + 1,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let severity: String = r.get(6)?;
            let title: String = r.get(7)?;
            let occ: i64 = r.get(9)?;
            let status: String = r.get(10)?;
            Ok(LogEntry {
                ts_ms: ts,
                kind: "finding".into(),
                id,
                actor: r.get(2)?,
                component: r.get(3)?,
                identity: None,
                test: r.get(4)?,
                job_id: None,
                flow_id: r.get(8)?,
                finding_id: Some(id),
                endpoint: r.get(5)?,
                method: None,
                status: None,
                duration_ms: None,
                summary: format!("[{severity}] {title} ({status}, seen {occ}×)"),
                result: severity,
                cursor: cursor_of(ts, "finding", id),
            })
        })
    }

    fn log_callbacks(&self, f: &TimelineFilter, limit: usize) -> Result<Vec<LogEntry>, Error> {
        if f.identity.is_some() || f.test.is_some() || f.endpoint.is_some() {
            return Ok(Vec::new());
        }
        if let Some(c) = &f.component
            && !c.eq_ignore_ascii_case("oast")
        {
            return Ok(Vec::new());
        }
        let mut q = Q::new();
        bounds(&mut q, "i.received_ms", "i.id", rank("callback"), f)?;
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "p.created_by", o);
        }
        if let Some(j) = f.job_id {
            let p = q.p(j);
            q.and(format!("p.job_id = {p}"));
        }
        if let Some(r) = &f.result {
            match r.trim().to_ascii_lowercase().as_str() {
                "late" => q.and("i.late".into()),
                _ => return Ok(Vec::new()),
            }
        }
        let sql = format!(
            "SELECT i.id, i.received_ms, p.created_by, i.kind, i.remote_addr, p.id, p.label,
                p.job_id, p.flow_id, p.finding_id, i.late
             FROM oast_interactions i JOIN oast_payloads p ON p.id = i.payload_id
             WHERE {} ORDER BY i.received_ms {o}, i.id {o} LIMIT {}",
            q.where_sql(),
            limit + 1,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let kind: String = r.get(3)?;
            let from: String = r.get(4)?;
            let payload: String = r.get(5)?;
            let label: Option<String> = r.get(6)?;
            let late: bool = r.get(10)?;
            Ok(LogEntry {
                ts_ms: ts,
                kind: "callback".into(),
                id,
                actor: r.get(2)?,
                component: Some("oast".into()),
                identity: None,
                test: None,
                job_id: r.get(7)?,
                flow_id: r.get(8)?,
                finding_id: r.get(9)?,
                endpoint: None,
                method: None,
                status: None,
                duration_ms: None,
                summary: format!(
                    "{kind} callback from {from} for payload {}",
                    label.map_or(payload, |l| format!("{l:?}"))
                ),
                result: if late { "late" } else { "on time" }.into(),
                cursor: cursor_of(ts, "callback", id),
            })
        })
    }

    fn log_jobs(&self, f: &TimelineFilter, limit: usize) -> Result<Vec<LogEntry>, Error> {
        if f.test.is_some() {
            return Ok(Vec::new());
        }
        let ts = "COALESCE(finished_ms, started_ms, created_ms)";
        let component = "CASE kind WHEN 'active_scan' THEN 'active' \
                         WHEN 'template_scan' THEN 'template' ELSE kind END";
        let identity = "CASE WHEN json_valid(config_json) \
                        THEN json_extract(config_json, '$.session') END";
        let mut q = Q::new();
        bounds(&mut q, ts, "id", rank("job"), f)?;
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "actor", o);
        }
        if let Some(c) = &f.component {
            let p = q.p(c.to_ascii_lowercase());
            q.and(format!("{component} = {p}"));
        }
        if let Some(i) = &f.identity {
            let p = q.p(i.clone());
            q.and(format!("{identity} = {p}"));
        }
        if let Some(j) = f.job_id {
            let p = q.p(j);
            q.and(format!("id = {p}"));
        }
        if let Some(e) = &f.endpoint {
            contains(&mut q, "target", e);
        }
        if let Some(r) = &f.result {
            let r = r.trim().to_ascii_lowercase();
            if !crate::JOB_STATES.contains(&r.as_str()) {
                return Ok(Vec::new());
            }
            let p = q.p(r);
            q.and(format!("state = {p}"));
        }
        let sql = format!(
            "SELECT id, {ts}, actor, {component}, {identity}, target, state, total, sent,
                refused, errors, message
             FROM jobs WHERE {} ORDER BY {ts} {o}, id {o} LIMIT {}",
            q.where_sql(),
            limit + 1,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let component: String = r.get(3)?;
            let state: String = r.get(6)?;
            let (total, sent, refused, errors): (i64, i64, i64, i64) =
                (r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?);
            let message: Option<String> = r.get(11)?;
            let identity = r.get::<_, Option<SqlValue>>(4)?.and_then(text);
            Ok(LogEntry {
                ts_ms: ts,
                kind: "job".into(),
                id,
                actor: r.get(2)?,
                summary: format!(
                    "{component} job {id} {state}: {sent}/{total} sent, {refused} refused, {errors} errors{}",
                    message.map(|m| format!(" ({})", clip(&m, 120))).unwrap_or_default()
                ),
                component: Some(component),
                identity,
                test: None,
                job_id: Some(id),
                flow_id: None,
                finding_id: None,
                endpoint: r.get(5)?,
                method: None,
                status: None,
                duration_ms: None,
                result: state,
                cursor: cursor_of(ts, "job", id),
            })
        })
    }

    /// Calls by agents (`call`) or the daemon's own log (`server`).
    fn log_server(
        &self,
        kind: &'static str,
        f: &TimelineFilter,
        limit: usize,
    ) -> Result<Vec<LogEntry>, Error> {
        let component = if kind == "call" { "mcp" } else { "server" };
        if f.identity.is_some()
            || f.endpoint.is_some()
            || f.job_id.is_some()
            || f.component
                .as_deref()
                .is_some_and(|c| !c.trim().eq_ignore_ascii_case(component))
        {
            return Ok(Vec::new());
        }
        let mut q = Q::new();
        let p = q.p(kind.to_string());
        q.and(format!("kind = {p}"));
        bounds(&mut q, "ts_ms", "id", rank(kind), f)?;
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "actor", o);
        }
        if let Some(t) = &f.test {
            contains(&mut q, "name", t);
        }
        if let Some(r) = &f.result {
            match r.trim().to_ascii_lowercase().as_str() {
                "ok" => q.and("result = 'ok'".into()),
                "failed" | "error" => q.and("result <> 'ok'".into()),
                "refused" => q.and("result IN ('out_of_scope', 'permission_denied')".into()),
                _ => return Ok(Vec::new()),
            }
        }
        let sql = format!(
            "SELECT id, ts_ms, actor, name, detail, result, duration_ms
             FROM server_log WHERE {} ORDER BY ts_ms {o}, id {o} LIMIT {}",
            q.where_sql(),
            limit,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let name: String = r.get(3)?;
            let detail: String = r.get(4)?;
            Ok(LogEntry {
                ts_ms: ts,
                kind: kind.into(),
                id,
                actor: r.get(2)?,
                component: Some(component.into()),
                identity: None,
                test: Some(name.clone()),
                job_id: None,
                flow_id: None,
                finding_id: None,
                endpoint: None,
                method: None,
                status: None,
                duration_ms: r.get(6)?,
                summary: format!("{name} {detail}").trim_end().to_string(),
                result: r.get(5)?,
                cursor: cursor_of(ts, kind, id),
            })
        })
    }

    fn log_actions(&self, f: &TimelineFilter, limit: usize) -> Result<Vec<LogEntry>, Error> {
        if f.identity.is_some() || f.test.is_some() || f.endpoint.is_some() {
            return Ok(Vec::new());
        }
        let area = "CASE WHEN instr(action, '.') > 0 \
                    THEN substr(action, 1, instr(action, '.') - 1) ELSE action END";
        let component = format!(
            "CASE {area} WHEN 'active_scan' THEN 'active' WHEN 'template_scan' THEN 'template' \
             WHEN 'ws' THEN 'websocket' WHEN 'match_replace' THEN 'rules' ELSE {area} END"
        );
        let json = |k: &str| {
            format!("CASE WHEN json_valid(args_json) THEN json_extract(args_json, '$.{k}') END")
        };
        let mut q = Q::new();
        bounds(&mut q, "ts_ms", "id", rank("action"), f)?;
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "actor", o);
        }
        if let Some(c) = &f.component {
            let p = q.p(c.to_ascii_lowercase());
            q.and(format!("{component} = {p}"));
        }
        if let Some(j) = f.job_id {
            let p = q.p(j);
            q.and(format!("{} = {p}", json("job_id")));
        }
        if let Some(r) = &f.result {
            match r.trim().to_ascii_lowercase().as_str() {
                "ok" => q.and("result = 'ok'".into()),
                "failed" | "error" => q.and("result <> 'ok'".into()),
                "refused" => q.and("result = 'out_of_scope'".into()),
                _ => return Ok(Vec::new()),
            }
        }
        let sql = format!(
            "SELECT id, ts_ms, actor, {component}, action, args_json, result,
                {}, {}, {}
             FROM audit_log WHERE {} ORDER BY ts_ms {o}, id {o} LIMIT {}",
            json("job_id"),
            json("flow_id"),
            json("finding_id"),
            q.where_sql(),
            limit + 1,
            o = if f.newer { "ASC" } else { "DESC" },
        );
        self.run(&sql, &q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let action: String = r.get(4)?;
            let args: String = r.get(5)?;
            let int = |v: Option<SqlValue>| match v {
                Some(SqlValue::Integer(n)) => Some(n),
                _ => None,
            };
            Ok(LogEntry {
                ts_ms: ts,
                kind: "action".into(),
                id,
                actor: r.get(2)?,
                component: r.get(3)?,
                identity: None,
                test: None,
                job_id: int(r.get(7)?),
                flow_id: int(r.get(8)?),
                finding_id: int(r.get(9)?),
                endpoint: None,
                method: None,
                status: None,
                duration_ms: None,
                summary: action_summary(&action, &args),
                result: r.get(6)?,
                cursor: cursor_of(ts, "action", id),
            })
        })
    }

    /// Everything known about one flow, from request to finding.
    pub fn trace_flow(&self, flow_id: i64) -> Result<FlowTrace, Error> {
        let request = self
            .run(
                "SELECT id, started_ms, origin,
                    COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END), identity,
                    test, job_id, scheme, host, port, path, method, status, duration_ms, error
                 FROM flows WHERE id = ?1",
                &Q {
                    conds: Vec::new(),
                    params: vec![SqlValue::Integer(flow_id)],
                },
                |r| {
                    let status: Option<u16> = r.get(12)?;
                    let error: Option<String> = r.get(14)?;
                    let endpoint = crate::endpoint_url(
                        &r.get::<_, String>(7)?,
                        &r.get::<_, String>(8)?,
                        r.get(9)?,
                        &r.get::<_, String>(10)?,
                    );
                    let method: String = r.get(11)?;
                    let outcome = match (status, &error) {
                        (Some(s), _) => s.to_string(),
                        (None, Some(e)) => clip(e, 120),
                        (None, None) => "no response".into(),
                    };
                    Ok(LogEntry {
                        ts_ms: r.get(1)?,
                        kind: "request".into(),
                        id: flow_id,
                        actor: r.get(2)?,
                        component: r.get(3)?,
                        identity: r.get(4)?,
                        test: r.get(5)?,
                        job_id: r.get(6)?,
                        flow_id: Some(flow_id),
                        finding_id: None,
                        summary: format!("{method} {endpoint} → {outcome}"),
                        endpoint: Some(endpoint),
                        method: Some(method),
                        status,
                        duration_ms: r.get(13)?,
                        result: request_result(status, error.as_deref()),
                        cursor: cursor_of(r.get(1)?, "request", flow_id),
                    })
                },
            )?
            .pop()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no flow {flow_id}")))?;
        let conn = &self.conn;
        let (hooks_json, body_len, error): (Option<String>, i64, Option<String>) = conn
            .query_row(
                "SELECT hooks_json, resp_body_len, error FROM flows WHERE id = ?1",
                [flow_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(db_err)?;
        let hooks: Vec<oxytalon_model::HookEvent> = hooks_json
            .and_then(|h| serde_json::from_str(&h).ok())
            .unwrap_or_default();
        let job = match request.job_id {
            Some(j) => conn
                .query_row(
                    "SELECT j.id, j.kind, j.state, j.actor, r.seq, r.payloads_json, r.anomalies
                     FROM jobs j LEFT JOIN job_results r ON r.job_id = j.id AND r.flow_id = ?2
                     WHERE j.id = ?1",
                    rusqlite::params![j, flow_id],
                    |r| {
                        Ok(TraceJob {
                            id: r.get(0)?,
                            kind: r.get(1)?,
                            state: r.get(2)?,
                            actor: r.get(3)?,
                            seq: r.get::<_, Option<i64>>(4)?.map(|s| s as u64),
                            payloads: r
                                .get::<_, Option<String>>(5)?
                                .and_then(|p| serde_json::from_str(&p).ok())
                                .unwrap_or_default(),
                            anomalies: r
                                .get::<_, Option<String>>(6)?
                                .map(|a| a.split(',').map(str::to_string).collect())
                                .unwrap_or_default(),
                        })
                    },
                )
                .optional()
                .map_err(db_err)?,
            None => None,
        };
        let replay = conn
            .query_row(
                "SELECT s.id, s.name FROM replay_sends r JOIN replay_sessions s ON s.id = r.session_id
                 WHERE r.flow_id = ?1",
                [flow_id],
                |r| Ok(TraceRef { id: r.get(0)?, name: r.get(1)? }),
            )
            .optional()
            .map_err(db_err)?;
        let import = conn
            .query_row(
                "SELECT import_id, operation FROM import_flows WHERE flow_id = ?1",
                [flow_id],
                |r| {
                    Ok(TraceRef {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?;
        let session = self.session_flow_links(flow_id)?;
        let findings = {
            let mut stmt = conn
                .prepare(
                    "SELECT f.id, f.check_id, f.title, f.severity, COALESCE(f.source, 'passive'),
                        f.status, o.seen_ms, f.first_flow_id = o.flow_id, f.raised_by
                     FROM finding_occurrences o JOIN findings f ON f.id = o.finding_id
                     WHERE o.flow_id = ?1
                     UNION
                     SELECT f.id, f.check_id, f.title, f.severity, COALESCE(f.source, 'passive'),
                        f.status, f.created_ms, 1, f.raised_by
                     FROM findings f WHERE f.first_flow_id = ?1
                        AND NOT EXISTS (SELECT 1 FROM finding_occurrences o
                                        WHERE o.finding_id = f.id AND o.flow_id = ?1)
                     ORDER BY 7",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([flow_id], |r| {
                    Ok(TraceFinding {
                        id: r.get(0)?,
                        check_id: r.get(1)?,
                        title: r.get(2)?,
                        severity: r.get(3)?,
                        source: r.get(4)?,
                        status: r.get(5)?,
                        seen_ms: r.get(6)?,
                        first: r.get(7)?,
                        raised_by: r.get(8)?,
                    })
                })
                .map_err(db_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        let oast = {
            let mut stmt = conn
                .prepare(
                    "SELECT p.id, p.label, p.source, p.rule_id,
                        (SELECT count(*) FROM oast_interactions i WHERE i.payload_id = p.id)
                     FROM oast_payloads p WHERE p.flow_id = ?1 ORDER BY p.created_ms",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([flow_id], |r| {
                    Ok(TraceOast {
                        payload: r.get(0)?,
                        label: r.get(1)?,
                        source: r.get(2)?,
                        rule_id: r.get(3)?,
                        callbacks: r.get::<_, i64>(4)?.max(0) as u64,
                    })
                })
                .map_err(db_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        let organizer = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, title FROM organizer_items
                     WHERE flow_id = ?1 OR finding_id IN
                        (SELECT finding_id FROM finding_occurrences WHERE flow_id = ?1)
                     ORDER BY id",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([flow_id], |r| {
                    Ok(TraceRef {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    })
                })
                .map_err(db_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        let actions = self.log_actions_for_flow(flow_id)?;
        let mut steps = Vec::new();
        let who = request.actor.clone().unwrap_or_default();
        let mut from = format!(
            "sent by {} as {who}",
            request
                .component
                .as_deref()
                .unwrap_or("an unknown component")
        );
        if let Some(j) = &job {
            from.push_str(&format!(
                ", {} job {}{}",
                j.kind,
                j.id,
                j.seq.map(|s| format!(" result #{s}")).unwrap_or_default()
            ));
        }
        if let Some(r) = &replay {
            from.push_str(&format!(", replay session {}", r.name));
        }
        if let Some(i) = &import {
            from.push_str(&format!(", import {} ({})", i.id, i.name));
        }
        if let Some(i) = &request.identity {
            from.push_str(&format!(", identity {i}"));
        }
        if let Some(t) = &request.test {
            from.push_str(&format!(", test {t}"));
        }
        steps.push(TraceStep {
            ts_ms: request.ts_ms,
            stage: "request".into(),
            text: format!(
                "{} {} ({from})",
                request.method.as_deref().unwrap_or(""),
                request.endpoint.as_deref().unwrap_or("")
            ),
        });
        for l in session.iter().filter(|l| l.main_flow_id == Some(flow_id)) {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "session".into(),
                text: format!(
                    "flow {} sent first by profile {} ({}{})",
                    l.flow_id,
                    l.profile,
                    l.role,
                    l.macro_name
                        .as_deref()
                        .map(|m| format!(" {m}"))
                        .unwrap_or_default()
                ),
            });
        }
        for h in &hooks {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "pipeline".into(),
                text: format!(
                    "{} {} the {}{}{}",
                    h.stage,
                    h.action,
                    h.direction,
                    h.actor
                        .as_ref()
                        .map(|a| format!(" ({a})"))
                        .unwrap_or_default(),
                    h.detail
                        .as_deref()
                        .map(|d| format!(": {d}"))
                        .unwrap_or_default()
                ),
            });
        }
        steps.push(TraceStep {
            ts_ms: request.ts_ms + request.duration_ms.unwrap_or(0),
            stage: "response".into(),
            text: match (request.status, &error) {
                (Some(s), _) => format!(
                    "{s} after {} ms, {body_len} bytes",
                    request.duration_ms.unwrap_or(0)
                ),
                (None, Some(e)) => format!("no response: {e}"),
                (None, None) => "no response".into(),
            },
        });
        if let Some(j) = &job
            && !j.anomalies.is_empty()
        {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "analysis".into(),
                text: format!("job result anomalies: {}", j.anomalies.join(", ")),
            });
        }
        for p in &oast {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "analysis".into(),
                text: format!(
                    "OAST payload {}{} carried, {} callback(s)",
                    p.payload,
                    p.label
                        .as_deref()
                        .map(|l| format!(" ({l})"))
                        .unwrap_or_default(),
                    p.callbacks
                ),
            });
        }
        for f in &findings {
            steps.push(TraceStep {
                ts_ms: f.seen_ms,
                stage: "finding".into(),
                text: format!(
                    "{} finding {} [{}] {} by {} check {} ({})",
                    if f.first { "raised" } else { "seen again:" },
                    f.id,
                    f.severity,
                    f.title,
                    f.source,
                    f.check_id,
                    f.status
                ),
            });
        }
        if findings.is_empty() {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "analysis".into(),
                text: "no finding on this flow".into(),
            });
        }
        for o in &organizer {
            steps.push(TraceStep {
                ts_ms: request.ts_ms,
                stage: "evidence".into(),
                text: format!("Organizer item {}: {}", o.id, o.name),
            });
        }
        for a in &actions {
            steps.push(TraceStep {
                ts_ms: a.ts_ms,
                stage: "action".into(),
                text: format!(
                    "{} by {} ({})",
                    a.summary,
                    a.actor.as_deref().unwrap_or("?"),
                    a.result
                ),
            });
        }
        steps.sort_by_key(|s| s.ts_ms);
        Ok(FlowTrace {
            request,
            hooks,
            session,
            job,
            replay,
            import,
            findings,
            oast,
            organizer,
            actions,
            steps,
        })
    }

    /// Audited actions whose arguments name this flow.
    fn log_actions_for_flow(&self, flow_id: i64) -> Result<Vec<LogEntry>, Error> {
        let mut entries = Vec::new();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id FROM audit_log WHERE json_valid(args_json)
                    AND (json_extract(args_json, '$.flow_id') = ?1
                         OR json_extract(args_json, '$.source_flow') = ?1)
                 ORDER BY id LIMIT 200",
            )
            .map_err(db_err)?;
        let ids: Vec<i64> = stmt
            .query_map([flow_id], |r| r.get(0))
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        for id in ids {
            let mut q = Q::new();
            let p = q.p(id);
            q.and(format!("id = {p}"));
            entries.extend(self.log_actions_where(&q)?);
        }
        Ok(entries)
    }

    fn log_actions_where(&self, q: &Q) -> Result<Vec<LogEntry>, Error> {
        let sql = format!(
            "SELECT id, ts_ms, actor, action, args_json, result FROM audit_log WHERE {}",
            q.where_sql()
        );
        self.run(&sql, q, |r| {
            let id: i64 = r.get(0)?;
            let ts: i64 = r.get(1)?;
            let action: String = r.get(3)?;
            let args: String = r.get(4)?;
            Ok(LogEntry {
                ts_ms: ts,
                kind: "action".into(),
                id,
                actor: r.get(2)?,
                component: action.split('.').next().map(str::to_string),
                identity: None,
                test: None,
                job_id: None,
                flow_id: None,
                finding_id: None,
                endpoint: None,
                method: None,
                status: None,
                duration_ms: None,
                summary: action_summary(&action, &args),
                result: r.get(5)?,
                cursor: cursor_of(ts, "action", id),
            })
        })
    }
}

/// An action with the arguments that say what it touched.
fn action_summary(action: &str, args: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(args).unwrap_or_default();
    let mut parts = Vec::new();
    for k in [
        "name",
        "flow_id",
        "job_id",
        "finding_id",
        "id",
        "target",
        "status",
        "to",
        "profile",
        "approval_id",
        "reason",
    ] {
        match &v[k] {
            serde_json::Value::Null => {}
            serde_json::Value::String(s) => parts.push(format!("{k}={}", clip(s, 80))),
            other => parts.push(format!("{k}={}", clip(&other.to_string(), 80))),
        }
    }
    if parts.is_empty() {
        action.to_string()
    } else {
        format!("{action} {}", parts.join(" "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceRef {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceJob {
    pub id: i64,
    pub kind: String,
    pub state: String,
    pub actor: String,
    pub seq: Option<u64>,
    pub payloads: Vec<Option<String>>,
    pub anomalies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceFinding {
    pub id: i64,
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub source: String,
    pub status: String,
    pub seen_ms: i64,
    /// This flow raised it (its first evidence).
    pub first: bool,
    pub raised_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceOast {
    pub payload: String,
    pub label: Option<String>,
    pub source: String,
    pub rule_id: Option<String>,
    pub callbacks: u64,
}

/// One step of a trace, in time order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceStep {
    pub ts_ms: i64,
    /// `request`, `session`, `pipeline`, `response`, `analysis`, `finding`,
    /// `evidence` or `action`.
    pub stage: String,
    pub text: String,
}

/// A flow from request to finding.
#[derive(Debug, Clone, Serialize)]
pub struct FlowTrace {
    pub request: LogEntry,
    /// What the hook pipeline (match-and-replace, intercept) did.
    pub hooks: Vec<oxytalon_model::HookEvent>,
    /// Macro flows sent for it, or its own link when a macro sent it.
    pub session: Vec<crate::SessionFlowLink>,
    pub job: Option<TraceJob>,
    pub replay: Option<TraceRef>,
    pub import: Option<TraceRef>,
    pub findings: Vec<TraceFinding>,
    pub oast: Vec<TraceOast>,
    pub organizer: Vec<TraceRef>,
    /// Audited actions that name it (sends, approvals, saves).
    pub actions: Vec<LogEntry>,
    pub steps: Vec<TraceStep>,
}

#[cfg(test)]
mod tests;
