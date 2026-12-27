//! Requests that a person or an agent had OxyTalon send outside a job:
//! Replay sends, WebSocket replays, access checks, compared identities,
//! extension commands, session macros and checks run by hand, workflow debug
//! sessions. Jobs have a row each in the job list; these have none, so here
//! they are read back from the flows they left. Requests of one tool by one
//! person or agent to one host that follow each other are one [`SendRun`],
//! because a line per Replay send would hide everything else.
//!
//! What a browser sent through the proxy is not here, nor what was imported.

use std::collections::{BTreeMap, HashMap};

use oxytalon_model::Error;
use rusqlite::params_from_iter;
use rusqlite::types::Value as SqlValue;
use serde::Serialize;

use crate::logger::{Q, contains, origin_cond, request_result};
use crate::{FlowReader, db_err};

/// Components that never belong here: what a browser sent or an import
/// built, and those that only jobs use. They are left out by name because
/// they hold most of the flows; a job's flow of any other component is
/// left out because it names its job.
pub const NOT_SENDS: [&str; 20] = [
    "proxy",
    "import",
    "fuzz",
    "race",
    "active",
    "template",
    "crawl",
    "crawler",
    "discover",
    "sequencer",
    "miner",
    "verify",
    "smuggle",
    "upload",
    "auth",
    "graphql",
    "grpc",
    "jsminer",
    "dom",
    "vuln",
];

/// Requests further apart than this are two runs.
pub const RUN_GAP_MS: i64 = 10 * 60 * 1000;
/// Most flows read for one page.
pub const MAX_SEND_FLOWS: usize = 50_000;
const DEFAULT_SEND_FLOWS: usize = 5_000;
/// Most different labels and identities named per run.
const MAX_NAMES: usize = 5;
/// Most ranges of ids in a run's query; a longer run is selected by what its
/// flows have in common.
const MAX_RANGES: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct SendFilter {
    /// `user`, `agent`, or one exactly (`agent:NAME`).
    pub origin: Option<String>,
    /// Which tools (a run's `kind`), any when empty.
    pub kinds: Vec<String>,
    /// Part of the host name.
    pub host: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    /// Read on from here: a page's `next`.
    pub before: Option<i64>,
    /// How many flows to read, newest first (default 5000).
    pub flows: usize,
}

/// Requests of one tool, by one person or agent, to one host, without a
/// longer pause than [`RUN_GAP_MS`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SendRun {
    /// The tool: `replay`, `websocket`, `access`, `compare`, `macro`,
    /// `session-check`, `session-token`, `workflow` or `ext:<id>`.
    pub kind: String,
    pub actor: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub first_ms: i64,
    /// When the last request was started.
    pub last_ms: i64,
    pub requests: u64,
    /// How many requests got which result: `2xx`..., `refused` (out of
    /// scope, never sent), `error`, `no response`.
    pub results: BTreeMap<String, u64>,
    /// What they were (Replay session names, commands, macro steps), newest
    /// first, a few.
    pub labels: Vec<String>,
    /// The identities they were sent as, a few.
    pub identities: Vec<String>,
    /// The last request: its flow, method and path.
    pub last_flow: i64,
    pub last_method: String,
    pub last_path: String,
    /// A flow query that selects these requests.
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SendPage {
    /// The run with the newest request first.
    pub runs: Vec<SendRun>,
    /// Give this as `before` for older ones. A run that was going on at the
    /// edge of a page is on both pages, each with its own part.
    pub next: Option<i64>,
}

struct Row {
    id: i64,
    kind: String,
    component: String,
    origin: String,
    scheme: String,
    host: String,
    port: u16,
    started_ms: i64,
    method: String,
    path: String,
    status: Option<u16>,
    error: Option<String>,
    identity: Option<String>,
    test: Option<String>,
}

struct Building {
    run: SendRun,
    components: Vec<String>,
    /// Ranges of ids, newest first, each as (lowest, highest).
    ranges: Vec<(i64, i64)>,
    lowest: i64,
}

impl FlowReader {
    /// Requests sent outside jobs, grouped, newest first.
    pub fn sends(&self, f: &SendFilter) -> Result<SendPage, Error> {
        let limit = match f.flows {
            0 => DEFAULT_SEND_FLOWS,
            n => n.min(MAX_SEND_FLOWS),
        };
        let mut rows = Vec::new();
        for c in self.send_components()? {
            rows.extend(self.send_rows(&c, f, limit + 1)?);
        }
        rows.sort_unstable_by_key(|r| std::cmp::Reverse(r.id));
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = rows.last().filter(|_| more).map(|r| r.id);
        // The filter on tools comes after the page is cut, since a macro run
        // for a Replay send counts as Replay.
        rows.retain(|r| f.kinds.is_empty() || f.kinds.contains(&r.kind));
        Ok(SendPage {
            runs: group(rows),
            next,
        })
    }

    /// The components that flows have and that can be here. Each step of the
    /// recursion is one look in the index, however many flows there are.
    fn send_components(&self) -> Result<Vec<String>, Error> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "WITH RECURSIVE c(x) AS (
                    SELECT min(component) FROM flows WHERE component > ''
                    UNION ALL
                    SELECT (SELECT min(component) FROM flows WHERE component > c.x)
                    FROM c WHERE c.x IS NOT NULL)
                 SELECT x FROM c WHERE x IS NOT NULL",
            )
            .map_err(db_err)?;
        let all = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        Ok(all
            .into_iter()
            .filter(|c| !NOT_SENDS.contains(&c.as_str()))
            .collect())
    }

    fn send_rows(&self, component: &str, f: &SendFilter, limit: usize) -> Result<Vec<Row>, Error> {
        let mut q = Q::new();
        let p = q.p(component.to_string());
        q.and(format!("f.component = {p}"));
        q.and("f.job_id IS NULL AND m.job_id IS NULL AND f.origin <> 'proxy'".into());
        if let Some(o) = &f.origin {
            origin_cond(&mut q, "f.origin", o);
        }
        if let Some(h) = &f.host {
            contains(&mut q, "f.host", h);
        }
        for (v, op, col) in [
            (f.since_ms, ">=", "f.started_ms"),
            (f.until_ms, "<=", "f.started_ms"),
            (f.before, "<", "f.id"),
        ] {
            if let Some(v) = v {
                let p = q.p(v);
                q.and(format!("{col} {op} {p}"));
            }
        }
        let n = q.p(limit as i64);
        // A flow a session profile sent for another request counts with it.
        let sql = format!(
            "SELECT f.id, COALESCE(m.component, f.component), f.component, f.origin, f.scheme,
                    f.host, f.port, f.started_ms, f.method, f.path, f.status, f.error,
                    f.identity, f.test
             FROM flows f
             LEFT JOIN session_flows s ON s.flow_id = f.id
             LEFT JOIN flows m ON m.id = s.main_flow_id
             WHERE {} ORDER BY f.id DESC LIMIT {n}",
            q.where_sql()
        );
        let mut stmt = self.conn.prepare_cached(&sql).map_err(db_err)?;
        let params: Vec<SqlValue> = q.params;
        stmt.query_map(params_from_iter(params), |r| {
            Ok(Row {
                id: r.get(0)?,
                kind: r.get(1)?,
                component: r.get(2)?,
                origin: r.get(3)?,
                scheme: r.get(4)?,
                host: r.get(5)?,
                port: r.get(6)?,
                started_ms: r.get(7)?,
                method: r.get(8)?,
                path: r.get(9)?,
                status: r.get(10)?,
                error: r.get(11)?,
                identity: r.get(12)?,
                test: r.get(13)?,
            })
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)
    }
}

/// `rows` newest first.
fn group(rows: Vec<Row>) -> Vec<SendRun> {
    let mut out: Vec<Building> = Vec::new();
    // The oldest run so far of each tool, sender and host.
    let mut open: HashMap<(String, String, String, String, u16), usize> = HashMap::new();
    for r in rows {
        let key = (
            r.kind.clone(),
            r.origin.clone(),
            r.scheme.clone(),
            r.host.clone(),
            r.port,
        );
        let at = open
            .get(&key)
            .copied()
            .filter(|&i| out[i].run.first_ms - r.started_ms <= RUN_GAP_MS);
        let i = at.unwrap_or_else(|| {
            out.push(Building {
                run: SendRun {
                    kind: r.kind.clone(),
                    actor: r.origin.clone(),
                    scheme: r.scheme.clone(),
                    host: r.host.clone(),
                    port: r.port,
                    first_ms: r.started_ms,
                    last_ms: r.started_ms,
                    requests: 0,
                    results: BTreeMap::new(),
                    labels: Vec::new(),
                    identities: Vec::new(),
                    last_flow: r.id,
                    last_method: r.method.clone(),
                    last_path: r.path.clone(),
                    query: String::new(),
                },
                components: Vec::new(),
                ranges: Vec::new(),
                lowest: r.id,
            });
            out.len() - 1
        });
        open.insert(key, i);
        let b = &mut out[i];
        b.run.requests += 1;
        b.run.first_ms = b.run.first_ms.min(r.started_ms);
        b.run.last_ms = b.run.last_ms.max(r.started_ms);
        *b.run
            .results
            .entry(request_result(r.status, r.error.as_deref()))
            .or_default() += 1;
        note(&mut b.run.labels, r.test, MAX_NAMES);
        note(&mut b.run.identities, r.identity, MAX_NAMES);
        note(&mut b.components, Some(r.component), usize::MAX);
        b.lowest = r.id;
        let n = b.ranges.len();
        match b.ranges.last_mut() {
            Some(range) if range.0 == r.id + 1 => range.0 = r.id,
            _ if n <= MAX_RANGES => b.ranges.push((r.id, r.id)),
            _ => {}
        }
    }
    let mut runs: Vec<SendRun> = out
        .into_iter()
        .map(|b| {
            let query = b.query();
            SendRun { query, ..b.run }
        })
        .collect();
    runs.sort_by_key(|r| std::cmp::Reverse((r.last_ms, r.last_flow)));
    runs
}

fn note(names: &mut Vec<String>, name: Option<String>, max: usize) {
    if let Some(n) = name.filter(|n| !n.is_empty())
        && names.len() < max
        && !names.contains(&n)
    {
        names.push(n);
    }
}

impl Building {
    fn query(&self) -> String {
        if self.ranges.len() <= MAX_RANGES {
            let ids: Vec<String> = self
                .ranges
                .iter()
                .rev()
                .map(|&(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect();
            return format!("id={}", ids.join(","));
        }
        let r = &self.run;
        let tools: Vec<String> = self
            .components
            .iter()
            .map(|c| format!("component={}", quoted(c)))
            .collect();
        format!(
            "id>={} id<={} ({}) origin={} scheme={} host={} port={}",
            self.lowest,
            r.last_flow,
            tools.join(" OR "),
            quoted(&r.actor),
            r.scheme,
            quoted(&r.host),
            r.port
        )
    }
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests;
