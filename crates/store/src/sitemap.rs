//! The site map: recorded flows as a tree of host, then path segments,
//! with counts per node. Computed in SQL over the `flows` table, one
//! `GROUP BY` per level, so nothing is loaded into memory but the nodes.
//!
//! Bounded three ways: each level looks at the newest `max_flows` matching
//! flows at most (`window_limited` says when that cut anything), a reply
//! holds at most `limit` nodes (`truncated`), and the first level pages by
//! name (`after`, `next_after`).

use oxytalon_model::Error;
use rusqlite::types::Value as SqlValue;
use serde::Serialize;

use crate::db_err;
use crate::flows::FlowReader;
use crate::query::{self, Compiled, Query};

/// Migration 8: host and path together, for the per-host and path-prefix
/// scans of the site map.
pub(crate) const MIGRATION: &str = r#"
CREATE INDEX flows_host_path ON flows (lower(host), path);
"#;

pub const DEFAULT_NODES: usize = 200;
pub const MAX_NODES: usize = 2000;
pub const DEFAULT_WINDOW: usize = 100_000;
pub const MAX_WINDOW: usize = 1_000_000;
/// Distinct methods, ports or schemes listed per node.
const MAX_LISTED: usize = 16;
/// A segment name is cut to this many bytes.
const MAX_NAME: usize = 512;

#[derive(Debug, Clone)]
pub struct SiteMapQuery {
    /// Only flows matching this (SQL-decidable: no head or body search).
    pub query: Query,
    /// The host to list paths of; `None` lists hosts.
    pub host: Option<String>,
    /// List the children of this path (`/a/b`); empty or `/` is the root.
    pub under: String,
    /// Levels to return below the starting point (at least 1).
    pub depth: usize,
    /// Nodes per reply, all levels together (0: [`DEFAULT_NODES`]).
    pub limit: usize,
    /// First level only: continue after this name.
    pub after: Option<String>,
    /// Newest matching flows looked at per level (0: [`DEFAULT_WINDOW`]).
    pub max_flows: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StatusCounts {
    pub s1xx: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    /// No response (refused, failed, no answer).
    pub none: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SiteNode {
    /// Lower-case host.
    pub host: String,
    /// The node's path: empty for a host, `/a/b` for a folder, `/a/b/` for
    /// requests to the folder itself, the whole target for one without a
    /// leading `/` (`*`, CONNECT authorities).
    pub path: String,
    /// What to show: the host, a segment, `/` for the folder itself.
    pub name: String,
    /// 0 for the first level of the reply.
    pub level: u32,
    pub flows: u64,
    pub methods: Vec<String>,
    pub status: StatusCounts,
    /// Flows refused by scope (their error starts with `out of scope`).
    pub refused: u64,
    /// Flows with any error, refusals included.
    pub errors: u64,
    pub ports: Vec<u16>,
    pub schemes: Vec<String>,
    /// There are deeper paths below this node.
    pub has_children: bool,
    pub last_id: i64,
    /// The flow query that selects this node's flows (`host:"h" AND ...`).
    pub query: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SiteMapPage {
    /// Pre-order: each node is followed by its children.
    pub nodes: Vec<SiteNode>,
    /// More first-level nodes: pass as `after`.
    pub next_after: Option<String>,
    /// The node limit stopped the walk below the first level.
    pub truncated: bool,
    /// A level had more matching flows than `max_flows`; older ones were
    /// not counted.
    pub window_limited: bool,
}

/// `"..."` for the query language.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Normalise a path prefix: no trailing `/`; the root is empty.
fn norm_under(under: &str) -> String {
    let u = under.trim();
    let u = u.split(['?', '#']).next().unwrap_or("");
    let u = u.trim_end_matches('/');
    if u.is_empty() {
        String::new()
    } else if u.starts_with('/') {
        u.to_string()
    } else {
        format!("/{u}")
    }
}

fn cut_name(mut s: String) -> String {
    if s.len() > MAX_NAME {
        let mut end = MAX_NAME;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

fn split_list(s: Option<String>) -> Vec<String> {
    let mut v: Vec<String> = s
        .unwrap_or_default()
        .split(',')
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect();
    v.sort();
    v.truncate(MAX_LISTED);
    v
}

/// One level of the tree: the children of `host` under `prefix` (hosts
/// when `host` is `None`).
struct Level<'a> {
    host: Option<&'a str>,
    prefix: &'a str,
    after: Option<&'a str>,
    limit: usize,
}

struct LevelResult {
    nodes: Vec<SiteNode>,
    /// The raw name of the last node (the paging key).
    last_seg: Option<String>,
    more: bool,
    window_limited: bool,
}

const AGG: &str = "count(*), group_concat(DISTINCT method), group_concat(DISTINCT port), \
    group_concat(DISTINCT scheme), \
    sum(status BETWEEN 100 AND 199), sum(status BETWEEN 200 AND 299), \
    sum(status BETWEEN 300 AND 399), sum(status BETWEEN 400 AND 499), \
    sum(status BETWEEN 500 AND 599), sum(status IS NULL), \
    sum(error LIKE 'out of scope%'), sum(error IS NOT NULL), max(id)";

impl FlowReader {
    /// The site map for `q`; see the module docs for the bounds.
    pub fn site_map(&self, q: &SiteMapQuery) -> Result<SiteMapPage, Error> {
        let c = query::compile(&q.query)?;
        if !c.exact() {
            return Err(Error::invalid(
                "a site map filter cannot search heads or bodies (req.head, resp.body, bare words); \
                 use fields such as host, path, method, status",
            ));
        }
        let limit = match q.limit {
            0 => DEFAULT_NODES,
            n => n.min(MAX_NODES),
        };
        let max_flows = match q.max_flows {
            0 => DEFAULT_WINDOW,
            n => n.min(MAX_WINDOW),
        };
        let depth = q.depth.max(1);
        let host = q.host.as_deref().map(str::trim).filter(|h| !h.is_empty());
        let host = host.map(oxytalon_model::scope::normalize_host);
        let prefix = norm_under(&q.under);
        let mut page = SiteMapPage::default();
        let first = self.level(
            &c,
            &Level {
                host: host.as_deref(),
                prefix: &prefix,
                after: q.after.as_deref(),
                limit,
            },
            max_flows,
        )?;
        page.window_limited |= first.window_limited;
        if first.more {
            page.next_after = first.last_seg.clone();
        }
        let mut budget = limit - first.nodes.len();
        for node in first.nodes {
            let expand = depth > 1 && node.has_children;
            page.nodes.push(node);
            if expand {
                let n = page.nodes.last().cloned().unwrap_or_default();
                self.walk(&c, &n, 1, depth, max_flows, &mut budget, &mut page)?;
            }
        }
        Ok(page)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        c: &Compiled,
        parent: &SiteNode,
        level: u32,
        depth: usize,
        max_flows: usize,
        budget: &mut usize,
        page: &mut SiteMapPage,
    ) -> Result<(), Error> {
        if *budget == 0 {
            page.truncated = true;
            return Ok(());
        }
        let r = self.level(
            c,
            &Level {
                host: Some(&parent.host),
                prefix: &parent.path,
                after: None,
                limit: *budget,
            },
            max_flows,
        )?;
        page.window_limited |= r.window_limited;
        page.truncated |= r.more;
        *budget -= r.nodes.len();
        for mut node in r.nodes {
            node.level = level;
            let expand = (level as usize) + 1 < depth && node.has_children;
            page.nodes.push(node);
            if expand {
                let n = page.nodes.last().cloned().unwrap_or_default();
                self.walk(c, &n, level + 1, depth, max_flows, budget, page)?;
            }
        }
        Ok(())
    }

    fn level(&self, c: &Compiled, l: &Level<'_>, max_flows: usize) -> Result<LevelResult, Error> {
        let mut params = c.params.clone();
        let mut param = |v: SqlValue| {
            params.push(v);
            format!("?{}", params.len())
        };
        let mut filter = c.candidates();
        if let Some(h) = l.host {
            filter = format!(
                "{filter} AND lower(host) = {}",
                param(SqlValue::Text(h.into()))
            );
        }
        let prefix = l.prefix.trim_end_matches('/');
        if !prefix.is_empty() {
            // `path` is P, P/... (a byte range, so the index serves it).
            let p = param(SqlValue::Text(prefix.into()));
            let lo = param(SqlValue::Text(format!("{prefix}/")));
            let hi = param(SqlValue::Text(format!("{prefix}0")));
            filter = format!("{filter} AND (path = {p} OR (path >= {lo} AND path < {hi}))");
        }
        let window = param(SqlValue::Integer(max_flows as i64));
        let limit = param(SqlValue::Integer(l.limit as i64 + 1));
        let after = l.after.map(|a| param(SqlValue::Text(a.into())));
        let cte = format!(
            "WITH w AS (SELECT id, host, port, scheme, method, status, error, path FROM flows \
             WHERE {filter} ORDER BY id DESC LIMIT {window})"
        );
        let sql = if l.host.is_none() {
            let after = after
                .map(|a| format!("WHERE lower(host) > {a}"))
                .unwrap_or_default();
            format!(
                "{cte} SELECT lower(host) AS seg, {AGG}, 1, 0, (SELECT count(*) FROM w) \
                 FROM w {after} GROUP BY seg ORDER BY seg LIMIT {limit}"
            )
        } else {
            let rest = if prefix.is_empty() {
                "CASE WHEN substr(path, 1, 1) = '/' THEN substr(path, 2) END".to_string()
            } else {
                let plen = param(SqlValue::Integer(prefix.chars().count() as i64 + 2));
                format!("substr(path, {plen})")
            };
            let after = after
                .map(|a| format!("WHERE seg > {a}"))
                .unwrap_or_default();
            format!(
                "{cte}, r AS (SELECT *, {rest} AS rest FROM w), \
                 s AS (SELECT *, \
                   CASE WHEN rest IS NULL THEN path \
                        WHEN instr(rest, '/') > 0 THEN substr(rest, 1, instr(rest, '/') - 1) \
                        ELSE rest END AS seg, \
                   (rest IS NOT NULL AND instr(rest, '/') > 0 AND length(rest) > instr(rest, '/')) AS kids, \
                   rest IS NULL AS opaque FROM r) \
                 SELECT seg, {AGG}, max(kids), max(opaque), (SELECT count(*) FROM w) \
                 FROM s {after} GROUP BY seg ORDER BY seg LIMIT {limit}"
            )
        };
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        for (i, v) in params.iter().enumerate() {
            if let Some(idx) = stmt
                .parameter_index(&format!("?{}", i + 1))
                .map_err(db_err)?
            {
                stmt.raw_bind_parameter(idx, v).map_err(db_err)?;
            }
        }
        let mut rows = stmt.raw_query();
        let mut nodes = Vec::new();
        let mut window_limited = false;
        let mut segs = Vec::new();
        let n = |r: &rusqlite::Row<'_>, i: usize| -> rusqlite::Result<u64> {
            Ok(r.get::<_, Option<i64>>(i)?.unwrap_or(0).max(0) as u64)
        };
        while let Some(r) = rows.next().map_err(db_err)? {
            let seg: String = r.get(0).map_err(db_err)?;
            segs.push(seg.clone());
            let total: i64 = r.get(16).map_err(db_err)?;
            window_limited |= total as usize >= max_flows;
            let opaque: bool = r.get(15).map_err(db_err)?;
            let (host, path, name) = match l.host {
                None => (seg.clone(), String::new(), seg.clone()),
                Some(h) if opaque => (h.to_string(), seg.clone(), seg.clone()),
                Some(h) => {
                    let path = format!("{prefix}/{seg}");
                    let name = if seg.is_empty() {
                        "/".into()
                    } else {
                        seg.clone()
                    };
                    (h.to_string(), path, name)
                }
            };
            let query = node_query(&host, &path, opaque);
            let get = |i| n(r, i).map_err(db_err);
            nodes.push(SiteNode {
                host,
                name: cut_name(name),
                path,
                level: 0,
                flows: get(1)?,
                methods: split_list(r.get(2).map_err(db_err)?),
                ports: split_list(r.get(3).map_err(db_err)?)
                    .iter()
                    .filter_map(|p| p.parse().ok())
                    .collect(),
                schemes: split_list(r.get(4).map_err(db_err)?),
                status: StatusCounts {
                    s1xx: get(5)?,
                    s2xx: get(6)?,
                    s3xx: get(7)?,
                    s4xx: get(8)?,
                    s5xx: get(9)?,
                    none: get(10)?,
                },
                refused: get(11)?,
                errors: get(12)?,
                last_id: r.get::<_, Option<i64>>(13).map_err(db_err)?.unwrap_or(0),
                has_children: r
                    .get::<_, Option<bool>>(14)
                    .map_err(db_err)?
                    .unwrap_or(false),
                query,
            });
        }
        let more = nodes.len() > l.limit;
        nodes.truncate(l.limit);
        segs.truncate(l.limit);
        Ok(LevelResult {
            nodes,
            last_seg: segs.pop(),
            more,
            window_limited,
        })
    }
}

/// The flow query for a node: its host, and its path with everything below.
fn node_query(host: &str, path: &str, opaque: bool) -> String {
    let h = format!("host:{}", quote(host));
    if path.is_empty() {
        h
    } else if opaque || path.ends_with('/') {
        // The folder itself: `/a/b/` (and `/a/b`, shown with it).
        let bare = path.trim_end_matches('/');
        if opaque || bare.is_empty() {
            format!("{h} AND path={}", quote(path))
        } else {
            format!("{h} AND (path={} OR path={})", quote(bare), quote(path))
        }
    } else {
        format!(
            "{h} AND (path={} OR path:{})",
            quote(path),
            quote(&format!("{path}/*"))
        )
    }
}

impl FlowReader {
    /// Origins (scheme, host, port) of answered flows in the newest
    /// `window` flows, most flows first, at most `limit`. Template scans use
    /// them as targets taken from the site map.
    pub fn flow_origins(
        &self,
        window: usize,
        limit: usize,
    ) -> Result<Vec<(String, String, u16, u64)>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT scheme, lower(host), port, count(*) AS n FROM
                    (SELECT scheme, host, port FROM flows WHERE has_response = 1 AND error IS NULL
                     ORDER BY id DESC LIMIT ?1)
                 GROUP BY scheme, lower(host), port ORDER BY n DESC, 2, 3 LIMIT ?2",
            )
            .map_err(crate::db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![window as i64, limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u16>(2)?,
                    r.get::<_, i64>(3)?.max(0) as u64,
                ))
            })
            .map_err(crate::db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(crate::db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

    use crate::{Page, Store};

    fn flow(
        host: &str,
        method: &str,
        target: &str,
        status: Option<u16>,
        error: Option<&str>,
    ) -> NewFlow {
        let msg = |h: String| CapturedMessage {
            head: h.into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        };
        NewFlow {
            origin: Origin::User("tester".into()),
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: method.into(),
            target: target.into(),
            request: msg(format!(
                "{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n"
            )),
            status,
            response: status.map(|s| msg(format!("HTTP/1.1 {s} X\r\nContent-Length: 0\r\n\r\n"))),
            started_ms: 1_700_000_000_000,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: error.map(str::to_string),
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    fn q(
        filter: &str,
        host: Option<&str>,
        under: &str,
        depth: usize,
        limit: usize,
    ) -> SiteMapQuery {
        SiteMapQuery {
            query: Query::parse(filter).unwrap(),
            host: host.map(str::to_string),
            under: under.into(),
            depth,
            limit,
            after: None,
            max_flows: DEFAULT_WINDOW,
        }
    }

    fn names(p: &SiteMapPage) -> Vec<(u32, &str)> {
        p.nodes.iter().map(|n| (n.level, n.name.as_str())).collect()
    }

    /// 400 flows over three hosts, then the tree, its counts, ordering and
    /// every bound.
    #[test]
    fn site_map_over_a_few_hundred_flows() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let mut n = 0;
        for i in 0..100 {
            s.insert_flow(&flow(
                "a.test",
                "GET",
                &format!("/api/v1/users/{i}?x=1"),
                Some(200),
                None,
            ))
            .unwrap();
            s.insert_flow(&flow(
                "a.test",
                if i % 2 == 0 { "GET" } else { "POST" },
                "/login",
                Some(if i % 2 == 0 { 200 } else { 302 }),
                None,
            ))
            .unwrap();
            s.insert_flow(&flow(
                "A.Test",
                "GET",
                &format!("/static/{}.js", i % 5),
                Some(if i < 10 { 404 } else { 200 }),
                None,
            ))
            .unwrap();
            n += 3;
        }
        for i in 0..40 {
            s.insert_flow(&flow(
                "b.test",
                "GET",
                &format!("/p{}", i % 4),
                Some(500),
                None,
            ))
            .unwrap();
            s.insert_flow(&flow(
                "blocked.test",
                "GET",
                "/",
                None,
                Some("out of scope: blocked.test (1.2.3.4): engagement no allow rule matches"),
            ))
            .unwrap();
            n += 2;
        }
        s.insert_flow(&flow("a.test", "GET", "/", Some(200), None))
            .unwrap();
        s.insert_flow(&flow("a.test", "OPTIONS", "*", Some(204), None))
            .unwrap();
        s.insert_flow(&flow("a.test", "GET", "/api/v1", Some(200), None))
            .unwrap();
        s.insert_flow(&flow("a.test", "GET", "/api/v1/", Some(200), None))
            .unwrap();
        n += 4;
        assert_eq!(n, 384);
        let r = s.flow_reader().unwrap();

        // Hosts, by name, case folded.
        let p = r.site_map(&q("", None, "", 1, 0)).unwrap();
        assert_eq!(
            names(&p),
            [(0, "a.test"), (0, "b.test"), (0, "blocked.test")]
        );
        let a = &p.nodes[0];
        assert_eq!(a.flows, 304);
        assert_eq!(a.methods, ["GET", "OPTIONS", "POST"]);
        assert_eq!(a.ports, [443]);
        assert_eq!(a.schemes, ["https"]);
        assert_eq!(a.status.s2xx, 304 - 50 - 10);
        assert_eq!(a.status.s3xx, 50);
        assert_eq!(a.status.s4xx, 10);
        assert_eq!(a.query, "host:\"a.test\"");
        let blocked = &p.nodes[2];
        assert_eq!(
            (
                blocked.flows,
                blocked.refused,
                blocked.errors,
                blocked.status.none
            ),
            (40, 40, 40, 40)
        );
        assert_eq!(p.nodes[1].status.s5xx, 40);
        assert!(!p.truncated && !p.window_limited && p.next_after.is_none());

        // One host's first level: the root `/` first, `*` kept whole.
        let p = r.site_map(&q("", Some("A.TEST"), "/", 1, 0)).unwrap();
        assert_eq!(
            names(&p),
            [(0, "/"), (0, "*"), (0, "api"), (0, "login"), (0, "static")]
        );
        let api = &p.nodes[2];
        assert_eq!(
            (api.path.as_str(), api.flows, api.has_children),
            ("/api", 102, true)
        );
        assert!(!p.nodes[0].has_children && !p.nodes[1].has_children);
        assert_eq!(p.nodes[3].methods, ["GET", "POST"]);

        // Deeper, pre-order: a node then its children.
        let p = r.site_map(&q("", Some("a.test"), "/api", 3, 0)).unwrap();
        let got = names(&p);
        assert_eq!(got[0], (0, "v1"));
        assert_eq!(
            got[1],
            (1, "/"),
            "requests to /api/v1 and /api/v1/ themselves"
        );
        assert_eq!(p.nodes[1].flows, 2);
        assert_eq!(got[2], (1, "users"));
        assert_eq!(got[3], (2, "0"));
        assert_eq!(got.len(), 3 + 100);
        // Names sort as text.
        assert_eq!(got[4], (2, "1"));
        assert_eq!(got[5], (2, "10"));

        // Each node's query selects exactly its flows.
        let all = Page {
            after: None,
            limit: 1000,
            oldest_first: false,
        };
        for node in r
            .site_map(&q("", Some("a.test"), "", 2, 0))
            .unwrap()
            .nodes
            .iter()
            .chain(&p.nodes[..4])
        {
            let got = r
                .query(&Query::parse(&node.query).unwrap(), all)
                .unwrap()
                .len() as u64;
            assert_eq!(got, node.flows, "{}", node.query);
        }

        // The node limit stops the walk; the first level pages by name.
        let p = r.site_map(&q("", Some("a.test"), "", 5, 10)).unwrap();
        assert_eq!(p.nodes.len(), 10);
        assert!(p.truncated);
        let p = r.site_map(&q("", None, "", 1, 2)).unwrap();
        assert_eq!(names(&p), [(0, "a.test"), (0, "b.test")]);
        assert_eq!(p.next_after.as_deref(), Some("b.test"));
        let mut next = q("", None, "", 1, 2);
        next.after = p.next_after.clone();
        let p = r.site_map(&next).unwrap();
        assert_eq!(names(&p), [(0, "blocked.test")]);
        assert!(p.next_after.is_none());
        let p = r
            .site_map(&q("", Some("a.test"), "/api/v1/users", 1, 30))
            .unwrap();
        assert_eq!(p.next_after.as_deref(), Some(p.nodes[29].name.as_str()));

        // The flow window: only the newest flows are counted, and it says so.
        let mut w = q("", None, "", 1, 0);
        w.max_flows = 50;
        let p = r.site_map(&w).unwrap();
        assert!(p.window_limited);
        assert_eq!(p.nodes.iter().map(|n| n.flows).sum::<u64>(), 50);

        // A filter narrows the counts; body search is refused.
        let p = r.site_map(&q("method:POST", None, "", 2, 0)).unwrap();
        assert_eq!(names(&p), [(0, "a.test"), (1, "login")]);
        assert_eq!(p.nodes[1].flows, 50);
        let e = r
            .site_map(&q("resp.body~secret", None, "", 1, 0))
            .unwrap_err();
        assert_eq!(e.code, oxytalon_model::ErrorCode::InvalidArgument);
        // Nothing there.
        assert!(
            r.site_map(&q("", Some("nowhere.test"), "", 1, 0))
                .unwrap()
                .nodes
                .is_empty()
        );
    }

    #[test]
    fn prefixes_and_node_queries() {
        assert_eq!(norm_under(""), "");
        assert_eq!(norm_under("/"), "");
        assert_eq!(norm_under("/a/b/"), "/a/b");
        assert_eq!(norm_under("a/b?x=1"), "/a/b");
        assert_eq!(node_query("h", "", false), "host:\"h\"");
        assert_eq!(
            node_query("h", "/a", false),
            "host:\"h\" AND (path=\"/a\" OR path:\"/a/*\")"
        );
        assert_eq!(node_query("h", "/", false), "host:\"h\" AND path=\"/\"");
        assert_eq!(
            node_query("h", "/a/", false),
            "host:\"h\" AND (path=\"/a\" OR path=\"/a/\")"
        );
        assert_eq!(node_query("h", "*", true), "host:\"h\" AND path=\"*\"");
        assert_eq!(quote("a\"b\\"), "\"a\\\"b\\\\\"");
    }
}
