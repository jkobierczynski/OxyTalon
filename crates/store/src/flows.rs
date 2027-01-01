//! Flow storage: metadata and heads in `project.db`, bodies in the blob
//! store, searchable text in the `flows_fts` trigram index.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::path::Path;

use oxytalon_model::{
    CapturedMessage, Error, ErrorCode, FlowId, HookEvent, HttpVersion, NewFlow, Origin, Scheme,
    TlsInfo,
};
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

use oxytalon_http::decode::{DecodeLimits, Decoded, decode_message};

use crate::access::{self, Access};
use crate::blob::BlobStore;
use crate::flow_sort::{self, FlowSort};
use crate::query::{self, Atom, Bytes, Compiled, Query, ReEngine, ReSource, Side};
use crate::{FlowSource, Store, db_err};

/// Bodies larger than this (decoded) are not put in the full-text index.
pub const FTS_BODY_MAX: usize = 1 << 20;
/// Text fields in a [`FlowSummary`] are cut to this many bytes.
pub const SUMMARY_TEXT_MAX: usize = 2048;

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE flows (
    id                  INTEGER PRIMARY KEY,
    origin              TEXT NOT NULL,
    scheme              TEXT NOT NULL,
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL,
    ip                  TEXT,
    http_version        TEXT NOT NULL,
    method              TEXT NOT NULL,
    target              TEXT NOT NULL,
    path                TEXT NOT NULL,
    status              INTEGER,
    started_ms          INTEGER NOT NULL,
    ttfb_ms             INTEGER,
    duration_ms         INTEGER,
    tls                 INTEGER NOT NULL,
    tls_sni             TEXT,
    tls_version         TEXT,
    tls_cipher          TEXT,
    tls_alpn            TEXT,
    error               TEXT,
    req_head            BLOB NOT NULL,
    req_content_type    TEXT,
    req_body_len        INTEGER NOT NULL,
    req_body_hash       TEXT,
    req_body_truncated  INTEGER NOT NULL,
    req_body_indexed    INTEGER NOT NULL,
    has_response        INTEGER NOT NULL,
    resp_head           BLOB,
    resp_content_type   TEXT,
    resp_body_len       INTEGER NOT NULL,
    resp_body_hash      TEXT,
    resp_body_truncated INTEGER NOT NULL,
    resp_body_indexed   INTEGER NOT NULL
);
CREATE INDEX flows_host ON flows (lower(host));
CREATE INDEX flows_status ON flows (status);
CREATE INDEX flows_started ON flows (started_ms);
-- Contentless: the index only narrows; matches are confirmed against the
-- stored heads and blobs, so nothing is stored twice.
CREATE VIRTUAL TABLE flows_fts USING fts5 (
    host, target, req_head, resp_head, req_body, resp_body,
    content = '', tokenize = 'trigram'
);
"#;

/// Phase 2: what the hook pipeline did. `orig_*` hold the message as
/// received when a stage changed it (the regular columns hold what was sent
/// on); `hooks_json` is the list of [`HookEvent`]s.
pub(crate) const MIGRATION_HOOKS: &str = r#"
ALTER TABLE flows ADD COLUMN orig_req_head BLOB;
ALTER TABLE flows ADD COLUMN orig_req_body_len INTEGER;
ALTER TABLE flows ADD COLUMN orig_req_body_hash TEXT;
ALTER TABLE flows ADD COLUMN orig_req_body_truncated INTEGER;
ALTER TABLE flows ADD COLUMN orig_resp_head BLOB;
ALTER TABLE flows ADD COLUMN orig_resp_body_len INTEGER;
ALTER TABLE flows ADD COLUMN orig_resp_body_hash TEXT;
ALTER TABLE flows ADD COLUMN orig_resp_body_truncated INTEGER;
ALTER TABLE flows ADD COLUMN hooks_json TEXT;
CREATE TABLE match_replace_rules (
    id          INTEGER PRIMARY KEY,
    position    INTEGER NOT NULL,
    rule_json   TEXT NOT NULL
);
"#;

/// Phase 2: decoded bodies for search. When undoing chunked framing or a
/// content coding changes a body, `*_decoded_len` is set and the decoded
/// body goes in the blob store too (`*_decoded_hash`, unset when empty);
/// `*_decoding` is the [`DecodeInfo`] as JSON. Body search and the full-text
/// index use the decoded body; the raw body stays what is shown and sent.
/// `decoded` is 0 for flows stored before this migration, until
/// [`Store::reindex_decoded`] has processed them.
pub(crate) const MIGRATION_DECODED: &str = r#"
ALTER TABLE flows ADD COLUMN req_decoded_len INTEGER;
ALTER TABLE flows ADD COLUMN req_decoded_hash TEXT;
ALTER TABLE flows ADD COLUMN req_decoding TEXT;
ALTER TABLE flows ADD COLUMN resp_decoded_len INTEGER;
ALTER TABLE flows ADD COLUMN resp_decoded_hash TEXT;
ALTER TABLE flows ADD COLUMN resp_decoding TEXT;
ALTER TABLE flows ADD COLUMN decoded INTEGER NOT NULL DEFAULT 0;
CREATE INDEX flows_not_decoded ON flows (id) WHERE decoded = 0;
"#;

/// HTTP/2 trailers (API workbench F1, needed for gRPC's `grpc-status`): the
/// trailing header block of each side as [`CapturedMessage::trailers`]
/// renders it, `NULL` when the message had none. They are not in the
/// full-text index; `req.trailers` and `resp.trailers` query them.
pub(crate) const TRAILERS_MIGRATION: &str = r#"
ALTER TABLE flows ADD COLUMN req_trailers BLOB;
ALTER TABLE flows ADD COLUMN resp_trailers BLOB;
"#;

/// One row of a flow listing. Text fields are cut to [`SUMMARY_TEXT_MAX`]
/// bytes; `truncated` says whether any was.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FlowSummary {
    pub id: i64,
    pub origin: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub target: String,
    pub status: Option<u16>,
    pub started_ms: i64,
    pub duration_ms: Option<i64>,
    /// Response media type.
    pub content_type: Option<String>,
    pub response_body_len: Option<u64>,
    pub error: Option<String>,
    pub truncated: bool,
    /// "HTTP/1.0", "HTTP/1.1" or "HTTP/2".
    pub http_version: String,
    /// The address connected to.
    pub ip: Option<String>,
    pub tls: bool,
    /// Request media type.
    pub request_content_type: Option<String>,
    pub request_body_len: u64,
    /// Milliseconds to the first response byte.
    pub ttfb_ms: Option<i64>,
    /// What sent it (see [`crate::FLOW_COMPONENTS`]), its job, identity
    /// and test case.
    pub component: Option<String>,
    pub job_id: Option<i64>,
    pub identity: Option<String>,
    pub test: Option<String>,
    /// The `<title>` of an HTML response (flows stored since it was kept).
    pub title: Option<String>,
    /// Response `Server` and `Location`, and the names of the cookies
    /// `Set-Cookie` sets.
    pub server: Option<String>,
    pub location: Option<String>,
    pub set_cookies: Option<String>,
    /// Set by the user: a colour name or `#rrggbb`, and a comment.
    pub highlight: Option<String>,
    pub comment: Option<String>,
    /// Set by the Highlighter's rules (shown when `highlight` is not set).
    pub auto_highlight: Option<String>,
    /// Ids of the Highlighter rules that matched.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extracts: Vec<String>,
    /// What in a page of a linked browser sent it (a function and its place
    /// in a script, a line of HTML), that page's address, and the browser
    /// tab, counted from 1 in each launch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab: Option<u32>,
    /// Who sent it: the caller of a tool, or for browser traffic the person
    /// whose proxy listener it came through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// Header values asked for with [`FlowReader::fill_headers`],
    /// by the name as asked (`Server`, `req:Authorization`); repeated
    /// headers joined with `, `. Absent headers are left out.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
    /// Where the flow stands in the order it was listed in, when that is a
    /// column's ([`FlowReader::query_sorted`]): rows order by this text,
    /// then by id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<String>,
}

/// A message as stored: the head, and a reference to the body blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredMessage {
    #[serde(skip)]
    pub head: Vec<u8>,
    /// Media type from the `Content-Type` header, lower case, without parameters.
    pub content_type: Option<String>,
    pub body_len: u64,
    /// SHA-256 of the body; `None` for an empty body.
    pub body_hash: Option<String>,
    /// The producer cut the body at its capture limit.
    pub body_truncated: bool,
    /// HTTP/2 trailers, rendered (empty: none).
    #[serde(skip)]
    pub trailers: Vec<u8>,
}

/// A stored flow without its bodies (see [`FlowReader::body`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlowRecord {
    pub id: FlowId,
    pub origin: Origin,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub http_version: HttpVersion,
    pub method: String,
    pub target: String,
    pub path: String,
    pub status: Option<u16>,
    pub started_ms: i64,
    pub ttfb_ms: Option<i64>,
    pub duration_ms: Option<i64>,
    pub tls: Option<TlsInfo>,
    pub error: Option<String>,
    pub request: StoredMessage,
    pub response: Option<StoredMessage>,
    /// The request as received, when a hook stage changed it.
    pub original_request: Option<StoredMessage>,
    /// The response as received, when a hook stage changed it.
    pub original_response: Option<StoredMessage>,
    /// What the hook pipeline did, in order.
    pub hooks: Vec<HookEvent>,
    /// Who sent it, or whose listener it came through.
    pub person: Option<String>,
}

/// Which page of results to return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// Only flows after this id in the listing order (keyset paging).
    pub after: Option<i64>,
    pub limit: usize,
    /// Oldest first instead of the default newest first.
    pub oldest_first: bool,
}

/// `target` up to the query string, with an absolute-form prefix
/// (`http://host:port`) removed.
pub fn path_of(target: &str) -> &str {
    let mut t = target;
    let lower = t.get(..8).unwrap_or(t).to_ascii_lowercase();
    if let Some(n) = ["http://", "https://"]
        .iter()
        .find(|p| lower.starts_with(*p))
        .map(|p| p.len())
    {
        t = &t[n..];
        t = t.find(['/', '?', '#']).map_or("/", |i| &t[i..]);
        if !t.starts_with('/') {
            t = "/";
        }
    }
    let end = t.find(['?', '#']).unwrap_or(t.len());
    &t[..end]
}

/// The first value of header `name` in a head, by a cheap line scan.
fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() > name.len()
            && line[name.len()] == b':'
            && line[..name.len()].eq_ignore_ascii_case(name.as_bytes())
        {
            return Some(line[name.len() + 1..].trim_ascii());
        }
    }
    None
}

/// Media type of a head's `Content-Type`, lower case, without parameters.
pub fn content_type(head: &[u8]) -> Option<String> {
    let v = header(head, "content-type")?;
    let essence = v.split(|b| *b == b';').next().unwrap_or(v).trim_ascii();
    (!essence.is_empty()).then(|| String::from_utf8_lossy(essence).to_ascii_lowercase())
}

fn is_text_type(ct: &str) -> bool {
    ct.starts_with("text/")
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
        || matches!(
            ct,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/x-www-form-urlencoded"
                | "application/graphql"
                | "application/x-ndjson"
                | "application/jsonl"
                | "application/csp-report"
        )
}

/// Whether a body goes into the full-text index: text-like content type (or
/// none, and the body is clean UTF-8), every coding undone, at most
/// [`FTS_BODY_MAX`]. `body` is the decoded body.
pub(crate) fn indexable(ct: Option<&str>, decoded: &Decoded) -> bool {
    let body = &decoded.body;
    if body.is_empty() || body.len() > FTS_BODY_MAX || !decoded.remaining.is_empty() {
        return false;
    }
    match ct {
        Some(ct) => is_text_type(ct),
        None => std::str::from_utf8(body).is_ok_and(|s| !s.contains('\0')),
    }
}

/// The body that search sees: chunked framing and content codings undone
/// as far as possible.
pub fn search_body(msg: &CapturedMessage, limits: &DecodeLimits) -> Decoded {
    decode_message(&msg.head, &msg.body, msg.body_truncated, limits)
}

/// The decoded-body columns of one message.
struct DecodedCols {
    len: Option<i64>,
    hash: Option<String>,
    info: Option<String>,
}

fn decoded_cols(blobs: &BlobStore, d: &Decoded) -> Result<DecodedCols, Error> {
    let info = d
        .noteworthy()
        .then(|| serde_json::to_string(&d.info()))
        .transpose()
        .map_err(|e| Error::internal(e.to_string()))?;
    if !d.changed() {
        return Ok(DecodedCols {
            len: None,
            hash: None,
            info,
        });
    }
    let hash = (!d.body.is_empty())
        .then(|| blobs.put(&d.body))
        .transpose()?;
    Ok(DecodedCols {
        len: Some(d.body.len() as i64),
        hash,
        info,
    })
}

struct Prepared<'a> {
    msg: &'a CapturedMessage,
    content_type: Option<String>,
    hash: Option<String>,
    text: Option<String>,
    decoded: DecodedCols,
}

fn prepare<'a>(
    blobs: &BlobStore,
    msg: &'a CapturedMessage,
    limits: &DecodeLimits,
) -> Result<Prepared<'a>, Error> {
    let content_type = content_type(&msg.head);
    let hash = if msg.body.is_empty() {
        None
    } else {
        Some(blobs.put(&msg.body)?)
    };
    let d = search_body(msg, limits);
    let text = indexable(content_type.as_deref(), &d)
        .then(|| String::from_utf8_lossy(&d.body).into_owned());
    Ok(Prepared {
        msg,
        content_type,
        hash,
        text,
        decoded: decoded_cols(blobs, &d)?,
    })
}

impl Store {
    /// Store a flow: bodies into the blob store first, then metadata, heads and
    /// index entries in one transaction.
    pub fn insert_flow(&mut self, f: &NewFlow) -> Result<FlowId, Error> {
        self.insert_flow_from(f, None)
    }

    /// [`insert_flow`](Self::insert_flow) for a flow of `source`. Both are
    /// stored in one step, so nobody sees the flow without its source, such
    /// as whose proxy listener it came through.
    pub fn insert_flow_from(
        &mut self,
        f: &NewFlow,
        source: Option<&FlowSource>,
    ) -> Result<FlowId, Error> {
        let blobs = self.blobs();
        let limits = self.decode_limits;
        let req = prepare(&blobs, &f.request, &limits)?;
        let resp = f
            .response
            .as_ref()
            .map(|m| prepare(&blobs, m, &limits))
            .transpose()?;
        fn original<'m>(
            blobs: &BlobStore,
            m: Option<&'m CapturedMessage>,
        ) -> Result<Option<(&'m CapturedMessage, Option<String>)>, Error> {
            m.map(|m| {
                let hash = (!m.body.is_empty())
                    .then(|| blobs.put(&m.body))
                    .transpose()?;
                Ok((m, hash))
            })
            .transpose()
        }
        let orig_req = original(&blobs, f.original_request.as_ref())?;
        let orig_resp = original(&blobs, f.original_response.as_ref())?;
        let hooks = (!f.hooks.is_empty())
            .then(|| serde_json::to_string(&f.hooks))
            .transpose()
            .map_err(|e| Error::internal(e.to_string()))?;
        let tls = f.tls.as_ref();
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO flows (origin, scheme, host, port, ip, http_version, method, target, path,
                status, started_ms, ttfb_ms, duration_ms, tls, tls_sni, tls_version, tls_cipher,
                tls_alpn, error, req_head, req_content_type, req_body_len, req_body_hash,
                req_body_truncated, req_body_indexed, has_response, resp_head, resp_content_type,
                resp_body_len, resp_body_hash, resp_body_truncated, resp_body_indexed,
                orig_req_head, orig_req_body_len, orig_req_body_hash, orig_req_body_truncated,
                orig_resp_head, orig_resp_body_len, orig_resp_body_hash, orig_resp_body_truncated,
                hooks_json, req_decoded_len, req_decoded_hash, req_decoding, resp_decoded_len,
                resp_decoded_hash, resp_decoding, decoded, title)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32,
                ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, 1, ?48)",
            params![
                f.origin.to_string(),
                f.scheme.as_str(),
                f.host,
                f.port,
                f.ip.map(|ip| ip.to_string()),
                f.http_version.as_str(),
                f.method,
                f.target,
                path_of(&f.target),
                f.status,
                f.started_ms,
                f.ttfb_ms,
                f.duration_ms,
                tls.is_some(),
                tls.and_then(|t| t.sni.as_deref()),
                tls.and_then(|t| t.version.as_deref()),
                tls.and_then(|t| t.cipher.as_deref()),
                tls.and_then(|t| t.alpn.as_deref()),
                f.error,
                req.msg.head,
                req.content_type,
                req.msg.body.len() as i64,
                req.hash,
                req.msg.body_truncated,
                req.text.is_some(),
                resp.is_some(),
                resp.as_ref().map(|r| &r.msg.head),
                resp.as_ref().and_then(|r| r.content_type.as_deref()),
                resp.as_ref().map_or(0, |r| r.msg.body.len() as i64),
                resp.as_ref().and_then(|r| r.hash.as_deref()),
                resp.as_ref().is_some_and(|r| r.msg.body_truncated),
                resp.as_ref().is_some_and(|r| r.text.is_some()),
                orig_req.as_ref().map(|(m, _)| &m.head),
                orig_req.as_ref().map(|(m, _)| m.body.len() as i64),
                orig_req.as_ref().and_then(|(_, h)| h.as_deref()),
                orig_req.as_ref().map(|(m, _)| m.body_truncated),
                orig_resp.as_ref().map(|(m, _)| &m.head),
                orig_resp.as_ref().map(|(m, _)| m.body.len() as i64),
                orig_resp.as_ref().and_then(|(_, h)| h.as_deref()),
                orig_resp.as_ref().map(|(m, _)| m.body_truncated),
                hooks,
                req.decoded.len,
                req.decoded.hash,
                req.decoded.info,
                resp.as_ref().and_then(|r| r.decoded.len),
                resp.as_ref().and_then(|r| r.decoded.hash.as_deref()),
                resp.as_ref().and_then(|r| r.decoded.info.as_deref()),
                resp.as_ref().and_then(|r| crate::marks::html_title(
                    r.content_type.as_deref(),
                    r.text.as_deref()?
                )),
            ],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        if f.origin == oxytalon_model::Origin::Proxy {
            tx.execute("UPDATE flows SET component = 'proxy' WHERE id = ?1", [id])
                .map_err(db_err)?;
        }
        let resp_trailers = f.response.as_ref().map_or(&[][..], |r| &r.trailers[..]);
        if !f.request.trailers.is_empty() || !resp_trailers.is_empty() {
            let blob = |b: &[u8]| (!b.is_empty()).then(|| b.to_vec());
            tx.execute(
                "UPDATE flows SET req_trailers = ?2, resp_trailers = ?3 WHERE id = ?1",
                params![id, blob(&f.request.trailers), blob(resp_trailers)],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "INSERT INTO flows_fts (rowid, host, target, req_head, resp_head, req_body, resp_body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                f.host,
                f.target,
                String::from_utf8_lossy(&f.request.head),
                resp.as_ref().map(|r| String::from_utf8_lossy(&r.msg.head)),
                req.text,
                resp.as_ref().and_then(|r| r.text.as_deref()),
            ],
        )
        .map_err(db_err)?;
        if let Some(source) = source {
            crate::logger::tag_flow(&tx, id, source)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(FlowId(id))
    }

    /// Decode the bodies of up to `max_flows` flows stored before decoded
    /// search existed (migration 5), oldest first, and update their
    /// decoded-body columns and full-text entries. Each call is one
    /// transaction and marks the flows it did, so it can be repeated until
    /// `remaining` is 0 and resumed after an interruption.
    pub fn reindex_decoded(&mut self, max_flows: usize) -> Result<ReindexProgress, Error> {
        let blobs = self.blobs();
        let limits = self.decode_limits;
        let tx = self.conn.transaction().map_err(db_err)?;
        let rows: Vec<OldRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, host, target, req_head, req_body_hash, req_body_truncated,
                        req_body_indexed, req_content_type, has_response, resp_head,
                        resp_body_hash, resp_body_truncated, resp_body_indexed, resp_content_type
                     FROM flows WHERE decoded = 0 ORDER BY id LIMIT ?1",
                )
                .map_err(db_err)?;
            stmt.query_map([max_flows as i64], |r| {
                Ok(OldRow {
                    id: r.get(0)?,
                    host: r.get(1)?,
                    target: r.get(2)?,
                    req: (r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?),
                    resp: if r.get::<_, bool>(8)? {
                        Some((r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?))
                    } else {
                        None
                    },
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?
        };
        let mut changed = 0;
        for row in &rows {
            // (raw message, old index text, new decoded columns, new index text)
            let side = |m: &OldMsg| -> Result<(String, Option<String>, DecodedCols, Option<String>), Error> {
                let (head, hash, truncated, indexed, ct) = m;
                let body = match hash {
                    Some(h) => blobs.get(h).map_err(|e| {
                        Error::internal(format!("flow {}: {}", row.id, e.message))
                    })?,
                    None => Vec::new(),
                };
                let old = indexed.then(|| String::from_utf8_lossy(&body).into_owned());
                let msg = CapturedMessage {
                    head: head.clone(),
                    body,
                    body_truncated: *truncated, trailers: Vec::new(),
};
                let d = search_body(&msg, &limits);
                let text = indexable(ct.as_deref(), &d)
                    .then(|| String::from_utf8_lossy(&d.body).into_owned());
                Ok((
                    String::from_utf8_lossy(head).into_owned(),
                    old,
                    decoded_cols(&blobs, &d)?,
                    text,
                ))
            };
            let req = side(&row.req)?;
            let resp = row.resp.as_ref().map(side).transpose()?;
            tx.execute(
                "UPDATE flows SET req_decoded_len = ?2, req_decoded_hash = ?3, req_decoding = ?4,
                    resp_decoded_len = ?5, resp_decoded_hash = ?6, resp_decoding = ?7,
                    req_body_indexed = ?8, resp_body_indexed = ?9, decoded = 1
                 WHERE id = ?1",
                params![
                    row.id,
                    req.2.len,
                    req.2.hash,
                    req.2.info,
                    resp.as_ref().and_then(|r| r.2.len),
                    resp.as_ref().and_then(|r| r.2.hash.as_deref()),
                    resp.as_ref().and_then(|r| r.2.info.as_deref()),
                    req.3.is_some(),
                    resp.as_ref().is_some_and(|r| r.3.is_some()),
                ],
            )
            .map_err(db_err)?;
            let resp_old = resp.as_ref().and_then(|r| r.1.as_deref());
            let resp_new = resp.as_ref().and_then(|r| r.3.as_deref());
            if req.1 == req.3 && resp_old == resp_new {
                continue;
            }
            changed += 1;
            // A contentless FTS5 row is removed by repeating exactly what was inserted.
            let resp_head = resp.as_ref().map(|r| r.0.as_str());
            tx.execute(
                "INSERT INTO flows_fts (flows_fts, rowid, host, target, req_head, resp_head,
                    req_body, resp_body) VALUES ('delete', ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    row.id, row.host, row.target, req.0, resp_head, req.1, resp_old
                ],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO flows_fts (rowid, host, target, req_head, resp_head, req_body,
                    resp_body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    row.id, row.host, row.target, req.0, resp_head, req.3, resp_new
                ],
            )
            .map_err(db_err)?;
        }
        let remaining: i64 = tx
            .query_row("SELECT count(*) FROM flows WHERE decoded = 0", [], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(ReindexProgress {
            processed: rows.len() as u64,
            reindexed: changed,
            remaining: remaining as u64,
        })
    }

    /// A read-only view of flows on its own connection, so long queries do
    /// not hold up writers (the database is in WAL mode).
    pub fn flow_reader(&self) -> Result<FlowReader, Error> {
        FlowReader::open_with(&self.dir, self.access.as_ref())
    }
}

/// The result of one [`Store::reindex_decoded`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReindexProgress {
    /// Flows decoded by this call.
    pub processed: u64,
    /// Of those, flows whose full-text entry changed.
    pub reindexed: u64,
    /// Flows still waiting.
    pub remaining: u64,
}

/// (head, body hash, truncated, indexed, content type) of a stored message.
type OldMsg = (Vec<u8>, Option<String>, bool, bool, Option<String>);

struct OldRow {
    id: i64,
    host: String,
    target: String,
    req: OldMsg,
    resp: Option<OldMsg>,
}

/// Reads and queries flows.
pub struct FlowReader {
    pub(crate) conn: Connection,
    blobs: BlobStore,
}

const SUMMARY_COLS: &str = concat!(
    "id, origin, scheme, host, port, method, path, target, status, \
    started_ms, duration_ms, resp_content_type, has_response, resp_body_len, error, http_version, \
    ip, tls, req_content_type, req_body_len, ttfb_ms, \
    COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END), job_id, identity, test, \
    title, highlight, comment, resp_head, auto_highlight, extracts, sent_by, page, tab, ",
    crate::people::person_sql!()
);
const N_SUMMARY: usize = 35;
/// The body hashes are those of the body search sees: the decoded body when
/// decoding changed it (NULL when that is empty), else the raw body.
const CONFIRM_COLS: &str = "req_head, resp_head, \
    CASE WHEN req_decoded_len IS NULL THEN req_body_hash ELSE req_decoded_hash END, \
    CASE WHEN resp_decoded_len IS NULL THEN resp_body_hash ELSE resp_decoded_hash END, \
    req_body_indexed, resp_body_indexed";

/// What to select for `c`: the summary, and what [`FlowReader::confirm`]
/// needs when SQL alone does not decide the query.
fn columns_of(c: &Compiled) -> String {
    if c.exact() {
        return SUMMARY_COLS.to_string();
    }
    let atoms: Vec<String> = c
        .atoms
        .iter()
        .map(|a| match a {
            Atom::Sql(s) => s.clone(),
            Atom::Contains { .. } => "NULL".into(),
            // A column regex reads its value from this slot; head/body
            // regexes read bytes in `confirm`, so select NULL.
            Atom::Regex { select, .. } => select.clone(),
        })
        .collect();
    format!("{SUMMARY_COLS}, {CONFIRM_COLS}, {}", atoms.join(", "))
}

/// Bind by index: a parameter can be absent from the final SQL (a byte
/// condition under NOT has no candidate filter), and `?N` keeps the rest
/// stable.
fn bind(stmt: &mut rusqlite::Statement<'_>, params: &[SqlValue]) -> Result<(), Error> {
    for (i, v) in params.iter().enumerate() {
        let name = format!("?{}", i + 1);
        if let Some(idx) = stmt.parameter_index(&name).map_err(db_err)? {
            stmt.raw_bind_parameter(idx, v).map_err(db_err)?;
        }
    }
    Ok(())
}

fn cut(s: String, truncated: &mut bool) -> String {
    if s.len() <= SUMMARY_TEXT_MAX {
        return s;
    }
    *truncated = true;
    let mut end = SUMMARY_TEXT_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn summary(r: &Row<'_>) -> rusqlite::Result<FlowSummary> {
    let mut truncated = false;
    let mut t = |s: String| cut(s, &mut truncated);
    let s = FlowSummary {
        id: r.get(0)?,
        origin: t(r.get(1)?),
        scheme: r.get(2)?,
        host: t(r.get(3)?),
        port: r.get(4)?,
        method: t(r.get(5)?),
        path: t(r.get(6)?),
        target: t(r.get(7)?),
        status: r.get(8)?,
        started_ms: r.get(9)?,
        duration_ms: r.get(10)?,
        content_type: r.get::<_, Option<String>>(11)?.map(&mut t),
        response_body_len: r.get::<_, bool>(12)?.then(|| len(r, 13)).transpose()?,
        error: r.get::<_, Option<String>>(14)?.map(&mut t),
        truncated: false,
        http_version: r.get(15)?,
        ip: r.get(16)?,
        tls: r.get(17)?,
        request_content_type: r.get::<_, Option<String>>(18)?.map(&mut t),
        request_body_len: len(r, 19)?,
        ttfb_ms: r.get(20)?,
        component: r.get(21)?,
        job_id: r.get(22)?,
        identity: r.get::<_, Option<String>>(23)?.map(&mut t),
        test: r.get::<_, Option<String>>(24)?.map(&mut t),
        title: r.get(25)?,
        highlight: r.get(26)?,
        comment: r.get::<_, Option<String>>(27)?.map(&mut t),
        auto_highlight: r.get(29)?,
        extracts: crate::highlight::extracts_ids(r.get::<_, Option<String>>(30)?.as_deref()),
        sent_by: r.get::<_, Option<String>>(31)?.map(&mut t),
        page: r.get::<_, Option<String>>(32)?.map(&mut t),
        tab: r.get(33)?,
        person: r.get::<_, Option<String>>(34)?.map(&mut t),
        ..Default::default()
    };
    let (server, location, set_cookies) = r
        .get::<_, Option<Vec<u8>>>(28)?
        .map(|h| crate::marks::listed_headers(&h))
        .unwrap_or_default();
    let mut t = |s: String| cut(s, &mut truncated);
    let (server, location, set_cookies) = (
        server.map(&mut t),
        location.map(&mut t),
        set_cookies.map(&mut t),
    );
    Ok(FlowSummary {
        truncated,
        server,
        location,
        set_cookies,
        ..s
    })
}

fn len(r: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    Ok(r.get::<_, i64>(i)?.max(0) as u64)
}

/// An `orig_*` message starting at column `i`, if one was stored.
fn original(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<StoredMessage>> {
    let Some(head) = r.get::<_, Option<Vec<u8>>>(i)? else {
        return Ok(None);
    };
    Ok(Some(StoredMessage {
        content_type: content_type(&head),
        head,
        body_len: r.get::<_, Option<i64>>(i + 1)?.unwrap_or(0).max(0) as u64,
        body_hash: r.get(i + 2)?,
        body_truncated: r.get::<_, Option<bool>>(i + 3)?.unwrap_or(false),
        trailers: Vec::new(),
    }))
}

fn parse_origin(s: &str) -> Origin {
    match s.split_once(':') {
        Some(("user", n)) => Origin::User(n.into()),
        Some(("agent", n)) => Origin::Agent(n.into()),
        _ if s == "system" => Origin::System,
        _ if s == "proxy" => Origin::Proxy,
        _ => Origin::User(s.into()),
    }
}

fn corrupt(what: &str, v: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        format!("stored {what} {v:?} is not valid").into(),
    )
}

impl FlowReader {
    /// Only [`Store::flow_reader`] makes one: the store knows the key.
    fn open_with(project: &Path, access: Option<&Access>) -> Result<Self, Error> {
        let conn = Connection::open_with_flags(
            access::data_file(project, access),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(db_err)?;
        access::start(&conn, access)?;
        conn.execute_batch("PRAGMA busy_timeout=5000;")
            .map_err(db_err)?;
        flow_sort::register(&conn).map_err(db_err)?;
        Ok(Self {
            conn,
            blobs: access::blobs(project, access),
        })
    }

    /// A body by its digest, checked against it.
    pub fn body(&self, hash: Option<&str>) -> Result<Vec<u8>, Error> {
        match hash {
            None => Ok(Vec::new()),
            Some(h) => self.blobs.get(h),
        }
    }

    /// How many flows `component` recorded since `since_ms` whose test
    /// starts with `test_prefix` (a workflow's flows are tested
    /// `<workflow> <step>`). Used for daily caps.
    pub fn count_component_flows(
        &self,
        component: &str,
        test_prefix: &str,
        since_ms: i64,
    ) -> Result<u64, Error> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM flows WHERE component = ?1 AND started_ms >= ?3 \
                 AND substr(COALESCE(test, ''), 1, length(?2)) = ?2",
                rusqlite::params![component, test_prefix, since_ms],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)
            .map_err(db_err)
    }

    /// Whether captured traffic names `host`: a flow that has an address, so
    /// the name was looked up already, or one that no agent recorded. An
    /// agent's import alone does not make a name known.
    pub fn knows_host(&self, host: &str) -> Result<bool, Error> {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM flows WHERE lower(host) = lower(?1) \
                 AND (ip IS NOT NULL OR origin NOT LIKE 'agent:%'))",
                [host],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// The flows whose text (host, target, heads and indexed bodies) holds
    /// `text`, in any case, newest first: `each` gets the id, the host and
    /// whether the flow is real traffic (as [`FlowReader::knows_host`] has
    /// it), and says whether to go on.
    pub fn flows_holding(
        &self,
        text: &str,
        mut each: impl FnMut(i64, &str, bool) -> bool,
    ) -> Result<(), Error> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT f.id, f.host, f.ip IS NOT NULL OR f.origin NOT LIKE 'agent:%'
                   FROM flows_fts x JOIN flows f ON f.id = x.rowid
                  WHERE x.flows_fts MATCH ?1 ORDER BY x.rowid DESC",
            )
            .map_err(db_err)?;
        let phrase = format!("\"{}\"", text.replace('"', "\"\""));
        let mut rows = st.query([phrase]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            let host: String = r.get(1).map_err(db_err)?;
            if !each(r.get(0).map_err(db_err)?, &host, r.get(2).map_err(db_err)?) {
                break;
            }
        }
        Ok(())
    }

    /// The component that sent a flow (`crawler`, `active`, ...), if tagged.
    pub fn flow_component(&self, id: i64) -> Result<Option<String>, Error> {
        self.conn
            .query_row("SELECT component FROM flows WHERE id = ?1", [id], |r| {
                r.get::<_, Option<String>>(0)
            })
            .map_err(db_err)
    }

    /// The successful answers with a body recorded for a path of a host: those
    /// asked for before `at_ms`, the last one first, then later ones.
    pub fn answers_near(
        &self,
        host: &str,
        path: &str,
        at_ms: i64,
        limit: usize,
    ) -> Result<Vec<i64>, Error> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT id FROM flows
                  WHERE lower(host) = lower(?1) AND path = ?2 AND method <> 'HEAD'
                    AND status BETWEEN 200 AND 299 AND resp_body_len > 0
                  ORDER BY started_ms > ?3, abs(started_ms - ?3), id DESC LIMIT ?4",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![host, path, at_ms, limit as i64], |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    pub fn flow(&self, id: i64) -> Result<FlowRecord, Error> {
        self.conn
            .query_row(
                concat!(
                    "SELECT id, origin, scheme, host, port, ip, http_version, method, target, path,
                    status, started_ms, ttfb_ms, duration_ms, tls, tls_sni, tls_version, tls_cipher,
                    tls_alpn, error, req_head, req_content_type, req_body_len, req_body_hash,
                    req_body_truncated, has_response, resp_head, resp_content_type, resp_body_len,
                    resp_body_hash, resp_body_truncated, orig_req_head, orig_req_body_len,
                    orig_req_body_hash, orig_req_body_truncated, orig_resp_head,
                    orig_resp_body_len, orig_resp_body_hash, orig_resp_body_truncated, hooks_json,
                    req_trailers, resp_trailers, ",
                    crate::people::person_sql!(),
                    " FROM flows WHERE id = ?1"
                ),
                [id],
                |r| {
                    let scheme: String = r.get(2)?;
                    let ip: Option<String> = r.get(5)?;
                    let version: String = r.get(6)?;
                    Ok(FlowRecord {
                        person: r.get(42)?,
                        id: FlowId(r.get(0)?),
                        origin: parse_origin(&r.get::<_, String>(1)?),
                        scheme: match scheme.as_str() {
                            "http" => Scheme::Http,
                            "https" => Scheme::Https,
                            _ => return Err(corrupt("scheme", &scheme)),
                        },
                        host: r.get(3)?,
                        port: r.get(4)?,
                        ip: ip
                            .map(|s| s.parse().map_err(|_| corrupt("ip", &s)))
                            .transpose()?,
                        http_version: match version.as_str() {
                            "HTTP/1.0" => HttpVersion::Http10,
                            "HTTP/1.1" => HttpVersion::Http11,
                            "HTTP/2" => HttpVersion::Http2,
                            _ => return Err(corrupt("http version", &version)),
                        },
                        method: r.get(7)?,
                        target: r.get(8)?,
                        path: r.get(9)?,
                        status: r.get(10)?,
                        started_ms: r.get(11)?,
                        ttfb_ms: r.get(12)?,
                        duration_ms: r.get(13)?,
                        tls: r
                            .get::<_, bool>(14)?
                            .then(|| {
                                Ok::<_, rusqlite::Error>(TlsInfo {
                                    sni: r.get(15)?,
                                    version: r.get(16)?,
                                    cipher: r.get(17)?,
                                    alpn: r.get(18)?,
                                })
                            })
                            .transpose()?,
                        error: r.get(19)?,
                        request: StoredMessage {
                            head: r.get(20)?,
                            content_type: r.get(21)?,
                            body_len: len(r, 22)?,
                            body_hash: r.get(23)?,
                            body_truncated: r.get(24)?,
                            trailers: r.get::<_, Option<Vec<u8>>>(40)?.unwrap_or_default(),
                        },
                        response: r
                            .get::<_, bool>(25)?
                            .then(|| {
                                Ok::<_, rusqlite::Error>(StoredMessage {
                                    head: r.get(26)?,
                                    content_type: r.get(27)?,
                                    body_len: len(r, 28)?,
                                    body_hash: r.get(29)?,
                                    body_truncated: r.get(30)?,
                                    trailers: r.get::<_, Option<Vec<u8>>>(41)?.unwrap_or_default(),
                                })
                            })
                            .transpose()?,
                        original_request: original(r, 31)?,
                        original_response: original(r, 35)?,
                        hooks: match r.get::<_, Option<String>>(39)? {
                            Some(j) => {
                                serde_json::from_str(&j).map_err(|_| corrupt("hooks", &j))?
                            }
                            None => Vec::new(),
                        },
                    })
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no flow with id {id}")))
    }

    /// Flows matching `q`, one page.
    pub fn query(&self, q: &Query, page: Page) -> Result<Vec<FlowSummary>, Error> {
        let c = query::compile(q)?;
        self.run(&c, page, None)
    }

    /// Flows matching `q`, one page, in the order of `sort` (`page.after`
    /// goes on after that flow, `page.oldest_first` puts the smallest value
    /// first); each row has its [`FlowSummary::sort_key`].
    pub fn query_sorted(
        &self,
        q: &Query,
        page: Page,
        sort: &FlowSort,
    ) -> Result<Vec<FlowSummary>, Error> {
        let c = query::compile(q)?;
        self.run_sorted(&c, page, sort)
    }

    /// Give rows listed by id the key they have in the order of `sort`.
    pub fn fill_sort_keys(&self, rows: &mut [FlowSummary], sort: &FlowSort) -> Result<(), Error> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {} FROM flows WHERE id = ?1", sort.sql()))
            .map_err(db_err)?;
        for row in rows {
            let key = st.query_row([row.id], |r| r.get(0)).map_err(db_err)?;
            row.sort_key = Some(flow_sort::key_text(key));
        }
        Ok(())
    }

    /// Give each row the values of the headers `names` lists (see
    /// [`crate::marks::check_header_names`]).
    pub fn fill_headers(&self, rows: &mut [FlowSummary], names: &[String]) -> Result<(), Error> {
        let names = crate::marks::check_header_names(names)?;
        if names.is_empty() || rows.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = rows.iter().map(|r| r.id.to_string()).collect();
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT id, req_head, resp_head FROM flows WHERE id IN ({})",
                ids.join(",")
            ))
            .map_err(db_err)?;
        let heads: HashMap<i64, (Vec<u8>, Option<Vec<u8>>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        for row in rows {
            let Some((req, resp)) = heads.get(&row.id) else {
                continue;
            };
            for (asked, request, name) in &names {
                let head = if *request { Some(req) } else { resp.as_ref() };
                if let Some(v) = head.and_then(|h| crate::marks::header_values(h, name)) {
                    let mut truncated = false;
                    let v = cut(v, &mut truncated);
                    row.truncated |= truncated;
                    row.headers.insert(asked.clone(), v);
                }
            }
        }
        Ok(())
    }

    /// Whether flow `id` matches `q` (for filtered live tails).
    pub fn matches(&self, q: &Query, id: i64) -> Result<bool, Error> {
        let c = query::compile(q)?;
        let page = Page {
            after: None,
            limit: 1,
            oldest_first: false,
        };
        Ok(!self.run(&c, page, Some(id))?.is_empty())
    }

    /// Whether flow `id` matches an already compiled query.
    pub(crate) fn matches_compiled(&self, c: &Compiled, id: i64) -> Result<bool, Error> {
        let page = Page {
            after: None,
            limit: 1,
            oldest_first: false,
        };
        Ok(!self.run(c, page, Some(id))?.is_empty())
    }

    fn run(&self, c: &Compiled, page: Page, only: Option<i64>) -> Result<Vec<FlowSummary>, Error> {
        if page.limit == 0 {
            return Ok(Vec::new());
        }
        let mut params = c.params.clone();
        let mut param = |v: SqlValue| {
            params.push(v);
            format!("?{}", params.len())
        };
        let mut filter = c.candidates();
        if let Some(after) = page.after {
            let op = if page.oldest_first { ">" } else { "<" };
            filter = format!("{filter} AND id {op} {}", param(SqlValue::Integer(after)));
        }
        if let Some(id) = only {
            filter = format!("{filter} AND id = {}", param(SqlValue::Integer(id)));
        }
        let order = if page.oldest_first { "ASC" } else { "DESC" };
        let exact = c.exact();
        let limit = if exact {
            format!("LIMIT {}", param(SqlValue::Integer(page.limit as i64)))
        } else {
            // Candidates stream in order; each is confirmed until the page is full.
            String::new()
        };
        let sql = format!(
            "SELECT {} FROM flows WHERE {filter} ORDER BY id {order} {limit}",
            columns_of(c)
        );
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        bind(&mut stmt, &params)?;
        let engines = c.regex_engines()?;
        let mut rows = stmt.raw_query();
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(db_err)? {
            if !exact && !self.confirm(c, r, &engines)? {
                continue;
            }
            out.push(summary(r).map_err(db_err)?);
            if out.len() >= page.limit {
                break;
            }
        }
        Ok(out)
    }

    fn run_sorted(
        &self,
        c: &Compiled,
        page: Page,
        sort: &FlowSort,
    ) -> Result<Vec<FlowSummary>, Error> {
        if page.limit == 0 {
            return Ok(Vec::new());
        }
        let exact = c.exact();
        let key = sort.sql();
        let (op, dir) = if page.oldest_first {
            (">", "ASC")
        } else {
            ("<", "DESC")
        };
        // The ids alone are sorted, so heads never go through the sorter;
        // each row is read (and confirmed) by its id, until the page is full.
        let mut params = c.params.clone();
        let mut filter = c.candidates();
        if let Some(after) = page.after {
            params.push(SqlValue::Integer(after));
            let n = params.len();
            filter = format!(
                "{filter} AND ({key}, id) {op} ((SELECT {key} FROM flows WHERE id = ?{n}), ?{n})"
            );
        }
        let limit = if exact {
            params.push(SqlValue::Integer(page.limit as i64));
            format!("LIMIT ?{}", params.len())
        } else {
            String::new()
        };
        let mut order = self
            .conn
            .prepare(&format!(
                "SELECT id, {key} FROM flows WHERE {filter} ORDER BY 2 {dir}, 1 {dir} {limit}"
            ))
            .map_err(db_err)?;
        bind(&mut order, &params)?;

        let mut params = c.params.clone();
        params.push(SqlValue::Null);
        let id_param = params.len();
        let mut one = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM flows WHERE id = ?{id_param}",
                columns_of(c)
            ))
            .map_err(db_err)?;
        let engines = c.regex_engines()?;
        let mut out = Vec::new();
        let mut ids = order.raw_query();
        while let Some(r) = ids.next().map_err(db_err)? {
            let id: i64 = r.get(0).map_err(db_err)?;
            let key: SqlValue = r.get(1).map_err(db_err)?;
            params[id_param - 1] = SqlValue::Integer(id);
            bind(&mut one, &params)?;
            let mut rows = one.raw_query();
            let Some(row) = rows.next().map_err(db_err)? else {
                continue;
            };
            if !exact && !self.confirm(c, row, &engines)? {
                continue;
            }
            let mut f = summary(row).map_err(db_err)?;
            f.sort_key = Some(flow_sort::key_text(key));
            out.push(f);
            if out.len() >= page.limit {
                break;
            }
        }
        Ok(out)
    }

    /// Evaluate the whole query on one candidate row, reading bodies as needed.
    /// `engines` holds the compiled regex for each `Atom::Regex` (see
    /// [`Compiled::regex_engines`]).
    fn confirm(
        &self,
        c: &Compiled,
        r: &Row<'_>,
        engines: &[Option<ReEngine>],
    ) -> Result<bool, Error> {
        let mut bodies: HashMap<Side, Vec<u8>> = HashMap::new();
        let side_ix = |s: Side| match s {
            Side::Request => 0,
            Side::Response => 1,
        };
        // Decode a side's body into the cache if not already there.
        let ensure_body = |bodies: &mut HashMap<Side, Vec<u8>>, side: Side| -> Result<(), Error> {
            if let Entry::Vacant(e) = bodies.entry(side) {
                let hash: Option<String> = r.get(N_SUMMARY + 2 + side_ix(side)).map_err(db_err)?;
                // A body whose blob is gone (removed by hand or by an
                // anti-virus scanner) reads as empty: one lost blob must not
                // fail every query that looks at bodies.
                let body = self.body(hash.as_deref()).unwrap_or_else(|e| {
                    let id: i64 = r.get(0).unwrap_or_default();
                    tracing::warn!(flow = id, error = %e.message, "body unreadable; searched as empty");
                    Vec::new()
                });
                e.insert(body);
            }
            Ok(())
        };
        c.eval(&mut |i| match &c.atoms[i] {
            Atom::Sql(_) => r.get::<_, bool>(N_SUMMARY + 6 + i).map_err(db_err),
            Atom::Contains { bytes, needle, .. } => {
                let (side, text_only) = match *bytes {
                    Bytes::Head(s) => {
                        let head: Option<Vec<u8>> =
                            r.get(N_SUMMARY + side_ix(s)).map_err(db_err)?;
                        return Ok(query::contains_ci(&head.unwrap_or_default(), needle));
                    }
                    Bytes::Body(s) => (s, false),
                    Bytes::TextBody(s) => (s, true),
                };
                if text_only
                    && !r
                        .get::<_, bool>(N_SUMMARY + 4 + side_ix(side))
                        .map_err(db_err)?
                {
                    return Ok(false);
                }
                ensure_body(&mut bodies, side)?;
                Ok(query::contains_ci(&bodies[&side], needle))
            }
            Atom::Regex { source, .. } => {
                let re = engines[i]
                    .as_ref()
                    .expect("a regex engine for a Regex atom");
                match (source, re) {
                    (ReSource::Column, ReEngine::Text(re)) => {
                        let val: Option<String> = r.get(N_SUMMARY + 6 + i).map_err(db_err)?;
                        Ok(val.is_some_and(|s| re.is_match(&s)))
                    }
                    (ReSource::Head(s), ReEngine::Bytes(re)) => {
                        let head: Option<Vec<u8>> =
                            r.get(N_SUMMARY + side_ix(*s)).map_err(db_err)?;
                        Ok(re.is_match(&head.unwrap_or_default()))
                    }
                    (ReSource::Body(s), ReEngine::Bytes(re)) => {
                        ensure_body(&mut bodies, *s)?;
                        Ok(re.is_match(&bodies[s]))
                    }
                    _ => Ok(false),
                }
            }
        })
    }
}

impl FlowReader {
    /// Request targets (`/path?query`) recorded on `host:port` that were
    /// answered with something other than 404 or 410, newest first, without
    /// repeats or content discovery's own requests: names for discovery to
    /// try.
    pub fn targets_on(&self, host: &str, port: u16, limit: usize) -> Result<Vec<String>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT target FROM flows
                 WHERE lower(host) = lower(?1) AND port = ?2 AND status IS NOT NULL
                   AND status NOT IN (404, 410) AND COALESCE(component, '') <> 'discover'
                 GROUP BY target ORDER BY MAX(id) DESC LIMIT ?3",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![host, port, limit as i64], |r| r.get(0))
            .map_err(db_err)?;
        rows.collect::<Result<Vec<String>, _>>().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DB_FILE;
    use crate::blob::digest;

    fn msg(head: &str, body: &[u8]) -> CapturedMessage {
        CapturedMessage {
            head: head.as_bytes().to_vec(),
            body: body.to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }
    }

    fn flow(host: &str, target: &str, status: Option<u16>, resp: Option<(&str, &[u8])>) -> NewFlow {
        NewFlow {
            origin: Origin::User("tester".into()),
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
            ip: Some("93.184.216.34".parse().unwrap()),
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: target.into(),
            request: msg(
                &format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nCookie: session=abc\r\n\r\n"),
                b"",
            ),
            status,
            response: resp.map(|(ct, body)| {
                msg(
                    &format!(
                        "HTTP/1.1 {} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                        status.unwrap_or(200),
                        body.len()
                    ),
                    body,
                )
            }),
            started_ms: 1_700_000_000_000,
            ttfb_ms: Some(5),
            duration_ms: Some(9),
            tls: Some(TlsInfo {
                sni: Some(host.into()),
                version: Some("TLSv1_3".into()),
                cipher: None,
                alpn: Some("http/1.1".into()),
            }),
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        (dir, s)
    }

    /// Every page of `q` in the order of `sort`, `size` rows at a time.
    fn sorted(s: &Store, q: &str, sort: &str, asc: bool, size: usize) -> Vec<FlowSummary> {
        let reader = s.flow_reader().unwrap();
        let (q, sort) = (
            Query::parse(q).unwrap(),
            FlowSort::parse(sort).unwrap().unwrap(),
        );
        let mut out: Vec<FlowSummary> = Vec::new();
        loop {
            let page = Page {
                after: out.last().map(|f| f.id),
                limit: size,
                oldest_first: asc,
            };
            let rows = reader.query_sorted(&q, page, &sort).unwrap();
            let full = rows.len() == size;
            out.extend(rows);
            if !full {
                return out;
            }
        }
    }

    #[test]
    fn a_flow_is_never_stored_without_its_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let f = flow("a.test", "/", Some(200), None);
        let toms = FlowSource::new("").person(Some("tom"));
        let id = s.insert_flow_from(&f, Some(&toms)).unwrap().0;
        let person = |s: &Store| -> Vec<(i64, Option<String>)> {
            let mut q = s.conn.prepare("SELECT id, person FROM flows").unwrap();
            let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.map(Result::unwrap).collect()
        };
        assert_eq!(person(&s), [(id, Some("tom".to_string()))]);
        // Where the source cannot be stored, neither is the flow.
        s.conn
            .execute_batch(
                "CREATE TEMP TRIGGER no BEFORE UPDATE OF person ON flows
                 BEGIN SELECT RAISE(ABORT, 'no'); END",
            )
            .unwrap();
        assert!(s.insert_flow_from(&f, Some(&toms)).is_err());
        assert_eq!(person(&s).len(), 1);
    }

    #[test]
    fn flows_list_in_the_order_of_a_column() {
        let (_dir, mut s) = store();
        for (host, target, status, body) in [
            ("b.test", "/a.js?x=1&y=2", Some(200), &b"0123456789"[..]),
            ("A.test", "/z", Some(404), b"hit"),
            ("a.test", "/b.css", None, b""),
            ("c.test", "/a.js?x=1", Some(200), b"hit"),
            ("a.test", "/c", Some(500), b"a longer hit"),
        ] {
            let resp = status.map(|_| ("text/plain", body));
            s.insert_flow(&flow(host, target, status, resp)).unwrap();
        }
        let ids = |q: &str, sort: &str, asc: bool| {
            let all = sorted(&s, q, sort, asc, 100);
            // Pages of any size give the same list, each flow once.
            for size in [1, 2, 3] {
                assert_eq!(sorted(&s, q, sort, asc, size), all, "{sort} by {size}");
            }
            // The keys say where a row goes.
            assert!(all.windows(2).all(|w| {
                let key = |f: &FlowSummary| (f.sort_key.clone().unwrap(), f.id);
                (key(&w[0]) < key(&w[1])) == asc
            }));
            all.iter().map(|f| f.id).collect::<Vec<_>>()
        };
        // Equal values order by id; a missing one comes first.
        assert_eq!(ids("", "status", true), [3, 1, 4, 2, 5]);
        assert_eq!(ids("", "status", false), [5, 2, 4, 1, 3]);
        assert_eq!(ids("", "host", true), [2, 3, 5, 1, 4]);
        assert_eq!(ids("", "length", true), [3, 2, 4, 1, 5]);
        assert_eq!(ids("", "ext", true), [2, 5, 3, 1, 4]);
        assert_eq!(ids("", "params", false), [1, 4, 5, 3, 2]);
        assert_eq!(ids("", "path", true), [4, 1, 3, 5, 2]);
        assert_eq!(ids("", "resp:content-length", true), [3, 1, 5, 2, 4]);
        // Under a filter SQL decides, and one that reads the bodies.
        assert_eq!(ids("status>=400", "host", false), [5, 2]);
        assert_eq!(ids("resp.body~~\"hit$\"", "length", false), [5, 4, 2]);
        for c in crate::FLOW_SORT_COLUMNS.iter().filter(|c| **c != "id") {
            assert_eq!(ids("", c, true).len(), 5, "{c}");
        }

        // A list by id with the keys, to place new flows in a sorted one.
        let reader = s.flow_reader().unwrap();
        let sort = FlowSort::parse("host").unwrap().unwrap();
        let mut rows = reader.query(&Query::parse("").unwrap(), ALL).unwrap();
        reader.fill_sort_keys(&mut rows, &sort).unwrap();
        for f in sorted(&s, "", "host", true, 100) {
            let same = rows.iter().find(|r| r.id == f.id).unwrap();
            assert_eq!(same.sort_key, f.sort_key);
        }
    }

    const ALL: Page = Page {
        after: None,
        limit: 1000,
        oldest_first: true,
    };

    fn ids(r: &FlowReader, q: &str) -> Vec<i64> {
        let q = Query::parse(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        r.query(&q, ALL)
            .unwrap_or_else(|e| panic!("{e}"))
            .into_iter()
            .map(|f| f.id)
            .collect()
    }

    #[test]
    fn round_trip() {
        let (dir, mut s) = store();
        let mut f = flow(
            "API.acme.test",
            "/v1/users?id=1",
            Some(200),
            Some(("application/json; charset=utf-8", b"{\"ok\":true}")),
        );
        f.request.body = vec![0, 159, 146, 150, 255];
        f.request.body_truncated = true;
        f.ip = Some("::1".parse().unwrap());
        f.http_version = HttpVersion::Http2;
        f.origin = Origin::Agent("recon:1".into());
        let id = s.insert_flow(&f).unwrap();
        let r = s.flow_reader().unwrap();
        let got = r.flow(id.0).unwrap();
        assert_eq!(got.origin, f.origin);
        assert_eq!(got.ip, f.ip);
        assert_eq!(got.http_version, HttpVersion::Http2);
        assert_eq!(got.path, "/v1/users");
        assert_eq!(got.tls, f.tls);
        assert_eq!(got.request.head, f.request.head);
        assert!(got.request.body_truncated);
        assert_eq!(
            got.request.body_hash.as_deref(),
            Some(digest(&f.request.body).as_str())
        );
        assert_eq!(
            r.body(got.request.body_hash.as_deref()).unwrap(),
            f.request.body
        );
        let resp = got.response.unwrap();
        assert_eq!(resp.content_type.as_deref(), Some("application/json"));
        assert_eq!(resp.head, f.response.as_ref().unwrap().head);
        assert_eq!(r.body(resp.body_hash.as_deref()).unwrap(), b"{\"ok\":true}");
        assert_eq!(r.flow(99).unwrap_err().code, ErrorCode::NotFound);

        // No response, no TLS, empty bodies: no blobs.
        let mut f2 = flow("a.test", "http://a.test:8080", None, None);
        f2.tls = None;
        f2.error = Some("connection refused".into());
        let id2 = s.insert_flow(&f2).unwrap();
        let got = r.flow(id2.0).unwrap();
        assert!(got.response.is_none() && got.tls.is_none());
        assert_eq!(got.path, "/");
        assert_eq!(got.request.body_hash, None);
        drop(r);
        drop(s);
        // Reopening keeps everything.
        let s = Store::open(dir.path()).unwrap();
        let r = s.flow_reader().unwrap();
        let list = r.query(&Query::all(), ALL).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].content_type.as_deref(), Some("application/json"));
        assert_eq!(list[0].response_body_len, Some(11));
        assert_eq!(list[1].response_body_len, None);
        assert_eq!(list[1].error.as_deref(), Some("connection refused"));
    }

    #[test]
    fn original_messages_and_hooks_round_trip() {
        let (_dir, mut s) = store();
        let mut f = flow("a.test", "/", Some(200), Some(("text/plain", b"sent")));
        f.original_request = Some(msg(
            "GET /orig HTTP/1.1\r\nContent-Type: text/x\r\n\r\n",
            b"orig",
        ));
        f.hooks = vec![HookEvent {
            stage: "intercept".into(),
            action: "forwarded_edited".into(),
            direction: "request".into(),
            actor: Some(Origin::User("t".into())),
            detail: None,
        }];
        let id = s.insert_flow(&f).unwrap();
        let plain = s.insert_flow(&flow("a.test", "/", None, None)).unwrap();
        let r = s.flow_reader().unwrap();
        let got = r.flow(id.0).unwrap();
        let orig = got.original_request.unwrap();
        assert_eq!(orig.head, f.original_request.as_ref().unwrap().head);
        assert_eq!(orig.content_type.as_deref(), Some("text/x"));
        assert_eq!(r.body(orig.body_hash.as_deref()).unwrap(), b"orig");
        assert_eq!(orig.body_len, 4);
        assert!(got.original_response.is_none());
        assert_eq!(got.hooks, f.hooks);
        let got = r.flow(plain.0).unwrap();
        assert!(got.original_request.is_none() && got.hooks.is_empty());
    }

    #[test]
    fn http2_trailers_round_trip_and_are_queryable() {
        let (_dir, mut s) = store();
        let mut f = flow(
            "grpc.test",
            "/pkg.Svc/Call",
            Some(200),
            Some(("application/grpc", b"\0")),
        );
        f.http_version = HttpVersion::Http2;
        f.request.trailers = b"x-req: 1\r\n\r\n".to_vec();
        f.response.as_mut().unwrap().trailers =
            b"grpc-status: 7\r\ngrpc-message: Permission Denied\r\n\r\n".to_vec();
        let id = s.insert_flow(&f).unwrap();
        let plain = flow("grpc.test", "/plain", Some(200), Some(("text/plain", b"x")));
        let plain_id = s.insert_flow(&plain).unwrap();
        let r = s.flow_reader().unwrap();
        let got = r.flow(id.0).unwrap();
        assert_eq!(got.request.trailers, f.request.trailers);
        assert_eq!(
            got.response.unwrap().trailers,
            f.response.as_ref().unwrap().trailers
        );
        let got = r.flow(plain_id.0).unwrap();
        assert!(got.request.trailers.is_empty());
        assert!(got.response.unwrap().trailers.is_empty());

        for (q, want) in [
            ("resp.trailers~\"grpc-status: 7\"", vec![id.0]),
            ("resp.trailers~~\"(?i)permission denied\"", vec![id.0]),
            ("req.trailers~x-req", vec![id.0]),
            ("resp.trailers!~\"grpc-status: 7\"", vec![plain_id.0]),
            ("resp.trailers~\"grpc-status: 0\"", vec![]),
        ] {
            let q = Query::parse(q).unwrap();
            let ids: Vec<i64> = r
                .query(
                    &q,
                    Page {
                        after: None,
                        limit: 100,
                        oldest_first: true,
                    },
                )
                .unwrap()
                .iter()
                .map(|f| f.id)
                .collect();
            let mut ids = ids;
            ids.sort();
            assert_eq!(ids, want, "{q:?}");
            // The proxy's in-memory matching says the same.
            assert_eq!(q.matches_flow(None, &f), want.contains(&id.0), "{q:?}");
            assert_eq!(
                q.matches_flow(None, &plain),
                want.contains(&plain_id.0),
                "{q:?}"
            );
        }
    }

    #[test]
    fn identical_bodies_share_one_blob() {
        let (dir, mut s) = store();
        let body = b"<html>same page</html>";
        s.insert_flow(&flow("a.test", "/1", Some(200), Some(("text/html", body))))
            .unwrap();
        s.insert_flow(&flow("b.test", "/2", Some(200), Some(("text/html", body))))
            .unwrap();
        let files: Vec<_> = walk(&dir.path().join("blobs"));
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].ends_with(digest(body)));
    }

    fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
        let mut out = vec![];
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn a_corrupt_or_missing_blob_is_an_error_but_queries_go_on() {
        let (dir, mut s) = store();
        let body = b"stack trace: at com.acme.Foo";
        let id = s
            .insert_flow(&flow("a.test", "/", Some(500), Some(("text/plain", body))))
            .unwrap();
        let path = walk(&dir.path().join("blobs")).pop().unwrap();
        // A second flow whose body is intact.
        s.insert_flow(&flow(
            "a.test",
            "/b",
            Some(500),
            Some(("text/plain", b"another stack trace here")),
        ))
        .unwrap();
        let r = s.flow_reader().unwrap();
        let mut raw = std::fs::read(&path).unwrap();
        let n = raw.len();
        raw[n - 6] ^= 0xff;
        std::fs::write(&path, &raw).unwrap();
        let hash = r.flow(id.0).unwrap().response.unwrap().body_hash;
        assert_eq!(
            r.body(hash.as_deref()).unwrap_err().code,
            ErrorCode::Internal
        );
        // A query that reads bodies skips the unreadable one (searched as
        // empty) and still finds the others.
        assert_eq!(ids(&r, "resp.body~\"stack trace\""), [2]);
        std::fs::remove_file(&path).unwrap();
        assert!(
            r.body(hash.as_deref())
                .unwrap_err()
                .message
                .contains("missing")
        );
        assert_eq!(ids(&r, "resp.body~\"stack trace\""), [2]);
        assert_eq!(ids(&r, "NOT resp.body~\"stack trace\" AND status=500"), [1]);
        // Metadata-only queries still work.
        assert_eq!(ids(&r, "status=500"), [1, 2]);
    }

    #[test]
    fn migrates_a_phase_0_database() {
        let dir = tempfile::tempdir().unwrap();
        {
            let conn = Connection::open(dir.path().join(DB_FILE)).unwrap();
            conn.execute_batch(crate::MIGRATIONS[0]).unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
            conn.execute(
                "INSERT INTO engagements (created_ms, name, scope_json, created_by) VALUES (1, 'old', '{\"allow\":[{\"host\":\"a.test\"}]}', 'user:x')",
                [],
            )
            .unwrap();
        }
        let mut s = Store::open(dir.path()).unwrap();
        let v: i64 = s
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v as usize, crate::MIGRATIONS.len());
        assert_eq!(s.current_engagement().unwrap().unwrap().name, "old");
        // Triggers from migration 1 still hold.
        assert!(s.conn.execute("DELETE FROM engagements", []).is_err());
        s.insert_flow(&flow("a.test", "/", Some(200), None))
            .unwrap();
        assert_eq!(ids(&s.flow_reader().unwrap(), "host:a.test"), [1]);
    }

    #[test]
    fn fts5_trigram_is_available() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE t USING fts5(x, tokenize='trigram'); INSERT INTO t VALUES ('Hello World');",
        )
        .unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM t WHERE t MATCH '\"LO WOR\"'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    fn corpus() -> (tempfile::TempDir, Store) {
        let (dir, mut s) = store();
        for f in &corpus_flows() {
            s.insert_flow(f).unwrap();
        }
        (dir, s)
    }

    fn corpus_flows() -> Vec<NewFlow> {
        let big = {
            let mut b = vec![b'x'; FTS_BODY_MAX + 10];
            b.extend_from_slice(b"needle-in-big");
            b
        };
        let flows = vec![
            // 1
            flow(
                "api.acme.test",
                "/login?next=/",
                Some(200),
                Some(("text/html", b"<h1>Welcome</h1>")),
            ),
            // 2
            flow(
                "api.acme.test",
                "/v1/err",
                Some(500),
                Some(("application/json", b"{\"e\":\"Stack Trace: NullPointer\"}")),
            ),
            // 3: binary body containing the phrase: only found by resp.body~, not by a bare word
            flow(
                "cdn.acme.test",
                "/img.png",
                Some(200),
                Some(("image/png", b"\x89PNG\x00stack trace\xff")),
            ),
            // 4: big text body, beyond the index cap
            flow(
                "www.acme.test",
                "/big",
                Some(200),
                Some(("text/plain", &big)),
            ),
            // 5: no response
            {
                let mut f = flow("db.internal", "/q?a=50%25_off", None, None);
                f.error = Some("Timeout after 30s".into());
                f.method = "POST".into();
                f.port = 8443;
                f
            },
            // 6: quotes and SQL in host and target
            flow(
                "o'brien.test",
                "/a\"b'; DROP TABLE flows; --",
                Some(404),
                Some(("text/plain", b"it's 100% _done_")),
            ),
        ];
        flows
    }

    /// The in-memory evaluator used by the hook pipeline gives the same
    /// answers as the SQL compiler.
    #[test]
    fn in_memory_evaluation_agrees_with_sql() {
        let (_dir, s) = corpus();
        let r = s.flow_reader().unwrap();
        let mut flows = corpus_flows();
        // 7: a JSON request body, no Content-Type on the response, IPv6.
        let mut f = flow(
            "API.Acme.test",
            "http://api.acme.test:8080/x?q=[a]*b",
            Some(302),
            Some(("", b"plain words here")),
        );
        f.request.body = b"{\"user\":\"Admin\"}".to_vec();
        f.request.head = b"POST /x HTTP/1.1\r\nContent-Type: application/json\r\n\r\n".to_vec();
        f.ip = Some("::1".parse().unwrap());
        f.origin = Origin::Agent("recon".into());
        f.scheme = Scheme::Http;
        f.response.as_mut().unwrap().head = b"HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n".to_vec();
        flows.push(f);
        // 8: no ip, gzip-encoded text response (never indexed).
        let mut f = flow(
            "gz.test",
            "/",
            Some(200),
            Some(("text/html", b"zipped words")),
        );
        f.ip = None;
        f.response.as_mut().unwrap().head =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n"
                .to_vec();
        flows.push(f);
        // 9: a gzip response that decodes; 10: chunked, the word split
        // across chunks; 11: br in a chunked response.
        let mut f = flow("gz.test", "/ok", Some(200), Some(("text/html", b"")));
        let m = f.response.as_mut().unwrap();
        m.head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n"
            .to_vec();
        m.body = oxytalon_http::stored::gzip(b"<p>secret password here</p>");
        flows.push(f);
        let mut f = flow("ch.test", "/", Some(200), Some(("text/plain", b"")));
        let m = f.response.as_mut().unwrap();
        m.head =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        m.body = b"4\r\npass\r\n4\r\nword\r\n0\r\n\r\n".to_vec();
        flows.push(f);
        let mut f = flow("br.test", "/", Some(200), Some(("application/json", b"")));
        let m = f.response.as_mut().unwrap();
        m.head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
        let br = oxytalon_http::stored::brotli(b"{\"token\":\"Brotli-Token\"}");
        m.body = format!("{:x}\r\n", br.len()).into_bytes();
        m.body.extend_from_slice(&br);
        m.body.extend_from_slice(b"\r\n0\r\n\r\n");
        flows.push(f);
        let mut s = s;
        for f in &flows[6..] {
            s.insert_flow(f).unwrap();
        }
        let queries = [
            "",
            "id=3",
            "id!=3",
            "id>=5 AND id<8",
            "host:api.acme.test",
            "host:API.ACME.TEST",
            "host:*.acme.test",
            "host:*acme*",
            "host:*.test",
            "host:a*e*t",
            "host:*cme.t*",
            "host=*.acme.test",
            "host~ACME",
            "host!~acme",
            "status>=500",
            "status>200",
            "status<300",
            "status<=200",
            "status:404",
            "status=302",
            "status!=200",
            "NOT status=200",
            "port=8443",
            "port!=443",
            "method:POST",
            "method:post",
            "method~pos",
            "scheme:HTTPS",
            "scheme=http",
            "path:/login",
            "path=/q",
            "path=/x",
            "path:/x?*",
            "path~\"\"",
            "target~next=",
            "target:*[a]*",
            "target:*?q=*",
            "target~\"%_\"",
            "origin:user:tester",
            "person:tester",
            "person:TESTER",
            "person~test",
            "person=\"\"",
            "person!~x",
            "NOT person:tester",
            "origin:agent:*",
            "origin=agent:recon",
            "ip:93.184.*",
            "ip=::1",
            "ip!=::1",
            "ip~\"\"",
            "content_type:application/json",
            "content_type:text/*",
            "content_type!~text",
            "content_type=\"\"",
            "error~timeout",
            "error!~timeout",
            "error:*",
            "error=\"\"",
            "resp.body~\"stack trace\"",
            "resp.body~\"STACK TRACE: null\"",
            "resp.body!~\"stack trace\"",
            "NOT resp.body~\"stack trace\"",
            "resp.body~needle-in-big",
            "resp.body~pn",
            "resp.body~\"\"",
            "resp.body!~\"\"",
            "req.body~x",
            "req.body~admin",
            "req.head~\"session=abc\"",
            "req.head~\"Host: db.\"",
            "req.head!~\"\"",
            "resp.head~\"image/png\"",
            "resp.head!~png",
            "resp.head~\"\"",
            "resp.head~http",
            "welcome",
            "\"stack trace\"",
            "needle-in-big",
            "acme",
            "admin",
            "zipped",
            "words",
            "location",
            "\"\"",
            "db.internal timeout",
            "host:cdn.acme.test OR status=500 AND path:/v1/err",
            "(host:cdn.acme.test OR status=500) path:/v1/err",
            "host:*.acme.test AND status>=500 AND resp.body~\"stack trace\"",
            "resp.body~\"stack trace\" OR error~timeout",
            "NOT (resp.body~stack OR host:*.acme.test)",
            "NOT (NOT status=200 OR NOT words)",
            "resp.body~password",
            "resp.body~\"secret password\"",
            "resp.body!~password",
            "password",
            "resp.body~pass",
            "brotli-token",
            "resp.body~brotli",
            "resp.body~\"\\\"token\"",
            // Regex operator (`~~` / `!~~`), case-sensitive unless `(?i)`.
            "host~~acme",
            "host~~ACME",
            "host~~^api\\.acme",
            "host!~~^api",
            "NOT host~~acme",
            "path~~^/v1/",
            "method~~^POST$",
            "resp.body~~Stack\\s+Trace",
            "resp.body~~\"(?i)stack trace\"",
            "resp.body!~~password",
            "resp.head~~image/png",
            "req.head~~application/json",
            "content_type~~json",
            "req.body~~Admin",
            "host~~\"acme OR status\"",
            // Optional req./resp. namespace resolves to the flat field.
            "resp.status=302",
            "resp.status>=500",
            "req.host:api.acme.test",
            "req.method:POST",
            "req.path=/x",
            "resp.content_type:application/json",
            "req.target~next=",
            "req.host~~^api",
            // Lists and ranges of integers.
            "id=1-3,7",
            "id:2..4",
            "id!=1-2,5",
            "status=300-399,500",
            "status!=200-299",
            "NOT id=1-3",
        ];
        for q in queries {
            let parsed = Query::parse(q).unwrap_or_else(|e| panic!("{q}: {e}"));
            let in_memory: Vec<i64> = flows
                .iter()
                .enumerate()
                .map(|(i, f)| (i as i64 + 1, f))
                .filter(|(id, f)| parsed.matches_flow(Some(*id), f))
                .map(|(id, _)| id)
                .collect();
            assert_eq!(in_memory, ids(&r, q), "{q}");
        }
        // Before it is stored a flow has no id: `id` conditions are false.
        let f = &flows[0];
        assert!(!Query::parse("id>0").unwrap().matches_flow(None, f));
        assert!(Query::parse("id!=1").unwrap().matches_flow(None, f));
    }

    #[test]
    fn queries_return_exact_results() {
        let (_dir, s) = corpus();
        let r = s.flow_reader().unwrap();
        let cases: &[(&str, &[i64])] = &[
            ("", &[1, 2, 3, 4, 5, 6]),
            ("host:api.acme.test", &[1, 2]),
            ("host:API.ACME.TEST", &[1, 2]),
            ("host:*.acme.test", &[1, 2, 3, 4]),
            ("host:*acme*", &[1, 2, 3, 4]),
            ("host=*.acme.test", &[]),
            ("status>=500", &[2]),
            ("status>200", &[2, 6]),
            ("status<300", &[1, 3, 4]),
            ("status<=200", &[1, 3, 4]),
            ("status:404", &[6]),
            ("status!=200", &[2, 5, 6]),
            ("NOT status=200", &[2, 5, 6]),
            ("port=8443", &[5]),
            ("method:POST", &[5]),
            ("method:post", &[]),
            ("scheme:HTTPS", &[1, 2, 3, 4, 5, 6]),
            ("path:/login", &[1]),
            ("path=/q", &[5]),
            ("target~next=", &[1]),
            ("origin:user:tester", &[1, 2, 3, 4, 5, 6]),
            ("origin:agent:*", &[]),
            ("ip:93.184.*", &[1, 2, 3, 4, 5, 6]),
            ("content_type:application/json", &[2]),
            ("content_type:text/*", &[1, 4, 6]),
            ("content_type!~text", &[2, 3, 5]),
            ("error~timeout", &[5]),
            ("error!~timeout", &[1, 2, 3, 4, 6]),
            ("error:*", &[5]),
            ("id>=5", &[5, 6]),
            ("resp.body~\"stack trace\"", &[2, 3]),
            ("resp.body~\"STACK TRACE: null\"", &[2]),
            ("resp.body!~\"stack trace\"", &[1, 4, 5, 6]),
            ("NOT resp.body~\"stack trace\"", &[1, 4, 5, 6]),
            ("resp.body~needle-in-big", &[4]),
            ("resp.body~pn", &[3]),
            ("resp.body~\"\"", &[1, 2, 3, 4, 5, 6]),
            ("req.body~x", &[]),
            ("req.head~\"session=abc\"", &[1, 2, 3, 4, 5, 6]),
            ("req.head~\"Host: db.\"", &[5]),
            ("resp.head~\"image/png\"", &[3]),
            ("resp.head!~png", &[1, 2, 4, 5, 6]),
            // Bare words: host, target, error, heads, text bodies.
            ("welcome", &[1]),
            ("\"stack trace\"", &[2]),
            ("needle-in-big", &[]),
            ("acme", &[1, 2, 3, 4]),
            ("db.internal timeout", &[5]),
            // Precedence: AND before OR; adjacency is AND.
            ("host:cdn.acme.test OR status=500 AND path:/v1/err", &[2, 3]),
            ("(host:cdn.acme.test OR status=500) path:/v1/err", &[2]),
            (
                "host:*.acme.test AND status>=500 AND resp.body~\"stack trace\"",
                &[2],
            ),
            ("resp.body~\"stack trace\" OR error~timeout", &[2, 3, 5]),
            ("NOT (resp.body~stack OR host:*.acme.test)", &[5, 6]),
            // Regex: case-sensitive, anchors, classes; `(?i)` folds case.
            ("host~~^api\\.acme", &[1, 2]),
            ("host~~ACME", &[]),
            ("host~~\"(?i)ACME\"", &[1, 2, 3, 4]),
            ("host!~~\\.acme\\.", &[5, 6]),
            ("path~~^/v1/", &[2]),
            ("method~~^POST$", &[5]),
            ("resp.body~~\"Stack\\s+Trace\"", &[2]),
            ("resp.body~~\"(?i)stack trace\"", &[2, 3]),
            ("content_type~~json", &[2]),
            ("resp.head~~\"image/[a-z]+\"", &[3]),
            // Optional req./resp. namespace == the flat field.
            ("resp.status>=500", &[2]),
            ("req.method:POST", &[5]),
            ("req.host:api.acme.test", &[1, 2]),
            ("resp.content_type:application/json", &[2]),
            ("req.path=/q", &[5]),
        ];
        for (q, want) in cases {
            assert_eq!(ids(&r, q), *want, "{q}");
        }
        // The index narrows: text bodies and heads are found through it, and
        // binary or oversized bodies are not in it.
        let fts = |m: &str| -> Vec<i64> {
            let mut st = s
                .conn
                .prepare("SELECT rowid FROM flows_fts WHERE flows_fts MATCH ?1 ORDER BY rowid")
                .unwrap();
            st.query_map([m], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(fts(r#"{resp_body} : "stack trace""#), [2]);
        assert_eq!(fts(r#"{resp_body} : "needle-in-big""#), Vec::<i64>::new());
        assert_eq!(fts(r#"{req_head} : "host: db.""#), [5]);
        assert_eq!(fts(r#"{host} : "acme""#), [1, 2, 3, 4]);
    }

    #[test]
    fn values_are_data_not_sql() {
        let (_dir, s) = corpus();
        let r = s.flow_reader().unwrap();
        let cases: &[(&str, &[i64])] = &[
            (r#"host="o'brien.test""#, &[6]),
            ("host:o'brien.test", &[6]),
            (r#"target~"'; DROP TABLE flows; --""#, &[6]),
            (r#"target~"a\"b""#, &[6]),
            (r#"path~"' OR 1=1 --""#, &[]),
            (r#"host:"x' OR '1'='1""#, &[]),
            ("target~%", &[5]),
            ("target~_", &[5]),
            ("target~50%25_", &[5]),
            ("resp.body~\"100%\"", &[6]),
            ("resp.body~\"%\"", &[6]),
            ("resp.body~_done_", &[6]),
            ("resp.body~\"_d\"", &[6]),
            (r#"resp.body~"\" OR \"""#, &[]),
            (r#""\"; DROP TABLE flows; --""#, &[]),
            (r#"resp.body~"NEAR(a b)""#, &[]),
            (r#"resp.body~"{req_head} : x""#, &[]),
            ("host:a?c", &[]),
            ("host:[a-z]*", &[]),
            ("path:/q*", &[5]),
        ];
        for (q, want) in cases {
            assert_eq!(ids(&r, q), *want, "{q}");
        }
        // The table survived.
        assert_eq!(ids(&r, "").len(), 6);
    }

    #[test]
    fn paging_and_single_match() {
        let (_dir, s) = corpus();
        let r = s.flow_reader().unwrap();
        let q = Query::parse("host:*.acme.test").unwrap();
        let page = |after, oldest_first| {
            r.query(
                &q,
                Page {
                    after,
                    limit: 2,
                    oldest_first,
                },
            )
            .unwrap()
            .into_iter()
            .map(|f| f.id)
            .collect::<Vec<_>>()
        };
        assert_eq!(page(None, false), [4, 3]);
        assert_eq!(page(Some(3), false), [2, 1]);
        assert_eq!(page(Some(1), false), Vec::<i64>::new());
        assert_eq!(page(None, true), [1, 2]);
        assert_eq!(page(Some(2), true), [3, 4]);
        // Paging with confirmation stops at the page size.
        let q = Query::parse("resp.body!~welcome").unwrap();
        let got = r
            .query(
                &q,
                Page {
                    after: Some(6),
                    limit: 2,
                    oldest_first: false,
                },
            )
            .unwrap();
        assert_eq!(got.iter().map(|f| f.id).collect::<Vec<_>>(), [5, 4]);

        let q = Query::parse("resp.body~\"stack trace\"").unwrap();
        assert!(r.matches(&q, 3).unwrap());
        assert!(!r.matches(&q, 1).unwrap());
        assert!(!r.matches(&q, 99).unwrap());
    }

    #[test]
    fn summaries_cut_long_fields() {
        let (_dir, mut s) = store();
        let target = format!("/{}", "é".repeat(3000));
        s.insert_flow(&flow("a.test", &target, Some(200), None))
            .unwrap();
        let r = s.flow_reader().unwrap();
        let f = &r.query(&Query::all(), ALL).unwrap()[0];
        assert!(f.truncated);
        assert!(f.target.len() <= SUMMARY_TEXT_MAX && f.target.starts_with("/é"));
        assert_eq!(r.flow(1).unwrap().target, target);
    }

    /// Encoded bodies are searched decoded, by `resp.body~` and bare words,
    /// and the raw bytes stay what is stored.
    #[test]
    fn encoded_bodies_are_searched_decoded() {
        use oxytalon_http::stored;
        let (_dir, mut s) = store();
        let page = b"<html>the admin password is hunter2</html>";
        let mut ids_by = Vec::new();
        for (enc, body) in [
            ("gzip", stored::gzip(page)),
            ("x-gzip", stored::gzip(page)),
            ("deflate", stored::zlib(page)),
            ("br", stored::brotli(page)),
            ("zstd", stored::zstd(page)),
            ("gzip, br", stored::brotli(&stored::gzip(page))),
        ] {
            let mut f = flow("enc.test", "/", Some(200), Some(("text/html", b"")));
            let r = f.response.as_mut().unwrap();
            r.head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {enc}\r\n\r\n"
            )
            .into_bytes();
            r.body = body;
            let id = s.insert_flow(&f).unwrap();
            ids_by.push((enc, id.0, f));
        }
        let r = s.flow_reader().unwrap();
        let all: Vec<i64> = ids_by.iter().map(|(_, id, _)| *id).collect();
        assert_eq!(ids(&r, "resp.body~hunter2"), all);
        assert_eq!(ids(&r, "\"admin password\""), all, "full-text index");
        assert!(ids(&r, "resp.body!~hunter2").is_empty());
        // The stored body is still the raw, encoded one.
        for (enc, id, f) in &ids_by {
            let got = r.flow(*id).unwrap().response.unwrap();
            assert_eq!(
                r.body(got.body_hash.as_deref()).unwrap(),
                f.response.as_ref().unwrap().body,
                "{enc}"
            );
        }
    }

    /// Flows stored before decoded search are decoded by `reindex_decoded`,
    /// in bounded batches, and their full-text entries replaced.
    #[test]
    fn reindex_decodes_flows_stored_before_migration_5() {
        let (_dir, mut s) = store();
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
        let chunked = b"3\r\nsec\r\n3\r\nret\r\n0\r\n\r\n";
        let gz = oxytalon_http::stored::gzip(b"gzipped hidden word");
        let mut flows = Vec::new();
        for i in 0..5 {
            let mut f = flow(
                "old.test",
                &format!("/{i}"),
                Some(200),
                Some(("text/plain", b"")),
            );
            let r = f.response.as_mut().unwrap();
            if i % 2 == 0 {
                r.head = head.as_bytes().to_vec();
                r.body = chunked.to_vec();
            } else {
                r.head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n"
                    .to_vec();
                r.body = gz.clone();
            }
            flows.push(f);
        }
        // A plain flow: nothing to decode, its index entry stays.
        flows.push(flow(
            "old.test",
            "/plain",
            Some(200),
            Some(("text/plain", b"plain words")),
        ));
        for f in &flows {
            let id = s.insert_flow(f).unwrap();
            // Put the row back in its pre-migration state: no decoded
            // columns, indexed (or not) on the raw bytes as before.
            let resp = f.response.as_ref().unwrap();
            let old_indexed = !resp.head.windows(8).any(|w| w == b"Encoding")
                || resp.head.windows(7).any(|w| w == b"chunked");
            let new_text = s
                .conn
                .query_row(
                    "SELECT resp_body_indexed FROM flows WHERE id = ?1",
                    [id.0],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
                .then(|| {
                    String::from_utf8_lossy(&search_body(resp, &DecodeLimits::default()).body)
                        .into_owned()
                });
            let old_text = old_indexed.then(|| String::from_utf8_lossy(&resp.body).into_owned());
            let req_head = String::from_utf8_lossy(&f.request.head).into_owned();
            let resp_head = String::from_utf8_lossy(&resp.head).into_owned();
            s.conn
                .execute(
                    "INSERT INTO flows_fts (flows_fts, rowid, host, target, req_head, resp_head, req_body, resp_body) VALUES ('delete', ?1, ?2, ?3, ?4, ?5, NULL, ?6)",
                    params![id.0, f.host, f.target, req_head, resp_head, new_text],
                )
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO flows_fts (rowid, host, target, req_head, resp_head, req_body, resp_body) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
                    params![id.0, f.host, f.target, req_head, resp_head, old_text],
                )
                .unwrap();
            s.conn
                .execute(
                    "UPDATE flows SET decoded = 0, resp_decoded_len = NULL, resp_decoded_hash = NULL, resp_decoding = NULL, resp_body_indexed = ?2 WHERE id = ?1",
                    params![id.0, old_indexed],
                )
                .unwrap();
        }
        let r = s.flow_reader().unwrap();
        // Before: the raw bytes are searched.
        assert!(ids(&r, "resp.body~secret").is_empty());
        assert!(ids(&r, "hidden").is_empty());
        assert_eq!(ids(&r, "resp.body~sec"), [1, 3, 5]);

        let p = s.reindex_decoded(4).unwrap();
        assert_eq!((p.processed, p.remaining), (4, 2));
        let p = s.reindex_decoded(4).unwrap();
        assert_eq!((p.processed, p.remaining), (2, 0));
        assert_eq!(s.reindex_decoded(4).unwrap().processed, 0);

        assert_eq!(ids(&r, "resp.body~secret"), [1, 3, 5]);
        assert_eq!(ids(&r, "secret"), [1, 3, 5], "full-text index");
        assert_eq!(ids(&r, "resp.body~\"hidden word\""), [2, 4]);
        assert_eq!(ids(&r, "hidden"), [2, 4]);
        assert_eq!(ids(&r, "\"plain words\""), [6]);
        // Reindexing gives the same columns as storing fresh.
        let fresh = s.insert_flow(&flows[1]).unwrap();
        let cols = |id: i64| -> (Option<i64>, Option<String>, Option<String>, bool) {
            s.conn
                .query_row(
                    "SELECT resp_decoded_len, resp_decoded_hash, resp_decoding, resp_body_indexed FROM flows WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap()
        };
        assert_eq!(cols(2), cols(fresh.0));
    }

    #[test]
    fn helpers() {
        assert_eq!(path_of("/a/b?c=d"), "/a/b");
        assert_eq!(path_of("HTTPS://h:1/x?y"), "/x");
        assert_eq!(path_of("http://h"), "/");
        assert_eq!(path_of("http://h?q"), "/");
        assert_eq!(path_of("*"), "*");
        assert_eq!(path_of("h:443"), "h:443");
        let head =
            b"HTTP/1.1 200 OK\r\ncontent-type:  Text/HTML ; charset=x\r\n\r\nContent-Type: no";
        assert_eq!(content_type(head).as_deref(), Some("text/html"));
        assert_eq!(content_type(b"HTTP/1.1 200 OK\r\n\r\n"), None);
        assert_eq!(
            content_type(b":status: 200\r\ncontent-type: application/json\r\n\r\n").as_deref(),
            Some("application/json")
        );
        let ix = |head: &[u8], ct: Option<&str>, body: &[u8]| {
            let m = msg(std::str::from_utf8(head).unwrap(), body);
            indexable(ct, &search_body(&m, &DecodeLimits::default()))
        };
        let h = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(ix(h, Some("application/vnd.api+json"), b"{}"));
        // A coding that cannot be undone keeps a body out of the index.
        assert!(!ix(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: snappy\r\n\r\n",
            Some("text/html"),
            b"x"
        ));
        assert!(!ix(h, Some("image/png"), b"x"));
        assert!(ix(h, None, b"plain"));
        assert!(!ix(h, None, b"\xff"));
        // Chunked framing is removed first.
        assert!(ix(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some("text/plain"),
            b"2\r\nhi\r\n0\r\n\r\n"
        ));
    }
}
