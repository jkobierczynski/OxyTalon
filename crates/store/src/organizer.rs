//! The Organizer (migration 18): evidence saved from a test, turned into a
//! structured investigation. An item is a saved flow (its request and
//! response), finding or job result ("test result"), with a title, a
//! status, a highlight, tags, a log of notes, the collections it belongs
//! to, and links to the endpoints, identities, findings and vulnerability
//! classes it is evidence for.
//!
//! Items refer to the stored flow, finding or job result; nothing is
//! copied, since those records are never deleted. Saving the same flow,
//! finding or result again returns its item and merges what was added.
//! Every change is audited (`organizer.*`).

use std::collections::BTreeSet;

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE organizer_items (
    id          INTEGER PRIMARY KEY,
    created_ms  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    updated_ms  INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    flow_id     INTEGER REFERENCES flows (id),
    finding_id  INTEGER REFERENCES findings (id),
    job_id      INTEGER REFERENCES jobs (id),
    job_seq     INTEGER,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'new',
    highlight   TEXT
);
CREATE INDEX organizer_items_flow ON organizer_items (flow_id);
CREATE INDEX organizer_items_finding ON organizer_items (finding_id);
CREATE INDEX organizer_items_result ON organizer_items (job_id, job_seq);

CREATE TABLE organizer_collections (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    description  TEXT,
    created_ms   INTEGER NOT NULL,
    created_by   TEXT NOT NULL
);
CREATE TABLE organizer_members (
    collection_id  INTEGER NOT NULL REFERENCES organizer_collections (id) ON DELETE CASCADE,
    item_id        INTEGER NOT NULL REFERENCES organizer_items (id) ON DELETE CASCADE,
    added_ms       INTEGER NOT NULL,
    PRIMARY KEY (collection_id, item_id)
) WITHOUT ROWID;
CREATE INDEX organizer_members_item ON organizer_members (item_id);

CREATE TABLE organizer_tags (
    item_id  INTEGER NOT NULL REFERENCES organizer_items (id) ON DELETE CASCADE,
    tag      TEXT NOT NULL,
    PRIMARY KEY (item_id, tag)
) WITHOUT ROWID;
CREATE INDEX organizer_tags_tag ON organizer_tags (tag);

CREATE TABLE organizer_links (
    item_id  INTEGER NOT NULL REFERENCES organizer_items (id) ON DELETE CASCADE,
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL,
    PRIMARY KEY (item_id, kind, value)
) WITHOUT ROWID;
CREATE INDEX organizer_links_value ON organizer_links (kind, value);

CREATE TABLE organizer_notes (
    id          INTEGER PRIMARY KEY,
    item_id     INTEGER NOT NULL REFERENCES organizer_items (id) ON DELETE CASCADE,
    created_ms  INTEGER NOT NULL,
    author      TEXT NOT NULL,
    text        TEXT NOT NULL
);
CREATE INDEX organizer_notes_item ON organizer_notes (item_id);
"#;

/// Item statuses, as in an investigation: not looked at yet, being worked
/// on, finished, put off, or not worth following.
pub const ORGANIZER_STATUSES: [&str; 5] = ["new", "in_progress", "done", "postponed", "ignored"];
/// Highlight colours.
pub const ORGANIZER_HIGHLIGHTS: [&str; 9] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray",
];
/// What an item can be linked to: an endpoint (`scheme://host[:port]/path`),
/// an identity (a session profile name, or `unauthenticated`), a finding
/// (its id) or a vulnerability class (`CWE-89`, a check id, free text).
pub const ORGANIZER_LINK_KINDS: [&str; 4] = ["endpoint", "identity", "finding", "vulnerability"];

pub const MAX_ORGANIZER_TITLE: usize = 300;
pub const MAX_ORGANIZER_TAG: usize = 64;
pub const MAX_ORGANIZER_LINK: usize = 2000;
pub const MAX_ORGANIZER_NOTE: usize = 20_000;
pub const MAX_ORGANIZER_COLLECTION: usize = 100;
pub const MAX_ORGANIZER_DESCRIPTION: usize = 2000;
/// Most items one list returns.
pub const MAX_ORGANIZER_LIST: usize = 5000;

/// One link of an item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OrganizerLink {
    pub kind: String,
    pub value: String,
}

/// A note in an item's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizerNote {
    pub id: i64,
    pub created_ms: i64,
    pub author: String,
    pub text: String,
}

/// A saved item, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizerItem {
    pub id: i64,
    pub created_ms: i64,
    pub created_by: String,
    pub updated_ms: i64,
    /// `flow`, `finding` or `result`.
    pub kind: String,
    /// The flow it shows: the saved flow, a finding's first evidence flow,
    /// or the result's exchange.
    pub flow_id: Option<i64>,
    pub finding_id: Option<i64>,
    /// For a result: the job and the result's sequence number.
    pub job_id: Option<i64>,
    pub job_seq: Option<u64>,
    pub title: String,
    pub status: String,
    pub highlight: Option<String>,
    pub tags: Vec<String>,
    pub collections: Vec<String>,
    pub links: Vec<OrganizerLink>,
    pub notes: u64,
    /// From the flow, when there is one.
    pub method: Option<String>,
    pub url: Option<String>,
    pub http_status: Option<u16>,
    /// From the finding, when there is one.
    pub severity: Option<String>,
}

/// An item with its notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizerItemDetail {
    pub item: OrganizerItem,
    pub notes: Vec<OrganizerNote>,
}

/// What to save. Exactly one of a flow, a finding or a result (job and
/// sequence number).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewOrganizerItem {
    pub flow_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub job_id: Option<i64>,
    pub job_seq: Option<u64>,
    /// Default: built from what is saved.
    pub title: Option<String>,
    pub status: Option<String>,
    pub highlight: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Created when they do not exist.
    #[serde(default)]
    pub collections: Vec<String>,
    /// Added to the links found automatically (the endpoint; for a finding
    /// also the finding and its check).
    #[serde(default)]
    pub links: Vec<OrganizerLink>,
    pub note: Option<String>,
}

/// A change to an item. Fields left out stay as they are.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrganizerChange {
    pub title: Option<String>,
    pub status: Option<String>,
    /// `Some("")` clears the highlight.
    pub highlight: Option<String>,
    #[serde(default)]
    pub add_tags: Vec<String>,
    #[serde(default)]
    pub remove_tags: Vec<String>,
    #[serde(default)]
    pub add_links: Vec<OrganizerLink>,
    #[serde(default)]
    pub remove_links: Vec<OrganizerLink>,
    /// Created when they do not exist.
    #[serde(default)]
    pub add_collections: Vec<String>,
    #[serde(default)]
    pub remove_collections: Vec<String>,
    /// Appended to the item's notes.
    pub note: Option<String>,
}

impl OrganizerChange {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.status.is_none()
            && self.highlight.is_none()
            && self.add_tags.is_empty()
            && self.remove_tags.is_empty()
            && self.add_links.is_empty()
            && self.remove_links.is_empty()
            && self.add_collections.is_empty()
            && self.remove_collections.is_empty()
            && self.note.is_none()
    }
}

/// Which items to list. Every field that is set must match.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrganizerFilter {
    pub collection: Option<String>,
    pub tag: Option<String>,
    pub status: Option<String>,
    /// `flow`, `finding` or `result`.
    pub kind: Option<String>,
    /// Endpoint links containing this text (`/login`, a host).
    pub endpoint: Option<String>,
    pub identity: Option<String>,
    pub finding_id: Option<i64>,
    /// Vulnerability links equal to this, case-insensitively.
    pub vulnerability: Option<String>,
    /// Title, notes, tags or links containing this text.
    pub text: Option<String>,
    /// 0 means [`MAX_ORGANIZER_LIST`].
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

/// A collection, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizerCollection {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_ms: i64,
    pub created_by: String,
    pub items: u64,
}

/// What saving did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizerSaved {
    pub item: OrganizerItem,
    /// False when the flow, finding or result was already saved; the item
    /// then got what was added.
    pub created: bool,
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::invalid(msg)
}

fn text(v: &str, max: usize, what: &str) -> Result<String, Error> {
    let v = v.trim();
    if v.is_empty() {
        return Err(invalid(format!("{what} is empty")));
    }
    if v.chars().count() > max {
        return Err(invalid(format!("{what} is longer than {max} characters")));
    }
    if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(invalid(format!("{what} has control characters")));
    }
    Ok(v.to_string())
}

/// A tag: trimmed, lower case, no spaces or commas.
pub fn organizer_tag(t: &str) -> Result<String, Error> {
    let t = text(t, MAX_ORGANIZER_TAG, "tag")?.to_lowercase();
    if t.contains(|c: char| c.is_whitespace() || c == ',') {
        return Err(invalid(format!(
            "tag {t:?} has a space or comma; use - or _"
        )));
    }
    Ok(t)
}

pub fn organizer_status(s: &str) -> Result<String, Error> {
    let s = s.trim().to_lowercase().replace('-', "_");
    if ORGANIZER_STATUSES.contains(&s.as_str()) {
        Ok(s)
    } else {
        Err(invalid(format!(
            "unknown status {s:?}; one of {}",
            ORGANIZER_STATUSES.join(", ")
        )))
    }
}

pub fn organizer_highlight(h: &str) -> Result<Option<String>, Error> {
    let h = h.trim().to_lowercase();
    if h.is_empty() || h == "none" {
        return Ok(None);
    }
    let h = if h == "grey" { "gray".to_string() } else { h };
    if ORGANIZER_HIGHLIGHTS.contains(&h.as_str()) {
        Ok(Some(h))
    } else {
        Err(invalid(format!(
            "unknown highlight {h:?}; one of {} (or none)",
            ORGANIZER_HIGHLIGHTS.join(", ")
        )))
    }
}

pub fn organizer_collection_name(n: &str) -> Result<String, Error> {
    text(n, MAX_ORGANIZER_COLLECTION, "collection name")
}

/// A link, checked; a finding link's value must be a finding id.
pub fn organizer_link(l: &OrganizerLink) -> Result<OrganizerLink, Error> {
    let kind = l.kind.trim().to_lowercase();
    if !ORGANIZER_LINK_KINDS.contains(&kind.as_str()) {
        return Err(invalid(format!(
            "unknown link kind {kind:?}; one of {}",
            ORGANIZER_LINK_KINDS.join(", ")
        )));
    }
    let value = text(&l.value, MAX_ORGANIZER_LINK, &format!("{kind} link"))?;
    if kind == "finding" && value.parse::<i64>().is_err() {
        return Err(invalid(format!(
            "finding link {value:?} is not a finding id"
        )));
    }
    Ok(OrganizerLink { kind, value })
}

/// `scheme://host[:port]/path`, the port left out when it is the default.
pub fn endpoint_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    let default = matches!(
        (scheme, port),
        ("http", 80) | ("https", 443) | ("ws", 80) | ("wss", 443)
    );
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if default {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

/// What a saved reference resolves to.
struct Resolved {
    kind: &'static str,
    flow_id: Option<i64>,
    finding_id: Option<i64>,
    job: Option<(i64, u64)>,
    title: String,
    links: Vec<OrganizerLink>,
}

fn link(kind: &str, value: impl Into<String>) -> OrganizerLink {
    OrganizerLink {
        kind: kind.into(),
        value: value.into(),
    }
}

/// Method, URL, status and endpoint of a flow.
fn flow_facts(
    tx: &Transaction<'_>,
    id: i64,
) -> Result<(String, String, Option<u16>, String), Error> {
    tx.query_row(
        "SELECT method, scheme, host, port, path, target, status FROM flows WHERE id = ?1",
        [id],
        |r| {
            let method: String = r.get(0)?;
            let scheme: String = r.get(1)?;
            let host: String = r.get(2)?;
            let port: u16 = r.get(3)?;
            let path: String = r.get(4)?;
            let target: String = r.get(5)?;
            let status: Option<u16> = r.get(6)?;
            let endpoint = endpoint_url(&scheme, &host, port, &path);
            let url = if target.starts_with("http://") || target.starts_with("https://") {
                target
            } else {
                endpoint_url(&scheme, &host, port, &target)
            };
            Ok((method, url, status, endpoint))
        },
    )
    .optional()
    .map_err(db_err)?
    .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no flow {id}")))
}

fn resolve(tx: &Transaction<'_>, n: &NewOrganizerItem) -> Result<Resolved, Error> {
    let refs = usize::from(n.flow_id.is_some())
        + usize::from(n.finding_id.is_some())
        + usize::from(n.job_id.is_some() || n.job_seq.is_some());
    if refs != 1 {
        return Err(invalid(
            "save exactly one of a flow, a finding or a result (job and seq)",
        ));
    }
    if let Some(id) = n.flow_id {
        let (method, url, status, endpoint) = flow_facts(tx, id)?;
        let status = status.map_or("no response".to_string(), |s| s.to_string());
        return Ok(Resolved {
            kind: "flow",
            flow_id: Some(id),
            finding_id: None,
            job: None,
            title: format!("{method} {url} → {status}"),
            links: vec![link("endpoint", endpoint)],
        });
    }
    if let Some(id) = n.finding_id {
        let (check, title, scheme, host, port, path, first_flow, severity): (
            String,
            String,
            String,
            String,
            u16,
            String,
            Option<i64>,
            String,
        ) = tx
            .query_row(
                "SELECT check_id, title, scheme, host, port, path, first_flow_id, severity
                   FROM findings WHERE id = ?1",
                [id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no finding {id}")))?;
        let endpoint = endpoint_url(&scheme, &host, port, &path);
        return Ok(Resolved {
            kind: "finding",
            flow_id: first_flow,
            finding_id: Some(id),
            job: None,
            title: format!("[{severity}] {title} at {endpoint}"),
            links: vec![
                link("endpoint", endpoint),
                link("finding", id.to_string()),
                link("vulnerability", check),
            ],
        });
    }
    let (Some(job), Some(seq)) = (n.job_id, n.job_seq) else {
        return Err(invalid("a result needs both its job id and its seq"));
    };
    let kind: String = tx
        .query_row("SELECT kind FROM jobs WHERE id = ?1", [job], |r| r.get(0))
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no job {job}")))?;
    let (flow_id, payloads_json, status): (Option<i64>, String, Option<u16>) = tx
        .query_row(
            "SELECT flow_id, payloads_json, status FROM job_results WHERE job_id = ?1 AND seq = ?2",
            params![job, seq as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("job {job} has no result {seq}"),
            )
        })?;
    let payloads: Vec<Option<String>> = serde_json::from_str(&payloads_json).unwrap_or_default();
    let payloads = payloads
        .iter()
        .map(|p| p.clone().unwrap_or_else(|| "·".into()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut links = Vec::new();
    let mut what = String::new();
    if let Some(f) = flow_id {
        let (method, url, _, endpoint) = flow_facts(tx, f)?;
        links.push(link("endpoint", endpoint));
        what = format!(" {method} {url}");
    }
    let status = status.map_or("no response".to_string(), |s| s.to_string());
    let payloads = if payloads.is_empty() {
        String::new()
    } else {
        format!(" [{payloads}]")
    };
    Ok(Resolved {
        kind: "result",
        flow_id,
        finding_id: None,
        job: Some((job, seq)),
        title: format!("{kind} job {job} #{seq}{payloads}{what} → {status}"),
        links,
    })
}

fn collection_id(tx: &Transaction<'_>, name: &str) -> Result<Option<i64>, Error> {
    tx.query_row(
        "SELECT id FROM organizer_collections WHERE name = ?1",
        [name],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_err)
}

/// The collection's id, created (and audited) when it does not exist.
fn collection_or_create(tx: &Transaction<'_>, actor: &Origin, name: &str) -> Result<i64, Error> {
    let name = organizer_collection_name(name)?;
    if let Some(id) = collection_id(tx, &name)? {
        return Ok(id);
    }
    tx.execute(
        "INSERT INTO organizer_collections (name, created_ms, created_by) VALUES (?1, ?2, ?3)",
        params![name, now_ms(), actor.to_string()],
    )
    .map_err(db_err)?;
    let id = tx.last_insert_rowid();
    append_audit_tx(
        tx,
        actor,
        "organizer.collection.create",
        &serde_json::json!({ "id": id, "name": name }),
        "ok",
    )?;
    Ok(id)
}

fn check_finding_links(tx: &Transaction<'_>, links: &[OrganizerLink]) -> Result<(), Error> {
    for l in links.iter().filter(|l| l.kind == "finding") {
        let id: i64 = l.value.parse().unwrap_or_default();
        let found: Option<i64> = tx
            .query_row("SELECT id FROM findings WHERE id = ?1", [id], |r| r.get(0))
            .optional()
            .map_err(db_err)?;
        if found.is_none() {
            return Err(Error::new(ErrorCode::NotFound, format!("no finding {id}")));
        }
    }
    Ok(())
}

/// Apply the additive and removing parts of a change inside `tx`.
fn apply(
    tx: &Transaction<'_>,
    actor: &Origin,
    item: i64,
    c: &OrganizerChange,
) -> Result<(), Error> {
    let now = now_ms();
    if let Some(t) = &c.title {
        let t = text(t, MAX_ORGANIZER_TITLE, "title")?;
        tx.execute(
            "UPDATE organizer_items SET title = ?2 WHERE id = ?1",
            params![item, t],
        )
        .map_err(db_err)?;
    }
    if let Some(s) = &c.status {
        let s = organizer_status(s)?;
        tx.execute(
            "UPDATE organizer_items SET status = ?2 WHERE id = ?1",
            params![item, s],
        )
        .map_err(db_err)?;
    }
    if let Some(h) = &c.highlight {
        let h = organizer_highlight(h)?;
        tx.execute(
            "UPDATE organizer_items SET highlight = ?2 WHERE id = ?1",
            params![item, h],
        )
        .map_err(db_err)?;
    }
    for t in &c.add_tags {
        tx.execute(
            "INSERT OR IGNORE INTO organizer_tags (item_id, tag) VALUES (?1, ?2)",
            params![item, organizer_tag(t)?],
        )
        .map_err(db_err)?;
    }
    for t in &c.remove_tags {
        tx.execute(
            "DELETE FROM organizer_tags WHERE item_id = ?1 AND tag = ?2",
            params![item, organizer_tag(t)?],
        )
        .map_err(db_err)?;
    }
    let add_links = c
        .add_links
        .iter()
        .map(organizer_link)
        .collect::<Result<Vec<_>, _>>()?;
    check_finding_links(tx, &add_links)?;
    for l in &add_links {
        tx.execute(
            "INSERT OR IGNORE INTO organizer_links (item_id, kind, value) VALUES (?1, ?2, ?3)",
            params![item, l.kind, l.value],
        )
        .map_err(db_err)?;
    }
    for l in &c.remove_links {
        let l = organizer_link(l)?;
        tx.execute(
            "DELETE FROM organizer_links WHERE item_id = ?1 AND kind = ?2 AND value = ?3",
            params![item, l.kind, l.value],
        )
        .map_err(db_err)?;
    }
    for name in &c.add_collections {
        let cid = collection_or_create(tx, actor, name)?;
        tx.execute(
            "INSERT OR IGNORE INTO organizer_members (collection_id, item_id, added_ms)
             VALUES (?1, ?2, ?3)",
            params![cid, item, now],
        )
        .map_err(db_err)?;
    }
    for name in &c.remove_collections {
        let name = organizer_collection_name(name)?;
        let cid = collection_id(tx, &name)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no collection {name:?}")))?;
        tx.execute(
            "DELETE FROM organizer_members WHERE collection_id = ?1 AND item_id = ?2",
            params![cid, item],
        )
        .map_err(db_err)?;
    }
    if let Some(n) = &c.note {
        let n = text(n, MAX_ORGANIZER_NOTE, "note")?;
        tx.execute(
            "INSERT INTO organizer_notes (item_id, created_ms, author, text) VALUES (?1, ?2, ?3, ?4)",
            params![item, now, actor.to_string(), n],
        )
        .map_err(db_err)?;
    }
    tx.execute(
        "UPDATE organizer_items SET updated_ms = ?2 WHERE id = ?1",
        params![item, now],
    )
    .map_err(db_err)?;
    Ok(())
}

/// What a change did, for the audit log (no note text: notes can hold
/// evidence such as credentials).
fn change_args(item: i64, c: &OrganizerChange) -> serde_json::Value {
    let mut v = serde_json::json!({ "id": item });
    let o = v.as_object_mut().expect("object");
    if let Some(t) = &c.title {
        o.insert("title".into(), t.clone().into());
    }
    if let Some(s) = &c.status {
        o.insert("status".into(), s.clone().into());
    }
    if let Some(h) = &c.highlight {
        o.insert("highlight".into(), h.clone().into());
    }
    for (k, list) in [
        ("add_tags", &c.add_tags),
        ("remove_tags", &c.remove_tags),
        ("add_collections", &c.add_collections),
        ("remove_collections", &c.remove_collections),
    ] {
        if !list.is_empty() {
            o.insert(k.into(), serde_json::json!(list));
        }
    }
    for (k, list) in [
        ("add_links", &c.add_links),
        ("remove_links", &c.remove_links),
    ] {
        if !list.is_empty() {
            o.insert(k.into(), serde_json::json!(list));
        }
    }
    if let Some(n) = &c.note {
        o.insert("note_chars".into(), n.chars().count().into());
    }
    v
}

const ITEM_COLUMNS: &str = "i.id, i.created_ms, i.created_by, i.updated_ms, i.kind, i.flow_id,
       i.finding_id, i.job_id, i.job_seq, i.title, i.status, i.highlight,
       f.method, f.scheme, f.host, f.port, f.target, f.status, d.severity,
       (SELECT count(*) FROM organizer_notes n WHERE n.item_id = i.id)";
const ITEM_FROM: &str = "FROM organizer_items i
  LEFT JOIN flows f ON f.id = i.flow_id
  LEFT JOIN findings d ON d.id = i.finding_id";

fn item_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrganizerItem> {
    let method: Option<String> = r.get(12)?;
    let url = match (
        r.get::<_, Option<String>>(13)?,
        r.get::<_, Option<String>>(14)?,
        r.get::<_, Option<u16>>(15)?,
        r.get::<_, Option<String>>(16)?,
    ) {
        (Some(scheme), Some(host), Some(port), Some(target)) => Some(
            if target.starts_with("http://") || target.starts_with("https://") {
                target
            } else {
                endpoint_url(&scheme, &host, port, &target)
            },
        ),
        _ => None,
    };
    Ok(OrganizerItem {
        id: r.get(0)?,
        created_ms: r.get(1)?,
        created_by: r.get(2)?,
        updated_ms: r.get(3)?,
        kind: r.get(4)?,
        flow_id: r.get(5)?,
        finding_id: r.get(6)?,
        job_id: r.get(7)?,
        job_seq: r.get::<_, Option<i64>>(8)?.map(|s| s as u64),
        title: r.get(9)?,
        status: r.get(10)?,
        highlight: r.get(11)?,
        tags: Vec::new(),
        collections: Vec::new(),
        links: Vec::new(),
        notes: r.get::<_, i64>(19)? as u64,
        method,
        url,
        http_status: r.get(17)?,
        severity: r.get(18)?,
    })
}

impl Store {
    /// Fill an item's tags, collections and links.
    fn organizer_fill(&self, item: &mut OrganizerItem) -> Result<(), Error> {
        let id = item.id;
        let strings = |sql: &str| -> Result<Vec<String>, Error> {
            let mut stmt = self.conn.prepare_cached(sql).map_err(db_err)?;
            let rows = stmt.query_map([id], |r| r.get(0)).map_err(db_err)?;
            rows.collect::<Result<_, _>>().map_err(db_err)
        };
        item.tags = strings("SELECT tag FROM organizer_tags WHERE item_id = ?1 ORDER BY tag")?;
        item.collections = strings(
            "SELECT c.name FROM organizer_members m JOIN organizer_collections c ON c.id = m.collection_id
              WHERE m.item_id = ?1 ORDER BY c.name",
        )?;
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT kind, value FROM organizer_links WHERE item_id = ?1 ORDER BY kind, value",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([id], |r| {
                Ok(OrganizerLink {
                    kind: r.get(0)?,
                    value: r.get(1)?,
                })
            })
            .map_err(db_err)?;
        item.links = rows.collect::<Result<_, _>>().map_err(db_err)?;
        Ok(())
    }

    /// Save a flow, finding or result, or add to its item when it is
    /// already saved.
    pub fn save_organizer_item(
        &mut self,
        actor: &Origin,
        n: &NewOrganizerItem,
    ) -> Result<OrganizerSaved, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let res = resolve(&tx, n)?;
        let existing: Option<i64> = match (res.kind, res.job) {
            ("flow", _) => tx
                .query_row(
                    "SELECT id FROM organizer_items WHERE kind = 'flow' AND flow_id = ?1",
                    [res.flow_id],
                    |r| r.get(0),
                )
                .optional(),
            ("finding", _) => tx
                .query_row(
                    "SELECT id FROM organizer_items WHERE kind = 'finding' AND finding_id = ?1",
                    [res.finding_id],
                    |r| r.get(0),
                )
                .optional(),
            (_, Some((job, seq))) => tx
                .query_row(
                    "SELECT id FROM organizer_items WHERE kind = 'result' AND job_id = ?1 AND job_seq = ?2",
                    params![job, seq as i64],
                    |r| r.get(0),
                )
                .optional(),
            _ => Ok(None),
        }
        .map_err(db_err)?;
        let created = existing.is_none();
        let id = match existing {
            Some(id) => id,
            None => {
                let title = match &n.title {
                    Some(t) => text(t, MAX_ORGANIZER_TITLE, "title")?,
                    None => res.title.chars().take(MAX_ORGANIZER_TITLE).collect(),
                };
                let now = now_ms();
                tx.execute(
                    "INSERT INTO organizer_items (created_ms, created_by, updated_ms, kind, flow_id,
                        finding_id, job_id, job_seq, title, status)
                     VALUES (?1, ?2, ?1, ?3, ?4, ?5, ?6, ?7, ?8, 'new')",
                    params![
                        now,
                        actor.to_string(),
                        res.kind,
                        res.flow_id,
                        res.finding_id,
                        res.job.map(|j| j.0),
                        res.job.map(|j| j.1 as i64),
                        title
                    ],
                )
                .map_err(db_err)?;
                tx.last_insert_rowid()
            }
        };
        let mut links = if created { res.links } else { Vec::new() };
        links.extend(n.links.iter().cloned());
        let change = OrganizerChange {
            // An explicit title renames an item saved before.
            title: if created { None } else { n.title.clone() },
            status: n.status.clone(),
            highlight: n.highlight.clone(),
            add_tags: n.tags.clone(),
            add_links: links,
            add_collections: n.collections.clone(),
            note: n.note.clone(),
            ..Default::default()
        };
        apply(&tx, actor, id, &change)?;
        let mut args = change_args(id, &change);
        if let Some(o) = args.as_object_mut() {
            o.insert("kind".into(), res.kind.into());
            o.insert("created".into(), created.into());
            o.insert("flow_id".into(), res.flow_id.into());
            o.insert("finding_id".into(), res.finding_id.into());
            if let Some((job, seq)) = res.job {
                o.insert("job_id".into(), job.into());
                o.insert("job_seq".into(), seq.into());
            }
        }
        append_audit_tx(&tx, actor, "organizer.save", &args, "ok")?;
        let change = crate::versions::changed(&tx, actor, "organizer")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(OrganizerSaved {
            item: self.organizer_item(id)?.item,
            created,
        })
    }

    /// Change an item.
    pub fn update_organizer_item(
        &mut self,
        actor: &Origin,
        id: i64,
        c: &OrganizerChange,
    ) -> Result<OrganizerItem, Error> {
        if c.is_empty() {
            return Err(invalid("nothing to change"));
        }
        let tx = self.conn.transaction().map_err(db_err)?;
        let found: Option<i64> = tx
            .query_row("SELECT id FROM organizer_items WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?;
        if found.is_none() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no organizer item {id}"),
            ));
        }
        apply(&tx, actor, id, c)?;
        append_audit_tx(&tx, actor, "organizer.update", &change_args(id, c), "ok")?;
        let change = crate::versions::changed(&tx, actor, "organizer")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(self.organizer_item(id)?.item)
    }

    /// Delete an item with its tags, links, notes and memberships. The
    /// flow, finding or result it saved stays.
    pub fn delete_organizer_item(&mut self, actor: &Origin, id: i64) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        let title: Option<String> = tx
            .query_row(
                "SELECT title FROM organizer_items WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let Some(title) = title else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no organizer item {id}"),
            ));
        };
        tx.execute("DELETE FROM organizer_items WHERE id = ?1", [id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "organizer.delete",
            &serde_json::json!({ "id": id, "title": title }),
            "ok",
        )?;
        let change = crate::versions::changed(&tx, actor, "organizer")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(())
    }

    /// One item with its notes, oldest first.
    pub fn organizer_item(&self, id: i64) -> Result<OrganizerItemDetail, Error> {
        let mut item = self
            .conn
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} {ITEM_FROM} WHERE i.id = ?1"),
                [id],
                item_row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no organizer item {id}")))?;
        self.organizer_fill(&mut item)?;
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, created_ms, author, text FROM organizer_notes WHERE item_id = ?1 ORDER BY id",
            )
            .map_err(db_err)?;
        let notes = stmt
            .query_map([id], |r| {
                Ok(OrganizerNote {
                    id: r.get(0)?,
                    created_ms: r.get(1)?,
                    author: r.get(2)?,
                    text: r.get(3)?,
                })
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        Ok(OrganizerItemDetail { item, notes })
    }

    /// Items matching `f`, most recently changed first.
    pub fn organizer_items(&self, f: &OrganizerFilter) -> Result<Vec<OrganizerItem>, Error> {
        let mut wh: Vec<String> = Vec::new();
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        let mut arg = |v: rusqlite::types::Value| {
            args.push(v);
            args.len()
        };
        if let Some(c) = &f.collection {
            let n = arg(organizer_collection_name(c)?.into());
            wh.push(format!(
                "EXISTS (SELECT 1 FROM organizer_members m JOIN organizer_collections c
                  ON c.id = m.collection_id WHERE m.item_id = i.id AND c.name = ?{n})"
            ));
        }
        if let Some(t) = &f.tag {
            let n = arg(organizer_tag(t)?.into());
            wh.push(format!(
                "EXISTS (SELECT 1 FROM organizer_tags t WHERE t.item_id = i.id AND t.tag = ?{n})"
            ));
        }
        if let Some(s) = &f.status {
            let n = arg(organizer_status(s)?.into());
            wh.push(format!("i.status = ?{n}"));
        }
        if let Some(k) = &f.kind {
            let k = k.trim().to_lowercase();
            if !["flow", "finding", "result"].contains(&k.as_str()) {
                return Err(invalid(format!(
                    "unknown item kind {k:?}; one of flow, finding, result"
                )));
            }
            let n = arg(k.into());
            wh.push(format!("i.kind = ?{n}"));
        }
        if let Some(e) = &f.endpoint {
            let n = arg(format!("%{}%", like_escape(e.trim())).into());
            wh.push(format!(
                "EXISTS (SELECT 1 FROM organizer_links l WHERE l.item_id = i.id
                  AND l.kind = 'endpoint' AND l.value LIKE ?{n} ESCAPE '\\')"
            ));
        }
        if let Some(v) = &f.identity {
            let n = arg(v.trim().to_string().into());
            wh.push(format!(
                "EXISTS (SELECT 1 FROM organizer_links l WHERE l.item_id = i.id
                  AND l.kind = 'identity' AND l.value = ?{n})"
            ));
        }
        if let Some(id) = f.finding_id {
            let n = arg(id.to_string().into());
            let m = arg(id.into());
            wh.push(format!(
                "(i.finding_id = ?{m} OR EXISTS (SELECT 1 FROM organizer_links l WHERE l.item_id = i.id
                  AND l.kind = 'finding' AND l.value = ?{n}))"
            ));
        }
        if let Some(v) = &f.vulnerability {
            let n = arg(v.trim().to_string().into());
            wh.push(format!(
                "EXISTS (SELECT 1 FROM organizer_links l WHERE l.item_id = i.id
                  AND l.kind = 'vulnerability' AND l.value = ?{n} COLLATE NOCASE)"
            ));
        }
        if let Some(t) = &f.text {
            let n = arg(format!("%{}%", like_escape(t.trim())).into());
            wh.push(format!(
                "(i.title LIKE ?{n} ESCAPE '\\'
                  OR EXISTS (SELECT 1 FROM organizer_notes x WHERE x.item_id = i.id AND x.text LIKE ?{n} ESCAPE '\\')
                  OR EXISTS (SELECT 1 FROM organizer_tags x WHERE x.item_id = i.id AND x.tag LIKE ?{n} ESCAPE '\\')
                  OR EXISTS (SELECT 1 FROM organizer_links x WHERE x.item_id = i.id AND x.value LIKE ?{n} ESCAPE '\\'))"
            ));
        }
        let limit = if f.limit == 0 {
            MAX_ORGANIZER_LIST
        } else {
            f.limit.min(MAX_ORGANIZER_LIST)
        };
        let lim = arg((limit as i64).into());
        let off = arg((f.offset as i64).into());
        let where_sql = if wh.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", wh.join(" AND "))
        };
        let sql = format!(
            "SELECT {ITEM_COLUMNS} {ITEM_FROM} {where_sql}
              ORDER BY i.updated_ms DESC, i.id DESC LIMIT ?{lim} OFFSET ?{off}"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let mut items: Vec<OrganizerItem> = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), item_row)
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        for item in &mut items {
            self.organizer_fill(item)?;
        }
        Ok(items)
    }

    /// Create a collection. A name that exists is a conflict.
    pub fn create_organizer_collection(
        &mut self,
        actor: &Origin,
        name: &str,
        description: Option<&str>,
    ) -> Result<OrganizerCollection, Error> {
        let name = organizer_collection_name(name)?;
        let description = description
            .map(|d| text(d, MAX_ORGANIZER_DESCRIPTION, "description"))
            .transpose()?;
        let tx = self.conn.transaction().map_err(db_err)?;
        if collection_id(&tx, &name)?.is_some() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("collection {name:?} exists"),
            ));
        }
        tx.execute(
            "INSERT INTO organizer_collections (name, description, created_ms, created_by)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, description, now_ms(), actor.to_string()],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        append_audit_tx(
            &tx,
            actor,
            "organizer.collection.create",
            &serde_json::json!({ "id": id, "name": name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.organizer_collection(&name)
    }

    /// Change a collection's name and/or description (`Some("")` clears it).
    pub fn update_organizer_collection(
        &mut self,
        actor: &Origin,
        name: &str,
        new_name: Option<&str>,
        description: Option<&str>,
    ) -> Result<OrganizerCollection, Error> {
        let name = organizer_collection_name(name)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let id = collection_id(&tx, &name)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no collection {name:?}")))?;
        let mut final_name = name.clone();
        if let Some(n) = new_name {
            let n = organizer_collection_name(n)?;
            if n != name && collection_id(&tx, &n)?.is_some() {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("collection {n:?} exists"),
                ));
            }
            tx.execute(
                "UPDATE organizer_collections SET name = ?2 WHERE id = ?1",
                params![id, n],
            )
            .map_err(db_err)?;
            final_name = n;
        }
        if let Some(d) = description {
            let d = if d.trim().is_empty() {
                None
            } else {
                Some(text(d, MAX_ORGANIZER_DESCRIPTION, "description")?)
            };
            tx.execute(
                "UPDATE organizer_collections SET description = ?2 WHERE id = ?1",
                params![id, d],
            )
            .map_err(db_err)?;
        }
        append_audit_tx(
            &tx,
            actor,
            "organizer.collection.update",
            &serde_json::json!({ "id": id, "name": name, "new_name": new_name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.organizer_collection(&final_name)
    }

    /// Delete a collection. Its items stay (in their other collections).
    pub fn delete_organizer_collection(&mut self, actor: &Origin, name: &str) -> Result<(), Error> {
        let name = organizer_collection_name(name)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let id = collection_id(&tx, &name)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no collection {name:?}")))?;
        tx.execute("DELETE FROM organizer_collections WHERE id = ?1", [id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "organizer.collection.delete",
            &serde_json::json!({ "id": id, "name": name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// One collection by name.
    pub fn organizer_collection(&self, name: &str) -> Result<OrganizerCollection, Error> {
        let name = organizer_collection_name(name)?;
        self.conn
            .query_row(
                &format!("{COLLECTION} WHERE c.name = ?1"),
                [&name],
                collection_row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no collection {name:?}")))
    }

    /// Every collection, by name.
    pub fn organizer_collections(&self) -> Result<Vec<OrganizerCollection>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!("{COLLECTION} ORDER BY c.name"))
            .map_err(db_err)?;
        let rows = stmt.query_map([], collection_row).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Every tag in use, with how many items carry it.
    pub fn organizer_tags(&self) -> Result<Vec<(String, u64)>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT tag, count(*) FROM organizer_tags GROUP BY tag ORDER BY tag")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The distinct values linked under `kind`, with how many items each.
    pub fn organizer_link_values(&self, kind: &str) -> Result<Vec<(String, u64)>, Error> {
        let kind = kind.trim().to_lowercase();
        if !ORGANIZER_LINK_KINDS.contains(&kind.as_str()) {
            return Err(invalid(format!("unknown link kind {kind:?}")));
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT value, count(*) FROM organizer_links WHERE kind = ?1 GROUP BY value ORDER BY value",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([kind], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Ids of items that exist, in the order given, without duplicates.
    pub fn organizer_item_ids(&self, ids: &[i64]) -> Result<Vec<i64>, Error> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            let found: Option<i64> = self
                .conn
                .query_row("SELECT id FROM organizer_items WHERE id = ?1", [id], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(db_err)?;
            if found.is_none() {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("no organizer item {id}"),
                ));
            }
            out.push(id);
        }
        Ok(out)
    }
}

const COLLECTION: &str = "SELECT c.id, c.name, c.description, c.created_ms, c.created_by,
       (SELECT count(*) FROM organizer_members m WHERE m.collection_id = c.id)
  FROM organizer_collections c";

fn collection_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrganizerCollection> {
    Ok(OrganizerCollection {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        created_ms: r.get(3)?,
        created_by: r.get(4)?,
        items: r.get::<_, i64>(5)? as u64,
    })
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests;
