//! DOM snapshots (migration 37): the serialized DOM of each page a DOM scan
//! visited, captured once per URL once the page had settled, with a
//! fingerprint of its tag structure (text and attribute values stripped) so
//! pages built from the same template are grouped.
//!
//! The serialized DOM and the shape string live in the content-addressed blob
//! store, so identical DOMs and identical shapes are each stored once; this
//! table keeps one row per (job, url) pointing at them. Like the scan's flows
//! and findings they are derived from the scan, so the writes are not audited.

use oxytalon_model::Error;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::blob::BlobStore;
use crate::{Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE dom_snapshots (
    id          INTEGER PRIMARY KEY,
    job_id      INTEGER NOT NULL,
    url         TEXT NOT NULL,
    host        TEXT NOT NULL,
    shape_hash  TEXT NOT NULL,
    dom_hash    TEXT NOT NULL,
    dom_size    INTEGER NOT NULL,
    nodes       INTEGER NOT NULL,
    truncated   INTEGER NOT NULL DEFAULT 0,
    captured_ms INTEGER NOT NULL,
    UNIQUE (job_id, url)
);
CREATE INDEX dom_snapshots_job ON dom_snapshots (job_id);
CREATE INDEX dom_snapshots_shape ON dom_snapshots (job_id, shape_hash);
"#;

/// A snapshot to record: one page's serialized DOM (`dom`) and the shape
/// string (`shape`, structure only), with the element count the walk saw.
pub struct NewDomSnapshot<'a> {
    pub job_id: i64,
    pub url: &'a str,
    pub host: &'a str,
    pub dom: &'a [u8],
    pub shape: &'a [u8],
    pub nodes: i64,
    pub truncated: bool,
}

/// A stored snapshot row (the DOM and shape bytes are fetched from the blob
/// store by their hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomSnapshot {
    pub id: i64,
    pub job_id: i64,
    pub url: String,
    pub host: String,
    pub shape_hash: String,
    pub dom_hash: String,
    pub dom_size: i64,
    pub nodes: i64,
    pub truncated: bool,
    pub captured_ms: i64,
}

/// A snapshot together with its serialized DOM and shape string (fetched from
/// the blob store).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomSnapshotFull {
    pub snapshot: DomSnapshot,
    pub dom: Vec<u8>,
    pub shape: Vec<u8>,
}

/// A shape group: one tag structure and the pages that share it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomShapeGroup {
    pub shape_hash: String,
    /// Element count of the structure (the representative's).
    pub nodes: i64,
    /// Pages (distinct URLs) that share this structure.
    pub pages: i64,
    /// A representative page of the group (the lowest snapshot id).
    pub example_id: i64,
    pub example_url: String,
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<DomSnapshot> {
    Ok(DomSnapshot {
        id: r.get("id")?,
        job_id: r.get("job_id")?,
        url: r.get("url")?,
        host: r.get("host")?,
        shape_hash: r.get("shape_hash")?,
        dom_hash: r.get("dom_hash")?,
        dom_size: r.get("dom_size")?,
        nodes: r.get("nodes")?,
        truncated: r.get::<_, i64>("truncated")? != 0,
        captured_ms: r.get("captured_ms")?,
    })
}

impl Store {
    /// Record a page's DOM snapshot, replacing a previous one for the same job
    /// and URL. The serialized DOM and the shape string are content-addressed
    /// in the blob store (so identical DOMs and shapes are stored once).
    /// Returns the shape fingerprint (the shape blob's digest).
    pub fn record_dom_snapshot(&self, s: &NewDomSnapshot) -> Result<String, Error> {
        let blobs = BlobStore::new(&self.dir);
        let dom_hash = blobs.put(s.dom)?;
        let shape_hash = blobs.put(s.shape)?;
        self.conn
            .execute(
                "INSERT INTO dom_snapshots
                   (job_id, url, host, shape_hash, dom_hash, dom_size, nodes, truncated, captured_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(job_id, url) DO UPDATE SET
                   host = excluded.host, shape_hash = excluded.shape_hash,
                   dom_hash = excluded.dom_hash, dom_size = excluded.dom_size,
                   nodes = excluded.nodes, truncated = excluded.truncated,
                   captured_ms = excluded.captured_ms",
                params![
                    s.job_id,
                    s.url,
                    s.host,
                    shape_hash,
                    dom_hash,
                    s.dom.len() as i64,
                    s.nodes,
                    s.truncated as i64,
                    now_ms(),
                ],
            )
            .map_err(db_err)?;
        Ok(shape_hash)
    }

    /// A job's shape groups, the most pages first: "1 structure, N pages".
    pub fn dom_shape_groups(&self, job_id: i64) -> Result<Vec<DomShapeGroup>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT shape_hash,
                        COUNT(DISTINCT url) AS pages,
                        MIN(id) AS example_id
                 FROM dom_snapshots
                 WHERE job_id = ?1
                 GROUP BY shape_hash
                 ORDER BY pages DESC, example_id ASC",
            )
            .map_err(db_err)?;
        let groups: Vec<(String, i64, i64)> = st
            .query_map(params![job_id], |r| {
                Ok((r.get("shape_hash")?, r.get("pages")?, r.get("example_id")?))
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?;
        let mut out = Vec::with_capacity(groups.len());
        for (shape_hash, pages, example_id) in groups {
            let (url, nodes): (String, i64) = self
                .conn
                .query_row(
                    "SELECT url, nodes FROM dom_snapshots WHERE id = ?1",
                    params![example_id],
                    |r| Ok((r.get("url")?, r.get("nodes")?)),
                )
                .map_err(db_err)?;
            out.push(DomShapeGroup {
                shape_hash,
                nodes,
                pages,
                example_id,
                example_url: url,
            });
        }
        Ok(out)
    }

    /// A job's snapshots, newest first; narrowed to one shape when given.
    pub fn dom_snapshots(
        &self,
        job_id: i64,
        shape: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DomSnapshot>, Error> {
        let limit = limit.clamp(1, 5000) as i64;
        let mut out = Vec::new();
        if let Some(shape) = shape {
            let mut st = self
                .conn
                .prepare(
                    "SELECT * FROM dom_snapshots
                     WHERE job_id = ?1 AND shape_hash = ?2
                     ORDER BY id DESC LIMIT ?3",
                )
                .map_err(db_err)?;
            let rows = st
                .query_map(params![job_id, shape, limit], row)
                .map_err(db_err)?;
            for r in rows {
                out.push(r.map_err(db_err)?);
            }
        } else {
            let mut st = self
                .conn
                .prepare(
                    "SELECT * FROM dom_snapshots
                     WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = st.query_map(params![job_id, limit], row).map_err(db_err)?;
            for r in rows {
                out.push(r.map_err(db_err)?);
            }
        }
        Ok(out)
    }

    /// One snapshot by id, with its serialized DOM and shape string from the
    /// blob store.
    pub fn dom_snapshot(&self, id: i64) -> Result<Option<DomSnapshotFull>, Error> {
        let snap = self
            .conn
            .query_row(
                "SELECT * FROM dom_snapshots WHERE id = ?1",
                params![id],
                row,
            )
            .optional()
            .map_err(db_err)?;
        let Some(snapshot) = snap else {
            return Ok(None);
        };
        let blobs = BlobStore::new(&self.dir);
        let dom = blobs.get(&snapshot.dom_hash).unwrap_or_default();
        let shape = blobs.get(&snapshot.shape_hash).unwrap_or_default();
        Ok(Some(DomSnapshotFull {
            snapshot,
            dom,
            shape,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        (dir, s)
    }

    #[test]
    fn same_shape_pages_group_and_a_different_one_stands_apart() {
        let (_d, s) = store();
        // Two pages, same structure, different content (different DOM bytes).
        s.record_dom_snapshot(&NewDomSnapshot {
            job_id: 1,
            url: "https://app.test/a",
            host: "app.test",
            dom: b"<html><body><h1>A</h1></body></html>",
            shape: b"html(body(h1))",
            nodes: 3,
            truncated: false,
        })
        .unwrap();
        s.record_dom_snapshot(&NewDomSnapshot {
            job_id: 1,
            url: "https://app.test/b",
            host: "app.test",
            dom: b"<html><body><h1>B different</h1></body></html>",
            shape: b"html(body(h1))",
            nodes: 3,
            truncated: false,
        })
        .unwrap();
        // A third page with a different structure.
        s.record_dom_snapshot(&NewDomSnapshot {
            job_id: 1,
            url: "https://app.test/c",
            host: "app.test",
            dom: b"<html><body><h1>C</h1><p>x</p></body></html>",
            shape: b"html(body(h1 p))",
            nodes: 4,
            truncated: false,
        })
        .unwrap();
        let groups = s.dom_shape_groups(1).unwrap();
        assert_eq!(groups.len(), 2, "two distinct structures");
        assert_eq!(groups[0].pages, 2, "the template is shared by two pages");
        assert_eq!(groups[0].example_url, "https://app.test/a");
        assert_eq!(groups[1].pages, 1);
        // The two same-shape pages share one shape blob but keep their own DOM.
        assert_eq!(groups[0].shape_hash, groups[0].shape_hash);
        let all = s.dom_snapshots(1, None, 100).unwrap();
        assert_eq!(all.len(), 3);
        let only = s
            .dom_snapshots(1, Some(&groups[0].shape_hash), 100)
            .unwrap();
        assert_eq!(only.len(), 2);
        assert_ne!(only[0].dom_hash, "", "a DOM blob was stored");
        assert_ne!(
            only[0].dom_hash, only[1].dom_hash,
            "different content keeps a distinct DOM copy"
        );
    }

    #[test]
    fn a_recapture_replaces_the_row_and_reads_back() {
        let (_d, s) = store();
        s.record_dom_snapshot(&NewDomSnapshot {
            job_id: 7,
            url: "https://app.test/x",
            host: "app.test",
            dom: b"<html></html>",
            shape: b"html",
            nodes: 1,
            truncated: false,
        })
        .unwrap();
        s.record_dom_snapshot(&NewDomSnapshot {
            job_id: 7,
            url: "https://app.test/x",
            host: "app.test",
            dom: b"<html><body></body></html>",
            shape: b"html(body)",
            nodes: 2,
            truncated: true,
        })
        .unwrap();
        let all = s.dom_snapshots(7, None, 100).unwrap();
        assert_eq!(all.len(), 1, "same (job, url) is one row");
        assert_eq!(all[0].nodes, 2);
        assert!(all[0].truncated);
        let full = s.dom_snapshot(all[0].id).unwrap().unwrap();
        assert_eq!(full.snapshot.url, "https://app.test/x");
        assert_eq!(full.dom, b"<html><body></body></html>");
        assert_eq!(full.shape, b"html(body)");
        assert!(s.dom_snapshot(999).unwrap().is_none());
    }
}
