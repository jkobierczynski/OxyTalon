//! The request an active scan started from when it found something, kept with
//! the finding so that a retest can run the same rule again. The evidence
//! flow holds the changed request, which is not always enough to get back to
//! the original one.

use oxytalon_model::Error;
use rusqlite::{OptionalExtension, params};

use crate::blob::BlobStore;
use crate::{Store, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE finding_bases (
    finding_id   INTEGER PRIMARY KEY REFERENCES findings(id),
    request_hash TEXT NOT NULL,
    strength     TEXT NOT NULL,
    updated_ms   INTEGER NOT NULL
);
"#;

/// Where a finding's rule started: the unchanged request (a blob) and the
/// strength it ran at.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FindingBase {
    pub request_hash: String,
    pub strength: String,
}

impl Store {
    /// Keep a base request in the blob store and return what to store with
    /// the findings that start from it.
    pub fn keep_finding_base(&self, request: &[u8], strength: &str) -> Result<FindingBase, Error> {
        Ok(FindingBase {
            request_hash: BlobStore::new(&self.dir).put(request)?,
            strength: strength.to_string(),
        })
    }

    /// Set a finding's base; a later scan that sees it again replaces it.
    pub fn set_finding_base(&self, finding_id: i64, base: &FindingBase) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO finding_bases (finding_id, request_hash, strength, updated_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(finding_id) DO UPDATE SET
                   request_hash = excluded.request_hash,
                   strength = excluded.strength,
                   updated_ms = excluded.updated_ms",
                params![finding_id, base.request_hash, base.strength, now_ms()],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// A finding's base request and strength. `None` for findings recorded
    /// before bases were kept, and for other sources than the active scanner.
    pub fn finding_base(&self, finding_id: i64) -> Result<Option<(Vec<u8>, String)>, Error> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT request_hash, strength FROM finding_bases WHERE finding_id = ?1",
                [finding_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((hash, strength)) = row else {
            return Ok(None);
        };
        // Without its blob a base is of no use, but the finding still is.
        Ok(BlobStore::new(&self.dir)
            .get(&hash)
            .ok()
            .map(|request| (request, strength)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base_round_trips_overwrites_and_needs_its_blob() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        // No finding row is needed to exercise the base table itself.
        s.conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();

        let base = s
            .keep_finding_base(b"GET /a?id=1 HTTP/1.1\r\n\r\n", "high")
            .unwrap();
        s.set_finding_base(7, &base).unwrap();
        let got = s.finding_base(7).unwrap().expect("a base");
        assert_eq!(got.0, b"GET /a?id=1 HTTP/1.1\r\n\r\n");
        assert_eq!(got.1, "high");

        // A later scan that sees the finding again replaces the base.
        let base2 = s
            .keep_finding_base(b"GET /b?id=2 HTTP/1.1\r\n\r\n", "medium")
            .unwrap();
        s.set_finding_base(7, &base2).unwrap();
        let got = s.finding_base(7).unwrap().unwrap();
        assert_eq!(got.0, b"GET /b?id=2 HTTP/1.1\r\n\r\n");
        assert_eq!(got.1, "medium");

        // A finding with no base reads as None.
        assert!(s.finding_base(9).unwrap().is_none());

        // A row whose blob is gone is of no use, so it reads as None too.
        s.set_finding_base(
            8,
            &FindingBase {
                request_hash: "deadbeef".into(),
                strength: "low".into(),
            },
        )
        .unwrap();
        assert!(s.finding_base(8).unwrap().is_none());
    }
}
