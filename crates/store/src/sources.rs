//! What in a page sent a flow (migration 49), as a linked managed browser
//! told it: the whole [`RequestSource`] in `flow_sources`, and what lists
//! show and queries ask for in the flow's row (`sent_by`, `page`, `tab`).
//!
//! It describes recorded traffic, so like the flows themselves it is not
//! audited. What is stored for a flow is never replaced.

use oxytalon_model::{Error, RequestSource};
use rusqlite::{OptionalExtension, params};

use crate::{FlowReader, Store, db_err};

pub(crate) const MIGRATION: &str = r#"
ALTER TABLE flows ADD COLUMN sent_by TEXT;
ALTER TABLE flows ADD COLUMN page TEXT;
ALTER TABLE flows ADD COLUMN tab INTEGER;
CREATE TABLE flow_sources (
    flow_id  INTEGER PRIMARY KEY,
    source   TEXT NOT NULL
);
"#;

impl Store {
    /// Keep what sent flow `flow_id`. `false` when the flow has a source
    /// already (it stays) or does not exist.
    pub fn set_flow_source(&mut self, flow_id: i64, s: &RequestSource) -> Result<bool, Error> {
        let s = s.clone().bounded();
        let json = serde_json::to_string(&s).map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let new = tx
            .execute(
                "INSERT OR IGNORE INTO flow_sources (flow_id, source)
                 SELECT id, ?2 FROM flows WHERE id = ?1",
                params![flow_id, json],
            )
            .map_err(db_err)?;
        if new > 0 {
            tx.execute(
                "UPDATE flows SET sent_by = ?2, page = ?3, tab = ?4 WHERE id = ?1",
                params![
                    flow_id,
                    s.sent_by(),
                    (!s.page.is_empty()).then_some(&s.page),
                    (s.tab > 0).then_some(s.tab),
                ],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(new > 0)
    }
}

impl FlowReader {
    /// What sent flow `flow_id`, when a linked browser said so.
    pub fn flow_source(&self, flow_id: i64) -> Result<Option<RequestSource>, Error> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT source FROM flow_sources WHERE flow_id = ?1",
                [flow_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        json.map(|j| {
            serde_json::from_str(&j)
                .map_err(|e| Error::internal(format!("source of flow {flow_id}: {e}")))
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Page, Query};
    use oxytalon_model::{
        CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, SourceFrame, SourceKind,
    };

    fn flow() -> NewFlow {
        NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Https,
            host: "lab.test".into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: b"GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n".to_vec(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: None,
            status: None,
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: vec![],
        }
    }

    #[test]
    fn a_source_is_kept_once_listed_and_found() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let a = s.insert_flow(&flow()).unwrap().0;
        let b = s.insert_flow(&flow()).unwrap().0;
        let c = s.insert_flow(&flow()).unwrap().0;
        let script = RequestSource {
            kind: SourceKind::Script,
            page: "https://lab.test/cart".into(),
            tab: 2,
            stack: vec![SourceFrame {
                function: "sign".into(),
                url: "https://lab.test/app.js".into(),
                line: 12,
                column: 7,
                after: None,
            }],
            ..Default::default()
        };
        assert!(s.set_flow_source(a, &script).unwrap());
        assert!(s.set_flow_source(b, &RequestSource::default()).unwrap());
        // Never replaced, and never for a flow that is not there.
        assert!(!s.set_flow_source(a, &RequestSource::default()).unwrap());
        assert!(!s.set_flow_source(999, &script).unwrap());

        let r = s.flow_reader().unwrap();
        assert_eq!(r.flow_source(a).unwrap(), Some(script));
        assert_eq!(r.flow_source(c).unwrap(), None);
        assert_eq!(r.flow_source(999).unwrap(), None);
        let found = |q: &str| -> Vec<i64> {
            let page = Page {
                after: None,
                limit: 100,
                oldest_first: true,
            };
            let rows = r.query(&Query::parse(q).unwrap(), page).unwrap();
            rows.iter().map(|f| f.id).collect()
        };
        assert_eq!(found("sent_by~sign"), [a]);
        assert_eq!(found("sent_by~app.js:12 AND tab=2"), [a]);
        assert_eq!(found("page:https://lab.test/*"), [a]);
        assert_eq!(found("sent_by:browser"), [b]);
        assert_eq!(found("tab>0"), [a]);
        assert_eq!(found("NOT sent_by:*"), [c]);
        let all = r
            .query(
                &Query::parse("").unwrap(),
                Page {
                    after: None,
                    limit: 1,
                    oldest_first: true,
                },
            )
            .unwrap();
        assert_eq!(
            all[0].sent_by.as_deref(),
            Some("sign (https://lab.test/app.js:12:7)")
        );
        assert_eq!(all[0].tab, Some(2));
    }
}
