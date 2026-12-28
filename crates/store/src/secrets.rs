//! Stored secrets, wherever they are kept: listing them, and leaving no old
//! text of one behind in the database's files.
//!
//! `secure_delete` (set in `open_db`) overwrites what is deleted or replaced
//! in the database file. In write-ahead log mode the old text also stands in
//! the log until that is cut, which SQLite does by itself only much later.

use std::time::Duration;

use crate::Store;

/// How long cutting the log waits for readers. A long search can hold it for
/// many seconds, and the store is locked meanwhile, so it is tried again.
const CUT_WAIT: Duration = Duration::from_millis(100);
/// How long other statements wait for a lock.
pub(crate) const BUSY_WAIT: Duration = Duration::from_secs(5);

impl Store {
    /// Cut the write-ahead log, so that the text of a secret that was just
    /// replaced or removed does not stay in it. Every change of a secret
    /// ends with this. `false`: somebody is reading, and
    /// [`Store::cut_log_if_due`] has to finish it. The change itself stands
    /// either way, so a failure is no error of the caller's.
    pub fn cut_log(&self) -> bool {
        let busy = self
            .conn
            .busy_timeout(CUT_WAIT)
            .and_then(|()| {
                self.conn
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        r.get::<_, i64>(0)
                    })
            })
            .map(|busy| busy != 0);
        if let Err(e) = self.conn.busy_timeout(BUSY_WAIT) {
            tracing::warn!("project store: {e}");
        }
        let cut = match busy {
            Ok(busy) => !busy,
            Err(e) => {
                tracing::warn!("cannot cut the write-ahead log: {e}");
                false
            }
        };
        self.log_due.set(!cut);
        cut
    }

    /// Finish what [`Store::cut_log`] could not. Called every few seconds.
    pub fn cut_log_if_due(&self) {
        if self.log_due.get() {
            self.cut_log();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use oxytalon_model::Origin;

    use super::*;

    /// Every file of the project, read whole.
    pub(crate) fn on_disk(dir: &std::path::Path, text: impl AsRef<[u8]>) -> Vec<String> {
        let text = text.as_ref();
        let mut found = Vec::new();
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap();
            if f.file_type().unwrap().is_file() {
                let bytes = std::fs::read(f.path()).unwrap();
                if bytes.windows(text.len()).any(|w| w == text) {
                    found.push(f.file_name().to_string_lossy().into_owned());
                }
            }
        }
        found
    }

    #[test]
    fn a_replaced_or_removed_secret_is_in_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        let me = Origin::User("me".into());
        let p = s
            .create_session_profile(&me, "lab", &serde_json::json!({}), &serde_json::json!({}))
            .unwrap();
        let set = |s: &mut Store, v: Option<&str>| {
            s.set_profile_secret(&me, p.id, "lab", "token", v).unwrap();
        };
        set(&mut s, Some("FIRST-VALUE-0123456789"));
        set(&mut s, Some("SECOND-VALUE-0123456789"));
        assert_eq!(
            on_disk(dir.path(), "FIRST-VALUE-0123456789"),
            [""; 0],
            "replaced"
        );
        set(&mut s, None);
        assert_eq!(
            on_disk(dir.path(), "SECOND-VALUE-0123456789"),
            [""; 0],
            "removed"
        );

        s.store_profile_token(p.id, "@access_token", Some("ISSUED-TOKEN-0123456789"))
            .unwrap();
        s.delete_session_profile(&me, "lab").unwrap();
        assert_eq!(on_disk(dir.path(), "ISSUED-TOKEN-0123456789"), [""; 0]);

        s.set_setting(
            &me,
            "k",
            &serde_json::json!("SETTING-0123456789"),
            "t",
            &serde_json::json!({}),
        )
        .unwrap();
        // The search itself works.
        assert!(!on_disk(dir.path(), "SETTING-0123456789").is_empty());
        s.remove_setting(&me, "k", "t", &serde_json::json!({}))
            .unwrap();
        s.cut_log();
        assert_eq!(on_disk(dir.path(), "SETTING-0123456789"), [""; 0]);
    }

    #[test]
    fn a_reader_delays_cutting_the_log_and_does_not_hold_up_the_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        let me = Origin::User("me".into());
        let p = s
            .create_session_profile(&me, "lab", &serde_json::json!({}), &serde_json::json!({}))
            .unwrap();
        s.set_profile_secret(&me, p.id, "lab", "token", Some("OLD-VALUE-0123456789"))
            .unwrap();
        // What was stored, as it stands in the files.
        let sealed: Vec<u8> = s
            .conn
            .query_row("SELECT sealed FROM secrets", [], |r| r.get(0))
            .unwrap();
        let reader = rusqlite::Connection::open(dir.path().join(crate::DB_FILE)).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM secrets;")
            .unwrap();
        let started = std::time::Instant::now();
        s.set_profile_secret(&me, p.id, "lab", "token", None)
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(4), "did not wait");
        assert!(s.log_due.get());
        reader.execute_batch("COMMIT").unwrap();
        s.cut_log_if_due();
        assert!(!s.log_due.get());
        assert_eq!(on_disk(dir.path(), &sealed), [""; 0]);
    }
}
