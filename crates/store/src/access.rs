//! Encrypted projects: where their data is, and what opens them.
//!
//! An encrypted project has two databases. `data.db` is the project, each of
//! its pages encrypted, the write-ahead log included; the blobs are encrypted
//! one by one ([`BlobCipher`]). `project.db`, the file that makes a
//! directory a project, can be read by anyone and holds nothing but the
//! project's key as its holders keep it. It is a database too, with a schema
//! number above every version's, so that an OxyTalon from before this says
//! that the project needs a newer one, and changes nothing.
//!
//! What must stay true:
//! - **A missing key or a missing half never gives an empty project.** Each
//!   is an error that says what is missing, and nothing is made anew.
//! - **A plain `project.db` beside a `data.db` is refused.** Somebody who
//!   can write to the directory must not get a person to go on in a project
//!   that is not encrypted and looks like theirs.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxytalon_model::{Error, ErrorCode};
pub use rusqlite::Cipher;
use rusqlite::{Connection, OpenFlags, params};

use crate::blob::{BlobCipher, BlobStore};
use crate::moving;
use crate::vault::KeyRow;
use crate::{DB_FILE, OLDEST_READER_KEY, db_err, now_ms};

/// The data of an encrypted project.
pub const DATA_FILE: &str = "data.db";

/// "oxyE", in the header of the `project.db` of an encrypted project.
const APPLICATION_ID: i32 = 0x6f78_7945;
/// Where SQLite keeps it in the file.
const APPLICATION_ID_AT: usize = 68;
/// Above every schema number a version of OxyTalon will ever know.
const NO_READER: i64 = 1_000_000;
/// The setting that names what the database is encrypted with.
const CIPHER_KEY: &str = "cipher";

/// What opens an encrypted project: the key of its database and the cipher
/// of its blobs. It has no `Debug`, so that no log shows it.
#[derive(Clone)]
pub struct Access {
    cipher: Cipher,
    db: [u8; 32],
    blobs: Arc<dyn BlobCipher>,
}

impl Access {
    pub fn new(cipher: Cipher, db: [u8; 32], blobs: Arc<dyn BlobCipher>) -> Self {
        Self { cipher, db, blobs }
    }

    pub(crate) fn db(&self) -> &[u8; 32] {
        &self.db
    }

    pub(crate) fn cipher(&self) -> Cipher {
        self.cipher
    }
}

/// What anybody can read of an encrypted project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub cipher: Cipher,
    /// The project's key as each of its holders keeps it.
    pub keys: Vec<KeyRow>,
}

fn conflict(why: String) -> Error {
    Error::new(ErrorCode::Conflict, why)
}

pub(crate) fn data_file(dir: &Path, access: Option<&Access>) -> PathBuf {
    dir.join(match access {
        Some(_) => DATA_FILE,
        None => DB_FILE,
    })
}

pub(crate) fn blobs(dir: &Path, access: Option<&Access>) -> BlobStore {
    match access {
        Some(a) => BlobStore::encrypted(dir, a.blobs.clone()),
        None => BlobStore::new(dir),
    }
}

#[doc(hidden)]
pub type AsItIs = Connection;

/// For tests: a connection to the database as it lies there, which brings
/// nothing in it up to date.
#[doc(hidden)]
pub fn as_it_is(dir: &Path, access: Option<&Access>) -> Result<AsItIs, Error> {
    let conn = Connection::open(data_file(dir, access)).map_err(db_err)?;
    start(&conn, access)?;
    Ok(conn)
}

/// The first thing done on every connection.
pub(crate) fn start(conn: &Connection, access: Option<&Access>) -> Result<(), Error> {
    let Some(a) = access else {
        // The library keeps temporary tables in memory unless it is told
        // otherwise. Only an encrypted project needs that: rebuilding a
        // large one takes as much memory as it is large.
        return conn
            .execute_batch("PRAGMA temp_store=FILE;")
            .map_err(db_err);
    };
    rusqlite::encrypted(conn, a.cipher, &a.db).map_err(db_err)?;
    conn.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
        .map_err(|e| match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt) => {
                conflict(format!(
                    "{DATA_FILE} does not open with the key in {DB_FILE}: the two are not of the same project, or one is damaged. Nothing was changed"
                ))
            }
            _ => db_err(e),
        })
}

/// What can be read of `dir` when it is an encrypted project, `None` when it
/// is one that is not. An error when it is no project, or half of one.
pub fn sealed(dir: &Path) -> Result<Option<Sealed>, Error> {
    let file = dir.join(DB_FILE);
    let data = dir.join(DATA_FILE).exists();
    if !file.exists() {
        if moving::is_decided(dir) {
            return Err(conflict(format!(
                "moving {} to encrypted files was stopped before its end. Opening it with this OxyTalon finishes that",
                dir.display()
            )));
        }
        return Err(match data {
            true => half(dir),
            false => Error::new(
                ErrorCode::NotFound,
                format!(
                    "{} is not an OxyTalon project (run `oxytalon init`)",
                    dir.display()
                ),
            ),
        });
    }
    match (is_stub(&file)?, data) {
        (false, false) => return Ok(None),
        (false, true) => {
            return Err(conflict(format!(
                "{} has {DATA_FILE}, the data of an encrypted project, but its {DB_FILE} is that of another one, which is not encrypted. Put the right {DB_FILE} back; nothing was changed",
                dir.display()
            )));
        }
        (true, false) => {
            return Err(conflict(format!(
                "{} is an encrypted project without its data: {DATA_FILE} is missing. Copy it from where {DB_FILE} came from",
                dir.display()
            )));
        }
        (true, true) => {}
    }
    let conn = Connection::open_with_flags(
        &file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_err)?;
    let damaged = |e| conflict(format!("{} is damaged: {e}", file.display()));
    let name: String = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [CIPHER_KEY],
            |r| r.get(0),
        )
        .map_err(damaged)?;
    let Some(cipher) = Cipher::named(&name) else {
        return Err(conflict(format!(
            "{} is encrypted with {name:?}, which this OxyTalon does not know: a newer OxyTalon is needed. Nothing was changed",
            dir.display()
        )));
    };
    let keys = conn
        .prepare("SELECT holder, key_ref, wrapped FROM data_keys ORDER BY created_ms, holder")
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok(KeyRow {
                    holder: r.get(0)?,
                    key_ref: r.get(1)?,
                    wrapped: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .map_err(damaged)?;
    Ok(Some(Sealed { cipher, keys }))
}

fn half(dir: &Path) -> Error {
    conflict(format!(
        "{} has {DATA_FILE}, the data of an encrypted project, but not its {DB_FILE}, which holds the key. Put {DB_FILE} back. Only when `oxytalon init --encrypt` was interrupted there is nothing in it to lose: remove {DATA_FILE} and start again",
        dir.display()
    ))
}

/// A new project never goes where one is, or where the data of one is.
pub(crate) fn check_new(dir: &Path) -> Result<(), Error> {
    if dir.join(DB_FILE).exists() {
        return Err(conflict(format!("{} is already a project", dir.display())));
    }
    if dir.join(DATA_FILE).exists() {
        return Err(half(dir));
    }
    let work = dir.join(moving::WORK);
    if work.exists() {
        return Err(conflict(format!(
            "{} is what a move of a project to encrypted files left, and may have its data",
            work.display()
        )));
    }
    Ok(())
}

fn is_stub(file: &Path) -> Result<bool, Error> {
    let mut head = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(100).read_to_end(&mut head))
        .map_err(|e| Error::internal(format!("cannot read {}: {e}", file.display())))?;
    Ok(head.get(APPLICATION_ID_AT..APPLICATION_ID_AT + 4) == Some(&APPLICATION_ID.to_be_bytes()))
}

/// Write the readable half of a project that is encrypted with the key that
/// each of `keys` has wrapped. What was there is replaced as a whole, or not at all.
pub fn write_stub(dir: &Path, cipher: Cipher, keys: &[KeyRow]) -> Result<(), Error> {
    let fail = |e: std::io::Error| Error::internal(format!("cannot write {DB_FILE}: {e}"));
    // Owner-only like every file `tempfile` makes, and removed on an error.
    let tmp = tempfile::Builder::new()
        .prefix(".project-")
        .tempfile_in(dir)
        .map_err(fail)?
        .into_temp_path();
    let conn = Connection::open(&tmp).map_err(db_err)?;
    conn.execute_batch(&format!(
        "PRAGMA application_id={APPLICATION_ID}; PRAGMA user_version={NO_READER};
         CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE data_keys (
             holder     TEXT PRIMARY KEY,
             key_ref    TEXT NOT NULL,
             wrapped    BLOB NOT NULL,
             created_ms INTEGER NOT NULL
         );"
    ))
    .and_then(|()| {
        conn.execute(
            "INSERT INTO settings VALUES (?1, ?2), (?3, ?4)",
            params![
                OLDEST_READER_KEY,
                NO_READER.to_string(),
                CIPHER_KEY,
                cipher.name()
            ],
        )?;
        for key in keys {
            conn.execute(
                "INSERT INTO data_keys VALUES (?1, ?2, ?3, ?4)",
                params![key.holder, key.key_ref, key.wrapped, now_ms()],
            )?;
        }
        Ok(())
    })
    .map_err(db_err)?;
    conn.close().map_err(|(_, e)| db_err(e))?;
    tmp.persist(dir.join(DB_FILE)).map_err(|e| fail(e.error))?;
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(fail)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Store;
    use crate::secrets::tests::on_disk;

    /// Hides what it is given and checks the name, and is no encryption.
    struct Fake;

    impl BlobCipher for Fake {
        fn name(&self, digest: &str) -> String {
            digest.chars().rev().collect()
        }
        fn seal(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(name.bytes().chain(bytes.iter().map(|b| b ^ 0xa5)).collect())
        }
        fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
            sealed
                .strip_prefix(name.as_bytes())
                .map(|b| b.iter().map(|b| b ^ 0xa5).collect())
                .ok_or_else(|| Error::internal("not this blob"))
        }
    }

    const PLANTED: &str = "a planted sentence nobody else writes";

    pub(crate) fn access(key: u8) -> Access {
        with(Cipher::default(), key)
    }

    pub(crate) fn with(cipher: Cipher, key: u8) -> Access {
        Access::new(cipher, [key; 32], Arc::new(Fake))
    }

    pub(crate) fn row() -> KeyRow {
        KeyRow {
            holder: "key-file".into(),
            key_ref: "ref".into(),
            wrapped: vec![1, 2, 3],
        }
    }

    fn made() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create_encrypted(dir.path(), access(7), &row()).unwrap();
        (dir, s)
    }

    #[test]
    fn what_is_stored_is_in_no_file() {
        let (dir, s) = made();
        s.append_audit(
            &oxytalon_model::Origin::System,
            PLANTED,
            &serde_json::json!({}),
            "ok",
        )
        .unwrap();
        let body = PLANTED.repeat(50);
        let hash = s.blobs().put(body.as_bytes()).unwrap();
        // With the write-ahead log still there, and after it is gone.
        assert_eq!(on_disk(dir.path(), PLANTED), [""; 0]);
        assert_eq!(on_disk(dir.path(), "audit_log"), [""; 0]);
        drop(s);
        assert_eq!(on_disk(dir.path(), PLANTED), [""; 0]);
        assert!(
            !dir.path()
                .join("blobs")
                .join(&hash[..2])
                .join(&hash)
                .exists()
        );

        let s = Store::open_encrypted(dir.path(), access(7)).unwrap();
        assert!(s.is_encrypted());
        assert_eq!(s.blobs().get(&hash).unwrap(), body.as_bytes());
        assert!(s.open_again().unwrap().is_encrypted());
        s.flow_reader().unwrap().body(Some(&hash)).unwrap();
        assert_eq!(sealed(dir.path()).unwrap().unwrap().keys, [row()]);
    }

    #[test]
    fn without_the_key_it_does_not_open_and_nothing_changes() {
        let (dir, s) = made();
        drop(s);
        let files = || [DB_FILE, DATA_FILE].map(|f| std::fs::read(dir.path().join(f)).unwrap());
        let before = files();
        let e = Store::open(dir.path()).err().unwrap();
        assert!(e.message.contains("is encrypted"), "{}", e.message);
        let e = Store::open_encrypted(dir.path(), access(8)).err().unwrap();
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains("does not open"), "{}", e.message);
        assert_eq!(files(), before);
        Store::open_encrypted(dir.path(), access(7)).unwrap();
    }

    #[test]
    fn a_project_says_what_it_is_encrypted_with() {
        for cipher in Cipher::ALL {
            let dir = tempfile::tempdir().unwrap();
            let s = Store::create_encrypted(dir.path(), with(cipher, 7), &row()).unwrap();
            drop(s.open_again().unwrap());
            drop(s);
            let found = sealed(dir.path()).unwrap().unwrap();
            assert_eq!((found.cipher, found.keys), (cipher, vec![row()]));
            Store::open_encrypted(dir.path(), with(cipher, 7)).unwrap();
        }
        // One that only a later version knows.
        let (dir, s) = made();
        drop(s);
        let stub = Connection::open(dir.path().join(DB_FILE)).unwrap();
        stub.execute("UPDATE settings SET value = 'x' WHERE key = 'cipher'", [])
            .unwrap();
        drop(stub);
        let e = Store::open_encrypted(dir.path(), access(7)).err().unwrap();
        assert!(e.message.contains("newer OxyTalon"), "{}", e.message);
    }

    #[test]
    fn half_a_project_is_never_made_whole() {
        let (dir, s) = made();
        drop(s);
        let (stub, data) = (dir.path().join(DB_FILE), dir.path().join(DATA_FILE));
        let away = dir.path().join("away");
        let refused = |what: &str| {
            for e in [
                Store::open(dir.path()).err().unwrap(),
                Store::open_encrypted(dir.path(), access(7)).err().unwrap(),
                Store::create(dir.path()).err().unwrap(),
                Store::create_encrypted(dir.path(), access(7), &row())
                    .err()
                    .unwrap(),
            ] {
                assert_eq!(e.code, ErrorCode::Conflict, "{what}: {}", e.message);
            }
        };
        std::fs::rename(&data, &away).unwrap();
        refused("no data");
        assert!(!data.exists());
        std::fs::rename(&away, &data).unwrap();
        std::fs::rename(&stub, &away).unwrap();
        refused("no key");
        assert!(!stub.exists());
        // A project that is not encrypted in the place of the key.
        let other = tempfile::tempdir().unwrap();
        drop(Store::create(other.path()).unwrap());
        std::fs::copy(other.path().join(DB_FILE), &stub).unwrap();
        refused("another project");
    }

    /// As the versions before this one look at it: they know nothing of
    /// encryption, and say that a newer OxyTalon is needed.
    #[test]
    fn an_older_version_refuses_it_and_says_why() {
        let (dir, s) = made();
        drop(s);
        let data = std::fs::read(dir.path().join(DATA_FILE)).unwrap();
        let e = Store::open_db(dir.path(), None).err().unwrap();
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains("newer OxyTalon"), "{}", e.message);
        assert_eq!(std::fs::read(dir.path().join(DATA_FILE)).unwrap(), data);
        Store::open_encrypted(dir.path(), access(7)).unwrap();
    }

    #[test]
    fn a_blob_in_the_place_of_another_one_does_not_open() {
        let (_dir, s) = made();
        let b = s.blobs();
        let (x, y) = (b.put(b"one").unwrap(), b.put(b"two").unwrap());
        std::fs::copy(b.file(&x), b.file(&y)).unwrap();
        b.get(&y).unwrap_err();
        assert_eq!(b.get(&x).unwrap(), b"one");
    }
}
