//! rusqlite on SQLite3 Multiple Ciphers, which is SQLite with encryption of
//! whole databases. The workspace calls this crate `rusqlite`, so that no
//! crate can use rusqlite without the library it needs: a program that
//! names rusqlite itself would not link.
//!
//! An ordinary database is what it always was. [`encrypted`] makes a
//! connection one to an encrypted database.

#![forbid(unsafe_code)]

pub use rusqlite::*;

/// What encrypts and authenticates every page of a database. Each has a key
/// of 256 bits. Projects have these names in them, so a name stays what it
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// As fast on every processor.
    #[default]
    ChaCha20,
    /// AEGIS-256 (RFC 10032): faster where the processor has instructions
    /// for AES, and many times slower where it has none.
    Aegis,
}

impl Cipher {
    pub const ALL: [Self; 2] = [Self::ChaCha20, Self::Aegis];

    pub fn name(self) -> &'static str {
        match self {
            Self::ChaCha20 => "chacha20-poly1305",
            Self::Aegis => "aegis-256",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }

    /// Whether this computer lacks the instructions the cipher counts on.
    pub fn is_slow_here(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        let aes = std::is_x86_feature_detected!("aes");
        #[cfg(target_arch = "aarch64")]
        let aes = std::arch::is_aarch64_feature_detected!("aes");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let aes = false;
        self == Self::Aegis && !aes
    }

    /// The library's own defaults, said aloud: a later version of it may
    /// have others.
    fn pragmas(self) -> &'static str {
        match self {
            Self::ChaCha20 => "PRAGMA cipher='chacha20'; PRAGMA legacy=0;",
            Self::Aegis => "PRAGMA cipher='aegis'; PRAGMA algorithm='aegis-256';",
        }
    }
}

/// Say that `conn`, which was just opened, is to a database encrypted with
/// `key`. This comes before anything else on it. A wrong key shows at the
/// first read, as `NotADatabase`; what was changed in the file shows when it
/// is read, as `DatabaseCorrupt`.
pub fn encrypted(conn: &Connection, cipher: Cipher, key: &[u8; 32]) -> Result<()> {
    use std::fmt::Write;
    let mut sql = format!("{} PRAGMA key='raw:", cipher.pragmas());
    for b in key {
        let _ = write!(sql, "{b:02x}");
    }
    sql.push_str("';");
    // rusqlite's error would have the statement, and so the key, in it.
    conn.execute_batch(&sql)
        .map_err(|e| match e.sqlite_error().copied() {
            Some(code) => Error::SqliteFailure(code, Some("the key was not taken".into())),
            None => Error::InvalidQuery,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "a planted sentence nobody else writes";

    fn filled(file: &std::path::Path, cipher: Cipher, key: &[u8; 32]) -> Connection {
        let c = Connection::open(file).unwrap();
        encrypted(&c, cipher, key).unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT);")
            .unwrap();
        for _ in 0..200 {
            c.execute("INSERT INTO t VALUES (?1)", [WORDS]).unwrap();
        }
        c
    }

    fn holds(dir: &std::path::Path, what: &[u8]) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| {
                let bytes = std::fs::read(e.path()).unwrap();
                bytes.windows(what.len()).any(|w| w == what)
            })
            .map(|e| e.file_name().display().to_string())
            .collect()
    }

    fn count(file: &std::path::Path, key: Option<(Cipher, &[u8; 32])>) -> Result<i64> {
        let c = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if let Some((cipher, k)) = key {
            encrypted(&c, cipher, k)?;
        }
        c.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
    }

    #[test]
    fn the_library_is_the_one_that_encrypts_and_fits_its_bindings() {
        assert_eq!(version(), libsqlite3_sys::SQLITE_VERSION.to_str().unwrap());
        let c = Connection::open_in_memory().unwrap();
        let v: String = c
            .query_row("SELECT sqlite3mc_version()", [], |r| r.get(0))
            .unwrap();
        assert!(v.contains("2.8.0"), "{v}");
    }

    #[test]
    fn nothing_of_an_encrypted_database_can_be_read_without_its_key() {
        for (cipher, other) in [
            (Cipher::ChaCha20, Cipher::Aegis),
            (Cipher::Aegis, Cipher::ChaCha20),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("x.db");
            let c = filled(&file, cipher, &[7; 32]);
            // While it is open the write-ahead log and the shared memory are
            // there too.
            assert_eq!(holds(dir.path(), WORDS.as_bytes()), [""; 0]);
            assert_eq!(holds(dir.path(), b"SQLite format 3"), [""; 0]);
            assert_eq!(count(&file, Some((cipher, &[7; 32]))).unwrap(), 200);
            for wrong in [None, Some((cipher, &[8; 32])), Some((other, &[7; 32]))] {
                let e = count(&file, wrong).unwrap_err();
                assert_eq!(e.sqlite_error_code(), Some(ErrorCode::NotADatabase));
            }
            drop(c);
            assert_eq!(holds(dir.path(), WORDS.as_bytes()), [""; 0]);
        }
    }

    #[test]
    fn a_changed_page_is_refused() {
        for cipher in Cipher::ALL {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("x.db");
            drop(filled(&file, cipher, &[7; 32]));
            let mut bytes = std::fs::read(&file).unwrap();
            let at = bytes.len() - 2000;
            bytes[at] ^= 1;
            std::fs::write(&file, bytes).unwrap();
            let c = Connection::open(&file).unwrap();
            encrypted(&c, cipher, &[7; 32]).unwrap();
            let e = c
                .query_row("SELECT count(x || '') FROM t", [], |r| r.get::<_, i64>(0))
                .unwrap_err();
            assert_eq!(e.sqlite_error_code(), Some(ErrorCode::DatabaseCorrupt));
        }
    }

    /// Databases that version 2.8.0 of the library wrote. When another
    /// version does not read them, it does not read people's projects.
    #[test]
    fn databases_of_earlier_builds_open() {
        for cipher in Cipher::ALL {
            let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(format!("{}.db", cipher.name()));
            if std::env::var_os("OXYTALON_WRITE_FIXTURES").is_some() {
                assert!(!file.exists(), "a fixture is never written again");
                let c = Connection::open(&file).unwrap();
                encrypted(&c, cipher, &[7; 32]).unwrap();
                c.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('kept');")
                    .unwrap();
            }
            assert_eq!(count(&file, Some((cipher, &[7; 32]))).unwrap(), 1);
        }
    }

    #[test]
    fn a_cipher_has_one_name() {
        for c in Cipher::ALL {
            assert_eq!(Cipher::named(c.name()), Some(c));
        }
        assert_eq!(Cipher::named("rot13"), None);
        assert!(!Cipher::default().is_slow_here());
    }

    #[test]
    fn an_ordinary_database_is_still_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.db");
        let c = Connection::open(&file).unwrap();
        c.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('plain words here');")
            .unwrap();
        drop(c);
        assert_eq!(holds(dir.path(), b"SQLite format 3"), ["x.db"]);
        assert_eq!(holds(dir.path(), b"plain words here"), ["x.db"]);
    }
}
