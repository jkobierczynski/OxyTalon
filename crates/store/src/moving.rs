//! Moving a project to an encrypted one, and an encrypted one to another
//! key: everything is written anew beside the old files and then takes their
//! place.
//!
//! It happens in the directory `.moving` inside the project, in this order:
//!
//! 1. The copy is made in `.moving`: `data.db`, `blobs` and the readable
//!    `project.db`. Each is read back and compared. Until this is done, a
//!    move that is stopped leaves the old project as it was.
//! 2. `project.db` is renamed to `.moving/old-project.db`. That one rename
//!    decides: from here on the move is only ever finished ([`settle`]), and
//!    meanwhile the directory is no project, for earlier versions too.
//! 3. The old files go to `.moving` one by one and the new ones come out,
//!    `project.db` last.
//! 4. The daemon's log and what is left in `.moving` are written over, and
//!    `.moving` is removed.
//!
//! Whoever opens a project holds its lock and calls [`settle`] first.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use sha2::{Digest, Sha256};

use crate::access::{self, Access, DATA_FILE};
use crate::blob::BLOB_DIR;
use crate::vault::KeyRow;
use crate::{DB_FILE, Store, db_err};

/// Where a move does its work.
pub const WORK: &str = ".moving";
/// The daemon's log, in a project.
pub const DAEMON_LOG: &str = "run/daemon.log";
/// What the old files are called there.
const OLD: &str = "old-";

/// The new files in the order in which they take their place. The one that
/// makes the directory a project is the last.
const PARTS: [&str; 3] = [DATA_FILE, BLOB_DIR, DB_FILE];

fn conflict(why: String) -> Error {
    Error::new(ErrorCode::Conflict, why)
}

pub(crate) fn io(what: &str, path: &Path, e: &std::io::Error) -> Error {
    Error::internal(format!("cannot {what} {}: {e}", path.display()))
}

fn old(name: &str) -> String {
    format!("{OLD}{name}")
}

fn is_there(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Whether `dir` is a project, one whose move has to be finished included.
pub fn is_project(dir: &Path) -> bool {
    dir.join(DB_FILE).exists() || is_decided(dir)
}

/// Whether a move of `dir` was stopped after its one decisive rename.
pub fn is_decided(dir: &Path) -> bool {
    is_there(&dir.join(WORK).join(old(DB_FILE)))
}

/// Renames are on disk only once their directory is.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("write", dir, &e))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// On Windows a file that another program looks at for a moment, as virus
/// scanners do, cannot be renamed.
fn rename(from: &Path, to: &Path) -> Result<(), Error> {
    let mut left = if cfg!(windows) { 50 } else { 0 };
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(_) if left > 0 => {
                left -= 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(io("move", from, &e)),
        }
    }
}

/// Do `f` for every item, several at a time, because each waits for the
/// disk. The first error ends it.
pub(crate) fn each<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let next = AtomicUsize::new(0);
    let failed = Mutex::new(None);
    let work = || {
        while let Some(x) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            if let Err(e) = f(x) {
                next.store(items.len(), Ordering::Relaxed);
                *failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 0..8.min(items.len()) {
            s.spawn(work);
        }
    });
    match failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Every file below `dir`, which may not be there.
pub(crate) fn files(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut all = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io("read", &d, &e)),
        };
        for e in entries {
            let e = e.map_err(|e| io("read", &d, &e))?;
            match e.file_type() {
                Ok(t) if t.is_dir() => dirs.push(e.path()),
                _ => all.push(e.path()),
            }
        }
    }
    all.sort();
    Ok(all)
}

fn size(files: &[PathBuf]) -> u64 {
    files
        .iter()
        .filter_map(|f| f.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// What a query gives, as the number of its rows and a hash of them.
fn rows(conn: &Connection, query: &str) -> Result<(u64, [u8; 32]), Error> {
    let mut s = conn.prepare(query).map_err(db_err)?;
    let columns = s.column_count();
    let mut hash = Sha256::new();
    let mut count = 0;
    let mut r = s.query([]).map_err(db_err)?;
    while let Some(row) = r.next().map_err(db_err)? {
        count += 1;
        for i in 0..columns {
            let number;
            let (kind, bytes): (u8, &[u8]) = match row.get_ref(i).map_err(db_err)? {
                ValueRef::Null => (0, &[]),
                ValueRef::Integer(n) => {
                    number = n.to_le_bytes();
                    (1, &number)
                }
                ValueRef::Real(f) => {
                    number = f.to_bits().to_le_bytes();
                    (2, &number)
                }
                ValueRef::Text(t) => (3, t),
                ValueRef::Blob(b) => (4, b),
            };
            hash.update([kind]);
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
    }
    Ok((count, hash.finalize().into()))
}

/// What a database holds: its definitions, and the rows of every ordinary
/// table. Virtual tables are in it through the tables that they keep their
/// own data in.
fn contents(conn: &Connection) -> Result<Vec<(String, u64, [u8; 32])>, Error> {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table'
             AND coalesce(sql, '') NOT LIKE 'CREATE VIRTUAL%' ORDER BY name",
        )
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(db_err)?;
    let (count, hash) = rows(
        conn,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name",
    )?;
    let mut all = vec![(String::new(), count, hash)];
    for t in tables {
        let query = format!("SELECT * FROM \"{}\"", t.replace('"', "\"\""));
        let (count, hash) = rows(conn, &query)?;
        all.push((t, count, hash));
    }
    Ok(all)
}

/// Leave a database as one file, with nothing of it in a log beside it.
pub(crate) fn close(store: Store) -> Result<(), Error> {
    let file = access::data_file(&store.dir, store.access.as_ref());
    let mode: String = store
        .conn
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .map_err(|e| {
            conflict(format!(
                "another program has {} open: {e}. Close it and try again",
                file.display()
            ))
        })?;
    store.conn.close().map_err(|(_, e)| db_err(e))?;
    let mut log = file.clone().into_os_string();
    log.push("-wal");
    if mode != "delete" || is_there(Path::new(&log)) {
        return Err(conflict(format!(
            "another program has {} open. Close it and try again",
            file.display()
        )));
    }
    std::fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|f| f.sync_all())
        .map_err(|e| io("write", &file, &e))
}

/// How a copy is made.
pub struct Options<'a> {
    /// Leave out recorded bodies that are damaged already, instead of
    /// refusing the move.
    pub skip_damaged: bool,
    /// Told now and then how many of how many bytes are done.
    pub progress: &'a (dyn Fn(u64, u64) + Sync),
}

/// A copy of a project, encrypted and compared with what it was made from,
/// that did not take its place yet. Dropped, it is gone.
pub struct Moved {
    dir: PathBuf,
    store: Option<Store>,
    /// Bodies that could not be read and are not in the copy.
    pub damaged: Vec<String>,
}

impl Store {
    /// Copy the database as it is at this moment to `dir`, encrypted with
    /// what `access` has. Others may go on writing to it.
    pub fn copy_database(&self, dir: &Path, access: Access) -> Result<Store, Error> {
        let store = self.copy_rows(dir, access)?;
        // It has nothing in it that was deleted from the old one.
        store.forget_rebuild()?;
        Ok(store)
    }

    fn copy_rows(&self, dir: &Path, access: Access) -> Result<Store, Error> {
        rusqlite::copy_encrypted(
            &self.conn,
            &dir.join(DATA_FILE),
            access.cipher(),
            access.db(),
        )
        .map_err(db_err)?;
        let store = Store::open_db(dir, Some(access))?;
        let check: String = store
            .conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .map_err(db_err)?;
        if check != "ok" {
            return Err(Error::internal(format!(
                "the copy of the database is damaged: {check}"
            )));
        }
        Ok(store)
    }

    /// Copy the whole project, encrypted with what `access` has. Whoever
    /// calls this has the lock of the project.
    pub fn copy_encrypted(&self, access: Access, how: &Options<'_>) -> Result<Moved, Error> {
        let dir = &self.dir;
        for name in PARTS {
            let path = dir.join(name);
            if path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
                return Err(conflict(format!(
                    "{} is a link to another place. Put the files themselves in the project first",
                    path.display()
                )));
            }
        }
        let bodies = files(&dir.join(BLOB_DIR))?;
        let from = access::data_file(dir, self.access.as_ref());
        let database = from.metadata().map(|m| m.len()).unwrap_or(0);
        let total = database + size(&bodies);
        let mut moved = Moved {
            dir: dir.clone(),
            store: None,
            damaged: Vec::new(),
        };
        moved
            .fill(self, access, how, &bodies, database, total)
            .map_err(|e| {
                let mut message =
                    format!("{}. Nothing was changed", e.message.trim_end_matches('.'));
                if e.code == ErrorCode::Internal {
                    message.push_str(&format!(
                        ". The copy needs about {} MB of free space",
                        total / 1_000_000 + 1
                    ));
                }
                Error::new(e.code, message)
            })?;
        Ok(moved)
    }
}

impl Moved {
    fn work(&self) -> PathBuf {
        self.dir.join(WORK)
    }

    fn fill(
        &mut self,
        from: &Store,
        access: Access,
        how: &Options<'_>,
        bodies: &[PathBuf],
        database: u64,
        total: u64,
    ) -> Result<(), Error> {
        let work = self.work();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut make = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
        make.create(&work)
            .and_then(|()| std::fs::create_dir(work.join(BLOB_DIR)))
            .map_err(|e| io("make", &work, &e))?;
        (how.progress)(0, total);

        let store = from.copy_rows(&work, access)?;
        if contents(&from.conn)? != contents(&store.conn)? {
            return Err(Error::internal(
                "the copy of the database is not the same as the original",
            ));
        }
        store.forget_rebuild()?;
        (how.progress)(database, total);

        let (old, new) = (from.blobs(), store.blobs());
        let done = AtomicU64::new(database);
        let damaged = Mutex::new(Vec::new());
        each(bodies, |file| {
            // What a write that was cut short left is no body.
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with(".tmp-") {
                match old.read_file(file) {
                    Ok(bytes) => {
                        let hash = new.put(&bytes)?;
                        if new.get(&hash)? != bytes {
                            return Err(Error::internal("a body was not written as it is"));
                        }
                    }
                    Err(e) if how.skip_damaged => {
                        tracing::warn!("left out {name}: {e}");
                        damaged
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .push(name.to_string());
                    }
                    Err(e) => {
                        return Err(conflict(format!(
                            "a recorded body is damaged and would be lost: {}. Get it back from a backup, or leave such bodies out with --skip-damaged",
                            e.message
                        )));
                    }
                }
            }
            let size = file.metadata().map(|m| m.len()).unwrap_or(0);
            let now = done.fetch_add(size, Ordering::Relaxed) + size;
            (how.progress)(now, total);
            Ok(())
        })?;
        self.damaged = damaged.into_inner().unwrap_or_else(|p| p.into_inner());
        self.damaged.sort();
        self.store = Some(store);
        Ok(())
    }

    /// The copy, for what has to change in it before it is used.
    pub fn store(&mut self) -> &mut Store {
        self.store.as_mut().expect("there until it takes its place")
    }

    /// Put the copy in the place of `from`, the project it was made from, and
    /// wipe the old files. `key` is the new key as its holder keeps it.
    /// After an error the project is the old one, or [`settle`] finishes it.
    pub fn take_place(mut self, from: Store, key: &KeyRow) -> Result<(), Error> {
        let work = self.work();
        let store = self.store.take().expect("there until now");
        let cipher = store
            .access
            .as_ref()
            .map(Access::cipher)
            .expect("the copy is encrypted");
        close(store)?;
        access::write_stub(&work, cipher, std::slice::from_ref(key))?;
        let blobs = work.join(BLOB_DIR);
        for d in std::fs::read_dir(&blobs).map_err(|e| io("read", &blobs, &e))? {
            sync_dir(&d.map_err(|e| io("read", &blobs, &e))?.path())?;
        }
        sync_dir(&blobs)?;
        sync_dir(&work)?;
        close(from)?;

        stop_here(1)?;
        rename(&self.dir.join(DB_FILE), &work.join(old(DB_FILE)))?;
        // Before anything else moves: nothing may reach the disk before this.
        sync_dir(&work)?;
        sync_dir(&self.dir)?;
        finish(&self.dir)
    }
}

impl Drop for Moved {
    fn drop(&mut self) {
        // Open files cannot be removed on Windows.
        self.store = None;
        if !is_decided(&self.dir)
            && let Err(e) = discard(&self.dir)
        {
            tracing::warn!("{e}");
        }
    }
}

/// Remove a copy that did not take its place. All of it is encrypted.
fn discard(dir: &Path) -> Result<(), Error> {
    let work = dir.join(WORK);
    match std::fs::remove_dir_all(&work) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io("remove", &work, &e)),
        _ => Ok(()),
    }
}

/// Finish a move that was stopped, or undo it when it had not decided yet.
/// For whoever has the lock of the project, before it is opened.
pub fn settle(dir: &Path) -> Result<(), Error> {
    let work = dir.join(WORK);
    if !is_there(&work) {
        return Ok(());
    }
    if is_decided(dir) {
        tracing::info!("finishing the move of {} to encrypted files", dir.display());
        return finish(dir);
    }
    if !dir.join(DB_FILE).exists() {
        return Err(conflict(format!(
            "{} has no {DB_FILE}, and {} has not all of what a move leaves. Put back from a backup what was taken out; nothing was changed",
            dir.display(),
            work.display()
        )));
    }
    tracing::info!("removing the unfinished copy in {}", work.display());
    discard(dir)
}

/// Steps 3 and 4. It can stop anywhere and be called again.
fn finish(dir: &Path) -> Result<(), Error> {
    let work = dir.join(WORK);
    if dir.join(DB_FILE).exists() && is_there(&work.join(DB_FILE)) {
        return Err(conflict(format!(
            "{} was being encrypted when somebody put another {DB_FILE} in it. Take that one out to finish; nothing was changed",
            dir.display()
        )));
    }
    for (i, name) in PARTS.into_iter().enumerate() {
        let (new, place) = (work.join(name), dir.join(name));
        stop_here(2 + 2 * i)?;
        if !is_there(&new) {
            continue;
        }
        if is_there(&place) {
            rename(&place, &work.join(old(name)))?;
            sync_dir(&work)?;
        }
        stop_here(3 + 2 * i)?;
        rename(&new, &place)?;
        sync_dir(dir)?;
        sync_dir(&work)?;
    }
    stop_here(8)?;
    // The project is whole again. What cannot be removed now is tried again
    // the next time it is opened.
    if let Err(e) = wipe_old(&work) {
        tracing::error!("the old, readable files are not all gone: {e}");
    }
    Ok(())
}

fn wipe_old(work: &Path) -> Result<(), Error> {
    // What the daemon logged before: names, addresses and errors. It is only
    // emptied, since the daemon that finishes a move is writing to it.
    let log = work.with_file_name(DAEMON_LOG);
    if is_there(&log) {
        write_over(&log)?;
    }
    for name in PARTS {
        let path = work.join(old(name));
        if path.is_dir() {
            each(&files(&path)?, |f| wipe(f))?;
            std::fs::remove_dir_all(&path).map_err(|e| io("remove", &path, &e))?;
        } else if is_there(&path) {
            wipe(&path)?;
        }
        stop_here(9)?;
    }
    std::fs::remove_dir_all(work).map_err(|e| io("remove", work, &e))
}

/// Write over a file and remove it. Nobody can promise that a disk keeps no
/// other copy of it: SSDs, snapshots and backups do.
pub fn wipe(file: &Path) -> Result<(), Error> {
    write_over(file)?;
    std::fs::remove_file(file).map_err(|e| io("remove", file, &e))
}

/// Write over what is in a file, and leave it empty. What a link names stays.
fn write_over(file: &Path) -> Result<(), Error> {
    let over = || -> std::io::Result<()> {
        if file.symlink_metadata()?.is_symlink() {
            return Ok(());
        }
        let mut f = std::fs::File::options().write(true).open(file)?;
        let mut left = f.metadata()?.len();
        let zeros = [0; 65536];
        while left > 0 {
            let n = left.min(zeros.len() as u64);
            f.write_all(&zeros[..n as usize])?;
            left -= n;
        }
        f.sync_all()?;
        f.set_len(0)
    };
    over().map_err(|e| io("write over", file, &e))
}

#[cfg(test)]
thread_local! {
    /// The step before which a move is to stop, as if the power went.
    static STOP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn stop_here(step: usize) -> Result<(), Error> {
    match STOP.get() == step {
        true => Err(Error::internal("stopped by the test")),
        false => Ok(()),
    }
}

#[cfg(not(test))]
fn stop_here(_: usize) -> Result<(), Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::tests::{access, row, with};
    use crate::{Cipher, Origin};

    const PLANTED: &str = "a planted sentence nobody else writes";
    const DELETED: &str = "a sentence that was deleted long ago";

    fn how() -> Options<'static> {
        Options {
            skip_damaged: false,
            progress: &|_, _| {},
        }
    }

    /// The files below `dir` that have `text` in them.
    fn with_text(dir: &Path, text: &str) -> Vec<PathBuf> {
        files(dir)
            .unwrap()
            .into_iter()
            .filter(|f| {
                let b = std::fs::read(f).unwrap();
                b.windows(text.len()).any(|w| w == text.as_bytes())
            })
            .collect()
    }

    fn fill(s: &Store) -> String {
        s.append_audit(&Origin::System, PLANTED, &serde_json::json!({}), "ok")
            .unwrap();
        s.conn
            .execute("INSERT INTO settings VALUES ('gone', ?1)", [DELETED])
            .unwrap();
        s.conn
            .execute("DELETE FROM settings WHERE key = 'gone'", [])
            .unwrap();
        s.blobs().put(b"").unwrap();
        s.blobs().put(PLANTED.repeat(3).as_bytes()).unwrap()
    }

    fn plain() -> (tempfile::TempDir, Store, String) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        let hash = fill(&s);
        let log = dir.path().join(DAEMON_LOG);
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(log, format!("refused {PLANTED}\n")).unwrap();
        (dir, s, hash)
    }

    fn move_to(s: Store, to: Access) -> Result<(), Error> {
        let moved = s.copy_encrypted(to, &how())?;
        moved.take_place(s, &row())
    }

    fn holds(s: &Store, hash: &str) {
        let n: u32 = s
            .conn
            .query_row(
                "SELECT count(*) FROM audit_log WHERE action = ?1",
                [PLANTED],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(s.blobs().get(hash).unwrap(), PLANTED.repeat(3).as_bytes());
        s.verify_audit().unwrap();
    }

    #[test]
    fn a_moved_project_has_everything_and_nothing_of_it_can_be_read() {
        let (dir, s, hash) = plain();
        assert!(!with_text(dir.path(), PLANTED).is_empty());
        move_to(s, access(7)).unwrap();
        assert_eq!(with_text(dir.path(), PLANTED), Vec::<PathBuf>::new());
        assert_eq!(with_text(dir.path(), DELETED), Vec::<PathBuf>::new());
        assert!(!dir.path().join(WORK).exists());
        // A daemon may be writing to it.
        assert_eq!(std::fs::read(dir.path().join(DAEMON_LOG)).unwrap(), b"");
        let s = Store::open_encrypted(dir.path(), access(7)).unwrap();
        holds(&s, &hash);

        // And from there to another key and cipher: the old key opens
        // nothing any more.
        move_to(s, with(Cipher::Aegis, 9)).unwrap();
        assert!(Store::open_encrypted(dir.path(), access(7)).is_err());
        let s = Store::open_encrypted(dir.path(), with(Cipher::Aegis, 9)).unwrap();
        holds(&s, &hash);
    }

    /// Stopped at any step and as often, it is the old project or the new
    /// one, whole.
    #[test]
    fn a_move_that_is_stopped_is_undone_or_finished() {
        for first in 1..=9 {
            for second in first..=9 {
                let (dir, s, hash) = plain();
                STOP.set(first);
                let r = move_to(s, access(7));
                // What can only not be removed yet is no failure.
                assert_eq!(r.is_ok(), first == 9, "{first}");
                STOP.set(second);
                let _ = settle(dir.path());
                STOP.set(0);
                assert!(is_project(dir.path()), "{first} {second}");
                settle(dir.path()).unwrap();
                let s = if first == 1 {
                    Store::open(dir.path()).unwrap()
                } else {
                    assert_eq!(
                        with_text(dir.path(), PLANTED),
                        Vec::<PathBuf>::new(),
                        "{first} {second}"
                    );
                    Store::open_encrypted(dir.path(), access(7)).unwrap()
                };
                holds(&s, &hash);
                assert!(!dir.path().join(WORK).exists());
            }
        }
    }

    #[test]
    fn a_stopped_move_is_never_taken_for_another_project() {
        let (dir, s, _) = plain();
        STOP.set(4);
        move_to(s, access(7)).unwrap_err();
        STOP.set(0);
        let old = files(dir.path()).unwrap();
        for e in [
            access::sealed(dir.path()).err().unwrap(),
            Store::create(dir.path()).err().unwrap(),
        ] {
            assert_eq!(e.code, ErrorCode::Conflict, "{e}");
        }
        // Somebody makes a project there with an older version.
        std::fs::write(dir.path().join(DB_FILE), "another").unwrap();
        assert_eq!(settle(dir.path()).unwrap_err().code, ErrorCode::Conflict);
        std::fs::remove_file(dir.path().join(DB_FILE)).unwrap();
        assert_eq!(files(dir.path()).unwrap(), old, "nothing was touched");

        // The copy is not thrown away where the original is not there.
        let (dir, s, _) = plain();
        let mut copy = s.copy_encrypted(access(7), &how()).unwrap();
        // A process that died has no file open, which Windows minds.
        copy.store = None;
        std::mem::forget(copy);
        drop(s);
        let marker = dir.path().join(DB_FILE);
        std::fs::rename(&marker, dir.path().join("taken")).unwrap();
        assert_eq!(settle(dir.path()).unwrap_err().code, ErrorCode::Conflict);
        assert!(dir.path().join(WORK).join(DATA_FILE).exists());
        std::fs::rename(dir.path().join("taken"), &marker).unwrap();
        settle(dir.path()).unwrap();
        assert!(!dir.path().join(WORK).exists());
    }

    #[test]
    fn a_move_that_would_lose_something_changes_nothing() {
        // A damaged body, and a file that is no body.
        let (dir, s, hash) = plain();
        let other = s.blobs().put(b"another body").unwrap();
        std::fs::write(s.blobs().file(&other), "damaged").unwrap();
        let before = files(dir.path()).unwrap();
        let e = s.copy_encrypted(access(7), &how()).err().unwrap();
        assert!(e.message.contains("--skip-damaged"), "{e}");
        assert!(e.message.contains("Nothing was changed"), "{e}");
        assert_eq!(files(dir.path()).unwrap(), before);
        let moved = s
            .copy_encrypted(
                access(7),
                &Options {
                    skip_damaged: true,
                    ..how()
                },
            )
            .unwrap();
        assert_eq!(moved.damaged, [other]);
        drop(moved);
        assert_eq!(files(dir.path()).unwrap(), before);

        // Another program has the database open: its log would stay.
        let other = Connection::open(dir.path().join(DB_FILE)).unwrap();
        other
            .execute_batch("BEGIN; SELECT * FROM settings;")
            .unwrap();
        s.conn.busy_timeout(Duration::from_millis(10)).unwrap();
        let e = move_to(s, access(7)).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "{e}");
        drop(other);
        settle(dir.path()).unwrap();
        holds(&Store::open(dir.path()).unwrap(), &hash);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let (dir, s, _) = plain();
        let elsewhere = tempfile::tempdir().unwrap();
        let (blobs, to) = (dir.path().join(BLOB_DIR), elsewhere.path().join("b"));
        std::fs::rename(&blobs, &to).unwrap();
        std::os::unix::fs::symlink(&to, &blobs).unwrap();
        let e = move_to(s, access(7)).unwrap_err();
        assert!(e.message.contains("is a link"), "{e}");
        assert!(!files(&to).unwrap().is_empty());
    }
}
