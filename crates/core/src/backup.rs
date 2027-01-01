//! A backup of a whole project in one encrypted file, and a project out of
//! such a file.
//!
//! The file begins with two lines that anybody can read: the format, and how
//! its key is to be had ([`Head`]). The rest is encrypted in numbered pieces,
//! each of which says whether it is the last one and belongs to that head, so
//! pieces that were changed, swapped, left out or cut off are noticed. In it
//! are the database, the recorded bodies and the project's own templates.
//!
//! What must stay true:
//! - **There is no unencrypted backup**, also of a project that is not
//!   encrypted, and nothing of one is on the disk unencrypted on the way.
//! - **A backup that nobody could open is not made**: one needs a recovery
//!   key, the project's passphrase or a passphrase of its own.
//! - **Nothing is restored over anything**, and a damaged file leaves nothing
//!   behind: it is read to its end before the first file is written.
//! - **A restored project has a new key**, so what opens the backup does not
//!   open what the project gets from then on.
//! - Every later version reads what this one writes. A format that an older
//!   version would misread gets a new number in the first line.

use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::access::{DATA_FILE, write_stub};
use oxytalon_store::{Cipher, Store, backup as files};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::keys::{self, BackupKeys, KEY_LEN, KeyPlace, KeyStatus, ProjectVault};
use crate::templates::PROJECT_CHECKS_DIR;
use crate::{Engine, data_key};

const MAGIC: &str = "oxytalon-backup ";
const FORMAT: u32 = 1;
const MAX_HEAD: u64 = 64 << 10;
/// Text of one piece, and what encryption adds to it at most.
const PIECE: usize = 1 << 20;
const MORE: usize = 64;
/// A single recorded body, compressed, and a single template.
const MAX_BODY: u64 = 1 << 30;
const MAX_CHECK: u64 = 16 << 20;
const MAX_NAME: usize = 4096;
/// The directory a project is restored in before it gets its name.
const RESTORE: &str = ".oxytalon-restore-";

/// What a part of the encrypted text is.
const DATABASE: u8 = 1;
const BODY: u8 = 2;
const CHECK: u8 = 3;
const END: u8 = 4;

#[derive(Serialize, Deserialize)]
struct Head {
    created_ms: i64,
    /// The version that wrote it.
    oxytalon: String,
    cipher: String,
    keys: BackupKeys,
}

/// It has no `Debug`, so that no log shows the passphrase.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupReq {
    /// Opens this backup, beside what opens the project.
    #[serde(default)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackedUp {
    pub bytes: u64,
    pub bodies: u64,
    /// Recorded bodies that are damaged in the project, so not in it.
    pub damaged: Vec<String>,
    /// What opens it: `recovery key`, `project passphrase`, `own passphrase`.
    pub opens_with: Vec<&'static str>,
}

/// The same, as the end of the file has it.
#[derive(Serialize, Deserialize)]
struct Tail {
    bodies: u64,
    damaged: Vec<String>,
}

#[derive(Default)]
pub struct RestoreReq {
    /// The backup's passphrase, the project's, or its recovery key.
    pub passphrase: String,
    /// Where the restored project keeps its key. `None`: under the passphrase
    /// that the project had, if that opened the backup, else where new
    /// projects keep theirs.
    pub holder: Option<String>,
    /// The new passphrase, for that holder.
    pub new_passphrase: Option<String>,
    pub cipher: Option<Cipher>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Restored {
    pub project: PathBuf,
    pub created_ms: i64,
    pub bodies: u64,
    /// Missing in the backup, because they were damaged in the project.
    pub damaged: Vec<String>,
    pub keys: KeyStatus,
}

fn conflict(m: impl Into<String>) -> Error {
    Error::new(ErrorCode::Conflict, m)
}

fn damaged() -> Error {
    conflict("the backup is damaged or was cut off. Nothing was restored")
}

fn io(what: &str, e: std::io::Error) -> Error {
    Error::new(ErrorCode::Internal, format!("cannot {what}: {e}"))
}

fn place(head: &str, number: u64, last: bool) -> String {
    let last = if last { "last" } else { "more" };
    format!("backup:{head}:{number}:{last}")
}

fn tell(line: &str) -> String {
    hex::encode(Sha256::digest(line))
}

/// Encrypts what is written to it. Without [`Out::finish`] the file has no
/// end, so a backup that was broken off is never taken for a whole one.
struct Out<'a> {
    to: &'a mut dyn Write,
    key: LessSafeKey,
    head: String,
    number: u64,
    text: Vec<u8>,
    bytes: u64,
}

impl Out<'_> {
    fn piece(&mut self, last: bool) -> Result<(), Error> {
        let place = place(&self.head, self.number, last);
        let sealed = keys::encrypt(&self.key, &place, &self.text)?;
        let len = u32::try_from(sealed.len()).expect("a piece is small");
        self.to
            .write_all(&len.to_be_bytes())
            .and_then(|()| self.to.write_all(&sealed))
            .map_err(|e| io("write the backup", e))?;
        self.bytes += 4 + sealed.len() as u64;
        self.number += 1;
        self.text.clear();
        Ok(())
    }

    fn put(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            if self.text.len() == PIECE {
                self.piece(false)?;
            }
            let (now, later) = bytes.split_at(bytes.len().min(PIECE - self.text.len()));
            self.text.extend_from_slice(now);
            bytes = later;
        }
        Ok(())
    }

    /// What comes next: `len` bytes that are called `name`.
    fn begin(&mut self, kind: u8, name: &str, len: u64) -> Result<(), Error> {
        let n = u16::try_from(name.len()).map_err(|_| Error::invalid("a name is too long"))?;
        self.put(&[kind])?;
        self.put(&n.to_be_bytes())?;
        self.put(name.as_bytes())?;
        self.put(&len.to_be_bytes())
    }

    fn part(&mut self, kind: u8, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.begin(kind, name, bytes.len() as u64)?;
        self.put(bytes)
    }

    fn finish(mut self) -> Result<u64, Error> {
        self.piece(true)?;
        self.to.flush().map_err(|e| io("write the backup", e))?;
        Ok(self.bytes)
    }
}

/// Reads the encrypted text. An end is only the real one.
struct In<R> {
    from: R,
    key: LessSafeKey,
    head: String,
    number: u64,
    text: std::io::Cursor<Vec<u8>>,
    last: bool,
}

impl<R: Read> In<R> {
    fn new(from: R, key: &[u8; KEY_LEN], head: &str) -> Self {
        Self {
            from,
            key: keys::cipher(key),
            head: head.into(),
            number: 0,
            text: Default::default(),
            last: false,
        }
    }

    /// The next piece; `false` after the last one.
    fn piece(&mut self) -> Result<bool, Error> {
        if self.last {
            return Ok(false);
        }
        let mut len = [0; 4];
        self.from.read_exact(&mut len).map_err(|_| damaged())?;
        let len = u32::from_be_bytes(len) as usize;
        if len > PIECE + MORE {
            return Err(damaged());
        }
        let mut sealed = vec![0; len];
        self.from.read_exact(&mut sealed).map_err(|_| damaged())?;
        let open = |last| keys::decrypt(&self.key, &place(&self.head, self.number, last), &sealed);
        let text = match open(false) {
            Some(t) => t,
            None => {
                self.last = true;
                open(true).ok_or_else(damaged)?
            }
        };
        if self.last && !matches!(self.from.read(&mut [0]), Ok(0)) {
            return Err(damaged());
        }
        self.number += 1;
        self.text = std::io::Cursor::new(text);
        Ok(true)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut b = [0; N];
        self.read_exact(&mut b).map_err(|_| damaged())?;
        Ok(b)
    }

    /// Kind, name and length of what comes next.
    fn next(&mut self) -> Result<(u8, String, u64), Error> {
        let [kind] = self.array()?;
        let mut name = vec![0; usize::from(u16::from_be_bytes(self.array()?))];
        self.read_exact(&mut name).map_err(|_| damaged())?;
        let name = String::from_utf8(name).map_err(|_| damaged())?;
        Ok((kind, name, u64::from_be_bytes(self.array()?)))
    }

    /// The next `len` bytes, of which there may be at most `max`.
    fn chunk(&mut self, len: u64, max: u64) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        if len > max {
            return Err(damaged());
        }
        let n = self.take(len).read_to_end(&mut out);
        match n {
            Ok(n) if n as u64 == len => Ok(out),
            _ => Err(damaged()),
        }
    }
}

impl<R: Read> Read for In<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.text.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            if !self.piece().map_err(std::io::Error::other)? {
                return Ok(0);
            }
        }
    }
}

/// The project's own templates, as names with `/` and files.
fn checks(project: &Path) -> Result<Vec<(String, PathBuf, u64)>, Error> {
    let top = project.join(PROJECT_CHECKS_DIR);
    let (mut all, mut dirs) = (Vec::new(), vec![(String::new(), top)]);
    while let Some((name, dir)) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io(&format!("read {}", dir.display()), e)),
        };
        for e in entries {
            let e = e.map_err(|e| io(&format!("read {}", dir.display()), e))?;
            let (kind, path) = (e.file_type(), e.path());
            let name = format!("{name}{}", e.file_name().to_string_lossy());
            match kind {
                Ok(t) if t.is_dir() => dirs.push((format!("{name}/"), path)),
                // A link could lead to a file that is not the project's.
                Ok(t) if t.is_file() && is_inside(&name) => {
                    let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                    if len <= MAX_CHECK {
                        all.push((name, path, len));
                        continue;
                    }
                    tracing::warn!("{} is too large for the backup", path.display());
                }
                _ => tracing::warn!("{} is not in the backup", path.display()),
            }
        }
    }
    all.sort();
    Ok(all)
}

/// Whether `name` is a file below the directory it is for, on every system:
/// who made a backup is not always who restores it.
fn is_inside(name: &str) -> bool {
    name.len() <= MAX_NAME
        && !name.contains(['\\', ':', '\0'])
        && !name.chars().any(char::is_control)
        && name.split('/').all(|p| !p.is_empty())
        && Path::new(name)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && name.split('/').all(|p| p != "." && p != "..")
}

/// Whether anything can open a backup of this project, asked before a file is
/// made for it.
fn opens_with(keys: &BackupKeys) -> Result<Vec<&'static str>, Error> {
    let with = keys.opens_with();
    if with.is_empty() {
        return Err(conflict(
            "nobody could open this backup on another computer. Give it a passphrase of its own, or make a recovery key for the project first: `oxytalon secrets recovery-key`",
        ));
    }
    Ok(with)
}

impl Engine {
    /// Write a backup of the project to `to`, while it is in use. What is
    /// recorded after the beginning is not in it. `progress` is told how many
    /// bytes of how many are done.
    pub fn backup(
        &self,
        actor: &Origin,
        req: &BackupReq,
        to: &mut dyn Write,
        progress: &dyn Fn(u64, u64),
    ) -> Result<BackedUp, Error> {
        crate::agent::human_only(actor, "make a backup of the project")?;
        let key = keys::random()?;
        let keys = self.keys.backup_keys(
            &oxytalon_store::access::sealed(&self.project)?,
            &key,
            req.passphrase.as_deref(),
        )?;
        let with = opens_with(&keys)?;
        if self.keys.is_locked() {
            let why = self.keys.status().problem.unwrap_or_default();
            return Err(conflict(format!(
                "the stored secrets cannot go into a backup: {why}"
            )));
        }
        // Before the first byte leaves, so that none does unrecorded.
        let from = {
            let store = self.store();
            store.append_audit(
                actor,
                "project.backup",
                &serde_json::json!({ "opens_with": with }),
                "ok",
            )?;
            store.open_again()?
        };
        let cipher = Cipher::default();
        let head = serde_json::to_string(&Head {
            created_ms: crate::now_ms(),
            oxytalon: env!("CARGO_PKG_VERSION").into(),
            cipher: cipher.name().into(),
            keys,
        })
        .map_err(|e| Error::internal(e.to_string()))?;

        // The database first: whatever it names is in the bodies that are
        // there afterwards.
        let work = files::work_dir(&self.project)?;
        let mut copy = from.copy_database(work.path(), data_key::access(cipher, &key))?;
        ProjectVault::with_key(cipher, key).take_secrets(&self.keys, &mut copy, actor)?;
        copy.close()?;
        let data = work.path().join(DATA_FILE);
        let mut data = std::fs::File::open(data).map_err(|e| io("read the copy", e))?;
        let len = data.metadata().map_err(|e| io("read the copy", e))?.len();
        let mut bodies = from.bodies()?;
        let checks = checks(&self.project)?;
        let total = len + bodies.bytes + checks.iter().map(|(_, _, n)| n).sum::<u64>();

        let line = format!("{MAGIC}{FORMAT}\n{head}\n");
        to.write_all(line.as_bytes())
            .map_err(|e| io("write the backup", e))?;
        let mut out = Out {
            to,
            key: keys::cipher(&keys::backup_content(&key)),
            head: tell(&line),
            number: 0,
            text: Vec::with_capacity(PIECE),
            bytes: line.len() as u64,
        };
        let mut done = 0;
        progress(done, total);
        out.begin(DATABASE, "", len)?;
        let (mut piece, mut left) = (vec![0; PIECE], len);
        while left > 0 {
            let n = data
                .read(&mut piece)
                .map_err(|e| io("read the copy", e))
                .and_then(|n| match n as u64 {
                    n if n == 0 || n > left => Err(Error::internal("the copy changed")),
                    n => Ok(n),
                })?;
            out.put(&piece[..n as usize])?;
            left -= n;
            done += n;
            progress(done, total);
        }
        let mut tail = Tail {
            bodies: 0,
            damaged: Vec::new(),
        };
        while let Some(some) = from.next_bodies(&mut bodies)? {
            for frame in &some.frames {
                out.part(BODY, "", frame)?;
            }
            tail.bodies += some.frames.len() as u64;
            tail.damaged.extend(some.damaged);
            done += some.bytes;
            progress(done, total);
        }
        for (name, file, n) in checks {
            let bytes =
                std::fs::read(&file).map_err(|e| io(&format!("read {}", file.display()), e))?;
            if bytes.len() as u64 > MAX_CHECK {
                return Err(Error::invalid(format!("{} is too large", file.display())));
            }
            out.part(CHECK, &name, &bytes)?;
            done += n;
            progress(done, total);
        }
        let end = serde_json::to_vec(&tail).map_err(|e| Error::internal(e.to_string()))?;
        out.part(END, "", &end)?;
        let bytes = out.finish()?;
        tracing::info!("a backup of the project was made ({bytes} bytes)");
        Ok(BackedUp {
            bytes,
            bodies: tail.bodies,
            damaged: tail.damaged,
            opens_with: with,
        })
    }
}

/// The readable lines at the beginning of a backup, and what they say.
fn head(from: &mut impl BufRead) -> Result<(String, Head), Error> {
    let mut lines = from.take(MAX_HEAD);
    let mut line = || {
        let mut b = Vec::new();
        lines
            .read_until(b'\n', &mut b)
            .map_err(|e| io("read the backup", e))?;
        // No text: then it is no backup either.
        Ok::<_, Error>(String::from_utf8(b).unwrap_or_default())
    };
    let first = line()?;
    let format = first
        .strip_prefix(MAGIC)
        .and_then(|f| f.trim_end().parse::<u32>().ok())
        .ok_or_else(|| Error::invalid("this is not a backup of OxyTalon"))?;
    if format != FORMAT {
        return Err(conflict(
            "this backup was made by a newer version of OxyTalon. Restore it with that one",
        ));
    }
    let second = line()?;
    let head = serde_json::from_str(&second).map_err(|_| damaged())?;
    Ok((first + &second, head))
}

/// Make the project in the backup `file` at `dir`, where nothing is yet.
/// `progress` is told how many bytes of the file are read, twice over.
pub fn restore(
    file: &Path,
    dir: &Path,
    actor: &Origin,
    req: &RestoreReq,
    key_place: KeyPlace,
    progress: &dyn Fn(u64, u64),
) -> Result<Restored, Error> {
    if let Some(holder) = &req.holder {
        keys::check_holder(holder, req.new_passphrase.as_deref())?;
    } else if req.new_passphrase.is_some() {
        return Err(Error::invalid("a passphrase for which holder?"));
    }
    let dir = std::path::absolute(dir).map_err(|e| io("find the directory", e))?;
    files::check_free(&dir)?;
    let open = || {
        std::fs::File::open(file)
            .map(BufReader::new)
            .map_err(|e| io(&format!("read {}", file.display()), e))
    };
    let mut from = open()?;
    let total = 2 * from.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
    let (line, head) = head(&mut from)?;
    let was = Cipher::named(&head.cipher).ok_or_else(|| {
        conflict("this backup is encrypted in a way that this version does not know")
    })?;
    let (key, opened) = head.keys.open(&req.passphrase)?;
    let (content, id) = (keys::backup_content(&key), tell(&line));

    // All of it once, before anything is written.
    let mut read = line.len() as u64;
    let start = from
        .stream_position()
        .map_err(|e| io("read the backup", e))?;
    let mut pieces = In::new(from, &content, &id);
    while pieces.piece()? {
        read += pieces.text.get_ref().len() as u64;
        progress(read.min(total), total);
    }

    let parent = dir
        .parent()
        .ok_or_else(|| Error::invalid("that is no place for a project"))?;
    std::fs::create_dir_all(parent).map_err(|e| io(&format!("make {}", parent.display()), e))?;
    let made = files::scratch(parent, RESTORE)?;
    let work = files::scratch(parent, RESTORE)?;
    #[cfg(windows)]
    for d in [&made, &work] {
        crate::restrict_dir(d.path())?;
    }

    let mut from = open()?;
    from.seek(std::io::SeekFrom::Start(start))
        .map_err(|e| io("read the backup", e))?;
    let mut text = In::new(from, &content, &id);
    let (DATABASE, _, len) = text.next()? else {
        return Err(damaged());
    };
    let data = work.path().join(DATA_FILE);
    let mut data = std::fs::File::create_new(data).map_err(|e| io("write the database", e))?;
    let n = std::io::copy(&mut (&mut text).take(len), &mut data)
        .map_err(|e| io("write the database", e))?;
    drop(data);
    if n != len {
        return Err(damaged());
    }
    let before = ProjectVault::with_key(was, key);
    let mut old = Store::open_copy(work.path(), data_key::access(was, &key))?;
    keys::open(&before, &mut old)?;

    let now = ProjectVault::at(key_place);
    let keeps = match &req.holder {
        Some(h) => Some(now.keeps(h, req.new_passphrase.as_deref(), true)?),
        None => opened.keeps(&req.passphrase)?,
    };
    let cipher = req.cipher.unwrap_or(was);
    let (new, row) = now.new_data_key(cipher, keeps)?;
    let mut store = old.copy_database(made.path(), data_key::access(cipher, &new))?;
    now.take_secrets(&before, &mut store, actor)?;
    drop(old);

    let (mut some, mut bodies) = (Vec::new(), 0);
    let tail: Tail = loop {
        let (kind, name, len) = text.next()?;
        match kind {
            BODY => {
                some.push(text.chunk(len, MAX_BODY)?);
                bodies += 1;
                if Store::is_batch(&some) {
                    store.put_bodies(&some)?;
                    some.clear();
                }
            }
            CHECK if is_inside(&name) => {
                let to = made.path().join(PROJECT_CHECKS_DIR).join(&name);
                let bytes = text.chunk(len, MAX_CHECK)?;
                std::fs::create_dir_all(to.parent().expect("it has the directory"))
                    .and_then(|()| std::fs::File::create_new(&to)?.write_all(&bytes))
                    .map_err(|e| io(&format!("write the template {name:?}"), e))?;
            }
            CHECK => {
                return Err(conflict(format!(
                    "the backup has a file that would leave the project, {name:?}. Nothing was restored"
                )));
            }
            END => {
                let end = text.chunk(len, MAX_BODY)?;
                break serde_json::from_slice(&end).map_err(|_| damaged())?;
            }
            _ => return Err(damaged()),
        }
        let at = text.from.stream_position().unwrap_or(0);
        progress((total / 2 + at).min(total), total);
    };
    store.put_bodies(&some)?;
    if bodies != tail.bodies {
        return Err(damaged());
    }
    store.append_audit(
        actor,
        "project.restore",
        &serde_json::json!({
            "created_ms": head.created_ms,
            "oxytalon": head.oxytalon,
            "cipher": cipher.name(),
            "holder": row.holder,
            "damaged": tail.damaged,
        }),
        "ok",
    )?;
    store.close()?;
    let mut rows = vec![row];
    rows.extend(now.same_recovery_key(&opened)?);
    write_stub(made.path(), cipher, &rows)?;
    files::take_place(made, &dir)?;
    Ok(Restored {
        project: dir,
        created_ms: head.created_ms,
        bodies,
        damaged: tail.damaged,
        keys: now.status(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::ModuleChoice;

    const PASS: &str = "correct horse battery";

    #[test]
    fn names_stay_inside() {
        for good in ["a.yaml", "a/b/c.yaml", "a..b", ".hidden", "é.yaml"] {
            assert!(is_inside(good), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../a",
            "a/../../b",
            "a/..",
            ".",
            "a//b",
            "a/",
            "./a",
            "C:\\a",
            "C:a",
            "a\\..\\b",
            "a\0b",
            "a\nb",
            "\\\\host\\share",
        ] {
            assert!(!is_inside(bad), "{bad:?}");
        }
        assert!(!is_inside(&"a".repeat(MAX_NAME + 1)));
    }

    /// Who knows the passphrase of a backup can write anything into it, and
    /// that is not always who restores it.
    #[test]
    fn a_backup_made_by_hand_writes_nothing_outside() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        crate::create_project_with(&project, &ModuleChoice::Defaults).unwrap();
        let place = || KeyPlace::File(dir.path().join("secret.key"));
        let e = Engine::open_with(
            &project,
            crate::SystemScopeSource::Fixed(oxytalon_model::scope::SystemScope::Absent),
            Default::default(),
            "test",
            place(),
        )
        .unwrap();
        let me = Origin::User("tester".into());
        let mut file = Vec::new();
        let req = BackupReq {
            passphrase: Some(PASS.into()),
        };
        e.backup(&me, &req, &mut file, &|_, _| {}).unwrap();

        let mut from = std::io::Cursor::new(&file[..]);
        let (line, head) = head(&mut from).unwrap();
        let (key, _) = head.keys.open(PASS).unwrap();
        let content = keys::backup_content(&key);
        let mut text = In::new(from, &content, &tell(&line));
        let (_, _, len) = text.next().unwrap();
        let data = text.chunk(len, u64::MAX).unwrap();
        let end = |bodies| {
            serde_json::to_vec(&Tail {
                bodies,
                damaged: Vec::new(),
            })
            .unwrap()
        };
        let none = end(0);
        let many = end(7);
        let made = |parts: &[(u8, &str, &[u8])]| {
            let mut to = line.clone().into_bytes();
            let mut out = Out {
                to: &mut to,
                key: keys::cipher(&content),
                head: tell(&line),
                number: 0,
                text: Vec::new(),
                bytes: 0,
            };
            for (kind, name, bytes) in parts {
                out.part(*kind, name, bytes).unwrap();
            }
            out.finish().unwrap();
            let from = dir.path().join("made.backup");
            std::fs::write(&from, to).unwrap();
            let req = RestoreReq {
                passphrase: PASS.into(),
                ..Default::default()
            };
            let to = dir.path().join("in").join("new");
            let done = restore(&from, &to, &me, &req, place(), &|_, _| {});
            let left = std::fs::read_dir(dir.path().join("in")).unwrap().count();
            (done, left)
        };
        for parts in [
            &[
                (DATABASE, "", &data[..]),
                (CHECK, "../../x", b"x"),
                (END, "", &none),
            ][..],
            &[
                (DATABASE, "", &data),
                (CHECK, "/tmp/x", b"x"),
                (END, "", &none),
            ],
            // One file twice, no end, bodies that are not there, a kind from
            // nowhere, no database, a database that is none.
            &[
                (DATABASE, "", &data),
                (CHECK, "x", b"x"),
                (CHECK, "x", b"y"),
                (END, "", &none),
            ],
            &[(DATABASE, "", &data)],
            &[(DATABASE, "", &data), (END, "", &many)],
            &[
                (DATABASE, "", &data),
                (BODY, "", b"no frame"),
                (END, "", &none),
            ],
            &[(DATABASE, "", &data), (9, "", b""), (END, "", &none)],
            &[(END, "", &none)],
            &[(DATABASE, "", b"nothing"), (END, "", &none)],
        ] {
            let (done, left) = made(parts);
            assert!(done.is_err());
            assert_eq!(left, 0);
            assert!(!dir.path().join("x").exists());
        }
        let good = [
            (DATABASE, "", &data[..]),
            (CHECK, "a/x", b"x"),
            (END, "", &none),
        ];
        let (done, left) = made(&good);
        done.unwrap();
        assert_eq!(left, 1);
    }
}
