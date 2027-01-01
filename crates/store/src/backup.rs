//! What a backup takes out of a store, and how a restored project gets in
//! its place. The file itself, and its encryption, are the engine's.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use oxytalon_model::{Error, ErrorCode};
pub use tempfile::TempDir;

use crate::access::Access;
use crate::blob::BLOB_DIR;
use crate::moving::{close, each, files, io, sync_dir};
use crate::{DB_FILE, Store};

/// Where a running backup keeps its copy of the database, encrypted.
const WORK: &str = ".backup-";

/// Recorded bodies that are read or written at a time.
const AT_A_TIME: usize = 64;
const BYTES_AT_A_TIME: u64 = 32 << 20;

/// A directory that only the account can read and that is gone with the
/// value, for a backup of the project in `project`.
pub fn work_dir(project: &Path) -> Result<TempDir, Error> {
    scratch(project, WORK)
}

/// The same, beside what it will become.
pub fn scratch(inside: &Path, prefix: &str) -> Result<TempDir, Error> {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(inside)
        .map_err(|e| io("make a directory in", inside, &e))
}

/// Remove what backups left that were stopped hard. For whoever has the lock
/// of the project.
pub fn tidy(project: &Path) {
    let Ok(all) = std::fs::read_dir(project) else {
        return;
    };
    for e in all.flatten() {
        let ours = e.file_name().to_string_lossy().starts_with(WORK);
        if ours
            && e.file_type().is_ok_and(|t| t.is_dir())
            && let Err(err) = std::fs::remove_dir_all(e.path())
        {
            tracing::warn!("cannot remove {}: {err}", e.path().display());
        }
    }
}

/// Recorded bodies, in the order in which they are read.
pub struct Bodies {
    files: std::vec::IntoIter<(PathBuf, u64)>,
    pub bytes: u64,
}

/// Some of them: how many bytes of files they were, each as it is stored but
/// not encrypted, and the names of those that are damaged.
pub struct Batch {
    pub bytes: u64,
    pub frames: Vec<Vec<u8>>,
    pub damaged: Vec<String>,
}

impl Store {
    /// A database without its readable half, in a directory of the caller's.
    pub fn open_copy(dir: &Path, access: Access) -> Result<Self, Error> {
        Self::open_db(dir, Some(access))
    }

    /// The bodies there are now. A body is stored before the row that names
    /// it, so these are all that a copy of the database made before needs.
    pub fn bodies(&self) -> Result<Bodies, Error> {
        let all: Vec<_> = files(&self.dir.join(BLOB_DIR))?
            .into_iter()
            .filter(|f| {
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
                !name.starts_with(".tmp-")
            })
            .map(|f| {
                let size = f.metadata().map(|m| m.len()).unwrap_or(0);
                (f, size)
            })
            .collect();
        Ok(Bodies {
            bytes: all.iter().map(|(_, n)| n).sum(),
            files: all.into_iter(),
        })
    }

    /// Read the next of `bodies`; `None` after the last.
    pub fn next_bodies(&self, bodies: &mut Bodies) -> Result<Option<Batch>, Error> {
        let (mut some, mut bytes) = (Vec::new(), 0);
        while some.len() < AT_A_TIME
            && bytes < BYTES_AT_A_TIME
            && let Some((file, size)) = bodies.files.next()
        {
            bytes += size;
            some.push(file);
        }
        if some.is_empty() {
            return Ok(None);
        }
        let blobs = self.blobs();
        let read = Mutex::new((Vec::new(), Vec::new()));
        each(&some, |file| {
            let frame = blobs.read_frame(file);
            let mut read = read.lock().unwrap_or_else(|p| p.into_inner());
            match frame {
                Ok(f) => read.0.push(f),
                Err(e) => {
                    tracing::warn!("left out of the backup: {e}");
                    let name = file.file_name().unwrap_or_default();
                    read.1.push(name.to_string_lossy().into_owned());
                }
            }
            Ok(())
        })?;
        let (frames, damaged) = read.into_inner().unwrap_or_else(|p| p.into_inner());
        Ok(Some(Batch {
            bytes,
            frames,
            damaged,
        }))
    }

    /// Store bodies that [`Self::next_bodies`] gave.
    pub fn put_bodies(&self, frames: &[Vec<u8>]) -> Result<(), Error> {
        let blobs = self.blobs();
        each(frames, |f| blobs.put_frame(f).map(drop))
    }

    /// Whether `frames` is enough for one call of [`Self::put_bodies`].
    pub fn is_batch(frames: &[Vec<u8>]) -> bool {
        frames.len() >= AT_A_TIME
            || frames.iter().map(|f| f.len() as u64).sum::<u64>() >= BYTES_AT_A_TIME
    }

    /// Close it with everything in the one file, and that on the disk.
    pub fn close(self) -> Result<(), Error> {
        close(self)
    }
}

/// An error unless a project can be made at `dir`: nothing is there, or an
/// empty directory.
pub fn check_free(dir: &Path) -> Result<(), Error> {
    let taken = match std::fs::read_dir(dir) {
        Ok(mut all) => all.next().is_some(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    };
    if taken || dir.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        return Err(Error::new(
            ErrorCode::Conflict,
            format!(
                "{} is there already. Name a directory that is not: a backup is never restored over anything",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Make `made`, a whole project, the directory `dir`. One rename does it, so
/// there is never half a project.
pub fn take_place(made: TempDir, dir: &Path) -> Result<(), Error> {
    let from = made.path();
    if !from.join(DB_FILE).exists() {
        return Err(Error::internal("the restored project is not whole"));
    }
    sync_dir(from)?;
    check_free(dir)?;
    if dir.exists() {
        std::fs::remove_dir(dir).map_err(|e| io("replace", dir, &e))?;
    }
    std::fs::rename(from, dir).map_err(|e| io("make", dir, &e))?;
    // Nothing is there any more that it could remove.
    let _ = made.keep();
    if let Some(parent) = dir.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}
