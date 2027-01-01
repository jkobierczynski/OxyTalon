//! Content-addressed blob store for message bodies.
//!
//! A blob is named by the SHA-256 of its uncompressed bytes and stored
//! LZ4-compressed (frame format, so `lz4 -d` can read it) under
//! `blobs/<first two hex digits>/<full hex digest>`. Writes go to a temporary
//! file in the same directory and are renamed into place, so a reader never
//! sees half a blob. Identical bodies are stored once. Every read recomputes
//! the digest: a missing or corrupt blob is an error, never a panic.
//!
//! In an encrypted project the file's name is not the digest, which would
//! tell who has the same body that it is here, but a [`BlobCipher`]'s; the
//! file holds the same LZ4 frame, encrypted. Only its length still shows.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxytalon_model::Error;
use sha2::{Digest, Sha256};

pub const BLOB_DIR: &str = "blobs";

/// Encrypts the blobs of a project. This crate has no cryptography of its
/// own: the engine gives it one ([`crate::Access`]).
pub trait BlobCipher: Send + Sync {
    /// The name of the blob with this digest: 64 hex digits, the same ones
    /// each time.
    fn name(&self, digest: &str) -> String;
    /// `name` is authenticated with the bytes, so that a file put in the
    /// place of another one does not open.
    fn seal(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, Error>;
    fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, Error>;
}

#[derive(Clone)]
pub struct BlobStore {
    root: PathBuf,
    cipher: Option<Arc<dyn BlobCipher>>,
}

/// Hex SHA-256 of `bytes`: the name a blob is stored under.
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_digest(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn not_its_name(hash: &str) -> Error {
    Error::internal(format!(
        "blob store: blob {hash} is corrupt: content does not match its digest"
    ))
}

fn decompress(frame: &[u8], called: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    lz4_flex::frame::FrameDecoder::new(frame)
        .read_to_end(&mut out)
        .map_err(|e| Error::internal(format!("blob store: blob {called} is corrupt: {e}")))?;
    Ok(out)
}

impl BlobStore {
    /// The blob store of a project directory. Nothing is created until the first write.
    pub fn new(project: &Path) -> Self {
        Self {
            root: project.join(BLOB_DIR),
            cipher: None,
        }
    }

    /// The blob store of an encrypted project.
    pub fn encrypted(project: &Path, cipher: Arc<dyn BlobCipher>) -> Self {
        Self {
            cipher: Some(cipher),
            ..Self::new(project)
        }
    }

    fn name(&self, hash: &str) -> String {
        match &self.cipher {
            Some(c) => c.name(hash),
            None => hash.to_string(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(&name[..2]).join(name)
    }

    /// Store `bytes` and return their digest. A blob that already exists is not rewritten.
    pub fn put(&self, bytes: &[u8]) -> Result<String, Error> {
        let hash = digest(bytes);
        let name = self.name(&hash);
        let path = self.path(&name);
        if path.exists() {
            return Ok(hash);
        }
        let dir = path.parent().expect("blob path has a parent");
        let io =
            |what: &str, e: std::io::Error| Error::internal(format!("blob store: {what}: {e}"));
        std::fs::create_dir_all(dir).map_err(|e| io(&dir.display().to_string(), e))?;
        let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
        enc.write_all(bytes).map_err(|e| io("compress", e))?;
        let mut stored = enc
            .finish()
            .map_err(|e| Error::internal(format!("blob store: compress: {e}")))?;
        // Encrypted before any of it is in a file, the temporary one too.
        if let Some(c) = &self.cipher {
            stored = c.seal(&name, &stored)?;
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(dir)
            .map_err(|e| io("temporary file", e))?;
        tmp.write_all(&stored).map_err(|e| io("write", e))?;
        tmp.as_file().sync_data().map_err(|e| io("sync", e))?;
        // Content-addressed: if another writer won the race, its file has the
        // same bytes. Windows cannot replace a file that is open (a reader, or
        // that writer), so a failed rename onto an existing blob is fine too.
        match tmp.persist(&path) {
            Ok(_) => Ok(hash),
            Err(_) if path.exists() => Ok(hash),
            Err(e) => Err(io("rename", e.error)),
        }
    }

    /// Read a blob and check it against its name.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>, Error> {
        if !is_digest(hash) {
            return Err(Error::internal(format!(
                "blob store: invalid blob name {hash:?}"
            )));
        }
        let name = self.name(hash);
        let out = self.read(&self.path(&name), &name, hash)?;
        if digest(&out) != hash {
            return Err(not_its_name(hash));
        }
        Ok(out)
    }

    /// Read a file of the store that is not asked for by its digest, and
    /// check that it is the blob its name says.
    pub(crate) fn read_file(&self, file: &Path) -> Result<Vec<u8>, Error> {
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let out = self.read(file, name, name)?;
        if self.name(&digest(&out)) != name {
            return Err(not_its_name(name));
        }
        Ok(out)
    }

    /// The same, compressed as it is stored but not encrypted.
    pub(crate) fn read_frame(&self, file: &Path) -> Result<Vec<u8>, Error> {
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let frame = self.stored(file, name, name)?;
        if self.name(&digest(&decompress(&frame, name)?)) != name {
            return Err(not_its_name(name));
        }
        Ok(frame)
    }

    /// Store what [`Self::read_frame`] of another store gave.
    pub(crate) fn put_frame(&self, frame: &[u8]) -> Result<String, Error> {
        self.put(&decompress(frame, "of a backup")?)
    }

    /// `called` is what messages call it.
    fn read(&self, file: &Path, name: &str, called: &str) -> Result<Vec<u8>, Error> {
        decompress(&self.stored(file, name, called)?, called)
    }

    fn stored(&self, file: &Path, name: &str, called: &str) -> Result<Vec<u8>, Error> {
        let mut stored = std::fs::read(file).map_err(|e| {
            Error::internal(format!(
                "blob store: blob {called} is missing or unreadable: {e}"
            ))
        })?;
        if let Some(c) = &self.cipher {
            stored = c.open(name, &stored)?;
        }
        Ok(stored)
    }

    #[cfg(test)]
    pub(crate) fn file(&self, hash: &str) -> PathBuf {
        self.path(&self.name(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_dedup_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::new(dir.path());
        let body: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let a = blobs.put(&body).unwrap();
        let b = blobs.put(&body).unwrap();
        assert_eq!(a, b);
        assert_eq!(blobs.get(&a).unwrap(), body);
        let shard = blobs.file(&a).parent().unwrap().to_path_buf();
        assert_eq!(
            std::fs::read_dir(&shard).unwrap().count(),
            1,
            "one file, no temp left"
        );
        assert!(std::fs::metadata(blobs.file(&a)).unwrap().len() < body.len() as u64);

        // Flipped byte inside the compressed data.
        let mut raw = std::fs::read(blobs.file(&a)).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0x55;
        std::fs::write(blobs.file(&a), &raw).unwrap();
        assert!(blobs.get(&a).is_err());

        // Valid LZ4 but different content under the same name.
        let other = blobs.put(b"other").unwrap();
        std::fs::copy(blobs.file(&other), blobs.file(&a)).unwrap();
        let e = blobs.get(&a).unwrap_err();
        assert!(e.message.contains("does not match"), "{}", e.message);

        // Garbage and truncation.
        std::fs::write(blobs.file(&a), b"not lz4 at all").unwrap();
        assert!(blobs.get(&a).is_err());
        std::fs::write(blobs.file(&a), &raw[..4]).unwrap();
        assert!(blobs.get(&a).is_err());

        std::fs::remove_file(blobs.file(&a)).unwrap();
        assert!(blobs.get(&a).unwrap_err().message.contains("missing"));
        assert!(blobs.get("../../etc/passwd").is_err());
    }
}
