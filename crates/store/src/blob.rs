//! Content-addressed blob store for message bodies.
//!
//! A blob is named by the SHA-256 of its uncompressed bytes and stored
//! LZ4-compressed (frame format, so `lz4 -d` can read it) under
//! `blobs/<first two hex digits>/<full hex digest>`. Writes go to a temporary
//! file in the same directory and are renamed into place, so a reader never
//! sees half a blob. Identical bodies are stored once. Every read recomputes
//! the digest: a missing or corrupt blob is an error, never a panic.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use oxytalon_model::Error;
use sha2::{Digest, Sha256};

pub const BLOB_DIR: &str = "blobs";

#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

/// Hex SHA-256 of `bytes`: the name a blob is stored under.
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_digest(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl BlobStore {
    /// The blob store of a project directory. Nothing is created until the first write.
    pub fn new(project: &Path) -> Self {
        Self {
            root: project.join(BLOB_DIR),
        }
    }

    fn path(&self, hash: &str) -> PathBuf {
        self.root.join(&hash[..2]).join(hash)
    }

    /// Store `bytes` and return their digest. A blob that already exists is not rewritten.
    pub fn put(&self, bytes: &[u8]) -> Result<String, Error> {
        let hash = digest(bytes);
        let path = self.path(&hash);
        if path.exists() {
            return Ok(hash);
        }
        let dir = path.parent().expect("blob path has a parent");
        let io =
            |what: &str, e: std::io::Error| Error::internal(format!("blob store: {what}: {e}"));
        std::fs::create_dir_all(dir).map_err(|e| io(&dir.display().to_string(), e))?;
        let tmp = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(dir)
            .map_err(|e| io("temporary file", e))?;
        let mut enc = lz4_flex::frame::FrameEncoder::new(std::io::BufWriter::new(tmp));
        enc.write_all(bytes).map_err(|e| io("write", e))?;
        let tmp = enc
            .finish()
            .map_err(|e| Error::internal(format!("blob store: compress: {e}")))?
            .into_inner()
            .map_err(|e| io("write", e.into_error()))?;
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
        let path = self.path(hash);
        let file = std::fs::File::open(&path).map_err(|e| {
            Error::internal(format!(
                "blob store: blob {hash} is missing or unreadable: {e}"
            ))
        })?;
        let mut out = Vec::new();
        lz4_flex::frame::FrameDecoder::new(std::io::BufReader::new(file))
            .read_to_end(&mut out)
            .map_err(|e| Error::internal(format!("blob store: blob {hash} is corrupt: {e}")))?;
        if digest(&out) != hash {
            return Err(Error::internal(format!(
                "blob store: blob {hash} is corrupt: content does not match its digest"
            )));
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn file(&self, hash: &str) -> PathBuf {
        self.path(hash)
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
