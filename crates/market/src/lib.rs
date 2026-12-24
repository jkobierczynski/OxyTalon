//! Extension marketplace, the pure part: who published a bundle, whether
//! its signature holds, which of two versions is newer, and what a registry
//! lists. Also the signed index of a vulnerability-data feed ([`feed`]). No
//! I/O.
//!
//! A bundle is an extension's manifest and component. A publisher signs
//! both, together with the id and version, with an Ed25519 key; the
//! signature travels beside them as [`SIGNATURE_FILE`]. A valid signature
//! says only that the holder of a key made these exact bytes: whether that
//! key is trusted is the project's decision (`oxytalon-core`), and what the
//! extension may do is still what a person grants it.

pub mod feed;
pub mod index;
pub mod keys;
pub mod requires;
pub mod signature;
pub mod version;

pub use index::{INDEX_FILE, Index};
pub use keys::{PublicKey, SecretKey};
pub use requires::Requires;
pub use signature::{SIGNATURE_FILE, Signature, sign, verify};
pub use version::Version;

/// Longest publisher name.
pub const MAX_PUBLISHER: usize = 80;

/// A publisher name as people read it: one line, no control or invisible
/// direction-changing characters (they could make one name look like
/// another).
pub fn check_publisher(name: &str) -> Result<(), oxytalon_model::Error> {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    if name.is_empty()
        || name.trim() != name
        || name.chars().count() > MAX_PUBLISHER
        || name.chars().any(odd)
    {
        return Err(oxytalon_model::Error::invalid(format!(
            "publisher name {name:?}: 1 to {MAX_PUBLISHER} characters on one line, \
             no surrounding spaces or invisible characters"
        )));
    }
    Ok(())
}

/// SHA-256 in lower-case hex, as the index and signatures write it.
pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
