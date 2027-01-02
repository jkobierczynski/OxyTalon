//! The key of an encrypted project, and what is made from it.
//!
//! An encrypted project has one key of 32 random bytes. It is kept as the
//! key of the stored secrets is ([`crate::keys`]): wrapped with the key of a
//! holder, in the project's `project.db` ([`oxytalon_store::access`]). The
//! database, the blobs and the stored secrets each get a key of their own
//! derived from it, so that what one of them gives away helps with no other.

use std::path::Path;
use std::sync::Arc;

use oxytalon_model::{Error, ErrorCode};
use oxytalon_store::blob::BlobCipher;
use oxytalon_store::{Access, Cipher, Store, access};
use ring::aead::LessSafeKey;
use ring::hmac;

use crate::keys::{self, KEY_LEN, KeyPlace, ProjectVault};

/// A key for one purpose. HMAC-SHA-256 as the derivation: the input is
/// random already, so there is nothing to extract first.
pub(crate) fn derive(key: &[u8; KEY_LEN], purpose: &str) -> [u8; KEY_LEN] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), purpose.as_bytes());
    tag.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

/// Blobs are named by a keyed hash. Under the hash of its content anybody
/// could tell that a project holds a file they know.
struct Blobs {
    names: hmac::Key,
    content: LessSafeKey,
}

fn place(name: &str) -> String {
    format!("blob:{name}")
}

impl BlobCipher for Blobs {
    fn name(&self, digest: &str) -> String {
        hex::encode(hmac::sign(&self.names, digest.as_bytes()))
    }

    fn seal(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        keys::encrypt(&self.content, &place(name), bytes)
    }

    fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        keys::decrypt(&self.content, &place(name), sealed).ok_or_else(|| {
            Error::new(
                ErrorCode::Conflict,
                format!("the recorded body {name} is damaged, or not of this project"),
            )
        })
    }
}

/// What the key of the database is derived for: one cipher, so that no two
/// ever get the same key.
fn database(cipher: Cipher) -> &'static str {
    match cipher {
        Cipher::ChaCha20 => "oxytalon database v1",
        Cipher::Aegis => "oxytalon database aegis-256 v1",
    }
}

pub(crate) fn access(cipher: Cipher, key: &[u8; KEY_LEN]) -> Access {
    let names = derive(key, "oxytalon blob names v1");
    Access::new(
        cipher,
        derive(key, database(cipher)),
        Arc::new(Blobs {
            names: hmac::Key::new(hmac::HMAC_SHA256, &names),
            content: keys::cipher(&derive(key, "oxytalon blobs v1")),
        }),
    )
}

/// Open the store of `project`, with its key when it is encrypted. `ask` and
/// `passphrase` are for [`ProjectVault::take_data_key`].
pub(crate) fn open(
    project: &Path,
    vault: &ProjectVault,
    ask: bool,
    passphrase: Option<&str>,
) -> Result<Store, Error> {
    match access::sealed(project)? {
        None => Store::open(project),
        Some(sealed) => {
            let key = vault.take_data_key(&sealed, ask, passphrase)?;
            Store::open_encrypted(project, access(sealed.cipher, &key))
        }
    }
}

/// See [`crate::encrypt::database_as_it_is`].
pub(crate) fn as_it_is(project: &Path, place: KeyPlace) -> Result<access::AsItIs, Error> {
    let access = match access::sealed(project)? {
        None => None,
        Some(sealed) => {
            let key = ProjectVault::at(place).take_data_key(&sealed, false, None)?;
            Some(access(sealed.cipher, &key))
        }
    };
    access::as_it_is(project, access.as_ref())
}

/// Make an encrypted project.
pub(crate) fn create(
    dir: &Path,
    cipher: Cipher,
    place: KeyPlace,
) -> Result<(Store, Arc<ProjectVault>), Error> {
    let vault = ProjectVault::at(place);
    let (key, row) = vault.new_data_key(cipher, None)?;
    Ok((
        Store::create_encrypted(dir, access(cipher, &key), &row)?,
        vault,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_purpose_has_a_key_of_its_own() {
        let key = [7; KEY_LEN];
        let all = [
            key,
            derive(&key, database(Cipher::ChaCha20)),
            derive(&key, database(Cipher::Aegis)),
            derive(&key, "oxytalon blobs v1"),
            derive(&key, "oxytalon blob names v1"),
            derive(&key, keys::SECRETS),
            derive(&key, keys::BACKUP),
            derive(&key, keys::BACKUP_TEXT),
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(all[i + 1..].iter().all(|b| a != b));
        }
        // What projects are encrypted with can never change.
        assert_eq!(
            hex::encode(derive(&key, database(Cipher::ChaCha20))),
            "c23bf09b65bed7c6718f233b0e1e09a52ae96c6960d18b3e0ec5af848f71e609"
        );
    }

    #[test]
    fn a_blob_opens_under_its_own_name_and_key_only() {
        let blobs = |k| {
            let key = [k; KEY_LEN];
            Blobs {
                names: hmac::Key::new(hmac::HMAC_SHA256, &derive(&key, "n")),
                content: keys::cipher(&derive(&key, "c")),
            }
        };
        let (a, b) = (blobs(1), blobs(2));
        let name = a.name("digest");
        assert_eq!(name.len(), 64);
        assert_eq!(name, a.name("digest"));
        assert_ne!(name, b.name("digest"));
        let sealed = a.seal(&name, b"body").unwrap();
        assert_eq!(a.open(&name, &sealed).unwrap(), b"body");
        assert!(a.open(&a.name("other"), &sealed).is_err());
        assert!(b.open(&name, &sealed).is_err());
        for cut in [0, 1, 12, sealed.len() - 1] {
            assert!(a.open(&name, &sealed[..cut]).is_err());
        }
    }
}
