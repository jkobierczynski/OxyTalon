//! Publisher keys: Ed25519, written `ed25519:<base64 of the 32 bytes>`.
//! The secret half is a PKCS#8 PEM file the publisher keeps.

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oxytalon_model::Error;
use rcgen::{KeyPair, PKCS_ED25519, SigningKey};
use rustls::SignatureScheme;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "ed25519:";

/// A publisher's public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// SHA-256 of the key, hex: what people compare over another channel.
    pub fn fingerprint(&self) -> String {
        crate::sha256_hex(&self.0)
    }

    /// Whether `sig` is this key's signature over `message`.
    pub(crate) fn verifies(&self, message: &[u8], sig: &[u8]) -> bool {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        algs.mapping
            .iter()
            .filter(|(scheme, _)| *scheme == SignatureScheme::ED25519)
            .flat_map(|(_, algs)| algs.iter())
            .any(|alg| alg.verify_signature(&self.0, message, sig).is_ok())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", STANDARD.encode(self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        s.trim()
            .strip_prefix(PREFIX)
            .and_then(|b| STANDARD.decode(b).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(PublicKey)
            .ok_or_else(|| {
                Error::invalid("a publisher key is ed25519: and the base64 of its 32 bytes")
            })
    }
}

impl TryFrom<String> for PublicKey {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}

impl From<PublicKey> for String {
    fn from(k: PublicKey) -> String {
        k.to_string()
    }
}

/// A publisher's secret key.
pub struct SecretKey(KeyPair);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({})", self.public())
    }
}

impl SecretKey {
    pub fn generate() -> Result<Self, Error> {
        KeyPair::generate_for(&PKCS_ED25519)
            .map(SecretKey)
            .map_err(|e| Error::internal(format!("cannot make a key: {e}")))
    }

    /// Read an unencrypted PKCS#8 PEM.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        // The reason is left out: a parser's message could quote the key.
        KeyPair::from_pem_and_sign_algo(pem, &PKCS_ED25519)
            .map(SecretKey)
            .map_err(|_| Error::invalid("not an unencrypted Ed25519 PKCS#8 PEM key"))
    }

    pub fn to_pem(&self) -> String {
        self.0.serialize_pem()
    }

    pub fn public(&self) -> PublicKey {
        // An Ed25519 public key is always 32 bytes.
        let mut k = [0; 32];
        let raw = self.0.public_key_raw();
        if raw.len() == k.len() {
            k.copy_from_slice(raw);
        }
        PublicKey(k)
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .sign(message)
            .map_err(|e| Error::internal(format!("cannot sign: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032, section 7.1, test 2: the seed, its public key, a one-byte
    /// message and the signature.
    #[test]
    fn rfc_8032_vector() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let public = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig = hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let k = PublicKey(public.clone().try_into().unwrap());
        assert!(k.verifies(&[0x72], &sig));
        assert!(!k.verifies(&[0x73], &sig));
        assert!(!k.verifies(&[0x72], &sig[..63]));

        // The same key as an OpenSSL-style PKCS#8 (version 1) file.
        let mut der = hex("302e020100300506032b657004220420");
        der.extend(hex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        ));
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let s = SecretKey::from_pem(&pem).unwrap();
        assert_eq!(s.public(), k);
        assert_eq!(s.sign(&[0x72]).unwrap(), sig);
    }

    #[test]
    fn keys_round_trip_and_bad_ones_are_refused() {
        let s = SecretKey::generate().unwrap();
        let again = SecretKey::from_pem(&s.to_pem()).unwrap();
        assert_eq!(again.public(), s.public());
        let text = s.public().to_string();
        assert_eq!(text.parse::<PublicKey>().unwrap(), s.public());
        assert_eq!(s.public().fingerprint().len(), 64);
        assert!(!format!("{s:?}").contains("PRIVATE"));
        for bad in ["", "ed25519:", "ed25519:AAAA", &text[8..], "rsa:AAAA"] {
            assert!(bad.parse::<PublicKey>().is_err(), "{bad}");
        }
        // Another kind of key is not taken for a publisher key.
        let ec = KeyPair::generate().unwrap().serialize_pem();
        assert!(SecretKey::from_pem(&ec).is_err());
        assert!(SecretKey::from_pem("nonsense").is_err());
    }
}
