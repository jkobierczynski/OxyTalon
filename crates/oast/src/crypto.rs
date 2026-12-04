//! interactsh's crypto. The client registers an RSA-2048 public key; the
//! server encrypts each interaction with AES-256-CFB (a random IV prefixed
//! to the ciphertext) under a 32-byte key it sends RSA-OAEP-SHA256
//! encrypted, everything base64. The private key never leaves this process
//! and is never logged.

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cfb_mode::cipher::KeyIvInit;
use oxytalon_model::Error;
use rsa::pkcs8::EncodePublicKey;
use rsa::sha2::Sha256;
use rsa::{PrivateKey, PublicKey};

use crate::Result;

const RSA_BITS: usize = 2048;
const IV_LEN: usize = 16;

fn crypto_err(what: &str) -> Error {
    // No key material or ciphertext in the message.
    Error::internal(format!("interactsh: cannot {what}"))
}

/// The client's key pair.
pub(crate) struct Keys {
    private: PrivateKey,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl Keys {
    /// A fresh RSA-2048 key pair. CPU-bound (a fraction of a second in
    /// release builds): call it on the blocking pool.
    pub(crate) fn generate() -> Result<Self> {
        let private = PrivateKey::new(&mut rand::rng(), RSA_BITS)
            .map_err(|_| crypto_err("generate an RSA key"))?;
        Ok(Self { private })
    }

    pub(crate) fn public(&self) -> PublicKey {
        self.private.to_public_key()
    }

    /// What `/register` takes as `public-key`: base64 of a PEM block (type
    /// `RSA PUBLIC KEY`, as the Go client writes it) holding the PKIX
    /// (SubjectPublicKeyInfo) DER.
    pub(crate) fn public_key_b64(&self) -> Result<String> {
        let der = self
            .public()
            .to_public_key_der()
            .map_err(|_| crypto_err("encode the public key"))?;
        Ok(B64.encode(pem("RSA PUBLIC KEY", der.as_bytes())))
    }

    /// The AES key from a poll reply's `aes_key`.
    pub(crate) fn aes_key(&self, b64: &str) -> Result<Vec<u8>> {
        let ct = B64
            .decode(b64.trim())
            .map_err(|_| crypto_err("decode the AES key"))?;
        let key = self
            .private
            .oaep_decrypt::<Sha256>(&ct)
            .map_err(|_| crypto_err("decrypt the AES key"))?;
        if key.len() != 32 {
            return Err(crypto_err("use the AES key (not 32 bytes)"));
        }
        Ok(key)
    }
}

/// A PEM block with 64-column base64 lines.
fn pem(label: &str, der: &[u8]) -> String {
    let body = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The AES mode a server encrypts interactions with. Current interactsh
/// (since 2025) uses CTR; earlier releases, still run as self-hosted
/// servers, use CFB. Both put the IV first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Ctr,
    Cfb,
}

/// Decrypt one poll `data` item: base64 of IV || AES-256 ciphertext.
pub(crate) fn decrypt_item(aes_key: &[u8], b64: &str, mode: Mode) -> Result<Vec<u8>> {
    let mut buf = B64
        .decode(b64.trim())
        .map_err(|_| crypto_err("decode an interaction"))?;
    if buf.len() < IV_LEN {
        return Err(crypto_err("decrypt an interaction (too short)"));
    }
    let mut data = buf.split_off(IV_LEN);
    match mode {
        Mode::Cfb => cfb_mode::Decryptor::<Aes256>::new_from_slices(aes_key, &buf)
            .map_err(|_| crypto_err("use the AES key"))?
            .decrypt(&mut data),
        Mode::Ctr => ctr_xor(aes_key, &buf, &mut data)?,
    }
    Ok(data)
}

/// AES-256-CTR as Go's `cipher.NewCTR` does it: the IV is a 128-bit
/// big-endian counter, incremented (with wrap-around) per block.
fn ctr_xor(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = Aes256::new_from_slice(key).map_err(|_| crypto_err("use the AES key"))?;
    let mut counter = u128::from_be_bytes(
        iv.try_into()
            .map_err(|_| crypto_err("use the IV (not 16 bytes)"))?,
    );
    for chunk in data.chunks_mut(IV_LEN) {
        let mut block = aes::Block::from(counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// The server's side, for tests: what an interactsh server does with a
/// registered public key.
#[cfg(test)]
pub(crate) mod server {
    use super::*;
    use rsa::pkcs8::DecodePublicKey;

    /// Parse a `/register` `public-key` back into a key, as the server does.
    pub(crate) fn parse_public_key(b64: &str) -> PublicKey {
        let pem = String::from_utf8(B64.decode(b64).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PUBLIC KEY-----\n"));
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        PublicKey::from_public_key_der(&B64.decode(body).unwrap()).unwrap()
    }

    pub(crate) fn encrypt_key(public: &PublicKey, key: &[u8]) -> String {
        B64.encode(public.oaep_encrypt::<Sha256>(key).unwrap())
    }

    pub(crate) fn encrypt_item(key: &[u8], plaintext: &[u8], mode: Mode) -> String {
        let iv: [u8; IV_LEN] = rand::random();
        let mut data = plaintext.to_vec();
        match mode {
            Mode::Cfb => cfb_mode::Encryptor::<Aes256>::new_from_slices(key, &iv)
                .unwrap()
                .encrypt(&mut data),
            // CTR is its own inverse.
            Mode::Ctr => ctr_xor(key, &iv, &mut data).unwrap(),
        }
        let mut out = iv.to_vec();
        out.extend_from_slice(&data);
        B64.encode(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's CTR: NIST SP 800-38A F.5.5 (CTR-AES256.Encrypt), block 1-2.
    #[test]
    fn ctr_matches_the_standard_vector() {
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut data = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        ctr_xor(&key, &iv, &mut data).unwrap();
        assert_eq!(
            data,
            hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5")
        );
        // The counter wraps around like Go's.
        let mut d = [0u8; 32];
        ctr_xor(&key, &[0xff; 16], &mut d).unwrap();
    }

    #[test]
    fn round_trip_through_the_servers_side() {
        let keys = Keys::generate().unwrap();
        let public = server::parse_public_key(&keys.public_key_b64().unwrap());
        assert_eq!(public, keys.public());
        let aes: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
        let got = keys.aes_key(&server::encrypt_key(&public, &aes)).unwrap();
        assert_eq!(got, aes);
        // Not a multiple of the block size: CFB has no padding.
        let msg = br#"{"protocol":"dns","unique-id":"x"}"#;
        for mode in [Mode::Ctr, Mode::Cfb] {
            let item = server::encrypt_item(&aes, msg, mode);
            assert_eq!(decrypt_item(&got, &item, mode).unwrap(), msg);
        }
        let ctr = server::encrypt_item(&aes, msg, Mode::Ctr);
        // Only the first block agrees between the modes.
        let wrong = decrypt_item(&got, &ctr, Mode::Cfb).unwrap();
        assert_eq!(wrong[..16], msg[..16]);
        assert_ne!(wrong, msg);
        assert!(decrypt_item(&got, "AAAA", Mode::Ctr).is_err());
        assert!(keys.aes_key("not base64!").is_err());
    }
}
