//! Bundle signatures.
//!
//! What is signed is a short text naming everything the signature covers:
//! a fixed first line (so a signature made for something else can never be
//! taken for a bundle's), the id, the version, the publisher's name, and
//! the SHA-256 of the manifest file and of the component. The manifest is
//! covered as the exact bytes of its file, so the capabilities it asks for
//! cannot be changed after signing.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::{PublicKey, SecretKey, Version, check_publisher, sha256_hex};

/// The signature's file name, beside `oxytalon-extension.toml`.
pub const SIGNATURE_FILE: &str = "oxytalon-extension.sig";
/// Largest signature file.
pub const MAX_SIGNATURE_FILE: usize = 4096;

const FORMAT: u32 = 1;
const DOMAIN: &str = "oxytalon-extension-signature-v1";

/// A signature file, read. Reading one checks its form only: nothing in it
/// is true until [`verify`] says so, and the publisher's name is only what
/// the key's holder calls themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    format: u32,
    /// What the signer calls themselves. Not proof of who they are.
    pub publisher: String,
    pub key: PublicKey,
    /// Base64 of the Ed25519 signature.
    signature: String,
}

impl Signature {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_SIGNATURE_FILE {
            return Err(Error::invalid(format!(
                "{SIGNATURE_FILE} is over {MAX_SIGNATURE_FILE} bytes"
            )));
        }
        let s: Signature = serde_json::from_str(text)
            .map_err(|e| Error::invalid(format!("{SIGNATURE_FILE}: {e}")))?;
        if s.format != FORMAT {
            return Err(Error::invalid(format!(
                "{SIGNATURE_FILE}: format {} is not one this version reads ({FORMAT})",
                s.format
            )));
        }
        check_publisher(&s.publisher)?;
        Ok(s)
    }

    /// The file's text.
    pub fn to_text(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default() + "\n"
    }
}

/// The text a signature covers. Every field is a single line, so no two
/// bundles share one.
fn statement(
    id: &str,
    version: &str,
    publisher: &str,
    manifest: &str,
    component: &[u8],
) -> Result<String, Error> {
    if id.is_empty() || id.chars().any(|c| c.is_control()) {
        return Err(Error::invalid(format!("extension id {id:?}")));
    }
    version.parse::<Version>()?;
    check_publisher(publisher)?;
    Ok(format!(
        "{DOMAIN}\n{id}\n{version}\n{publisher}\n{}\n{}\n",
        sha256_hex(manifest.as_bytes()),
        sha256_hex(component)
    ))
}

/// Sign a bundle. The version must be `MAJOR.MINOR.PATCH`, so that updates
/// can be told from downgrades.
pub fn sign(
    key: &SecretKey,
    publisher: &str,
    id: &str,
    version: &str,
    manifest: &str,
    component: &[u8],
) -> Result<Signature, Error> {
    let text = statement(id, version, publisher, manifest, component)?;
    Ok(Signature {
        format: FORMAT,
        publisher: publisher.into(),
        key: key.public(),
        signature: STANDARD.encode(key.sign(text.as_bytes())?),
    })
}

/// Check that `sig` was made by its key over exactly this bundle.
pub fn verify(
    sig: &Signature,
    id: &str,
    version: &str,
    manifest: &str,
    component: &[u8],
) -> Result<(), Error> {
    let text = statement(id, version, &sig.publisher, manifest, component)?;
    let bytes = STANDARD
        .decode(&sig.signature)
        .map_err(|_| Error::invalid(format!("{SIGNATURE_FILE}: the signature is not base64")))?;
    if sig.key.verifies(text.as_bytes(), &bytes) {
        Ok(())
    } else {
        Err(Error::permission_denied(format!(
            "the signature does not match {id} {version}: the manifest, the component or the \
             signature was changed after signing"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "id = \"x\"\nversion = \"1.2.0\"\ncapabilities = []\n";

    fn signed() -> (SecretKey, Signature) {
        let k = SecretKey::generate().unwrap();
        let s = sign(&k, "Acme Labs", "x", "1.2.0", M, b"wasm").unwrap();
        (k, s)
    }

    #[test]
    fn a_signature_covers_every_part_of_the_bundle() {
        let (_, s) = signed();
        let s = Signature::parse(&s.to_text()).unwrap();
        verify(&s, "x", "1.2.0", M, b"wasm").unwrap();
        let wider = M.replace("[]", "[\"http-send\"]");
        for (what, r) in [
            ("component", verify(&s, "x", "1.2.0", M, b"wasm2")),
            ("capabilities", verify(&s, "x", "1.2.0", &wider, b"wasm")),
            (
                "line endings",
                verify(&s, "x", "1.2.0", &M.replace('\n', "\r\n"), b"wasm"),
            ),
            ("id", verify(&s, "y", "1.2.0", M, b"wasm")),
            ("version", verify(&s, "x", "1.3.0", M, b"wasm")),
        ] {
            let e = r.expect_err(what);
            assert_eq!(
                e.code,
                oxytalon_model::ErrorCode::PermissionDenied,
                "{what}"
            );
        }
        // The claimed name is covered too, and so is the key.
        let mut renamed = s.clone();
        renamed.publisher = "OxyTalon".into();
        assert!(verify(&renamed, "x", "1.2.0", M, b"wasm").is_err());
        let mut other = s.clone();
        other.key = SecretKey::generate().unwrap().public();
        assert!(verify(&other, "x", "1.2.0", M, b"wasm").is_err());
    }

    #[test]
    fn a_signature_for_something_else_is_not_a_bundles() {
        let (k, mut s) = signed();
        let text = statement("x", "1.2.0", "Acme Labs", M, b"wasm").unwrap();
        let undomained = text.strip_prefix(DOMAIN).unwrap();
        s.signature = STANDARD.encode(k.sign(undomained.as_bytes()).unwrap());
        assert!(verify(&s, "x", "1.2.0", M, b"wasm").is_err());
    }

    #[test]
    fn malformed_files_are_refused() {
        let (_, s) = signed();
        let good = s.to_text();
        for bad in [
            String::new(),
            "{}".into(),
            good.replace("\"format\": 1", "\"format\": 2"),
            good.replace("\"format\"", "\"extra\": 1, \"format\""),
            good.replace("ed25519:", "rsa:"),
            good.replace("Acme Labs", "Acme\\nLabs"),
            good.replace("Acme Labs", "Acme\\u202eLabs"),
            good + &" ".repeat(MAX_SIGNATURE_FILE),
        ] {
            assert!(Signature::parse(&bad).is_err(), "{bad}");
        }
        let mut s = s;
        s.signature = "***".into();
        assert!(verify(&s, "x", "1.2.0", M, b"wasm").is_err());
        s.signature = STANDARD.encode([0u8; 64]);
        assert!(verify(&s, "x", "1.2.0", M, b"wasm").is_err());
    }

    #[test]
    fn signing_needs_an_ordered_version() {
        let k = SecretKey::generate().unwrap();
        assert!(sign(&k, "Acme", "x", "latest", M, b"").is_err());
        assert!(sign(&k, "", "x", "1.0.0", M, b"").is_err());
        assert!(sign(&k, "Acme", "x\ny", "1.0.0", M, b"").is_err());
    }
}
