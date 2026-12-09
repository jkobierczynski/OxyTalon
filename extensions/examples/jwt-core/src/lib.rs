//! JWT helpers: base64url, SHA-256, HMAC-SHA256 and the three operations
//! the extension offers. All pure, `no_std`, no dependencies but the SDK's
//! JSON — so the component imports nothing. Kept in its own crate so the
//! crypto is unit-tested on the host, away from the WebAssembly glue.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

// ---- base64url (no padding) ------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        }
    }
    out
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut rev = [255u8; 256];
    for (i, &c) in B64.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    // Tolerate standard-alphabet input and padding too.
    rev[b'+' as usize] = 62;
    rev[b'/' as usize] = 63;
    let mut bits: u32 = 0;
    let mut nbits = 0;
    let mut out = vec![];
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = rev[c as usize];
        if v == 255 {
            return Err(format!("not base64url: {:?}", c as char));
        }
        bits = (bits << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    Ok(out)
}

// ---- SHA-256 ---------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());

    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

// ---- JWT operations --------------------------------------------------------

/// The decoded parts of a token.
pub struct Decoded {
    pub header: String,
    pub payload: String,
    pub alg: String,
    pub signature_len: usize,
}

/// Split and base64url-decode a token into its header and payload JSON.
pub fn decode(token: &str) -> Result<Decoded, String> {
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return Err("not a JWT: expected header.payload.signature".to_string());
    }
    let header_bytes = b64url_decode(parts[0])?;
    let payload_bytes = b64url_decode(parts[1])?;
    let header = String::from_utf8(header_bytes).map_err(|_| "header is not UTF-8".to_string())?;
    let payload =
        String::from_utf8(payload_bytes).map_err(|_| "payload is not UTF-8".to_string())?;
    let header_json =
        oxytalon_extension_sdk::json::parse(&header).map_err(|e| format!("header JSON: {e}"))?;
    let alg = header_json.get_str("alg").unwrap_or("?").to_string();
    let signature_len = parts.get(2).map(|s| s.len()).unwrap_or(0);
    Ok(Decoded {
        header,
        payload,
        alg,
        signature_len,
    })
}

/// Compact a JSON string (so a hand-edited, pretty-printed claim set signs
/// to a stable token).
fn compact(json: &str) -> Result<String, String> {
    Ok(oxytalon_extension_sdk::json::parse(json)?.to_string())
}

/// Re-sign a header and payload with HS256 and a shared key.
pub fn sign_hs256(header: &str, payload: &str, key: &str) -> Result<String, String> {
    // Force the header's alg to HS256 so the result verifies.
    let mut h = oxytalon_extension_sdk::json::parse(header)?;
    if let oxytalon_extension_sdk::json::Json::Obj(ref mut m) = h {
        m.retain(|(k, _)| k != "alg" && k != "typ");
        m.insert(
            0,
            (
                "typ".to_string(),
                oxytalon_extension_sdk::json::Json::str("JWT"),
            ),
        );
        m.insert(
            0,
            (
                "alg".to_string(),
                oxytalon_extension_sdk::json::Json::str("HS256"),
            ),
        );
    } else {
        return Err("header is not a JSON object".to_string());
    }
    let header_c = h.to_string();
    let payload_c = compact(payload)?;
    let signing_input = format!(
        "{}.{}",
        b64url_encode(header_c.as_bytes()),
        b64url_encode(payload_c.as_bytes())
    );
    let sig = hmac_sha256(key.as_bytes(), signing_input.as_bytes());
    Ok(format!("{}.{}", signing_input, b64url_encode(&sig)))
}

/// Forge an unsigned token (`alg: none`), which some broken verifiers
/// accept. Demonstrates the classic alg-confusion weakness.
pub fn forge_none(header: &str, payload: &str) -> Result<String, String> {
    let mut h = oxytalon_extension_sdk::json::parse(header)?;
    if let oxytalon_extension_sdk::json::Json::Obj(ref mut m) = h {
        m.retain(|(k, _)| k != "alg");
        m.insert(
            0,
            (
                "alg".to_string(),
                oxytalon_extension_sdk::json::Json::str("none"),
            ),
        );
    } else {
        return Err("header is not a JSON object".to_string());
    }
    let header_c = h.to_string();
    let payload_c = compact(payload)?;
    Ok(format!(
        "{}.{}.",
        b64url_encode(header_c.as_bytes()),
        b64url_encode(payload_c.as_bytes())
    ))
}

/// Find a JWT-looking bearer token in a request head. Returns the token.
pub fn token_from_head(head: &str) -> Option<String> {
    for line in head.split('\n') {
        let line = line.trim_end_matches('\r');
        let Some(colon) = line.find(':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        if !name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        let value = value[1..].trim();
        // Strip a "Bearer " scheme, however it is cased.
        let value = match value.split_once(' ') {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
            _ => value,
        };
        if looks_like_jwt(value) {
            return Some(value.to_string());
        }
    }
    None
}

/// Three dot-separated base64url segments, the first decoding to a JSON
/// object with an `alg`.
pub fn looks_like_jwt(s: &str) -> bool {
    let s = s.trim();
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    match b64url_decode(parts[0]) {
        Ok(bytes) => match core::str::from_utf8(&bytes) {
            Ok(text) => oxytalon_extension_sdk::json::parse(text)
                .map(|j| j.get("alg").is_some())
                .unwrap_or(false),
            Err(_) => false,
        },
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        let mut s = String::new();
        for x in b {
            s.push_str(&format!("{x:02x}"));
        }
        s
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn base64url_round_trips_and_has_no_padding() {
        let data = b"any carnal pleasure.";
        let enc = b64url_encode(data);
        assert!(!enc.contains('='));
        assert_eq!(b64url_decode(&enc).unwrap(), data);
        // A known vector (base64url of {"alg":"HS256"}).
        assert_eq!(b64url_encode(br#"{"alg":"HS256"}"#), "eyJhbGciOiJIUzI1NiJ9");
    }

    // A token from jwt.io: HS256, secret "your-256-bit-secret".
    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn decodes_a_real_token() {
        let d = decode(JWT).unwrap();
        assert_eq!(d.alg, "HS256");
        assert!(d.payload.contains("\"name\":\"John Doe\""));
        assert!(d.signature_len > 0);
    }

    #[test]
    fn re_signs_to_the_same_token() {
        // Re-signing the decoded claims with the known key reproduces it.
        let d = decode(JWT).unwrap();
        let token = sign_hs256(&d.header, &d.payload, "your-256-bit-secret").unwrap();
        // Signatures match: the whole token is byte-identical (header order
        // and claim order are preserved).
        assert_eq!(token, JWT);
        // And it verifies: recomputing the HMAC over the signing input matches.
        let (si, sig) = token.rsplit_once('.').unwrap();
        assert_eq!(
            b64url_encode(&hmac_sha256(b"your-256-bit-secret", si.as_bytes())),
            sig
        );
    }

    #[test]
    fn forges_an_unsigned_token() {
        let t = forge_none(r#"{"typ":"JWT"}"#, r#"{"admin":true}"#).unwrap();
        assert!(t.ends_with('.'), "empty signature: {t}");
        let d = decode(&t).unwrap();
        assert_eq!(d.alg, "none");
        assert!(d.payload.contains("\"admin\":true"));
    }

    #[test]
    fn finds_a_bearer_token_in_a_head() {
        let head = format!("GET /api HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {JWT}\r\n\r\n");
        assert_eq!(token_from_head(&head).as_deref(), Some(JWT));
        // No false positive on an opaque bearer token.
        let plain = "GET / HTTP/1.1\r\nAuthorization: Bearer abc123\r\n\r\n";
        assert_eq!(token_from_head(plain), None);
        // Case-insensitive header name and scheme.
        let lc = format!("get / HTTP/1.1\r\nauthorization: bearer {JWT}\r\n\r\n");
        assert_eq!(token_from_head(&lc).as_deref(), Some(JWT));
    }
}
