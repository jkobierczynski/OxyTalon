//! Tests against real cookies from Flask 3 / itsdangerous 2.2, Django 6 and
//! Rails' `ActiveSupport::MessageVerifier`, all signed with the weak secret
//! `dev-secret-key`.

use super::*;

// All three cookies below sign the session with this secret.
const SECRET: &str = "dev-secret-key";

// Flask 3 / itsdangerous 2.2, session {"user":"admin","id":1}.
const FLASK: &str = "eyJ1c2VyIjoiYWRtaW4iLCJpZCI6MX0.aywqnw.B_vK51gvqEsAWzP2nb09dYcqkBc";
// The same app, a large session that itsdangerous zlib-compressed (leading `.`).
const FLASK_COMPRESSED: &str =
    ".eJyrVkpJLElUslJyHCZASUepKD8nFeijxJTczDylWgDXPjrG.aywqnw.VJs5CeJDwMRb_ghXyb07XY9nEzg";
// Django 6, signing.dumps({"user":"admin","id":1}).
const DJANGO: &str =
    "eyJ1c2VyIjoiYWRtaW4iLCJpZCI6MX0:1xgSfL:QOsaPf5I0Gc2gajvXNRfWVN6W3GBllGkcd22Psp8zm4";
// Rails signed cookie, raw secret_token, HMAC-SHA1, JSON {"session_id":"abc","user_id":1}.
const RAILS_RAW: &str =
    "eyJzZXNzaW9uX2lkIjoiYWJjIiwidXNlcl9pZCI6MX0=--6c6d4581abed9576d80bedfc42e810306444187a";
// The same payload, but the key is PBKDF2-derived from secret_key_base.
const RAILS_PBKDF2: &str =
    "eyJzZXNzaW9uX2lkIjoiYWJjIiwidXNlcl9pZCI6MX0=--d80eddc8a1e9d4bebfffa8a65b6e4cee92c3a6a0";

// ---- primitives ------------------------------------------------------------

#[test]
fn sha1_and_sha256_known_vectors() {
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn hmac_known_vectors() {
    // RFC 2202 HMAC-SHA1 case 2 / RFC 4231 HMAC-SHA256 case 2.
    assert_eq!(
        hex(&hmac(
            Digest::Sha1,
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex(&hmac(
            Digest::Sha256,
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn pbkdf2_rfc6070_vectors() {
    assert_eq!(
        hex(&pbkdf2_sha1(b"password", b"salt", 1, 20)),
        "0c60c80f961f0e71f3a9b524af6012062fe037a6"
    );
    assert_eq!(
        hex(&pbkdf2_sha1(b"password", b"salt", 2, 20)),
        "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
    );
}

#[test]
fn base64_round_trips_both_alphabets() {
    let data = b"any carnal pleasure?!";
    assert_eq!(b64_decode(&b64url_encode(data)).unwrap(), data);
    assert_eq!(b64_decode(&b64_std_encode(data)).unwrap(), data);
    assert!(!b64url_encode(data).contains('='));
    assert!(b64_std_encode(b"xy").ends_with('='));
}

#[test]
fn base62_round_trips() {
    assert_eq!(base62_encode(0), "0");
    assert_eq!(base62_encode(1798056627), "1xgSfL");
    assert_eq!(base62_decode("1xgSfL").unwrap(), 1798056627);
    for n in [0u64, 1, 61, 62, 63, 123456789, u32::MAX as u64] {
        assert_eq!(base62_decode(&base62_encode(n)).unwrap(), n);
    }
}

#[test]
fn inflate_decompresses_a_real_flask_payload() {
    // The compressed payload token, stripped of its leading `.`.
    let raw = b64_decode("eJyrVkpJLElUslJyHCZASUepKD8nFeijxJTczDylWgDXPjrG").unwrap();
    assert_eq!(&raw[..2], &[0x78, 0x9c], "zlib header");
    let out = zlib_inflate(&raw).unwrap();
    let mut expected = alloc::string::String::from("{\"data\":\"");
    for _ in 0..200 {
        expected.push('A');
    }
    expected.push_str("\",\"role\":\"admin\"}");
    assert_eq!(String::from_utf8(out).unwrap(), expected);
}

// ---- detection -------------------------------------------------------------

#[test]
fn detect_each_framework() {
    assert_eq!(detect(FLASK), Framework::Flask);
    assert_eq!(detect(FLASK_COMPRESSED), Framework::Flask);
    assert_eq!(detect(DJANGO), Framework::Django);
    assert_eq!(detect(RAILS_RAW), Framework::RailsSigned);
    // An encrypted Rails cookie: three base64 parts, no hex signature.
    assert_eq!(
        detect("abcDEF123--aXYZ456--dGFnMTIz"),
        Framework::RailsEncrypted
    );
    assert_eq!(detect("not-a-cookie"), Framework::Unknown);
}

// ---- Flask -----------------------------------------------------------------

#[test]
fn flask_decode_crack_and_resign() {
    let d = decode(FLASK).unwrap();
    assert_eq!(d.framework, Framework::Flask);
    assert!(!d.compressed);
    assert!(d.payload.contains("\"user\": \"admin\""));
    assert_eq!(d.timestamp, Some(1798056607));

    let hit = crack(FLASK, DEFAULT_WORDLIST, "django.core.signing").unwrap();
    assert_eq!(hit.secret, SECRET);
    assert_eq!(hit.recipe.digest, Digest::Sha1);

    // Re-signing the compact session with the found secret and the captured
    // timestamp reproduces the cookie byte for byte.
    let signed = sign(
        Framework::Flask,
        r#"{"user":"admin","id":1}"#,
        SECRET,
        1798056607,
        &hit.recipe,
    )
    .unwrap();
    assert_eq!(signed, FLASK);
}

#[test]
fn flask_compressed_decodes() {
    let d = decode(FLASK_COMPRESSED).unwrap();
    assert!(d.compressed);
    assert!(d.payload.contains("\"role\": \"admin\""));
    // The signature still verifies under the found recipe.
    assert!(crack(FLASK_COMPRESSED, DEFAULT_WORDLIST, "django.core.signing").is_ok());
}

// ---- Django ----------------------------------------------------------------

#[test]
fn django_decode_crack_and_resign() {
    let d = decode(DJANGO).unwrap();
    assert_eq!(d.framework, Framework::Django);
    assert!(d.payload.contains("\"user\": \"admin\""));
    assert_eq!(d.timestamp, Some(1798056627));

    let hit = crack(DJANGO, DEFAULT_WORDLIST, "django.core.signing").unwrap();
    assert_eq!(hit.secret, SECRET);
    assert_eq!(hit.recipe.digest, Digest::Sha256);

    let signed = sign(
        Framework::Django,
        r#"{"user":"admin","id":1}"#,
        SECRET,
        1798056627,
        &hit.recipe,
    )
    .unwrap();
    assert_eq!(signed, DJANGO);
}

#[test]
fn django_wrong_salt_does_not_crack() {
    // The default salt matches; a different salt must not validate.
    assert!(crack(DJANGO, &[SECRET], "wrong.salt").is_err());
}

// ---- Rails -----------------------------------------------------------------

#[test]
fn rails_raw_decode_crack_and_resign() {
    let d = decode(RAILS_RAW).unwrap();
    assert_eq!(d.framework, Framework::RailsSigned);
    assert!(d.payload.contains("\"session_id\": \"abc\""));

    let hit = crack(RAILS_RAW, DEFAULT_WORDLIST, "django.core.signing").unwrap();
    assert_eq!(hit.secret, SECRET);
    assert!(!hit.recipe.rails_pbkdf2, "raw-key recipe");

    let signed = sign(
        Framework::RailsSigned,
        r#"{"session_id":"abc","user_id":1}"#,
        SECRET,
        0,
        &hit.recipe,
    )
    .unwrap();
    assert_eq!(signed, RAILS_RAW);
}

#[test]
fn rails_pbkdf2_key_is_found() {
    let hit = crack(RAILS_PBKDF2, DEFAULT_WORDLIST, "django.core.signing").unwrap();
    assert_eq!(hit.secret, SECRET);
    assert!(hit.recipe.rails_pbkdf2, "PBKDF2-derived key");
    // And re-signing with that recipe reproduces it.
    let signed = sign(
        Framework::RailsSigned,
        r#"{"session_id":"abc","user_id":1}"#,
        SECRET,
        0,
        &hit.recipe,
    )
    .unwrap();
    assert_eq!(signed, RAILS_PBKDF2);
}

#[test]
fn rails_encrypted_is_explained_not_cracked() {
    // url-encoded base64 parts, as a header carries them.
    let enc = "c29tZS1jaXBoZXI%3D--aXYtMTIzNDU%3D--dGFnLTY3ODkw";
    let d = decode(enc).unwrap();
    assert_eq!(d.framework, Framework::RailsEncrypted);
    assert!(d.note.as_deref().unwrap().contains("AES-GCM"));
    assert_eq!(d.parts.len(), 3);
    assert!(crack(enc, DEFAULT_WORDLIST, "django.core.signing").is_err());
}

// ---- wrong secret ----------------------------------------------------------

#[test]
fn a_wrong_wordlist_does_not_crack() {
    let err = crack(FLASK, &["nope", "wrong", ""], "django.core.signing").unwrap_err();
    assert!(err.contains("no secret"), "{err}");
    assert!(err.contains("2 tried"), "empty entries skipped: {err}");
}

// ---- forging a modified session --------------------------------------------

#[test]
fn forge_a_modified_flask_session() {
    // The attack: crack, change a claim, re-sign — a valid admin cookie.
    let hit = crack(FLASK, DEFAULT_WORDLIST, "django.core.signing").unwrap();
    let forged = sign(
        Framework::Flask,
        r#"{"user":"root","id":0}"#,
        &hit.secret,
        1798056607,
        &hit.recipe,
    )
    .unwrap();
    assert_ne!(forged, FLASK);
    // It validates under the same secret, and decodes to the new session.
    assert!(verify(&forged, &hit.secret, &hit.recipe));
    assert!(
        decode(&forged)
            .unwrap()
            .payload
            .contains("\"user\": \"root\"")
    );
}

// ---- finding a cookie in a request head ------------------------------------

#[test]
fn cookie_from_a_request_head() {
    let head =
        format!("GET / HTTP/1.1\r\nHost: x\r\nCookie: csrftoken=abc; session={FLASK}\r\n\r\n");
    let (name, value) = cookie_from_head(&head).unwrap();
    assert_eq!(name, "session");
    assert_eq!(value, FLASK);

    // A Set-Cookie header is scanned too.
    let resp =
        format!("HTTP/1.1 200 OK\r\nSet-Cookie: sessionid={DJANGO}; HttpOnly; Path=/\r\n\r\n");
    let (name, value) = cookie_from_head(&resp).unwrap();
    assert_eq!(name, "sessionid");
    assert_eq!(value, DJANGO);

    // Nothing recognisable: no match.
    assert!(cookie_from_head("GET / HTTP/1.1\r\nCookie: a=b; c=d\r\n\r\n").is_none());
}
