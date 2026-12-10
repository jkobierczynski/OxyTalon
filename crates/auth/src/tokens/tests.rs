use serde_json::json;

use super::*;

// A throwaway RSA-2048 keypair, for signing and verification tests only.
const RSA_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCGOKLhnyMOX6F+
dBDAkGzVI5jPN+/BaOZTz6tx3AFNbrht3W7Unv6V8/m1Bw6DZDdtarUvwgJaKgXH
1pTOU1Kw3vTa6S9ZFEc7Ma7Bp5Sx4Zu9NhtqwlOAowoLCGwsWwX3PtM2h79TSjop
2IQS9gGjHheVhtzvwbUENb+fcdLFB40RXIXPHZHSD5P5zCgn80uNlIC6AOnyDEMo
buBfEaxoo5b26atsXfozQ9/xNY7X5M8CNOwqmSfcENoE5XugfSqYmC4WnkZY0+MR
/q6FRisqUtLktiFl/QlF46Cs2hX/rIsTYz4aUG2T4me8NKwKcEaLOehztx9grEIc
yR4Cij0NAgMBAAECggEAAoWq7eFvJ7R9VOJ6dBvip6ipFO/AphpCBb4nwxZ2wc08
UvgvvngUYZ35icDNsYNfFUPFjtWu9KHIhQZPuobPTXqLEFgEZ0CdzAt1dLcg8KzE
H+yV3E41gnvN0wJAAh9dv9Ui4+nuGvMQn7utU6viwP1uRQWJPkoeDCu0Y5sgckpY
kTnAVoxeno0Po1uzkbOdM7QqYs9dkRiUPhoNxdi0beeAmFCksZFWXY2G5sAvWvKN
Idxy7VrG2ASDmkljEi+P0HBlmt7mFOntCP7SfJF3koGLsNQj5tP7hYBvXtiGVLIF
+F/r/RGc4yh1Z8IuwkiZmihJKOwCItvdNk5+Kl58EQKBgQC7fhI2lmN40TvWRxoG
flnNZXISXzxnTeTEdzbW/MSxW7gLjcEbpB9TKiGY+9LLOtgDfnHSdDYXJYJLHjzd
zIkDYJMINuKwz4o28bI0j1WIV95wHND482n/vHF+D7668Bs8KQDdPA8rUgOVwJes
TGmMuj8CuRw/h3hG5xcxOfgxmQKBgQC3Q5t41quC7s7rp9DO8qFO5xi/BAfjT9R7
VCHsgoa2iE8eGw0eweXnMDyv4ORaZoB2MxbQlKsoPvQUtgSHDOJhN1pDpgvVmeqU
VzUyrotEWQe6vR7mWXIEIqjv7/erDCr/ocD9m+vUpmkmILNyL3PH5f+3bucnLX83
xTDxfUm3lQKBgAbwBkqAzBN3YohuPxdIa5g/DbaCUaDc7/8ZDi1sUvbhFvFOgHu+
We5g27dmcglVFxMiBaIs7Kd0mtqets/aNqOqWiZuqXqzY0DfNqHdP+P4pGFvn4fm
seBln6lzebI/GjLirYaCJ2mJ8loDM1mLxkgPyC8YnGP5ZkjxWhlXNMjZAoGBAIf9
60joQ62NeI72oMRw17KtWnekjhXoD0zVSbcvxLd+vvcgK8Q/LlM4QFBjGhDbL0iG
8M8nAzuCO62CxClTLknlwV2hwfZnmOMrM5bAXygAyPORk3Rru2fGMIacE7Uh+mZn
qcaIBaBvPGfGrGJ3Q/t6eR+tdGpmIJlKAt+wkRthAoGAWjuOJSrE2koQeiFkdQoE
CvsCVz+k7mcpDLm7a4/c/fTNceSKnHzbE14GS2r3UjuRNFUwCaYZ7KcXqUEILwPZ
7iNna/yJHPIoa5x6OzK16fbfhcmNskY8RXRGP6As+5bQBm2Reyh/NtBzWPL6dcoQ
3ZLM2/NTOr8EFrwXKhVrBZ4=
-----END PRIVATE KEY-----
";

const RSA_PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhjii4Z8jDl+hfnQQwJBs
1SOYzzfvwWjmU8+rcdwBTW64bd1u1J7+lfP5tQcOg2Q3bWq1L8ICWioFx9aUzlNS
sN702ukvWRRHOzGuwaeUseGbvTYbasJTgKMKCwhsLFsF9z7TNoe/U0o6KdiEEvYB
ox4XlYbc78G1BDW/n3HSxQeNEVyFzx2R0g+T+cwoJ/NLjZSAugDp8gxDKG7gXxGs
aKOW9umrbF36M0Pf8TWO1+TPAjTsKpkn3BDaBOV7oH0qmJguFp5GWNPjEf6uhUYr
KlLS5LYhZf0JReOgrNoV/6yLE2M+GlBtk+JnvDSsCnBGiznoc7cfYKxCHMkeAoo9
DQIDAQAB
-----END PUBLIC KEY-----
";

// A PS256 token over this key (PSS is randomised; it was produced once with
// the private key above and verifies against the public key).
const PS256_TOKEN: &str = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwcy10ZXN0In0.PfrsylWiRI4e0Q_-1FiMnyaYowOONXpuZAOEAUvET8nRi3FmrPTdgoEMLRFB4yI3xVa94dK25FUJwl-Syj-Y1ZyC1M5uLjOk2rtoT-TF_QrxlvlFENfu25569sPwhveL8zYWqeAbeTq95R7__E4wF7NIkxS0BuS0vFfQCRdNtNhSBrOlm4nKgFrlQltZuao--EaYbkRZBsIK_Z5wvpWiVfIwZo3YhGcfC2al-ufdP152LZiNT6KrFacA99IQGhFhjqRfyEKh8sMuZ02O0BK_zNP6W8KgJjofTaXk-Q3YtpYwigzG6VYmOlItq7nMJbQ7Y11FMPW6WFdr2wZbZ52PVg";

fn priv_key() -> SignKey {
    SignKey::Rsa(Box::new(rsa_private_from_pem(RSA_PRIV_PEM).unwrap()))
}

fn pub_key() -> VerifyKey {
    VerifyKey::Rsa(Box::new(rsa_public_from_pem(RSA_PUB_PEM).unwrap()))
}

#[test]
fn alg_parse_and_name() {
    assert_eq!(Alg::parse("HS256"), Some(Alg::Hs256));
    assert_eq!(Alg::parse("EdDSA"), Some(Alg::EdDsa));
    assert_eq!(Alg::parse("none"), Some(Alg::None));
    assert_eq!(Alg::parse("None"), Some(Alg::None));
    assert_eq!(Alg::parse("nOnE"), Some(Alg::None));
    assert_eq!(Alg::parse("bogus"), None);
    assert_eq!(Alg::Hs256.name(), "HS256");
    assert_eq!(Alg::None.name(), "none");
    assert!(Alg::Rs256.supported());
    assert!(!Alg::Es256.supported());
}

#[test]
fn parse_decodes_header_and_claims() {
    let secret = SignKey::Hmac(b"topsecret".to_vec());
    let t = sign(
        &json!({}),
        &json!({"sub": "alice", "admin": false}),
        Alg::Hs256,
        &secret,
    )
    .unwrap();
    let jwt = Jwt::parse(&t).unwrap();
    assert_eq!(jwt.alg(), Some(Alg::Hs256));
    assert_eq!(jwt.typ(), Some("JWT"));
    assert_eq!(jwt.claims["sub"], json!("alice"));
    assert_eq!(jwt.claims["admin"], json!(false));
    assert_eq!(
        jwt.signing_input(),
        format!("{}.{}", jwt.header_b64, jwt.payload_b64)
    );
}

#[test]
fn parse_strips_bearer_and_refuses_non_jws() {
    let secret = SignKey::Hmac(b"k".to_vec());
    let t = sign(&json!({}), &json!({"a": 1}), Alg::Hs256, &secret).unwrap();
    assert!(Jwt::parse(&format!("Bearer {t}")).is_ok());
    assert!(matches!(
        Jwt::parse("a.b.c.d.e"),
        Err(AuthError::NotAToken(_))
    ));
    assert!(matches!(
        Jwt::parse("not-a-token"),
        Err(AuthError::NotAToken(_))
    ));
}

#[test]
fn hmac_round_trip_all_sizes() {
    for alg in [Alg::Hs256, Alg::Hs384, Alg::Hs512] {
        let key = SignKey::Hmac(b"correct horse battery staple".to_vec());
        let t = sign(&json!({}), &json!({"n": alg.name()}), alg, &key).unwrap();
        let jwt = Jwt::parse(&t).unwrap();
        assert_eq!(jwt.alg(), Some(alg));
        let vk = VerifyKey::Hmac(b"correct horse battery staple".to_vec());
        assert!(verify(&jwt, &vk).unwrap(), "{} should verify", alg.name());
        let wrong = VerifyKey::Hmac(b"wrong".to_vec());
        assert!(
            !verify(&jwt, &wrong).unwrap(),
            "{} wrong secret",
            alg.name()
        );
    }
}

#[test]
fn rsa_round_trip_and_tamper() {
    for alg in [Alg::Rs256, Alg::Rs384, Alg::Rs512] {
        let t = sign(&json!({}), &json!({"role": "user"}), alg, &priv_key()).unwrap();
        let jwt = Jwt::parse(&t).unwrap();
        assert!(verify(&jwt, &pub_key()).unwrap(), "{}", alg.name());

        // Tamper with the payload: the old signature must no longer verify.
        let mut tampered = jwt.clone();
        tampered.payload_b64 = B64.encode(serde_json::to_vec(&json!({"role": "admin"})).unwrap());
        assert!(!verify(&tampered, &pub_key()).unwrap());
    }
}

#[test]
fn ps256_verifies() {
    let jwt = Jwt::parse(PS256_TOKEN).unwrap();
    assert_eq!(jwt.alg(), Some(Alg::Ps256));
    assert!(verify(&jwt, &pub_key()).unwrap());
    // A different claim payload breaks it.
    let mut bad = jwt.clone();
    bad.payload_b64 = B64.encode(b"{\"sub\":\"evil\"}");
    assert!(!verify(&bad, &pub_key()).unwrap());
}

#[test]
fn ps_signing_is_unsupported_for_now() {
    assert!(matches!(
        sign(&json!({}), &json!({}), Alg::Ps256, &priv_key()),
        Err(AuthError::Unsupported(_))
    ));
}

#[test]
fn hmac_key_against_rsa_alg_is_an_error() {
    let t = sign(&json!({}), &json!({}), Alg::Rs256, &priv_key()).unwrap();
    let jwt = Jwt::parse(&t).unwrap();
    assert!(matches!(
        verify(&jwt, &VerifyKey::Hmac(b"x".to_vec())),
        Err(AuthError::Unsupported(_))
    ));
}

#[test]
fn alg_none_forge_is_never_valid() {
    let key = SignKey::Hmac(b"s".to_vec());
    let t = sign(&json!({}), &json!({"sub": "a"}), Alg::Hs256, &key).unwrap();
    let jwt = Jwt::parse(&t).unwrap();

    let forged = forge_alg_none(&jwt, Some(&json!({"sub": "admin"})), NoneCase::Mixed).unwrap();
    assert!(forged.token.ends_with('.'));
    let fj = Jwt::parse(&forged.token).unwrap();
    assert_eq!(fj.alg(), Some(Alg::None));
    assert_eq!(fj.claims["sub"], json!("admin"));
    // "none" is never a valid signature, whatever key is offered.
    assert!(!verify(&fj, &VerifyKey::Hmac(b"s".to_vec())).unwrap());
    assert_eq!(fj.header["alg"], json!("nOnE"));
}

#[test]
fn strip_signature_empties_third_segment() {
    let key = SignKey::Hmac(b"s".to_vec());
    let t = sign(&json!({}), &json!({"x": 1}), Alg::Hs256, &key).unwrap();
    let jwt = Jwt::parse(&t).unwrap();
    let f = forge_strip_signature(&jwt);
    assert_eq!(f.token, format!("{}.{}.", jwt.header_b64, jwt.payload_b64));
    let fj = Jwt::parse(&f.token).unwrap();
    assert!(fj.signature.is_empty());
}

#[test]
fn algorithm_confusion_signs_hs_with_the_public_key() {
    let t = sign(
        &json!({}),
        &json!({"role": "user"}),
        Alg::Rs256,
        &priv_key(),
    )
    .unwrap();
    let jwt = Jwt::parse(&t).unwrap();
    let forged =
        forge_algorithm_confusion(&jwt, RSA_PUB_PEM, Some(&json!({"role": "admin"}))).unwrap();
    let fj = Jwt::parse(&forged.token).unwrap();
    assert_eq!(fj.alg(), Some(Alg::Hs256));
    assert_eq!(fj.claims["role"], json!("admin"));
    // A server that trusts the PEM as an HMAC secret would accept it.
    let vk = VerifyKey::Hmac(RSA_PUB_PEM.as_bytes().to_vec());
    assert!(verify(&fj, &vk).unwrap());
    // Garbage "public key" is rejected up front.
    assert!(forge_algorithm_confusion(&jwt, "not a pem", None).is_err());
}

#[test]
fn merge_claims_overrides_keys() {
    let base = json!({"a": 1, "b": 2});
    let merged = merge_claims(&base, &json!({"b": 9, "c": 3}));
    assert_eq!(merged, json!({"a": 1, "b": 9, "c": 3}));
}

#[test]
fn review_claims_flags_validity() {
    let now = 1_000_000;
    let r = review_claims(&json!({"exp": 999_999, "iss": "idp", "aud": ["app"]}), now);
    assert_eq!(r.expired, Some(true));
    assert_eq!(r.iss.as_deref(), Some("idp"));
    assert_eq!(r.aud, vec!["app".to_string()]);
    assert!(r.notes.iter().any(|n| n.contains("expired")));

    let r2 = review_claims(&json!({"nbf": 1_000_001, "aud": "single"}), now);
    assert_eq!(r2.not_yet_valid, Some(true));
    assert_eq!(r2.aud, vec!["single".to_string()]);

    let r3 = review_claims(&json!({"sub": "x"}), now);
    assert!(r3.notes.iter().any(|n| n.contains("does not expire")));
}

#[test]
fn pkce_rfc7636_vector() {
    // From RFC 7636, Appendix B.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(pkce_challenge(verifier, PkceMethod::S256), expected);

    let check = pkce_check(verifier, expected, PkceMethod::S256);
    assert!(check.matches);
    assert!(check.notes.is_empty());

    let bad = pkce_check(verifier, "wrong", PkceMethod::S256);
    assert!(!bad.matches);
}

#[test]
fn pkce_plain_and_short_verifier_are_flagged() {
    let plain = pkce_check("abc", "abc", PkceMethod::Plain);
    assert!(plain.matches);
    assert!(plain.notes.iter().any(|n| n.contains("plain method")));
    assert!(plain.notes.iter().any(|n| n.contains("length")));
}

#[test]
fn rsa_key_parsing_rejects_junk() {
    assert!(rsa_public_from_pem("nope").is_err());
    assert!(rsa_private_from_pem("nope").is_err());
    assert!(rsa_public_from_pem(RSA_PUB_PEM).is_ok());
    assert!(rsa_private_from_pem(RSA_PRIV_PEM).is_ok());
}
