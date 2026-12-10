//! Tests for the SAML module. The signed Response fixture below was
//! generated independently with python-xmlsec (RSA-SHA256, SHA-256 digest,
//! enveloped signature, exclusive c14n), so a passing verification proves the
//! exclusive-c14n and signature logic here against a third-party signer, not
//! against itself.

use super::*;

const SIGNED_RESPONSE: &str = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp0001" Version="2.0" IssueInstant="2026-12-10T12:00:00Z" Destination="https://sp.example.test/acs"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1b2c3d4e5f6" Version="2.0" IssueInstant="2026-12-10T12:00:00Z"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
<SignedInfo>
<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<Reference URI="#_a1b2c3d4e5f6">
<Transforms>
<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
</Transforms>
<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
<DigestValue>IAqNmEe46Kf+7oKJWJ1TSIuYhbMyBtNKIhI8hPNcS1Q=</DigestValue>
</Reference>
</SignedInfo>
<SignatureValue>QSxkmob/dc0lsx97hVdFxcC02Y+lMR1Cr6MxGYv0avXHBmiw9yA2Xr+3C+hWYsEO
l0EASKLNf3Bb2UF7g5bgYkNWPEj0yTZEOIIWpymrvSmTjGmVbn4osCGRX1Q93/ZW
bu0fyTJWN5ehKyL1A0h+yYg9kn/MtUUb/fZvKh9vozjInytmcrZJPac6r0n1Nh+r
YY8emM7/s7HLgJZCD1udr2mT1SNAyTaVEGHtDYZm8ruiIabWhIP/4OdFaZY7mI0p
DAQqi+px87QS7aC5LZh1lWYLE7anYpsoEor7sYxq0mCWKep9mrDoX+WFM5is8mbd
rAb6d9FIke6mL11BSa/E1A==</SignatureValue>
<KeyInfo>
<X509Data>
<X509Certificate>
MIIDFzCCAf+gAwIBAgIUMcYOpLTiQCsnJokFboubMwduBYcwDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQaWRwLmV4YW1wbGUudGVzdDAeFw0yNjEyMTAyMzA3MDFa
Fw0zNjEyMDcyMzA3MDFaMBsxGTAXBgNVBAMMEGlkcC5leGFtcGxlLnRlc3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC0t80ThCD2gkfiwLOEojuLAkjH
aJrN+XMAZ8psBVaGZ64BA4EAEpUZtLLFUg1bGCnIiJrtycJNE8ARXoHkXreXX1jB
pPe6XybtFK0s1XJlbRx6e9ain49N78wW/fB4IVWjIXNOwl7m0/JY0PWfJAn7+UDn
2X8cCXrYzJ2yJs+BbgUaOXRQHDI1Z6HIuOFdfzdwTweOKzAdJ+cEYpOoaAD0W+CK
W3Vi/USr5Jke1/ba+yhloXzPWBKg9KOHtGxuhEiJlKRmyXrnKKpQtI9HY18sYjYU
QKNlAsGvKuyvJAtLcauh+wqanayzsMhIZ4PFZwuZDM9Iy+xCLzek/FEWa8BNAgMB
AAGjUzBRMB0GA1UdDgQWBBTRUL6HLnWp1/aNMxT9BfTwCfAOljAfBgNVHSMEGDAW
gBTRUL6HLnWp1/aNMxT9BfTwCfAOljAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
DQEBCwUAA4IBAQCJiCm4K2svbCVCM+qzjmdXQWDrT2aDy0LXrtHJ4xFJVu4sQ0DK
h/++7mcvpB6AUpFRqfX93a6mVT9YI88pe3v1q5BuqvPrb+FtCbG1cf1ZX+V3ZQg7
apukSeOFgOZiEBT7+E7oeUh1pUc3CMw7cXBJ1XXBY2uAidATaAVDenQai9dXrhHu
N2z+nL3aL8VYdH0+HGZeB84X+rwa4dIe1RdiQCQe5tTMU9Ont+Ka08YVxIIOjQqu
3MNurqWnIdFg8GR0quT3kXS2ujNyMk2PDWBl8EdOc2jSiu8ASERTAfFu3U/yuspT
QFA528H+it2Raj61gMET+8cCcvk5Mp9UWTU2
</X509Certificate>
</X509Data>
</KeyInfo>
</Signature><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="2026-12-10T11:59:00Z" NotOnOrAfter="2026-12-10T12:05:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.test/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="2026-12-10T12:00:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>"##;

const IDP_CERT_PEM: &str = r##"-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIUMcYOpLTiQCsnJokFboubMwduBYcwDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQaWRwLmV4YW1wbGUudGVzdDAeFw0yNjEyMTAyMzA3MDFa
Fw0zNjEyMDcyMzA3MDFaMBsxGTAXBgNVBAMMEGlkcC5leGFtcGxlLnRlc3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC0t80ThCD2gkfiwLOEojuLAkjH
aJrN+XMAZ8psBVaGZ64BA4EAEpUZtLLFUg1bGCnIiJrtycJNE8ARXoHkXreXX1jB
pPe6XybtFK0s1XJlbRx6e9ain49N78wW/fB4IVWjIXNOwl7m0/JY0PWfJAn7+UDn
2X8cCXrYzJ2yJs+BbgUaOXRQHDI1Z6HIuOFdfzdwTweOKzAdJ+cEYpOoaAD0W+CK
W3Vi/USr5Jke1/ba+yhloXzPWBKg9KOHtGxuhEiJlKRmyXrnKKpQtI9HY18sYjYU
QKNlAsGvKuyvJAtLcauh+wqanayzsMhIZ4PFZwuZDM9Iy+xCLzek/FEWa8BNAgMB
AAGjUzBRMB0GA1UdDgQWBBTRUL6HLnWp1/aNMxT9BfTwCfAOljAfBgNVHSMEGDAW
gBTRUL6HLnWp1/aNMxT9BfTwCfAOljAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
DQEBCwUAA4IBAQCJiCm4K2svbCVCM+qzjmdXQWDrT2aDy0LXrtHJ4xFJVu4sQ0DK
h/++7mcvpB6AUpFRqfX93a6mVT9YI88pe3v1q5BuqvPrb+FtCbG1cf1ZX+V3ZQg7
apukSeOFgOZiEBT7+E7oeUh1pUc3CMw7cXBJ1XXBY2uAidATaAVDenQai9dXrhHu
N2z+nL3aL8VYdH0+HGZeB84X+rwa4dIe1RdiQCQe5tTMU9Ont+Ka08YVxIIOjQqu
3MNurqWnIdFg8GR0quT3kXS2ujNyMk2PDWBl8EdOc2jSiu8ASERTAfFu3U/yuspT
QFA528H+it2Raj61gMET+8cCcvk5Mp9UWTU2
-----END CERTIFICATE-----
"##;

// DigestValue xmlsec computed over the canonicalized Assertion.
const ASSERTION_DIGEST_B64: &str = "IAqNmEe46Kf+7oKJWJ1TSIuYhbMyBtNKIhI8hPNcS1Q=";

#[test]
fn post_binding_round_trips() {
    let xml =
        b"<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"x\"/>";
    let enc = encode_post(xml);
    let dec = decode_message(&enc).unwrap();
    assert_eq!(dec.binding, Binding::Post);
    assert_eq!(dec.xml.as_bytes(), xml);
}

#[test]
fn redirect_binding_round_trips() {
    let xml =
        b"<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"y\"/>";
    let enc = encode_redirect(xml).unwrap();
    let dec = decode_message(&enc).unwrap();
    assert_eq!(dec.binding, Binding::Redirect);
    assert_eq!(dec.xml.as_bytes(), xml);
}

#[test]
fn decode_ignores_surrounding_whitespace() {
    let enc = encode_post(b"<x/>");
    let dec = decode_message(&format!("  {enc}\n")).unwrap();
    assert_eq!(dec.xml, "<x/>");
}

#[test]
fn inspect_reads_the_response() {
    let d = inspect(SIGNED_RESPONSE).unwrap();
    assert_eq!(d.kind, SamlKind::Response);
    assert_eq!(d.id.as_deref(), Some("_resp0001"));
    assert_eq!(
        d.issuer.as_deref(),
        Some("https://idp.example.test/metadata")
    );
    assert_eq!(
        d.destination.as_deref(),
        Some("https://sp.example.test/acs")
    );
    assert_eq!(d.status.as_deref(), Some("Success"));
    assert_eq!(d.assertions.len(), 1);
    let a = &d.assertions[0];
    assert_eq!(a.id.as_deref(), Some("_a1b2c3d4e5f6"));
    assert_eq!(a.subject.as_deref(), Some("alice@example.test"));
    assert_eq!(
        a.audiences,
        vec!["https://sp.example.test/metadata".to_string()]
    );
    assert!(a.signed);
    assert!(a.not_before.is_some() && a.not_on_or_after.is_some());
    assert_eq!(d.signatures.len(), 1);
    let s = &d.signatures[0];
    assert_eq!(s.over_element, "Assertion");
    assert_eq!(s.signed_ids, vec!["_a1b2c3d4e5f6".to_string()]);
    assert!(s.has_embedded_cert);
    assert_eq!(s.references[0].digest_alg, ALG_SHA256);
    assert!(s.references[0].enveloped);
}

#[test]
fn exc_c14n_of_the_assertion_matches_xmlsec_digest() {
    // Independent check of the canonicalizer: digest the Assertion with the
    // enveloped signature removed and compare to the value xmlsec produced.
    let doc = roxmltree::Document::parse(SIGNED_RESPONSE).unwrap();
    let assertion = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Assertion")
        .unwrap();
    let sig = assertion
        .children()
        .find(|c| is_dsig(c, "Signature"))
        .unwrap();
    let canon = exc_c14n(&assertion, Some(sig.id()), false, &[]);
    let got = B64.encode(RsaSha256::digest(&canon));
    assert_eq!(
        got,
        ASSERTION_DIGEST_B64,
        "canon was:\n{}",
        String::from_utf8_lossy(&canon)
    );
}

#[test]
fn verify_with_embedded_cert() {
    let report = verify(SIGNED_RESPONSE, &VerifyKey::Embedded).unwrap();
    assert!(report.verified, "{:?}", report.signatures);
    let s = &report.signatures[0];
    assert!(s.signature_value_ok);
    assert!(s.used_embedded_cert);
    assert_eq!(s.references.len(), 1);
    assert!(s.references[0].1);
}

#[test]
fn verify_with_supplied_key() {
    let pk = rsa_public_from_cert_pem(IDP_CERT_PEM).unwrap();
    let report = verify(SIGNED_RESPONSE, &VerifyKey::Rsa(Box::new(pk))).unwrap();
    assert!(report.verified);
    assert!(!report.signatures[0].used_embedded_cert);
}

#[test]
fn a_tampered_assertion_does_not_verify() {
    // Flip the subject; the reference digest must no longer match.
    let tampered = SIGNED_RESPONSE.replace("alice@example.test", "admin@example.test");
    assert_ne!(tampered, SIGNED_RESPONSE);
    let report = verify(&tampered, &VerifyKey::Embedded).unwrap();
    assert!(!report.verified);
    assert!(!report.signatures[0].references[0].1);
}

#[test]
fn a_document_with_no_signature_is_not_verified() {
    let xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"r\"/>";
    let report = verify(xml, &VerifyKey::Embedded).unwrap();
    assert!(!report.verified);
    assert!(report.signatures.is_empty());
}

#[test]
fn unsigned_response_is_flagged() {
    let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r"><saml:Assertion ID="a"><saml:Issuer>i</saml:Issuer><saml:Subject><saml:NameID>bob</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
    let d = inspect(xml).unwrap();
    assert!(d.issues.iter().any(|i| i.id == "saml/unsigned"));
    // No validity window and no audience, too.
    assert!(d.issues.iter().any(|i| i.id == "saml/no-conditions"));
    assert!(d.issues.iter().any(|i| i.id == "saml/no-audience"));
}

#[test]
fn weak_algorithms_are_flagged() {
    let xml = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/><ds:Reference URI="#r"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue>x</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>y</ds:SignatureValue></ds:Signature></samlp:Response>"##;
    let d = inspect(xml).unwrap();
    assert!(d.issues.iter().any(|i| i.id == "saml/weak-signature-alg"));
    assert!(d.issues.iter().any(|i| i.id == "saml/weak-digest-alg"));
}

#[test]
fn duplicate_ids_are_flagged() {
    let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="dup"><saml:Assertion ID="dup"/></samlp:Response>"#;
    let d = inspect(xml).unwrap();
    assert!(d.issues.iter().any(|i| i.id == "saml/duplicate-id"));
}

#[test]
fn xsw_templates_keep_the_signed_assertion_and_add_a_decoy() {
    let templates = xsw_templates(SIGNED_RESPONSE).unwrap();
    assert_eq!(templates.len(), 3);
    let doc = roxmltree::Document::parse(SIGNED_RESPONSE).unwrap();
    let assertion = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Assertion")
        .unwrap();
    let signed = &SIGNED_RESPONSE[assertion.range()];
    for t in &templates {
        // The original signed assertion bytes survive verbatim.
        assert!(
            t.xml.contains(signed),
            "template {} lost the signed assertion",
            t.name
        );
        // The result still parses.
        assert!(
            roxmltree::Document::parse(&t.xml).is_ok(),
            "template {} is not well-formed",
            t.name
        );
        // It carries the forged id.
        assert!(
            t.xml.contains("_a1b2c3d4e5f6_evil"),
            "template {} has no forged id",
            t.name
        );
    }
    // The sibling templates present two assertions; the signed one still
    // verifies on its own, but a correct SP binds to the consumed assertion.
    let sibling = templates
        .iter()
        .find(|t| t.name == "xsw-preceding-sibling")
        .unwrap();
    let report = verify(&sibling.xml, &VerifyKey::Embedded).unwrap();
    assert!(
        report.verified,
        "the original signature should still verify by ID"
    );
}
