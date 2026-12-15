use super::*;

const AKID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
/// 2015-08-30T12:36:00Z, the AWS test suite's time.
const NOW: i64 = 1_440_938_160_000;
const STS_TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";

fn aws(sha_header: bool) -> SigV4 {
    SigV4 {
        access_key_id: AKID.into(),
        region: "us-east-1".into(),
        service: "service".into(),
        unsigned_payload: false,
        content_sha256_header: sha_header,
        signed_headers: Vec::new(),
    }
}

fn keys<'a>(token: Option<&'a str>) -> SignKeys<'a> {
    SignKeys {
        secret: Some(SECRET),
        session_token: token,
        now_ms: NOW,
        nonce: "n0nce",
    }
}

/// One test-suite case: name, request, payload hash header, session token,
/// expected signature.
type Case<'a> = (&'a str, &'a [u8], bool, Option<&'a str>, &'a str);

/// The AWS SigV4 test suite (aws-c-auth `tests/aws-signing-test-suite/v4`):
/// request, whether the payload hash header is added, the session token,
/// and the expected signature.
#[test]
fn sigv4_matches_the_aws_test_suite() {
    let cases: &[Case<'_>] = &[
        (
            "get-vanilla",
            b"GET / HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        ),
        (
            "get-vanilla-query-order-key-case",
            b"GET /?Param2=value2&Param1=value1 HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
        ),
        (
            "get-vanilla-empty-query-key",
            b"GET /?Param1=value1 HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
        ),
        (
            "get-vanilla-query-unreserved",
            b"GET /?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
        ),
        (
            "get-vanilla-utf8-query",
            "GET /?\u{1234}=bar HTTP/1.1\nHost:example.amazonaws.com\n\n".as_bytes(),
            false,
            None,
            "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
        ),
        (
            "get-unreserved",
            b"GET /-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
        ),
        (
            "get-utf8",
            "GET /\u{1234} HTTP/1.1\nHost:example.amazonaws.com\n\n".as_bytes(),
            false,
            None,
            "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
        ),
        (
            "get-header-value-trim",
            b"GET / HTTP/1.1\nHost:example.amazonaws.com\nMy-Header1: value1\nMy-Header2: \"a   b   c\"\n\n",
            false,
            None,
            "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
        ),
        (
            "get-header-key-duplicate",
            b"GET / HTTP/1.1\nHost:example.amazonaws.com\nMy-Header1:value2\nMy-Header1:value2\nMy-Header1:value1\n\n",
            false,
            None,
            "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea",
        ),
        (
            "post-vanilla-query",
            b"POST /?Param1=value1 HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            None,
            "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11",
        ),
        (
            "post-x-www-form-urlencoded",
            b"POST / HTTP/1.1\nContent-Type:application/x-www-form-urlencoded\nHost:example.amazonaws.com\nContent-Length:13\n\nParam1=value1",
            true,
            None,
            "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
        ),
        (
            "post-sts-header-before",
            b"POST / HTTP/1.1\nHost:example.amazonaws.com\n\n",
            false,
            Some(STS_TOKEN),
            "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead",
        ),
    ];
    for (name, raw, sha, token, want) in cases {
        let (_, parts) = sigv4(
            &aws(*sha),
            raw,
            "example.amazonaws.com",
            SECRET,
            &keys(*token),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            parts.signature, *want,
            "{name}\ncanonical request:\n{}",
            parts.canonical_request
        );
    }
}

#[test]
fn sigv4_writes_its_headers_into_the_request() {
    let s = Signer::AwsSigv4(aws(false));
    let raw = b"GET / HTTP/1.1\r\nHost: example.amazonaws.com\r\nAuthorization: old\r\nX-Amz-Date: old\r\n\r\n";
    let e = s.sign(raw, "example.amazonaws.com", &keys(Some(STS_TOKEN)));
    assert_eq!(e.count, 1, "{:?}", e.note);
    let text = String::from_utf8(e.bytes).unwrap();
    assert!(text.contains("X-Amz-Date: 20150830T123600Z\r\n"), "{text}");
    assert!(text.contains(&format!("X-Amz-Security-Token: {STS_TOKEN}\r\n")));
    assert!(text.contains(
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date;x-amz-security-token, Signature="
    ));
    assert_eq!(text.matches("Authorization:").count(), 1);
    assert!(text.ends_with("\r\n\r\n"));
    // Signing the signed request again gives the same bytes (idempotent).
    let again = s.sign(
        text.as_bytes(),
        "example.amazonaws.com",
        &keys(Some(STS_TOKEN)),
    );
    assert_eq!(String::from_utf8(again.bytes).unwrap(), text);
}

#[test]
fn sigv4_unsigned_payload_and_http2_heads() {
    let mut a = aws(true);
    a.unsigned_payload = true;
    let raw = b":method: PUT\r\n:scheme: https\r\n:authority: bucket.s3.amazonaws.com\r\n:path: /k%20ey\r\n\r\nbody";
    let (bytes, parts) = sigv4(&a, raw, "x", SECRET, &keys(None)).unwrap();
    assert!(parts.canonical_request.ends_with("UNSIGNED-PAYLOAD"));
    assert!(
        parts
            .canonical_request
            .contains("host:bucket.s3.amazonaws.com\n")
    );
    // A non-S3 service encodes the path as sent once more.
    assert!(
        parts.canonical_request.contains("\n/k%2520ey\n"),
        "{}",
        parts.canonical_request
    );
    let text = String::from_utf8(bytes).unwrap();
    // HTTP/2 heads get lower-case header names and no Host header.
    assert!(text.contains("x-amz-date: 20150830T123600Z\r\n"), "{text}");
    assert!(text.contains("x-amz-content-sha256: UNSIGNED-PAYLOAD\r\n"));
    assert!(!text.to_ascii_lowercase().contains("\r\nhost:"));
    // S3 encodes the decoded path once and keeps empty segments.
    a.service = "s3".into();
    let (_, parts) = sigv4(&a, raw, "x", SECRET, &keys(None)).unwrap();
    assert!(
        parts.canonical_request.contains("\n/k%20ey\n"),
        "{}",
        parts.canonical_request
    );
}

#[test]
fn sigv4_signs_only_the_named_headers_when_given() {
    let mut a = aws(false);
    a.signed_headers = vec!["content-type".into()];
    let raw = b"POST /a/./b/../c HTTP/1.1\r\nHost: h.example\r\nContent-Type: text/plain\r\nUser-Agent: x\r\nX-Other: y\r\n\r\nhi";
    let (_, parts) = sigv4(&a, raw, "h.example", SECRET, &keys(None)).unwrap();
    assert!(
        parts
            .authorization
            .contains("SignedHeaders=content-type;host;x-amz-date,")
    );
    // Dot segments are removed for services other than S3.
    assert!(
        parts.canonical_request.starts_with("POST\n/a/c\n"),
        "{}",
        parts.canonical_request
    );
}

#[test]
fn hmac_matches_rfc_4231() {
    // Test case 2.
    assert_eq!(
        hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex::encode(hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
    );
}

#[test]
fn hmac_signer_signs_the_canonical_string() {
    let h = HmacSigner {
        key_id: Some("k1".into()),
        value: "HMAC {key_id}:{signature}".into(),
        timestamp_header: Some("X-Timestamp".into()),
        ..Default::default()
    };
    let s = Signer::Hmac(h);
    s.validate().unwrap();
    let raw = b"GET /api/items?b=2&a=1 HTTP/1.1\r\nHost: api.example\r\n\r\n";
    let k = SignKeys {
        secret: Some("secret"),
        session_token: None,
        now_ms: 1_700_000_000_123,
        nonce: "n",
    };
    let e = s.sign(raw, "api.example", &k);
    let text = String::from_utf8(e.bytes).unwrap();
    // method, path, sorted query, timestamp, body SHA-256 (python's hmac).
    assert!(
        text.contains(
            "Authorization: HMAC k1:a1c0d256b2e81d0cabe153803ba44209dac73416526359cbb0ca1b5249047161\r\n"
        ),
        "{text}"
    );
    assert!(text.contains("X-Timestamp: 1700000000\r\n"));
}

#[test]
fn hmac_signer_options() {
    let h = HmacSigner {
        algorithm: HmacAlg::Sha512,
        key_encoding: KeyEncoding::Base64,
        parts: vec!["method".into(), "path".into(), "body_sha256".into()],
        encoding: SigEncoding::Base64,
        header: "X-Signature".into(),
        nonce_header: Some("X-Nonce".into()),
        ..Default::default()
    };
    let s = Signer::Hmac(h);
    s.validate().unwrap();
    assert!(s.needs_body());
    let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    let k = SignKeys {
        secret: Some("c2VjcmV0"), // "secret"
        session_token: None,
        now_ms: 0,
        nonce: "abc",
    };
    let text = String::from_utf8(s.sign(raw, "a", &k).bytes).unwrap();
    assert!(text.contains("X-Signature: Mxvo/JnQGf+DIkeBmPhzirtTYv0qpXOOF+tybaiRqU9THfmVnWlXpV8KmWJcgpKMewl78mDuj1dIaFvMCK+T0Q==\r\n"), "{text}");
    assert!(text.contains("X-Nonce: abc\r\n"));
    assert!(text.ends_with("\r\n\r\n{\"a\":1}"));
}

#[test]
fn no_key_leaves_the_request_alone() {
    let s = Signer::Hmac(HmacSigner::default());
    let raw = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let e = s.sign(raw, "a", &SignKeys::default());
    assert_eq!(e.bytes, raw);
    assert_eq!(e.count, 0);
    assert!(e.note.unwrap().contains("signing_key"));
    let bad = SignKeys {
        secret: Some("zz"),
        ..Default::default()
    };
    let s = Signer::Hmac(HmacSigner {
        key_encoding: KeyEncoding::Hex,
        ..Default::default()
    });
    assert!(s.sign(raw, "a", &bad).note.unwrap().contains("not hex"));
}

#[test]
fn signers_are_checked() {
    let bad = [
        Signer::Hmac(HmacSigner {
            parts: vec!["nope".into()],
            ..Default::default()
        }),
        Signer::Hmac(HmacSigner {
            value: "no sig".into(),
            ..Default::default()
        }),
        Signer::Hmac(HmacSigner {
            value: "{key_id}:{signature}".into(),
            ..Default::default()
        }),
        Signer::Hmac(HmacSigner {
            header: "Bad Header".into(),
            ..Default::default()
        }),
        Signer::AwsSigv4(SigV4 {
            region: "us east".into(),
            ..aws(false)
        }),
        Signer::AwsSigv4(SigV4 {
            access_key_id: String::new(),
            ..aws(false)
        }),
    ];
    for s in bad {
        assert!(s.validate().is_err(), "{s:?}");
    }
    let json = serde_json::to_value(Signer::AwsSigv4(aws(false))).unwrap();
    assert_eq!(json["type"], "aws_sigv4");
    let back: Signer = serde_json::from_value(serde_json::json!({"type": "hmac"})).unwrap();
    assert_eq!(back, Signer::Hmac(HmacSigner::default()));
    assert!(Part::parse("literal:v1").is_ok());
}

#[test]
fn dates_are_civil() {
    assert_eq!(TimeFormat::Iso8601.format(NOW), "2015-08-30T12:36:00Z");
    assert_eq!(
        TimeFormat::Iso8601.format(951_782_400_000),
        "2000-02-29T00:00:00Z"
    );
    assert_eq!(TimeFormat::Iso8601.format(0), "1970-01-01T00:00:00Z");
}
