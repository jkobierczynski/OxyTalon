use super::*;

fn dec(c: Codec, s: &[u8]) -> Result<Vec<u8>, CodecError> {
    run(Op::decode(c), s).map(|o| o.bytes)
}

fn enc(c: Codec, s: &[u8]) -> Vec<u8> {
    run(Op::encode(c), s).unwrap().bytes
}

/// Every byte value, then text with non-ASCII and an astral character.
fn samples() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        (0u8..=255).collect(),
        "héllo wörld € 😀 <a href=\"x\">'&'</a> \\ %41 +"
            .as_bytes()
            .to_vec(),
        b"\xff\xfe\x00\r\n\t\x7f".to_vec(),
    ]
}

#[test]
fn every_encoding_round_trips_exactly() {
    for c in Codec::for_dir(Dir::Encode) {
        if matches!(
            c,
            Codec::Sha224 | Codec::Sha256 | Codec::Sha384 | Codec::Sha512
        ) {
            continue;
        }
        let back = match c {
            Codec::UrlFull => Codec::Url,
            Codec::Unicode | Codec::JsHex => Codec::Js,
            c => c,
        };
        for s in samples() {
            let e = enc(c, &s);
            assert_eq!(
                dec(back, &e).unwrap(),
                s,
                "{} round trip of {s:?}",
                c.name()
            );
        }
    }
}

#[test]
fn base64_rfc4648_vectors() {
    for (plain, b64) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(enc(Codec::Base64, plain.as_bytes()), b64.as_bytes());
        assert_eq!(
            dec(Codec::Base64, b64.as_bytes()).unwrap(),
            plain.as_bytes()
        );
        // Padding is optional and whitespace is skipped.
        let loose = format!(" {} \n", b64.trim_end_matches('='));
        assert_eq!(
            dec(Codec::Base64, loose.as_bytes()).unwrap(),
            plain.as_bytes()
        );
    }
    assert_eq!(enc(Codec::Base64Url, &[0xfb, 0xff]), b"-_8");
    assert_eq!(dec(Codec::Base64Url, b"-_8").unwrap(), [0xfb, 0xff]);
    // Binary output stays binary.
    assert_eq!(dec(Codec::Base64, b"AAEC/w==").unwrap(), [0, 1, 2, 255]);
}

#[test]
fn invalid_input_is_an_error_with_a_position() {
    let e = dec(Codec::Base64, b"Zm9v!").unwrap_err();
    assert_eq!(e.position, Some(4));
    let e = dec(Codec::Base64, b"Zm-_").unwrap_err();
    assert!(e.message.contains("base64url"), "{e}");
    let e = dec(Codec::Base64, b"Zg==Zg==").unwrap_err();
    assert!(e.message.contains("padding"), "{e}");
    assert!(dec(Codec::Base64, b"Zm9vY").is_err());
    let e = dec(Codec::Hex, b"abc").unwrap_err();
    assert_eq!(e.position, Some(2));
    let e = dec(Codec::Hex, b"zz").unwrap_err();
    assert_eq!(e.position, Some(0));
    assert_eq!(dec(Codec::Hex, b"0x41 42\n43").unwrap(), b"ABC");
    assert_eq!(dec(Codec::Js, b"\\u12").unwrap_err().position, Some(0));
    assert!(dec(Codec::Js, b"a\\").is_err());
    assert!(
        dec(Codec::Js, b"\\ud83d")
            .unwrap_err()
            .message
            .contains("surrogate")
    );
    assert!(
        dec(Codec::Js, b"\\ude00")
            .unwrap_err()
            .message
            .contains("surrogate")
    );
    for c in [Codec::Gzip, Codec::Deflate, Codec::Brotli, Codec::Zstd] {
        assert!(dec(c, b"hello, not compressed").is_err(), "{}", c.name());
    }
    assert!(dec(Codec::Jwt, b"a.b").is_err());
    assert!(
        dec(Codec::Jwt, b"a.b.c.d.e")
            .unwrap_err()
            .message
            .contains("JWE")
    );
    // Hashes and decompressors only go one way.
    assert!(Codec::parse("sha256", Dir::Decode).is_err());
    assert!(Codec::parse("gzip", Dir::Encode).is_err());
    assert!(Codec::parse("rot13", Dir::Decode).is_err());
    assert!(
        Codec::parse("md5", Dir::Encode)
            .unwrap_err()
            .message
            .contains("not available")
    );
}

#[test]
fn lenient_decoders_say_what_they_kept() {
    let o = run(Op::decode(Codec::Url), b"a%20b%zz%4").unwrap();
    assert_eq!(o.bytes, b"a b%zz%4");
    assert_eq!(o.notes.len(), 1, "{:?}", o.notes);
    assert_eq!(dec(Codec::Url, b"a+b%2Bc").unwrap(), b"a+b+c");
    let o = run(
        Op::decode(Codec::Html),
        b"&lt;b&gt; &#65;&#x42; &AMP; &bogus; & x",
    )
    .unwrap();
    assert_eq!(o.bytes, "<b> AB & &bogus; & x".as_bytes());
    assert_eq!(o.notes.len(), 1);
}

#[test]
fn url_encodings() {
    assert_eq!(enc(Codec::Url, b"a b/c?d=e&f"), b"a%20b%2Fc%3Fd%3De%26f");
    assert_eq!(
        enc(Codec::UrlFull, "https://x.test/a b?q=ü#f".as_bytes()),
        b"https://x.test/a%20b?q=%C3%BC#f"
    );
}

#[test]
fn js_escapes() {
    assert_eq!(
        dec(Codec::Js, br"\u0041\x42\u{1F600}\ud83d\ude00\n\'\q").unwrap(),
        "AB😀😀\n'q".as_bytes()
    );
    // \xNN is the byte, so binary survives.
    assert_eq!(dec(Codec::Js, br"\xff\x00").unwrap(), [0xff, 0]);
    assert_eq!(
        enc(Codec::Js, "a\"\u{e9}\u{1F600}\x01".as_bytes()),
        br#"a\"\u00e9\ud83d\ude00\x01"#
    );
    assert_eq!(enc(Codec::Unicode, b"Az"), br"\u0041\u007a");
    assert_eq!(enc(Codec::JsHex, b"A\xff"), br"\x41\xff");
}

#[test]
fn hashes() {
    assert_eq!(
        enc(Codec::Sha256, b"abc"),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        enc(Codec::Sha224, b"abc"),
        b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
    );
    assert_eq!(enc(Codec::Sha512, b"").len(), 128);
    assert_eq!(enc(Codec::Sha384, b"").len(), 96);
}

#[test]
fn decompression_uses_the_approved_decoders() {
    let text = b"hello decoder ".repeat(20);
    for (c, data) in [
        (Codec::Gzip, oxytalon_http::stored::gzip(&text)),
        (Codec::Deflate, oxytalon_http::stored::zlib(&text)),
        (Codec::Deflate, oxytalon_http::stored::deflate_raw(&text)),
        (Codec::Brotli, oxytalon_http::stored::brotli(&text)),
        (Codec::Zstd, oxytalon_http::stored::zstd(&text)),
    ] {
        assert_eq!(dec(c, &data).unwrap(), text, "{}", c.name());
    }
    // A cut stream decodes as far as it goes and says so.
    let gz = oxytalon_http::stored::gzip(&text);
    let o = run(Op::decode(Codec::Gzip), &gz[..gz.len() - 12]).unwrap();
    assert!(!o.notes.is_empty());
    assert!(text.starts_with(&o.bytes));
    // A bomb stops at the cap.
    let bomb = oxytalon_http::stored::zstd_rle(b'A', MAX_DECOMPRESSED + 1000);
    let o = run(Op::decode(Codec::Zstd), &bomb).unwrap();
    assert_eq!(o.bytes.len(), MAX_DECOMPRESSED);
    assert!(o.notes.iter().any(|n| n.contains("cut")), "{:?}", o.notes);
}

fn jwt(header: &str, payload: &str) -> String {
    let b = |s: &str| String::from_utf8(enc(Codec::Base64Url, s.as_bytes())).unwrap();
    format!("{}.{}.{}", b(header), b(payload), b("signature-bytes"))
}

#[test]
fn jwt_is_decoded_never_verified() {
    let t = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"carlos","iat":1700000000,"exp":1700003600}"#,
    );
    let o = run_at(Op::decode(Codec::Jwt), t.as_bytes(), 1_800_000_000).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.bytes).unwrap();
    assert_eq!(v["header"]["alg"], "HS256");
    assert_eq!(v["payload"]["sub"], "carlos");
    assert_eq!(v["summary"]["exp"], "2023-11-14 23:13:20 UTC");
    assert_eq!(v["summary"]["expired"], true);
    assert!(
        v["summary"]["signature"]
            .as_str()
            .unwrap()
            .contains("not verified")
    );
    assert!(o.notes.iter().any(|n| n.starts_with("expired")));
    assert!(o.notes.iter().any(|n| n == "signature not verified"));
    let o = run_at(Op::decode(Codec::Jwt), t.as_bytes(), 1_700_000_100).unwrap();
    assert!(o.notes.iter().any(|n| n.starts_with("expires in")));
    // `Bearer` is accepted; alg none is pointed out.
    let none = format!("Bearer {}", jwt(r#"{"alg":"none"}"#, r#"{"a":1}"#));
    let o = run_at(Op::decode(Codec::Jwt), none.as_bytes(), 0).unwrap();
    assert!(o.notes.iter().any(|n| n.contains("unsigned")));
    assert!(o.notes.iter().any(|n| n.contains("does not expire")));
    // A signature that is not base64url (cut short, tampered): decoded
    // anyway, with a note.
    let cut = format!("{}.x", t.rsplit_once('.').unwrap().0);
    let o = run_at(Op::decode(Codec::Jwt), cut.as_bytes(), 0).unwrap();
    assert!(o.notes.iter().any(|n| n.contains("not base64url")));
    // A part that is not JSON.
    let bad = format!(
        "{}.e30.",
        String::from_utf8(enc(Codec::Base64Url, b"nope")).unwrap()
    );
    assert!(
        dec(Codec::Jwt, bad.as_bytes())
            .unwrap_err()
            .message
            .contains("header")
    );
}

#[test]
fn short_padded_base64_and_a_binary_finish() {
    // Four binary bytes: too short for the length rule, padded though.
    let g = guess(b"3q2+7w==").unwrap();
    assert_eq!(g.op, Op::decode(Codec::Base64));
    assert_eq!(
        run(g.op, b"3q2+7w==").unwrap().bytes,
        [0xde, 0xad, 0xbe, 0xef]
    );
    // Ordinary short words are still left alone.
    assert!(guess(b"test").is_none());
    assert!(guess(b"/api/v1/").is_none());
    // Binary ends with hex; text and compressed formats do not.
    assert_eq!(
        finish(&[0xde, 0xad, 0xbe, 0xef]).unwrap().op,
        Op::encode(Codec::Hex)
    );
    assert!(finish(b"hello").is_none());
    assert!(finish(b"").is_none());
    assert!(finish(&[0x1f, 0x8b, 8, 0]).is_none());
}

#[test]
fn smart_decode_peels_layers() {
    // base64(gzip("q=%3Cscript%3E"))
    let inner = b"q=%3Cscript%3E";
    let gz = oxytalon_http::stored::gzip(inner);
    let b64 = enc(Codec::Base64, &gz);
    let steps = smart_chain(&b64, 10);
    let ops: Vec<Op> = steps.iter().map(|(g, _)| g.op).collect();
    assert_eq!(
        ops,
        [
            Op::decode(Codec::Base64),
            Op::decode(Codec::Gzip),
            Op::decode(Codec::Url)
        ]
    );
    assert_eq!(steps.last().unwrap().1.bytes, b"q=<script>");
    // The same steps as an explicit chain give the same bytes.
    let outs = chain(&ops, &b64).unwrap();
    assert_eq!(outs.last().unwrap().bytes, b"q=<script>");
    let t = jwt(r#"{"alg":"RS256"}"#, r#"{"x":1}"#);
    assert_eq!(guess(t.as_bytes()).unwrap().op, Op::decode(Codec::Jwt));
    assert_eq!(
        guess(b"48656c6c6f2c20776f726c64").unwrap().op,
        Op::decode(Codec::Hex)
    );
    assert_eq!(
        guess(br"\u003cscript\u003e").unwrap().op,
        Op::decode(Codec::Js)
    );
    assert_eq!(guess(b"&lt;b&gt;").unwrap().op, Op::decode(Codec::Html));
    assert_eq!(
        guess(b"PGI-aGk8L2I-").unwrap().op,
        Op::decode(Codec::Base64Url)
    );
    // Plain words and text are left alone.
    for s in [
        &b"test"[..],
        b"hello world",
        b"<b>hi</b>",
        b"",
        b"\x00\x01binary",
    ] {
        assert_eq!(guess(s), None, "{s:?}");
    }
    // A chain error names its step.
    let (i, _) = chain(
        &[Op::decode(Codec::Base64), Op::decode(Codec::Gzip)],
        b"aGVsbG8=",
    )
    .unwrap_err();
    assert_eq!(i, 1);
}

#[test]
fn names_parse_back() {
    for dir in [Dir::Decode, Dir::Encode] {
        for c in Codec::for_dir(dir) {
            assert_eq!(Codec::parse(c.name(), dir).unwrap(), c);
        }
    }
    assert_eq!(Codec::parse("unicode", Dir::Decode).unwrap(), Codec::Js);
    assert_eq!(Codec::parse("Brotli", Dir::Decode).unwrap(), Codec::Brotli);
    assert_eq!(Op::decode(Codec::Base64).label(), "base64 decode");
    assert_eq!(Op::encode(Codec::Sha256).label(), "sha256");
}
