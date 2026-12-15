use super::*;

fn oauth(grant: Grant) -> OAuth2 {
    OAuth2 {
        grant,
        token_url: "https://Auth.Lab.test:8443/oauth/token?x=1".into(),
        client_id: "app one".into(),
        client_auth: ClientAuth::ClientSecretBasic,
        scope: Some("read write".into()),
        audience: None,
        username: None,
        extra: vec![Param {
            name: "resource".into(),
            value: "api".into(),
        }],
        header: None,
        prefix: None,
        refresh_on: vec![401],
        record: TokenRecording::Masked,
    }
}

fn secrets(name: &str) -> Option<String> {
    match name {
        SECRET_CLIENT_SECRET => Some("s3cr:et".into()),
        SECRET_PASSWORD => Some("pw&1".into()),
        _ => None,
    }
}

#[test]
fn urls_are_taken_apart() {
    let u = HttpUrl::parse("https://Auth.Lab.test:8443/oauth/token?x=1#f").unwrap();
    assert_eq!(
        (u.scheme, u.host.as_str(), u.port, u.path.as_str()),
        (Scheme::Https, "auth.lab.test", 8443, "/oauth/token?x=1")
    );
    assert_eq!(u.authority(), "auth.lab.test:8443");
    let u = HttpUrl::parse("http://[::1]/t").unwrap();
    assert_eq!((u.host.as_str(), u.port), ("::1", 80));
    assert_eq!(u.authority(), "[::1]");
    assert_eq!(HttpUrl::parse("http://h").unwrap().path, "/");
    for bad in [
        "ftp://h/",
        "h/x",
        "http:///x",
        "http://u:p@h/",
        "http://h:0/",
        "http://h:x/",
    ] {
        assert!(HttpUrl::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn client_credentials_request_and_its_masked_copy() {
    let r = token_request(&oauth(Grant::ClientCredentials), &secrets, None).unwrap();
    let text = String::from_utf8(r.bytes.clone()).unwrap();
    let basic = STANDARD.encode("app%20one:s3cr%3Aet");
    assert_eq!(
        text,
        format!(
            "POST /oauth/token?x=1 HTTP/1.1\r\nHost: auth.lab.test:8443\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nAuthorization: Basic {basic}\r\nContent-Length: 61\r\n\r\ngrant_type=client_credentials&scope=read%20write&resource=api"
        )
    );
    let masked = String::from_utf8(r.masked).unwrap();
    assert!(masked.contains("Authorization: Basic «secret:client_secret»"));
    assert!(!masked.contains(&basic));
    assert_eq!(r.secrets, [SECRET_CLIENT_SECRET]);
    assert_eq!(r.grant, Grant::ClientCredentials);

    // Post: the secret goes in the body, masked in the copy.
    let mut o = oauth(Grant::ClientCredentials);
    o.client_auth = ClientAuth::ClientSecretPost;
    let r = token_request(&o, &secrets, None).unwrap();
    let text = String::from_utf8(r.bytes).unwrap();
    assert!(
        text.ends_with("&client_id=app%20one&client_secret=s3cr%3Aet"),
        "{text}"
    );
    assert!(!text.contains("Authorization"));
    let masked = String::from_utf8(r.masked).unwrap();
    assert!(
        masked.ends_with("&client_secret=«secret:client_secret»"),
        "{masked}"
    );
    // Without the secret the grant cannot work.
    assert!(token_request(&oauth(Grant::ClientCredentials), &|_| None, None).is_err());
}

#[test]
fn password_and_refresh_grants() {
    let mut o = oauth(Grant::Password);
    o.username = Some("alice".into());
    let r = token_request(&o, &secrets, None).unwrap();
    let text = String::from_utf8(r.bytes).unwrap();
    assert!(
        text.contains("grant_type=password&username=alice&password=pw%261&"),
        "{text}"
    );
    let masked = String::from_utf8(r.masked).unwrap();
    assert!(masked.contains("password=«secret:password»"));
    assert!(!masked.contains("pw%261"));
    // A refresh token (rotated or configured) wins over the grant.
    let r = token_request(&o, &secrets, Some("RT-1")).unwrap();
    assert_eq!(r.grant, Grant::RefreshToken);
    let text = String::from_utf8(r.bytes).unwrap();
    assert!(
        text.contains("grant_type=refresh_token&refresh_token=RT-1"),
        "{text}"
    );
    assert!(!String::from_utf8(r.masked).unwrap().contains("RT-1"));
    // A public client names itself.
    let r = token_request(&o, &|n| (n == SECRET_PASSWORD).then(|| "p".into()), None).unwrap();
    assert!(
        String::from_utf8(r.bytes)
            .unwrap()
            .ends_with("&client_id=app%20one")
    );
    // The refresh grant needs a token.
    assert!(token_request(&oauth(Grant::RefreshToken), &secrets, None).is_err());
}

#[test]
fn token_responses_are_read() {
    let g = parse_token_response(
        Some(200),
        br#"{"access_token":"AT","token_type":"Bearer","expires_in":"3600","refresh_token":"RT2","scope":"read"}"#,
        1_000,
    )
    .unwrap();
    assert_eq!(g.access_token, "AT");
    assert_eq!(g.expires_ms, Some(1_000 + 3_600_000));
    assert_eq!(g.refresh_token.as_deref(), Some("RT2"));
    assert_eq!(g.scope.as_deref(), Some("read"));
    // The JWT's exp when expires_in is missing.
    let payload = URL_SAFE_NO_PAD.encode(br#"{"exp":2000000000}"#);
    let jwt = format!("eyJhbGciOiJub25lIn0.{payload}.");
    let g = parse_token_response(
        Some(200),
        format!(r#"{{"access_token":"{jwt}"}}"#).as_bytes(),
        0,
    )
    .unwrap();
    assert_eq!(g.expires_ms, Some(2_000_000_000_000));
    let e = parse_token_response(
        Some(400),
        br#"{"error":"invalid_client","error_description":"bad secret"}"#,
        0,
    )
    .unwrap_err();
    assert_eq!(
        e,
        "the token endpoint answered 400: invalid_client (bad secret)"
    );
    assert!(parse_token_response(Some(200), b"<html>", 0).is_err());
    assert!(parse_token_response(Some(200), b"{}", 0).is_err());
    assert!(parse_token_response(None, b"", 0).is_err());
    assert!(parse_token_response(Some(200), br#"{"access_token":"a\r\nX: y"}"#, 0).is_err());
}

#[test]
fn freshness_and_masking() {
    assert!(is_fresh(None, 0));
    assert!(is_fresh(Some(100_000), 0));
    assert!(!is_fresh(Some(100_000), 75_000));
    assert_eq!(
        mask_values(
            b"a=TOKEN&b=TOK",
            &[("TOK", "<s>".into()), ("TOKEN", "<l>".into())]
        ),
        b"a=<l>&b=<s>"
    );
}

#[test]
fn credentials_are_applied() {
    let req = b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nAuthorization: old\r\n\r\n";
    let c = Credential::Bearer {
        header: None,
        prefix: None,
    };
    assert_eq!(
        c.apply(req, "T").bytes,
        b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer T\r\n\r\n"
    );
    let c = Credential::Basic {
        username: "u".into(),
    };
    let out = String::from_utf8(c.apply(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "p").bytes).unwrap();
    assert!(
        out.contains(&format!("Authorization: Basic {}", STANDARD.encode("u:p"))),
        "{out}"
    );
    let c = Credential::ApiKey {
        location: KeyLocation::Query,
        name: "api_key".into(),
    };
    assert_eq!(
        c.apply(req, "k 1").bytes[..28],
        b"GET /a?x=1&api_key=k%201 HTT"[..]
    );
    assert_eq!(
        &c.apply(b"GET /a HTTP/1.1\r\n\r\n", "k").bytes,
        b"GET /a?api_key=k HTTP/1.1\r\n\r\n"
    );
    assert_eq!(
        &c.apply(b"GET /a?api_key=old HTTP/1.1\r\n\r\n", "k").bytes,
        b"GET /a?api_key=k HTTP/1.1\r\n\r\n"
    );
    let c = Credential::ApiKey {
        location: KeyLocation::Cookie,
        name: "key".into(),
    };
    let out =
        String::from_utf8(c.apply(b"GET / HTTP/1.1\r\nCookie: a=1\r\n\r\n", "K").bytes).unwrap();
    assert!(out.contains("Cookie: a=1; key=K"), "{out}");
    let c = Credential::ApiKey {
        location: KeyLocation::Header,
        name: "X-Api-Key".into(),
    };
    let out = String::from_utf8(c.apply(b":method: GET\r\n:path: /\r\n\r\n", "K").bytes).unwrap();
    assert!(out.to_ascii_lowercase().contains("x-api-key: k"), "{out}");
}

#[test]
fn credentials_are_checked_and_round_trip() {
    let mut o = oauth(Grant::Password);
    assert!(
        Credential::Oauth2(o.clone()).validate().is_err(),
        "password needs a user"
    );
    o.username = Some("alice".into());
    let c = Credential::Oauth2(o.clone());
    c.validate().unwrap();
    assert_eq!(
        c.secrets(),
        [(SECRET_CLIENT_SECRET, false), (SECRET_PASSWORD, true)]
    );
    let json = serde_json::to_string(&c).unwrap();
    assert!(json.contains(r#""type":"oauth2""#), "{json}");
    assert_eq!(serde_json::from_str::<Credential>(&json).unwrap(), c);
    // Defaults from a minimal definition.
    let c: Credential = serde_json::from_str(
        r#"{"type":"oauth2","grant":"client_credentials","token_url":"https://a/t","client_id":"c"}"#,
    )
    .unwrap();
    let Credential::Oauth2(m) = &c else { panic!() };
    assert_eq!(
        (m.refresh_on.as_slice(), m.record),
        (&[401][..], TokenRecording::Masked)
    );
    for bad in [
        Credential::Basic {
            username: "a:b".into(),
        },
        Credential::ApiKey {
            location: KeyLocation::Header,
            name: "bad name".into(),
        },
        Credential::ApiKey {
            location: KeyLocation::Query,
            name: "a&b".into(),
        },
        Credential::Bearer {
            header: Some("X\r\n".into()),
            prefix: None,
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    o.token_url = "ftp://x".into();
    assert!(o.validate().is_err());
    assert!(validate_secret_name("token").is_ok());
    assert!(validate_secret_name("@access_token").is_err());
    assert!(validate_secret_value("a\nb").is_err());
    assert!(validate_secret_value("").is_err());
}
