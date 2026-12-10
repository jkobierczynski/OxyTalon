use serde_json::json;

use super::*;
use crate::tokens::{Alg, SignKey, sign};

fn has(checks: &[Check], id: &str) -> bool {
    checks.iter().any(|c| c.id == id)
}

#[test]
fn form_and_pct_decoding() {
    let p = parse_form("a=1&b=hello+world&c=%2Fpath&flag");
    assert_eq!(get(&p, "a"), Some("1"));
    assert_eq!(get(&p, "b"), Some("hello world"));
    assert_eq!(get(&p, "c"), Some("/path"));
    assert_eq!(get(&p, "flag"), Some(""));
    assert_eq!(pct_decode("a%20b", false), "a b");
}

#[test]
fn split_url_query_and_fragment() {
    assert_eq!(
        split_url("https://a/cb?code=x&state=y#frag=z"),
        ("code=x&state=y", "frag=z")
    );
    assert_eq!(split_url("https://a/cb"), ("", ""));
}

#[test]
fn auth_request_from_url_and_classify() {
    let req = AuthRequest::from_url(
        "https://idp/authorize?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb\
         &scope=openid+profile&state=abcdefgh&code_challenge=xyz&code_challenge_method=S256",
    );
    assert_eq!(req.client_id.as_deref(), Some("app"));
    assert_eq!(req.redirect_uri.as_deref(), Some("https://app/cb"));
    assert_eq!(req.scope, vec!["openid", "profile"]);
    assert!(req.is_oidc());
    assert_eq!(classify_request(&req), FlowKind::AuthorizationCodePkce);

    let implicit = AuthRequest::from_url("https://idp/authorize?response_type=token&client_id=a");
    assert_eq!(classify_request(&implicit), FlowKind::Implicit);

    let hybrid =
        AuthRequest::from_url("https://idp/authorize?response_type=code%20id_token&client_id=a");
    assert_eq!(classify_request(&hybrid), FlowKind::Hybrid);

    let plain_code = AuthRequest::from_url("https://idp/authorize?response_type=code&client_id=a");
    assert_eq!(classify_request(&plain_code), FlowKind::AuthorizationCode);
}

#[test]
fn classify_grants() {
    assert_eq!(
        classify_grant("authorization_code"),
        FlowKind::AuthorizationCode
    );
    assert_eq!(classify_grant("password"), FlowKind::Password);
    assert_eq!(classify_grant("refresh_token"), FlowKind::Refresh);
    assert_eq!(
        classify_grant("urn:ietf:params:oauth:grant-type:device_code"),
        FlowKind::DeviceCode
    );
    assert_eq!(classify_grant("mystery"), FlowKind::Unknown);
}

#[test]
fn auth_response_query_vs_fragment() {
    let code = AuthResponse::from_redirect("https://app/cb?code=AUTHCODE&state=xyz");
    assert_eq!(code.mode, Some(ResponseMode::Query));
    assert_eq!(code.code.as_deref(), Some("AUTHCODE"));
    assert_eq!(code.state.as_deref(), Some("xyz"));

    let implicit =
        AuthResponse::from_redirect("https://app/cb#access_token=AT&token_type=bearer&state=xyz");
    assert_eq!(implicit.mode, Some(ResponseMode::Fragment));
    assert_eq!(implicit.access_token.as_deref(), Some("AT"));
}

#[test]
fn token_request_and_response() {
    let treq = TokenRequest::from_body(
        "grant_type=authorization_code&code=C&redirect_uri=https%3A%2F%2Fapp%2Fcb&client_id=app",
    );
    assert_eq!(treq.grant_type.as_deref(), Some("authorization_code"));
    assert_eq!(treq.code.as_deref(), Some("C"));
    assert!(!treq.client_secret_present);
    assert!(treq.code_verifier.is_none());

    let tresp = TokenResponse::from_json(
        br#"{"access_token":"AT","token_type":"Bearer","expires_in":3600,"refresh_token":"RT","scope":"openid profile"}"#,
    )
    .unwrap();
    assert_eq!(tresp.access_token.as_deref(), Some("AT"));
    assert_eq!(tresp.expires_in, Some(3600));
    assert!(tresp.refresh_token_present);
    assert_eq!(tresp.scope, vec!["openid", "profile"]);
}

#[test]
fn request_checks_flag_the_usual_weaknesses() {
    // Public client, code flow, no state, no PKCE, http redirect.
    let req = AuthRequest::from_url(
        "https://idp/authorize?response_type=code&client_id=a&redirect_uri=http%3A%2F%2Fapp%2Fcb",
    );
    let checks = check_auth_request(&req);
    assert!(has(&checks, "oauth/missing-state"));
    assert!(has(&checks, "oauth/no-pkce"));
    assert!(has(&checks, "oauth/insecure-redirect-uri"));

    // plain PKCE method.
    let plain = AuthRequest::from_url(
        "https://idp/authorize?response_type=code&client_id=a&state=abcdefgh&code_challenge=x&code_challenge_method=plain&redirect_uri=https%3A%2F%2Fapp%2Fcb",
    );
    assert!(has(&check_auth_request(&plain), "oauth/pkce-plain"));

    // OIDC implicit without nonce.
    let oidc = AuthRequest::from_url(
        "https://idp/authorize?response_type=id_token%20token&client_id=a&scope=openid&state=abcdefgh&redirect_uri=https%3A%2F%2Fapp%2Fcb",
    );
    let oc = check_auth_request(&oidc);
    assert!(has(&oc, "oauth/implicit-flow"));
    assert!(has(&oc, "oauth/missing-nonce"));

    // A clean S256 code flow raises nothing.
    let clean = AuthRequest::from_url(
        "https://idp/authorize?response_type=code&client_id=a&state=abcdefgh&code_challenge=x&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp%2Fcb",
    );
    assert!(check_auth_request(&clean).is_empty());
}

#[test]
fn response_checks_state_and_token_in_url() {
    let req =
        AuthRequest::from_url("https://idp/authorize?response_type=code&client_id=a&state=good");
    let mismatched = AuthResponse::from_redirect("https://app/cb?code=C&state=evil");
    assert!(has(
        &check_auth_response(Some(&req), &mismatched),
        "oauth/state-mismatch"
    ));

    let implicit = AuthResponse::from_redirect("https://app/cb#access_token=AT&state=good");
    assert!(has(
        &check_auth_response(Some(&req), &implicit),
        "oauth/token-in-url"
    ));

    let err = AuthResponse::from_redirect("https://app/cb?error=access_denied&state=good");
    assert!(has(
        &check_auth_response(Some(&req), &err),
        "oauth/error-response"
    ));

    let ok = AuthResponse::from_redirect("https://app/cb?code=C&state=good");
    assert!(check_auth_response(Some(&req), &ok).is_empty());
}

#[test]
fn token_request_checks() {
    let ropc = TokenRequest::from_body("grant_type=password&username=u&password=p");
    assert!(has(&check_token_request(&ropc), "oauth/ropc"));

    let no_verifier = TokenRequest::from_body("grant_type=authorization_code&code=C");
    assert!(has(
        &check_token_request(&no_verifier),
        "oauth/token-no-verifier"
    ));
}

fn id_token(claims: serde_json::Value, alg: Alg) -> String {
    sign(&json!({}), &claims, alg, &SignKey::Hmac(b"s".to_vec())).unwrap()
}

#[test]
fn id_token_checks() {
    // alg:none id_token.
    let none = id_token(
        json!({"iss": "idp", "aud": "app", "exp": 9_999_999_999i64}),
        Alg::None,
    );
    assert!(has(
        &check_id_token(&none, None, 1000),
        "oauth/id-token-alg-none"
    ));

    // HMAC-signed id_token from an IdP is unusual.
    let hmac = id_token(
        json!({"iss": "idp", "aud": "app", "exp": 9_999_999_999i64}),
        Alg::Hs256,
    );
    assert!(has(
        &check_id_token(&hmac, None, 1000),
        "oauth/id-token-hmac"
    ));

    // Missing claims.
    let bare = id_token(json!({}), Alg::Hs256);
    let c = check_id_token(&bare, None, 1000);
    assert!(has(&c, "oauth/id-token-no-iss"));
    assert!(has(&c, "oauth/id-token-no-aud"));
    assert!(has(&c, "oauth/id-token-no-exp"));

    // Nonce mismatch.
    let with_nonce = id_token(
        json!({"iss": "idp", "aud": "app", "exp": 9_999_999_999i64, "nonce": "aaa"}),
        Alg::Hs256,
    );
    assert!(has(
        &check_id_token(&with_nonce, Some("bbb"), 1000),
        "oauth/id-token-nonce-mismatch"
    ));
    // Matching nonce, full claims: only the HMAC note remains.
    let good = check_id_token(&with_nonce, Some("aaa"), 1000);
    assert!(!has(&good, "oauth/id-token-nonce-mismatch"));
    assert!(!has(&good, "oauth/id-token-no-iss"));
}
