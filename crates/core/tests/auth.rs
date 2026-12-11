//! The Auth workbench compute surface (P5): JWT inspection and minting,
//! OAuth/OIDC flow and PKCE analysis, SAML inspection, verification and
//! replay-template building, and redirect-URI mutation generation. All of it
//! is read-only compute — nothing is sent, stored or audited — and all of it
//! is gated on the `auth` module.

use oxytalon_core::auth::{
    AnalyzeOAuthReq, CheckPkceReq, InspectTokenReq, MintTokenReq, RedirectMutationsReq,
    SamlMessageReq,
};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::Store;

fn engine(dir: &std::path::Path) -> std::sync::Arc<Engine> {
    drop(Store::create(dir).unwrap());
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

fn me() -> Origin {
    Origin::User("t".into())
}

// The canonical jwt.io HS256 example (secret "your-256-bit-secret").
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
     eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
     SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

#[test]
fn inspect_token_reviews_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());

    let v = e
        .auth_inspect_token(InspectTokenReq {
            token: JWT.replace([' ', '\n'], ""),
            verify_key: Some("your-256-bit-secret".into()),
            now: Some(1_516_239_022),
        })
        .unwrap();
    assert_eq!(v["alg"], "HS256");
    assert_eq!(v["claims"]["sub"], "1234567890");
    assert_eq!(v["verified"], true);
    // The attack catalogue is always offered.
    assert!(
        v["attacks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == "alg-none")
    );

    // A wrong secret does not verify.
    let bad = e
        .auth_inspect_token(InspectTokenReq {
            token: JWT.replace([' ', '\n'], ""),
            verify_key: Some("nope".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(bad["verified"], false);
}

#[test]
fn mint_alg_none_and_strip() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let token = JWT.replace([' ', '\n'], "");

    let v = e
        .auth_mint_token(MintTokenReq {
            attack: "alg-none".into(),
            token: Some(token.clone()),
            claims_override: Some(serde_json::json!({ "sub": "admin" })),
            ..Default::default()
        })
        .unwrap();
    let minted = v["token"].as_str().unwrap();
    // alg:none tokens end with an empty signature segment.
    assert!(minted.ends_with('.'));
    let jwt = oxytalon_auth::tokens::Jwt::parse(minted).unwrap();
    assert_eq!(jwt.header["alg"], "none");
    assert_eq!(jwt.claims["sub"], "admin");

    let s = e
        .auth_mint_token(MintTokenReq {
            attack: "strip".into(),
            token: Some(token),
            ..Default::default()
        })
        .unwrap();
    assert!(s["token"].as_str().unwrap().ends_with('.'));

    // alg-none without a base token is refused.
    assert_eq!(
        e.auth_mint_token(MintTokenReq {
            attack: "alg-none".into(),
            ..Default::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn check_pkce_matches_the_rfc_vector() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    // RFC 7636 appendix B.
    let v = e
        .auth_check_pkce(CheckPkceReq {
            verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
            challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            method: Some("S256".into()),
        })
        .unwrap();
    assert_eq!(v["check"]["matches"], true);
    assert_eq!(
        v["computed_challenge"],
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn analyze_oauth_flags_implicit_and_missing_state() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let v = e
        .auth_analyze_oauth(AnalyzeOAuthReq {
            authorize_url: Some(
                "https://as.example/authorize?response_type=token&client_id=abc\
                 &redirect_uri=https://app.example/cb"
                    .into(),
            ),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(v["flow_kind"], "implicit");
    let checks = v["checks"].as_array().unwrap();
    assert!(!checks.is_empty(), "implicit flow should raise issues");
}

#[test]
fn saml_inspect_and_verify_an_unsigned_message() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r1" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="a1"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
    let message = oxytalon_auth::saml::encode_post(xml.as_bytes());

    let v = e
        .auth_inspect_saml(SamlMessageReq {
            message: message.clone(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(v["binding"], "post");
    assert_eq!(v["doc"]["kind"], "response");
    assert_eq!(v["doc"]["issuer"], "https://idp.example");
    let issues = v["doc"]["issues"].as_array().unwrap();
    assert!(issues.iter().any(|i| i["id"] == "saml/unsigned"));

    // An unsigned message has no verified signature.
    let report = e
        .auth_verify_saml(SamlMessageReq {
            message,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(report["report"]["verified"], false);
}

#[test]
fn redirect_mutations_use_the_attacker_host() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let v = e
        .auth_redirect_mutations(RedirectMutationsReq {
            registered: "https://app.example/callback".into(),
            attacker_host: "evil.test".into(),
        })
        .unwrap();
    let muts = v["mutations"].as_array().unwrap();
    assert!(!muts.is_empty());
    assert!(muts.iter().any(|m| {
        m["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .contains("evil.test")
    }));
}

#[test]
fn the_module_switch_stops_the_workbench() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_module_enabled(&me(), "auth", false).unwrap();
    let err = e
        .auth_redirect_mutations(RedirectMutationsReq {
            registered: "https://app.example/cb".into(),
            attacker_host: "evil.test".into(),
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("auth"));
}
