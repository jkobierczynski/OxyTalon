//! OxyTalon auth workbench: the pure logic behind the SAML / OAuth2 / OIDC
//! module.
//!
//! No I/O and no daemon state, like `oxytalon-fuzz` and `oxytalon-miner`.
//! Everything here parses, analyses, signs or builds bytes; the engine
//! ([`oxytalon_core`]) is what puts a request on the wire, always through
//! the scope-checked connector. The CLI, the desktop app and the MCP
//! server all reach this logic through that one API.
//!
//! What is here so far:
//!
//! * [`tokens`] — JWT (JWS) parsing, claim review, signature verification
//!   and signing (HS256/384/512, RS256/384/512, PS256/384/512), the token
//!   attacks (`alg:none`, algorithm confusion, signature stripping, claim
//!   tampering) and PKCE maths.
//!
//! * [`oauth`] — OAuth 2.0 / OpenID Connect flow parsing (authorization
//!   request and response, token endpoint request and response), flow
//!   classification and static checks (missing/weak `state`, PKCE, implicit
//!   flow, tokens in the URL, `id_token` review).
//!
//! * [`saml`] — SAML 2.0 binding decode/encode, message inspection, real
//!   XML-DSig verification (exclusive c14n, reference digests, RSA signature)
//!   and XML Signature Wrapping (XSW) replay templates.
//!
//! * [`redirect`] — OAuth `redirect_uri` validation testing: a mutation
//!   generator for the loose-matching bypass classes and a scan stepper that
//!   judges whether the authorization server honoured each candidate.

pub mod oauth;
pub mod redirect;
pub mod saml;
pub mod tokens;

use std::fmt;

/// Everything this crate can go wrong with. The engine maps it onto
/// `oxytalon_model::Error`; here it stays a plain, dependency-free enum so
/// the logic crate needs nothing from the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// The input is not a three-part JWS (e.g. a five-part JWE, or junk).
    NotAToken(String),
    /// A base64/base64url segment would not decode.
    Base64(String),
    /// A JSON header or payload would not parse.
    Json(String),
    /// A key could not be read (bad PEM, wrong type, size).
    Key(String),
    /// A cryptographic operation failed (sign, verify).
    Crypto(String),
    /// The algorithm or operation is not supported here.
    Unsupported(String),
    /// The caller passed something invalid (empty secret, bad PKCE method).
    Input(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::NotAToken(m) => write!(f, "not a JWT: {m}"),
            AuthError::Base64(m) => write!(f, "base64: {m}"),
            AuthError::Json(m) => write!(f, "json: {m}"),
            AuthError::Key(m) => write!(f, "key: {m}"),
            AuthError::Crypto(m) => write!(f, "crypto: {m}"),
            AuthError::Unsupported(m) => write!(f, "unsupported: {m}"),
            AuthError::Input(m) => write!(f, "invalid input: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<base64::DecodeError> for AuthError {
    fn from(e: base64::DecodeError) -> Self {
        AuthError::Base64(e.to_string())
    }
}

impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        AuthError::Json(e.to_string())
    }
}
