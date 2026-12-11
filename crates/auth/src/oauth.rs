//! OAuth 2.0 / OpenID Connect flow analysis.
//!
//! Pure parsing and static checks over the messages of an OAuth/OIDC
//! exchange: the authorization request, the authorization response
//! (redirect query or fragment), and the token endpoint request and
//! response. Nothing here sends; the engine feeds it the parts of
//! captured flows and turns the [`Check`]s into findings.
//!
//! The checks are advisory and conservative: they flag what is visibly
//! risky in a single message (missing `state`, a `plain` PKCE method, an
//! implicit-flow token in a URL, …). Judging a whole flow (did the client
//! validate `state`? did it bind the `nonce`?) needs both legs, so those
//! checks take the request and the response together.

use serde_json::Value;

use crate::AuthError;
use crate::tokens::{self, Jwt};

// ---------------------------------------------------------------------------
// Severity and checks
// ---------------------------------------------------------------------------

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn name(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// One advisory finding about an OAuth/OIDC message.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Check {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

fn check(id: &str, severity: Severity, title: &str, detail: impl Into<String>) -> Check {
    Check {
        id: id.to_string(),
        severity,
        title: title.to_string(),
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------
// URL / form parsing
// ---------------------------------------------------------------------------

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Percent-decode. With `plus_as_space`, `+` becomes a space (form and
/// query convention).
pub fn pct_decode(s: &str, plus_as_space: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() && is_hex(b[i + 1]) && is_hex(b[i + 2]) => {
                out.push((hex_val(b[i + 1]) << 4) | hex_val(b[i + 2]));
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an `application/x-www-form-urlencoded` string (a query string or a
/// form body) into ordered key/value pairs, percent-decoded.
pub fn parse_form(s: &str) -> Vec<(String, String)> {
    let s = s.trim_start_matches('?');
    let mut out = Vec::new();
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((pct_decode(k, true), pct_decode(v, true)));
    }
    out
}

fn get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn opt(params: &[(String, String)], key: &str) -> Option<String> {
    get(params, key)
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
}

/// Split a URL into its query and fragment strings (each without its
/// leading `?`/`#`). Either may be empty.
pub fn split_url(url: &str) -> (&str, &str) {
    let (before_frag, frag) = match url.split_once('#') {
        Some((a, b)) => (a, b),
        None => (url, ""),
    };
    let query = before_frag.split_once('?').map(|(_, q)| q).unwrap_or("");
    (query, frag)
}

fn scope_list(s: Option<&str>) -> Vec<String> {
    s.map(|s| s.split_whitespace().map(|w| w.to_string()).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Authorization request
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct AuthRequest {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub response_mode: Option<String>,
    pub prompt: Option<String>,
    pub params: Vec<(String, String)>,
}

impl AuthRequest {
    pub fn from_params(params: Vec<(String, String)>) -> AuthRequest {
        AuthRequest {
            response_type: opt(&params, "response_type"),
            client_id: opt(&params, "client_id"),
            redirect_uri: opt(&params, "redirect_uri"),
            scope: scope_list(get(&params, "scope")),
            state: opt(&params, "state"),
            nonce: opt(&params, "nonce"),
            code_challenge: opt(&params, "code_challenge"),
            code_challenge_method: opt(&params, "code_challenge_method"),
            response_mode: opt(&params, "response_mode"),
            prompt: opt(&params, "prompt"),
            params,
        }
    }

    /// Parse an authorization request from a full URL (its query string) or
    /// from a bare query/form string.
    pub fn from_url(url: &str) -> AuthRequest {
        let (query, _) = split_url(url);
        let src = if query.is_empty() && !url.contains('?') {
            url
        } else {
            query
        };
        AuthRequest::from_params(parse_form(src))
    }

    pub fn is_oidc(&self) -> bool {
        self.scope.iter().any(|s| s == "openid")
    }
}

// ---------------------------------------------------------------------------
// Authorization response
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    Query,
    Fragment,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct AuthResponse {
    pub mode: Option<ResponseMode>,
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub access_token: Option<String>,
    pub id_token: Option<String>,
    pub token_type: Option<String>,
    pub params: Vec<(String, String)>,
}

impl AuthResponse {
    /// Parse a redirect target (a `Location` header value). OAuth puts the
    /// parameters in the query for code/`form_post` and in the fragment for
    /// implicit/hybrid; this reads whichever carries them.
    pub fn from_redirect(location: &str) -> AuthResponse {
        let (query, frag) = split_url(location);
        let q = parse_form(query);
        let f = parse_form(frag);
        let (mode, params) = if f.iter().any(|(k, _)| {
            matches!(
                k.as_str(),
                "code" | "access_token" | "id_token" | "state" | "error"
            )
        }) {
            (Some(ResponseMode::Fragment), f)
        } else if !q.is_empty() {
            (Some(ResponseMode::Query), q)
        } else {
            (Some(ResponseMode::Unknown), q)
        };
        AuthResponse {
            mode,
            code: opt(&params, "code"),
            state: opt(&params, "state"),
            error: opt(&params, "error"),
            error_description: opt(&params, "error_description"),
            access_token: opt(&params, "access_token"),
            id_token: opt(&params, "id_token"),
            token_type: opt(&params, "token_type"),
            params,
        }
    }
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_present: bool,
    pub refresh_token_present: bool,
    pub redirect_uri: Option<String>,
    pub scope: Vec<String>,
}

impl TokenRequest {
    pub fn from_body(body: &str) -> TokenRequest {
        let params = parse_form(body);
        TokenRequest {
            grant_type: opt(&params, "grant_type"),
            code: opt(&params, "code"),
            code_verifier: opt(&params, "code_verifier"),
            client_id: opt(&params, "client_id"),
            client_secret_present: opt(&params, "client_secret").is_some(),
            refresh_token_present: opt(&params, "refresh_token").is_some(),
            redirect_uri: opt(&params, "redirect_uri"),
            scope: scope_list(get(&params, "scope")),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct TokenResponse {
    pub access_token: Option<String>,
    pub token_type: Option<String>,
    pub expires_in: Option<i64>,
    pub refresh_token_present: bool,
    pub id_token: Option<String>,
    pub scope: Vec<String>,
}

impl TokenResponse {
    pub fn from_json(body: &[u8]) -> Result<TokenResponse, AuthError> {
        let v: Value = serde_json::from_slice(body)?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
        Ok(TokenResponse {
            access_token: s("access_token"),
            token_type: s("token_type"),
            expires_in: v.get("expires_in").and_then(|x| x.as_i64()),
            refresh_token_present: v.get("refresh_token").is_some(),
            id_token: s("id_token"),
            scope: scope_list(v.get("scope").and_then(|x| x.as_str())),
        })
    }
}

// ---------------------------------------------------------------------------
// Flow classification
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowKind {
    AuthorizationCode,
    AuthorizationCodePkce,
    Implicit,
    Hybrid,
    ClientCredentials,
    Password,
    DeviceCode,
    Refresh,
    Unknown,
}

impl FlowKind {
    pub fn name(&self) -> &'static str {
        match self {
            FlowKind::AuthorizationCode => "authorization code",
            FlowKind::AuthorizationCodePkce => "authorization code + PKCE",
            FlowKind::Implicit => "implicit",
            FlowKind::Hybrid => "hybrid",
            FlowKind::ClientCredentials => "client credentials",
            FlowKind::Password => "resource owner password (ROPC)",
            FlowKind::DeviceCode => "device code",
            FlowKind::Refresh => "refresh token",
            FlowKind::Unknown => "unknown",
        }
    }
}

/// Classify an authorization request from its `response_type`.
pub fn classify_request(req: &AuthRequest) -> FlowKind {
    let rt = req.response_type.as_deref().unwrap_or("").trim();
    let has = |x: &str| rt.split_whitespace().any(|t| t == x);
    let code = has("code");
    let token = has("token");
    let id_token = has("id_token");
    match (code, token || id_token) {
        (true, true) => FlowKind::Hybrid,
        (true, false) if req.code_challenge.is_some() => FlowKind::AuthorizationCodePkce,
        (true, false) => FlowKind::AuthorizationCode,
        (false, true) => FlowKind::Implicit,
        (false, false) => FlowKind::Unknown,
    }
}

/// Classify a token request from its `grant_type`.
pub fn classify_grant(grant_type: &str) -> FlowKind {
    match grant_type {
        "authorization_code" => FlowKind::AuthorizationCode,
        "client_credentials" => FlowKind::ClientCredentials,
        "password" => FlowKind::Password,
        "refresh_token" => FlowKind::Refresh,
        "urn:ietf:params:oauth:grant-type:device_code" => FlowKind::DeviceCode,
        _ => FlowKind::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

fn is_https(url: &str) -> bool {
    url.trim_start()
        .to_ascii_lowercase()
        .starts_with("https://")
}

fn is_local(url: &str) -> bool {
    let u = url.trim_start().to_ascii_lowercase();
    u.contains("localhost") || u.contains("127.0.0.1") || u.contains("[::1]")
}

/// Static checks on an authorization request.
pub fn check_auth_request(req: &AuthRequest) -> Vec<Check> {
    let mut out = Vec::new();
    let kind = classify_request(req);

    match &req.state {
        None => out.push(check(
            "oauth/missing-state",
            Severity::Medium,
            "No state parameter",
            "The authorization request carries no state, so the client cannot bind the \
             callback to this session — a CSRF (login-CSRF / code-injection) risk.",
        )),
        Some(s) if s.len() < 8 => out.push(check(
            "oauth/weak-state",
            Severity::Low,
            "Short state parameter",
            format!(
                "state is {} characters; a guessable or fixed state does not stop CSRF.",
                s.len()
            ),
        )),
        _ => {}
    }

    if matches!(kind, FlowKind::Implicit | FlowKind::Hybrid) {
        out.push(check(
            "oauth/implicit-flow",
            Severity::Low,
            "Implicit or hybrid flow",
            format!(
                "response_type={} returns tokens through the front channel (URL/fragment). \
                 OAuth 2.1 drops the implicit flow; prefer authorization code with PKCE.",
                req.response_type.as_deref().unwrap_or("")
            ),
        ));
    }

    if matches!(
        kind,
        FlowKind::AuthorizationCode | FlowKind::AuthorizationCodePkce
    ) {
        match req.code_challenge_method.as_deref() {
            None if req.code_challenge.is_none() => out.push(check(
                "oauth/no-pkce",
                Severity::Medium,
                "Authorization code without PKCE",
                "No code_challenge. A public client (SPA, mobile, native) must use PKCE to stop \
                 authorization-code interception.",
            )),
            Some("plain") => out.push(check(
                "oauth/pkce-plain",
                Severity::Low,
                "PKCE method is plain",
                "code_challenge_method=plain sends the verifier in the clear; use S256.",
            )),
            _ => {}
        }
    }

    if req.is_oidc() && req.nonce.is_none() && matches!(kind, FlowKind::Implicit | FlowKind::Hybrid)
    {
        out.push(check(
            "oauth/missing-nonce",
            Severity::Medium,
            "OIDC front-channel flow without nonce",
            "An OpenID Connect implicit/hybrid request has no nonce, so the id_token cannot be \
             bound to this request — an ID-token replay risk.",
        ));
    }

    if let Some(uri) = &req.redirect_uri
        && !is_https(uri)
        && !is_local(uri)
    {
        out.push(check(
            "oauth/insecure-redirect-uri",
            Severity::Medium,
            "redirect_uri is not HTTPS",
            format!("redirect_uri {uri} is not https; the code or token can be intercepted."),
        ));
    }

    out
}

/// Checks that need the request and the response together (CSRF `state`
/// validation, tokens in the URL).
pub fn check_auth_response(req: Option<&AuthRequest>, resp: &AuthResponse) -> Vec<Check> {
    let mut out = Vec::new();

    if let Some(err) = &resp.error {
        out.push(check(
            "oauth/error-response",
            Severity::Info,
            "Authorization error response",
            format!(
                "error={err}{}",
                resp.error_description
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            ),
        ));
    }

    if let Some(req) = req {
        match (&req.state, &resp.state) {
            (Some(a), Some(b)) if a != b => out.push(check(
                "oauth/state-mismatch",
                Severity::High,
                "state does not round-trip",
                "The state in the callback does not match the authorization request — the client \
                 is not binding the response to its request.",
            )),
            (Some(_), None) => out.push(check(
                "oauth/state-not-returned",
                Severity::Medium,
                "state not returned",
                "The request sent a state but the callback returned none.",
            )),
            _ => {}
        }
    }

    if resp.mode == Some(ResponseMode::Fragment)
        && (resp.access_token.is_some() || resp.id_token.is_some())
    {
        out.push(check(
            "oauth/token-in-url",
            Severity::Low,
            "Token returned in the URL fragment",
            "An access_token or id_token in the URL fragment leaks through browser history, the \
             Referer header and logs.",
        ));
    }

    out
}

/// Checks on a token endpoint request.
pub fn check_token_request(req: &TokenRequest) -> Vec<Check> {
    let mut out = Vec::new();
    if req.grant_type.as_deref() == Some("password") {
        out.push(check(
            "oauth/ropc",
            Severity::Medium,
            "Resource owner password grant",
            "grant_type=password sends the user's credentials straight to the client. It is \
             removed in OAuth 2.1; use the authorization code flow.",
        ));
    }
    if req.grant_type.as_deref() == Some("authorization_code") && req.code_verifier.is_none() {
        out.push(check(
            "oauth/token-no-verifier",
            Severity::Info,
            "Code exchange without PKCE verifier",
            "The authorization_code exchange carries no code_verifier; if the authorization \
             request used PKCE, this exchange would fail — confirm PKCE is enforced.",
        ));
    }
    out
}

/// Review an `id_token` (an OIDC JWT). Flags unsigned/weak signing, missing
/// required claims, and a nonce mismatch when the expected nonce is known.
pub fn check_id_token(id_token: &str, expected_nonce: Option<&str>, now: i64) -> Vec<Check> {
    let mut out = Vec::new();
    let jwt = match Jwt::parse(id_token) {
        Ok(j) => j,
        Err(e) => {
            out.push(check(
                "oauth/id-token-unparsable",
                Severity::Info,
                "id_token could not be parsed",
                e.to_string(),
            ));
            return out;
        }
    };

    match jwt.alg() {
        Some(tokens::Alg::None) => out.push(check(
            "oauth/id-token-alg-none",
            Severity::High,
            "id_token is unsigned (alg:none)",
            "The id_token uses alg:none. A verifier that accepts it trusts an unsigned token.",
        )),
        Some(tokens::Alg::Hs256 | tokens::Alg::Hs384 | tokens::Alg::Hs512) => {
            out.push(check(
                "oauth/id-token-hmac",
                Severity::Low,
                "id_token is HMAC-signed",
                "The id_token uses a symmetric (HS*) signature, so every party with the client \
                 secret can mint tokens; public IdPs normally sign with RS*/ES*.",
            ));
        }
        _ => {}
    }

    let review = tokens::review_claims(&jwt.claims, now);
    if review.iss.is_none() {
        out.push(check(
            "oauth/id-token-no-iss",
            Severity::Medium,
            "id_token has no iss",
            "An id_token without iss cannot be checked against the expected issuer.",
        ));
    }
    if review.aud.is_empty() {
        out.push(check(
            "oauth/id-token-no-aud",
            Severity::Medium,
            "id_token has no aud",
            "An id_token without aud cannot be checked against the client_id.",
        ));
    }
    if review.exp.is_none() {
        out.push(check(
            "oauth/id-token-no-exp",
            Severity::Medium,
            "id_token does not expire",
            "An id_token without exp is valid forever if leaked.",
        ));
    } else if review.expired == Some(true) {
        out.push(check(
            "oauth/id-token-expired",
            Severity::Info,
            "id_token is expired",
            "The id_token's exp is in the past (at the time checked).",
        ));
    }

    if let Some(expected) = expected_nonce {
        let got = jwt.claims.get("nonce").and_then(|v| v.as_str());
        match got {
            None => out.push(check(
                "oauth/id-token-no-nonce",
                Severity::Medium,
                "id_token has no nonce",
                "The request sent a nonce but the id_token carries none — it cannot be bound to \
                 the request.",
            )),
            Some(n) if n != expected => out.push(check(
                "oauth/id-token-nonce-mismatch",
                Severity::High,
                "id_token nonce does not match",
                "The id_token's nonce does not match the one sent in the authorization request.",
            )),
            _ => {}
        }
    }

    out
}

#[cfg(test)]
mod tests;
