//! A session profile's credential: what authenticates its requests.
//!
//! A credential is applied after the profile's injection rules (see
//! [`crate::Compiled::prepare_auth`]). Its secret values are never part of
//! the profile's definition: the engine keeps them in a table of their own
//! (`profile_secrets`), set by people only, and passes the value to apply.
//!
//! - `bearer`: a static token (secret `token`) in `Authorization: Bearer …`
//!   (header and prefix can be changed).
//! - `api_key`: a key (secret `api_key`) in a header, query parameter or
//!   cookie.
//! - `basic`: a user name and a password (secret `password`).
//! - `oauth2`: an access token from a token endpoint, with the
//!   `client_credentials`, `refresh_token` or `password` grant (secrets
//!   `client_secret`, `refresh_token`, `password`). [`token_request`] builds
//!   the request (and a copy with the secrets masked as `«secret:name»`,
//!   for the flow history), [`parse_token_response`] reads the answer.
//!
//! Nothing here does I/O.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oxytalon_model::{Error, Scheme};
use serde::{Deserialize, Serialize};

use crate::inject::{self, Edited, url_encode};
use crate::message::{Message, splice};

/// Secret names a credential reads.
pub const SECRET_TOKEN: &str = "token";
pub const SECRET_API_KEY: &str = "api_key";
pub const SECRET_PASSWORD: &str = "password";
pub const SECRET_CLIENT_SECRET: &str = "client_secret";
pub const SECRET_REFRESH_TOKEN: &str = "refresh_token";
/// Every secret name a person can set (the credential's and the
/// signer's, see [`crate::signer`]).
pub const SECRET_NAMES: [&str; 8] = [
    SECRET_TOKEN,
    SECRET_API_KEY,
    SECRET_PASSWORD,
    SECRET_CLIENT_SECRET,
    SECRET_REFRESH_TOKEN,
    crate::signer::SECRET_SIGNING_KEY,
    crate::signer::SECRET_AWS_SECRET_KEY,
    crate::signer::SECRET_AWS_SESSION_TOKEN,
];
/// Where the engine keeps the tokens a token endpoint issued (names a
/// person cannot use: `@` is not a name character).
pub const ACCESS_TOKEN_KEY: &str = "@access_token";
pub const ROTATED_REFRESH_KEY: &str = "@refresh_token";
/// A token is refreshed this long before it expires.
pub const REFRESH_EARLY_MS: i64 = 30_000;
/// Longest secret value.
pub const SECRET_MAX: usize = 16 * 1024;
/// At most this many extra token-request parameters.
pub const MAX_EXTRA: usize = 20;

/// Check a secret name: one of [`SECRET_NAMES`].
pub fn validate_secret_name(name: &str) -> Result<(), Error> {
    if SECRET_NAMES.contains(&name) {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "unknown secret {name:?}; use {}",
            SECRET_NAMES.join(", ")
        )))
    }
}

/// Check a secret value: 1 to 16 KiB, no CR, LF or NUL (it goes into
/// headers and form bodies).
pub fn validate_secret_value(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > SECRET_MAX {
        return Err(Error::invalid(format!(
            "a secret is 1 to {SECRET_MAX} bytes"
        )));
    }
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(Error::invalid(
            "a secret cannot hold CR, LF or NUL characters",
        ));
    }
    Ok(())
}

/// Where an API key goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyLocation {
    Header,
    Query,
    Cookie,
}

impl KeyLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyLocation::Header => "header",
            KeyLocation::Query => "query",
            KeyLocation::Cookie => "cookie",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "header" => Ok(KeyLocation::Header),
            "query" => Ok(KeyLocation::Query),
            "cookie" => Ok(KeyLocation::Cookie),
            o => Err(Error::invalid(format!(
                "unknown API key location {o:?}; use header, query or cookie"
            ))),
        }
    }
}

/// An OAuth 2 grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    ClientCredentials,
    RefreshToken,
    Password,
}

impl Grant {
    pub fn as_str(self) -> &'static str {
        match self {
            Grant::ClientCredentials => "client_credentials",
            Grant::RefreshToken => "refresh_token",
            Grant::Password => "password",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.replace('-', "_").as_str() {
            "client_credentials" => Ok(Grant::ClientCredentials),
            "refresh_token" => Ok(Grant::RefreshToken),
            "password" => Ok(Grant::Password),
            o => Err(Error::invalid(format!(
                "unknown grant {o:?}; use client_credentials, refresh_token or password (authorization code is not supported yet)"
            ))),
        }
    }
}

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// `Authorization: Basic` with the id and secret (RFC 6749 2.3.1).
    #[default]
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form body.
    ClientSecretPost,
}

impl ClientAuth {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientAuth::ClientSecretBasic => "client_secret_basic",
            ClientAuth::ClientSecretPost => "client_secret_post",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.replace('-', "_").as_str() {
            "client_secret_basic" | "basic" => Ok(ClientAuth::ClientSecretBasic),
            "client_secret_post" | "post" => Ok(ClientAuth::ClientSecretPost),
            o => Err(Error::invalid(format!(
                "unknown client authentication {o:?}; use client_secret_basic or client_secret_post"
            ))),
        }
    }
}

/// How token requests are kept in the flow history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRecording {
    /// Secrets and issued tokens replaced by `«secret:name»` and
    /// `«token:access»` (the flow is then not byte-exact).
    #[default]
    Masked,
    /// As sent and received.
    AsSent,
    /// Not recorded at all.
    None,
}

impl TokenRecording {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenRecording::Masked => "masked",
            TokenRecording::AsSent => "as_sent",
            TokenRecording::None => "none",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.replace('-', "_").as_str() {
            "masked" => Ok(TokenRecording::Masked),
            "as_sent" => Ok(TokenRecording::AsSent),
            "none" => Ok(TokenRecording::None),
            o => Err(Error::invalid(format!(
                "unknown token recording {o:?}; use masked, as_sent or none"
            ))),
        }
    }
}

/// An extra token-request parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub value: String,
}

fn default_statuses() -> Vec<u16> {
    vec![401]
}

/// An OAuth 2 client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2 {
    pub grant: Grant,
    pub token_url: String,
    pub client_id: String,
    #[serde(default)]
    pub client_auth: ClientAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// For the password grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<Param>,
    /// Header the access token goes in (`Authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Text before the token (`Bearer `).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Responses with these statuses get a new token and the request is
    /// sent once more (default 401; empty: never).
    #[serde(default = "default_statuses")]
    pub refresh_on: Vec<u16>,
    #[serde(default)]
    pub record: TokenRecording,
}

/// A profile's credential (secrets live apart; see the module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Credential {
    Bearer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    ApiKey {
        location: KeyLocation,
        name: String,
    },
    Basic {
        username: String,
    },
    Oauth2(OAuth2),
}

fn valid_header_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn plain(what: &str, v: &str, max: usize) -> Result<(), Error> {
    if v.len() > max || v.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::invalid(format!(
            "{what} is at most {max} bytes, without control characters"
        )));
    }
    Ok(())
}

impl Credential {
    pub fn kind(&self) -> &'static str {
        match self {
            Credential::Bearer { .. } => "bearer",
            Credential::ApiKey { .. } => "api_key",
            Credential::Basic { .. } => "basic",
            Credential::Oauth2(_) => "oauth2",
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Credential::Bearer { header, prefix } => {
                if let Some(h) = header
                    && !valid_header_name(h)
                {
                    return Err(Error::invalid(format!("invalid header name {h:?}")));
                }
                if let Some(p) = prefix {
                    plain("the prefix", p, 64)?;
                }
            }
            Credential::ApiKey { location, name } => {
                let ok = match location {
                    KeyLocation::Header => valid_header_name(name),
                    _ => {
                        !name.is_empty()
                            && name.len() <= 128
                            && !name
                                .bytes()
                                .any(|b| b.is_ascii_control() || b" ;=&?#".contains(&b))
                    }
                };
                if !ok {
                    return Err(Error::invalid(format!(
                        "invalid API key {} name {name:?}",
                        location.as_str()
                    )));
                }
            }
            Credential::Basic { username } => {
                if username.is_empty() || username.contains(':') {
                    return Err(Error::invalid(
                        "basic authentication needs a user name without ':'",
                    ));
                }
                plain("the user name", username, 256)?;
            }
            Credential::Oauth2(o) => o.validate()?,
        }
        Ok(())
    }

    /// The secrets this credential reads, with whether each is required.
    pub fn secrets(&self) -> Vec<(&'static str, bool)> {
        match self {
            Credential::Bearer { .. } => vec![(SECRET_TOKEN, true)],
            Credential::ApiKey { .. } => vec![(SECRET_API_KEY, true)],
            Credential::Basic { .. } => vec![(SECRET_PASSWORD, true)],
            Credential::Oauth2(o) => {
                let mut v = vec![(SECRET_CLIENT_SECRET, o.grant == Grant::ClientCredentials)];
                match o.grant {
                    Grant::Password => v.push((SECRET_PASSWORD, true)),
                    Grant::RefreshToken => v.push((SECRET_REFRESH_TOKEN, true)),
                    Grant::ClientCredentials => {}
                }
                v
            }
        }
    }

    /// One line, for listings and approvals.
    pub fn describe(&self) -> String {
        match self {
            Credential::Bearer { header, .. } => format!(
                "bearer token in {}",
                header.as_deref().unwrap_or("Authorization")
            ),
            Credential::ApiKey { location, name } => {
                format!("API key in {} {name}", location.as_str())
            }
            Credential::Basic { username } => format!("basic authentication as {username}"),
            Credential::Oauth2(o) => format!(
                "OAuth 2 {} grant from {} (client {}{})",
                o.grant.as_str(),
                o.token_url,
                o.client_id,
                o.scope
                    .as_deref()
                    .map(|s| format!(", scope {s}"))
                    .unwrap_or_default()
            ),
        }
    }

    /// The text to apply, from the secret or token `value`.
    fn rendered(&self, value: &str) -> String {
        match self {
            Credential::Bearer { prefix, .. } => {
                format!("{}{value}", prefix.as_deref().unwrap_or("Bearer "))
            }
            Credential::Oauth2(o) => {
                format!("{}{value}", o.prefix.as_deref().unwrap_or("Bearer "))
            }
            Credential::Basic { username } => {
                format!("Basic {}", STANDARD.encode(format!("{username}:{value}")))
            }
            Credential::ApiKey { .. } => value.to_string(),
        }
    }

    /// Write the credential into `raw`, given its secret (bearer, API key,
    /// basic) or access token (OAuth 2).
    pub fn apply(&self, raw: &[u8], value: &str) -> Edited {
        let text = self.rendered(value);
        let header = |name: &str| inject::inject(raw, inject::Into::Header, name, &text, true);
        match self {
            Credential::Bearer { header: h, .. } => header(h.as_deref().unwrap_or("Authorization")),
            Credential::Oauth2(o) => header(o.header.as_deref().unwrap_or("Authorization")),
            Credential::Basic { .. } => header("Authorization"),
            Credential::ApiKey { location, name } => match location {
                KeyLocation::Header => header(name),
                KeyLocation::Cookie => inject::set_cookies(raw, &[(name.clone(), text)]),
                KeyLocation::Query => {
                    let e = inject::inject(raw, inject::Into::Query, name, &text, false);
                    if e.count > 0 {
                        e
                    } else {
                        add_query_param(raw, name, &text)
                    }
                }
            },
        }
    }

    /// Whether a [`Keep`](crate::Keep) set already covers where this
    /// credential writes: the request set its own value there (an active-scan
    /// rule attacking the `Authorization` header or a session cookie), so the
    /// profile must leave it alone. A query-parameter API key is never kept
    /// (the keep set covers cookies and headers only).
    pub fn is_kept(&self, keep: &crate::Keep) -> bool {
        match self {
            Credential::Bearer { header, .. } => {
                keep.keeps_header(header.as_deref().unwrap_or("Authorization"))
            }
            Credential::Oauth2(o) => {
                keep.keeps_header(o.header.as_deref().unwrap_or("Authorization"))
            }
            Credential::Basic { .. } => keep.keeps_header("Authorization"),
            Credential::ApiKey { location, name } => match location {
                KeyLocation::Header => keep.keeps_header(name),
                KeyLocation::Cookie => keep.keeps_cookie(name),
                KeyLocation::Query => false,
            },
        }
    }

    /// Statuses that make the engine get a new token and send again.
    pub fn refresh_on(&self) -> &[u16] {
        match self {
            Credential::Oauth2(o) => &o.refresh_on,
            _ => &[],
        }
    }
}

/// Add `name=value` to the request target's query.
pub fn add_query_param(raw: &[u8], name: &str, value: &str) -> Edited {
    let m = Message::parse(raw);
    let Some(t) = m.target_span() else {
        return Edited {
            bytes: raw.to_vec(),
            note: Some("no request target to add the parameter to".into()),
            ..Default::default()
        };
    };
    let target = &raw[t.clone()];
    let (before, frag) = match target.iter().position(|b| *b == b'#') {
        Some(i) => (&target[..i], &target[i..]),
        None => (target, &[][..]),
    };
    let sep: &[u8] = if !before.contains(&b'?') {
        b"?"
    } else if before.ends_with(b"?") || before.ends_with(b"&") {
        b""
    } else {
        b"&"
    };
    let mut new = before.to_vec();
    new.extend_from_slice(sep);
    new.extend_from_slice(url_encode(name).as_bytes());
    new.push(b'=');
    new.extend_from_slice(url_encode(value).as_bytes());
    new.extend_from_slice(frag);
    Edited {
        bytes: splice(raw, &[(t, new)]),
        count: 1,
        body_changed: false,
        note: None,
    }
}

impl OAuth2 {
    pub fn validate(&self) -> Result<(), Error> {
        HttpUrl::parse(&self.token_url).map_err(|e| Error::invalid(format!("token URL: {e}")))?;
        if self.client_id.is_empty() {
            return Err(Error::invalid("an OAuth 2 client needs a client id"));
        }
        plain("the client id", &self.client_id, 512)?;
        for (what, v) in [
            ("the scope", &self.scope),
            ("the audience", &self.audience),
            ("the user name", &self.username),
        ] {
            if let Some(v) = v {
                plain(what, v, 2048)?;
            }
        }
        if self.grant == Grant::Password && self.username.as_deref().is_none_or(str::is_empty) {
            return Err(Error::invalid("the password grant needs a user name"));
        }
        if self.extra.len() > MAX_EXTRA {
            return Err(Error::invalid(format!(
                "at most {MAX_EXTRA} extra token parameters"
            )));
        }
        for p in &self.extra {
            if p.name.is_empty() {
                return Err(Error::invalid("an extra token parameter needs a name"));
            }
            plain("an extra parameter's name", &p.name, 128)?;
            plain("an extra parameter's value", &p.value, 2048)?;
        }
        if let Some(h) = &self.header
            && !valid_header_name(h)
        {
            return Err(Error::invalid(format!("invalid header name {h:?}")));
        }
        if let Some(p) = &self.prefix {
            plain("the prefix", p, 64)?;
        }
        if self.refresh_on.len() > 10 || self.refresh_on.iter().any(|s| !(100..=599).contains(s)) {
            return Err(Error::invalid(
                "refresh_on holds at most 10 HTTP statuses (100-599)",
            ));
        }
        Ok(())
    }
}

/// An `http://` or `https://` URL, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Path and query, `/` at least.
    pub path: String,
}

impl HttpUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or("use http://host/path or https://host/path")?;
        let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
            "http" => (Scheme::Http, 80),
            "https" => (Scheme::Https, 443),
            _ => return Err("the scheme must be http or https".into()),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let mut path = rest[end..]
            .split('#')
            .next()
            .unwrap_or_default()
            .to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if authority.contains('@') {
            return Err("credentials in the URL are not supported".into());
        }
        let (host, port) = if let Some(r) = authority.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or("bad IPv6 address")?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| "bad port")?,
                None if after.is_empty() => default_port,
                None => return Err("bad host".into()),
            };
            (h.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port")?),
                None => (authority.to_string(), default_port),
            }
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b" /\\".contains(&b))
            || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
            || port == 0
        {
            return Err("bad host, port or path".into());
        }
        Ok(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// `host[:port]` as in a `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.scheme, self.port) {
            (Scheme::Http, 80) | (Scheme::Https, 443) => host,
            _ => format!("{host}:{}", self.port),
        }
    }
}

/// A token request to send, and the copy to keep in the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRequest {
    pub url: HttpUrl,
    pub grant: Grant,
    pub bytes: Vec<u8>,
    /// The same request with every secret replaced by `«secret:name»`.
    pub masked: Vec<u8>,
    /// The secrets it carries (names), for notes.
    pub secrets: Vec<&'static str>,
}

/// `«secret:name»`.
pub fn mask_label(name: &str) -> String {
    format!("«secret:{name}»")
}

/// Build the token request. `secret` looks a secret up by name;
/// `refresh_token` is the refresh token to use, if any (a rotated one, or
/// the configured one): with one, the request uses the `refresh_token`
/// grant whatever the configured grant is.
pub fn token_request(
    o: &OAuth2,
    secret: &dyn Fn(&str) -> Option<String>,
    refresh_token: Option<&str>,
) -> Result<TokenRequest, String> {
    let url = HttpUrl::parse(&o.token_url)?;
    let grant = if refresh_token.is_some() {
        Grant::RefreshToken
    } else {
        o.grant
    };
    // (name, real value, masked value)
    let mut form: Vec<(String, String, String)> = Vec::new();
    let mut secrets = Vec::new();
    let mut push = |n: &str, v: String, masked: String| form.push((n.to_string(), v, masked));
    push("grant_type", grant.as_str().into(), grant.as_str().into());
    match grant {
        Grant::RefreshToken => {
            let rt = refresh_token
                .ok_or("the refresh_token grant needs the secret refresh_token")?
                .to_string();
            push("refresh_token", rt, mask_label(SECRET_REFRESH_TOKEN));
            secrets.push(SECRET_REFRESH_TOKEN);
        }
        Grant::Password => {
            let user = o.username.clone().unwrap_or_default();
            push("username", user.clone(), user);
            let pw =
                secret(SECRET_PASSWORD).ok_or("the password grant needs the secret password")?;
            push("password", pw, mask_label(SECRET_PASSWORD));
            secrets.push(SECRET_PASSWORD);
        }
        Grant::ClientCredentials => {}
    }
    if let Some(s) = &o.scope {
        push("scope", s.clone(), s.clone());
    }
    if let Some(a) = &o.audience {
        push("audience", a.clone(), a.clone());
    }
    for p in &o.extra {
        push(&p.name, p.value.clone(), p.value.clone());
    }
    let client_secret = secret(SECRET_CLIENT_SECRET);
    if client_secret.is_none() && o.grant == Grant::ClientCredentials {
        return Err("the client_credentials grant needs the secret client_secret".into());
    }
    let mut auth_header: Option<(String, String)> = None;
    match (o.client_auth, &client_secret) {
        (ClientAuth::ClientSecretBasic, Some(cs)) => {
            let real = format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{}", url_encode(&o.client_id), url_encode(cs)))
            );
            auth_header = Some((real, format!("Basic {}", mask_label(SECRET_CLIENT_SECRET))));
            secrets.push(SECRET_CLIENT_SECRET);
        }
        (ClientAuth::ClientSecretPost, Some(cs)) => {
            push("client_id", o.client_id.clone(), o.client_id.clone());
            push(
                "client_secret",
                cs.clone(),
                mask_label(SECRET_CLIENT_SECRET),
            );
            secrets.push(SECRET_CLIENT_SECRET);
        }
        // A public client names itself in the body.
        (_, None) => push("client_id", o.client_id.clone(), o.client_id.clone()),
    }
    let body = |masked: bool| -> String {
        form.iter()
            .map(|(n, v, m)| {
                if masked {
                    // Masked labels stay readable.
                    if m.starts_with('«') {
                        format!("{}={m}", url_encode(n))
                    } else {
                        format!("{}={}", url_encode(n), url_encode(m))
                    }
                } else {
                    format!("{}={}", url_encode(n), url_encode(v))
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let build = |masked: bool| -> Vec<u8> {
        let b = body(masked);
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\n",
            url.path,
            url.authority()
        );
        if let Some((real, m)) = &auth_header {
            head.push_str(&format!(
                "Authorization: {}\r\n",
                if masked { m } else { real }
            ));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
        let mut out = head.into_bytes();
        out.extend_from_slice(b.as_bytes());
        out
    };
    Ok(TokenRequest {
        bytes: build(false),
        masked: build(true),
        url,
        grant,
        secrets,
    })
}

/// What a token endpoint issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenGrant {
    pub access_token: String,
    pub token_type: Option<String>,
    /// When it expires (from `expires_in`, else the JWT's `exp`).
    pub expires_ms: Option<i64>,
    /// A new (rotated) refresh token.
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
}

/// Read a token endpoint's JSON answer. A non-2xx status, an `error`
/// member or a missing `access_token` is an error naming what was wrong.
pub fn parse_token_response(
    status: Option<u16>,
    body: &[u8],
    now_ms: i64,
) -> Result<TokenGrant, String> {
    let json: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let field = |k: &str| {
        json.as_ref()
            .and_then(|j| j.get(k))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let ok = status.is_some_and(|s| (200..300).contains(&s));
    if !ok || field("error").is_some() {
        let mut why = match status {
            Some(s) => format!("the token endpoint answered {s}"),
            None => "the token endpoint gave no answer".to_string(),
        };
        if let Some(e) = field("error") {
            why.push_str(&format!(": {e}"));
            if let Some(d) = field("error_description") {
                why.push_str(&format!(" ({d})"));
            }
        }
        return Err(why);
    }
    let Some(j) = json.as_ref() else {
        return Err("the token endpoint's answer is not JSON".into());
    };
    let access_token = field("access_token")
        .filter(|t| !t.is_empty())
        .ok_or("the token endpoint's answer has no access_token")?;
    validate_secret_value(&access_token).map_err(|e| format!("access_token: {}", e.message))?;
    let expires_in = j.get("expires_in").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_f64().map(|f| f as i64))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    });
    let expires_ms = match expires_in {
        Some(s) if s > 0 => Some(now_ms.saturating_add(s.saturating_mul(1000))),
        _ => jwt_exp(&access_token).map(|e| e.saturating_mul(1000)),
    };
    let refresh_token =
        field("refresh_token").filter(|t| !t.is_empty() && validate_secret_value(t).is_ok());
    Ok(TokenGrant {
        access_token,
        token_type: field("token_type"),
        expires_ms,
        refresh_token,
        scope: field("scope"),
    })
}

/// A JWT's `exp` claim (seconds), when the token is a JWT.
pub fn jwt_exp(token: &str) -> Option<i64> {
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("exp")?.as_i64()
}

/// Whether a token with this expiry is still good at `now_ms` (unknown
/// expiry: good until a response says otherwise).
pub fn is_fresh(expires_ms: Option<i64>, now_ms: i64) -> bool {
    expires_ms.is_none_or(|e| now_ms.saturating_add(REFRESH_EARLY_MS) < e)
}

/// Replace every occurrence of each value (longest first) with its label.
pub fn mask_values(bytes: &[u8], values: &[(&str, String)]) -> Vec<u8> {
    let mut vals: Vec<&(&str, String)> = values.iter().filter(|(v, _)| !v.is_empty()).collect();
    vals.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    let mut out = bytes.to_vec();
    for (v, label) in vals {
        let needle = v.as_bytes();
        let mut res = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i..].starts_with(needle) {
                res.extend_from_slice(label.as_bytes());
                i += needle.len();
            } else {
                res.push(out[i]);
                i += 1;
            }
        }
        out = res;
    }
    out
}

/// What the profile state says about the token (never the token itself).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMeta {
    #[serde(default)]
    pub obtained_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The endpoint issued a refresh token (kept as a secret).
    #[serde(default)]
    pub has_refresh: bool,
    /// Tokens obtained so far.
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// Why the last attempt failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_flow: Option<i64>,
}

#[cfg(test)]
mod tests;
