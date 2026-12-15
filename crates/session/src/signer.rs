//! A session profile's request signer: signs every request it sends, after
//! the credential (see [`crate::Compiled::prepare_auth`]), so payloads a
//! fuzzer or a scanner put in are signed too.
//!
//! - `hmac`: an HMAC (SHA-256 or SHA-512) over a canonical string built from
//!   parts of the request (method, path, sorted query, host, chosen
//!   headers, body hash, timestamp, nonce, literal text), written to a
//!   header through a template such as `HMAC {key_id}:{signature}`, with
//!   optional timestamp and nonce headers. Secret `signing_key`.
//! - `aws_sigv4`: AWS Signature Version 4, built to the AWS specification
//!   (checked against the published test suite). Secrets `aws_secret_key`
//!   and, for temporary credentials, `aws_session_token`.
//!
//! Like credentials, the secrets are not part of the definition: the engine
//! keeps them apart and passes them in [`SignKeys`]. The time and the nonce
//! are passed in too, so nothing here does I/O or reads a clock.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oxytalon_model::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::inject::{self, Edited};
use crate::message::{Message, splice};

/// Secret names a signer reads.
pub const SECRET_SIGNING_KEY: &str = "signing_key";
pub const SECRET_AWS_SECRET_KEY: &str = "aws_secret_key";
pub const SECRET_AWS_SESSION_TOKEN: &str = "aws_session_token";
/// At most this many canonical-string parts and signed headers.
pub const MAX_PARTS: usize = 32;
/// Headers SigV4 never signs (they change on the way, or AWS SDKs leave
/// them out).
const SIGV4_SKIP: [&str; 12] = [
    "authorization",
    "user-agent",
    "expect",
    "x-amzn-trace-id",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The hash an HMAC signer uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HmacAlg {
    #[default]
    Sha256,
    Sha512,
}

impl HmacAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            HmacAlg::Sha256 => "sha256",
            HmacAlg::Sha512 => "sha512",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.to_ascii_lowercase().replace('-', "").as_str() {
            "sha256" | "hmacsha256" => Ok(HmacAlg::Sha256),
            "sha512" | "hmacsha512" => Ok(HmacAlg::Sha512),
            o => Err(Error::invalid(format!(
                "unknown HMAC algorithm {o:?}; use sha256 or sha512"
            ))),
        }
    }
}

/// How the signing key's secret is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEncoding {
    /// The secret's bytes are the key.
    #[default]
    Text,
    Hex,
    Base64,
}

impl KeyEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyEncoding::Text => "text",
            KeyEncoding::Hex => "hex",
            KeyEncoding::Base64 => "base64",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "text" | "raw" => Ok(KeyEncoding::Text),
            "hex" => Ok(KeyEncoding::Hex),
            "base64" => Ok(KeyEncoding::Base64),
            o => Err(Error::invalid(format!(
                "unknown key encoding {o:?}; use text, hex or base64"
            ))),
        }
    }

    fn decode(self, secret: &str) -> Result<Vec<u8>, String> {
        match self {
            KeyEncoding::Text => Ok(secret.as_bytes().to_vec()),
            KeyEncoding::Hex => hex::decode(secret.trim()).map_err(|_| "the key is not hex".into()),
            KeyEncoding::Base64 => STANDARD
                .decode(secret.trim())
                .or_else(|_| URL_SAFE_NO_PAD.decode(secret.trim().trim_end_matches('=')))
                .map_err(|_| "the key is not base64".into()),
        }
    }
}

/// How the signature is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigEncoding {
    #[default]
    Hex,
    Base64,
    Base64url,
}

impl SigEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            SigEncoding::Hex => "hex",
            SigEncoding::Base64 => "base64",
            SigEncoding::Base64url => "base64url",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "hex" => Ok(SigEncoding::Hex),
            "base64" => Ok(SigEncoding::Base64),
            "base64url" => Ok(SigEncoding::Base64url),
            o => Err(Error::invalid(format!(
                "unknown signature encoding {o:?}; use hex, base64 or base64url"
            ))),
        }
    }

    fn encode(self, bytes: &[u8]) -> String {
        match self {
            SigEncoding::Hex => hex::encode(bytes),
            SigEncoding::Base64 => STANDARD.encode(bytes),
            SigEncoding::Base64url => URL_SAFE_NO_PAD.encode(bytes),
        }
    }
}

/// How a timestamp is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeFormat {
    /// Seconds since 1970.
    #[default]
    Unix,
    /// Milliseconds since 1970.
    UnixMs,
    /// `2015-08-30T12:36:00Z`.
    Iso8601,
}

impl TimeFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            TimeFormat::Unix => "unix",
            TimeFormat::UnixMs => "unix_ms",
            TimeFormat::Iso8601 => "iso8601",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.replace('-', "_").as_str() {
            "unix" => Ok(TimeFormat::Unix),
            "unix_ms" => Ok(TimeFormat::UnixMs),
            "iso8601" => Ok(TimeFormat::Iso8601),
            o => Err(Error::invalid(format!(
                "unknown time format {o:?}; use unix, unix_ms or iso8601"
            ))),
        }
    }

    pub fn format(self, now_ms: i64) -> String {
        match self {
            TimeFormat::Unix => now_ms.div_euclid(1000).to_string(),
            TimeFormat::UnixMs => now_ms.to_string(),
            TimeFormat::Iso8601 => {
                let (y, mo, d, h, mi, s) = civil(now_ms);
                format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
            }
        }
    }
}

/// One part of an HMAC signer's canonical string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// `GET`.
    Method,
    /// The path as sent, without the query.
    Path,
    /// The query's `name=value` pairs as sent, sorted.
    Query,
    /// The request target as sent (path and query).
    Target,
    /// The `Host` (or `:authority`), lower-cased.
    Host,
    /// The signer's `headers`, one `name:value` line each (names
    /// lower-cased; a missing header gives an empty value).
    Headers,
    /// The SHA-256 of the body, hex.
    BodySha256,
    /// The SHA-256 of the body, base64.
    BodySha256Base64,
    /// The body as sent.
    Body,
    Timestamp,
    Nonce,
    KeyId,
    /// Fixed text.
    Literal(String),
}

impl Part {
    /// Parse a part's name (`literal:TEXT` for fixed text).
    pub fn parse(s: &str) -> Result<Self, Error> {
        if let Some(t) = s.strip_prefix("literal:") {
            if t.len() > 256 || t.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(Error::invalid(
                    "a literal part is at most 256 bytes, without CR, LF or NUL",
                ));
            }
            return Ok(Part::Literal(t.to_string()));
        }
        Ok(match s {
            "method" => Part::Method,
            "path" => Part::Path,
            "query" => Part::Query,
            "target" => Part::Target,
            "host" => Part::Host,
            "headers" => Part::Headers,
            "body_sha256" => Part::BodySha256,
            "body_sha256_base64" => Part::BodySha256Base64,
            "body" => Part::Body,
            "timestamp" => Part::Timestamp,
            "nonce" => Part::Nonce,
            "key_id" => Part::KeyId,
            o => {
                return Err(Error::invalid(format!(
                    "unknown canonical part {o:?}; use method, path, query, target, host, headers, \
                     body_sha256, body_sha256_base64, body, timestamp, nonce, key_id or literal:TEXT"
                )));
            }
        })
    }

    fn needs_body(&self) -> bool {
        matches!(self, Part::BodySha256 | Part::BodySha256Base64 | Part::Body)
    }
}

fn default_parts() -> Vec<String> {
    ["method", "path", "query", "timestamp", "body_sha256"]
        .map(String::from)
        .to_vec()
}

fn default_separator() -> String {
    "\n".into()
}

fn default_header() -> String {
    "Authorization".into()
}

fn default_value() -> String {
    "{signature}".into()
}

/// An HMAC signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HmacSigner {
    #[serde(default)]
    pub algorithm: HmacAlg,
    /// Not secret: it names the key (`{key_id}` in the value template).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_encoding: KeyEncoding,
    /// The canonical string's parts, in order (see [`Part::parse`]).
    #[serde(default = "default_parts")]
    pub parts: Vec<String>,
    /// What joins the parts (default a newline).
    #[serde(default = "default_separator")]
    pub separator: String,
    /// The headers of the `headers` part.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(default)]
    pub encoding: SigEncoding,
    /// The header the signature goes into.
    #[serde(default = "default_header")]
    pub header: String,
    /// Its value: `{signature}`, `{key_id}`, `{timestamp}`, `{nonce}` and
    /// `{algorithm}` are replaced.
    #[serde(default = "default_value")]
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_header: Option<String>,
    #[serde(default)]
    pub timestamp_format: TimeFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_header: Option<String>,
}

impl Default for HmacSigner {
    fn default() -> Self {
        Self {
            algorithm: HmacAlg::default(),
            key_id: None,
            key_encoding: KeyEncoding::default(),
            parts: default_parts(),
            separator: default_separator(),
            headers: Vec::new(),
            encoding: SigEncoding::default(),
            header: default_header(),
            value: default_value(),
            timestamp_header: None,
            timestamp_format: TimeFormat::default(),
            nonce_header: None,
        }
    }
}

/// An AWS Signature Version 4 signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigV4 {
    /// `AKIA…` (not secret: it is in every signed request).
    pub access_key_id: String,
    pub region: String,
    pub service: String,
    /// Sign the payload as `UNSIGNED-PAYLOAD`.
    #[serde(default)]
    pub unsigned_payload: bool,
    /// Add `x-amz-content-sha256` (S3 needs it).
    #[serde(default)]
    pub content_sha256_header: bool,
    /// Sign only these headers (plus `host` and every `x-amz-*`); empty:
    /// every header but a few that change on the way (`user-agent`,
    /// `connection`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signed_headers: Vec<String>,
}

/// A request signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Signer {
    Hmac(HmacSigner),
    AwsSigv4(SigV4),
}

/// The secrets and values a signature needs.
#[derive(Debug, Clone, Copy, Default)]
pub struct SignKeys<'a> {
    /// `signing_key` or `aws_secret_key` (`None`: not set yet).
    pub secret: Option<&'a str>,
    /// `aws_session_token`.
    pub session_token: Option<&'a str>,
    pub now_ms: i64,
    /// A fresh random value for the `nonce` part and header.
    pub nonce: &'a str,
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

fn aws_word(what: &str, v: &str) -> Result<(), Error> {
    if v.is_empty()
        || v.len() > 64
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(Error::invalid(format!(
            "{what} {v:?}: 1 to 64 letters, digits, '-', '_' or '.'"
        )));
    }
    Ok(())
}

impl Signer {
    pub fn kind(&self) -> &'static str {
        match self {
            Signer::Hmac(_) => "hmac",
            Signer::AwsSigv4(_) => "aws_sigv4",
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Signer::Hmac(h) => {
                if h.parts.is_empty() || h.parts.len() > MAX_PARTS {
                    return Err(Error::invalid(format!(
                        "an HMAC signer has 1 to {MAX_PARTS} canonical parts"
                    )));
                }
                for p in &h.parts {
                    Part::parse(p)?;
                }
                if h.separator.len() > 16 || h.separator.bytes().any(|b| b == 0) {
                    return Err(Error::invalid("the separator is at most 16 bytes"));
                }
                if h.headers.len() > MAX_PARTS {
                    return Err(Error::invalid(format!(
                        "at most {MAX_PARTS} signed headers"
                    )));
                }
                for n in h
                    .headers
                    .iter()
                    .chain(std::iter::once(&h.header))
                    .chain(h.timestamp_header.iter())
                    .chain(h.nonce_header.iter())
                {
                    if !valid_header_name(n) {
                        return Err(Error::invalid(format!("invalid header name {n:?}")));
                    }
                }
                if let Some(k) = &h.key_id {
                    plain("the key id", k, 256)?;
                }
                plain("the value template", &h.value, 512)?;
                if !h.value.contains("{signature}") {
                    return Err(Error::invalid("the value template must hold {signature}"));
                }
                if h.value.contains("{key_id}") && h.key_id.is_none() {
                    return Err(Error::invalid(
                        "the value template uses {key_id}, but no key id is set",
                    ));
                }
                if h.parts.iter().any(|p| p == "key_id") && h.key_id.is_none() {
                    return Err(Error::invalid("the key_id part needs a key id"));
                }
            }
            Signer::AwsSigv4(s) => {
                if s.access_key_id.is_empty()
                    || s.access_key_id.len() > 128
                    || !s.access_key_id.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(Error::invalid(
                        "the access key id is 1 to 128 letters and digits",
                    ));
                }
                aws_word("region", &s.region)?;
                aws_word("service", &s.service)?;
                if s.signed_headers.len() > MAX_PARTS {
                    return Err(Error::invalid(format!(
                        "at most {MAX_PARTS} signed headers"
                    )));
                }
                for n in &s.signed_headers {
                    if !valid_header_name(n) {
                        return Err(Error::invalid(format!("invalid header name {n:?}")));
                    }
                }
            }
        }
        Ok(())
    }

    /// The secrets it reads, each with whether it is required.
    pub fn secrets(&self) -> Vec<(&'static str, bool)> {
        match self {
            Signer::Hmac(_) => vec![(SECRET_SIGNING_KEY, true)],
            Signer::AwsSigv4(_) => vec![
                (SECRET_AWS_SECRET_KEY, true),
                (SECRET_AWS_SESSION_TOKEN, false),
            ],
        }
    }

    /// The secret [`SignKeys::secret`] holds.
    pub fn key_secret(&self) -> &'static str {
        match self {
            Signer::Hmac(_) => SECRET_SIGNING_KEY,
            Signer::AwsSigv4(_) => SECRET_AWS_SECRET_KEY,
        }
    }

    /// One line, for listings and approvals.
    pub fn describe(&self) -> String {
        match self {
            Signer::Hmac(h) => format!(
                "HMAC-{} signature in {} over {}",
                h.algorithm.as_str().to_ascii_uppercase(),
                h.header,
                h.parts.join("+")
            ),
            Signer::AwsSigv4(s) => format!(
                "AWS SigV4 ({} {}, key {}{})",
                s.service,
                s.region,
                s.access_key_id,
                if s.unsigned_payload {
                    ", unsigned payload"
                } else {
                    ""
                }
            ),
        }
    }

    /// Whether signing reads the body (a proxy stage must buffer it).
    pub fn needs_body(&self) -> bool {
        match self {
            Signer::Hmac(h) => h
                .parts
                .iter()
                .any(|p| Part::parse(p).is_ok_and(|p| p.needs_body())),
            Signer::AwsSigv4(s) => !s.unsigned_payload,
        }
    }

    /// Sign `raw` (an HTTP/1.x request or the HTTP/2 capture format).
    /// `fallback_host` is used when the request names none. Headers the
    /// signature writes replace ones of the same name. With no key, the
    /// request is left alone with a note.
    pub fn sign(&self, raw: &[u8], fallback_host: &str, keys: &SignKeys<'_>) -> Edited {
        let Some(secret) = keys.secret else {
            return Edited {
                bytes: raw.to_vec(),
                note: Some(format!("no {} set yet: not signed", self.key_secret())),
                ..Default::default()
            };
        };
        let r = match self {
            Signer::Hmac(h) => sign_hmac(h, raw, fallback_host, secret, keys),
            Signer::AwsSigv4(s) => sign_sigv4(s, raw, fallback_host, secret, keys),
        };
        match r {
            Ok((bytes, note)) => Edited {
                bytes,
                count: 1,
                body_changed: false,
                note,
            },
            Err(why) => Edited {
                bytes: raw.to_vec(),
                note: Some(format!("not signed: {why}")),
                ..Default::default()
            },
        }
    }
}

// ---------------------------------------------------------------------------
// The request's parts
// ---------------------------------------------------------------------------

struct Req {
    method: String,
    /// Path as sent (no query, no fragment).
    path: String,
    /// Query as sent (no `?`, no fragment).
    query: String,
    target: String,
    host: String,
    body: Vec<u8>,
    chunked: bool,
}

fn read_request(raw: &[u8], fallback_host: &str) -> Result<Req, String> {
    let m = Message::parse(raw);
    if m.blank_at.is_none() {
        return Err("the head has no end".into());
    }
    let method = if m.is_h2() {
        m.header(":method").unwrap_or_default()
    } else {
        let l = m.start_line().ok_or("no start line")?;
        String::from_utf8_lossy(&raw[l])
            .split(' ')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    if method.is_empty() {
        return Err("no method".into());
    }
    let t = m.target_span().ok_or("no request target")?;
    let target = String::from_utf8_lossy(&raw[t]).into_owned();
    // An absolute-form target (to a proxy) signs its path.
    let origin_form = match target.find("://") {
        Some(i) if !target.starts_with('/') => {
            let rest = &target[i + 3..];
            match rest.find('/') {
                Some(p) => rest[p..].to_string(),
                None => "/".into(),
            }
        }
        _ => target.clone(),
    };
    let no_frag = origin_form.split('#').next().unwrap_or_default();
    let (path, query) = match no_frag.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (no_frag.to_string(), String::new()),
    };
    let host = if m.is_h2() {
        m.header(":authority")
            .or_else(|| m.header("host"))
            .unwrap_or_else(|| fallback_host.to_string())
    } else {
        m.header("host")
            .unwrap_or_else(|| fallback_host.to_string())
    };
    Ok(Req {
        method,
        path: if path.is_empty() { "/".into() } else { path },
        query,
        target: origin_form,
        host: host.trim().to_ascii_lowercase(),
        body: m.body().to_vec(),
        chunked: m.is_chunked(),
    })
}

/// Set header `name` to `value`: the first header of that name gets it,
/// further ones are removed, none: it is added at the end of the head.
fn set_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let m = Message::parse(raw);
    let hs = m.headers_named(name);
    if hs.is_empty() {
        return inject::inject(raw, inject::Into::Header, name, value, true).bytes;
    }
    let mut edits: Vec<(std::ops::Range<usize>, Vec<u8>)> = Vec::new();
    edits.push((hs[0].value.clone(), value.as_bytes().to_vec()));
    let eol = m.eol().len();
    for h in &hs[1..] {
        // The line and its line ending.
        let end = (h.line.end + eol).min(m.blank_at.unwrap_or(raw.len()));
        edits.push((h.line.start..end, Vec::new()));
    }
    splice(raw, &edits)
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn hmac<D: Digest>(key: &[u8], msg: &[u8], block: usize) -> Vec<u8> {
    let mut k = if key.len() > block {
        D::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = D::new();
    inner.update(&ipad);
    inner.update(msg);
    let ih = inner.finalize();
    let mut outer = D::new();
    outer.update(&opad);
    outer.update(&ih[..]);
    outer.finalize().to_vec()
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac::<Sha256>(key, msg, 64)
}

/// HMAC-SHA512.
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac::<Sha512>(key, msg, 128)
}

/// Year, month, day, hour, minute, second (UTC) of a time in ms.
fn civil(ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

// ---------------------------------------------------------------------------
// HMAC
// ---------------------------------------------------------------------------

fn sign_hmac(
    h: &HmacSigner,
    raw: &[u8],
    fallback_host: &str,
    secret: &str,
    keys: &SignKeys<'_>,
) -> Result<(Vec<u8>, Option<String>), String> {
    let key = h.key_encoding.decode(secret)?;
    let timestamp = h.timestamp_format.format(keys.now_ms);
    let mut bytes = raw.to_vec();
    // Timestamp and nonce headers first: a `headers` part may sign them.
    if let Some(n) = &h.timestamp_header {
        bytes = set_header(&bytes, n, &timestamp);
    }
    if let Some(n) = &h.nonce_header {
        bytes = set_header(&bytes, n, keys.nonce);
    }
    let req = read_request(&bytes, fallback_host)?;
    let m = Message::parse(&bytes);
    let mut out: Vec<Vec<u8>> = Vec::new();
    for p in &h.parts {
        let part = Part::parse(p).map_err(|e| e.message)?;
        out.push(match part {
            Part::Method => req.method.clone().into_bytes(),
            Part::Path => req.path.clone().into_bytes(),
            Part::Query => {
                let mut pairs: Vec<&str> = req.query.split('&').filter(|s| !s.is_empty()).collect();
                pairs.sort_unstable();
                pairs.join("&").into_bytes()
            }
            Part::Target => req.target.clone().into_bytes(),
            Part::Host => req.host.clone().into_bytes(),
            Part::Headers => h
                .headers
                .iter()
                .map(|n| {
                    let v: Vec<String> = m
                        .headers_named(n)
                        .iter()
                        .map(|l| String::from_utf8_lossy(&bytes[l.value.clone()]).into_owned())
                        .collect();
                    format!("{}:{}", n.to_ascii_lowercase(), v.join(","))
                })
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes(),
            Part::BodySha256 => sha256_hex(&req.body).into_bytes(),
            Part::BodySha256Base64 => STANDARD.encode(Sha256::digest(&req.body)).into_bytes(),
            Part::Body => req.body.clone(),
            Part::Timestamp => timestamp.clone().into_bytes(),
            Part::Nonce => keys.nonce.as_bytes().to_vec(),
            Part::KeyId => h.key_id.clone().unwrap_or_default().into_bytes(),
            Part::Literal(t) => t.into_bytes(),
        });
    }
    let canonical = out.join(h.separator.as_bytes());
    let mac = match h.algorithm {
        HmacAlg::Sha256 => hmac_sha256(&key, &canonical),
        HmacAlg::Sha512 => hmac_sha512(&key, &canonical),
    };
    let signature = h.encoding.encode(&mac);
    let value = h
        .value
        .replace("{signature}", &signature)
        .replace("{key_id}", h.key_id.as_deref().unwrap_or_default())
        .replace("{timestamp}", &timestamp)
        .replace("{nonce}", keys.nonce)
        .replace(
            "{algorithm}",
            match h.algorithm {
                HmacAlg::Sha256 => "HmacSHA256",
                HmacAlg::Sha512 => "HmacSHA512",
            },
        );
    let bytes = set_header(&bytes, &h.header, &value);
    let note = req
        .chunked
        .then(|| "the body is chunked: its bytes as sent were signed".to_string());
    Ok((bytes, note))
}

// ---------------------------------------------------------------------------
// AWS SigV4
// ---------------------------------------------------------------------------

fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 encoding as AWS wants it: unreserved characters stay, every
/// other byte is `%XX` (upper case); `/` stays when `keep_slash`.
fn aws_encode(b: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(b.len());
    for &c in b {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) || (keep_slash && c == b'/') {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// Remove `.` and `..` segments and empty ones (AWS's normalization for
/// every service but S3).
fn normalize_path(p: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    for s in p.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = format!("/{}", segs.join("/"));
    if p.ends_with('/') && out.len() > 1 {
        out.push('/');
    }
    out
}

fn canonical_uri(path: &str, s3: bool) -> String {
    if s3 {
        // S3: the path is encoded once (its decoded bytes), not normalized.
        aws_encode(&pct_decode(path), true)
    } else {
        // Other services: normalized, then the path as sent encoded again.
        aws_encode(normalize_path(path).as_bytes(), true)
    }
}

fn canonical_query(q: &str) -> String {
    let mut pairs: Vec<(String, String)> = q
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let dec = |x: &str| pct_decode(&x.replace('+', "%20"));
            (aws_encode(&dec(k), false), aws_encode(&dec(v), false))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Trim a header value and turn runs of spaces into one.
fn squash(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What a SigV4 signature was built from (for tests and for showing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Parts {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
    pub authorization: String,
}

fn sign_sigv4(
    s: &SigV4,
    raw: &[u8],
    fallback_host: &str,
    secret: &str,
    keys: &SignKeys<'_>,
) -> Result<(Vec<u8>, Option<String>), String> {
    let (bytes, parts) = sigv4(s, raw, fallback_host, secret, keys)?;
    let bytes = set_header(&bytes, "Authorization", &parts.authorization);
    let note = (!s.unsigned_payload && read_request(raw, fallback_host)?.chunked)
        .then(|| "the body is chunked: its bytes as sent were hashed".to_string());
    Ok((bytes, note))
}

/// Add the SigV4 headers to `raw` and work the signature out (without
/// writing `Authorization`).
pub fn sigv4(
    s: &SigV4,
    raw: &[u8],
    fallback_host: &str,
    secret: &str,
    keys: &SignKeys<'_>,
) -> Result<(Vec<u8>, SigV4Parts), String> {
    let (y, mo, d, h, mi, se) = civil(keys.now_ms);
    let date = format!("{y:04}{mo:02}{d:02}");
    let amz_date = format!("{date}T{h:02}{mi:02}{se:02}Z");
    let mut bytes = raw.to_vec();
    let is_h2 = Message::parse(raw).is_h2();
    let host_header = if is_h2 { ":authority" } else { "host" };
    if Message::parse(&bytes).headers_named(host_header).is_empty() && !is_h2 {
        bytes = set_header(&bytes, "Host", fallback_host);
    }
    bytes = set_header(&bytes, "X-Amz-Date", &amz_date);
    if let Some(t) = keys.session_token {
        bytes = set_header(&bytes, "X-Amz-Security-Token", t);
    }
    let req = read_request(&bytes, fallback_host)?;
    let payload = if s.unsigned_payload {
        "UNSIGNED-PAYLOAD".to_string()
    } else {
        sha256_hex(&req.body)
    };
    if s.content_sha256_header {
        bytes = set_header(&bytes, "X-Amz-Content-Sha256", &payload);
    }
    let m = Message::parse(&bytes);
    // Headers by lower-case name, values in order.
    let mut map: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for l in m.headers() {
        let name = String::from_utf8_lossy(&bytes[l.name.clone()]).to_ascii_lowercase();
        let name = if name == ":authority" {
            "host".to_string()
        } else if name.starts_with(':') {
            continue;
        } else {
            name
        };
        let wanted = if s.signed_headers.is_empty() {
            !SIGV4_SKIP.contains(&name.as_str())
        } else {
            name == "host"
                || name.starts_with("x-amz-")
                || s.signed_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&name))
        };
        if !wanted {
            continue;
        }
        let value = squash(&String::from_utf8_lossy(&bytes[l.value.clone()]));
        map.entry(name).or_default().push(value);
    }
    let canonical_headers: String = map
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.join(",")))
        .collect();
    let signed: String = map.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        canonical_uri(&req.path, s.service == "s3"),
        canonical_query(&req.query),
        canonical_headers,
        signed,
        payload
    );
    let scope = format!("{date}/{}/{}/aws4_request", s.region, s.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac_sha256(&k, s.region.as_bytes());
    let k = hmac_sha256(&k, s.service.as_bytes());
    let k = hmac_sha256(&k, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        s.access_key_id
    );
    Ok((
        bytes,
        SigV4Parts {
            canonical_request,
            string_to_sign,
            signature,
            authorization,
        },
    ))
}

#[cfg(test)]
mod tests;
