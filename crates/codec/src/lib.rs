//! The Decoder: encodings applied as a chain of steps on exact bytes.
//!
//! Pure and client-side: no I/O, no daemon. The CLI (`oxytalon decode`,
//! `oxytalon encode`) and the desktop app's Decoder view both use it, so
//! they give the same bytes for the same steps.
//!
//! * URL (component and full URL), base64 and base64url, hex, HTML
//!   entities, JavaScript escapes (`\uXXXX`, `\u{...}`, `\xNN`).
//! * gzip, deflate (zlib or raw), br and zstd decompression, through
//!   `oxytalon_http::decode` and bounded the same way (16 MiB per step).
//! * JWT: header and payload decoded, `alg` and times summarised. Never
//!   verified.
//! * JavaScript laid out for reading ([`beautify`]); only white space
//!   changes.
//! * SHA-224, SHA-256, SHA-384, SHA-512 (hex output).
//!
//! Decoding is lenient where the meaning is clear (whitespace in base64
//! and hex, missing padding, a stray `%`), says so in [`Output::notes`],
//! and fails with a position when it is not.

use std::fmt;

use oxytalon_http::decode::DecodeLimits;
use sha2::Digest;

pub mod beautify;
mod jwt;
pub mod text;

pub use jwt::utc;

/// Most bytes one decompression step produces.
pub const MAX_DECOMPRESSED: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    Url,
    UrlFull,
    Base64,
    Base64Url,
    Hex,
    Html,
    Js,
    Unicode,
    JsHex,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
    Jwt,
    JsBeautify,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    Decode,
    Encode,
}

/// One step: a codec in one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Op {
    pub dir: Dir,
    pub codec: Codec,
}

impl Codec {
    pub const ALL: [Codec; 19] = [
        Codec::Url,
        Codec::UrlFull,
        Codec::Base64,
        Codec::Base64Url,
        Codec::Hex,
        Codec::Html,
        Codec::Js,
        Codec::Unicode,
        Codec::JsHex,
        Codec::Gzip,
        Codec::Deflate,
        Codec::Brotli,
        Codec::Zstd,
        Codec::Jwt,
        Codec::JsBeautify,
        Codec::Sha224,
        Codec::Sha256,
        Codec::Sha384,
        Codec::Sha512,
    ];

    /// The name the CLI takes.
    pub fn name(self) -> &'static str {
        match self {
            Codec::Url => "url",
            Codec::UrlFull => "url-full",
            Codec::Base64 => "base64",
            Codec::Base64Url => "base64url",
            Codec::Hex => "hex",
            Codec::Html => "html",
            Codec::Js => "js",
            Codec::Unicode => "unicode",
            Codec::JsHex => "js-hex",
            Codec::Gzip => "gzip",
            Codec::Deflate => "deflate",
            Codec::Brotli => "br",
            Codec::Zstd => "zstd",
            Codec::Jwt => "jwt",
            Codec::JsBeautify => "js-beautify",
            Codec::Sha224 => "sha224",
            Codec::Sha256 => "sha256",
            Codec::Sha384 => "sha384",
            Codec::Sha512 => "sha512",
        }
    }

    /// What the codec is, for help texts and menus.
    pub fn describe(self) -> &'static str {
        match self {
            Codec::Url => {
                "URL component: %XX (decode keeps '+'); encode all but A-Z a-z 0-9 - . _ ~"
            }
            Codec::UrlFull => "whole URL, like encodeURI: keeps : / ? # & = @ and the like",
            Codec::Base64 => "base64 (+/ alphabet, '=' padding; whitespace skipped)",
            Codec::Base64Url => "base64url (-_ alphabet, no padding)",
            Codec::Hex => "hex digits (whitespace and 0x skipped)",
            Codec::Html => "HTML entities: &amp; &#39; &#x27; and common names",
            Codec::Js => {
                "JavaScript escapes: \\uXXXX \\u{...} \\xNN \\n; encode escapes only what must be"
            }
            Codec::Unicode => "every character as \\uXXXX",
            Codec::JsHex => "every byte as \\xNN",
            Codec::Gzip => "gzip",
            Codec::Deflate => "deflate (zlib or raw)",
            Codec::Brotli => "brotli",
            Codec::Zstd => "zstd",
            Codec::Jwt => "JWT: header and payload, alg and expiry (signature not verified)",
            Codec::JsBeautify => {
                "minified JavaScript laid out for reading: only white space changes"
            }
            Codec::Sha224 => "SHA-224, hex",
            Codec::Sha256 => "SHA-256, hex",
            Codec::Sha384 => "SHA-384, hex",
            Codec::Sha512 => "SHA-512, hex",
        }
    }

    pub fn can(self, dir: Dir) -> bool {
        use Codec::*;
        match dir {
            Dir::Decode => matches!(
                self,
                Url | Base64
                    | Base64Url
                    | Hex
                    | Html
                    | Js
                    | Gzip
                    | Deflate
                    | Brotli
                    | Zstd
                    | Jwt
                    | JsBeautify
            ),
            Dir::Encode => !matches!(self, Gzip | Deflate | Brotli | Zstd | Jwt | JsBeautify),
        }
    }

    /// Codecs that work in `dir`, in menu order.
    pub fn for_dir(dir: Dir) -> impl Iterator<Item = Codec> {
        Codec::ALL.into_iter().filter(move |c| c.can(dir))
    }

    /// A codec by name, for `dir`. Aliases: `b64`, `base64-url`, `brotli`,
    /// `zlib`, `sha-256` and the like; decoding `unicode`, `js-hex` or
    /// `url-full` is decoding `js` or `url`.
    pub fn parse(s: &str, dir: Dir) -> Result<Codec, CodecError> {
        let s = s.trim().to_ascii_lowercase();
        let c = match s.as_str() {
            "url" | "urlencode" | "percent" => Codec::Url,
            "url-full" | "urlfull" | "uri" => Codec::UrlFull,
            "base64" | "b64" => Codec::Base64,
            "base64url" | "base64-url" | "b64url" => Codec::Base64Url,
            "hex" => Codec::Hex,
            "html" | "entities" => Codec::Html,
            "js" | "javascript" => Codec::Js,
            "unicode" => Codec::Unicode,
            "js-hex" | "jshex" => Codec::JsHex,
            "gzip" | "gz" => Codec::Gzip,
            "deflate" | "zlib" => Codec::Deflate,
            "br" | "brotli" => Codec::Brotli,
            "zstd" => Codec::Zstd,
            "jwt" => Codec::Jwt,
            "js-beautify" | "beautify" | "js-pretty" => Codec::JsBeautify,
            "sha224" | "sha-224" => Codec::Sha224,
            "sha256" | "sha-256" => Codec::Sha256,
            "sha384" | "sha-384" => Codec::Sha384,
            "sha512" | "sha-512" => Codec::Sha512,
            "md5" | "sha1" | "sha-1" => {
                return Err(CodecError::new(format!(
                    "{s} is not available (it needs a dependency that is not approved); use sha256"
                )));
            }
            _ => {
                let names: Vec<&str> = Codec::for_dir(dir).map(Codec::name).collect();
                return Err(CodecError::new(format!(
                    "unknown codec {s:?}; one of: {}",
                    names.join(", ")
                )));
            }
        };
        let c = match (dir, c) {
            (Dir::Decode, Codec::Unicode | Codec::JsHex) => Codec::Js,
            (Dir::Decode, Codec::UrlFull) => Codec::Url,
            (_, c) => c,
        };
        if !c.can(dir) {
            return Err(CodecError::new(match dir {
                Dir::Decode => format!("{} cannot be decoded (a hash is one-way)", c.name()),
                Dir::Encode => format!("{} only decodes", c.name()),
            }));
        }
        Ok(c)
    }
}

impl Op {
    pub fn decode(codec: Codec) -> Op {
        Op {
            dir: Dir::Decode,
            codec,
        }
    }

    pub fn encode(codec: Codec) -> Op {
        Op {
            dir: Dir::Encode,
            codec,
        }
    }

    /// `base64 decode`, `sha256`.
    pub fn label(self) -> String {
        match (self.dir, self.codec) {
            (_, c @ (Codec::Sha224 | Codec::Sha256 | Codec::Sha384 | Codec::Sha512)) => {
                c.name().into()
            }
            (_, Codec::JsBeautify) => Codec::JsBeautify.name().into(),
            (Dir::Decode, c) => format!("{} decode", c.name()),
            (Dir::Encode, c) => format!("{} encode", c.name()),
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// A step's result: the bytes and what is worth knowing about them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub bytes: Vec<u8>,
    pub notes: Vec<String>,
}

impl Output {
    pub fn new(bytes: Vec<u8>) -> Self {
        Output {
            bytes,
            notes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    pub message: String,
    /// Byte offset in the input the error refers to.
    pub position: Option<usize>,
}

impl CodecError {
    pub fn new(message: impl Into<String>) -> Self {
        CodecError {
            message: message.into(),
            position: None,
        }
    }

    pub fn at(position: usize, message: impl Into<String>) -> Self {
        CodecError {
            message: message.into(),
            position: Some(position),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some(p) => write!(f, "at byte {p}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for CodecError {}

/// Apply one step. JWT expiry is judged against the current time.
pub fn run(op: Op, input: &[u8]) -> Result<Output, CodecError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    run_at(op, input, now)
}

fn beautify_js(input: &[u8]) -> Result<Output, CodecError> {
    if input.len() > beautify::MAX_INPUT {
        return Err(CodecError::new(format!(
            "the script is larger than {} MiB",
            beautify::MAX_INPUT >> 20
        )));
    }
    let b = beautify::beautify(input);
    let mut o = Output::new(b.bytes);
    if b.cut {
        o.notes
            .push("too long when laid out: the rest is as it was".into());
    }
    Ok(o)
}

/// [`run`], with "now" given (seconds since the epoch), for tests.
pub fn run_at(op: Op, input: &[u8], now_s: i64) -> Result<Output, CodecError> {
    use text::*;
    if !op.codec.can(op.dir) {
        return Err(CodecError::new(format!("{} is not available", op.label())));
    }
    let o = Output::new;
    Ok(match (op.dir, op.codec) {
        (Dir::Decode, Codec::Url | Codec::UrlFull) => url_decode(input),
        (Dir::Encode, Codec::Url) => o(url_encode_component(input)),
        (Dir::Encode, Codec::UrlFull) => o(url_encode_full(input)),
        (Dir::Decode, Codec::Base64) => base64_decode(input, false)?,
        (Dir::Decode, Codec::Base64Url) => base64_decode(input, true)?,
        (Dir::Encode, Codec::Base64) => o(base64_encode(input, false)),
        (Dir::Encode, Codec::Base64Url) => o(base64_encode(input, true)),
        (Dir::Decode, Codec::Hex) => hex_decode(input)?,
        (Dir::Encode, Codec::Hex) => o(hex_encode(input)),
        (Dir::Decode, Codec::Html) => html_decode(input),
        (Dir::Encode, Codec::Html) => o(html_encode(input)),
        (Dir::Decode, Codec::Js | Codec::Unicode | Codec::JsHex) => js_decode(input)?,
        (Dir::Encode, Codec::Js) => o(js_encode(input, JsStyle::Minimal)),
        (Dir::Encode, Codec::Unicode) => o(js_encode(input, JsStyle::AllUnicode)),
        (Dir::Encode, Codec::JsHex) => o(js_encode(input, JsStyle::AllBytes)),
        (Dir::Decode, c @ (Codec::Gzip | Codec::Deflate | Codec::Brotli | Codec::Zstd)) => {
            decompress(c, input)?
        }
        (Dir::Decode, Codec::Jwt) => jwt::decode(input, now_s)?,
        (Dir::Decode, Codec::JsBeautify) => beautify_js(input)?,
        (_, Codec::Sha224) => o(hex_encode(&sha2::Sha224::digest(input))),
        (_, Codec::Sha256) => o(hex_encode(&sha2::Sha256::digest(input))),
        (_, Codec::Sha384) => o(hex_encode(&sha2::Sha384::digest(input))),
        (_, Codec::Sha512) => o(hex_encode(&sha2::Sha512::digest(input))),
        (d, c) => {
            return Err(CodecError::new(format!(
                "{} cannot {}",
                c.name(),
                if d == Dir::Decode { "decode" } else { "encode" }
            )));
        }
    })
}

fn decompress(c: Codec, input: &[u8]) -> Result<Output, CodecError> {
    let limits = DecodeLimits {
        max_decoded: MAX_DECOMPRESSED,
        max_codings: 1,
        max_total: MAX_DECOMPRESSED,
    };
    let d = oxytalon_http::decode::decode(&[c.name()], input, &limits)
        .map_err(|e| CodecError::new(e.to_string()))?;
    if d.undone.is_empty() || (d.body.is_empty() && !d.complete) {
        return Err(CodecError::new(format!(
            "not {} data{}",
            c.name(),
            d.notes
                .first()
                .map(|n| format!(": {n}"))
                .unwrap_or_default()
        )));
    }
    let mut o = Output::new(d.body);
    o.notes = d.notes;
    if d.limited {
        o.notes
            .push(format!("output cut at {MAX_DECOMPRESSED} bytes"));
    } else if !d.complete && o.notes.is_empty() {
        o.notes.push("the input ends before the stream does".into());
    }
    Ok(o)
}

/// Apply steps in order; stops at the first error, which carries its step.
pub fn chain(ops: &[Op], input: &[u8]) -> Result<Vec<Output>, (usize, CodecError)> {
    let mut outs: Vec<Output> = Vec::with_capacity(ops.len());
    for (i, op) in ops.iter().enumerate() {
        let src = outs.last().map_or(input, |o| o.bytes.as_slice());
        let out = run(*op, src).map_err(|e| (i, e))?;
        outs.push(out);
    }
    Ok(outs)
}

/// What [`guess`] thinks the next decoding step is, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guess {
    pub op: Op,
    pub reason: String,
}

/// Guess the next decoding step for `input` ("Smart decode"): compressed
/// magic numbers, a JWT, `%XX`, JS escapes, HTML entities, hex, base64url,
/// base64. A guess is only made when decoding succeeds and gives
/// something more readable (or a known format); `None` when nothing fits.
pub fn guess(input: &[u8]) -> Option<Guess> {
    let g = |codec, reason: &str| {
        Some(Guess {
            op: Op::decode(codec),
            reason: reason.to_string(),
        })
    };
    if input.starts_with(&[0x1f, 0x8b]) {
        return g(Codec::Gzip, "gzip magic 1f 8b");
    }
    if input.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return g(Codec::Zstd, "zstd magic 28 b5 2f fd");
    }
    if input.len() > 2
        && input[0] == 0x78
        && (u16::from(input[0]) << 8 | u16::from(input[1])) % 31 == 0
        && run(Op::decode(Codec::Deflate), input).is_ok()
    {
        return g(Codec::Deflate, "zlib header");
    }
    let text = std::str::from_utf8(input).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let ok = |c: Codec| run(Op::decode(c), text.as_bytes()).ok();
    let jwt_like = text.split('.').count() == 3
        && text.starts_with("eyJ")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'='));
    if jwt_like && ok(Codec::Jwt).is_some() {
        return g(Codec::Jwt, "three base64url parts starting with eyJ ({\")");
    }
    let b = text.as_bytes();
    let pct = b
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    if pct {
        return g(Codec::Url, "contains %XX");
    }
    let js = b
        .windows(2)
        .any(|w| w[0] == b'\\' && matches!(w[1], b'u' | b'x'));
    if js && ok(Codec::Js).is_some() {
        return g(Codec::Js, "contains \\u or \\x escapes");
    }
    if text.contains("&#")
        || ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
            .iter()
            .any(|e| text.contains(e))
    {
        return g(Codec::Html, "contains HTML entities");
    }
    let compact: Vec<u8> = b
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.len() >= 4
        && compact.len().is_multiple_of(2)
        && compact.iter().all(u8::is_ascii_hexdigit)
        && compact.iter().any(u8::is_ascii_digit)
        && let Some(o) = ok(Codec::Hex)
        && (readable(&o.bytes) || known_format(&o.bytes))
    {
        return g(Codec::Hex, "hex digits only");
    }
    let b64_char =
        |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_');
    if compact.len() >= 4 && compact.iter().all(b64_char) {
        let url = compact.iter().any(|c| matches!(c, b'-' | b'_'));
        let codec = if url { Codec::Base64Url } else { Codec::Base64 };
        if let Some(o) = ok(codec) {
            let looks = readable(&o.bytes) || known_format(&o.bytes);
            // A long, well-formed base64 string is base64 even when it
            // holds binary; a short word like "test" is not.
            let long = compact.len() >= 16 && (url || compact.len().is_multiple_of(4));
            // Padding is base64's own mark: a short padded string such as
            // `3q2+7w==` (four binary bytes) is base64 too.
            let padded = compact.ends_with(b"=") && compact.len().is_multiple_of(4);
            if looks || long || padded {
                return g(
                    codec,
                    if url {
                        "base64url alphabet"
                    } else {
                        "base64 alphabet"
                    },
                );
            }
        }
    }
    None
}

/// The step that ends a decode whose result is binary: hex encoding, so
/// the bytes read as hex (`deadbeef`) instead of unprintable characters.
/// `None` for readable text, a known compressed format or nothing.
pub fn finish(output: &[u8]) -> Option<Guess> {
    if output.is_empty() || readable(output) || known_format(output) {
        return None;
    }
    Some(Guess {
        op: Op::encode(Codec::Hex),
        reason: "binary result, shown as hex".to_string(),
    })
}

/// Mostly printable UTF-8 text.
fn readable(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let n = s.chars().count();
    n > 0
        && s.chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .count()
            * 10
            >= n * 9
}

fn known_format(b: &[u8]) -> bool {
    b.starts_with(&[0x1f, 0x8b]) || b.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
}

/// Guess and apply until nothing fits, at most `max` steps.
pub fn smart_chain(input: &[u8], max: usize) -> Vec<(Guess, Output)> {
    let mut steps: Vec<(Guess, Output)> = Vec::new();
    while steps.len() < max {
        let src = steps.last().map_or(input, |(_, o)| o.bytes.as_slice());
        let Some(gs) = guess(src) else { break };
        let Ok(out) = run(gs.op, src) else { break };
        if out.bytes == src {
            break;
        }
        steps.push((gs, out));
    }
    steps
}

#[cfg(test)]
mod tests;
