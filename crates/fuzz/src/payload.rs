//! Payloads: where they come from and how they are processed.
//!
//! A [`PayloadSet`] is one or more [`Source`]s, read in order, with
//! [`Processor`]s applied to each payload in order. Sets are random access
//! (`get(i)`), so a number range of a million values costs nothing until
//! a request needs one. Lists from files are read by the client and sent as
//! inline lists: the daemon never reads files a caller names.

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::generate::{Brute, DateUnit, Dates, Index, VariantKind, Variants};

/// Most payloads one set may hold.
pub const MAX_SET_LEN: u64 = 10_000_000;
/// Most bytes of inline payloads in one set.
pub const MAX_LIST_BYTES: usize = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    /// Payloads given as they are.
    List { items: Vec<Vec<u8>> },
    /// `from`, `from + step`, ... up to and including `to` (counting down
    /// when `to < from`). Written in decimal, or lower-case hex, left-padded
    /// with zeros to `width`.
    Numbers {
        from: i64,
        to: i64,
        step: u64,
        #[serde(default)]
        width: usize,
        #[serde(default)]
        hex: bool,
    },
    /// Dates from `from` to `to` (inclusive, `YYYY-MM-DD`) every `step`
    /// units, written with `format` (strftime-like: `%Y-%m-%d` when empty).
    Dates {
        from: String,
        to: String,
        #[serde(default = "one")]
        step: u32,
        #[serde(default)]
        unit: DateUnit,
        #[serde(default)]
        format: String,
    },
    /// Every string of `min_len..=max_len` bytes from `charset`, shortest
    /// first.
    BruteForce {
        charset: Vec<u8>,
        min_len: u32,
        max_len: u32,
    },
    /// `count` copies of `value` (empty by default): requests with the
    /// point's payload empty, or the same request many times.
    Null {
        count: u64,
        #[serde(default)]
        value: Vec<u8>,
    },
    /// Variants of each base item (character substitution, case, bit
    /// flips, usernames).
    Variants {
        variant: VariantKind,
        base: Vec<Vec<u8>>,
        #[serde(skip)]
        index: Index,
    },
    /// A built-in library group (`library::GROUPS`) or an extension's
    /// payload group, named by `group`. The engine fills `items` before the
    /// set is planned (from the library for a built-in id, or by running the
    /// extension's generator with `params`); `group` and `params` are kept
    /// so the set can be shown and continued by name, not by its bytes.
    Library {
        group: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        params: String,
        #[serde(default)]
        items: Vec<Vec<u8>>,
    },
}

fn one() -> u32 {
    1
}

impl Source {
    pub fn len(&self) -> u64 {
        match self {
            Source::List { items } => items.len() as u64,
            Source::Numbers { from, to, step, .. } => {
                let span = (i128::from(*to) - i128::from(*from)).unsigned_abs();
                (span / u128::from((*step).max(1)) + 1).min(u128::from(u64::MAX)) as u64
            }
            Source::Dates { .. } => self.dates().map_or(0, |d| d.len()),
            Source::BruteForce {
                charset,
                min_len,
                max_len,
            } => Brute {
                charset,
                min: *min_len,
                max: *max_len,
            }
            .len(),
            Source::Null { count, .. } => *count,
            Source::Variants {
                variant,
                base,
                index,
            } => Variants {
                kind: variant,
                base,
                index,
            }
            .len(),
            Source::Library { items, .. } => items.len() as u64,
        }
    }

    fn dates(&self) -> Option<Dates<'_>> {
        match self {
            Source::Dates {
                from,
                to,
                step,
                unit,
                format,
            } => Some(Dates {
                from,
                to,
                step: *step,
                unit: *unit,
                format,
            }),
            _ => None,
        }
    }

    /// A short name for the kind of source.
    pub fn kind(&self) -> &'static str {
        match self {
            Source::List { .. } => "list",
            Source::Numbers { .. } => "numbers",
            Source::Dates { .. } => "dates",
            Source::BruteForce { .. } => "brute_force",
            Source::Null { .. } => "null",
            Source::Variants { variant, .. } => variant.name(),
            Source::Library { .. } => "library",
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, i: u64) -> Vec<u8> {
        match self {
            Source::List { items } => items[i as usize].clone(),
            Source::Numbers {
                from,
                to,
                step,
                width,
                hex,
            } => {
                let d = i128::from(i) * i128::from((*step).max(1));
                let n = if to >= from {
                    i128::from(*from) + d
                } else {
                    i128::from(*from) - d
                };
                let digits = if *hex {
                    format!("{:x}", n.unsigned_abs())
                } else {
                    n.unsigned_abs().to_string()
                };
                let sign = if n < 0 { "-" } else { "" };
                let pad = width.saturating_sub(digits.len() + sign.len());
                format!("{sign}{}{digits}", "0".repeat(pad)).into_bytes()
            }
            Source::Dates { .. } => self.dates().map_or_else(Vec::new, |d| d.get(i)),
            Source::BruteForce {
                charset,
                min_len,
                max_len,
            } => Brute {
                charset,
                min: *min_len,
                max: *max_len,
            }
            .get(i),
            Source::Null { value, .. } => value.clone(),
            Source::Variants {
                variant,
                base,
                index,
            } => Variants {
                kind: variant,
                base,
                index,
            }
            .get(i),
            Source::Library { items, .. } => items[i as usize].clone(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        match self {
            Source::List { items } => {
                if items.iter().map(Vec::len).sum::<usize>() > MAX_LIST_BYTES {
                    return Err(Error::invalid(format!(
                        "a payload list holds more than {} MiB",
                        MAX_LIST_BYTES >> 20
                    )));
                }
            }
            Source::Numbers { step, width, .. } => {
                if *step == 0 {
                    return Err(Error::invalid("a number range needs a step of at least 1"));
                }
                if *width > 64 {
                    return Err(Error::invalid("a number width is at most 64"));
                }
            }
            Source::Dates { .. } => {
                if let Some(d) = self.dates() {
                    d.validate()?;
                }
            }
            Source::BruteForce {
                charset,
                min_len,
                max_len,
            } => {
                if charset.len() > crate::generate::MAX_CHARSET * 4 {
                    return Err(Error::invalid("a brute-force character set is too long"));
                }
                Brute {
                    charset,
                    min: *min_len,
                    max: *max_len,
                }
                .validate()?;
            }
            Source::Null { value, .. } => {
                if value.len() > MAX_LIST_BYTES {
                    return Err(Error::invalid("a null payload's value is too long"));
                }
            }
            Source::Variants { variant, base, .. } => {
                variant.validate()?;
                if base.iter().map(Vec::len).sum::<usize>() > MAX_LIST_BYTES {
                    return Err(Error::invalid(format!(
                        "a payload list holds more than {} MiB",
                        MAX_LIST_BYTES >> 20
                    )));
                }
            }
            Source::Library { group, items, .. } => {
                if items.iter().map(Vec::len).sum::<usize>() > MAX_LIST_BYTES {
                    return Err(Error::invalid(format!(
                        "a payload list holds more than {} MiB",
                        MAX_LIST_BYTES >> 20
                    )));
                }
                if group.is_empty() {
                    return Err(Error::invalid("a library payload source needs a group"));
                }
            }
        }
        Ok(())
    }
}

/// A change applied to each payload before it is inserted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Processor {
    /// Percent-encode every byte except `A-Z a-z 0-9 - . _ ~`.
    UrlEncode,
    /// Percent-encode every byte.
    UrlEncodeAll,
    /// Percent-encode only these bytes (empty: [`URL_KEY_CHARS`] and
    /// every byte that is not printable ASCII).
    UrlEncodeChars(Vec<u8>),
    /// `%XX` back to bytes.
    UrlDecode,
    /// Standard base64 with padding.
    Base64,
    /// URL-safe base64 without padding.
    Base64Url,
    /// Base64 (standard or URL-safe, padded or not) back to bytes; a payload
    /// that is not base64 is skipped.
    Base64Decode,
    /// Lower-case hex.
    Hex,
    /// `& < > " '` as HTML entities.
    HtmlEncode,
    /// HTML entities back to characters.
    HtmlDecode,
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    /// ASCII letters to upper case.
    Upper,
    /// ASCII letters to lower case.
    Lower,
    /// First letter upper, the rest lower.
    Capitalize,
    /// First letter upper, the rest as it is.
    FirstUpper,
    /// Every word's first letter upper, the rest lower.
    Title,
    /// Upper and lower case swapped.
    SwapCase,
    /// The bytes in reverse order.
    Reverse,
    /// A SHA-2 hash as lower-case hex.
    Hash(HashAlg),
    /// Every match of a regular expression replaced (`$1` names a group).
    Replace {
        pattern: String,
        replacement: Vec<u8>,
        #[serde(skip)]
        re: LazyRegex,
    },
    /// Leave out (do not send) a payload that matches the expression.
    SkipIf {
        pattern: String,
        #[serde(skip)]
        re: LazyRegex,
    },
}

/// Bytes `url_chars:` encodes when given none: the ones that end or
/// change a URL, query or form value.
pub const URL_KEY_CHARS: &[u8] = b" !\"#$%&'()*+,/:;<=>?@[\\]^`{|}";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlg {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlg::Sha224 => "sha224",
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha384 => "sha384",
            HashAlg::Sha512 => "sha512",
        }
    }

    fn parse(s: &str) -> Result<Self, Error> {
        Ok(match s.to_ascii_lowercase().replace('-', "").as_str() {
            "sha224" => HashAlg::Sha224,
            "sha256" => HashAlg::Sha256,
            "sha384" => HashAlg::Sha384,
            "sha512" => HashAlg::Sha512,
            "md5" | "sha1" => {
                return Err(Error::invalid(format!(
                    "{s} is not available (no MD5 or SHA-1 implementation is approved); use sha224, sha256, sha384 or sha512"
                )));
            }
            _ => {
                return Err(Error::invalid(format!(
                    "unknown hash {s:?}; use sha224, sha256, sha384 or sha512"
                )));
            }
        })
    }

    fn digest(self, p: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            HashAlg::Sha224 => sha2::Sha224::digest(p).to_vec(),
            HashAlg::Sha256 => sha2::Sha256::digest(p).to_vec(),
            HashAlg::Sha384 => sha2::Sha384::digest(p).to_vec(),
            HashAlg::Sha512 => sha2::Sha512::digest(p).to_vec(),
        }
    }
}

/// A regular expression compiled on first use (`regex::bytes`, 1 MiB size
/// limit). Two are equal when their patterns are (the pattern sits beside
/// it).
#[derive(Debug, Clone, Default)]
pub struct LazyRegex(std::sync::OnceLock<Option<regex::bytes::Regex>>);

impl PartialEq for LazyRegex {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for LazyRegex {}

impl LazyRegex {
    fn build(pattern: &str) -> Result<regex::bytes::Regex, Error> {
        if pattern.is_empty() {
            return Err(Error::invalid(
                "a processor's regular expression cannot be empty",
            ));
        }
        regex::bytes::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| Error::invalid(format!("processor pattern {pattern:?}: {e}")))
    }

    fn get(&self, pattern: &str) -> Option<&regex::bytes::Regex> {
        self.0.get_or_init(|| Self::build(pattern).ok()).as_ref()
    }
}

/// A processor's label lists: what [`Processor::parse`] reads, for help texts.
pub const PROCESSOR_HELP: &str = "url, url_all, url_chars:CHARS (empty: URL key characters), url_decode, base64, base64url, base64_decode, hex, html, html_decode, upper, lower, capitalize, first_upper, title, swap_case, reverse, hash:sha256 (sha224, sha384, sha512), prefix:TEXT, suffix:TEXT, replace:/REGEX/REPLACEMENT/ (any delimiter), skip:REGEX";

impl Processor {
    /// The forms in [`PROCESSOR_HELP`].
    pub fn parse(s: &str) -> Result<Self, Error> {
        Ok(match s.split_once(':') {
            Some(("prefix", v)) => Processor::Prefix(v.as_bytes().to_vec()),
            Some(("suffix", v)) => Processor::Suffix(v.as_bytes().to_vec()),
            Some(("url_chars", v)) => Processor::UrlEncodeChars(v.as_bytes().to_vec()),
            Some(("hash", v)) => Processor::Hash(HashAlg::parse(v)?),
            Some(("skip", v)) => {
                LazyRegex::build(v)?;
                Processor::SkipIf {
                    pattern: v.to_string(),
                    re: LazyRegex::default(),
                }
            }
            Some(("replace", v)) => {
                let bad = || {
                    Error::invalid(format!(
                        "bad replace {v:?}: use replace:/REGEX/REPLACEMENT/ (any delimiter)"
                    ))
                };
                let mut chars = v.chars();
                let d = chars.next().ok_or_else(bad)?;
                let rest = chars.as_str();
                let (pattern, repl) = rest.split_once(d).ok_or_else(bad)?;
                let repl = repl.strip_suffix(d).unwrap_or(repl);
                if repl.contains(d) {
                    return Err(bad());
                }
                LazyRegex::build(pattern)?;
                Processor::Replace {
                    pattern: pattern.to_string(),
                    replacement: repl.as_bytes().to_vec(),
                    re: LazyRegex::default(),
                }
            }
            _ => match s.trim() {
                "url" | "url_encode" => Processor::UrlEncode,
                "url_all" | "url_encode_all" => Processor::UrlEncodeAll,
                "url_chars" => Processor::UrlEncodeChars(Vec::new()),
                "url_decode" => Processor::UrlDecode,
                "base64" => Processor::Base64,
                "base64url" | "base64_url" => Processor::Base64Url,
                "base64_decode" => Processor::Base64Decode,
                "hex" => Processor::Hex,
                "html" | "html_encode" => Processor::HtmlEncode,
                "html_decode" => Processor::HtmlDecode,
                "upper" => Processor::Upper,
                "lower" => Processor::Lower,
                "capitalize" => Processor::Capitalize,
                "first_upper" => Processor::FirstUpper,
                "title" => Processor::Title,
                "swap_case" | "swap" => Processor::SwapCase,
                "reverse" => Processor::Reverse,
                "sha224" | "sha256" | "sha384" | "sha512" | "md5" | "sha1" => {
                    Processor::Hash(HashAlg::parse(s.trim())?)
                }
                _ => {
                    return Err(Error::invalid(format!(
                        "unknown processor {s:?}; use {PROCESSOR_HELP}"
                    )));
                }
            },
        })
    }

    /// The form [`Processor::parse`] reads.
    pub fn label(&self) -> String {
        let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
        match self {
            Processor::UrlEncode => "url".into(),
            Processor::UrlEncodeAll => "url_all".into(),
            Processor::UrlEncodeChars(v) => format!("url_chars:{}", text(v)),
            Processor::UrlDecode => "url_decode".into(),
            Processor::Base64 => "base64".into(),
            Processor::Base64Url => "base64url".into(),
            Processor::Base64Decode => "base64_decode".into(),
            Processor::Hex => "hex".into(),
            Processor::HtmlEncode => "html".into(),
            Processor::HtmlDecode => "html_decode".into(),
            Processor::Upper => "upper".into(),
            Processor::Lower => "lower".into(),
            Processor::Capitalize => "capitalize".into(),
            Processor::FirstUpper => "first_upper".into(),
            Processor::Title => "title".into(),
            Processor::SwapCase => "swap_case".into(),
            Processor::Reverse => "reverse".into(),
            Processor::Hash(a) => format!("hash:{}", a.as_str()),
            Processor::Prefix(v) => format!("prefix:{}", text(v)),
            Processor::Suffix(v) => format!("suffix:{}", text(v)),
            Processor::SkipIf { pattern, .. } => format!("skip:{pattern}"),
            Processor::Replace {
                pattern,
                replacement,
                ..
            } => {
                let repl = text(replacement);
                let d = ['/', '|', '#', '~', '!', ',', '%', '@']
                    .into_iter()
                    .find(|d| !pattern.contains(*d) && !repl.contains(*d))
                    .unwrap_or('\u{1f}');
                format!("replace:{d}{pattern}{d}{repl}{d}")
            }
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Processor::Replace { pattern, .. } | Processor::SkipIf { pattern, .. } => {
                LazyRegex::build(pattern).map(|_| ())
            }
            _ => Ok(()),
        }
    }

    /// The processed payload, or why it is left out (not sent).
    pub fn apply(&self, p: Vec<u8>) -> Result<Vec<u8>, String> {
        use crate::generate::CaseMode;
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let pct = |p: Vec<u8>, encode: &dyn Fn(u8) -> bool| {
            let mut out = Vec::with_capacity(p.len() * 3);
            for b in p {
                if encode(b) {
                    out.extend([b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                } else {
                    out.push(b);
                }
            }
            out
        };
        Ok(match self {
            Processor::UrlEncode => pct(p, &|b| {
                !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
            }),
            Processor::UrlEncodeAll => pct(p, &|_| true),
            Processor::UrlEncodeChars(chars) => {
                if chars.is_empty() {
                    pct(p, &|b| {
                        URL_KEY_CHARS.contains(&b) || !(0x21..0x7f).contains(&b)
                    })
                } else {
                    pct(p, &|b| chars.contains(&b))
                }
            }
            Processor::UrlDecode => oxytalon_codec::text::url_decode(&p).bytes,
            Processor::Base64 => base64(&p).into_bytes(),
            Processor::Base64Url => oxytalon_codec::text::base64_encode(&p, true),
            Processor::Base64Decode => {
                let url = p.iter().any(|b| matches!(b, b'-' | b'_'));
                oxytalon_codec::text::base64_decode(&p, url)
                    .map_err(|e| format!("base64_decode: {}", e.message))?
                    .bytes
            }
            Processor::Hex => p
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect(),
            Processor::HtmlEncode => oxytalon_codec::text::html_encode(&p),
            Processor::HtmlDecode => oxytalon_codec::text::html_decode(&p).bytes,
            Processor::Prefix(v) => [v.as_slice(), &p].concat(),
            Processor::Suffix(v) => [p.as_slice(), v].concat(),
            Processor::Upper => p.to_ascii_uppercase(),
            Processor::Lower => p.to_ascii_lowercase(),
            Processor::Capitalize => CaseMode::Capitalize.apply(&p),
            Processor::FirstUpper => CaseMode::FirstUpper.apply(&p),
            Processor::Title => CaseMode::Title.apply(&p),
            Processor::SwapCase => CaseMode::Swap.apply(&p),
            Processor::Reverse => p.into_iter().rev().collect(),
            Processor::Hash(a) => a
                .digest(&p)
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect(),
            Processor::Replace {
                pattern,
                replacement,
                re,
            } => match re.get(pattern) {
                Some(re) => re.replace_all(&p, replacement.as_slice()).into_owned(),
                None => return Err(format!("bad replace pattern {pattern:?}")),
            },
            Processor::SkipIf { pattern, re } => match re.get(pattern) {
                Some(re) if re.is_match(&p) => {
                    return Err(format!("skipped: the payload matches {pattern:?}"));
                }
                Some(_) => p,
                None => return Err(format!("bad skip pattern {pattern:?}")),
            },
        })
    }
}

pub fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Payload sources read in order, with processors applied to each payload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PayloadSet {
    pub sources: Vec<Source>,
    #[serde(default)]
    pub processors: Vec<Processor>,
}

impl PayloadSet {
    pub fn list<I: IntoIterator<Item = Vec<u8>>>(items: I) -> Self {
        Self {
            sources: vec![Source::List {
                items: items.into_iter().collect(),
            }],
            processors: Vec::new(),
        }
    }

    /// The number of payloads, saturating.
    pub fn len(&self) -> u64 {
        self.sources
            .iter()
            .fold(0u64, |n, s| n.saturating_add(s.len()))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn validate(&self) -> Result<(), Error> {
        for s in &self.sources {
            s.validate()?;
        }
        for p in &self.processors {
            p.validate()?;
        }
        if self.len() > MAX_SET_LEN {
            return Err(Error::invalid(format!(
                "a payload set holds at most {MAX_SET_LEN} payloads"
            )));
        }
        Ok(())
    }

    /// Payload `i` before processing. Panics when `i >= len()`.
    pub fn raw(&self, mut i: u64) -> Vec<u8> {
        for s in &self.sources {
            let n = s.len();
            if i < n {
                return s.get(i);
            }
            i -= n;
        }
        panic!("payload index out of range")
    }

    /// Payload `i`, processed, or why a processor left it out. Panics when
    /// `i >= len()`.
    pub fn get(&self, i: u64) -> Result<Vec<u8>, String> {
        self.process(self.raw(i))
    }

    /// Run this set's processors over already-rendered bytes. Used by a
    /// "copy other payload" set, whose bytes come from another point rather
    /// than from a source of its own. `Err` names the processor that left it
    /// out (`skip:` or a failing step).
    pub fn process(&self, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
        self.processors.iter().try_fold(bytes, |p, f| f.apply(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_ranges() {
        let s = |from, to, step, width, hex| Source::Numbers {
            from,
            to,
            step,
            width,
            hex,
        };
        let all = |src: Source| {
            let set = PayloadSet {
                sources: vec![src],
                processors: vec![],
            };
            (0..set.len())
                .map(|i| String::from_utf8(set.get(i).unwrap()).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(all(s(1, 5, 2, 0, false)), ["1", "3", "5"]);
        assert_eq!(all(s(1, 6, 2, 0, false)), ["1", "3", "5"]);
        assert_eq!(all(s(3, 1, 1, 0, false)), ["3", "2", "1"]);
        assert_eq!(all(s(-1, 1, 1, 3, false)), ["-01", "000", "001"]);
        assert_eq!(all(s(9, 11, 1, 2, true)), ["09", "0a", "0b"]);
        assert_eq!(s(0, 999_999, 1, 0, false).len(), 1_000_000);
        assert_eq!(s(i64::MIN, i64::MAX, 1, 0, false).len(), u64::MAX);
        assert!(s(1, 2, 0, 0, false).validate().is_err());
    }

    #[test]
    fn sets_chain_sources_and_process() {
        let set = PayloadSet {
            sources: vec![
                Source::List {
                    items: vec![b"a b".to_vec(), b"<x>".to_vec()],
                },
                Source::Numbers {
                    from: 7,
                    to: 7,
                    step: 1,
                    width: 0,
                    hex: false,
                },
            ],
            processors: vec![
                Processor::Upper,
                Processor::UrlEncode,
                Processor::Prefix(b"p=".to_vec()),
            ],
        };
        assert_eq!(set.len(), 3);
        assert_eq!(set.get(0).unwrap(), b"p=A%20B");
        assert_eq!(set.get(1).unwrap(), b"p=%3CX%3E");
        assert_eq!(set.get(2).unwrap(), b"p=7");
    }

    #[test]
    fn processors() {
        let p = |p: Processor, s: &[u8]| p.apply(s.to_vec()).unwrap();
        assert_eq!(p(Processor::UrlEncodeAll, b"a-"), b"%61%2D");
        assert_eq!(p(Processor::UrlEncode, b"a-._~/\xff"), b"a-._~%2F%FF");
        assert_eq!(p(Processor::Base64, b""), b"");
        assert_eq!(p(Processor::Base64, b"f"), b"Zg==");
        assert_eq!(p(Processor::Base64, b"fo"), b"Zm8=");
        assert_eq!(p(Processor::Base64, b"foobar"), b"Zm9vYmFy");
        assert_eq!(p(Processor::Hex, b"\x00\xffA"), b"00ff41");
        assert_eq!(p(Processor::Suffix(b"!".to_vec()), b"x"), b"x!");
        assert_eq!(p(Processor::Lower, b"AbC\xc3"), b"abc\xc3");
        for s in [
            "url",
            "url_all",
            "base64",
            "hex",
            "upper",
            "lower",
            "prefix:a:b",
            "suffix:",
        ] {
            assert_eq!(Processor::parse(s).unwrap().label(), s);
        }
        assert!(Processor::parse("rot13").is_err());
        // Serialised form, as stored in a job's configuration.
        assert_eq!(
            serde_json::to_string(&Processor::Prefix(b"x".to_vec())).unwrap(),
            r#"{"type":"prefix","value":[120]}"#
        );
    }

    #[test]
    fn more_processors() {
        let p = |s: &str, v: &[u8]| Processor::parse(s).unwrap().apply(v.to_vec());
        assert_eq!(p("url_chars:<>", b"<a b>").unwrap(), b"%3Ca b%3E");
        assert_eq!(p("url_chars", b"a b&c=d\xff").unwrap(), b"a%20b%26c%3Dd%FF");
        assert_eq!(p("url_decode", b"a%20b%zz").unwrap(), b"a b%zz");
        assert_eq!(p("base64url", b"\xfb\xff").unwrap(), b"-_8");
        assert_eq!(p("base64_decode", b"Zm9v").unwrap(), b"foo");
        assert!(p("base64_decode", b"!!").is_err());
        assert_eq!(
            p("html", b"<a href='x'>&").unwrap(),
            b"&lt;a href=&#x27;x&#x27;&gt;&amp;"
        );
        assert_eq!(p("html_decode", b"&lt;b&gt;").unwrap(), b"<b>");
        assert_eq!(p("capitalize", b"aDMIN").unwrap(), b"Admin");
        assert_eq!(p("first_upper", b"aDMIN").unwrap(), b"ADMIN");
        assert_eq!(
            p("title", b"john o'neil-smith").unwrap(),
            b"John O'Neil-Smith"
        );
        assert_eq!(p("swap_case", b"aB1").unwrap(), b"Ab1");
        assert_eq!(p("reverse", b"abc").unwrap(), b"cba");
        assert_eq!(
            p("hash:sha256", b"abc").unwrap(),
            b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(p("sha224", b"").unwrap().len(), 56);
        assert!(
            Processor::parse("md5")
                .unwrap_err()
                .message
                .contains("not available")
        );
        assert_eq!(p("replace:/(\\d+)/<$1>/", b"a1b22").unwrap(), b"a<1>b<22>");
        assert_eq!(p("replace:|a/b|c|", b"xa/b").unwrap(), b"xc");
        assert!(Processor::parse("replace:/(/x/").is_err());
        assert!(Processor::parse("replace:/a/b/c/").is_err());
        assert_eq!(p("skip:^admin$", b"root").unwrap(), b"root");
        assert!(p("skip:^admin$", b"admin").unwrap_err().contains("skipped"));
        for s in [
            "url_chars:<>",
            "url_decode",
            "base64url",
            "base64_decode",
            "html",
            "html_decode",
            "capitalize",
            "first_upper",
            "title",
            "swap_case",
            "reverse",
            "hash:sha512",
            "replace:/a/b/",
            "replace:|a/b|c|",
            "skip:x+",
        ] {
            let parsed = Processor::parse(s).unwrap();
            assert_eq!(parsed.label(), s);
            // Stored jobs read back to the same processor.
            let json = serde_json::to_string(&parsed).unwrap();
            let back: Processor = serde_json::from_str(&json).unwrap();
            assert_eq!(back.apply(b"a/b".to_vec()), parsed.apply(b"a/b".to_vec()));
        }
    }

    #[test]
    fn generated_sources_and_skips() {
        let set = PayloadSet {
            sources: vec![
                Source::Null {
                    count: 2,
                    value: Vec::new(),
                },
                Source::BruteForce {
                    charset: b"ab".to_vec(),
                    min_len: 1,
                    max_len: 1,
                },
                Source::Dates {
                    from: "2024-01-30".into(),
                    to: "2024-02-01".into(),
                    step: 2,
                    unit: DateUnit::Day,
                    format: "%d%m".into(),
                },
                Source::Variants {
                    variant: VariantKind::Case { modes: vec![] },
                    base: vec![b"Ab".to_vec()],
                    index: Index::default(),
                },
            ],
            processors: vec![Processor::parse("skip:^b").unwrap()],
        };
        set.validate().unwrap();
        let all: Vec<Result<String, String>> = (0..set.len())
            .map(|i| set.get(i).map(|b| String::from_utf8(b).unwrap()))
            .collect();
        let ok: Vec<&str> = all.iter().filter_map(|r| r.as_deref().ok()).collect();
        assert_eq!(ok, ["", "", "a", "3001", "0102", "Ab", "ab", "AB", "aB"]);
        assert_eq!(all.iter().filter(|r| r.is_err()).count(), 1);
        // Stored with a job and read back.
        let json = serde_json::to_string(&set).unwrap();
        let back: PayloadSet = serde_json::from_str(&json).unwrap();
        assert_eq!(back, set);
        assert_eq!(back.len(), set.len());
        assert!(
            PayloadSet {
                sources: vec![Source::BruteForce {
                    charset: b"0123456789abcdef".to_vec(),
                    min_len: 1,
                    max_len: 8,
                }],
                processors: vec![],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn library_source_reads_its_filled_items() {
        // A library source carries the items the engine filled in (so a
        // continue or an agent approval reproduces the same bytes).
        let s = Source::Library {
            group: "xss".into(),
            params: String::new(),
            items: vec![b"<script>".to_vec(), b"' OR 1=1".to_vec()],
        };
        assert_eq!(s.kind(), "library");
        assert_eq!(s.len(), 2);
        assert_eq!(s.get(1), b"' OR 1=1".to_vec());
        s.validate().unwrap();
        // An empty group is refused even once items are present.
        assert!(
            Source::Library {
                group: String::new(),
                params: String::new(),
                items: vec![b"x".to_vec()],
            }
            .validate()
            .is_err()
        );
    }
}
