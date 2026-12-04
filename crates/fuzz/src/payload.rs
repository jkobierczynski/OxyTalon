//! Payloads: where they come from and how they are processed.
//!
//! A [`PayloadSet`] is one or more [`Source`]s, read in order, with
//! [`Processor`]s applied to each payload in order. Sets are random access
//! (`get(i)`), so a number range of a million values costs nothing until
//! a request needs one. Lists from files are read by the client and sent as
//! inline lists: the daemon never reads files a caller names.

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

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
}

impl Source {
    pub fn len(&self) -> u64 {
        match self {
            Source::List { items } => items.len() as u64,
            Source::Numbers { from, to, step, .. } => {
                let span = (i128::from(*to) - i128::from(*from)).unsigned_abs();
                (span / u128::from((*step).max(1)) + 1).min(u128::from(u64::MAX)) as u64
            }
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
    /// Standard base64 with padding.
    Base64,
    /// Lower-case hex.
    Hex,
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    /// ASCII letters to upper case.
    Upper,
    /// ASCII letters to lower case.
    Lower,
}

impl Processor {
    /// `url`, `url_all`, `base64`, `hex`, `upper`, `lower`, `prefix:TEXT`,
    /// `suffix:TEXT`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        Ok(match s.split_once(':') {
            Some(("prefix", v)) => Processor::Prefix(v.as_bytes().to_vec()),
            Some(("suffix", v)) => Processor::Suffix(v.as_bytes().to_vec()),
            _ => match s {
                "url" | "url_encode" => Processor::UrlEncode,
                "url_all" | "url_encode_all" => Processor::UrlEncodeAll,
                "base64" => Processor::Base64,
                "hex" => Processor::Hex,
                "upper" => Processor::Upper,
                "lower" => Processor::Lower,
                _ => {
                    return Err(Error::invalid(format!(
                        "unknown processor {s:?}; use url, url_all, base64, hex, upper, lower, prefix:TEXT or suffix:TEXT"
                    )));
                }
            },
        })
    }

    /// The form [`Processor::parse`] reads.
    pub fn label(&self) -> String {
        match self {
            Processor::UrlEncode => "url".into(),
            Processor::UrlEncodeAll => "url_all".into(),
            Processor::Base64 => "base64".into(),
            Processor::Hex => "hex".into(),
            Processor::Upper => "upper".into(),
            Processor::Lower => "lower".into(),
            Processor::Prefix(v) => format!("prefix:{}", String::from_utf8_lossy(v)),
            Processor::Suffix(v) => format!("suffix:{}", String::from_utf8_lossy(v)),
        }
    }

    pub fn apply(&self, p: Vec<u8>) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        match self {
            Processor::UrlEncode | Processor::UrlEncodeAll => {
                let all = matches!(self, Processor::UrlEncodeAll);
                let mut out = Vec::with_capacity(p.len() * 3);
                for b in p {
                    if !all && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
                    {
                        out.push(b);
                    } else {
                        out.extend([b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                    }
                }
                out
            }
            Processor::Base64 => base64(&p).into_bytes(),
            Processor::Hex => p
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect(),
            Processor::Prefix(v) => [v.as_slice(), &p].concat(),
            Processor::Suffix(v) => [p.as_slice(), v].concat(),
            Processor::Upper => p.to_ascii_uppercase(),
            Processor::Lower => p.to_ascii_lowercase(),
        }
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
        if self.len() > MAX_SET_LEN {
            return Err(Error::invalid(format!(
                "a payload set holds at most {MAX_SET_LEN} payloads"
            )));
        }
        Ok(())
    }

    /// Payload `i`, processed. Panics when `i >= len()`.
    pub fn get(&self, mut i: u64) -> Vec<u8> {
        for s in &self.sources {
            let n = s.len();
            if i < n {
                return self.processors.iter().fold(s.get(i), |p, f| f.apply(p));
            }
            i -= n;
        }
        panic!("payload index out of range")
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
                .map(|i| String::from_utf8(set.get(i)).unwrap())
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
        assert_eq!(set.get(0), b"p=A%20B");
        assert_eq!(set.get(1), b"p=%3CX%3E");
        assert_eq!(set.get(2), b"p=7");
    }

    #[test]
    fn processors() {
        let p = |p: Processor, s: &[u8]| p.apply(s.to_vec());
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
}
