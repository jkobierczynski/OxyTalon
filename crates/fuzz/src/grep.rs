//! Looking at responses: grep matches and extracts, word and line counts.

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// Longest extract kept per match.
pub const MAX_EXTRACT: usize = 200;
/// Most grep rules per job.
pub const MAX_GREPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GrepKind {
    /// Case-insensitive (ASCII) substring.
    #[default]
    Literal,
    /// A regular expression on the bytes (`regex::bytes`, linear time).
    /// With a capture group, the extract is the first group.
    Regex,
}

/// One rule, as configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grep {
    pub kind: GrepKind,
    pub pattern: String,
}

/// Recursive grep ("payload chaining"): the first request uses `seed`, and
/// each next request's payload is the grep extract of the previous response.
/// The chain runs one request at a time (each depends on the one before) and
/// ends when the extract is empty, unchanged from the value just used, or the
/// request cap is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveGrep {
    /// The rule whose extract becomes the next request's payload.
    pub grep: Grep,
    /// The first request's payload.
    #[serde(default)]
    pub seed: Vec<u8>,
}

/// A compiled rule.
#[derive(Debug, Clone)]
pub struct Matcher {
    rule: Grep,
    regex: Option<regex::bytes::Regex>,
}

impl Grep {
    pub fn compile(&self) -> Result<Matcher, Error> {
        if self.pattern.is_empty() {
            return Err(Error::invalid("a grep pattern cannot be empty"));
        }
        let regex = match self.kind {
            GrepKind::Literal => None,
            GrepKind::Regex => Some(
                regex::bytes::RegexBuilder::new(&self.pattern)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| Error::invalid(format!("grep pattern: {e}")))?,
            ),
        };
        Ok(Matcher {
            rule: self.clone(),
            regex,
        })
    }
}

impl Matcher {
    /// The first match in `hay` (the extract: the first capture group if the
    /// pattern has one), cut at [`MAX_EXTRACT`] bytes, as lossy text.
    pub fn find(&self, hay: &[u8]) -> Option<String> {
        let m: &[u8] = match &self.regex {
            Some(re) => {
                let c = re.captures(hay)?;
                c.get(1).or_else(|| c.get(0))?.as_bytes()
            }
            None => {
                let needle = self.rule.pattern.as_bytes();
                let at = hay
                    .windows(needle.len())
                    .position(|w| w.eq_ignore_ascii_case(needle))?;
                &hay[at..at + needle.len()]
            }
        };
        Some(String::from_utf8_lossy(&m[..m.len().min(MAX_EXTRACT)]).into_owned())
    }

    pub fn rule(&self) -> &Grep {
        &self.rule
    }
}

/// Runs of non-whitespace bytes.
pub fn count_words(b: &[u8]) -> u64 {
    b.split(|c| c.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
        .count() as u64
}

/// Line feeds, plus one for a last line without one (0 for no bytes).
pub fn count_lines(b: &[u8]) -> u64 {
    if b.is_empty() {
        return 0;
    }
    let n = b.iter().filter(|c| **c == b'\n').count() as u64;
    n + u64::from(!b.ends_with(b"\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_regex() {
        let lit = Grep {
            kind: GrepKind::Literal,
            pattern: "ERROR".into(),
        }
        .compile()
        .unwrap();
        assert_eq!(lit.find(b"an error here"), Some("error".into()));
        assert_eq!(lit.find(b"fine"), None);
        let re = Grep {
            kind: GrepKind::Regex,
            pattern: r"token=([a-f0-9]+)".into(),
        }
        .compile()
        .unwrap();
        assert_eq!(re.find(b"x token=abc123 y"), Some("abc123".into()));
        let whole = Grep {
            kind: GrepKind::Regex,
            pattern: r"\d{3}".into(),
        }
        .compile()
        .unwrap();
        assert_eq!(whole.find(b"code 4041"), Some("404".into()));
        let long = Grep {
            kind: GrepKind::Regex,
            pattern: "a+".into(),
        }
        .compile()
        .unwrap();
        assert_eq!(long.find(&[b'a'; 1000]).unwrap().len(), MAX_EXTRACT);
        assert!(
            Grep {
                kind: GrepKind::Regex,
                pattern: "(".into()
            }
            .compile()
            .is_err()
        );
    }

    #[test]
    fn recursive_grep_round_trips() {
        let r = RecursiveGrep {
            grep: Grep {
                kind: GrepKind::Regex,
                pattern: r#"next=([^"&]+)"#.into(),
            },
            seed: b"start".to_vec(),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<RecursiveGrep>(&json).unwrap(), r);
        // The rule compiles and its extract is what the chain would reuse.
        let m = r.grep.compile().unwrap();
        assert_eq!(
            m.find(b"<a href=\"?next=page2&x=1\">"),
            Some("page2".into())
        );
    }

    #[test]
    fn counts() {
        assert_eq!(count_words(b""), 0);
        assert_eq!(count_words(b"  a bb\n\tc "), 3);
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"x"), 1);
        assert_eq!(count_lines(b"x\n"), 1);
        assert_eq!(count_lines(b"x\ny"), 2);
    }
}
