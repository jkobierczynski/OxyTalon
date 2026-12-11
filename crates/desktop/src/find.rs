//! Finding text in a message, window-free: the hits of a search in the
//! bytes of one request or response (the editors' Find bar).

use std::ops::Range;

/// At most this many hits are kept per message.
pub const MAX_HITS: usize = 10_000;

/// A search: the text, and whether it is a regular expression and
/// case-sensitive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Search {
    pub text: String,
    pub regex: bool,
    pub case: bool,
}

impl Search {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// The regular expression this search runs, in Rust `regex` syntax:
    /// the text escaped unless it is one, `(?i)` unless case-sensitive.
    pub fn pattern(&self) -> String {
        let body = if self.regex {
            self.text.clone()
        } else {
            regex::escape(&self.text)
        };
        if self.case {
            body
        } else {
            format!("(?i){body}")
        }
    }
}

/// The byte ranges of `hay` the search matches, at most [`MAX_HITS`], in
/// order and not overlapping. Empty matches are skipped. A regular
/// expression that does not compile is an error to show.
pub fn hits(hay: &[u8], s: &Search) -> Result<Vec<Range<usize>>, String> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let re = regex::bytes::RegexBuilder::new(&s.pattern())
        .size_limit(1 << 20)
        .build()
        .map_err(|e| match e {
            regex::Error::Syntax(m) => m.lines().last().unwrap_or("invalid regex").to_string(),
            other => other.to_string(),
        })?;
    Ok(re
        .find_iter(hay)
        .filter(|m| !m.is_empty())
        .take(MAX_HITS)
        .map(|m| m.range())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(text: &str, regex: bool, case: bool) -> Search {
        Search {
            text: text.into(),
            regex,
            case,
        }
    }

    #[test]
    fn hits_follow_case_and_regex() {
        let hay = b"Token=abc; token=DEF\r\nX: a.c";
        assert_eq!(
            hits(hay, &s("token", false, false)).unwrap(),
            vec![0..5, 11..16]
        );
        assert_eq!(hits(hay, &s("token", false, true)).unwrap(), vec![11..16]);
        // A plain search treats regex characters literally.
        assert_eq!(hits(hay, &s("a.c", false, false)).unwrap(), vec![25..28]);
        assert_eq!(
            hits(hay, &s("a.c", true, false)).unwrap(),
            vec![6..9, 25..28]
        );
        assert_eq!(
            hits(hay, &s(r"=\w+", true, true)).unwrap(),
            vec![5..9, 16..20]
        );
        // Empty matches are skipped, an empty search finds nothing.
        assert_eq!(
            hits(hay, &s("x*", true, true)).unwrap(),
            Vec::<Range<usize>>::new()
        );
        assert!(hits(hay, &s("", false, false)).unwrap().is_empty());
        assert!(hits(hay, &s("(", true, false)).is_err());
        // Bytes that are not UTF-8 are searched too.
        assert_eq!(
            hits(b"\xff\xfeab", &s("ab", false, false)).unwrap(),
            vec![2..4]
        );
    }

    #[test]
    fn hits_are_capped() {
        let hay = vec![b'a'; MAX_HITS + 50];
        assert_eq!(hits(&hay, &s("a", false, true)).unwrap().len(), MAX_HITS);
    }
}
