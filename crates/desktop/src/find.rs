//! Finding text in flows, window-free: the hits of a search in one message
//! (the editors' Find bar) and the History match bar's search, turned into
//! the flow query language so the daemon matches it across every flow.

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

/// Where the History match bar looks in each flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Where {
    /// Response headers or body.
    #[default]
    Response,
    ResponseBody,
    ResponseHeaders,
    /// Request headers or body.
    Request,
    RequestBody,
    RequestHeaders,
    /// Any head or body, either side.
    Anywhere,
}

impl Where {
    pub const ALL: [Where; 7] = [
        Where::Response,
        Where::ResponseBody,
        Where::ResponseHeaders,
        Where::Request,
        Where::RequestBody,
        Where::RequestHeaders,
        Where::Anywhere,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Where::Response => "Response",
            Where::ResponseBody => "Response body",
            Where::ResponseHeaders => "Response headers",
            Where::Request => "Request",
            Where::RequestBody => "Request body",
            Where::RequestHeaders => "Request headers",
            Where::Anywhere => "Request or response",
        }
    }

    /// Whether it searches the request.
    pub fn request(self) -> bool {
        self.fields().iter().any(|f| f.starts_with("req."))
    }

    /// Whether it searches the response.
    pub fn response(self) -> bool {
        self.fields().iter().any(|f| f.starts_with("resp."))
    }

    /// The query fields searched (heads include the start line).
    fn fields(self) -> &'static [&'static str] {
        match self {
            Where::Response => &["resp.head", "resp.body"],
            Where::ResponseBody => &["resp.body"],
            Where::ResponseHeaders => &["resp.head"],
            Where::Request => &["req.head", "req.body"],
            Where::RequestBody => &["req.body"],
            Where::RequestHeaders => &["req.head"],
            Where::Anywhere => &["req.head", "req.body", "resp.head", "resp.body"],
        }
    }
}

/// The flow query that selects flows where `s` matches in `w`, or `None`
/// for an empty search. A plain case-insensitive search is `~` (which the
/// full-text index can narrow); a case-sensitive one or a regular
/// expression is `~~` with [`Search::pattern`]. Bodies are matched decoded
/// by the daemon.
pub fn query(s: &Search, w: Where) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let atom = |field: &str| {
        if !s.regex && !s.case {
            // `quoted`: backslash escapes the next character.
            let v = s.text.replace('\\', "\\\\").replace('"', "\\\"");
            format!("{field}~\"{v}\"")
        } else {
            // `quoted_raw`: verbatim, a quote doubled.
            let v = s.pattern().replace('"', "\"\"");
            format!("{field}~~\"{v}\"")
        }
    };
    let atoms: Vec<String> = w.fields().iter().map(|f| atom(f)).collect();
    Some(if atoms.len() == 1 {
        atoms.into_iter().next().unwrap_or_default()
    } else {
        format!("({})", atoms.join(" OR "))
    })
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

    #[test]
    fn queries_parse_and_quote_their_text() {
        assert_eq!(query(&s("", false, false), Where::Response), None);
        assert_eq!(
            query(&s("api_key", false, false), Where::ResponseBody).unwrap(),
            r#"resp.body~"api_key""#
        );
        assert_eq!(
            query(&s(r#"say "hi" \o/"#, false, false), Where::RequestHeaders).unwrap(),
            r#"req.head~"say \"hi\" \\o/""#
        );
        assert_eq!(
            query(&s("a.b", false, true), Where::Response).unwrap(),
            r#"(resp.head~~"a\.b" OR resp.body~~"a\.b")"#
        );
        assert_eq!(
            query(&s(r#""id":\s*\d+"#, true, false), Where::ResponseBody).unwrap(),
            r#"resp.body~~"(?i)""id"":\s*\d+""#
        );
        assert_eq!(
            query(&s("x", false, false), Where::Anywhere).unwrap(),
            r#"(req.head~"x" OR req.body~"x" OR resp.head~"x" OR resp.body~"x")"#
        );
    }

    #[test]
    fn every_query_is_one_the_daemon_parses() {
        let texts = [
            r#"a "quoted" \ word"#,
            r"\d+(\.\d+)?",
            "(",
            "AND OR NOT",
            "é ü",
        ];
        for text in texts {
            for regex in [false, true] {
                for case in [false, true] {
                    for w in Where::ALL {
                        let search = s(text, regex, case);
                        if regex && regex::Regex::new(text).is_err() {
                            continue;
                        }
                        let q = query(&search, w).unwrap();
                        oxytalon_core::Query::parse(&q).unwrap_or_else(|e| panic!("{q}: {e}"));
                    }
                }
            }
        }
    }
}
