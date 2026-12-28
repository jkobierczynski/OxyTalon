//! Grep with context on stored flows: find a literal or a regular expression
//! in the heads and bodies of one or more recorded flows and return each
//! match with the bytes around it, so a caller reads what it is looking for
//! instead of paging through a body by offset.
//!
//! Bodies are searched decoded (chunked framing and content codings undone,
//! as `req.body~`/`resp.body~` and `GetFlow` with `decoded` see them) unless
//! `raw` is set; match offsets count in the bytes searched, so
//! `GetFlow { offset, decoded }` reads on from a match. Nothing is sent,
//! stored or audited: this is a read.

use oxytalon_model::Error;
use oxytalon_store::{FlowRecord, StoredMessage};
use regex::bytes::{Regex, RegexBuilder};

use crate::Engine;
use crate::hide::{Hidden, Hider};

/// Flows searched per call by default when a filter selects them.
pub const DEFAULT_FLOWS: usize = 20;
/// At most this many flows per call.
pub const MAX_FLOWS: usize = 200;
/// Matches returned per call by default and at most.
pub const DEFAULT_MATCHES: usize = 20;
pub const MAX_MATCHES: usize = 500;
/// Bytes of context on each side by default, and at most.
pub const DEFAULT_CONTEXT: usize = 80;
/// Context cap per side when lines are asked for and no byte count is given.
pub const DEFAULT_LINE_CONTEXT: usize = 2048;
pub const MAX_CONTEXT: usize = 8192;
pub const MAX_LINES: usize = 50;
/// Bytes of the match itself returned by default, and at most.
pub const DEFAULT_MATCH_BYTES: usize = 4096;
pub const MAX_MATCH_BYTES: usize = 64 * 1024;
/// Hits counted per call before counting stops (`total_capped`).
pub const MAX_COUNTED: usize = 10_000;
/// Longest pattern accepted.
pub const MAX_PATTERN: usize = 4096;

/// A part of a flow that can be searched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchPart {
    RequestHead,
    RequestBody,
    ResponseHead,
    ResponseBody,
}

impl SearchPart {
    pub const ALL: [SearchPart; 4] = [
        SearchPart::RequestHead,
        SearchPart::RequestBody,
        SearchPart::ResponseHead,
        SearchPart::ResponseBody,
    ];

    pub fn name(self) -> &'static str {
        match self {
            SearchPart::RequestHead => "request.head",
            SearchPart::RequestBody => "request.body",
            SearchPart::ResponseHead => "response.head",
            SearchPart::ResponseBody => "response.body",
        }
    }

    /// `request.head`, `req.body`, `response`, `request`, `heads`, `bodies`,
    /// `all`: one name can stand for several parts.
    pub fn parse(s: &str) -> Result<Vec<SearchPart>, Error> {
        use SearchPart::*;
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "request.head" | "req.head" => vec![RequestHead],
            "request.body" | "req.body" => vec![RequestBody],
            "response.head" | "resp.head" => vec![ResponseHead],
            "response.body" | "resp.body" => vec![ResponseBody],
            "request" | "req" => vec![RequestHead, RequestBody],
            "response" | "resp" => vec![ResponseHead, ResponseBody],
            "heads" => vec![RequestHead, ResponseHead],
            "bodies" => vec![RequestBody, ResponseBody],
            "all" => Self::ALL.to_vec(),
            other => {
                return Err(Error::invalid(format!(
                    "unknown part {other:?}: use request.head, request.body, response.head, \
                     response.body, request, response, heads, bodies or all"
                )));
            }
        })
    }

    fn is_body(self) -> bool {
        matches!(self, SearchPart::RequestBody | SearchPart::ResponseBody)
    }
}

/// What to search for and where.
#[derive(Clone, Debug, Default)]
pub struct SearchSpec {
    /// Flows by id. Searched in the order given.
    pub ids: Vec<i64>,
    /// Or (when `ids` is empty) the newest flows matching this flow query.
    pub filter: String,
    /// Flows a filter selects (0: [`DEFAULT_FLOWS`]; at most [`MAX_FLOWS`]).
    pub max_flows: usize,
    pub pattern: String,
    /// `pattern` is a regular expression (Rust `regex` syntax, matched on
    /// bytes, case-sensitive unless it says `(?i)`, like the query
    /// language's `~~`); otherwise a literal, case-insensitive for ASCII
    /// letters (like `~`) unless `case_sensitive`.
    pub regex: bool,
    pub case_sensitive: bool,
    /// Parts to search; empty means all four.
    pub parts: Vec<SearchPart>,
    /// Search bodies as captured instead of decoded.
    pub raw: bool,
    /// Hide credentials in what is given back. They are searched all the
    /// same, and offsets are those of the bytes as they are.
    pub hide_credentials: bool,
    /// Context bytes on each side (0: [`DEFAULT_CONTEXT`], or
    /// [`DEFAULT_LINE_CONTEXT`] with `context_lines`).
    pub context_bytes: usize,
    /// Widen the context to this many whole lines on each side (still
    /// bounded by `context_bytes`).
    pub context_lines: usize,
    /// Matches to return (0: [`DEFAULT_MATCHES`]).
    pub max_matches: usize,
    /// Skip this many matches first (paging).
    pub skip: usize,
    /// Bytes of each match to return (0: [`DEFAULT_MATCH_BYTES`]).
    pub max_match_bytes: usize,
    /// Return this capture group of a regex match as `group` (0: none).
    pub group: usize,
}

/// One match with its context.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct BodyMatch {
    pub flow_id: i64,
    pub part: &'static str,
    /// Byte offset of the match in the searched bytes (decoded body unless
    /// `raw`).
    pub offset: u64,
    /// Length of the whole match.
    pub length: u64,
    /// 1-based line and byte column of the match.
    pub line: u64,
    pub column: u64,
    /// The match, cut at `max_match_bytes`.
    pub matched: Vec<u8>,
    pub matched_truncated: bool,
    /// The context before and after the match.
    pub before: Vec<u8>,
    pub after: Vec<u8>,
    /// The asked-for capture group, when it took part.
    pub group: Option<Vec<u8>>,
}

/// Per flow searched.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct FlowHits {
    pub flow_id: i64,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    /// Matches counted in this flow (stops at the call's count cap).
    pub hits: u64,
    /// What was searched as it was not as asked (bodies not fully decoded,
    /// cut at capture).
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct SearchResult {
    pub matches: Vec<BodyMatch>,
    /// Matches counted over every flow searched (at most [`MAX_COUNTED`]).
    pub total_hits: u64,
    /// Counting stopped at [`MAX_COUNTED`].
    pub total_capped: bool,
    /// More matches than returned: call again with `skip` = `next_skip`.
    pub next_skip: Option<u64>,
    pub flows: Vec<FlowHits>,
    /// The filter selected more flows than `max_flows`.
    pub flows_limited: bool,
    /// When credentials were to be hidden.
    pub hidden: Option<Hidden>,
}

/// The compiled pattern and the bounds of one call.
pub struct Searcher {
    re: Regex,
    context: usize,
    lines: usize,
    max_matches: usize,
    skip: usize,
    max_match: usize,
    group: usize,
    hide: Option<Hider>,
}

impl Searcher {
    pub fn new(spec: &SearchSpec) -> Result<Self, Error> {
        if spec.pattern.is_empty() {
            return Err(Error::invalid("the pattern is empty"));
        }
        if spec.pattern.len() > MAX_PATTERN {
            return Err(Error::invalid(format!(
                "the pattern is longer than {MAX_PATTERN} bytes"
            )));
        }
        if !spec.regex && spec.group > 0 {
            return Err(Error::invalid("group needs regex"));
        }
        let source = if spec.regex {
            spec.pattern.clone()
        } else {
            regex::escape(&spec.pattern)
        };
        // Literals fold ASCII case only, like the query language's `~`.
        let fold = !spec.regex && !spec.case_sensitive;
        let re = RegexBuilder::new(&source)
            .case_insensitive(fold)
            .unicode(!fold)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| Error::invalid(regex_error(&spec.pattern, &e)))?;
        if re.is_match(b"") {
            return Err(Error::invalid(
                "the pattern matches empty text; it would match everywhere",
            ));
        }
        if spec.group > 0 && spec.group >= re.captures_len() {
            return Err(Error::invalid(format!(
                "the pattern has no capture group {}",
                spec.group
            )));
        }
        let context = match (spec.context_bytes, spec.context_lines) {
            (0, 0) => DEFAULT_CONTEXT,
            (0, _) => DEFAULT_LINE_CONTEXT,
            (n, _) => n.min(MAX_CONTEXT),
        };
        Ok(Searcher {
            re,
            context,
            lines: spec.context_lines.min(MAX_LINES),
            max_matches: match spec.max_matches {
                0 => DEFAULT_MATCHES,
                n => n.min(MAX_MATCHES),
            },
            skip: spec.skip,
            max_match: match spec.max_match_bytes {
                0 => DEFAULT_MATCH_BYTES,
                n => n.min(MAX_MATCH_BYTES),
            },
            group: spec.group,
            hide: None,
        })
    }

    /// Search `hay` (one part of one flow) and add to `out`. Returns the
    /// hits counted here.
    pub fn search(
        &self,
        flow_id: i64,
        part: SearchPart,
        hay: &[u8],
        out: &mut SearchResult,
    ) -> u64 {
        let mut counted = 0;
        // Line counting walks forward from the previous match.
        let mut line = 1u64;
        let mut line_start = 0usize;
        let mut scanned = 0usize;
        for caps in self.re.captures_iter(hay) {
            let m = caps.get(0).expect("group 0 always takes part");
            if m.is_empty() {
                continue;
            }
            if out.total_hits as usize >= MAX_COUNTED {
                out.total_capped = true;
                break;
            }
            let index = out.total_hits as usize;
            out.total_hits += 1;
            counted += 1;
            if index < self.skip {
                continue;
            }
            if out.matches.len() >= self.max_matches {
                out.next_skip.get_or_insert(index as u64);
                continue;
            }
            for (i, b) in hay[scanned..m.start()].iter().enumerate() {
                if *b == b'\n' {
                    line += 1;
                    line_start = scanned + i + 1;
                }
            }
            scanned = m.start();
            let (start, end) = self.window(hay, m.start(), m.end());
            let cut = m.len().min(self.max_match);
            let shown = |from: usize, to: usize| match &self.hide {
                Some(h) => h.part(hay, from, to),
                None => hay[from..to].to_vec(),
            };
            out.matches.push(BodyMatch {
                flow_id,
                part: part.name(),
                offset: m.start() as u64,
                length: m.len() as u64,
                line,
                column: (m.start() - line_start + 1) as u64,
                matched: shown(m.start(), m.start() + cut),
                matched_truncated: cut < m.len(),
                before: shown(start, m.start()),
                after: shown(m.end(), end),
                group: (self.group > 0)
                    .then(|| caps.get(self.group))
                    .flatten()
                    .map(|g| shown(g.start(), g.start() + g.len().min(self.max_match))),
            });
        }
        counted
    }

    /// The context window around `start..end`: up to `context` bytes each
    /// side, or with `lines` up to that many whole lines (within `context`).
    fn window(&self, hay: &[u8], start: usize, end: usize) -> (usize, usize) {
        let lo = start.saturating_sub(self.context);
        let hi = (end + self.context).min(hay.len());
        if self.lines == 0 {
            return (lo, hi);
        }
        // Back to the start of the line `lines` lines up.
        let mut from = start;
        let mut newlines = 0;
        while from > lo {
            if hay[from - 1] == b'\n' {
                if newlines == self.lines {
                    break;
                }
                newlines += 1;
            }
            from -= 1;
        }
        // On to the end of the line `lines` lines down (newline excluded).
        let mut to = end;
        let mut newlines = 0;
        while to < hi {
            if hay[to] == b'\n' {
                if newlines == self.lines {
                    break;
                }
                newlines += 1;
            }
            to += 1;
        }
        (from, to)
    }
}

pub(crate) fn regex_error(pattern: &str, e: &regex::Error) -> String {
    let lookaround = ["(?=", "(?!", "(?<=", "(?<!"]
        .iter()
        .any(|l| pattern.contains(l));
    let hint = if lookaround {
        " (look-around is not supported: match the text around it and use a capture group)"
    } else {
        ""
    };
    format!("invalid regex: {e}{hint}")
}

/// `scheme://host[:port]/path` of a stored flow.
pub(crate) fn url_of(f: &FlowRecord) -> String {
    let scheme = f.scheme.as_str();
    let default = matches!((scheme, f.port), ("http", 80) | ("https", 443));
    let target = if f.target.starts_with('/') || f.target == "*" {
        f.target.clone()
    } else {
        // Absolute-form or authority-form targets are shown as the path.
        f.path.clone()
    };
    if default {
        format!("{scheme}://{}{target}", f.host)
    } else {
        format!("{scheme}://{}:{}{target}", f.host, f.port)
    }
}

impl Engine {
    /// Search the heads and bodies of stored flows and return each match
    /// with context. A read: nothing is sent, stored or audited.
    pub fn search_flows(&self, spec: &SearchSpec) -> Result<SearchResult, Error> {
        let mut searcher = Searcher::new(spec)?;
        searcher.hide = spec.hide_credentials.then(|| self.hider());
        let parts: Vec<SearchPart> = if spec.parts.is_empty() {
            SearchPart::ALL.to_vec()
        } else {
            SearchPart::ALL
                .into_iter()
                .filter(|p| spec.parts.contains(p))
                .collect()
        };
        let mut out = SearchResult::default();
        let ids: Vec<i64> = if spec.ids.is_empty() {
            if spec.filter.trim().is_empty() {
                return Err(Error::invalid("name flows by id or give a filter"));
            }
            let max = match spec.max_flows {
                0 => DEFAULT_FLOWS,
                n => n.min(MAX_FLOWS),
            };
            let page = self.query_flows(&spec.filter, max + 1, None, false)?;
            out.flows_limited = page.flows.len() > max;
            page.flows.iter().take(max).map(|f| f.id).collect()
        } else {
            if spec.ids.len() > MAX_FLOWS {
                return Err(Error::invalid(format!(
                    "at most {MAX_FLOWS} flows per search"
                )));
            }
            spec.ids.clone()
        };
        let limits = self.decode_limits();
        for id in ids {
            // One flow at a time, so other reads are not held up for long.
            // A body whose blob cannot be read is searched as empty and
            // noted, so one lost blob does not end the whole search.
            let mut unreadable: Vec<String> = Vec::new();
            let (flow, request_body, response_body) = {
                let reader = self.reader();
                let flow = reader.flow(id)?;
                let mut read = |hash: Option<&str>, side: &str| {
                    reader.body(hash).unwrap_or_else(|e| {
                        unreadable.push(format!("{side} body unreadable: {}", e.message));
                        Vec::new()
                    })
                };
                let req_body = if parts.contains(&SearchPart::RequestBody) {
                    read(flow.request.body_hash.as_deref(), "request")
                } else {
                    Vec::new()
                };
                let resp_body = match &flow.response {
                    Some(m) if parts.contains(&SearchPart::ResponseBody) => {
                        read(m.body_hash.as_deref(), "response")
                    }
                    _ => Vec::new(),
                };
                (flow, req_body, resp_body)
            };
            let mut hits = FlowHits {
                flow_id: id,
                method: flow.method.clone(),
                url: match &searcher.hide {
                    Some(h) => h.text(&url_of(&flow)),
                    None => url_of(&flow),
                },
                status: flow.status,
                hits: 0,
                notes: unreadable,
            };
            for part in &parts {
                let (msg, body): (Option<&StoredMessage>, &[u8]) = match part {
                    SearchPart::RequestHead | SearchPart::RequestBody => {
                        (Some(&flow.request), &request_body)
                    }
                    SearchPart::ResponseHead | SearchPart::ResponseBody => {
                        (flow.response.as_ref(), &response_body)
                    }
                };
                let Some(msg) = msg else { continue };
                let decoded;
                let hay: &[u8] = if !part.is_body() {
                    &msg.head
                } else if spec.raw {
                    body
                } else {
                    let d =
                        oxytalon_http::decode_message(&msg.head, body, msg.body_truncated, &limits);
                    let info = d.info();
                    if !info.complete {
                        hits.notes.push(format!(
                            "{}: not fully decoded, searched as far as it could be decoded",
                            part.name()
                        ));
                    }
                    decoded = d.body;
                    &decoded
                };
                if part.is_body() && msg.body_truncated {
                    hits.notes.push(format!(
                        "{}: cut at the capture limit when recorded",
                        part.name()
                    ));
                }
                hits.hits += searcher.search(id, *part, hay, &mut out);
                if out.total_capped {
                    break;
                }
            }
            out.flows.push(hits);
            if out.total_capped {
                break;
            }
        }
        out.hidden = searcher.hide.map(|h| h.said());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(pattern: &str) -> SearchSpec {
        SearchSpec {
            pattern: pattern.into(),
            ..Default::default()
        }
    }

    fn run(s: &SearchSpec, hay: &[u8]) -> SearchResult {
        let mut out = SearchResult::default();
        Searcher::new(s)
            .unwrap()
            .search(7, SearchPart::ResponseBody, hay, &mut out);
        out
    }

    #[test]
    fn a_literal_is_found_with_its_context_line_and_column() {
        let hay = b"<html>\n<p>uid=33(www-data) gid=33</p>\n</html>";
        let s = SearchSpec {
            context_bytes: 4,
            ..spec("UID=33")
        };
        let r = run(&s, hay);
        assert_eq!(r.total_hits, 1);
        let m = &r.matches[0];
        assert_eq!(m.flow_id, 7);
        assert_eq!(m.part, "response.body");
        assert_eq!(m.offset, 10);
        assert_eq!(m.length, 6);
        assert_eq!((m.line, m.column), (2, 4));
        assert_eq!(m.matched, b"uid=33");
        assert_eq!(m.before, b"\n<p>");
        assert_eq!(m.after, b"(www");
        assert!(r.next_skip.is_none());
        // Case-sensitive literals do not fold.
        let s = SearchSpec {
            case_sensitive: true,
            ..spec("UID=33")
        };
        assert_eq!(run(&s, hay).total_hits, 0);
    }

    #[test]
    fn a_regex_returns_a_whole_blob_and_its_group() {
        let blob = "QUJD".repeat(2000);
        let hay = format!("junk\nvalue=\"{blob}\"\nmore").into_bytes();
        let s = SearchSpec {
            regex: true,
            group: 1,
            max_match_bytes: 64 * 1024,
            context_bytes: 8,
            ..spec(r#"value="([A-Za-z0-9+/=]{100,})""#)
        };
        let r = run(&s, &hay);
        assert_eq!(r.matches.len(), 1);
        let m = &r.matches[0];
        assert_eq!(m.group.as_deref(), Some(blob.as_bytes()));
        assert!(!m.matched_truncated);
        assert_eq!(m.line, 2);
        // A cut match says so.
        let s = SearchSpec {
            max_match_bytes: 10,
            ..s
        };
        let m = &run(&s, &hay).matches[0];
        assert_eq!(m.matched.len(), 10);
        assert!(m.matched_truncated);
        assert_eq!(m.length as usize, blob.len() + 8);
    }

    #[test]
    fn context_lines_take_whole_lines_within_the_byte_cap() {
        let hay = b"one\ntwo\nthree KEY three\nfour\nfive";
        let s = SearchSpec {
            context_lines: 1,
            ..spec("KEY")
        };
        let m = &run(&s, hay).matches[0];
        assert_eq!(m.before, b"two\nthree ");
        assert_eq!(m.after, b" three\nfour");
        // A byte cap smaller than the lines wins.
        let s = SearchSpec {
            context_lines: 1,
            context_bytes: 3,
            ..spec("KEY")
        };
        let m = &run(&s, hay).matches[0];
        assert_eq!(m.before, b"ee ");
        assert_eq!(m.after, b" th");
    }

    #[test]
    fn matches_page_with_skip_and_are_counted_beyond_the_page() {
        let hay = b"a1 a2 a3 a4 a5";
        let s = SearchSpec {
            regex: true,
            max_matches: 2,
            ..spec(r"a\d")
        };
        let r = run(&s, hay);
        assert_eq!(r.total_hits, 5);
        assert_eq!(r.matches.len(), 2);
        assert_eq!(r.next_skip, Some(2));
        let r = run(&SearchSpec { skip: 4, ..s }, hay);
        assert_eq!(r.matches.len(), 1);
        assert_eq!(r.matches[0].matched, b"a5");
        assert_eq!(r.next_skip, None);
    }

    #[test]
    fn binary_bytes_are_searched_exactly() {
        let hay = b"\x00\xff\xfeMARK\x80\x81";
        let m = &run(&spec("mark"), hay).matches[0];
        assert_eq!(m.before, b"\x00\xff\xfe");
        assert_eq!(m.after, b"\x80\x81");
        let s = SearchSpec {
            regex: true,
            ..spec(r"(?-u)\xfe")
        };
        assert_eq!(run(&s, hay).matches[0].offset, 2);
    }

    #[test]
    fn bad_patterns_are_refused_with_a_reason() {
        let err = |s: SearchSpec| Searcher::new(&s).err().unwrap().message;
        assert!(err(spec("")).contains("empty"));
        assert!(
            err(SearchSpec {
                regex: true,
                ..spec("a*")
            })
            .contains("matches empty text")
        );
        assert!(
            err(SearchSpec {
                regex: true,
                ..spec("foo(?!bar)")
            })
            .contains("look-around is not supported")
        );
        assert!(
            err(SearchSpec {
                regex: true,
                group: 2,
                ..spec("(a)")
            })
            .contains("no capture group 2")
        );
        assert!(
            err(SearchSpec {
                group: 1,
                ..spec("a")
            })
            .contains("needs regex")
        );
    }

    #[test]
    fn parts_parse_by_name_and_group() {
        assert_eq!(
            SearchPart::parse("resp.body").unwrap(),
            vec![SearchPart::ResponseBody]
        );
        assert_eq!(SearchPart::parse("bodies").unwrap().len(), 2);
        assert_eq!(SearchPart::parse("all").unwrap().len(), 4);
        assert!(SearchPart::parse("trailers").is_err());
    }
}
