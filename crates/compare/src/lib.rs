//! The Comparer: what differs between two HTTP responses, and whether it
//! matters. No I/O: give it the two responses (heads, decoded bodies,
//! timings).
//!
//! Three views of the body:
//!
//! - **Bytes:** lengths, common prefix and suffix, the first difference.
//! - **Words:** a word-level diff and a similarity score, after masking
//!   dynamic values ([`mask`]).
//! - **Structure:** for JSON, XML and HTML, the paths added, removed, of
//!   another kind or with another value ([`structure`]).
//!
//! Plus the status, the headers (dynamic ones such as `Date` or
//! `X-Request-Id` ignored, `Set-Cookie` compared without its value) and
//! the timing. The verdict is **identical** (byte for byte), **equivalent**
//! (only dynamic values differ) or **different**, with the aspects that
//! differ. Comparing a request's response across identities shows broken
//! access control (IDOR, BOLA, privilege escalation); comparing responses
//! to valid and invalid input shows enumeration and blind injection.

pub mod cluster;
pub mod mask;
pub mod notfound;
pub mod structure;
pub mod words;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use cluster::{Cluster, Clustering, Item as ClusterItem, VsReference};
pub use mask::{DYNAMIC_HEADERS, Masker};
pub use structure::{ChangeKind, Format, PathChange, StructDiff};
pub use words::{Op, Segment, WordDiff};

/// Timing differences at or above this many milliseconds are notable (also
/// at least [`TIMING_RATIO`] times slower).
pub const DEFAULT_TIMING_MS: u64 = 1000;
pub const TIMING_RATIO: f64 = 1.5;
/// Bytes shown on each side of the first byte difference.
const AROUND: usize = 24;

/// One response, as compared.
#[derive(Debug, Clone, Copy, Default)]
pub struct Response<'a> {
    /// `None`: no response arrived.
    pub status: Option<u16>,
    /// Status line and headers, as HTTP/1.x text.
    pub head: &'a [u8],
    /// The body with chunked framing and content codings undone.
    pub body: &'a [u8],
    pub time_ms: Option<i64>,
}

/// What to ignore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    /// The built-in dynamic values: timestamps, dates, UUIDs, JWTs, long
    /// hex and opaque tokens, CSRF fields, dynamic keys and headers.
    pub defaults: bool,
    /// Extra regexes to mask (the first group if any, else the match).
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
    /// Extra keys (JSON keys, element, attribute or field names; or JSON
    /// paths like `$.meta.version`) whose values are ignored.
    #[serde(default)]
    pub ignore_keys: Vec<String>,
    /// Extra headers to ignore.
    #[serde(default)]
    pub ignore_headers: Vec<String>,
    /// A timing difference is notable from this many milliseconds.
    pub timing_ms: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            defaults: true,
            ignore_patterns: Vec::new(),
            ignore_keys: Vec::new(),
            ignore_headers: Vec::new(),
            timing_ms: DEFAULT_TIMING_MS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Same status, headers and body, byte for byte.
    Identical,
    /// Only dynamic values differ.
    Equivalent,
    /// Something that matters differs (see the aspects).
    Different,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Identical => "identical",
            Verdict::Equivalent => "equivalent",
            Verdict::Different => "different",
        }
    }
}

/// What differs, ignored values aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aspect {
    Status,
    Headers,
    Body,
    Structure,
    Timing,
}

impl Aspect {
    pub fn as_str(self) -> &'static str {
        match self {
            Aspect::Status => "status",
            Aspect::Headers => "headers",
            Aspect::Body => "body",
            Aspect::Structure => "structure",
            Aspect::Timing => "timing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderChange {
    /// Lower case.
    pub name: String,
    pub kind: HeaderChangeKind,
    /// All values of the header, one per line.
    pub a: Option<String>,
    pub b: Option<String>,
    /// A dynamic header (or only dynamic values differ).
    pub ignored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiff {
    pub identical: bool,
    pub a_len: usize,
    pub b_len: usize,
    pub common_prefix: usize,
    pub common_suffix: usize,
    /// Offset of the first differing byte.
    pub first_difference: Option<usize>,
    /// The bytes around it in each body (escaped).
    pub a_around: String,
    pub b_around: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingDiff {
    pub a_ms: i64,
    pub b_ms: i64,
    /// B minus A.
    pub delta_ms: i64,
    /// Slower over faster (1 when equal).
    pub ratio: f64,
    /// At least the configured milliseconds and [`TIMING_RATIO`] apart.
    pub notable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub verdict: Verdict,
    /// What differs, ignored values aside.
    pub differs: Vec<Aspect>,
    /// Word similarity of the bodies after masking, 0 to 1.
    pub similarity: f64,
    pub summary: String,
    pub a_status: Option<u16>,
    pub b_status: Option<u16>,
    /// Headers that differ (ignored ones flagged).
    pub headers: Vec<HeaderChange>,
    pub bytes: ByteDiff,
    pub words: WordDiff,
    /// For JSON, XML and HTML bodies (both of the same format).
    pub structure: Option<StructDiff>,
    pub timing: Option<TimingDiff>,
    /// Dynamic values masked in the bodies (A and B together), by kind.
    pub masked: BTreeMap<String, usize>,
}

/// Compares responses with one set of options.
pub struct Comparer {
    masker: Masker,
    opts: Options,
}

/// One response in a comparison report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// `flow #12`, or the identity (`alice`, `unauthenticated`, `as captured`).
    pub label: String,
    /// The flows behind it (several when sent repeatedly).
    pub flow_ids: Vec<i64>,
    pub status: Option<u16>,
    /// Decoded body length.
    pub length: Option<usize>,
    /// Each send's time, in order.
    pub times_ms: Vec<i64>,
    pub median_ms: Option<i64>,
    /// Why there is no response.
    pub error: Option<String>,
    /// Against the baseline (`None` for the baseline itself).
    pub comparison: Option<Comparison>,
}

/// Responses compared with the first (the baseline).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// `flows` or `identities`.
    pub mode: String,
    /// `GET https://host:443/path` of the (first) request.
    pub target: String,
    pub rows: Vec<Row>,
    pub options: Options,
}

/// The header lines of an HTTP/1.x head: (lower-case name, value).
pub fn headers(head: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

fn escape(b: &[u8]) -> String {
    b.iter()
        .flat_map(|&c| std::ascii::escape_default(c))
        .map(char::from)
        .collect()
}

fn byte_diff(a: &[u8], b: &[u8]) -> ByteDiff {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let max_suffix = a.len().min(b.len()) - prefix;
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();
    let identical = a == b;
    let first = (!identical).then_some(prefix);
    let around = |s: &[u8]| {
        first.map_or_else(String::new, |p| {
            let from = p.saturating_sub(AROUND);
            let to = (p + AROUND).min(s.len());
            escape(&s[from.min(s.len())..to])
        })
    };
    ByteDiff {
        identical,
        a_len: a.len(),
        b_len: b.len(),
        common_prefix: prefix,
        common_suffix: suffix,
        first_difference: first,
        a_around: around(a),
        b_around: around(b),
    }
}

fn content_type(h: &[(String, String)]) -> String {
    h.iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn pct(x: f64) -> String {
    format!("{:.0}%", x * 100.0)
}

impl Comparer {
    pub fn new(opts: Options) -> Result<Comparer, String> {
        let masker = Masker::new(opts.defaults, &opts.ignore_patterns, &opts.ignore_keys)?;
        Ok(Comparer { masker, opts })
    }

    pub fn options(&self) -> &Options {
        &self.opts
    }

    fn header_ignored(&self, name: &str) -> bool {
        (self.opts.defaults && DYNAMIC_HEADERS.contains(&name))
            || self
                .opts
                .ignore_headers
                .iter()
                .any(|h| h.trim().eq_ignore_ascii_case(name))
    }

    /// A header's values for comparison: `Set-Cookie` without its value,
    /// the rest masked.
    fn header_key(&self, name: &str, values: &[&str]) -> String {
        let mut v: Vec<String> = values
            .iter()
            .map(|x| {
                if name == "set-cookie" && self.opts.defaults {
                    let (pair, attrs) = x.split_once(';').unwrap_or((x, ""));
                    let cname = pair.split('=').next().unwrap_or("").trim();
                    format!("{cname}=⟪cookie⟫;{}", attrs.to_ascii_lowercase())
                } else {
                    self.masker.mask(x).text
                }
            })
            .collect();
        if name == "set-cookie" {
            v.sort();
        }
        v.join("\n")
    }

    fn header_diff(&self, a: &[(String, String)], b: &[(String, String)]) -> Vec<HeaderChange> {
        let mut names: Vec<&str> = Vec::new();
        for (k, _) in a.iter().chain(b) {
            if !names.contains(&k.as_str()) {
                names.push(k);
            }
        }
        let values = |h: &[(String, String)], n: &str| -> Vec<String> {
            h.iter()
                .filter(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .collect()
        };
        let mut out = Vec::new();
        for n in names {
            let (va, vb) = (values(a, n), values(b, n));
            if va == vb {
                continue;
            }
            let kind = match (va.is_empty(), vb.is_empty()) {
                (false, true) => HeaderChangeKind::Removed,
                (true, false) => HeaderChangeKind::Added,
                _ => HeaderChangeKind::Changed,
            };
            let ignored = self.header_ignored(n)
                || (kind == HeaderChangeKind::Changed && {
                    let ra: Vec<&str> = va.iter().map(String::as_str).collect();
                    let rb: Vec<&str> = vb.iter().map(String::as_str).collect();
                    self.header_key(n, &ra) == self.header_key(n, &rb)
                });
            out.push(HeaderChange {
                name: n.to_string(),
                kind,
                a: (!va.is_empty()).then(|| va.join("\n")),
                b: (!vb.is_empty()).then(|| vb.join("\n")),
                ignored,
            });
        }
        out
    }

    /// Compare B against A (the baseline).
    pub fn compare(&self, a: &Response<'_>, b: &Response<'_>) -> Comparison {
        let ha = headers(a.head);
        let hb = headers(b.head);
        let headers = self.header_diff(&ha, &hb);
        let bytes = byte_diff(a.body, b.body);

        let ta = String::from_utf8_lossy(a.body);
        let tb = String::from_utf8_lossy(b.body);
        let ma = self.masker.mask(&ta);
        let mb = self.masker.mask(&tb);
        let mut masked = ma.counts.clone();
        for (k, v) in &mb.counts {
            *masked.entry(k.clone()).or_default() += v;
        }
        let words = words::diff(&ma.text, &mb.text);

        let fa = structure::detect(&content_type(&ha), &ta);
        let fb = structure::detect(&content_type(&hb), &tb);
        let structure = match (fa, fb) {
            (Some(x), Some(y)) if x == y && !(ta.trim().is_empty() && tb.trim().is_empty()) => {
                structure::diff(x, &ta, &tb, &self.masker)
            }
            _ => None,
        };

        let timing = match (a.time_ms, b.time_ms) {
            (Some(x), Some(y)) => {
                let delta = y - x;
                let (lo, hi) = (x.min(y).max(1) as f64, x.max(y).max(1) as f64);
                let ratio = hi / lo;
                Some(TimingDiff {
                    a_ms: x,
                    b_ms: y,
                    delta_ms: delta,
                    ratio,
                    notable: delta.unsigned_abs() >= self.opts.timing_ms && ratio >= TIMING_RATIO,
                })
            }
            _ => None,
        };

        let mut differs = Vec::new();
        if a.status != b.status {
            differs.push(Aspect::Status);
        }
        if headers.iter().any(|h| !h.ignored) {
            differs.push(Aspect::Headers);
        }
        // With a structure, its ignored keys count too (`"requestId": 12345`
        // is not masked as text, but its key marks it dynamic).
        let body_differs = ma.text != mb.text
            && !structure
                .as_ref()
                .is_some_and(|s| s.shape_changes == 0 && s.value_changes == 0 && !s.truncated);
        if body_differs {
            differs.push(Aspect::Body);
        }
        if structure.as_ref().is_some_and(|s| !s.same_shape) || (fa != fb && body_differs) {
            differs.push(Aspect::Structure);
        }
        if timing.as_ref().is_some_and(|t| t.notable) {
            differs.push(Aspect::Timing);
        }
        let verdict = if a.status == b.status && ha == hb && a.body == b.body {
            Verdict::Identical
        } else if differs.is_empty() {
            Verdict::Equivalent
        } else {
            Verdict::Different
        };
        let mut c = Comparison {
            verdict,
            differs,
            similarity: words.similarity,
            summary: String::new(),
            a_status: a.status,
            b_status: b.status,
            headers,
            bytes,
            words,
            structure,
            timing,
            masked,
        };
        c.summary = summarize(&c);
        c
    }
}

fn status_text(s: Option<u16>) -> String {
    s.map_or("no response".into(), |s| s.to_string())
}

fn summarize(c: &Comparison) -> String {
    let mut parts = Vec::new();
    if c.differs.contains(&Aspect::Status) {
        parts.push(format!(
            "status {} → {}",
            status_text(c.a_status),
            status_text(c.b_status)
        ));
    }
    if c.differs.contains(&Aspect::Body) {
        let delta = c.bytes.b_len as i64 - c.bytes.a_len as i64;
        parts.push(format!(
            "body {} similar ({:+} bytes, {} word(s) removed, {} added)",
            pct(c.similarity),
            delta,
            c.words.removed,
            c.words.added
        ));
    }
    if let Some(s) = &c.structure
        && (s.shape_changes > 0 || s.value_changes > 0)
    {
        let mut counts = Vec::new();
        if s.shape_changes > 0 {
            counts.push(format!("{} path(s) added/removed/retyped", s.shape_changes));
        }
        if s.value_changes > 0 {
            counts.push(format!("{} value(s) changed", s.value_changes));
        }
        let paths: Vec<&str> = s
            .changes
            .iter()
            .filter(|p| !p.ignored)
            .take(3)
            .map(|p| p.path.as_str())
            .collect();
        let more = if s.shape_changes + s.value_changes > paths.len() {
            ", …"
        } else {
            ""
        };
        parts.push(format!(
            "{}: {} ({}{more})",
            s.format.as_str().to_uppercase(),
            counts.join(", "),
            paths.join(", ")
        ));
    }
    let real_headers: Vec<&str> = c
        .headers
        .iter()
        .filter(|h| !h.ignored)
        .map(|h| h.name.as_str())
        .collect();
    if !real_headers.is_empty() {
        parts.push(format!("header(s) {}", real_headers.join(", ")));
    }
    if let Some(t) = c.timing.as_ref().filter(|t| t.notable) {
        parts.push(format!(
            "timing {} ms → {} ms ({:.1}×)",
            t.a_ms, t.b_ms, t.ratio
        ));
    }
    let mut ignored: Vec<String> = c.masked.iter().map(|(k, n)| format!("{n} {k}")).collect();
    let ih: Vec<&str> = c
        .headers
        .iter()
        .filter(|h| h.ignored)
        .map(|h| h.name.as_str())
        .collect();
    if !ih.is_empty() {
        ignored.push(format!("header(s) {}", ih.join(", ")));
    }
    let head = match c.verdict {
        Verdict::Identical => "Identical".to_string(),
        Verdict::Equivalent => "Equivalent: only dynamic values differ".to_string(),
        Verdict::Different => format!("Different: {}", parts.join("; ")),
    };
    if ignored.is_empty() || c.verdict == Verdict::Identical {
        format!("{head}.")
    } else {
        format!("{head}. Ignored: {}.", ignored.join(", "))
    }
}

#[cfg(test)]
mod tests;
