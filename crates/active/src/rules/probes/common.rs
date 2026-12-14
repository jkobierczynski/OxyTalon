//! Helpers shared by the page and host probe rules: request rewriting, ZAP's
//! `isPage200`/`isSuccess` checks, commonlib's `ComparableResponse`, and small
//! stand-ins for the Jericho HTML parser and renderer.
//!
//! Adapted from brainproxy's `scan/active/rules/probes/common.rs`
//! (Apache-2.0); `ComparableResponse` is ported from ZAP commonlib
//! (`org.zaproxy.addon.commonlib.http.ComparableResponse`, Apache-2.0).
//!
//! Probe rules build their own requests from the base request (same host and
//! headers, a new request line) and send them through `Cx::send`, so they go
//! through the engine's scope-checked probe like every other rule.

#![allow(dead_code)]

use std::sync::LazyLock;

use oxytalon_compare::{Masker, notfound};
use regex::Regex;

use crate::probe::Response;
use crate::raw::{header, split_head_body, target};
use crate::rule::Cx;
use crate::util::rand_u64;

/// The base request's path (no query), "/" when empty.
pub(crate) fn base_path(cx: &Cx) -> String {
    let t = target(cx.base_request());
    let p = t.split(['?', '#']).next().unwrap_or("");
    // An absolute-form target: keep only the path.
    let p = match p.find("://") {
        Some(i) => p[i + 3..].find('/').map(|j| &p[i + 3 + j..]).unwrap_or("/"),
        None => p,
    };
    if p.is_empty() {
        "/".into()
    } else {
        p.to_string()
    }
}

/// The base request's path and query as sent.
pub(crate) fn base_path_query(cx: &Cx) -> String {
    let t = target(cx.base_request());
    match t.split_once('?') {
        Some((_, q)) => format!("{}?{q}", base_path(cx)),
        None => base_path(cx),
    }
}

/// commonlib `AbstractAppFilePlugin.createTestablePath`: `filename` in the
/// request's directory.
pub(crate) fn testable_path(path: &str, filename: &str) -> String {
    if path.contains('/') {
        if path.ends_with('/') {
            format!("{path}{filename}")
        } else {
            format!("{}/{filename}", &path[..path.rfind('/').unwrap_or(0)])
        }
    } else {
        format!("/{filename}")
    }
}

/// `raw` with a new request line (method and target); headers and body kept
/// (ZAP `getNewMsg()` then `setMethod`/`setURI`).
pub(crate) fn with_request_line(raw: &[u8], method: &str, target: &str) -> Vec<u8> {
    let line_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let line = String::from_utf8_lossy(&raw[..line_end]);
    let version = line
        .rsplit(' ')
        .next()
        .filter(|v| v.starts_with("HTTP/"))
        .unwrap_or("HTTP/1.1");
    let mut out = format!("{method} {target} {version}").into_bytes();
    out.extend_from_slice(&raw[line_end..]);
    out
}

/// `raw` without the headers named in `names` (case-insensitive).
pub(crate) fn without_headers(raw: &[u8], names: &[&str]) -> Vec<u8> {
    let (head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(head);
    let mut out = String::new();
    for (i, line) in head.trim_end_matches("\r\n").split("\r\n").enumerate() {
        let drop = i > 0
            && line
                .split_once(':')
                .is_some_and(|(k, _)| names.iter().any(|n| k.trim().eq_ignore_ascii_case(n)));
        if !drop {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// `raw` with its body replaced and Content-Length set to match.
pub(crate) fn with_body(raw: &[u8], body: &[u8]) -> Vec<u8> {
    let head = without_headers(
        split_head_body(raw).0,
        &["transfer-encoding", "content-length"],
    );
    let mut head = head[..head.len() - 2].to_vec();
    head.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    head.extend_from_slice(body);
    head
}

/// The base request as `method path_query` without a body (cookies and other
/// headers kept).
pub(crate) fn request_for(cx: &Cx, method: &str, path_query: &str) -> Vec<u8> {
    let head = split_head_body(cx.base_request()).0;
    let head = without_headers(
        head,
        &["content-length", "content-type", "transfer-encoding"],
    );
    with_request_line(&head, method, path_query)
}

/// A new request without the base request's headers (ZAP `new HttpMessage(uri)`):
/// only Host, the base User-Agent and, with a body, Content-Length.
pub(crate) fn fresh_request(cx: &Cx, method: &str, path_query: &str, body: &[u8]) -> Vec<u8> {
    let base = cx.base_request();
    let host = header(base, "host").unwrap_or_else(|| "localhost".into());
    let mut out = format!("{method} {path_query} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(ua) = header(base, "user-agent") {
        out.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// The request line of the request that produced `resp`.
pub(crate) fn request_line_of(resp: &Response) -> String {
    let end = resp
        .request
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(resp.request.len());
    String::from_utf8_lossy(&resp.request[..end]).into_owned()
}

/// ZAP `isSuccess`: a 2xx status.
pub(crate) fn is_success(resp: &Response) -> bool {
    (200..300).contains(&resp.status)
}

/// The built-in masks for dynamic values (dates, tokens, ids), compiled once.
static MASKER: LazyLock<Masker> =
    LazyLock::new(|| Masker::new(true, &[], &[]).expect("the built-in masks compile"));

/// `resp`'s body with dynamic values and the path it was requested at masked
/// (content discovery's not-found comparison, `oxytalon_compare::notfound`).
pub(crate) fn masked_body(resp: &Response) -> String {
    let names = notfound::target_names(&target(&resp.request));
    notfound::mask_body(&MASKER, &resp.body, &names)
}

/// One answer to a name that does not exist.
struct Print {
    status: u16,
    location: Option<String>,
    body: String,
}

impl Print {
    fn of(resp: &Response) -> Self {
        let t = target(&resp.request);
        let path = t.split('?').next().unwrap_or("");
        let name = path.rsplit('/').next().unwrap_or("");
        Self {
            status: resp.status,
            location: header_value(resp, "location")
                .map(|l| notfound::norm_location(&l, path, name)),
            body: masked_body(resp),
        }
    }

    fn matches(&self, resp: &Response) -> bool {
        if self.status != resp.status {
            return false;
        }
        if (300..400).contains(&resp.status) {
            let other = Self::of(resp);
            return other.location == self.location;
        }
        notfound::alike(&masked_body(resp), &self.body)
    }
}

fn header_value(resp: &Response, name: &str) -> Option<String> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// A host's "not found" answers, learnt by requesting random paths once per
/// rule run (ZAP's custom-page / soft-404 detection, with content discovery's
/// comparison: dynamic values and the requested name masked, then word
/// similarity). A catch-all that answers every path with 200, echoing the
/// path or a timestamp, is recognised.
pub(crate) struct NotFound(Vec<Print>);

impl NotFound {
    pub(crate) async fn learn(cx: &Cx<'_>) -> Self {
        let probe = format!("/oxytalon-{:x}/{:x}.html", rand_u64(), rand_u64());
        let mut out = Self(Vec::new());
        if let Ok(r) = cx.send(request_for(cx, "GET", &probe)).await {
            out.add(&r);
        }
        out
    }

    /// Also take `resp` (the answer to a random name) as a not-found answer.
    pub(crate) fn add(&mut self, resp: &Response) {
        if resp.status != 404 {
            self.0.push(Print::of(resp));
        }
    }

    /// Whether `resp` is a 404 or looks like one of the host's not-found answers.
    pub(crate) fn is(&self, resp: &Response) -> bool {
        resp.status == 404 || self.0.iter().any(|p| p.matches(resp))
    }

    /// ZAP `isPage200`: a 200 that is not this host's soft-404 page.
    pub(crate) fn page_200(&self, resp: &Response) -> bool {
        resp.status == 200 && !self.is(resp)
    }
}

/// Of the findings a probe rule would raise on content it could not verify
/// (no signature matched), the indexes to drop: every member of a group of
/// at least [`LOOKALIKE_GROUP`] responses that are alike once masked, the
/// signature of a catch-all the not-found answers missed (content
/// discovery's lookalike groups).
pub(crate) fn lookalikes(responses: &[&Response]) -> Vec<usize> {
    let bodies: Vec<String> = responses.iter().map(|r| masked_body(r)).collect();
    notfound::groups(&bodies)
        .into_iter()
        .filter(|g| g.len() >= LOOKALIKE_GROUP)
        .flatten()
        .collect()
}

/// Unverified hits alike to each other, at or above which they are taken
/// for a catch-all.
pub(crate) const LOOKALIKE_GROUP: usize = 3;

/// commonlib `AbstractAppFilePlugin.scan` up to the status check: GET `filename`
/// in the base request's directory; the response when it is a 200. (ZAP's
/// LOW-threshold 401/403 alert is not ported.)
pub(crate) async fn app_file_probe(cx: &Cx<'_>, filename: &str) -> Option<Response> {
    if cx.stopped() {
        return None;
    }
    let path = testable_path(&base_path(cx), filename);
    let resp = cx.send(request_for(cx, "GET", &path)).await.ok()?;
    (resp.status == 200).then_some(resp)
}

/// commonlib `AbstractHostFilePlugin.scan` up to the status check: GET `path`
/// at the host root; the response when it is a 2xx.
pub(crate) async fn host_file_probe(cx: &Cx<'_>, path: &str) -> Option<Response> {
    if cx.stopped() {
        return None;
    }
    let resp = cx.send(request_for(cx, "GET", path)).await.ok()?;
    is_success(&resp).then_some(resp)
}

/// The reason phrase of a status line (`OK` for `HTTP/1.1 200 OK`).
pub(crate) fn reason(resp: &Response) -> String {
    resp.status_line
        .splitn(3, ' ')
        .nth(2)
        .unwrap_or("")
        .to_string()
}

/// ZAP `HttpHeader.isText()`-style check on a Content-Type value.
pub(crate) fn is_text_type(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.contains("html")
        || ct.contains("xml")
        || ct.contains("json")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
}

/// Number of pieces Java's `String.split(regex)` returns (trailing empty strings
/// removed; an empty input gives one piece).
pub(crate) fn java_split_count(s: &str, re: &Regex) -> usize {
    if s.is_empty() {
        return 1;
    }
    let parts: Vec<&str> = re.split(s).collect();
    let mut n = parts.len();
    while n > 0 && parts[n - 1].is_empty() {
        n -= 1;
    }
    n
}

fn count_matches(hay: &str, needle: &str) -> usize {
    if needle.is_empty() {
        0
    } else {
        hay.matches(needle).count()
    }
}

/// Basic HTML escaping (commons-text `escapeHtml4` for ASCII input).
fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ---------------------------------------------------------------------------
const STATUS_CODE_WEIGHT: f32 = 1.0;
const HEADERS_WEIGHT: f32 = 0.15;
const HTML_STRUCTURE_WEIGHT: f32 = 0.5;
const NUMBER_LINES_WEIGHT: f32 = 0.25;
const NUMBER_WORDS_WEIGHT: f32 = 0.5;
const REFLECTION_WEIGHT: f32 = 0.5;
const RELEVANT_KEYWORDS_WEIGHT: f32 = 0.5;
const DYNAMIC_HEADERS: [&str; 2] = ["Expires", "Date"];
const RELEVANT_KEYWORDS: [&str; 9] = [
    "error",
    "problem",
    "unexpected",
    "template",
    "line",
    "syntax",
    "warning",
    "unknown",
    "token",
];

static CRLF_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new("\r\n|\r|\n").unwrap());
static WORD_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
/// One response reduced to what the similarity heuristics compare.
pub(crate) struct ComparableResponse {
    status: u16,
    body: String,
    /// Case-insensitive map: first-seen name, last value.
    headers: Vec<(String, String)>,
    value_sent: String,
    paths: Option<(Vec<(String, usize)>, usize)>,
}

impl ComparableResponse {
    pub(crate) fn new(
        status: u16,
        body: &str,
        headers: &[(String, String)],
        value_sent: &str,
    ) -> Self {
        let mut map: Vec<(String, String)> = Vec::new();
        for (k, v) in headers {
            match map.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
                Some(e) => e.1 = v.clone(),
                None => map.push((k.clone(), v.clone())),
            }
        }
        let mut r = Self {
            status,
            body: body.to_string(),
            headers: map,
            value_sent: value_sent.to_string(),
            paths: None,
        };
        r.paths = Some(r.all_paths());
        r
    }

    /// From a response, with its headers (ZAP `new ComparableResponse(msg, valueSent)`).
    pub(crate) fn from_response(resp: &Response, value_sent: &str) -> Self {
        Self::new(resp.status, resp.body_str(), &resp.headers, value_sent)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn content_type(&self) -> Option<String> {
        self.header("Content-Type")
            .map(|v| v.to_lowercase().split(';').next().unwrap_or("").to_string())
    }

    /// 0 means very different, 1 very similar.
    pub(crate) fn compare_with(&self, other: &Self) -> f32 {
        let mut total = 1f32;
        total *=
            status_code_heuristic(self, other) * STATUS_CODE_WEIGHT + (1.0 - STATUS_CODE_WEIGHT);
        if total == 0.0 {
            return 0.0;
        }
        total *= body_structure_heuristic(self, other) * HTML_STRUCTURE_WEIGHT
            + (1.0 - HTML_STRUCTURE_WEIGHT);
        total *= headers_heuristic(self, other) * HEADERS_WEIGHT + (1.0 - HEADERS_WEIGHT);
        total *=
            line_count_heuristic(self, other) * NUMBER_LINES_WEIGHT + (1.0 - NUMBER_LINES_WEIGHT);
        total *=
            word_count_heuristic(self, other) * NUMBER_WORDS_WEIGHT + (1.0 - NUMBER_WORDS_WEIGHT);
        total *= reflection_heuristic(self, other) * REFLECTION_WEIGHT + (1.0 - REFLECTION_WEIGHT);
        total *= keywords_heuristic(self, other) * RELEVANT_KEYWORDS_WEIGHT
            + (1.0 - RELEVANT_KEYWORDS_WEIGHT);
        total
    }

    fn all_paths(&self) -> (Vec<(String, usize)>, usize) {
        let mut counts: Vec<(String, usize)> = Vec::new();
        let mut n = 0;
        let Some(ct) = self.content_type() else {
            return (counts, 0);
        };
        let mut add = |p: String| {
            n += 1;
            match counts.iter_mut().find(|(k, _)| *k == p) {
                Some(e) => e.1 += 1,
                None => counts.push((p, 1)),
            }
        };
        if ct.contains("text/html") {
            for p in html_element_paths(&self.body) {
                add(p);
            }
        }
        if ct.contains("json") {
            let value = serde_json::from_str::<serde_json::Value>(&self.body)
                .ok()
                .filter(|v| v.is_object() || v.is_array())
                .unwrap_or(serde_json::Value::Null);
            for p in json_paths(&value) {
                add(p);
            }
        }
        (counts, n)
    }
}

fn ratio(a: f32, b: f32) -> f32 {
    if a > b {
        b / a
    } else if a < b {
        a / b
    } else {
        1.0
    }
}

fn status_code_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    if a.status != b.status { 0.0 } else { 1.0 }
}

fn keywords_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    let (la, lb) = (a.body.to_lowercase(), b.body.to_lowercase());
    let (mut na, mut nb) = (0f32, 0f32);
    for k in RELEVANT_KEYWORDS {
        if k.eq_ignore_ascii_case(&a.value_sent) || k.eq_ignore_ascii_case(&b.value_sent) {
            continue;
        }
        na += count_matches(&la, k) as f32;
        nb += count_matches(&lb, k) as f32;
    }
    ratio(na, nb)
}

fn reflection_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    let (v1, v2) = (a.value_sent.as_str(), b.value_sent.as_str());
    let (e1, e2) = (escape_html(v1), escape_html(v2));
    let (mut body1, mut body2) = (a.body.clone(), b.body.clone());
    let n11 = count_matches(&body1, v1) + count_matches(&body1, &e1);
    let n22 = count_matches(&body2, v2) + count_matches(&body2, &e2);
    if v2.contains(v1) && !v2.is_empty() {
        body2 = body2.replace(v2, "");
    }
    let mut n12 = count_matches(&body2, v1);
    if e1 != v1 {
        n12 += count_matches(&body2, &e1);
    }
    if v1.contains(v2) && !v1.is_empty() {
        body1 = body1.replace(v1, "");
    }
    let mut n21 = count_matches(&body1, v2);
    if e2 != v2 {
        n21 += count_matches(&body1, &e2);
    }
    let p1 = 1.0 + (n11 as f32 - n12 as f32).abs();
    let p2 = 1.0 + (n21 as f32 - n22 as f32).abs();
    ratio(p1, p2)
}

fn word_count_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    ratio(
        java_split_count(&a.body, &WORD_SPLIT) as f32,
        java_split_count(&b.body, &WORD_SPLIT) as f32,
    )
}

fn line_count_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    ratio(
        java_split_count(&a.body, &CRLF_SPLIT) as f32,
        java_split_count(&b.body, &CRLF_SPLIT) as f32,
    )
}

fn headers_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    if a.headers.is_empty() && b.headers.is_empty() {
        return 1.0;
    }
    if a.headers.is_empty() || b.headers.is_empty() {
        return 0.0;
    }
    let (larger, smaller) = if b.headers.len() > a.headers.len() {
        (b, a)
    } else {
        (a, b)
    };
    let mut number = a.headers.len().max(b.headers.len()) as f32;
    let mut equal = 0f32;
    for (k, v) in &larger.headers {
        // ZAP compares the stored key case-sensitively against "Expires"/"Date".
        if DYNAMIC_HEADERS.contains(&k.as_str()) {
            number -= 1.0;
            continue;
        }
        if smaller.header(k) == Some(v.as_str()) {
            equal += 1.0;
        }
    }
    equal / number
}

fn body_structure_heuristic(a: &ComparableResponse, b: &ComparableResponse) -> f32 {
    match (a.content_type(), b.content_type()) {
        (Some(ca), Some(cb)) => {
            if ca != cb {
                return 0.0;
            }
            if ca.contains("text/html") || ca.contains("json") {
                let (pa, na) = a.paths.as_ref().map(|(p, n)| (p, *n)).unwrap();
                let (pb, nb) = b.paths.as_ref().map(|(p, n)| (p, *n)).unwrap();
                if na == 0 && nb == 0 {
                    return 1.0;
                }
                if na == 0 || nb == 0 {
                    return 0.0;
                }
                let common: usize = pa
                    .iter()
                    .filter(|(k, c)| pb.iter().any(|(k2, c2)| k2 == k && c2 == c))
                    .map(|(_, c)| *c)
                    .sum();
                let f1 = common as f32 / na as f32;
                let f2 = common as f32 / nb as f32;
                return (f1 + f2) / 2.0;
            }
            1.0
        }
        (None, None) => 1.0,
        _ => 0.0,
    }
}

fn json_paths(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    match v {
        serde_json::Value::Object(m) => {
            for (k, child) in m {
                for p in json_paths(child) {
                    out.push(p + k);
                }
            }
        }
        serde_json::Value::Array(a) => {
            for child in a {
                out.extend(json_paths(child));
            }
        }
        _ => {}
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal HTML element tree (stand-in for Jericho's element hierarchy).

const VOID_ELEMENTS: [&str; 16] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr", "keygen", "command",
];

struct Node {
    name: String,
    children: Vec<usize>,
}

/// Element tree of an HTML document: (nodes, top-level node indexes).
fn html_tree(body: &str) -> (Vec<Node>, Vec<usize>) {
    let mut nodes: Vec<Node> = Vec::new();
    let mut roots = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let lower = body.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut i = 0;
    while let Some(off) = lower[i..].find('<') {
        i += off;
        if lower[i..].starts_with("<!--") {
            i = lower[i + 4..]
                .find("-->")
                .map(|e| i + 4 + e + 3)
                .unwrap_or(b.len());
            continue;
        }
        if lower[i..].starts_with("<!") || lower[i..].starts_with("<?") {
            i = lower[i..].find('>').map(|e| i + e + 1).unwrap_or(b.len());
            continue;
        }
        let closing = b.get(i + 1) == Some(&b'/');
        let start = if closing { i + 2 } else { i + 1 };
        let mut end = start;
        while end < b.len()
            && (b[end].is_ascii_alphanumeric()
                || b[end] == b'-'
                || b[end] == b':'
                || b[end] == b'_')
        {
            end += 1;
        }
        if end == start || !b[start].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let name = lower[start..end].to_string();
        let tag_end = lower[end..].find('>').map(|e| end + e).unwrap_or(b.len());
        i = (tag_end + 1).min(b.len());
        if closing {
            if let Some(pos) = stack.iter().rposition(|&n| nodes[n].name == name) {
                stack.truncate(pos);
            }
            continue;
        }
        let idx = nodes.len();
        nodes.push(Node {
            name: name.clone(),
            children: Vec::new(),
        });
        match stack.last() {
            Some(&parent) => nodes[parent].children.push(idx),
            None => roots.push(idx),
        }
        let self_closing = tag_end > end && b[tag_end - 1] == b'/';
        if VOID_ELEMENTS.contains(&name.as_str()) || self_closing {
            continue;
        }
        if name == "script" || name == "style" {
            let close = format!("</{name}");
            i = lower[i..].find(&close).map(|e| i + e).unwrap_or(b.len());
            continue;
        }
        stack.push(idx);
    }
    (nodes, roots)
}

/// All leaf-to-element paths of the document's elements (ComparableResponse.getAllPaths).
pub(crate) fn html_element_paths(body: &str) -> Vec<String> {
    fn paths(nodes: &[Node], n: usize) -> Vec<String> {
        let mut out = Vec::new();
        for &c in &nodes[n].children {
            for p in paths(nodes, c) {
                out.push(p + &nodes[n].name);
            }
        }
        if out.is_empty() {
            out.push(nodes[n].name.clone());
        }
        out
    }
    let (nodes, roots) = html_tree(body);
    roots.iter().flat_map(|&r| paths(&nodes, r)).collect()
}

/// Whether the document has an `<html>` element (Jericho `getFirstElement(HTML)`).
pub(crate) fn has_html_element(body: &str) -> bool {
    static HTML: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<html[\s>/]").unwrap());
    HTML.is_match(body) || body.to_ascii_lowercase().ends_with("<html")
}

/// Text rendering of HTML (stand-in for Jericho's Renderer): tags removed,
/// `<br>` and block ends as new lines, script/style dropped, entities decoded.
pub(crate) fn render_html_text(body: &str) -> String {
    static TAG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<script\b.*?</script\s*>|<style\b.*?</style\s*>|<!--.*?-->|<(/?)([a-z][a-z0-9]*)\b[^>]*>")
            .unwrap()
    });
    const BLOCKS: [&str; 12] = [
        "br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "pre",
    ];
    let mut out = String::with_capacity(body.len());
    let mut last = 0;
    for m in TAG.captures_iter(body) {
        let all = m.get(0).unwrap();
        out.push_str(&body[last..all.start()]);
        last = all.end();
        if let Some(name) = m.get(2) {
            let name = name.as_str().to_ascii_lowercase();
            if BLOCKS.contains(&name.as_str()) && (name == "br" || !m[1].is_empty()) {
                out.push('\n');
            }
        }
    }
    out.push_str(&body[last..]);
    decode_entities(&out)
}

/// Decodes the common named entities and numeric character references.
pub(crate) fn decode_entities(s: &str) -> String {
    static ENTITY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});").unwrap()
    });
    ENTITY
        .replace_all(s, |c: &regex::Captures| {
            let e = &c[1];
            let ch = if let Some(hex) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
                u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            } else if let Some(dec) = e.strip_prefix('#') {
                dec.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match e {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ => None,
                }
            };
            ch.map(String::from).unwrap_or_else(|| c[0].to_string())
        })
        .into_owned()
}

// ---------------------------------------------------------------------------
// TimingUtils / OnlineSimpleLinearRegression (commonlib).
