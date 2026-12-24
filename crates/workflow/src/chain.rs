//! Build a workflow from captured requests: a chain that sends them again
//! in order, with the values each took from an earlier answer (a CSRF
//! token, a bearer token, an id) read from that answer at run time.
//!
//! A chain is an ordinary workflow of one shape: a `send` step per request,
//! each followed by `extract` steps that read its answer. Everything that
//! runs, saves, schedules or edits workflows takes it as it is.
//!
//! A value is linked only when the captured traffic shows where it came
//! from: it is in an earlier answer, no request up to that answer had it
//! (so the client did not choose it), and the extraction written for it
//! gives exactly that value on the captured answer. What does not pass
//! stays as captured. Cookies set by an answer need no link: the chain
//! runs with the workflow's cookie jar (`cookies: true`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use oxytalon_model::Error;
use oxytalon_session::extract::{attr, tags};
use oxytalon_session::message::{Message, splice};
use serde::Serialize;
use serde_json::Value;

use crate::policy::{Policy, SAFE_METHODS, request_method};
use crate::{FORMAT, INPUTS, Op, Step, Workflow};

/// Most requests in one chain.
pub const MAX_REQUESTS: usize = 30;

/// Most links in one chain (the workflow's step limit less its sends).
const MAX_LINKS: usize = crate::MAX_STEPS - MAX_REQUESTS;

/// Most values of one request that are looked for in earlier answers.
const MAX_CANDIDATES: usize = 400;

/// Most JSON values of an answer that are compared with a value.
const MAX_JSON_NODES: usize = 50_000;

/// The parameter that stands for a literal `{{` in a captured request
/// (templates have no escape for it).
const BRACES: &str = "open_braces";

/// One captured request, ready to send as HTTP/1.1, and its answer.
#[derive(Debug, Clone)]
pub struct Captured {
    /// The flow, for messages.
    pub flow: i64,
    /// `https://host[:port]`.
    pub target: String,
    pub request: Vec<u8>,
    /// Head and decoded body; `None` when there was no answer.
    pub response: Option<Vec<u8>>,
}

/// A value one request takes from an earlier answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub variable: String,
    /// The request (1-based) whose answer has it, and where.
    pub from: usize,
    pub found: String,
    /// The request (1-based) that uses it, and where.
    pub to: usize,
    pub used: String,
}

/// What [`from_captured`] built.
#[derive(Debug, Clone, Serialize)]
pub struct Chain {
    pub workflow: Workflow,
    pub links: Vec<Link>,
    /// What the person should know: changes made to the requests, answers
    /// that are missing.
    pub notes: Vec<String>,
}

/// How to read a value a person points at in an answer.
#[derive(Debug, Clone, Serialize)]
pub struct Reading {
    /// An `extract` step; its `from` and `into` are placeholders.
    pub extract: Op,
    /// Where it was found, for people (`JSON data.token`).
    pub place: String,
    /// A name for the variable.
    pub name: String,
    /// The value is URL-encoded in the answer: use `{{name|url decode}}`.
    pub url_encoded: bool,
}

/// An `extract` step that reads `value` from this answer, and will read
/// the value at the same place from the next one.
pub fn reading(response: &[u8], value: &str) -> Result<Reading, Error> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(Error::invalid(
            "pick a value on one line of the answer to read",
        ));
    }
    let f = find(response, value, true).ok_or_else(|| {
        Error::invalid(
            "nothing in the answer marks this value; write a regex with a group around it",
        )
    })?;
    Ok(Reading {
        name: unique(f.name.as_deref().unwrap_or("value"), &mut reserved()),
        extract: f.op,
        place: f.place,
        url_encoded: f.decode,
    })
}

/// Names a value read must not take.
fn reserved() -> BTreeSet<String> {
    let mut names: BTreeSet<String> = INPUTS.iter().map(|s| s.to_string()).collect();
    names.insert(BRACES.into());
    names
}

/// How a value is written where a request has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enc {
    Plain,
    Url,
}

/// A value in a request.
#[derive(Debug, Clone)]
struct Spot {
    span: Range<usize>,
    value: String,
    enc: Enc,
    /// The parameter, header or field it is in: names the variable.
    name: String,
    place: String,
}

/// How to read a value from an answer.
#[derive(Debug, Clone)]
struct Found {
    op: Op,
    /// The value has to be URL-decoded after reading.
    decode: bool,
    /// The variable's name, when the source has one.
    name: Option<String>,
    place: String,
}

/// Build a chain named `name` from requests in the order they were sent.
pub fn from_captured(name: &str, captured: &[Captured]) -> Result<Chain, Error> {
    if captured.is_empty() {
        return Err(Error::invalid("a chain needs at least one request"));
    }
    if captured.len() > MAX_REQUESTS {
        return Err(Error::invalid(format!(
            "{} requests; a chain takes at most {MAX_REQUESTS}",
            captured.len()
        )));
    }
    let mut notes = Vec::new();
    let mut texts = Vec::new();
    for c in captured {
        let (raw, dropped) = without_conditions(&c.request);
        if dropped {
            notes.push(format!(
                "flow {}: If-None-Match and If-Modified-Since left out, so the server answers in full",
                c.flow
            ));
        }
        let text = String::from_utf8(raw).map_err(|_| {
            Error::invalid(format!(
                "flow {}: the request has bytes that are not UTF-8 text, which a workflow cannot hold",
                c.flow
            ))
        })?;
        texts.push(text);
        if c.response.is_none() {
            notes.push(format!(
                "flow {} has no recorded answer, so nothing could be linked to it",
                c.flow
            ));
        }
    }

    // Which variable holds a value, and how it is written in a template.
    let mut linked: BTreeMap<String, (String, usize, Found)> = BTreeMap::new();
    let mut extracts: Vec<Vec<Op>> = vec![Vec::new(); captured.len()];
    let mut links = Vec::new();
    let mut names = reserved();
    names.extend((1..=captured.len()).map(step_var));
    let mut braces = false;
    let mut requests = Vec::new();

    for (k, text) in texts.iter().enumerate() {
        // Cookies an earlier answer set come from the jar.
        let from_jar: BTreeSet<String> = captured[..k]
            .iter()
            .filter_map(|c| c.response.as_deref())
            .flat_map(set_cookie_pairs)
            .map(|(n, _)| n)
            .collect();
        let mut spots = spots(text, &from_jar);
        spots.sort_by_key(|s| s.span.start);
        let mut edits: Vec<(Range<usize>, String)> = Vec::new();
        for s in spots {
            if edits.last().is_some_and(|(r, _)| r.end > s.span.start) {
                continue;
            }
            // `{` right before a template would open it one character early.
            if text[..s.span.start].ends_with('{') {
                continue;
            }
            if !linked.contains_key(&s.value) {
                if links.len() >= MAX_LINKS {
                    continue;
                }
                let Some((from, found)) = origin(&captured[..k], &texts[..k], &s) else {
                    continue;
                };
                let hint = found.name.clone().unwrap_or_else(|| s.name.clone());
                let var = unique(&hint, &mut names);
                let mut op = found.op.clone();
                if let Op::Extract {
                    from: src, into, ..
                } = &mut op
                {
                    *src = step_var(from + 1);
                    *into = var.clone();
                }
                extracts[from].push(op);
                linked.insert(s.value.clone(), (var, from, found));
            }
            let (var, from, found) = &linked[&s.value];
            let mut insert = format!("{{{{{var}");
            if found.decode {
                insert.push_str("|url decode");
            }
            if s.enc == Enc::Url {
                insert.push_str("|url");
            }
            insert.push_str("}}");
            links.push(Link {
                variable: var.clone(),
                from: from + 1,
                found: found.place.clone(),
                to: k + 1,
                used: s.place.clone(),
            });
            edits.push((s.span, insert));
        }
        let (request, had_braces) = assemble(text, &edits);
        braces |= had_braces;
        requests.push(request);
    }

    let mut methods: Vec<String> = SAFE_METHODS.iter().map(|m| m.to_string()).collect();
    let mut steps = Vec::new();
    for (k, request) in requests.into_iter().enumerate() {
        if let Some(m) = request_method(&captured[k].request)
            && !methods.contains(&m.to_ascii_uppercase())
        {
            methods.push(m.to_ascii_uppercase());
        }
        steps.push(step(
            Some(step_var(k + 1)),
            Op::Send {
                request,
                target: Some(captured[k].target.clone()),
                into: step_var(k + 1),
                update_content_length: true,
            },
        ));
        steps.extend(extracts[k].drain(..).map(|op| step(None, op)));
    }
    if braces {
        notes.push(format!(
            "\"{{{{\" in a request is written {{{{{BRACES}}}}} (a parameter), because it opens a template"
        ));
    }
    let widened = methods.len() > SAFE_METHODS.len();
    let workflow = Workflow {
        name: name.to_string(),
        description: String::new(),
        format: FORMAT,
        max_sends: captured.len() as u32,
        params: braces
            .then(|| (BRACES.to_string(), Some("{{".to_string())))
            .into_iter()
            .collect(),
        policy: widened.then(|| Policy {
            methods,
            ..Policy::default()
        }),
        menu: None,
        cookies: true,
        steps,
        connections: Vec::new(),
    };
    workflow.compile()?;
    Ok(Chain {
        workflow,
        links,
        notes,
    })
}

fn step(id: Option<String>, op: Op) -> Step {
    Step {
        id,
        when: None,
        next: None,
        pos: None,
        op,
    }
}

/// The id of the nth send, and the variable its answer goes into.
fn step_var(n: usize) -> String {
    format!("step{n}")
}

/// A variable name from `hint`, not used yet.
fn unique(hint: &str, taken: &mut BTreeSet<String>) -> String {
    let mut base: String = hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    base = base.trim_matches('_').to_string();
    if base.is_empty() || base.starts_with(|c: char| c.is_ascii_digit()) {
        base = "value".into();
    }
    let mut name = base.clone();
    let mut n = 2;
    while !taken.insert(name.clone()) {
        name = format!("{base}_{n}");
        n += 1;
    }
    name
}

/// The request with its edits, and `{{` elsewhere written as a parameter.
fn assemble(text: &str, edits: &[(Range<usize>, String)]) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut braces = false;
    let mut literal = |s: &str, out: &mut String| {
        braces |= s.contains("{{");
        out.push_str(&s.replace("{{", &format!("{{{{{BRACES}}}}}")));
    };
    let mut at = 0;
    for (r, with) in edits {
        literal(&text[at..r.start], &mut out);
        out.push_str(with);
        at = r.end;
    }
    literal(&text[at..], &mut out);
    (out, braces)
}

/// The request without its cache conditions: a replayed `304` has no body
/// to read a value from.
fn without_conditions(raw: &[u8]) -> (Vec<u8>, bool) {
    let m = Message::parse(raw);
    let edits: Vec<(Range<usize>, Vec<u8>)> = m
        .headers()
        .into_iter()
        .filter(|h| {
            let n = &raw[h.name.clone()];
            n.eq_ignore_ascii_case(b"if-none-match") || n.eq_ignore_ascii_case(b"if-modified-since")
        })
        .map(|h| {
            let end = raw[h.line.end..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(raw.len(), |p| h.line.end + p + 1);
            (h.line.start..end, Vec::new())
        })
        .collect();
    (splice(raw, &edits), !edits.is_empty())
}

/// Headers whose values come from the browser or follow the request.
fn is_ordinary_header(name: &str) -> bool {
    const ORDINARY: [&str; 17] = [
        "host",
        "content-length",
        "content-type",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "user-agent",
        "origin",
        "referer",
        "cache-control",
        "pragma",
        "te",
        "dnt",
        "priority",
        "upgrade-insecure-requests",
        "range",
    ];
    ORDINARY.contains(&name) || name.starts_with("sec-") || name.starts_with("accept")
}

/// Whether a value is distinctive enough to be linked. A value read from a
/// named field may be shorter than one found somewhere in the text.
fn distinctive(v: &str, loose: bool) -> bool {
    if v.len() > 16 * 1024 || v.chars().any(char::is_control) {
        return false;
    }
    let digit = v.bytes().any(|b| b.is_ascii_digit());
    if loose {
        v.len() >= 12 && digit || v.len() >= 20
    } else {
        v.len() >= 4 && digit || v.len() >= 12
    }
}

/// The values of a request that an earlier answer may have given.
fn spots(text: &str, from_jar: &BTreeSet<String>) -> Vec<Spot> {
    let raw = text.as_bytes();
    let m = Message::parse(raw);
    let mut out = Vec::new();
    if let Some(t) = m.target_span() {
        target_spots(text, t, &mut out);
    }
    for h in m.headers() {
        let name = text[h.name.clone()].to_ascii_lowercase();
        let v = h.value;
        if name == "cookie" {
            let mut at = v.start;
            for pair in text[v.clone()].split(';') {
                let start = at + (pair.len() - pair.trim_start().len());
                at += pair.len() + 1;
                let pair = pair.trim();
                if let Some((n, val)) = pair.split_once('=')
                    && !from_jar.contains(n)
                {
                    let vs = start + n.len() + 1;
                    out.push(Spot {
                        span: vs..vs + val.len(),
                        value: val.into(),
                        enc: Enc::Plain,
                        name: n.into(),
                        place: format!("cookie {n}"),
                    });
                }
            }
        } else if !is_ordinary_header(&name) {
            // `Bearer abc`: the token is the last word.
            let value = &text[v.clone()];
            let start = value.rfind(' ').map_or(v.start, |p| v.start + p + 1);
            out.push(Spot {
                span: start..v.end,
                value: text[start..v.end].into(),
                enc: Enc::Plain,
                name: if name == "authorization" {
                    "token".into()
                } else {
                    name.strip_prefix("x-").unwrap_or(&name).to_string()
                },
                place: format!("header {name}"),
            });
        }
    }
    let body = m.head_end..raw.len();
    if !body.is_empty() {
        let kind = m.header("content-type").unwrap_or_default();
        let lower = kind.to_ascii_lowercase();
        if lower.contains("x-www-form-urlencoded") {
            pair_spots(text, body, "form field", &mut out);
        } else if lower.contains("multipart/form-data") {
            multipart_spots(text, body, &kind, &mut out);
        } else if lower.contains("json") || text[body.clone()].trim_start().starts_with(['{', '['])
        {
            json_spots(text, body, &mut out);
        }
    }
    out.retain(|s| distinctive(&s.value, false));
    out.truncate(MAX_CANDIDATES);
    out
}

fn target_spots(text: &str, t: Range<usize>, out: &mut Vec<Spot>) {
    let target = &text[t.clone()];
    let end = target.find('#').unwrap_or(target.len());
    let q = target[..end].find('?');
    let path = &target[..q.unwrap_or(end)];
    let mut at = t.start;
    let mut before = "";
    for seg in path.split('/') {
        if !seg.is_empty() {
            let place = if before.is_empty() {
                "path".to_string()
            } else {
                format!("path after /{before}")
            };
            out.push(Spot {
                span: at..at + seg.len(),
                value: percent_decode(seg, false),
                enc: Enc::Url,
                name: format!("{}_id", before.trim_end_matches('s')),
                place,
            });
        }
        before = seg;
        at += seg.len() + 1;
    }
    if let Some(q) = q {
        pair_spots(text, t.start + q + 1..t.start + end, "query", out);
    }
}

/// The values of `a=1&b=2`.
fn pair_spots(text: &str, r: Range<usize>, what: &str, out: &mut Vec<Spot>) {
    let mut at = r.start;
    for pair in text[r].split('&') {
        if let Some((n, v)) = pair.split_once('=') {
            // A last pair may be followed by a line break.
            let v = v.trim_end_matches(['\r', '\n']);
            let vs = at + n.len() + 1;
            let name = percent_decode(n, true);
            out.push(Spot {
                span: vs..vs + v.len(),
                value: percent_decode(v, true),
                enc: Enc::Url,
                place: format!("{what} {name}"),
                name,
            });
        }
        at += pair.len() + 1;
    }
}

fn multipart_spots(text: &str, r: Range<usize>, kind: &str, out: &mut Vec<Spot>) {
    let Some(b) = kind
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(n, _)| n.eq_ignore_ascii_case("boundary"))
        .map(|(_, v)| format!("--{}", v.trim_matches('"')))
    else {
        return;
    };
    let mut at = r.start;
    for part in text[r].split(b.as_str()) {
        let start = at;
        at += part.len() + b.len();
        let Some(blank) = part.find("\r\n\r\n") else {
            continue;
        };
        let head = &part[..blank];
        if head.to_ascii_lowercase().contains("filename") {
            continue;
        }
        let Some(name) = head
            .split_once("name=\"")
            .and_then(|(_, r)| r.split_once('"'))
        else {
            continue;
        };
        let Some(value) = part[blank + 4..].strip_suffix("\r\n") else {
            continue;
        };
        let vs = start + blank + 4;
        out.push(Spot {
            span: vs..vs + value.len(),
            value: value.into(),
            enc: Enc::Plain,
            name: name.0.into(),
            place: format!("form field {}", name.0),
        });
    }
}

/// The strings and numbers of a JSON body, with the key each belongs to.
/// Strings written with escapes are left out: a value put in their place
/// would have to be escaped the same way.
fn json_spots(text: &str, r: Range<usize>, out: &mut Vec<Spot>) {
    let b = text.as_bytes();
    let mut i = r.start;
    let mut key = String::new();
    while i < r.end {
        match b[i] {
            b'"' => {
                let start = i + 1;
                let mut escaped = false;
                i = start;
                while i < r.end && b[i] != b'"' {
                    if b[i] == b'\\' {
                        escaped = true;
                        i += 1;
                    }
                    i += 1;
                }
                let end = i.min(r.end);
                i = end + 1;
                let is_key = text
                    .get(i..r.end)
                    .is_some_and(|s| s.trim_start().starts_with(':'));
                if !text.is_char_boundary(end) {
                    return;
                }
                if is_key {
                    key = text[start..end].to_string();
                } else if !escaped {
                    out.push(json_spot(text, start..end, &key));
                }
            }
            c if c == b'-' || c.is_ascii_digit() => {
                let start = i;
                while i < r.end && matches!(b[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    i += 1;
                }
                out.push(json_spot(text, start..i, &key));
            }
            _ => i += 1,
        }
    }
}

fn json_spot(text: &str, span: Range<usize>, key: &str) -> Spot {
    Spot {
        value: text[span.clone()].into(),
        span,
        enc: Enc::Plain,
        name: key.into(),
        place: if key.is_empty() {
            "JSON body".into()
        } else {
            format!("JSON field {key}")
        },
    }
}

fn percent_decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        match b[i] {
            b'%' => {
                match (
                    b.get(i + 1).copied().and_then(hex),
                    b.get(i + 2).copied().and_then(hex),
                ) {
                    (Some(h), Some(l)) => {
                        out.push(h << 4 | l);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The newest earlier answer that gave the client this value.
fn origin(captured: &[Captured], requests: &[String], s: &Spot) -> Option<(usize, Found)> {
    for j in (0..captured.len()).rev() {
        // The client had it before that answer: it is the client's own.
        if requests[..=j].iter().any(|r| mentions(r, &s.value)) {
            continue;
        }
        let Some(resp) = &captured[j].response else {
            continue;
        };
        if let Some(f) = find(resp, &s.value, false) {
            return Some((j, f));
        }
    }
    None
}

fn mentions(request: &str, value: &str) -> bool {
    request.contains(value) || {
        let enc = oxytalon_session::inject::url_encode(value);
        enc != value && request.contains(&enc)
    }
}

/// How to read the value from an answer: a named place when there is one,
/// else a regex on the text before it. Each is tried on the answer and
/// dropped unless it gives exactly the value. `picked`: a person chose the
/// value, so an ordinary header or a short word counts too.
fn find(resp: &[u8], v: &str, picked: bool) -> Option<Found> {
    let m = Message::parse(resp);
    let mut tries = Vec::new();
    if let Ok(json) = serde_json::from_slice::<Value>(m.body())
        && let Some((path, key)) = json_path_of(&json, v)
    {
        tries.push(Found {
            place: format!("JSON {path}"),
            op: extract(|x| x.json = Some(path.clone())),
            decode: false,
            name: key,
        });
    }
    for (tag, value_attr) in [("input", "value"), ("meta", "content")] {
        let named = tags(m.body(), tag)
            .into_iter()
            .filter(|a| attr(a, value_attr) == Some(v))
            .find_map(|a| {
                attr(&a, "name")
                    .or_else(|| attr(&a, "property"))
                    .map(str::to_string)
            });
        if let Some(n) = named {
            tries.push(Found {
                place: format!(
                    "{} {n}",
                    if tag == "input" {
                        "form field"
                    } else {
                        "meta tag"
                    }
                ),
                op: extract(|x| {
                    if tag == "input" {
                        x.form = Some(n.clone())
                    } else {
                        x.meta = Some(n.clone())
                    }
                }),
                decode: false,
                name: Some(n.clone()),
            });
        }
    }
    for (n, val) in set_cookie_pairs(resp) {
        let decode = val != v;
        if !decode || percent_decode(&val, false) == v {
            tries.push(Found {
                place: format!("cookie {n}"),
                op: extract(|x| x.cookie = Some(n.clone())),
                decode,
                name: Some(n.clone()),
            });
        }
    }
    for h in m.headers() {
        let name = String::from_utf8_lossy(&resp[h.name.clone()]).to_ascii_lowercase();
        if name == "set-cookie" || name.starts_with(':') || (!picked && is_ordinary_header(&name)) {
            continue;
        }
        let val = String::from_utf8_lossy(&resp[h.value.clone()]).into_owned();
        if val == v {
            tries.push(Found {
                place: format!("header {name}"),
                op: extract(|x| x.header = Some(name.clone())),
                decode: false,
                name: Some(name.strip_prefix("x-").unwrap_or(&name).to_string()),
            });
        } else if let Some(re) = regex_before(&val, v, true) {
            tries.push(Found {
                place: format!("header {name}"),
                op: extract(|x| {
                    x.header = Some(name.clone());
                    x.regex = Some(re.clone());
                }),
                decode: false,
                name: None,
            });
        }
    }
    if (picked || distinctive(v, true))
        && let Ok(body) = std::str::from_utf8(m.body())
        && let Some(re) = regex_before(body, v, false)
    {
        tries.push(Found {
            place: "text of the body".into(),
            op: extract(|x| {
                x.part = Some(crate::Part::Body);
                x.regex = Some(re.clone());
            }),
            decode: false,
            name: None,
        });
    }
    tries.into_iter().find(|f| gives(resp, f, v))
}

/// Whether the extraction reads exactly `v` from the answer.
fn gives(resp: &[u8], f: &Found, v: &str) -> bool {
    let Some(got) = crate::run::extract_once(resp, &f.op) else {
        return false;
    };
    let got = String::from_utf8_lossy(&got);
    if f.decode {
        percent_decode(&got, false) == v
    } else {
        got == v
    }
}

/// The fields of an `extract` step this module fills in.
#[derive(Default)]
struct Read {
    header: Option<String>,
    cookie: Option<String>,
    json: Option<String>,
    form: Option<String>,
    meta: Option<String>,
    regex: Option<String>,
    part: Option<crate::Part>,
}

/// An `extract` step; its variables are named once the value is linked.
fn extract(fill: impl FnOnce(&mut Read)) -> Op {
    let mut r = Read::default();
    fill(&mut r);
    Op::Extract {
        from: step_var(1),
        into: "value".into(),
        header: r.header,
        cookie: r.cookie,
        json: r.json,
        form: r.form,
        meta: r.meta,
        group: r.regex.is_some().then_some(1),
        regex: r.regex,
        part: r.part,
    }
}

/// The path of the first string or number that reads as `v`, and the key
/// it is under.
fn json_path_of(json: &Value, v: &str) -> Option<(String, Option<String>)> {
    let mut left = MAX_JSON_NODES;
    let mut stack: Vec<(&Value, String, Option<&str>)> = vec![(json, String::new(), None)];
    while let Some((node, path, key)) = stack.pop() {
        left = left.checked_sub(1)?;
        let hit = match node {
            Value::String(s) => s == v,
            Value::Number(n) => n.to_string() == v,
            Value::Object(o) => {
                // Reversed, so the document's first match is met first.
                for (k, x) in o.iter().rev() {
                    let plain = !k.is_empty()
                        && k.chars()
                            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' ' | ':'));
                    let path = if plain && path.is_empty() {
                        k.clone()
                    } else if plain {
                        format!("{path}.{k}")
                    } else if !k.contains('"') {
                        format!("{path}[\"{k}\"]")
                    } else {
                        continue;
                    };
                    stack.push((x, path, Some(k)));
                }
                false
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate().rev() {
                    stack.push((x, format!("{path}[{i}]"), key));
                }
                false
            }
            _ => false,
        };
        if hit && !path.is_empty() {
            return Some((path, key.map(str::to_string)));
        }
    }
    None
}

/// The names and values an answer's `Set-Cookie` headers set.
fn set_cookie_pairs(resp: &[u8]) -> Vec<(String, String)> {
    Message::parse(resp)
        .headers_named("set-cookie")
        .into_iter()
        .filter_map(|h| {
            let v = String::from_utf8_lossy(&resp[h.value]).into_owned();
            let (n, val) = v.split(';').next()?.split_once('=')?;
            let val = val.trim();
            (!val.is_empty()).then(|| (n.trim().to_string(), val.to_string()))
        })
        .collect()
}

/// A regex whose first match has `v` as its group 1: the literal text
/// before the value, taken longer until nothing earlier in `text` matches.
fn regex_before(text: &str, v: &str, from_start: bool) -> Option<String> {
    let class = class_of(v);
    for (at, _) in text.match_indices(v).take(8) {
        let line = text[..at].rfind('\n').map_or(0, |p| p + 1);
        for len in [8usize, 16, 32, 64, 128] {
            let mut start = at.saturating_sub(len).max(line);
            while !text.is_char_boundary(start) {
                start += 1;
            }
            let before = &text[start..at];
            if before.trim().is_empty() && !(from_start && start == 0) {
                continue;
            }
            let anchor = if from_start && start == 0 { "^" } else { "" };
            let re = format!("{anchor}{}({class})", regex::escape(before));
            let first = regex::Regex::new(&re).ok().and_then(|r| {
                r.captures(text)
                    .and_then(|c| c.get(1).map(|m| m.as_str() == v))
            });
            if first == Some(true) {
                return Some(re);
            }
            if start == line {
                break;
            }
        }
    }
    None
}

/// A character class for values like `v`: another run's token has other
/// characters of the same kind and maybe another length.
fn class_of(v: &str) -> String {
    let all = |f: fn(u8) -> bool| v.bytes().all(f);
    if all(|b| b.is_ascii_digit()) {
        "[0-9]+".into()
    } else if all(|b| b.is_ascii_hexdigit() || b == b'-') {
        "[0-9A-Fa-f-]+".into()
    } else if all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        "[A-Za-z0-9_.-]+".into()
    } else {
        "[^\"'<>&\\s]+".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        HostError, RunInput, RunOptions, RunStatus, SendRequest, Sent,
        run::{Host, run_with},
    };

    fn cap(flow: i64, request: &str, response: &str) -> Captured {
        Captured {
            flow,
            target: "https://shop.test".into(),
            request: request.as_bytes().to_vec(),
            response: (!response.is_empty()).then(|| response.as_bytes().to_vec()),
        }
    }

    fn requests(c: &Chain) -> Vec<String> {
        c.workflow
            .steps
            .iter()
            .filter_map(|s| match &s.op {
                Op::Send { request, .. } => Some(request.clone()),
                _ => None,
            })
            .collect()
    }

    fn found(c: &Chain) -> Vec<(String, String, String)> {
        c.links
            .iter()
            .map(|l| (l.variable.clone(), l.found.clone(), l.used.clone()))
            .collect()
    }

    fn login() -> Vec<Captured> {
        vec![
            cap(
                1,
                "GET /login HTTP/1.1\r\nHost: shop.test\r\nIf-None-Match: \"x\"\r\n\r\n",
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=anon-111222; Path=/\r\n\r\n<form><input name=\"csrf\" value=\"tok+1/AbC9=\"></form>",
            ),
            cap(
                2,
                "POST /login HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=anon-111222; lang=en\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 40\r\n\r\nuser=alice1234&csrf=tok%2B1%2FAbC9%3D",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"user\":\"alice1234\",\"auth\":{\"access_token\":\"eyJh.abc123.zz\"},\"orders\":[{\"id\":98765}]}",
            ),
            cap(
                3,
                "GET /orders/98765?user=alice1234 HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer eyJh.abc123.zz\r\nCookie: sid=anon-111222\r\n\r\n",
                "HTTP/1.1 200 OK\r\n\r\nok",
            ),
        ]
    }

    #[test]
    fn values_are_linked_to_the_answers_that_gave_them() {
        let c = from_captured("login", &login()).unwrap();
        assert_eq!(
            found(&c),
            [
                ("csrf", "form field csrf", "form field csrf"),
                ("id", "JSON orders[0].id", "path after /orders"),
                (
                    "access_token",
                    "JSON auth.access_token",
                    "header authorization"
                ),
            ]
            .map(|(a, b, d)| (a.to_string(), b.to_string(), d.to_string()))
        );
        let r = requests(&c);
        assert!(!r[0].contains("If-None-Match"), "{}", r[0]);
        assert!(
            r[1].ends_with("user=alice1234&csrf={{csrf|url}}"),
            "{}",
            r[1]
        );
        // The name came from the client, so it stays; the jar has the cookie.
        assert!(r[2].starts_with("GET /orders/{{id|url}}?user=alice1234 "));
        assert!(r[2].contains("Authorization: Bearer {{access_token}}\r\n"));
        assert!(r[1].contains("Cookie: sid=anon-111222; lang=en"));
        assert!(c.workflow.cookies);
        assert_eq!(c.workflow.max_sends, 3);
        let p = c.workflow.policy.as_ref().unwrap();
        assert!(p.methods.contains(&"POST".to_string()));
        assert!(p.widens().len() == 1);
        assert_eq!(c.notes.len(), 1, "{:?}", c.notes);
    }

    /// A server that hands out new values and only takes those.
    struct Lab {
        seen: Vec<String>,
    }

    impl Host for Lab {
        async fn command(
            &mut self,
            _: crate::run::CommandRequest,
        ) -> Result<crate::run::CommandDone, HostError> {
            unreachable!("a chain runs no commands")
        }

        async fn send(&mut self, req: SendRequest) -> Result<Sent, HostError> {
            self.seen.push(String::from_utf8(req.raw).unwrap());
            let response = match self.seen.len() {
                1 => {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=NEW; Path=/\r\nSet-Cookie: deep=1; Path=/other\r\nSet-Cookie: foreign=1; Domain=evil.test\r\n\r\n<input value='n&amp;w 2' name=csrf>"
                }
                2 => {
                    "HTTP/1.1 200 OK\r\n\r\n{\"auth\":{\"access_token\":\"T2\"},\"orders\":[{\"id\":5}]}"
                }
                _ => "HTTP/1.1 200 OK\r\n\r\n",
            };
            Ok(Sent {
                response: response.into(),
                flow_id: None,
                error: None,
            })
        }
    }

    fn run(wf: &Workflow) -> (crate::Report, Vec<String>) {
        let mut lab = Lab { seen: Vec::new() };
        let report = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_with(
                &wf.compile().unwrap(),
                RunInput::default(),
                &mut lab,
                RunOptions::default(),
            ));
        (report, lab.seen)
    }

    #[test]
    fn a_run_uses_the_new_values_and_cookies() {
        let mut wf = from_captured("login", &login()).unwrap().workflow;
        let (report, seen) = run(&wf);
        assert_eq!(report.status, RunStatus::Completed, "{report:?}");
        assert!(seen[1].contains("csrf=n%26w%202"), "{}", seen[1]);
        assert!(
            seen[1].contains("Cookie: sid=NEW; lang=en\r\n"),
            "{}",
            seen[1]
        );
        assert!(seen[2].starts_with("GET /orders/5?"), "{}", seen[2]);
        assert!(seen[2].contains("Bearer T2\r\n"));
        assert!(seen[2].contains("Cookie: sid=NEW\r\n"), "{}", seen[2]);
        assert!(report.log.iter().any(|l| l.contains("Set-Cookie ignored")));

        // Without the jar the requests go out as written.
        wf.cookies = false;
        let (_, seen) = run(&wf);
        assert!(seen[2].contains("Cookie: sid=anon-111222\r\n"));
    }

    #[test]
    fn other_sources_and_places() {
        let c = from_captured(
            "more",
            &[
                cap(
                    1,
                    "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: /cb?code=abc123def&x=1\r\nX-Nonce: nn-12345\r\nSet-Cookie: XSRF-TOKEN=a1b2%3D; Path=/\r\n\r\n<meta name=\"page-key\" content=\"pk_99887766\">\nvar boot = {key:'unused',\n  apiKey: 'K-1234567890-abc'};",
                ),
                cap(
                    2,
                    "POST /cb?code=abc123def HTTP/1.1\r\nHost: a\r\nX-Nonce: nn-12345\r\nX-XSRF-TOKEN: a1b2=\r\nCookie: k=pk_99887766\r\nContent-Type: application/json\r\n\r\n{\"tpl\":\"{{x}}\",\"key\":\"K-1234567890-abc\",\"esc\":\"a\\\"b\"}",
                    "",
                ),
                cap(
                    3,
                    "POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=BB\r\n\r\n--BB\r\nContent-Disposition: form-data; name=\"nonce\"\r\n\r\nnn-12345\r\n--BB--\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n",
                ),
            ],
        )
        .unwrap();
        let places: Vec<_> = c
            .links
            .iter()
            .map(|l| (l.found.as_str(), l.used.as_str()))
            .collect();
        assert_eq!(
            places,
            [
                ("header location", "query code"),
                ("header x-nonce", "header x-nonce"),
                ("cookie XSRF-TOKEN", "header x-xsrf-token"),
                ("meta tag page-key", "cookie k"),
                ("text of the body", "JSON field key"),
                ("header x-nonce", "form field nonce"),
            ]
        );
        let r = requests(&c);
        assert!(
            r[1].contains("X-XSRF-TOKEN: {{xsrf_token|url decode}}\r\n"),
            "{}",
            r[1]
        );
        assert!(r[1].contains("{\"tpl\":\"{{open_braces}}x}}\""), "{}", r[1]);
        assert!(r[2].contains("\r\n\r\n{{nonce}}\r\n--BB--"), "{}", r[2]);
        assert!(
            c.notes
                .iter()
                .any(|n| n.contains("flow 2 has no recorded answer"))
        );
        // The definition survives its own JSON.
        let back = Workflow::from_json(c.workflow.to_json().as_bytes()).unwrap();
        assert_eq!(back, c.workflow);
    }

    #[test]
    fn what_the_traffic_does_not_show_is_not_linked() {
        // Echoed input, short values, and words both sides happen to use.
        let c = from_captured(
            "echo",
            &[
                cap(
                    1,
                    "GET /?q=needle12345 HTTP/1.1\r\nHost: a\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n{\"q\":\"needle12345\",\"n\":12,\"type\":\"password\"}",
                ),
                cap(
                    2,
                    "GET /?q=needle12345&n=12&type=password HTTP/1.1\r\nHost: a\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n",
                ),
            ],
        )
        .unwrap();
        assert!(c.links.is_empty(), "{:?}", c.links);
        assert!(c.workflow.policy.is_none());

        assert!(from_captured("x", &[]).is_err());
        let many = vec![cap(1, "GET / HTTP/1.1\r\n\r\n", ""); MAX_REQUESTS + 1];
        assert!(from_captured("x", &many).is_err());
        let mut binary = cap(7, "", "");
        binary.request = b"POST / HTTP/1.1\r\n\r\n\xff\xfe".to_vec();
        let e = from_captured("x", &[binary]).unwrap_err();
        assert!(e.message.contains("flow 7"), "{}", e.message);
    }

    #[test]
    fn odd_requests_do_not_panic() {
        for body in [
            "{\"a",
            "{\"a\\",
            "[1,-",
            "\"é\\é",
            "{\"é\":\"é12345678901\"}",
            "%",
            "%é1",
        ] {
            let q = format!(
                "POST /%é?a=%&b=%C3 HTTP/1.1\r\nHost: a\r\nCookie: ;=; a\r\nContent-Type: application/json\r\n\r\n{body}"
            );
            let resp = format!("HTTP/1.1 200 OK\r\nX: é12345678901\r\n\r\né é12345678901 {body}");
            from_captured(
                "odd",
                &[cap(1, "GET / HTTP/1.1\r\n\r\n", &resp), cap(2, &q, &resp)],
            )
            .unwrap();
        }
    }

    #[test]
    fn a_picked_value_is_read_from_where_it_is() {
        let resp = b"HTTP/1.1 302 Found\r\nLocation: /done?state=ab\r\nServer: lab\r\n\r\n\
            <p>Order no. 7 is <b>open</b></p>";
        let read = |v: &str| reading(resp, v);
        // An ordinary header and a short value count: a person chose them.
        let r = read("ab").unwrap();
        assert_eq!(r.place, "header location");
        assert_eq!(read("lab").unwrap().place, "header server");
        let r = read("7").unwrap();
        assert_eq!(
            (r.place.as_str(), r.name.as_str()),
            ("text of the body", "value")
        );
        let got = crate::run::extract_once(resp, &r.extract).unwrap();
        assert_eq!(got.as_slice(), b"7");
        assert!(read("").is_err());
        assert!(read("not there").is_err());
        assert!(read("a\nb").is_err());
    }
}
