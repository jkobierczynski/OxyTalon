//! Transform tags: Hackvertor-style tags that transform the text they wrap.
//!
//! ```text
//! GET /?q=<@urlencode><@base64>{"user":"<@d_hex>61646d696e</@d_hex>"}</@base64></@urlencode> HTTP/1.1
//! ```
//!
//! Tags nest and are evaluated inside out, so layers of URL, base64, HTML
//! and hex encoding are written in the order they are peeled off. Every
//! tag works on bytes: binary content stays exact. The syntax is in
//! [`parse`](crate::parse) (`<@tag>..</@tag>`, `<@tag(args)>`, `<@tag/>`,
//! `<@raw>..</@raw>`), the tags in [`TAGS`].
//!
//! Pure: no I/O. The engine expands tags in requests a tool sends; the
//! clients show what a request becomes before it goes.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

mod chain;
mod parse;
mod tags;

pub use chain::{Chain, MAX_STEPS};
pub use tags::{ArgSpec, Category, Form, TAGS, TagInfo, info};

use parse::{Node, Tag};

/// Bounds on one expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes any tag produces, and the whole result.
    pub max_output: usize,
    /// Deepest nesting.
    pub max_depth: usize,
    /// Most tags in one input.
    pub max_tags: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_output: 16 * 1024 * 1024,
            max_depth: 64,
            max_tags: 10_000,
        }
    }
}

/// Encodes a message from JSON, for `<@grpc(type)>` and `<@protobuf(type)>`.
///
/// The crate knows no schemas: the engine supplies one built from the
/// stored gRPC models. Without one those tags fail with a reason.
pub trait MessageEncoder: Send + Sync {
    /// `json` as a protobuf message of `type_name` (the bare message, no
    /// gRPC frame), or why not.
    fn encode(&self, type_name: &str, json: &[u8]) -> Result<Vec<u8>, String>;
}

/// A shared [`MessageEncoder`].
#[derive(Clone)]
pub struct Messages(pub Arc<dyn MessageEncoder>);

impl fmt::Debug for Messages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Messages(..)")
    }
}

/// Runs a saved workflow on a value, for `<@workflow(name)>`: encodings of
/// an application's own. The engine supplies it; without one the tag fails
/// with a reason.
pub trait WorkflowRunner: Send + Sync {
    /// The output of workflow `name` with `input` as its payload, or why
    /// there is none.
    fn run(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, String>;
}

/// A shared [`WorkflowRunner`].
#[derive(Clone)]
pub struct Workflows(pub Arc<dyn WorkflowRunner>);

impl fmt::Debug for Workflows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Workflows(..)")
    }
}

/// What an expansion starts from.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Variables `<@get(name)/>` can read before any `<@set>`.
    pub vars: BTreeMap<String, Vec<u8>>,
    /// "Now" in milliseconds since the epoch; the clock when `None`.
    pub now_ms: Option<i64>,
    /// Seed for the random tags; from the clock when `None`.
    pub seed: Option<u64>,
    pub limits: Limits,
    /// Schemas for the protobuf tags; they fail without them.
    pub messages: Option<Messages>,
    /// Runs `<@workflow(name)>`; it fails without it.
    pub workflows: Option<Workflows>,
}

/// The result of an expansion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expanded {
    pub bytes: Vec<u8>,
    /// Tags evaluated.
    pub tags: usize,
    /// Variables at the end (given ones and those the tags set).
    pub vars: BTreeMap<String, Vec<u8>>,
    /// What is worth knowing: lenient decodes, a fixed `Content-Length`.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagError {
    pub message: String,
    /// Byte offset in the input (of the tag's `<@`).
    pub position: Option<usize>,
    /// The tag the error came from.
    pub tag: Option<String>,
}

impl TagError {
    pub fn new(message: impl Into<String>) -> Self {
        TagError {
            message: message.into(),
            position: None,
            tag: None,
        }
    }

    pub fn at(position: usize, message: impl Into<String>) -> Self {
        TagError {
            position: Some(position),
            ..TagError::new(message)
        }
    }

    pub(crate) fn with_position(mut self, position: usize) -> Self {
        self.position = Some(position);
        self
    }

    pub(crate) fn in_tag(mut self, tag: &str) -> Self {
        self.tag = Some(tag.to_string());
        self
    }

    fn shifted(mut self, by: usize) -> Self {
        if let Some(p) = &mut self.position {
            *p += by;
        }
        self
    }
}

impl fmt::Display for TagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(p) = self.position {
            write!(f, "at byte {p}: ")?;
        }
        if let Some(t) = &self.tag {
            write!(f, "<@{t}>: ")?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for TagError {}

/// Whether `input` may hold tags (a cheap test before [`expand`]).
pub fn has_tags(input: &[u8]) -> bool {
    input.windows(2).any(|w| w == b"<@") || input.windows(3).any(|w| w == b"</@")
}

/// Parse `input` and check every tag's name and arguments without running
/// anything. Returns the number of tags.
pub fn check(input: &[u8], limits: &Limits) -> Result<usize, TagError> {
    fn count(nodes: &[Node]) -> usize {
        nodes
            .iter()
            .map(|n| match n {
                Node::Text(_) => 0,
                Node::Tag(t) => 1 + t.body.as_deref().map_or(0, count),
            })
            .sum()
    }
    Ok(count(&parse::parse(input, limits)?))
}

/// Evaluate every tag in `input`.
pub fn expand(input: &[u8], options: &Options) -> Result<Expanded, TagError> {
    let mut cx = Cx::new(options);
    let bytes = cx.expand(input)?;
    Ok(cx.finish(bytes))
}

/// [`expand`] for a raw HTTP request (HTTP/1.x or a rendered HTTP/2 head):
/// the head and the body are expanded separately (a tag cannot span the
/// blank line; variables set in the head are seen in the body), and with
/// `fix_content_length` a `Content-Length` header is set to the new body
/// length when the body changed and there is no `Transfer-Encoding`.
pub fn expand_request(
    raw: &[u8],
    options: &Options,
    fix_content_length: bool,
) -> Result<Expanded, TagError> {
    let Some((head_end, sep)) = head_split(raw) else {
        return expand(raw, options);
    };
    let (head, body) = (&raw[..head_end], &raw[head_end + sep..]);
    let mut cx = Cx::new(options);
    let mut new_head = cx.expand(head)?;
    let new_body = cx.expand(body).map_err(|e| e.shifted(head_end + sep))?;
    if fix_content_length
        && new_body.len() != body.len()
        && let Some(note) = set_content_length(&mut new_head, new_body.len())
    {
        cx.notes.push(note);
    }
    let mut out = new_head;
    out.extend_from_slice(&raw[head_end..head_end + sep]);
    out.extend_from_slice(&new_body);
    if out.len() > options.limits.max_output {
        return Err(TagError::new(format!(
            "the request would be larger than {} bytes",
            options.limits.max_output
        )));
    }
    Ok(cx.finish(out))
}

/// `<@tag(args)>content</@tag>`, for clients that wrap a selection.
/// Arguments are quoted when they need it.
pub fn wrap(tag: &str, args: &[&str], content: &[u8]) -> Vec<u8> {
    let mut out = format!("<@{tag}").into_bytes();
    if !args.is_empty() {
        let quoted: Vec<String> = args.iter().map(|a| quote_arg(a)).collect();
        out.extend_from_slice(format!("({})", quoted.join(",")).as_bytes());
    }
    match info(tag).map(|i| i.form) {
        Some(Form::Empty) if content.is_empty() => out.extend_from_slice(b"/>"),
        _ => {
            out.push(b'>');
            out.extend_from_slice(content);
            out.extend_from_slice(format!("</@{tag}>").as_bytes());
        }
    }
    out
}

fn quote_arg(a: &str) -> String {
    let bare = !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if bare {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

/// Offset of the blank line ending the head, and its length.
fn head_split(raw: &[u8]) -> Option<(usize, usize)> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => Some((l, 2)),
        (Some(c), _) => Some((c, 4)),
        (None, Some(l)) => Some((l, 2)),
        (None, None) => None,
    }
}

fn set_content_length(head: &mut Vec<u8>, len: usize) -> Option<String> {
    let text = head.clone();
    let mut lines: Vec<&[u8]> = text.split(|&b| b == b'\n').collect();
    let has = |name: &[u8], line: &[u8]| {
        line.len() > name.len()
            && line[..name.len()].eq_ignore_ascii_case(name)
            && line[name.len()] == b':'
    };
    if lines.iter().any(|l| has(b"transfer-encoding", l)) {
        return None;
    }
    let idx = lines.iter().position(|l| has(b"content-length", l))?;
    let line = lines[idx];
    let cr = line.ends_with(b"\r");
    let name = &line[..b"content-length".len()];
    let mut new = name.to_vec();
    new.extend_from_slice(format!(": {len}").as_bytes());
    if cr {
        new.push(b'\r');
    }
    let old = String::from_utf8_lossy(line).trim().to_string();
    lines[idx] = &new;
    *head = lines.join(&b'\n');
    Some(format!("{old} set to {len}"))
}

/// One expansion's state.
pub(crate) struct Cx {
    pub vars: BTreeMap<String, Vec<u8>>,
    pub now_ms: i64,
    rng: u64,
    pub limits: Limits,
    pub tags: usize,
    pub notes: Vec<String>,
    pub messages: Option<Messages>,
    pub workflows: Option<Workflows>,
}

impl Cx {
    fn new(options: &Options) -> Self {
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Cx {
            vars: options.vars.clone(),
            now_ms: options.now_ms.unwrap_or(clock.as_millis() as i64),
            rng: options
                .seed
                .unwrap_or(clock.as_nanos() as u64 ^ 0x9e37_79b9_7f4a_7c15),
            limits: options.limits,
            tags: 0,
            notes: Vec::new(),
            messages: options.messages.clone(),
            workflows: options.workflows.clone(),
        }
    }

    fn finish(self, bytes: Vec<u8>) -> Expanded {
        Expanded {
            bytes,
            tags: self.tags,
            vars: self.vars,
            notes: self.notes,
        }
    }

    /// splitmix64: random enough for nonces and padding, not for secrets.
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn expand(&mut self, input: &[u8]) -> Result<Vec<u8>, TagError> {
        if !has_tags(input) {
            return Ok(input.to_vec());
        }
        let nodes = parse::parse(input, &self.limits)?;
        let out = self.nodes(&nodes)?;
        if out.len() > self.limits.max_output {
            return Err(TagError::new(format!(
                "the result would be larger than {} bytes",
                self.limits.max_output
            )));
        }
        Ok(out)
    }

    fn nodes(&mut self, nodes: &[Node]) -> Result<Vec<u8>, TagError> {
        let mut out = Vec::new();
        for n in nodes {
            match n {
                Node::Text(t) => out.extend_from_slice(t),
                Node::Tag(t) => {
                    let v = self.tag(t)?;
                    out.extend_from_slice(&v);
                }
            }
            if out.len() > self.limits.max_output {
                return Err(TagError::new(format!(
                    "the result would be larger than {} bytes",
                    self.limits.max_output
                )));
            }
        }
        Ok(out)
    }

    fn tag(&mut self, t: &Tag) -> Result<Vec<u8>, TagError> {
        let fail = |m: String| TagError::at(t.at, m).in_tag(&t.name);
        let input = match &t.body {
            Some(body) => self.nodes(body)?,
            None => Vec::new(),
        };
        let info = info(&t.name).ok_or_else(|| tags::unknown(&t.name).with_position(t.at))?;
        if info.form == Form::Empty && !input.is_empty() {
            return Err(fail(format!("takes no content; write <@{}/>", t.name)));
        }
        self.tags += 1;
        let out = tags::apply(&t.name, &t.args, &input, self).map_err(fail)?;
        if out.len() > self.limits.max_output {
            return Err(fail(format!(
                "the output would be larger than {} bytes",
                self.limits.max_output
            )));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
