//! GraphQL insertion points: inline argument literals in a document and the
//! GraphQL string literal encoder (plus the `variables` JSON encoding).
//!
//! The document scanner uses `oxytalon_apimodel::graphql::lexer` (the full
//! GraphQL lexer, byte offsets included). It walks operations, fragment
//! spreads and inline fragments, skips directives, and records every scalar
//! literal in a field argument (including nested object and list values)
//! with its byte range in the decoded query string. It is bounded: documents
//! over 1 MiB are skipped, at most 256 points are made, values deeper than 32
//! levels are left alone, and the walk stops at the point cap or after
//! 100,000 visited tokens (so exponential fragment spreads cannot hang it).

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use oxytalon_apimodel::graphql::lexer::{Tok, Token, lex};
use serde_json::Value;

use super::JsonKey;
use crate::raw::split_head_body;

/// Largest document scanned for inline argument points.
pub(super) const MAX_DOCUMENT: usize = 1 << 20;
/// Most insertion points made for one request.
pub(super) const MAX_POINTS: usize = 256;
/// Deepest selection or value nesting followed.
pub(super) const MAX_DEPTH: u32 = 32;
/// Most token visits one document walk may make (fragment spreads included).
pub(super) const MAX_STEPS: usize = 100_000;

/// What kind of literal an inline argument value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LitKind {
    String,
    Int,
    Float,
    Bool,
    Enum,
}

/// One literal argument inside a decoded GraphQL document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ArgPoint {
    /// Byte range of the literal in the decoded query string.
    pub range: Range<usize>,
    pub kind: LitKind,
    /// The literal's original value, decoded (string contents, number text,
    /// `true`/`false`, or the enum name).
    pub value: String,
    /// `<field path>.<arg>` (plus nested input field / list index), e.g.
    /// `user.id` or `createUser.input.name`.
    pub path: String,
}

struct Ctx<'a> {
    out: Vec<ArgPoint>,
    max: usize,
    src: &'a str,
    stack: Vec<String>,
    expanded: HashSet<String>,
    steps: usize,
}

impl Ctx<'_> {
    fn exhausted(&self) -> bool {
        self.out.len() >= self.max || self.steps >= MAX_STEPS
    }

    /// Count one visited token; false once the point cap or step budget is
    /// reached, so callers stop walking instead of expanding more fragments.
    fn tick(&mut self) -> bool {
        if self.exhausted() {
            return false;
        }
        self.steps += 1;
        true
    }
}

/// The GraphQL string literal of `s`: quotes, backslash, controls and
/// `"`/`\` escaped, the rest written as UTF-8.
pub(super) fn string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn punct(t: Option<&Token>, p: &str) -> bool {
    matches!(t.map(|t| &t.tok), Some(Tok::Punct(q)) if *q == p)
}

fn name_at(toks: &[Token], i: usize) -> Option<&str> {
    match toks.get(i).map(|t| &t.tok) {
        Some(Tok::Name(n)) => Some(n.as_str()),
        _ => None,
    }
}

/// Skip a balanced pair starting at `start` (which must be `open`); returns
/// the index just past its `close`.
fn skip_balanced(toks: &[Token], start: usize, open: &str, close: &str) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        if punct(toks.get(i), open) {
            depth += 1;
        } else if punct(toks.get(i), close) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    toks.len()
}

fn skip_directives(toks: &[Token], mut i: usize) -> usize {
    while punct(toks.get(i), "@") {
        i += 1;
        if matches!(toks.get(i).map(|t| &t.tok), Some(Tok::Name(_))) {
            i += 1;
        }
        if punct(toks.get(i), "(") {
            i = skip_balanced(toks, i, "(", ")");
        }
    }
    i
}

/// All inline literal argument points in `doc`, at most `max` and bounded
/// in document size, nesting and fragment cycles.
pub(super) fn arg_points(doc: &str, max: usize) -> Vec<ArgPoint> {
    if max == 0 || doc.len() > MAX_DOCUMENT {
        return Vec::new();
    }
    let Ok(toks) = lex(doc) else {
        return Vec::new();
    };
    let mut fragments: HashMap<String, Vec<Token>> = HashMap::new();
    let mut operations: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if punct(toks.get(i), "{") {
            operations.push(i);
            i = skip_balanced(&toks, i, "{", "}");
            continue;
        }
        match name_at(&toks, i) {
            Some("query" | "mutation" | "subscription") => {
                i += 1;
                if matches!(toks.get(i).map(|t| &t.tok), Some(Tok::Name(_))) {
                    i += 1; // operation name
                }
                if punct(toks.get(i), "(") {
                    i = skip_balanced(&toks, i, "(", ")");
                }
                i = skip_directives(&toks, i);
                if punct(toks.get(i), "{") {
                    operations.push(i);
                    i = skip_balanced(&toks, i, "{", "}");
                } else {
                    i += 1;
                }
            }
            Some("fragment") => {
                i += 1;
                let Some(fname) = name_at(&toks, i).map(str::to_string) else {
                    i += 1;
                    continue;
                };
                i += 1;
                if name_at(&toks, i) == Some("on") {
                    i += 1;
                }
                if matches!(toks.get(i).map(|t| &t.tok), Some(Tok::Name(_))) {
                    i += 1; // type condition
                }
                i = skip_directives(&toks, i);
                if punct(toks.get(i), "{") {
                    let end = skip_balanced(&toks, i, "{", "}");
                    fragments.insert(fname, toks[i..end.min(toks.len())].to_vec());
                    i = end;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    let mut ctx = Ctx {
        out: Vec::new(),
        max,
        src: doc,
        stack: Vec::new(),
        expanded: HashSet::new(),
        steps: 0,
    };
    for start in operations {
        if ctx.exhausted() {
            break;
        }
        let mut pos = start;
        let mut path = Vec::new();
        selection_set(&mut ctx, &fragments, &toks, &mut pos, &mut path, 0);
    }
    let mut names: Vec<String> = fragments.keys().cloned().collect();
    names.sort();
    for name in names {
        if ctx.exhausted() {
            break;
        }
        if ctx.expanded.contains(&name) {
            continue;
        }
        if let Some(ftoks) = fragments.get(&name) {
            let mut pos = 0;
            let mut path = Vec::new();
            selection_set(&mut ctx, &fragments, ftoks, &mut pos, &mut path, 0);
        }
    }
    let _ = ctx.src;
    ctx.out
}

fn push_point(ctx: &mut Ctx<'_>, range: Range<usize>, kind: LitKind, value: String, path: &str) {
    if ctx.out.len() < ctx.max {
        ctx.out.push(ArgPoint {
            range,
            kind,
            value,
            path: path.to_string(),
        });
    }
}

fn skip_selection_body(toks: &[Token], pos: &mut usize) {
    let mut depth = 1usize;
    while *pos < toks.len() {
        if punct(toks.get(*pos), "{") {
            depth += 1;
        } else if punct(toks.get(*pos), "}") {
            depth -= 1;
            if depth == 0 {
                *pos += 1;
                return;
            }
        }
        *pos += 1;
    }
}

fn skip_value(toks: &[Token], pos: &mut usize) {
    if punct(toks.get(*pos), "$") {
        *pos = (*pos + 2).min(toks.len());
    } else if punct(toks.get(*pos), "[") {
        *pos = skip_balanced(toks, *pos, "[", "]");
    } else if punct(toks.get(*pos), "{") {
        *pos = skip_balanced(toks, *pos, "{", "}");
    } else {
        *pos = (*pos + 1).min(toks.len());
    }
}

fn field_prefix(path: &[String], field: &str) -> String {
    if path.is_empty() {
        field.to_string()
    } else {
        format!("{}.{}", path.join("."), field)
    }
}

fn selection_set(
    ctx: &mut Ctx<'_>,
    fragments: &HashMap<String, Vec<Token>>,
    toks: &[Token],
    pos: &mut usize,
    path: &mut Vec<String>,
    depth: u32,
) {
    if ctx.exhausted() {
        return;
    }
    if depth > MAX_DEPTH {
        skip_selection_body(toks, pos);
        return;
    }
    if punct(toks.get(*pos), "{") {
        *pos += 1;
    }
    while *pos < toks.len() {
        if !ctx.tick() {
            return;
        }
        if punct(toks.get(*pos), "}") {
            *pos += 1;
            return;
        }
        if punct(toks.get(*pos), "...") {
            *pos += 1;
            if let Some(n) = name_at(toks, *pos) {
                if n == "on" {
                    *pos += 1;
                    if matches!(toks.get(*pos).map(|t| &t.tok), Some(Tok::Name(_))) {
                        *pos += 1;
                    }
                    *pos = skip_directives(toks, *pos);
                    if punct(toks.get(*pos), "{") {
                        *pos += 1;
                        selection_set(ctx, fragments, toks, pos, path, depth + 1);
                    }
                    continue;
                }
                let frag = n.to_string();
                *pos += 1;
                *pos = skip_directives(toks, *pos);
                if !ctx.stack.contains(&frag)
                    && ctx.stack.len() < 16
                    && let Some(ftoks) = fragments.get(&frag)
                {
                    ctx.stack.push(frag.clone());
                    ctx.expanded.insert(frag);
                    let mut fpos = 0;
                    selection_set(ctx, fragments, ftoks, &mut fpos, path, depth + 1);
                    ctx.stack.pop();
                }
                continue;
            }
            if punct(toks.get(*pos), "@") || punct(toks.get(*pos), "{") {
                *pos = skip_directives(toks, *pos);
                if punct(toks.get(*pos), "{") {
                    *pos += 1;
                    selection_set(ctx, fragments, toks, pos, path, depth + 1);
                }
            }
            continue;
        }
        let Some(field) = name_at(toks, *pos).map(str::to_string) else {
            *pos += 1;
            continue;
        };
        *pos += 1;
        let mut field_name = field;
        if punct(toks.get(*pos), ":") {
            *pos += 1;
            if let Some(actual) = name_at(toks, *pos) {
                field_name = actual.to_string();
                *pos += 1;
            }
        }
        if punct(toks.get(*pos), "(") {
            *pos += 1;
            let prefix = field_prefix(path, &field_name);
            args(ctx, toks, pos, &prefix, depth + 1);
        }
        *pos = skip_directives(toks, *pos);
        if punct(toks.get(*pos), "{") {
            *pos += 1;
            path.push(field_name);
            selection_set(ctx, fragments, toks, pos, path, depth + 1);
            path.pop();
        }
    }
}

fn args(ctx: &mut Ctx<'_>, toks: &[Token], pos: &mut usize, field_path: &str, depth: u32) {
    while *pos < toks.len() {
        if !ctx.tick() {
            return;
        }
        if punct(toks.get(*pos), ")") {
            *pos += 1;
            return;
        }
        let Some(arg) = name_at(toks, *pos).map(str::to_string) else {
            *pos += 1;
            continue;
        };
        *pos += 1;
        if !punct(toks.get(*pos), ":") {
            continue;
        }
        *pos += 1;
        let prefix = format!("{field_path}.{arg}");
        value(ctx, toks, pos, &prefix, depth);
    }
}

fn value(ctx: &mut Ctx<'_>, toks: &[Token], pos: &mut usize, prefix: &str, depth: u32) {
    if !ctx.tick() {
        return;
    }
    let Some(t) = toks.get(*pos) else {
        return;
    };
    if depth > MAX_DEPTH {
        skip_value(toks, pos);
        return;
    }
    match &t.tok {
        Tok::Str(s) => {
            push_point(ctx, t.at..t.end, LitKind::String, s.clone(), prefix);
            *pos += 1;
        }
        Tok::Num(n) => {
            let kind = if n.contains(['.', 'e', 'E']) {
                LitKind::Float
            } else {
                LitKind::Int
            };
            push_point(ctx, t.at..t.end, kind, n.clone(), prefix);
            *pos += 1;
        }
        Tok::Name(n) => {
            let kind = if n == "true" || n == "false" {
                LitKind::Bool
            } else {
                LitKind::Enum
            };
            push_point(ctx, t.at..t.end, kind, n.clone(), prefix);
            *pos += 1;
        }
        Tok::Punct("$") => {
            *pos += 1;
            if matches!(toks.get(*pos).map(|t| &t.tok), Some(Tok::Name(_))) {
                *pos += 1;
            }
        }
        Tok::Punct("[") => {
            *pos += 1;
            let mut index = 0usize;
            while *pos < toks.len() && !punct(toks.get(*pos), "]") && !ctx.exhausted() {
                let child = format!("{prefix}[{index}]");
                value(ctx, toks, pos, &child, depth + 1);
                index += 1;
            }
            if ctx.exhausted() {
                return;
            }
            if punct(toks.get(*pos), "]") {
                *pos += 1;
            }
        }
        Tok::Punct("{") => {
            *pos += 1;
            while *pos < toks.len() && !punct(toks.get(*pos), "}") && !ctx.exhausted() {
                let Some(field) = name_at(toks, *pos).map(str::to_string) else {
                    *pos += 1;
                    continue;
                };
                *pos += 1;
                if !punct(toks.get(*pos), ":") {
                    continue;
                }
                *pos += 1;
                let child = format!("{prefix}.{field}");
                value(ctx, toks, pos, &child, depth + 1);
            }
            if ctx.exhausted() {
                return;
            }
            if punct(toks.get(*pos), "}") {
                *pos += 1;
            }
        }
        _ => *pos += 1,
    }
}

fn var_slot<'a>(
    root: &'a mut Value,
    batch: Option<usize>,
    path: &[JsonKey],
) -> Option<&'a mut Value> {
    let item = match batch {
        Some(i) => root.get_mut(i)?,
        None => root,
    };
    let vars = item.get_mut("variables")?;
    super::json_slot(vars, path)
}

pub(super) fn inject_var(
    raw: &[u8],
    batch: Option<usize>,
    path: &[JsonKey],
    value: &str,
) -> Option<Vec<u8>> {
    let (head, body) = split_head_body(raw);
    let mut v = serde_json::from_slice::<Value>(body).ok()?;
    let slot = var_slot(&mut v, batch, path)?;
    *slot = Value::String(value.to_string());
    Some([head, serde_json::to_string(&v).ok()?.as_bytes()].concat())
}

pub(super) fn inject_var_json(
    raw: &[u8],
    batch: Option<usize>,
    path: &[JsonKey],
    value: impl FnOnce(Value) -> Value,
) -> Option<Vec<u8>> {
    let (head, body) = split_head_body(raw);
    let mut v = serde_json::from_slice::<Value>(body).ok()?;
    let slot = var_slot(&mut v, batch, path)?;
    *slot = value(slot.take());
    Some([head, serde_json::to_string(&v).ok()?.as_bytes()].concat())
}

pub(super) fn inject_arg(
    raw: &[u8],
    batch: Option<usize>,
    range: Range<usize>,
    payload: &str,
    encode: bool,
) -> Option<Vec<u8>> {
    let lit = if encode {
        string_literal(payload)
    } else {
        payload.to_string()
    };
    let (head, body) = split_head_body(raw);
    if let Ok(mut v) = serde_json::from_slice::<Value>(body) {
        let item = match batch {
            Some(i) => v.get_mut(i)?,
            None => &mut v,
        };
        if let Some(qslot) = item.get_mut("query")
            && let Some(q) = qslot.as_str()
            && range.start <= range.end
            && range.end <= q.len()
            && q.is_char_boundary(range.start)
            && q.is_char_boundary(range.end)
        {
            let mut nq = String::with_capacity(q.len() + lit.len());
            nq.push_str(&q[..range.start]);
            nq.push_str(&lit);
            nq.push_str(&q[range.end..]);
            *qslot = Value::String(nq);
            return Some([head, serde_json::to_string(&v).ok()?.as_bytes()].concat());
        }
    }
    let s = std::str::from_utf8(body).ok()?;
    if range.start > range.end
        || range.end > s.len()
        || !s.is_char_boundary(range.start)
        || !s.is_char_boundary(range.end)
    {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() + lit.len());
    out.extend_from_slice(head);
    out.extend_from_slice(&s.as_bytes()[..range.start]);
    out.extend_from_slice(lit.as_bytes());
    out.extend_from_slice(&s.as_bytes()[range.end..]);
    Some(out)
}
