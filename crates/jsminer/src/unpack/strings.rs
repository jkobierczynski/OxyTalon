//! String arrays, as javascript-obfuscator and its relatives write them: the
//! strings sit in one array that is rotated at start-up, and every use calls
//! a decoder with an index (and a key). This finds the arrays, decoders and
//! rotations, and writes each decoded string in the place of its call.

use std::collections::{HashMap, HashSet};

use crate::Cx;
use crate::lex::Kind;

use super::eval::{Evaluator, Value};
use super::scope::Scopes;
use super::syntax::{
    Edits, Function, Range, expr_end, function_at, items, parameters, quote, step,
};

const STANDARD: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// An array of strings.
pub(crate) struct Table {
    pub strings: Vec<String>,
    /// How many of them the start-up code moves from the front to the back.
    pub rotation: usize,
    /// The rotation could not be worked out, so no index can be trusted.
    pub broken: bool,
}

/// How the strings of a table are written.
pub(crate) enum Code {
    Plain,
    Base64 { alphabet: Vec<char>, utf8: bool },
    Rc4 { alphabet: Vec<char>, utf8: bool },
}

/// A function that turns an index into a string.
pub(crate) struct Decoder {
    pub table: usize,
    pub offset: f64,
    pub code: Code,
}

impl Code {
    pub fn decode(&self, s: &str, key: &str) -> Option<String> {
        let (alphabet, utf8) = match self {
            Code::Plain => return Some(s.to_string()),
            Code::Base64 { alphabet, utf8 } | Code::Rc4 { alphabet, utf8 } => (alphabet, *utf8),
        };
        let bytes = base64(s, alphabet);
        let text = if utf8 {
            String::from_utf8(bytes).ok()?
        } else {
            bytes.into_iter().map(char::from).collect()
        };
        match self {
            Code::Rc4 { .. } => rc4(&text, key),
            _ => Some(text),
        }
    }
}

/// Base64 with any alphabet; what is not in it is passed over.
fn base64(s: &str, alphabet: &[char]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut bits, mut n) = (0u32, 0);
    for c in s.chars() {
        if c == '=' {
            break;
        }
        let Some(v) = alphabet.iter().position(|a| *a == c) else {
            continue;
        };
        bits = bits << 6 | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

/// The browser's `atob`: one character per byte.
pub(crate) fn atob(s: &str) -> Option<String> {
    let known = |c: char| STANDARD.contains(c) || c == '=' || c.is_ascii_whitespace();
    if !s.chars().all(known) {
        return None;
    }
    let alphabet: Vec<char> = STANDARD.chars().collect();
    Some(base64(s, &alphabet).into_iter().map(char::from).collect())
}

/// RC4 over UTF-16 units, as the decoders do it.
fn rc4(s: &str, key: &str) -> Option<String> {
    let key: Vec<u16> = key.encode_utf16().collect();
    if key.is_empty() {
        return None;
    }
    let mut state: Vec<u16> = (0..256).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) % 256;
        state.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    let units: Vec<u16> = s
        .encode_utf16()
        .map(|u| {
            i = (i + 1) % 256;
            j = (j + state[i] as usize) % 256;
            state.swap(i, j);
            u ^ state[(state[i] as usize + state[j] as usize) % 256]
        })
        .collect();
    String::from_utf16(&units).ok()
}

/// What one pass over a script found.
#[derive(Default)]
pub(crate) struct Found {
    /// The decoded strings in the order they are used, each once.
    pub values: Vec<String>,
    /// How many places got their string.
    pub places: usize,
    /// Arrays whose order could not be worked out.
    pub broken: usize,
}

/// Find the arrays and decoders of a script.
pub(crate) fn detect<'a, 'b>(
    cx: &'b Cx<'a>,
    scopes: &'b Scopes<'a>,
) -> (Evaluator<'a, 'b>, Vec<Range>) {
    let mut e = Evaluator::new(cx, scopes);
    let mut machinery = Vec::new();
    for (id, b) in scopes.bindings.iter().enumerate() {
        let id = id as u32;
        let strings = match (b.function, b.init) {
            (Some(f), _) => array_function(&e, f, id),
            (None, Some(init)) if b.writes == 0 && cx.is(init.0, "[") => list(&e, init),
            _ => None,
        };
        let Some(strings) = strings.filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(f) = b.function {
            machinery.push((f.params.0, f.end));
        }
        e.table_of.insert(id, e.tables.len());
        e.tables.push(Table {
            strings,
            rotation: 0,
            broken: false,
        });
    }
    if e.tables.is_empty() {
        return (e, machinery);
    }
    let mut seen = HashSet::new();
    for (id, b) in scopes.bindings.iter().enumerate() {
        let id = id as u32;
        let Some(f) = b.function else { continue };
        if e.table_of.contains_key(&id) || !seen.insert(f.body.0) {
            continue;
        }
        if let Some(d) = decoder(&e, f) {
            machinery.push((f.params.0, f.end));
            e.decoder_of.insert(id, e.decoders.len());
            e.decoders.push(d);
        }
    }
    e.read_objects();
    if !e.decoders.is_empty() {
        rotations(&mut e, &mut machinery);
    }
    machinery.sort_unstable();
    (e, machinery)
}

/// The strings of an array literal, when all of it is constant strings.
fn list(e: &Evaluator<'_, '_>, range: Range) -> Option<Vec<String>> {
    let cx = e.cx;
    // Most arrays hold something else: look at the first item before all.
    if !matches!(cx.kind(range.0 + 1), Some(Kind::Str)) && !cx.is(range.0 + 1, "(") {
        // `"a|b".split("|")` and the like start differently.
        return None;
    }
    let parts = items(cx, range.0);
    if step(cx, range.0) == range.1 {
        return parts
            .into_iter()
            .map(|r| match e.eval(r)? {
                Value::Text(t) => Some(t.to_string()),
                _ => None,
            })
            .collect();
    }
    texts(e.eval(range)?)
}

fn texts(v: Value) -> Option<Vec<String>> {
    match v {
        Value::List(l) => l
            .iter()
            .map(|v| match v {
                Value::Text(t) => Some(t.to_string()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// `function T(){const x=[..];T=function(){return x;};return T();}`
fn array_function(e: &Evaluator<'_, '_>, f: Function, id: u32) -> Option<Vec<String>> {
    let cx = e.cx;
    let at = f.body.0;
    if !f.block || f.params.0 != f.params.1 || !matches!(cx.text(at), "const" | "var" | "let") {
        return None;
    }
    if !cx.is(at + 2, "=") {
        return None;
    }
    let init = (at + 3, expr_end(cx, at + 3, f.body.1));
    // It replaces itself, or hands the array out.
    let rest = init.1..f.body.1;
    let replaced = rest
        .clone()
        .any(|i| cx.is(i + 1, "=") && e.scopes.resolve(cx, i) == Some(id));
    let returned = rest
        .clone()
        .any(|i| cx.ident(i, "return") && cx.text(i + 1) == cx.text(at + 1) && !cx.is(i + 2, "("));
    if !(replaced || returned && rest.len() <= 5) {
        return None;
    }
    if cx.is(init.0, "[") {
        list(e, init)
    } else {
        texts(e.eval(init)?)
    }
}

/// Whether `f` decodes a table: it reads one at an index made of a
/// parameter.
fn decoder(e: &Evaluator<'_, '_>, f: Function) -> Option<Decoder> {
    let cx = e.cx;
    let body = f.body;
    let uses = (body.0..body.1).any(|i| {
        e.scopes
            .resolve(cx, i)
            .is_some_and(|b| e.table_of.contains_key(&b))
    });
    if !uses {
        return None;
    }
    let mut names: HashSet<u32> = HashSet::new();
    let mut add = |params: Range| {
        for t in parameters(cx, params).into_iter().flatten() {
            names.extend(e.scopes.resolve(cx, t));
        }
    };
    add(f.params);
    for i in body.0..body.1 {
        if cx.ident(i, "function")
            && let Some(inner) = function_at(cx, i)
        {
            add(inner.params);
        }
    }
    for i in body.0..body.1 {
        if !cx.is(i + 1, "[") || cx.kind(i) != Some(Kind::Ident) {
            continue;
        }
        let Some(b) = e.scopes.resolve(cx, i) else {
            continue;
        };
        let Some(Value::Table(table)) = e.binding(b) else {
            continue;
        };
        let index = (i + 2, cx.close(i + 1)?);
        let Some(name) = (index.0..index.1)
            .filter_map(|t| e.scopes.resolve(cx, t))
            .find(|b| names.contains(b))
        else {
            continue;
        };
        // `p = p - 0x12` before it is used, or the sum in the brackets.
        let shift =
            (body.0..i).find(|t| cx.is(t + 1, "=") && e.scopes.resolve(cx, *t) == Some(name));
        let sum = match shift {
            Some(t) => (t + 2, expr_end(cx, t + 2, body.1)),
            None => index,
        };
        let at = |n: f64| match e.eval_with(sum, name, Value::Number(n)) {
            Some(Value::Number(v)) => Some(v),
            _ => None,
        };
        let offset = at(0.0)?;
        if at(1.0)? - offset != 1.0 {
            return None;
        }
        let code = code(cx, body);
        // A plain lookup in a list is ordinary code.
        if shift.is_none() && matches!(code, Code::Plain) && !cx.text(i).starts_with("_0x") {
            return None;
        }
        return Some(Decoder {
            table,
            offset,
            code,
        });
    }
    None
}

/// How a decoder's body decodes.
fn code(cx: &Cx<'_>, body: Range) -> Code {
    let mut alphabet = None;
    let (mut atob, mut utf8, mut xor) = (false, false, false);
    for i in body.0..body.1 {
        let word = match cx.kind(i) {
            Some(Kind::Str) => cx.tok(i).value.as_str(),
            Some(Kind::Ident) => cx.text(i),
            Some(Kind::Punct) => {
                xor |= cx.is(i, "^");
                continue;
            }
            _ => continue,
        };
        atob |= word == "atob";
        utf8 |= word == "decodeURIComponent" || word == "TextDecoder";
        if (64..=65).contains(&word.len()) {
            let unique: HashSet<char> = word.chars().take(64).collect();
            if unique.len() == 64 {
                alphabet = Some(word.chars().take(64).collect());
            }
        }
    }
    if alphabet.is_none() && atob {
        alphabet = Some(STANDARD.chars().collect());
    }
    match alphabet {
        Some(alphabet) if xor => Code::Rc4 { alphabet, utf8 },
        Some(alphabet) => Code::Base64 { alphabet, utf8 },
        None => Code::Plain,
    }
}

/// Find the start-up functions that rotate the tables.
fn rotations(e: &mut Evaluator<'_, '_>, machinery: &mut Vec<Range>) {
    let cx = e.cx;
    for i in 0..cx.len() {
        if !cx.ident(i, "function")
            && !(cx.is(i, "(") && cx.close(i).is_some_and(|c| cx.is(c + 1, "=>")))
        {
            continue;
        }
        let Some(f) = function_at(cx, i) else {
            continue;
        };
        let call = if cx.is(f.end, "(") {
            f.end
        } else if cx.is(f.end, ")") && cx.is(f.end + 1, "(") {
            f.end + 1
        } else {
            continue;
        };
        let args = items(cx, call);
        if args.len() < 2 {
            continue;
        }
        let Some(Value::Table(t)) = e.eval(args[0]) else {
            continue;
        };
        let Some(Value::Number(target)) = e.eval(args[1]) else {
            continue;
        };
        machinery.push((i, cx.close(call).map_or(cx.len(), |c| c + 1)));
        let len = e.tables[t].strings.len();
        let sum = (f.body.0..f.body.1)
            .find(|t| cx.ident(*t, "parseInt"))
            .and_then(|p| (f.body.0..p).rev().find(|t| cx.is(*t, "=")))
            .map(|eq| (eq + 1, expr_end(cx, eq + 1, f.body.1)));
        let found = match sum {
            Some(sum) => (0..len).find(|r| {
                e.tables[t].rotation = *r;
                e.tables_changed();
                e.eval(sum) == Some(Value::Number(target))
            }),
            None => {
                // `while (--n) list.push(list.shift())`, called with `++n`.
                let more = (f.body.0..f.body.1).any(|t| cx.is(t, "++"));
                let turns = if more { target } else { target - 1.0 };
                (turns >= 0.0 && turns < 1e9).then(|| turns as usize % len)
            }
        };
        e.tables[t].rotation = found.unwrap_or(0);
        e.tables[t].broken = found.is_none();
        e.tables_changed();
    }
}

/// Write the decoded strings in the place of the calls that give them.
pub(crate) fn resolve(
    e: &Evaluator<'_, '_>,
    machinery: &[Range],
    obfuscated: bool,
) -> (Edits, Found) {
    let cx = e.cx;
    let mut edits = Edits::default();
    let mut found = Found {
        broken: e.tables.iter().filter(|t| t.broken).count(),
        ..Found::default()
    };
    let mut seen = HashSet::new();
    let mut names: HashMap<u32, bool> = HashMap::new();
    let mut skip = machinery.iter().peekable();
    let mut i = 0;
    while i < cx.len() {
        while let Some(r) = skip.next_if(|r| r.0 <= i) {
            i = i.max(r.1);
        }
        let Some(b) = e.scopes.resolve(cx, i) else {
            i += 1;
            continue;
        };
        let called = cx.is(i + 1, "(");
        if !called && !(obfuscated && (cx.is(i + 1, "[") || cx.is(i + 1, "."))) {
            i += 1;
            continue;
        }
        // Only names that can lead to a decoder or a constant are tried.
        let candidate = *names.entry(b).or_insert_with(|| {
            matches!(
                e.binding(b),
                Some(Value::Decoder(_) | Value::Function(_) | Value::Object(_))
            )
        });
        let declared = i > 0 && cx.ident(i - 1, "function");
        if candidate
            && !declared
            && let Some((Value::Text(text), end, decoded)) = e.eval_use(i)
            && (decoded || !called && is_storage_key(cx, i))
            && !assigned(cx, end)
        {
            if decoded {
                found.places += 1;
                if seen.insert(text.clone()) {
                    found.values.push(text.to_string());
                }
            }
            edits.add(cx.offset(i), cx.tok(end - 1).end, quote(&text));
            i = end;
            continue;
        }
        i += 1;
    }
    (edits, found)
}

fn assigned(cx: &Cx<'_>, i: usize) -> bool {
    cx.is(i, "=") || cx.is(i, "+=") || cx.is(i, "++") || cx.is(i, "--")
}

/// `name.AbCdE` or `name["AbCdE"]`: the keys that obfuscators give to the
/// objects they keep constants in.
fn is_storage_key(cx: &Cx<'_>, i: usize) -> bool {
    let key = if cx.is(i + 1, ".") {
        cx.text(i + 2)
    } else {
        cx.literal(i + 2).unwrap_or("")
    };
    key.starts_with("_0x") || key.len() == 5 && key.bytes().all(|c| c.is_ascii_alphabetic())
}
