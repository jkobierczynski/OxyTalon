//! Code that is kept in strings and run with `eval`: Dean Edwards' packer,
//! `eval("..")`, `Function("..")()` and the `eval` modules of webpack's
//! development builds. The text takes the place of the call; nothing runs.

use crate::Cx;
use crate::lex::Kind;

use super::eval::{Evaluator, Value};
use super::syntax::{Edits, function_at, items};

/// Longest code taken from one string.
const MAX_CODE: usize = 8 << 20;

/// Write code that sits in strings in the place of the call that runs it.
/// Returns the edits and how many there are.
pub(crate) fn open(e: &Evaluator<'_, '_>) -> (Edits, usize) {
    let cx = e.cx;
    let mut edits = Edits::default();
    let mut count = 0;
    let mut i = 0;
    while i < cx.len() {
        if let Some((end, code)) = layer(e, i) {
            let mut code = code;
            // A last line comment must not take the rest of the line.
            code.push('\n');
            edits.add(cx.offset(i), cx.tok(end - 1).end, code);
            count += 1;
            i = end;
        } else {
            i += 1;
        }
    }
    (edits, count)
}

/// The call at `i` that runs a string: where it ends and the code.
fn layer(e: &Evaluator<'_, '_>, i: usize) -> Option<(usize, String)> {
    let cx = e.cx;
    if cx.kind(i) != Some(Kind::Ident) || !starts_statement(cx, i) {
        return None;
    }
    let (end, code) = match cx.text(i) {
        "eval" if cx.is(i + 1, "(") => {
            let args = items(cx, i + 1);
            let [arg] = args[..] else { return None };
            let end = cx.close(i + 1)? + 1;
            match unpack(e, arg.0) {
                Some(code) => (end, code),
                None => (end, text(e.eval(arg)?)?),
            }
        }
        "Function" | "new" => {
            let f = if cx.ident(i, "new") { i + 1 } else { i };
            if !cx.ident(f, "Function") || !cx.is(f + 1, "(") {
                return None;
            }
            let args = items(cx, f + 1);
            let [arg] = args[..] else { return None };
            let call = cx.close(f + 1)? + 1;
            if !cx.is(call, "(") || !cx.is(call + 1, ")") {
                return None;
            }
            (call + 2, text(e.eval(arg)?)?)
        }
        _ => return None,
    };
    let ends = end >= cx.len()
        || [";", "}"].iter().any(|p| cx.is(end, p))
        || cx.lx.src[cx.tok(end - 1).end..cx.offset(end)].contains('\n');
    (ends && !code.trim().is_empty() && code.len() <= MAX_CODE).then_some((end, code))
}

fn text(v: Value) -> Option<String> {
    match v {
        Value::Text(t) => Some(t.to_string()),
        _ => None,
    }
}

fn starts_statement(cx: &Cx<'_>, i: usize) -> bool {
    i == 0 || [";", "{", "}"].iter().any(|p| cx.is(i - 1, p))
}

/// `function(p,a,c,k,e,d){..}('payload',62,99,'a|b'.split('|'),0,{})`
fn unpack(e: &Evaluator<'_, '_>, i: usize) -> Option<String> {
    let cx = e.cx;
    let f = function_at(cx, i)?;
    if !cx.is(f.end, "(") {
        return None;
    }
    let args = items(cx, f.end);
    let payload = text(e.eval(*args.first()?)?)?;
    let Value::Number(radix) = e.eval(*args.get(1)?)? else {
        return None;
    };
    let Value::List(words) = e.eval(*args.get(3)?)? else {
        return None;
    };
    if !(2.0..=62.0).contains(&radix) {
        return None;
    }
    let mut out = String::with_capacity(payload.len() * 2);
    let mut rest = payload.as_str();
    while !rest.is_empty() {
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let len = rest.find(|c| !is_word(c)).unwrap_or(rest.len());
        if len == 0 {
            let other = rest.find(is_word).unwrap_or(rest.len());
            out.push_str(&rest[..other]);
            rest = &rest[other..];
            continue;
        }
        let word = &rest[..len];
        match index(word, radix as usize).and_then(|n| words.get(n)) {
            Some(Value::Text(t)) if !t.is_empty() => out.push_str(t),
            _ => out.push_str(word),
        }
        rest = &rest[len..];
        if out.len() > MAX_CODE {
            return None;
        }
    }
    Some(out)
}

/// The number that a word of the packer stands for.
fn index(word: &str, radix: usize) -> Option<usize> {
    let mut n = 0usize;
    for c in word.bytes() {
        let digit = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'z' => c - b'a' + 10,
            b'A'..=b'Z' => c - b'A' + 36,
            _ => return None,
        };
        if usize::from(digit) >= radix {
            return None;
        }
        n = n.checked_mul(radix)?.checked_add(usize::from(digit))?;
    }
    Some(n)
}
