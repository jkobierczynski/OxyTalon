//! Small rewrites that make generated code readable without changing what
//! it does: `!0`, `void 0`, `["name"]`, escaped text, and, in obfuscated
//! code, split strings, hexadecimal numbers and sums of constants.

use crate::Cx;
use crate::lex::Kind;

use super::eval::{Evaluator, Value, number, number_text};
use super::syntax::{Edits, ends_operand, is_name, quote};

/// The rewrites for a script. `constants` is there for obfuscated code.
pub(crate) fn tidy(cx: &Cx<'_>, constants: Option<&Evaluator<'_, '_>>) -> Edits {
    let mut edits = Edits::default();
    // The bracket that each token is directly in.
    let mut around: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < cx.len() {
        let next = rewrite(cx, constants, i, around.last().copied(), &mut edits);
        for j in i..next.max(i + 1) {
            if cx.close(j).is_some() {
                around.push(j);
            } else if cx.open(j).is_some() {
                around.pop();
            }
        }
        i = next.max(i + 1);
    }
    edits
}

/// Rewrite what starts at token `i`; returns where to go on.
fn rewrite(
    cx: &Cx<'_>,
    constants: Option<&Evaluator<'_, '_>>,
    i: usize,
    around: Option<usize>,
    edits: &mut Edits,
) -> usize {
    match cx.kind(i) {
        Some(Kind::Punct) => {
            if cx.is(i, "!") {
                if let Some(end) = boolean(cx, i, edits) {
                    return end;
                }
            } else if cx.is(i, "[") {
                if let Some(end) = member(cx, i, around, edits) {
                    return end;
                }
            }
            if constants.is_some() && (cx.is(i, "(") || cx.is(i, "-")) {
                return sum(cx, constants, i, edits).unwrap_or(i + 1);
            }
            i + 1
        }
        Some(Kind::Ident) => {
            if cx.ident(i, "void") && is_number(cx, i + 1, 0.0) && !continues(cx, i + 2) {
                word(cx, i, i + 2, "undefined", edits);
                return i + 2;
            }
            i + 1
        }
        Some(Kind::Str) => {
            if constants.is_some()
                && let Some(end) = joined(cx, i, edits)
            {
                return end;
            }
            let t = cx.tok(i);
            let raw = cx.text(i);
            if (raw.contains("\\x") || raw.contains("\\u")) && !t.value.contains('\u{fffd}') {
                edits.add(t.start, t.end, quote(&t.value));
            }
            i + 1
        }
        Some(Kind::Num) if constants.is_some() => {
            if let Some(end) = sum(cx, constants, i, edits) {
                return end;
            }
            let raw = cx.text(i);
            if (raw.starts_with("0x") || raw.starts_with("0X"))
                && !cx.is(i + 1, ".")
                && let Some(n) = number(raw).filter(|n| *n < 9e15)
            {
                word(cx, i, i + 1, &number_text(n), edits);
            }
            i + 1
        }
        _ => i + 1,
    }
}

fn is_number(cx: &Cx<'_>, i: usize, n: f64) -> bool {
    cx.kind(i) == Some(Kind::Num) && number(cx.text(i)) == Some(n)
}

/// What comes at `i` belongs to the value before it.
fn continues(cx: &Cx<'_>, i: usize) -> bool {
    [".", "?.", "[", "(", "**"].iter().any(|p| cx.is(i, p))
}

/// Replace the tokens `from..to` by a word, with spaces where it would run
/// into its neighbours.
fn word(cx: &Cx<'_>, from: usize, to: usize, text: &str, edits: &mut Edits) {
    let (start, end) = (cx.offset(from), cx.tok(to - 1).end);
    let part = |i: usize| matches!(cx.kind(i), Some(Kind::Ident | Kind::Num));
    let before = from > 0 && part(from - 1) && cx.tok(from - 1).end == start;
    let after = part(to) && cx.offset(to) == end;
    edits.add(
        start,
        end,
        format!(
            "{}{text}{}",
            if before { " " } else { "" },
            if after { " " } else { "" }
        ),
    );
}

/// `!0`, `!1`, `![]` and `!![]`.
fn boolean(cx: &Cx<'_>, i: usize, edits: &mut Edits) -> Option<usize> {
    let (end, value) = if is_number(cx, i + 1, 0.0) {
        (i + 2, true)
    } else if is_number(cx, i + 1, 1.0) {
        (i + 2, false)
    } else if cx.is(i + 1, "[") && cx.is(i + 2, "]") {
        (i + 3, false)
    } else if cx.is(i + 1, "!") && cx.is(i + 2, "[") && cx.is(i + 3, "]") {
        (i + 4, true)
    } else {
        return None;
    };
    if continues(cx, end) {
        return None;
    }
    word(cx, i, end, if value { "true" } else { "false" }, edits);
    Some(end)
}

/// `a["b"]` as `a.b`, and the computed names of methods and properties.
fn member(cx: &Cx<'_>, i: usize, around: Option<usize>, edits: &mut Edits) -> Option<usize> {
    let name = cx.literal(i + 1).filter(|n| is_name(n))?;
    if cx.kind(i + 1) != Some(Kind::Str) || !cx.is(i + 2, "]") {
        return None;
    }
    let (start, end) = (cx.offset(i), cx.tok(i + 2).end);
    let previous = i.checked_sub(1)?;
    let in_braces = around.is_some_and(|a| cx.is(a, "{"));
    let method = in_braces
        && cx.is(i + 3, "(")
        && cx.close(i + 3).is_some_and(|c| cx.is(c + 1, "{"))
        && (["{", "}", ";", ",", "*"].iter().any(|p| cx.is(previous, p))
            || ["async", "get", "set", "static"]
                .iter()
                .any(|w| cx.ident(previous, w)));
    let key = in_braces && cx.is(i + 3, ":") && (cx.is(previous, "{") || cx.is(previous, ","));
    if method || key {
        // These two mean something else when they are not computed.
        if matches!(name, "constructor" | "__proto__") {
            return None;
        }
        let space = if cx.kind(previous) == Some(Kind::Ident) && cx.tok(previous).end == start {
            " "
        } else {
            ""
        };
        edits.add(start, end, format!("{space}{name}"));
        return Some(i + 3);
    }
    if cx.is(previous, "?.") {
        edits.add(start, end, name.to_string());
        return Some(i + 3);
    }
    let value = match cx.kind(previous)? {
        Kind::Num => false,
        Kind::Punct if cx.is(previous, ")") => {
            // After `if (..)` this is an array.
            !cx.open(previous)
                .and_then(|o| o.checked_sub(1))
                .is_some_and(|w| {
                    ["if", "while", "for", "with"]
                        .iter()
                        .any(|k| cx.ident(w, k))
                })
        }
        Kind::Punct => cx.is(previous, "]"),
        _ => ends_operand(cx, previous),
    };
    if !value {
        return None;
    }
    // `a["b"]in c`
    let space = if cx.kind(i + 3) == Some(Kind::Ident) && cx.offset(i + 3) == end {
        " "
    } else {
        ""
    };
    edits.add(start, end, format!(".{name}{space}"));
    Some(i + 3)
}

/// Something before token `i` takes the value at `i` first.
fn bound_before(cx: &Cx<'_>, i: usize) -> bool {
    let Some(p) = i.checked_sub(1) else {
        return false;
    };
    match cx.kind(p) {
        Some(Kind::Punct) => {
            ["-", "*", "/", "%", "**", "!", "~", "++", "--"]
                .iter()
                .any(|o| cx.is(p, o))
                || cx.is(p, "+") && !(p > 0 && ends_operand(cx, p - 1))
        }
        Some(Kind::Ident) => ["typeof", "void", "delete", "new", "await"]
            .iter()
            .any(|w| cx.ident(p, w)),
        _ => false,
    }
}

/// `"a" + "b"` as `"ab"`.
fn joined(cx: &Cx<'_>, i: usize, edits: &mut Edits) -> Option<usize> {
    let mut end = i + 1;
    while cx.is(end, "+") && cx.kind(end + 1) == Some(Kind::Str) {
        end += 2;
    }
    // The last one may belong to what follows it.
    if end > i + 1 && (continues(cx, end) || ["*", "/", "%"].iter().any(|o| cx.is(end, o))) {
        end -= 2;
    }
    if end == i + 1 || bound_before(cx, i) {
        return None;
    }
    let text: String = (i..end)
        .step_by(2)
        .map(|t| cx.tok(t).value.as_str())
        .collect();
    if text.contains('\u{fffd}') {
        return None;
    }
    edits.add(cx.offset(i), cx.tok(end - 1).end, quote(&text));
    Some(end)
}

/// A sum of number literals as its result.
fn sum(
    cx: &Cx<'_>,
    constants: Option<&Evaluator<'_, '_>>,
    i: usize,
    edits: &mut Edits,
) -> Option<usize> {
    let previous = i.checked_sub(1);
    if previous.is_some_and(|p| ends_operand(cx, p))
        || (bound_before(cx, i) && !cx.is(i, "("))
        || previous.is_some_and(|p| {
            ["+", "<<", ">>", ">>>", "&", "|", "^"]
                .iter()
                .any(|o| cx.is(p, o))
                && !cx.is(i, "(")
        })
    {
        return None;
    }
    let plain = |j: usize| {
        cx.kind(j) == Some(Kind::Num)
            || ["+", "-", "*", "/", "%"].iter().any(|o| cx.is(j, o))
            || cx.is(j, "(") && cx.close(j).is_some()
            || cx.is(j, ")")
    };
    let mut end = i;
    let mut depth = 0usize;
    while plain(end) {
        if cx.is(end, "(") {
            depth += 1;
        } else if cx.is(end, ")") {
            if depth == 0 {
                break;
            }
            depth -= 1;
            // Only the group itself, when it is part of something bigger.
            if depth == 0 && bound_before(cx, i) && cx.is(i, "(") {
                end += 1;
                break;
            }
        }
        end += 1;
    }
    // An operator at the end goes with what follows.
    while end > i && ["+", "-", "*", "/", "%"].iter().any(|o| cx.is(end - 1, o)) {
        end -= 1;
    }
    let follows = |j: usize| continues(cx, j) || ["*", "/", "%"].iter().any(|o| cx.is(j, o));
    let group = cx.is(i, "(") && cx.close(i) == Some(end.saturating_sub(1));
    if depth != 0 || end < i + 2 || (follows(end) && !group) || continues(cx, end) {
        return None;
    }
    let Value::Number(n) = constants?.eval((i, end))? else {
        return None;
    };
    if n.fract() != 0.0
        || n.abs() > 9e15
        || (n < 0.0 && previous.is_some_and(|_| bound_before(cx, i)))
    {
        return None;
    }
    // The brackets around the whole sum go too, unless a call needs them.
    word(cx, i, end, &number_text(n), edits);
    Some(end)
}
