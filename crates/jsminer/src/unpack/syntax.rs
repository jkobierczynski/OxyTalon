//! What the token stream says about expressions and functions: where an
//! expression ends, what a function's parameters and body are, and a list of
//! edits that is written out in one go. Token ranges are half open.

use std::collections::BTreeMap;

use crate::Cx;
use crate::lex::Kind;

/// A half-open range of token indexes.
pub(crate) type Range = (usize, usize);

/// Words that are operators: an operand has to follow them.
const OPERATOR_WORDS: &[&str] = &[
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "yield",
    "await",
    "async",
    "extends",
];

/// Token `i` is the name in `object.name`.
pub(crate) fn is_property(cx: &Cx<'_>, i: usize) -> bool {
    i > 0 && (cx.is(i - 1, ".") || cx.is(i - 1, "?."))
}

/// Token `i` can be the last one of an operand.
pub(crate) fn ends_operand(cx: &Cx<'_>, i: usize) -> bool {
    match cx.kind(i) {
        Some(Kind::Ident) => is_property(cx, i) || !OPERATOR_WORDS.contains(&cx.text(i)),
        Some(Kind::Punct) => matches!(cx.text(i), ")" | "]" | "}" | "++" | "--"),
        Some(_) => true,
        None => false,
    }
}

/// The index after the item at `i`: past a bracket group, and past the
/// expressions of a template literal.
pub(crate) fn step(cx: &Cx<'_>, i: usize) -> usize {
    if let Some(c) = cx.close(i) {
        return c + 1;
    }
    if cx.kind(i) == Some(Kind::Template) {
        let end = cx.tok(i).end;
        let mut j = i + 1;
        while j < cx.len() && cx.offset(j) < end {
            j += 1;
        }
        return j;
    }
    i + 1
}

/// Where the assignment expression that starts at `i` ends (`limit` at the
/// latest). A line that ends without a semicolon ends it too.
pub(crate) fn expr_end(cx: &Cx<'_>, i: usize, limit: usize) -> usize {
    let mut j = i;
    let mut operand = false;
    let mut ternaries = 0usize;
    while j < limit {
        match cx.kind(j) {
            Some(Kind::Punct) => match cx.text(j) {
                "," | ";" | ")" | "]" | "}" => break,
                "?" => {
                    ternaries += 1;
                    operand = false;
                    j += 1;
                }
                ":" => {
                    if ternaries == 0 {
                        break;
                    }
                    ternaries -= 1;
                    operand = false;
                    j += 1;
                }
                "=>" => {
                    if cx.is(j + 1, "{") {
                        return step(cx, j + 1).min(limit);
                    }
                    operand = false;
                    j += 1;
                }
                "{" if operand => break,
                "(" | "[" | "{" => {
                    let next = step(cx, j);
                    if next == j + 1 {
                        return limit;
                    }
                    operand = true;
                    j = next;
                }
                "++" | "--" => j += 1,
                _ => {
                    operand = false;
                    j += 1;
                }
            },
            Some(Kind::Ident) => {
                let word = cx.text(j);
                if is_property(cx, j) {
                    operand = true;
                    j += 1;
                } else if matches!(word, "in" | "of" | "instanceof") {
                    operand = false;
                    j += 1;
                } else if operand {
                    break;
                } else if word == "function" {
                    match function_at(cx, j) {
                        Some(f) => {
                            operand = true;
                            j = f.end;
                        }
                        None => return limit,
                    }
                } else if word == "class" {
                    while j < limit && !cx.is(j, "{") {
                        j += 1;
                    }
                    operand = true;
                    j = step(cx, j);
                } else {
                    operand = !OPERATOR_WORDS.contains(&word);
                    j += 1;
                }
            }
            Some(Kind::Template) => {
                operand = true;
                j = step(cx, j);
            }
            Some(_) => {
                if operand {
                    break;
                }
                operand = true;
                j += 1;
            }
            None => break,
        }
    }
    j.min(limit)
}

/// A function: a declaration, an expression, an arrow or a method.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Function {
    /// The name token of a named `function`.
    pub name: Option<usize>,
    pub params: Range,
    /// The tokens between the braces, or an arrow's expression.
    pub body: Range,
    /// The body is a block, not an expression.
    pub block: bool,
    pub end: usize,
}

/// The function that starts at token `i`.
pub(crate) fn function_at(cx: &Cx<'_>, i: usize) -> Option<Function> {
    let mut j = i;
    if cx.ident(j, "async") && !cx.is(j + 1, "=>") {
        j += 1;
    }
    if cx.ident(j, "function") {
        j += 1;
        if cx.is(j, "*") {
            j += 1;
        }
        let name = (cx.kind(j) == Some(Kind::Ident)).then_some(j);
        if name.is_some() {
            j += 1;
        }
        return parameters_and_block(cx, j, name);
    }
    let (params, arrow) = if cx.kind(j) == Some(Kind::Ident) && cx.is(j + 1, "=>") {
        ((j, j + 1), j + 1)
    } else if cx.is(j, "(") {
        let close = cx.close(j)?;
        if !cx.is(close + 1, "=>") {
            return None;
        }
        ((j + 1, close), close + 1)
    } else {
        return None;
    };
    let from = arrow + 1;
    if cx.is(from, "{") {
        let close = cx.close(from)?;
        return Some(Function {
            name: None,
            params,
            body: (from + 1, close),
            block: true,
            end: close + 1,
        });
    }
    let end = expr_end(cx, from, cx.len());
    Some(Function {
        name: None,
        params,
        body: (from, end),
        block: false,
        end,
    })
}

/// `(params) { body }` at token `i`: what follows a method's name.
pub(crate) fn parameters_and_block(cx: &Cx<'_>, i: usize, name: Option<usize>) -> Option<Function> {
    if !cx.is(i, "(") {
        return None;
    }
    let close = cx.close(i)?;
    if !cx.is(close + 1, "{") {
        return None;
    }
    let end = cx.close(close + 1)?;
    Some(Function {
        name,
        params: (i + 1, close),
        body: (close + 2, end),
        block: true,
        end: end + 1,
    })
}

/// The function that the tokens `range` are, brackets around it left out.
pub(crate) fn whole_function(cx: &Cx<'_>, range: Range) -> Option<Function> {
    let (mut from, mut to) = range;
    loop {
        if let Some(f) = function_at(cx, from) {
            return (f.end == to).then_some(f);
        }
        if cx.is(from, "(") && cx.close(from).is_some_and(|c| c + 1 == to) {
            from += 1;
            to -= 1;
        } else {
            return None;
        }
    }
}

/// The plain parameter names of a function; `None` for one that is a
/// pattern.
pub(crate) fn parameters(cx: &Cx<'_>, params: Range) -> Vec<Option<usize>> {
    let mut out = Vec::new();
    let mut i = params.0;
    while i < params.1 {
        let plain = cx.kind(i) == Some(Kind::Ident);
        out.push(plain.then_some(i));
        while i < params.1 && !cx.is(i, ",") {
            i = step(cx, i);
        }
        i += 1;
    }
    out
}

/// The items between depth-0 commas of the group opened at `open`, empty
/// ones included.
pub(crate) fn items(cx: &Cx<'_>, open: usize) -> Vec<Range> {
    let Some(close) = cx.close(open) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut from = open + 1;
    let mut i = from;
    while i < close {
        if cx.is(i, ",") {
            out.push((from, i));
            from = i + 1;
        }
        i = step(cx, i);
    }
    if from < close {
        out.push((from, close));
    }
    out
}

/// A name that can be written after a dot.
pub(crate) fn is_name(s: &str) -> bool {
    let mut b = s.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_' || c == b'$')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$')
}

/// `s` as a JavaScript string literal.
pub(crate) fn quote(s: &str) -> String {
    let q = if s.contains('"') && !s.contains('\'') {
        '\''
    } else {
        '"'
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(q);
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c == q => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (0x7f..0xa0).contains(&(c as u32)) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            '\u{2028}'
            | '\u{2029}'
            | '\u{feff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(q);
    out
}

/// Replacements in a text, by byte range. A later one that covers earlier
/// ones takes their place.
#[derive(Default)]
pub(crate) struct Edits(BTreeMap<usize, (usize, String)>);

impl Edits {
    pub fn add(&mut self, start: usize, end: usize, text: String) {
        let inside: Vec<usize> = self.0.range(start..end).map(|(k, _)| *k).collect();
        for k in inside {
            self.0.remove(&k);
        }
        self.0.insert(start, (end, text));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `src[from..to]` with the replacements made.
    pub fn render(&self, src: &str, from: usize, to: usize) -> String {
        let mut out = String::with_capacity(to.saturating_sub(from));
        let mut at = from;
        for (start, (end, text)) in self.0.range(from..to) {
            if *start < at || *end > to {
                continue;
            }
            out.push_str(&src[at..*start]);
            out.push_str(text);
            at = *end;
        }
        out.push_str(&src[at..to]);
        out
    }
}
