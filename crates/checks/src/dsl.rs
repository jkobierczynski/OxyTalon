//! A subset of the Nuclei DSL (govaluate expressions plus helper functions)
//! for `type: dsl` matchers and extractors and `{{expression}}` placeholders.
//!
//! Adapted from brainproxy's `crates/core/src/checks/dsl.rs`
//! (https://github.com/r4nd0mth1ngs/brainproxy, Apache-2.0, Copyright 2026 the
//! brainproxy authors). Changes: regexes are checked by compiling them (no
//! `regex-syntax`), Go's ASCII `\d \s \w` are rewritten by hand, encodings
//! come from `oxytalon-codec`, and the hash helpers that need crates OxyTalon
//! has not approved (`md5`, `sha1`, `hmac`, `generate_jwt`) are unsupported.
//!
//! Expressions are parsed when a template loads, so an unknown function or bad
//! syntax makes the template unsupported instead of failing at scan time.
//! Evaluation is pure: functions only compute over their arguments; none does I/O.

use std::sync::Arc;

use regex::Regex;

/// Expressions longer than this are rejected (templates are data).
const MAX_EXPR: usize = 16 << 10;
/// Nesting (parentheses, calls, unary operators); the parser recurses this deep.
const MAX_DEPTH: usize = 32;
/// Binary operators per expression. Chains nest to the left, so this bounds
/// how deep evaluation recurses.
const MAX_OPS: usize = 512;
/// Values bigger than this make the evaluation fail (`concat`/`+` on bodies).
pub(crate) const MAX_VALUE: usize = 32 << 20;
/// Compiled size limit of one template regex.
const REGEX_SIZE_LIMIT: usize = 1 << 23;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Num(f64),
    Bool(bool),
}

impl Value {
    pub fn into_string(self) -> String {
        match self {
            Value::Str(s) => s,
            Value::Num(n) => fmt_num(n),
            Value::Bool(b) => b.to_string(),
        }
    }

    fn as_str(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Value::Str(s) => s.as_str().into(),
            v => v.clone().into_string().into(),
        }
    }

    fn as_num(&self) -> Option<f64> {
        match self {
            Value::Num(n) => Some(*n),
            Value::Str(s) => s.trim().parse().ok(),
            Value::Bool(_) => None,
        }
    }
}

fn fmt_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Lit(Value),
    Var(String),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    /// A call; the regex is the compiled literal pattern of `regex` and
    /// `replace_regex`, when the pattern is a literal.
    Call(Func, Vec<Expr>, Option<Arc<Regex>>),
}

/// Why a regex can't be used.
#[derive(Debug, Clone, PartialEq)]
pub enum RegexProblem {
    /// Valid RE2/PCRE that Rust's `regex` lacks (lookaround, backreferences).
    Unsupported(String),
    Invalid(String),
}

/// Compiles a template regex with Go RE2's meaning of `\d`, `\s` and `\w`
/// (ASCII only, as in Nuclei). Rust's Unicode classes are also far bigger.
pub fn build_regex(src: &str) -> Result<Regex, RegexProblem> {
    regex::RegexBuilder::new(&ascii_perl_classes(src))
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| {
            let text = e.to_string();
            if text.contains("look-around") || text.contains("backreference") {
                RegexProblem::Unsupported("regex syntax (lookaround/backreference)".into())
            } else {
                RegexProblem::Invalid(format!(
                    "regex {src:?} does not compile: {}",
                    regex_error(&text)
                ))
            }
        })
}

/// The gist of a regex error, whose text spans several lines with a caret drawing.
fn regex_error(s: &str) -> String {
    s.lines()
        .rev()
        .find_map(|l| l.strip_prefix("error: "))
        .unwrap_or(s)
        .trim()
        .to_string()
}

/// Rewrites a Go RE2 pattern for Rust's `regex`: `\d \D \s \S \w \W` become
/// ASCII classes (in and outside brackets), and what RE2 reads as a literal
/// but Rust would not is escaped: a `{` or `}` that is not part of a counted
/// repetition, a `[` inside a class (RE2 has no nested classes, only
/// `[:name:]`), and `&`, `~` and a second `-` inside a class (Rust's set
/// operators `&&`, `~~`, `--`).
pub(crate) fn ascii_perl_classes(src: &str) -> String {
    let class = |c: char| -> Option<(&'static str, bool)> {
        Some(match c {
            'd' => ("digit", false),
            'D' => ("digit", true),
            's' => ("space", false),
            'S' => ("space", true),
            'w' => ("word", false),
            'W' => ("word", true),
            _ => return None,
        })
    };
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len() + 16);
    let mut in_class = false;
    // Right after `[` or `[^`, where a `]` is a literal.
    let mut fresh = false;
    // Something a repetition can apply to was just emitted.
    let mut atom = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            match class(n) {
                Some((name, neg)) => {
                    let neg = if neg { "^" } else { "" };
                    if in_class {
                        out.push_str(&format!("[:{neg}{name}:]"));
                    } else {
                        out.push_str(&format!("[[:{neg}{name}:]]"));
                    }
                }
                None => {
                    out.push('\\');
                    out.push(n);
                }
            }
            fresh = false;
            atom = true;
            i += 2;
            continue;
        }
        if in_class {
            match c {
                '[' if chars.get(i + 1) == Some(&':') => {
                    let rest: String = chars[i..].iter().collect();
                    if let Some(end) = rest.find(":]") {
                        out.push_str(&rest[..end + 2]);
                        i += rest[..end + 2].chars().count();
                        fresh = false;
                        continue;
                    }
                    out.push_str("\\[");
                }
                '[' | '&' | '~' => {
                    out.push('\\');
                    out.push(c);
                }
                '-' if chars.get(i + 1) == Some(&'-') => out.push_str("\\-"),
                ']' if !fresh => {
                    in_class = false;
                    atom = true;
                    out.push(c);
                }
                _ => out.push(c),
            }
            fresh = false;
            i += 1;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                fresh = true;
                out.push(c);
                i += 1;
                if chars.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                continue;
            }
            '{' => {
                // A counted repetition: {n}, {n,} or {n,m}.
                let mut j = i + 1;
                let digits = |j: &mut usize| {
                    let s = *j;
                    while *j < chars.len() && chars[*j].is_ascii_digit() {
                        *j += 1;
                    }
                    *j > s
                };
                let mut ok = digits(&mut j);
                if ok && chars.get(j) == Some(&',') {
                    j += 1;
                    digits(&mut j);
                }
                ok = ok && chars.get(j) == Some(&'}');
                if ok && atom {
                    out.extend(&chars[i..=j]);
                    i = j + 1;
                    // `x{2}?` is fine; `x{2}{3}` is not, so the next one is a literal.
                    atom = false;
                    continue;
                }
                out.push_str("\\{");
                atom = true;
            }
            '}' => {
                out.push_str("\\}");
                atom = true;
            }
            '(' | '|' => {
                out.push(c);
                atom = false;
            }
            '*' | '+' | '?' => {
                out.push(c);
                atom = false;
            }
            _ => {
                out.push(c);
                atom = true;
            }
        }
        i += 1;
    }
    out
}

/// Supported functions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Func {
    Contains,
    ContainsAll,
    ContainsAny,
    StartsWith,
    EndsWith,
    ToLower,
    ToUpper,
    Len,
    Regex,
    ReplaceRegex,
    Replace,
    Concat,
    Join,
    Trim,
    TrimSpace,
    TrimLeft,
    TrimRight,
    TrimPrefix,
    TrimSuffix,
    ToString,
    ToNumber,
    Substr,
    Reverse,
    Sha256,
    Sha512,
    Base64,
    Base64Py,
    Base64Decode,
    HexEncode,
    HexDecode,
    UrlEncode,
    UrlDecode,
    HtmlEscape,
    HtmlUnescape,
    Mmh3,
    Repeat,
    RandBase,
    RandTextAlpha,
    RandTextAlphanumeric,
    RandTextNumeric,
    RandInt,
    UnixTime,
    CompareVersions,
    DecToHex,
    HexToDec,
}

fn func(name: &str) -> Option<(Func, usize, Option<usize>)> {
    use Func::*;
    Some(match name {
        "contains" => (Contains, 2, Some(2)),
        "contains_all" => (ContainsAll, 2, None),
        "contains_any" => (ContainsAny, 2, None),
        "starts_with" | "startswith" => (StartsWith, 2, None),
        "ends_with" | "endswith" => (EndsWith, 2, None),
        "to_lower" | "tolower" => (ToLower, 1, Some(1)),
        "to_upper" | "toupper" => (ToUpper, 1, Some(1)),
        "len" => (Len, 1, Some(1)),
        "regex" => (Regex, 2, Some(2)),
        "replace_regex" => (ReplaceRegex, 3, Some(3)),
        "replace" => (Replace, 3, Some(3)),
        "concat" => (Concat, 1, None),
        "join" => (Join, 2, None),
        "trim" => (Trim, 1, Some(2)),
        "trim_space" | "trimspace" => (TrimSpace, 1, Some(1)),
        "trim_left" | "trimleft" => (TrimLeft, 2, Some(2)),
        "trim_right" | "trimright" => (TrimRight, 2, Some(2)),
        "trim_prefix" | "trimprefix" => (TrimPrefix, 2, Some(2)),
        "trim_suffix" | "trimsuffix" => (TrimSuffix, 2, Some(2)),
        "dec_to_hex" => (DecToHex, 1, Some(1)),
        "hex_to_dec" => (HexToDec, 1, Some(1)),
        "to_string" | "tostring" => (ToString, 1, Some(1)),
        "to_number" => (ToNumber, 1, Some(1)),
        "substr" => (Substr, 2, Some(3)),
        "reverse" => (Reverse, 1, Some(1)),
        "sha256" => (Sha256, 1, Some(1)),
        "sha512" => (Sha512, 1, Some(1)),
        "base64" | "base64_encode" => (Base64, 1, Some(1)),
        "base64_py" => (Base64Py, 1, Some(1)),
        "base64_decode" => (Base64Decode, 1, Some(1)),
        "hex_encode" => (HexEncode, 1, Some(1)),
        "hex_decode" => (HexDecode, 1, Some(1)),
        "url_encode" | "urlencode" => (UrlEncode, 1, Some(1)),
        "url_decode" | "urldecode" => (UrlDecode, 1, Some(1)),
        "html_escape" => (HtmlEscape, 1, Some(1)),
        "html_unescape" => (HtmlUnescape, 1, Some(1)),
        "mmh3" => (Mmh3, 1, Some(1)),
        "repeat" => (Repeat, 2, Some(2)),
        "rand_base" => (RandBase, 1, Some(2)),
        "rand_char" => (RandBase, 1, Some(2)),
        "rand_text_alpha" => (RandTextAlpha, 1, Some(2)),
        "rand_text_alphanumeric" => (RandTextAlphanumeric, 1, Some(2)),
        "rand_text_numeric" => (RandTextNumeric, 1, Some(2)),
        "rand_int" => (RandInt, 0, Some(2)),
        "unix_time" | "unixtime" => (UnixTime, 0, Some(1)),
        "compare_versions" => (CompareVersions, 2, None),
        _ => return None,
    })
}

/// Nuclei functions that are known but deliberately not offered, with why.
fn unsupported_func(name: &str) -> Option<&'static str> {
    Some(match name {
        "md5" | "sha1" | "hmac" | "generate_jwt" | "crc32" | "aes_gcm" | "aes_cbc" => {
            "needs a hash or cipher crate that is not approved"
        }
        _ => return None,
    })
}

/// Why an expression can't be used: `Unsupported` for valid Nuclei outside the
/// subset, `Invalid` for syntax errors.
#[derive(Debug, PartialEq)]
pub enum ParseError {
    Unsupported(String),
    Invalid(String),
}

type PResult<T> = std::result::Result<T, ParseError>;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(String),
    Num(f64),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
}

fn lex(src: &str) -> PResult<Vec<Tok>> {
    const OPS: &[&str] = &[
        "&&", "||", "==", "!=", "<=", ">=", "=~", "!~", "**", "<<", ">>", "<", ">", "+", "-", "*",
        "/", "%", "!", "?", ":", "&", "|", "^", "~", "[", "]",
    ];
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            _ if c.is_ascii_whitespace() => i += 1,
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'"' | b'\'' => {
                // `\\` and an escaped quote unescape; other backslashes are kept
                // (templates write regexes both as "\\d" and "\d").
                let mut s = Vec::new();
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(ParseError::Invalid("unterminated string".into())),
                        Some(&q) if q == c => break,
                        Some(b'\\') if matches!(b.get(i + 1), Some(b'\\' | b'"' | b'\'')) => {
                            s.push(b[i + 1]);
                            i += 2;
                            continue;
                        }
                        Some(&x) => s.push(x),
                    }
                    i += 1;
                }
                i += 1;
                out.push(Tok::Str(String::from_utf8_lossy(&s).into_owned()));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
                let n = src[start..i]
                    .parse()
                    .map_err(|_| ParseError::Invalid("bad number".into()))?;
                out.push(Tok::Num(n));
            }
            _ if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push(Tok::Ident(src[start..i].to_string()));
            }
            _ => {
                let Some(op) = OPS.iter().find(|o| src[i..].starts_with(**o)) else {
                    return Err(ParseError::Invalid(format!(
                        "unexpected character {:?}",
                        src[i..].chars().next().unwrap_or('?')
                    )));
                };
                out.push(Tok::Op(op));
                i += op.len();
            }
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    ops: usize,
}

/// Parses one expression.
pub fn parse(src: &str) -> PResult<Expr> {
    if src.len() > MAX_EXPR {
        return Err(ParseError::Invalid("expression too long".into()));
    }
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        depth: 0,
        ops: 0,
    };
    let e = p.binary(0)?;
    match p.toks.get(p.pos) {
        None => Ok(e),
        Some(Tok::Op(op)) => Err(ParseError::Unsupported(format!("DSL operator `{op}`"))),
        Some(t) => Err(ParseError::Invalid(format!("unexpected {t:?}"))),
    }
}

/// Binary operators by precedence level (lowest first), like govaluate.
const LEVELS: &[&[(&str, Op)]] = &[
    &[("||", Op::Or)],
    &[("&&", Op::And)],
    &[
        ("==", Op::Eq),
        ("!=", Op::Ne),
        ("<=", Op::Le),
        (">=", Op::Ge),
        ("<", Op::Lt),
        (">", Op::Gt),
    ],
    &[("+", Op::Add), ("-", Op::Sub)],
    &[("*", Op::Mul), ("/", Op::Div), ("%", Op::Rem)],
];

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn binary(&mut self, level: usize) -> PResult<Expr> {
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut left = self.binary(level + 1)?;
        while let Some(Tok::Op(op)) = self.peek() {
            let Some(&(_, o)) = LEVELS[level].iter().find(|(s, _)| s == op) else {
                break;
            };
            self.pos += 1;
            self.ops += 1;
            if self.ops > MAX_OPS {
                return Err(ParseError::Invalid("expression too long".into()));
            }
            let right = self.binary(level + 1)?;
            left = Expr::Bin(o, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> PResult<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(ParseError::Invalid("expression nested too deeply".into()));
        }
        let e = match self.peek() {
            Some(Tok::Op("!")) => {
                self.pos += 1;
                Expr::Not(Box::new(self.unary()?))
            }
            Some(Tok::Op("-")) => {
                self.pos += 1;
                Expr::Neg(Box::new(self.unary()?))
            }
            _ => self.primary()?,
        };
        self.depth -= 1;
        Ok(e)
    }

    fn primary(&mut self) -> PResult<Expr> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(Expr::Lit(Value::Str(s))),
            Some(Tok::Num(n)) => Ok(Expr::Lit(Value::Num(n))),
            Some(Tok::LParen) => {
                let e = self.binary(0)?;
                match self.next() {
                    Some(Tok::RParen) => Ok(e),
                    Some(Tok::Op(op)) => {
                        Err(ParseError::Unsupported(format!("DSL operator `{op}`")))
                    }
                    _ => Err(ParseError::Invalid("missing `)`".into())),
                }
            }
            Some(Tok::Ident(name)) if self.peek() == Some(&Tok::LParen) => {
                self.pos += 1;
                let mut args = Vec::new();
                if self.peek() == Some(&Tok::RParen) {
                    self.pos += 1;
                } else {
                    loop {
                        args.push(self.binary(0)?);
                        match self.next() {
                            Some(Tok::Comma) => {}
                            Some(Tok::RParen) => break,
                            Some(Tok::Op(op)) => {
                                return Err(ParseError::Unsupported(format!(
                                    "DSL operator `{op}`"
                                )));
                            }
                            _ => {
                                return Err(ParseError::Invalid(format!(
                                    "bad arguments to `{name}`"
                                )));
                            }
                        }
                    }
                }
                let Some((f, min, max)) = func(&name) else {
                    return Err(ParseError::Unsupported(match unsupported_func(&name) {
                        Some(why) => format!("DSL function `{name}` ({why})"),
                        None => format!("DSL function `{name}`"),
                    }));
                };
                if args.len() < min || max.is_some_and(|m| args.len() > m) {
                    return Err(ParseError::Invalid(format!(
                        "wrong number of arguments to `{name}`"
                    )));
                }
                let pattern = match f {
                    Func::Regex => args.first(),
                    Func::ReplaceRegex => args.get(1),
                    _ => None,
                };
                let re = match pattern {
                    // A pattern with a placeholder is compiled once it is filled.
                    Some(Expr::Lit(Value::Str(src))) if src.contains("{{") => None,
                    Some(Expr::Lit(Value::Str(src))) => {
                        Some(Arc::new(build_regex(src).map_err(|e| match e {
                            RegexProblem::Unsupported(r) => ParseError::Unsupported(r),
                            RegexProblem::Invalid(r) => ParseError::Invalid(r),
                        })?))
                    }
                    _ => None,
                };
                Ok(Expr::Call(f, args, re))
            }
            Some(Tok::Ident(name)) => Ok(match name.as_str() {
                "true" => Expr::Lit(Value::Bool(true)),
                "false" => Expr::Lit(Value::Bool(false)),
                _ => Expr::Var(name),
            }),
            Some(Tok::Op(op)) => Err(ParseError::Unsupported(format!("DSL operator `{op}`"))),
            Some(t) => Err(ParseError::Invalid(format!("unexpected {t:?}"))),
            None => Err(ParseError::Invalid("unexpected end of expression".into())),
        }
    }
}

impl Expr {
    /// Every variable the expression reads.
    pub fn vars<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Expr::Lit(_) => {}
            Expr::Var(v) => out.push(v),
            Expr::Not(e) | Expr::Neg(e) => e.vars(out),
            Expr::Bin(_, a, b) => {
                a.vars(out);
                b.vars(out);
            }
            Expr::Call(_, args, _) => args.iter().for_each(|a| a.vars(out)),
        }
    }

    /// Whether the expression compares versions (`compare_versions`).
    pub fn compares_versions(&self) -> bool {
        match self {
            Expr::Lit(_) | Expr::Var(_) => false,
            Expr::Not(e) | Expr::Neg(e) => e.compares_versions(),
            Expr::Bin(_, a, b) => a.compares_versions() || b.compares_versions(),
            Expr::Call(f, args, _) => {
                matches!(f, Func::CompareVersions) || args.iter().any(Expr::compares_versions)
            }
        }
    }

    /// Every string literal in the expression.
    pub fn strings<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Expr::Lit(Value::Str(s)) => out.push(s),
            Expr::Lit(_) | Expr::Var(_) => {}
            Expr::Not(e) | Expr::Neg(e) => e.strings(out),
            Expr::Bin(_, a, b) => {
                a.strings(out);
                b.strings(out);
            }
            Expr::Call(_, args, _) => args.iter().for_each(|a| a.strings(out)),
        }
    }

    /// The expression with every string literal passed through `fill`, as
    /// Nuclei fills `{{placeholders}}` in an expression before evaluating
    /// it. A literal regex that changes is compiled again (and drops out of
    /// the match when it no longer compiles).
    pub fn filled(&self, fill: &dyn Fn(&str) -> String) -> Expr {
        match self {
            Expr::Lit(Value::Str(s)) => Expr::Lit(Value::Str(fill(s))),
            Expr::Lit(_) | Expr::Var(_) => self.clone(),
            Expr::Not(e) => Expr::Not(Box::new(e.filled(fill))),
            Expr::Neg(e) => Expr::Neg(Box::new(e.filled(fill))),
            Expr::Bin(op, a, b) => {
                Expr::Bin(*op, Box::new(a.filled(fill)), Box::new(b.filled(fill)))
            }
            Expr::Call(f, args, re) => {
                let new: Vec<Expr> = args.iter().map(|a| a.filled(fill)).collect();
                let idx = match f {
                    Func::Regex => Some(0),
                    Func::ReplaceRegex => Some(1),
                    _ => None,
                };
                let re = match idx.map(|i| (&args[i], &new[i])) {
                    Some((Expr::Lit(Value::Str(old)), Expr::Lit(Value::Str(src))))
                        if old != src =>
                    {
                        build_regex(src).ok().map(Arc::new)
                    }
                    _ => re.clone(),
                };
                Expr::Call(*f, new, re)
            }
        }
    }

    /// Evaluates the expression; None when a variable is missing or a value has
    /// the wrong type (Nuclei treats such an evaluation as no match).
    pub fn eval(&self, env: &dyn Fn(&str) -> Option<Value>) -> Option<Value> {
        let v = match self {
            Expr::Lit(v) => v.clone(),
            Expr::Var(name) => env(name)?,
            Expr::Not(e) => match e.eval(env)? {
                Value::Bool(b) => Value::Bool(!b),
                _ => return None,
            },
            Expr::Neg(e) => Value::Num(-e.eval(env)?.as_num()?),
            Expr::Bin(Op::And, a, b) => Value::Bool(truthy(a.eval(env)?)? && truthy(b.eval(env)?)?),
            Expr::Bin(Op::Or, a, b) => Value::Bool(truthy(a.eval(env)?)? || truthy(b.eval(env)?)?),
            Expr::Bin(op, a, b) => binop(*op, a.eval(env)?, b.eval(env)?)?,
            Expr::Call(f, args, re) => {
                let vals = args
                    .iter()
                    .map(|a| a.eval(env))
                    .collect::<Option<Vec<_>>>()?;
                call(*f, vals, re.as_deref())?
            }
        };
        match &v {
            Value::Str(s) if s.len() > MAX_VALUE => None,
            _ => Some(v),
        }
    }

    /// Evaluates a matcher expression: true only for a boolean `true`.
    pub fn matches(&self, env: &dyn Fn(&str) -> Option<Value>) -> bool {
        self.eval(env) == Some(Value::Bool(true))
    }
}

fn truthy(v: Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(b),
        _ => None,
    }
}

fn binop(op: Op, a: Value, b: Value) -> Option<Value> {
    let nums = || Some((a.as_num()?, b.as_num()?));
    Some(match op {
        Op::Eq | Op::Ne => {
            let eq = match (&a, &b) {
                (Value::Num(x), Value::Num(y)) => x == y,
                (Value::Num(_), Value::Str(_)) | (Value::Str(_), Value::Num(_)) => match nums() {
                    Some((x, y)) => x == y,
                    None => a.as_str() == b.as_str(),
                },
                _ => a.as_str() == b.as_str(),
            };
            Value::Bool(eq == (op == Op::Eq))
        }
        Op::Lt | Op::Le | Op::Gt | Op::Ge => {
            let ord = match (nums(), &a, &b) {
                (Some((x, y)), _, _) => x.partial_cmp(&y)?,
                (None, Value::Str(x), Value::Str(y)) => x.cmp(y),
                _ => return None,
            };
            Value::Bool(match op {
                Op::Lt => ord.is_lt(),
                Op::Le => ord.is_le(),
                Op::Gt => ord.is_gt(),
                _ => ord.is_ge(),
            })
        }
        Op::Add => match (&a, &b) {
            (Value::Num(x), Value::Num(y)) => Value::Num(x + y),
            _ if a.as_str().len() + b.as_str().len() > MAX_VALUE => return None,
            _ => Value::Str(format!("{}{}", a.as_str(), b.as_str())),
        },
        Op::Sub | Op::Mul | Op::Div | Op::Rem => {
            let (x, y) = nums()?;
            Value::Num(match op {
                Op::Sub => x - y,
                Op::Mul => x * y,
                Op::Div => x / y,
                _ => x % y,
            })
        }
        Op::And | Op::Or => return None,
    })
}

fn bytes_text(b: Vec<u8>) -> String {
    String::from_utf8_lossy(&b).into_owned()
}

/// Go's `url.QueryEscape`: unreserved characters stay, a space becomes `+`.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b' ' => out.push('+'),
            _ if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn call(f: Func, args: Vec<Value>, re: Option<&Regex>) -> Option<Value> {
    use Func::*;
    let s = |i: usize| args[i].as_str();
    let str_v = |x: String| Some(Value::Str(x));
    let rest = || args[1..].iter().map(|a| a.as_str());
    let regex_at = |i: usize| -> Option<std::borrow::Cow<'_, regex::Regex>> {
        match re {
            Some(r) => Some(std::borrow::Cow::Borrowed(r)),
            None => build_regex(&s(i)).ok().map(std::borrow::Cow::Owned),
        }
    };
    match f {
        Contains => Some(Value::Bool(s(0).contains(&*s(1)))),
        ContainsAll => Some(Value::Bool(rest().all(|x| s(0).contains(&*x)))),
        ContainsAny => Some(Value::Bool(rest().any(|x| s(0).contains(&*x)))),
        StartsWith => Some(Value::Bool(rest().any(|x| s(0).starts_with(&*x)))),
        EndsWith => Some(Value::Bool(rest().any(|x| s(0).ends_with(&*x)))),
        ToLower => str_v(s(0).to_lowercase()),
        ToUpper => str_v(s(0).to_uppercase()),
        Len => Some(Value::Num(s(0).len() as f64)),
        Regex => Some(Value::Bool(regex_at(0)?.is_match(&s(1)))),
        ReplaceRegex => str_v(regex_at(1)?.replace_all(&s(0), &*s(2)).into_owned()),
        Replace => str_v(s(0).replace(&*s(1), &s(2))),
        Concat => {
            let out: String = args.iter().map(|a| a.as_str()).collect();
            (out.len() <= MAX_VALUE).then_some(Value::Str(out))
        }
        Join => {
            let sep = s(0);
            let parts: Vec<String> = rest().map(|x| x.into_owned()).collect();
            let out = parts.join(&sep);
            (out.len() <= MAX_VALUE).then_some(Value::Str(out))
        }
        Trim if args.len() == 1 => str_v(s(0).trim().to_string()),
        Trim => {
            let cut = s(1);
            str_v(s(0).trim_matches(|c| cut.contains(c)).to_string())
        }
        DecToHex => str_v(format!("{:x}", args[0].as_num()?.max(0.0) as u64)),
        HexToDec => Some(Value::Num(
            u64::from_str_radix(s(0).trim().trim_start_matches("0x"), 16).ok()? as f64,
        )),
        TrimSpace => str_v(s(0).trim().to_string()),
        TrimLeft => {
            let cut = s(1);
            str_v(s(0).trim_start_matches(|c| cut.contains(c)).to_string())
        }
        TrimRight => {
            let cut = s(1);
            str_v(s(0).trim_end_matches(|c| cut.contains(c)).to_string())
        }
        TrimPrefix => str_v(
            s(0).strip_prefix(&*s(1))
                .map(str::to_string)
                .unwrap_or_else(|| s(0).into_owned()),
        ),
        TrimSuffix => str_v(
            s(0).strip_suffix(&*s(1))
                .map(str::to_string)
                .unwrap_or_else(|| s(0).into_owned()),
        ),
        ToString => str_v(s(0).into_owned()),
        ToNumber => Some(Value::Num(args[0].as_num()?)),
        Substr => {
            // Byte offsets like Go; an end of 0 or past the string means its end.
            let text = s(0);
            let start = args[1].as_num()?.max(0.0) as usize;
            let end = match args.get(2) {
                Some(e) => e.as_num()?.max(0.0) as usize,
                None => text.len(),
            };
            let end = if end == 0 || end > text.len() {
                text.len()
            } else {
                end
            };
            str_v(text.get(start..end)?.to_string())
        }
        Reverse => str_v(s(0).chars().rev().collect()),
        Sha256 => {
            use sha2::Digest;
            str_v(hex(&sha2::Sha256::digest(s(0).as_bytes())))
        }
        Sha512 => {
            use sha2::Digest;
            str_v(hex(&sha2::Sha512::digest(s(0).as_bytes())))
        }
        Base64 => str_v(bytes_text(oxytalon_codec::text::base64_encode(
            s(0).as_bytes(),
            false,
        ))),
        Base64Py => str_v(base64_py(s(0).as_bytes())),
        Base64Decode => {
            let o = oxytalon_codec::text::base64_decode(s(0).trim().as_bytes(), false).ok()?;
            str_v(bytes_text(o.bytes))
        }
        HexEncode => str_v(hex(s(0).as_bytes())),
        HexDecode => {
            let o = oxytalon_codec::text::hex_decode(s(0).trim().as_bytes()).ok()?;
            str_v(bytes_text(o.bytes))
        }
        UrlEncode => str_v(query_escape(&s(0))),
        UrlDecode => str_v(bytes_text(
            oxytalon_codec::text::url_decode(s(0).replace('+', " ").as_bytes()).bytes,
        )),
        HtmlEscape => str_v(bytes_text(oxytalon_codec::text::html_encode(
            s(0).as_bytes(),
        ))),
        HtmlUnescape => str_v(bytes_text(
            oxytalon_codec::text::html_decode(s(0).as_bytes()).bytes,
        )),
        Mmh3 => str_v((mmh3_32(s(0).as_bytes(), 0) as i32).to_string()),
        Repeat => {
            let n = args[1].as_num()?.max(0.0) as usize;
            (s(0).len().saturating_mul(n) <= MAX_VALUE).then(|| Value::Str(s(0).repeat(n)))
        }
        RandBase | RandTextAlpha | RandTextAlphanumeric | RandTextNumeric => {
            const ALPHA: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            const DIGITS: &str = "0123456789";
            let n = (args[0].as_num()?.max(0.0) as usize).min(4096);
            let charset: String = match f {
                RandBase => args
                    .get(1)
                    .map(|a| a.as_str().into_owned())
                    .unwrap_or_else(|| format!("{ALPHA}{DIGITS}")),
                RandTextAlpha => ALPHA.into(),
                RandTextNumeric => DIGITS.into(),
                _ => format!("{ALPHA}{DIGITS}"),
            };
            // The optional second argument of rand_text_* lists characters to leave out.
            let bad = if f == RandBase {
                String::new()
            } else {
                args.get(1)
                    .map(|a| a.as_str().into_owned())
                    .unwrap_or_default()
            };
            let chars: Vec<char> = charset.chars().filter(|c| !bad.contains(*c)).collect();
            if chars.is_empty() {
                return None;
            }
            str_v(
                (0..n)
                    .map(|_| chars[(rand_u64() % chars.len() as u64) as usize])
                    .collect(),
            )
        }
        RandInt => {
            let min = args.first().map(|a| a.as_num()).unwrap_or(Some(0.0))? as i64;
            let max = args
                .get(1)
                .map(|a| a.as_num())
                .unwrap_or(Some(i32::MAX as f64))? as i64;
            if max < min {
                return None;
            }
            // In i128: the span of saturated bounds (i64::MIN..=i64::MAX) is 2^64.
            let span = (max as i128 - min as i128 + 1) as u128;
            Some(Value::Num(
                (min as i128 + (rand_u64() as u128 % span) as i128) as f64,
            ))
        }
        CompareVersions => {
            let v = version(&s(0))?;
            let mut ok = true;
            for c in rest() {
                for part in c.split(',') {
                    ok &= constraint(&v, part.trim())?;
                }
            }
            Some(Value::Bool(ok))
        }
        UnixTime => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs() as f64;
            Some(Value::Num(
                now + args.first().map(|a| a.as_num()).unwrap_or(Some(0.0))?,
            ))
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A version like hashicorp/go-version reads it: optional `v`, numeric
/// segments, an optional `-prerelease`, ignored `+metadata`.
#[derive(Debug, PartialEq)]
struct Version {
    segments: Vec<u64>,
    pre: String,
}

fn version(s: &str) -> Option<Version> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let s = s.split('+').next()?;
    let (nums, pre) = match s.find('-') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };
    let segments = nums
        .split('.')
        .map(|x| x.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    Some(Version {
        segments,
        pre: pre.to_string(),
    })
}

fn cmp_versions(a: &Version, b: &Version) -> std::cmp::Ordering {
    let n = a.segments.len().max(b.segments.len());
    let seg = |v: &Version, i: usize| v.segments.get(i).copied().unwrap_or(0);
    (0..n)
        .map(|i| seg(a, i).cmp(&seg(b, i)))
        .find(|o| o.is_ne())
        .unwrap_or_else(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            (false, false) => a.pre.cmp(&b.pre),
        })
}

/// One go-version constraint (`>= 1.2`, `< 2`, `!= 1.0`, `~> 1.2`, `1.0`).
fn constraint(v: &Version, c: &str) -> Option<bool> {
    let op_len = c
        .find(|ch: char| ch.is_ascii_alphanumeric())
        .unwrap_or(c.len());
    let (op, want) = (c[..op_len].trim(), version(&c[op_len..])?);
    let ord = cmp_versions(v, &want);
    Some(match op {
        "" | "=" | "==" => ord.is_eq(),
        "!=" => ord.is_ne(),
        ">" => ord.is_gt(),
        ">=" => ord.is_ge(),
        "<" => ord.is_lt(),
        "<=" => ord.is_le(),
        "~>" => {
            // At least `want`, and the same up to its second-to-last segment.
            let keep = want.segments.len().saturating_sub(1).max(1);
            ord.is_ge()
                && (0..keep).all(|i| v.segments.get(i).copied().unwrap_or(0) == want.segments[i])
        }
        _ => return None,
    })
}

/// Random bits for the `rand_*` helpers and `{{randstr}}` (not for anything secret).
pub(crate) fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.finish()
}

/// Python's `base64.encodebytes` (lines of 76 characters, each ending in a
/// newline), which Shodan-style favicon hashes are computed over.
fn base64_py(data: &[u8]) -> String {
    let enc = oxytalon_codec::text::base64_encode(data, false);
    let mut out = String::with_capacity(enc.len() + enc.len() / 76 + 1);
    for chunk in enc.chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// MurmurHash3 x86 32-bit.
fn mmh3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut k = 0u32;
        for (i, b) in tail.iter().enumerate() {
            k |= (*b as u32) << (8 * i);
        }
        h ^= k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::Add;

    #[test]
    fn template_regexes_use_ascii_perl_classes_like_go() {
        assert_eq!(
            ascii_perl_classes(r"\w+\d\S"),
            "[[:word:]]+[[:digit:]][[:^space:]]"
        );
        assert_eq!(
            ascii_perl_classes(r"(?i)key[^\S\r\n]*[=:][\w-]{12,}"),
            r"(?i)key[^[:^space:]\r\n]*[=:][[:word:]-]{12,}"
        );
        assert_eq!(ascii_perl_classes(r"\pL(a|\s)"), r"\pL(a|[[:space:]])");
        assert_eq!(ascii_perl_classes(r"[]\d]\\d"), r"[][:digit:]]\\d");
        assert_eq!(
            ascii_perl_classes(r"[[:alpha:]\d]"),
            r"[[:alpha:][:digit:]]"
        );
        let re = build_regex(r"(?i)token[^\S\r\n]*=[^\S\r\n]*[\w-]{3,}").unwrap();
        assert!(re.is_match("TOKEN = ab-c"));
        // Go's \w is ASCII, so é is not a word character.
        assert!(!build_regex(r"^\w+$").unwrap().is_match("é"));
        assert!(build_regex(r"^.$").unwrap().is_match("é"));
        assert_eq!(
            build_regex("a(?=b)").unwrap_err(),
            RegexProblem::Unsupported("regex syntax (lookaround/backreference)".into())
        );
        assert!(matches!(
            build_regex(r"(a)\1"),
            Err(RegexProblem::Unsupported(_))
        ));
        assert!(matches!(build_regex("a("), Err(RegexProblem::Invalid(_))));
    }

    fn eval(src: &str) -> Option<Value> {
        let env = |name: &str| match name {
            "status_code" => Some(Value::Num(200.0)),
            "body" => Some(Value::Str("<title>Admin Panel</title> version 1.2".into())),
            "content_type" => Some(Value::Str("text/html".into())),
            _ => None,
        };
        parse(src).unwrap().eval(&env)
    }

    fn yes(src: &str) -> bool {
        eval(src) == Some(Value::Bool(true))
    }

    #[test]
    fn operators_and_precedence() {
        assert!(yes("status_code == 200 && contains(body, 'Admin')"));
        assert!(yes("status_code==404 || status_code==200"));
        assert!(yes("!(status_code != 200)"));
        assert!(yes("1 + 2 * 3 == 7"));
        assert!(yes("(1 + 2) * 3 == 9"));
        assert!(yes("10 % 4 == 2 && 9 / 3 == 3 && 5 - 7 == -2"));
        assert!(yes("len(body) > 10 && len(body) <= 100"));
        assert!(yes("status_code >= 200 && status_code < 300"));
        assert!(yes("\"200\" == status_code"));
        assert!(yes("'a' + \"b\" == 'ab'"));
        assert!(yes("'abc' < 'abd' && 'b' > 'a'"));
        assert!(yes("-1 < 0"));
        assert!(yes("true && !false"));
        assert!(yes("false || true"));
    }

    #[test]
    fn string_functions() {
        assert!(yes("contains(body, 'Admin') && !contains(body, 'admin')"));
        assert!(yes("contains_all(body, 'Admin', 'version')"));
        assert!(!yes("contains_all(body, 'Admin', 'nope')"));
        assert!(yes("contains_any(tolower(body), 'nope', 'admin panel')"));
        assert!(yes("starts_with(content_type, 'text/', 'application/')"));
        assert!(yes("ends_with(content_type, 'html')"));
        assert!(yes("to_upper('ab') == 'AB' && to_lower('AB') == 'ab'"));
        assert!(yes("len('abc') == 3 && len(12) == 2"));
        assert!(yes("to_upper(substr('abcdef', 1, 3)) == 'BC'"));
        assert!(yes("substr('abcdef', 2) == 'cdef'"));
        assert!(yes("concat('a', 1, true) == 'a1true'"));
        assert!(yes("join('-', 'a', 'b') == 'a-b'"));
        assert!(yes("replace('a.b.c', '.', '/') == 'a/b/c'"));
        assert!(yes(
            "trim('xxhixx', 'x') == 'hi' && trim_space('  a ') == 'a'"
        ));
        assert!(yes(
            "trim_left('xxhi', 'x') == 'hi' && trim_right('hixx', 'x') == 'hi'"
        ));
        assert!(yes("trim_prefix('prefix-a', 'prefix-') == 'a'"));
        assert!(yes("trim_suffix('a.php', '.php') == 'a'"));
        assert!(yes("to_number('42') + 1 == 43 && to_string(42) == '42'"));
        assert!(yes("reverse('abc') == 'cba'"));
        assert!(yes(r#"contains("say \"hi\"", '"hi"')"#));
        assert!(yes("repeat('ab', 3) == 'ababab'"));
    }

    #[test]
    fn regex_functions() {
        assert!(yes("regex('(?i)<title>admin', body)"));
        assert!(yes("regex(\"version\\\\s[0-9.]+\", body)"));
        assert!(yes(r#"regex("version\s[0-9.]+", body)"#));
        assert!(!yes("regex('^nope', body)"));
        assert!(yes("replace_regex('v1.2.3', '[0-9]', 'N') == 'vN.N.N'"));
        // A pattern computed at run time is compiled then.
        assert!(yes("regex(concat('Ad', 'min'), body)"));
    }

    #[test]
    fn encoding_functions() {
        assert!(yes(
            "base64('hi') == 'aGk=' && base64_decode('aGk=') == 'hi'"
        ));
        assert!(yes("base64_decode(base64('hello world')) == 'hello world'"));
        assert!(yes(
            "hex_encode('AB') == '4142' && hex_decode('4142') == 'AB'"
        ));
        assert!(yes("url_encode('a b&c=/') == 'a+b%26c%3D%2F'"));
        assert!(yes("url_decode('a+b%26c') == 'a b&c'"));
        assert!(yes(
            "html_escape('<a>') == '&lt;a&gt;' && html_unescape('&lt;a&gt;') == '<a>'"
        ));
        assert!(yes(
            "sha256('abc') == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"
        ));
        assert!(yes("len(sha512('abc')) == 128"));
        assert_eq!(eval("base64_decode('!!')"), None);
    }

    #[test]
    fn random_time_and_versions() {
        assert!(yes(
            "len(rand_base(8)) == 8 && len(rand_text_numeric(5)) == 5"
        ));
        assert!(yes(
            "regex('^[a-z]{6}$', rand_base(6, 'abcdefghijklmnopqrstuvwxyz'))"
        ));
        assert!(yes("!contains(rand_text_alpha(200, 'aeiou'), 'a')"));
        assert!(yes("len(rand_text_alphanumeric(7)) == 7"));
        assert!(yes("rand_int(5, 7) >= 5 && rand_int(5, 7) <= 7"));
        // Saturated bounds used to divide by zero.
        assert!(yes(
            "rand_int(-99999999999999999999999, 99999999999999999999999) >= -99999999999999999999999"
        ));
        assert!(yes("unix_time() > 1700000000"));
        assert!(yes("compare_versions('2.4.4', '<= 2.4.4')"));
        assert!(yes("compare_versions('v3.1', '>= 3.0', '< 4.8')"));
        assert!(yes("compare_versions('8.9.1', '>= 8.0.0, < 8.10.2')"));
        assert!(!yes("compare_versions('8.10.2', '>= 8.0.0', '< 8.10.2')"));
        assert!(yes(
            "compare_versions('1.0.0-beta', '< 1.0.0') && compare_versions('9.0', '9.0.0')"
        ));
        assert!(yes(
            "compare_versions('1.2.7', '~> 1.2.3') && !compare_versions('1.3.0', '~> 1.2.3')"
        ));
        assert_eq!(eval("compare_versions('not a version', '< 1')"), None);
    }

    #[test]
    fn hashes_match_reference_values() {
        // Values from Python's mmh3 and base64 modules.
        assert_eq!(mmh3_32(b"", 0), 0);
        assert_eq!(mmh3_32(b"hello", 0) as i32, 613153351);
        assert_eq!(mmh3_32(b"foo", 0) as i32, -156908512);
        assert!(yes("mmh3('hello') == '613153351'"));
        assert_eq!(base64_py(b"hi"), "aGk=\n");
        assert_eq!(base64_py(&[0u8; 60]).lines().next().unwrap().len(), 76);
    }

    #[test]
    fn missing_values_and_type_errors_do_not_match() {
        assert_eq!(eval("contains(server, 'x')"), None);
        assert_eq!(eval("status_code && true"), None);
        assert!(!yes("contains(server, 'x') || false"));
        assert!(!yes("body"));
    }

    #[test]
    fn unsupported_and_invalid() {
        let unsupported = |s: &str| match parse(s) {
            Err(ParseError::Unsupported(r)) => r,
            other => panic!("{s}: expected unsupported, got {other:?}"),
        };
        let invalid = |s: &str| matches!(parse(s), Err(ParseError::Invalid(_)));
        assert_eq!(unsupported("date_time('%Y')"), "DSL function `date_time`");
        assert_eq!(
            unsupported("md5(body) == 'x'"),
            "DSL function `md5` (needs a hash or cipher crate that is not approved)"
        );
        assert!(unsupported("sha1(body)").contains("not approved"));
        assert!(unsupported("hmac('sha256', 'a', 'b')").contains("not approved"));
        assert_eq!(
            unsupported("status_code == 200 ? true : false"),
            "DSL operator `?`"
        );
        assert_eq!(unsupported("body =~ 'x'"), "DSL operator `=~`");
        assert_eq!(unsupported("1 << 2"), "DSL operator `<<`");
        assert!(unsupported("regex('(?=x)', body)").contains("lookaround"));
        assert!(invalid("contains(body"));
        assert!(invalid("contains(body, 'x'"));
        assert!(invalid("'abc"));
        assert!(invalid("contains(body)"));
        assert!(invalid("status_code == "));
        assert!(invalid("a $ b"));
        assert!(invalid("regex('a(', body)"));
        assert!(invalid(&"(".repeat(100)));
        assert!(invalid(&"1 + ".repeat(600).add("1")));
        assert!(yes(&format!("{}true", "true && ".repeat(300))));
        let e = parse("contains(header, x) && status_code == 200").unwrap();
        let mut vars = Vec::new();
        e.vars(&mut vars);
        assert_eq!(vars, ["header", "x", "status_code"]);
    }

    #[test]
    fn filled_placeholders_rebuild_regexes() {
        let e = parse("regex('id={{v}}', body)").unwrap();
        let f = e.filled(&|s: &str| s.replace("{{v}}", "[0-9]+"));
        let env = |n: &str| (n == "body").then(|| Value::Str("id=42".into()));
        assert!(f.matches(&env));
        assert!(!e.matches(&env));
    }
}
