//! The flow query language, shared by the CLI, the desktop app and agents.
//!
//! ```text
//! query    = [ or_expr ] EOF
//! or_expr  = and_expr { "OR" and_expr }
//! and_expr = unary { [ "AND" ] unary }        adjacent terms mean AND
//! unary    = "NOT" unary | primary
//! primary  = "(" or_expr ")" | term
//! term     = FIELD OP value                   status>=500, host:*.acme.test
//!          | WORD | STRING                    full-text search
//! value    = WORD | STRING
//! OP       = ":" | "=" | "!=" | ">" | ">=" | "<" | "<=" | "~" | "!~" | "~~" | "!~~"
//! WORD     = run of characters other than whitespace, "(" and ")"
//! STRING   = '"' { any character except '"' and '\', or '\' any character } '"'
//! ```
//!
//! An integer field also takes a list of values and inclusive ranges with
//! `:`, `=` or `!=`: `id=4161-4164,4170,4200..4300` matches those ids, and
//! `status!=300-399` excludes redirects. At most 1000 items per list.
//!
//! `AND` binds tighter than `OR`. Keywords are upper case; a lower-case `and`
//! is a search word. Fields:
//!
//! | Field | Type | Operators |
//! | --- | --- | --- |
//! | `id`, `port`, `status` | integer, or a list of values and ranges | `:` `=` `!=` `>` `>=` `<` `<=` |
//! | `host`, `scheme`, `content_type` | text, case-insensitive | `:` `=` `!=` `~` `!~` `~~` `!~~` |
//! | `method`, `path`, `target`, `origin`, `ip`, `error` | text | `:` `=` `!=` `~` `!~` `~~` `!~~` |
//! | `req.head`, `resp.head`, `req.body`, `resp.body` | bytes | `~` `!~` `~~` `!~~` |
//! | `req.trailers`, `resp.trailers` | text, case-insensitive: HTTP/2 trailer lines | `:` `=` `!=` `~` `!~` `~~` `!~~` |
//!
//! `:` is equality where `*` matches any run of characters; `=` is exact
//! equality. `~` is "contains", case-insensitive for ASCII letters. `~~` is a
//! regular-expression match (Rust `regex` syntax, case-sensitive — use `(?i)`
//! to fold case; on bodies and heads it matches the raw bytes). Quote a pattern
//! that contains spaces or parentheses, e.g. `host~~"(?i)acme"`; inside a `~~`
//! value the quotes are verbatim (no `\` escapes, so `\s` stays `\s`; write a
//! literal quote as `""`). `!=`, `!~` and
//! `!~~` are the negations of `=`, `~` and `~~`, so a flow with no status
//! matches `status!=200`. Comparisons with a missing value (no status, no
//! response, no error) are false. `content_type` is the response media type
//! without parameters (`application/json`). `origin` reads `user:NAME`,
//! `agent:NAME` or `system`.
//!
//! A field may carry an optional `req.`/`resp.` namespace where it is natural:
//! `resp.status`, `resp.content_type`, `req.host`, `req.method`, `req.path` and
//! so on are the same fields as their bare names. A mismatched prefix
//! (`req.status`, `resp.host`) is an error, and flow-level fields (`id`,
//! `origin`, `error`, and the logger fields) take no prefix. `req.head`,
//! `resp.head`, `req.body` and `resp.body` always carry the prefix, since both
//! sides exist.
//!
//! A bare word or quoted string matches when the host, target, error, either
//! head or either *text* body contains it (case-insensitive). Text bodies are the ones
//! the full-text index holds (text-like content type, at most 1 MiB once
//! decoded, every coding undone); use `req.body~` / `resp.body~` to search any body.
//!
//! Bodies are searched decoded: chunked framing and content codings (`gzip`,
//! `deflate`, `br`, `zstd`) are undone first, so `resp.body~password` finds
//! the word in a compressed response. A body whose coding cannot be undone is
//! searched as captured.
//!
//! Queries compile to parameterised SQL; values are never interpolated. Head
//! and body conditions are narrowed with the FTS5 trigram index and then
//! confirmed against the stored bytes, so results are exact.

use std::fmt;

use oxytalon_http::decode::{DecodeLimits, Decoded};
use oxytalon_model::{Error, NewFlow};
use rusqlite::types::Value as SqlValue;

/// Nesting limit for parentheses and `NOT`, so a hostile query cannot overflow the stack.
const MAX_DEPTH: usize = 64;
/// Limit on conditions in one query (each bare word counts as seven).
const MAX_ATOMS: usize = 512;
/// FTS5 trigram search needs at least three characters.
const TRIGRAM: usize = 3;
/// Limit on items in one list of integers and ranges (`id=1-5,9`).
const MAX_SET: usize = 1000;

/// A syntax or type error, with the character position it refers to (0-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError {
    pub pos: usize,
    pub message: String,
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid query at position {}: {}",
            self.pos, self.message
        )
    }
}

impl From<QueryError> for Error {
    fn from(e: QueryError) -> Self {
        Error::invalid(e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    Request,
    Response,
}

impl Side {
    fn prefix(self) -> &'static str {
        match self {
            Side::Request => "req",
            Side::Response => "resp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Int,
    /// Text column; `true` means case-insensitive equality.
    Text(bool),
    Head(Side),
    Body(Side),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    name: &'static str,
    column: &'static str,
    kind: Kind,
}

const FIELDS: &[Field] = &[
    Field {
        name: "id",
        column: "id",
        kind: Kind::Int,
    },
    Field {
        name: "host",
        column: "host",
        kind: Kind::Text(true),
    },
    Field {
        name: "port",
        column: "port",
        kind: Kind::Int,
    },
    Field {
        name: "scheme",
        column: "scheme",
        kind: Kind::Text(true),
    },
    Field {
        name: "method",
        column: "method",
        kind: Kind::Text(false),
    },
    Field {
        name: "path",
        column: "path",
        kind: Kind::Text(false),
    },
    Field {
        name: "target",
        column: "target",
        kind: Kind::Text(false),
    },
    Field {
        name: "status",
        column: "status",
        kind: Kind::Int,
    },
    Field {
        name: "origin",
        column: "origin",
        kind: Kind::Text(false),
    },
    Field {
        name: "ip",
        column: "ip",
        kind: Kind::Text(false),
    },
    Field {
        name: "content_type",
        column: "resp_content_type",
        kind: Kind::Text(true),
    },
    Field {
        name: "req.head",
        column: "req_head",
        kind: Kind::Head(Side::Request),
    },
    Field {
        name: "resp.head",
        column: "resp_head",
        kind: Kind::Head(Side::Response),
    },
    Field {
        name: "req.body",
        column: "req_body",
        kind: Kind::Body(Side::Request),
    },
    Field {
        name: "resp.body",
        column: "resp_body",
        kind: Kind::Body(Side::Response),
    },
    Field {
        name: "req.trailers",
        column: "CAST(req_trailers AS TEXT)",
        kind: Kind::Text(true),
    },
    Field {
        name: "resp.trailers",
        column: "CAST(resp_trailers AS TEXT)",
        kind: Kind::Text(true),
    },
    Field {
        name: "error",
        column: "error",
        kind: Kind::Text(false),
    },
    Field {
        name: "component",
        column: "COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END)",
        kind: Kind::Text(true),
    },
    Field {
        name: "job",
        column: "job_id",
        kind: Kind::Int,
    },
    Field {
        name: "identity",
        column: "identity",
        kind: Kind::Text(false),
    },
    Field {
        name: "test",
        column: "test",
        kind: Kind::Text(false),
    },
    Field {
        name: "highlight",
        column: "highlight",
        kind: Kind::Text(true),
    },
    Field {
        name: "auto_highlight",
        column: "auto_highlight",
        kind: Kind::Text(true),
    },
    Field {
        name: "extract",
        column: "extracts",
        kind: Kind::Text(false),
    },
    Field {
        name: "person",
        column: crate::people::person_sql!(),
        kind: Kind::Text(true),
    },
    Field {
        name: "sent_by",
        column: "sent_by",
        kind: Kind::Text(false),
    },
    Field {
        name: "page",
        column: "page",
        kind: Kind::Text(false),
    },
    Field {
        name: "tab",
        column: "tab",
        kind: Kind::Int,
    },
    Field {
        name: "comment",
        column: "comment",
        kind: Kind::Text(false),
    },
    Field {
        name: "title",
        column: "title",
        kind: Kind::Text(false),
    },
];

impl Field {
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// The side a flat field inherently belongs to, so an optional `req.`/`resp.`
/// prefix can be accepted (and a wrong one rejected). `None` for flow-level
/// fields (`id`, `origin`, `error`, logger fields) that take no prefix.
fn natural_side(name: &str) -> Option<Side> {
    match name {
        "host" | "scheme" | "port" | "method" | "path" | "target" | "ip" => Some(Side::Request),
        "status" | "content_type" => Some(Side::Response),
        _ => None,
    }
}

/// Resolve a field name, allowing an optional `req.`/`resp.` namespace on the
/// flat fields: `resp.status` and `status` are the same field, `req.host` and
/// `host` the same, while a mismatched prefix (`resp.host`, `req.status`) is
/// rejected. `req.head`/`resp.head`/`req.body`/`resp.body` match directly.
fn resolve_field(name: &str) -> Option<Field> {
    if let Some(f) = FIELDS.iter().find(|f| f.name == name).copied() {
        return Some(f);
    }
    let (prefix, rest) = name.split_once('.')?;
    let side = match prefix {
        "req" => Side::Request,
        "resp" => Side::Response,
        _ => return None,
    };
    let f = FIELDS.iter().find(|f| f.name == rest).copied()?;
    (natural_side(rest) == Some(side)).then_some(f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `:` equality, `*` is a wildcard.
    Glob,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Contains,
    NotContains,
    /// `~~` regular-expression match (case-sensitive; use `(?i)` to fold case).
    Regex,
    /// `!~~` negated regular-expression match.
    NotRegex,
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::Glob => ":",
            Op::Eq => "=",
            Op::Ne => "!=",
            Op::Gt => ">",
            Op::Ge => ">=",
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Contains => "~",
            Op::NotContains => "!~",
            Op::Regex => "~~",
            Op::NotRegex => "!~~",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Text(String),
    /// Inclusive ranges of an integer field (`id=4161-4164,4170`), sorted and
    /// merged, never empty. Only with `:`, `=` and `!=`.
    Set(Vec<(i64, i64)>),
}

/// Parse a list of integers and inclusive ranges: `4161-4164,4170,4200..4300`.
/// `None` when `raw` is not such a list (a plain integer included).
fn int_set(raw: &str) -> Option<Result<Vec<(i64, i64)>, String>> {
    // A `-` after the first character separates a range; a leading one is a sign.
    let dash = |s: &str| {
        s.char_indices()
            .skip(1)
            .find(|&(_, c)| c == '-')
            .map(|(i, _)| i)
    };
    if raw.parse::<i64>().is_ok()
        || !(raw.contains(',') || raw.contains("..") || dash(raw).is_some())
    {
        return None;
    }
    let mut out = Vec::new();
    for item in raw.split(',') {
        let (lo, hi) = if let Some((a, b)) = item.split_once("..") {
            (a, b)
        } else if let Some(i) = dash(item) {
            (&item[..i], &item[i + 1..])
        } else {
            (item, item)
        };
        let (Ok(lo), Ok(hi)) = (lo.parse::<i64>(), hi.parse::<i64>()) else {
            return Some(Err(format!(
                "{item:?} is not an integer or a range like 10-20"
            )));
        };
        if lo > hi {
            return Some(Err(format!("range {item:?} runs backwards")));
        }
        out.push((lo, hi));
        if out.len() > MAX_SET {
            return Some(Err(format!("more than {MAX_SET} items in a list")));
        }
    }
    out.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(out.len());
    for (lo, hi) in out {
        match merged.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    Some(Ok(merged))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// `field op value`.
    Cond {
        field: Field,
        op: Op,
        value: Value,
    },
    /// Bare word or quoted string.
    Search(String),
}

/// A parsed query. The empty query matches every flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub expr: Option<Expr>,
}

impl Query {
    pub fn parse(input: &str) -> Result<Self, QueryError> {
        let tokens = lex(input)?;
        let mut p = Parser {
            tokens,
            at: 0,
            depth: 0,
            end: input.chars().count(),
        };
        let expr = if p.peek().is_none() {
            None
        } else {
            Some(p.or_expr()?)
        };
        if let Some(t) = p.peek() {
            let what = match t.tok {
                Tok::RParen => "unmatched `)`".to_string(),
                _ => "unexpected input".to_string(),
            };
            return Err(QueryError {
                pos: t.pos,
                message: what,
            });
        }
        Ok(Self { expr })
    }

    /// Match every flow.
    pub fn all() -> Self {
        Self { expr: None }
    }

    /// Whether evaluating the query reads a body (`req.body~`, `resp.body~`
    /// or a bare word, which searches text bodies).
    pub fn needs_body(&self) -> bool {
        fn go(e: &Expr) -> bool {
            match e {
                Expr::And(a, b) | Expr::Or(a, b) => go(a) || go(b),
                Expr::Not(a) => go(a),
                Expr::Cond { field, .. } => matches!(field.kind, Kind::Body(_)),
                Expr::Search(_) => true,
            }
        }
        self.expr.as_ref().is_some_and(go)
    }
}

impl std::str::FromStr for Query {
    type Err = QueryError;
    fn from_str(s: &str) -> Result<Self, QueryError> {
        Self::parse(s)
    }
}

// ---------------------------------------------------------------------------
// Lexer

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Cond { field: Field, op: Op, value: Value },
    Search(String),
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    pos: usize,
}

fn err<T>(pos: usize, message: impl Into<String>) -> Result<T, QueryError> {
    Err(QueryError {
        pos,
        message: message.into(),
    })
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.'
}

fn ends_word(c: char) -> bool {
    c.is_whitespace() || c == '(' || c == ')'
}

fn lex(input: &str) -> Result<Vec<Token>, QueryError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let tok = match c {
            '(' => {
                i += 1;
                Tok::LParen
            }
            ')' => {
                i += 1;
                Tok::RParen
            }
            '"' => Tok::Search(quoted(&chars, &mut i)?),
            _ => {
                let mut j = i;
                while j < chars.len() && is_ident(chars[j]) {
                    j += 1;
                }
                match (j > i).then(|| operator(&chars, j)).flatten() {
                    Some((op, op_len)) => {
                        let name: String = chars[i..j].iter().collect();
                        let Some(field) = resolve_field(&name) else {
                            let names: Vec<&str> = FIELDS.iter().map(|f| f.name).collect();
                            return err(
                                start,
                                format!(
                                    "unknown field {name:?} (fields: {}; an optional req./resp. prefix is allowed, e.g. resp.status; quote text that contains an operator to search for it)",
                                    names.join(", ")
                                ),
                            );
                        };
                        i = j + op_len;
                        let vpos = i;
                        let raw = if chars.get(i) == Some(&'"') {
                            if matches!(op, Op::Regex | Op::NotRegex) {
                                quoted_raw(&chars, &mut i)?
                            } else {
                                quoted(&chars, &mut i)?
                            }
                        } else {
                            let s = i;
                            while i < chars.len() && !ends_word(chars[i]) {
                                i += 1;
                            }
                            if s == i {
                                return err(
                                    vpos,
                                    format!("expected a value after `{}{}`", name, op.as_str()),
                                );
                            }
                            chars[s..i].iter().collect()
                        };
                        let value = typed(field, op, raw, start, vpos)?;
                        Tok::Cond { field, op, value }
                    }
                    None => {
                        while i < chars.len() && !ends_word(chars[i]) {
                            i += 1;
                        }
                        let word: String = chars[start..i].iter().collect();
                        match word.as_str() {
                            "AND" => Tok::And,
                            "OR" => Tok::Or,
                            "NOT" => Tok::Not,
                            _ => Tok::Search(word),
                        }
                    }
                }
            }
        };
        out.push(Token { tok, pos: start });
    }
    Ok(out)
}

/// The operator at `chars[at..]`, if any, and its length.
fn operator(chars: &[char], at: usize) -> Option<(Op, usize)> {
    let c0 = *chars.get(at)?;
    let c1 = chars.get(at + 1).copied();
    let c2 = chars.get(at + 2).copied();
    // Longest match first: `!~~` before `!~`, `~~` before `~`.
    Some(match (c0, c1, c2) {
        ('!', Some('~'), Some('~')) => (Op::NotRegex, 3),
        ('!', Some('='), _) => (Op::Ne, 2),
        ('!', Some('~'), _) => (Op::NotContains, 2),
        ('~', Some('~'), _) => (Op::Regex, 2),
        ('>', Some('='), _) => (Op::Ge, 2),
        ('<', Some('='), _) => (Op::Le, 2),
        (':', _, _) => (Op::Glob, 1),
        ('=', _, _) => (Op::Eq, 1),
        ('>', _, _) => (Op::Gt, 1),
        ('<', _, _) => (Op::Lt, 1),
        ('~', _, _) => (Op::Contains, 1),
        _ => return None,
    })
}

/// Read a double-quoted string starting at `chars[*i] == '"'`.
fn quoted(chars: &[char], i: &mut usize) -> Result<String, QueryError> {
    let start = *i;
    *i += 1;
    let mut s = String::new();
    while let Some(&c) = chars.get(*i) {
        *i += 1;
        match c {
            '"' => return Ok(s),
            '\\' => match chars.get(*i) {
                Some(&n) => {
                    s.push(n);
                    *i += 1;
                }
                None => break,
            },
            _ => s.push(c),
        }
    }
    err(start, "unterminated string")
}

/// Read a double-quoted string verbatim (no backslash escapes), for regex
/// patterns where `\` is a regex metacharacter, not a string escape. A literal
/// double quote is written by doubling it (`""`).
fn quoted_raw(chars: &[char], i: &mut usize) -> Result<String, QueryError> {
    let start = *i;
    *i += 1;
    let mut s = String::new();
    while let Some(&c) = chars.get(*i) {
        *i += 1;
        if c == '"' {
            if chars.get(*i) == Some(&'"') {
                s.push('"');
                *i += 1;
            } else {
                return Ok(s);
            }
        } else {
            s.push(c);
        }
    }
    err(start, "unterminated string")
}

fn typed(field: Field, op: Op, raw: String, fpos: usize, vpos: usize) -> Result<Value, QueryError> {
    let ops_err = |allowed: &str| {
        err(
            fpos,
            format!(
                "`{}` does not support `{}` (use {allowed})",
                field.name,
                op.as_str()
            ),
        )
    };
    // A regex operator's value must be a valid regular expression.
    let check_regex = |raw: String| {
        regex::Regex::new(&raw)
            .map(|_| Value::Text(raw))
            .map_err(|e| QueryError {
                pos: vpos,
                message: format!("invalid regular expression: {e}"),
            })
    };
    match field.kind {
        Kind::Int => {
            if matches!(
                op,
                Op::Contains | Op::NotContains | Op::Regex | Op::NotRegex
            ) {
                return ops_err(": = != > >= < <=");
            }
            if let Some(set) = int_set(&raw) {
                if !matches!(op, Op::Glob | Op::Eq | Op::Ne) {
                    return err(
                        vpos,
                        format!(
                            "a list or range of `{}` needs `:`, `=` or `!=`, not `{}`",
                            field.name,
                            op.as_str()
                        ),
                    );
                }
                return set.map(Value::Set).or_else(|m| err(vpos, m));
            }
            raw.parse::<i64>().map(Value::Int).or_else(|_| {
                err(
                    vpos,
                    format!("`{}` needs an integer, not {raw:?}", field.name),
                )
            })
        }
        Kind::Text(_) => {
            if matches!(op, Op::Gt | Op::Ge | Op::Lt | Op::Le) {
                return ops_err(": = != ~ !~ ~~ !~~");
            }
            if matches!(op, Op::Regex | Op::NotRegex) {
                return check_regex(raw);
            }
            Ok(Value::Text(raw))
        }
        Kind::Head(_) | Kind::Body(_) => {
            if !matches!(
                op,
                Op::Contains | Op::NotContains | Op::Regex | Op::NotRegex
            ) {
                return ops_err("~ !~ ~~ !~~");
            }
            if matches!(op, Op::Regex | Op::NotRegex) {
                return check_regex(raw);
            }
            Ok(Value::Text(raw))
        }
    }
}

// ---------------------------------------------------------------------------
// Parser

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
    end: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.at).cloned();
        self.at += 1;
        t
    }

    fn here(&self) -> usize {
        self.peek().map_or(self.end, |t| t.pos)
    }

    fn enter(&mut self) -> Result<(), QueryError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err(
                self.here(),
                format!("nested deeper than {MAX_DEPTH} levels"),
            );
        }
        Ok(())
    }

    fn or_expr(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.and_expr()?;
        while matches!(self.peek(), Some(Token { tok: Tok::Or, .. })) {
            self.next();
            let right = self.and_expr()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn and_expr(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.unary()?;
        loop {
            match self.peek().map(|t| &t.tok) {
                Some(Tok::And) => {
                    self.next();
                }
                Some(Tok::Not | Tok::LParen | Tok::Cond { .. } | Tok::Search(_)) => {}
                _ => return Ok(left),
            }
            let right = self.unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
    }

    fn unary(&mut self) -> Result<Expr, QueryError> {
        if matches!(self.peek(), Some(Token { tok: Tok::Not, .. })) {
            self.next();
            self.enter()?;
            let inner = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, QueryError> {
        let pos = self.here();
        match self.next() {
            Some(Token {
                tok: Tok::LParen, ..
            }) => {
                self.enter()?;
                let inner = self.or_expr()?;
                self.depth -= 1;
                match self.next() {
                    Some(Token {
                        tok: Tok::RParen, ..
                    }) => Ok(inner),
                    _ => err(pos, "`(` is never closed"),
                }
            }
            Some(Token {
                tok: Tok::Cond { field, op, value },
                ..
            }) => Ok(Expr::Cond { field, op, value }),
            Some(Token {
                tok: Tok::Search(s),
                ..
            }) => Ok(Expr::Search(s)),
            Some(Token {
                tok: Tok::RParen, ..
            }) => err(pos, "unexpected `)`"),
            Some(Token { tok, .. }) => err(
                pos,
                format!(
                    "expected a condition, found `{}` (quote it to search for the word)",
                    match tok {
                        Tok::And => "AND",
                        Tok::Or => "OR",
                        _ => "NOT",
                    }
                ),
            ),
            None => err(pos, "expected a condition at the end of the query"),
        }
    }
}

// ---------------------------------------------------------------------------
// Compiler

/// Where a byte-level condition looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bytes {
    Head(Side),
    Body(Side),
    /// The body, but only if it is in the full-text index (bare-word search).
    TextBody(Side),
}

/// Where a regex-match atom reads the value it tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReSource {
    /// A text column; its value is the atom's own SELECT slot.
    Column,
    Head(Side),
    Body(Side),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Atom {
    /// An SQL boolean that is never NULL and exact.
    Sql(String),
    /// "`bytes` contains `needle`" (needle already ASCII-lower-cased), checked
    /// in Rust. `candidates` is SQL true for every row that might match.
    Contains {
        bytes: Bytes,
        needle: Vec<u8>,
        candidates: String,
    },
    /// "`source` matches the regular expression `pattern`", checked in Rust.
    /// For [`ReSource::Column`], `select` is the SQL expression for the column
    /// value, read from the atom's SELECT slot; otherwise it is `NULL`.
    Regex {
        source: ReSource,
        pattern: String,
        select: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    And(Box<Plan>, Box<Plan>),
    Or(Box<Plan>, Box<Plan>),
    Not(Box<Plan>),
    Atom(usize),
    True,
}

/// A query ready to run. SQL refers to parameters as `?N` (1-based index into `params`).
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    pub plan: Plan,
    pub atoms: Vec<Atom>,
    pub params: Vec<SqlValue>,
}

/// A compiled regular expression for a [`Atom::Regex`]: a byte regex for
/// head/body, a text regex for a column value.
pub(crate) enum ReEngine {
    Text(regex::Regex),
    Bytes(regex::bytes::Regex),
}

impl Compiled {
    /// True when the SQL alone decides the result.
    pub fn exact(&self) -> bool {
        self.atoms.iter().all(|a| matches!(a, Atom::Sql(_)))
    }

    /// Compile the regex of each [`Atom::Regex`] (`None` for other atoms), once
    /// per run so the engines are reused across candidate rows. Patterns were
    /// validated when the query was parsed.
    pub(crate) fn regex_engines(&self) -> Result<Vec<Option<ReEngine>>, Error> {
        let bad = |e| Error::invalid(format!("invalid regular expression: {e}"));
        self.atoms
            .iter()
            .map(|a| match a {
                Atom::Regex {
                    source: ReSource::Column,
                    pattern,
                    ..
                } => regex::Regex::new(pattern)
                    .map(|r| Some(ReEngine::Text(r)))
                    .map_err(bad),
                Atom::Regex { pattern, .. } => regex::bytes::Regex::new(pattern)
                    .map(|r| Some(ReEngine::Bytes(r)))
                    .map_err(bad),
                _ => Ok(None),
            })
            .collect()
    }

    /// SQL true for every row that might match (exactly the matches when [`Self::exact`]).
    pub fn candidates(&self) -> String {
        self.bound(&self.plan, true)
    }

    fn bound(&self, plan: &Plan, upper: bool) -> String {
        match plan {
            Plan::True => "1".into(),
            Plan::And(a, b) => format!("({} AND {})", self.bound(a, upper), self.bound(b, upper)),
            Plan::Or(a, b) => format!("({} OR {})", self.bound(a, upper), self.bound(b, upper)),
            Plan::Not(a) => format!("(NOT {})", self.bound(a, !upper)),
            Plan::Atom(i) => match &self.atoms[*i] {
                Atom::Sql(s) => s.clone(),
                Atom::Contains { candidates, .. } if upper => candidates.clone(),
                Atom::Contains { .. } => "0".into(),
                // A regex cannot be narrowed by the index: every row is a
                // candidate (upper bound), none under negation (lower bound).
                Atom::Regex { .. } => if upper { "1" } else { "0" }.into(),
            },
        }
    }

    /// Evaluate the plan given each atom's value.
    pub fn eval(&self, atom: &mut impl FnMut(usize) -> Result<bool, Error>) -> Result<bool, Error> {
        fn go(
            p: &Plan,
            atom: &mut impl FnMut(usize) -> Result<bool, Error>,
        ) -> Result<bool, Error> {
            Ok(match p {
                Plan::True => true,
                Plan::And(a, b) => go(a, atom)? && go(b, atom)?,
                Plan::Or(a, b) => go(a, atom)? || go(b, atom)?,
                Plan::Not(a) => !go(a, atom)?,
                Plan::Atom(i) => atom(*i)?,
            })
        }
        go(&self.plan, atom)
    }

    fn param(&mut self, v: SqlValue) -> String {
        self.params.push(v);
        format!("?{}", self.params.len())
    }

    fn atom(&mut self, a: Atom) -> Result<Plan, Error> {
        if self.atoms.len() >= MAX_ATOMS {
            return Err(Error::invalid(format!(
                "query has more than {MAX_ATOMS} conditions"
            )));
        }
        self.atoms.push(a);
        Ok(Plan::Atom(self.atoms.len() - 1))
    }

    /// `id IN (rows whose FTS column contains the phrase)`, or `None` when the
    /// needle is too short for the trigram index.
    fn fts(&mut self, column: &str, needle: &str) -> Option<String> {
        if needle.chars().count() < TRIGRAM {
            return None;
        }
        let phrase = format!("{{{column}}} : \"{}\"", needle.replace('"', "\"\""));
        let p = self.param(SqlValue::Text(phrase));
        Some(format!(
            "id IN (SELECT rowid FROM flows_fts WHERE flows_fts MATCH {p})"
        ))
    }

    fn contains(&mut self, bytes: Bytes, needle: &str) -> Result<Plan, Error> {
        if needle.is_empty() {
            return match bytes {
                Bytes::TextBody(s) => {
                    let sql = format!("{}_body_indexed", s.prefix());
                    self.atom(Atom::Sql(sql))
                }
                _ => Ok(Plan::True),
            };
        }
        let (side, column) = match bytes {
            Bytes::Head(s) => (s, "head"),
            Bytes::Body(s) | Bytes::TextBody(s) => (s, "body"),
        };
        let col = format!("{}_{column}", side.prefix());
        let fts = self.fts(&col, needle);
        let candidates = match bytes {
            Bytes::Head(_) => fts.unwrap_or_else(|| "1".into()),
            Bytes::TextBody(_) => match fts {
                Some(f) => format!("({col}_indexed AND {f})"),
                None => format!("{col}_indexed"),
            },
            Bytes::Body(_) => {
                let len = self.param(SqlValue::Integer(needle.len() as i64));
                // The decoded length when decoding changed the body.
                let p = side.prefix();
                let body_len = format!("COALESCE({p}_decoded_len, {p}_body_len)");
                match fts {
                    Some(f) => format!(
                        "(({col}_indexed AND {f}) OR (NOT {col}_indexed AND {body_len} >= {len}))"
                    ),
                    None => format!("{body_len} >= {len}"),
                }
            }
        };
        self.atom(Atom::Contains {
            bytes,
            needle: needle.as_bytes().to_ascii_lowercase(),
            candidates,
        })
    }

    fn cond(&mut self, field: Field, op: Op, value: &Value) -> Result<Plan, Error> {
        let col = field.column;
        match (field.kind, value) {
            (Kind::Head(s), Value::Text(t)) | (Kind::Body(s), Value::Text(t)) => {
                if matches!(op, Op::Regex | Op::NotRegex) {
                    let source = if matches!(field.kind, Kind::Head(_)) {
                        ReSource::Head(s)
                    } else {
                        ReSource::Body(s)
                    };
                    let plan = self.atom(Atom::Regex {
                        source,
                        pattern: t.clone(),
                        select: "NULL".into(),
                    })?;
                    return Ok(if op == Op::NotRegex {
                        Plan::Not(Box::new(plan))
                    } else {
                        plan
                    });
                }
                let bytes = if matches!(field.kind, Kind::Head(_)) {
                    Bytes::Head(s)
                } else {
                    Bytes::Body(s)
                };
                let plan = self.contains(bytes, t)?;
                Ok(match op {
                    Op::NotContains => Plan::Not(Box::new(plan)),
                    _ => plan,
                })
            }
            (Kind::Int, Value::Int(n)) => {
                let p = self.param(SqlValue::Integer(*n));
                let (sym, negate) = match op {
                    Op::Glob | Op::Eq => ("=", false),
                    Op::Ne => ("=", true),
                    Op::Gt => (">", false),
                    Op::Ge => (">=", false),
                    Op::Lt => ("<", false),
                    Op::Le => ("<=", false),
                    Op::Contains | Op::NotContains | Op::Regex | Op::NotRegex => {
                        unreachable!("rejected by the lexer")
                    }
                };
                let plan = self.atom(Atom::Sql(format!("COALESCE({col} {sym} {p}, 0)")))?;
                Ok(if negate {
                    Plan::Not(Box::new(plan))
                } else {
                    plan
                })
            }
            (Kind::Int, Value::Set(ranges)) => {
                let mut parts = Vec::with_capacity(ranges.len());
                for &(lo, hi) in ranges {
                    let a = self.param(SqlValue::Integer(lo));
                    if lo == hi {
                        parts.push(format!("{col} = {a}"));
                    } else {
                        let b = self.param(SqlValue::Integer(hi));
                        parts.push(format!("{col} BETWEEN {a} AND {b}"));
                    }
                }
                let plan = self.atom(Atom::Sql(format!("COALESCE({}, 0)", parts.join(" OR "))))?;
                Ok(if op == Op::Ne {
                    Plan::Not(Box::new(plan))
                } else {
                    plan
                })
            }
            (Kind::Text(_), Value::Text(t)) if matches!(op, Op::Regex | Op::NotRegex) => {
                // Case-sensitive regex over the raw column; `(?i)` folds case.
                let plan = self.atom(Atom::Regex {
                    source: ReSource::Column,
                    pattern: t.clone(),
                    select: col.to_string(),
                })?;
                Ok(if op == Op::NotRegex {
                    Plan::Not(Box::new(plan))
                } else {
                    plan
                })
            }
            (Kind::Text(ci), Value::Text(t)) => {
                let (col, t) = if ci {
                    (format!("lower({col})"), t.to_ascii_lowercase())
                } else {
                    (col.to_string(), t.clone())
                };
                let (sql, negate) = match op {
                    Op::Glob if t.contains('*') => {
                        let p = self.param(SqlValue::Text(glob_pattern(&t)));
                        (format!("COALESCE({col} GLOB {p}, 0)"), false)
                    }
                    Op::Glob | Op::Eq | Op::Ne => {
                        let p = self.param(SqlValue::Text(t));
                        (format!("COALESCE({col} = {p}, 0)"), op == Op::Ne)
                    }
                    Op::Contains | Op::NotContains => {
                        // `instr`, not LIKE: no wildcard characters to escape.
                        let p = self.param(SqlValue::Text(t.to_ascii_lowercase()));
                        let lc = if ci { col } else { format!("lower({col})") };
                        (
                            format!("COALESCE(instr({lc}, {p}) > 0, 0)"),
                            op == Op::NotContains,
                        )
                    }
                    Op::Gt | Op::Ge | Op::Lt | Op::Le => unreachable!("rejected by the lexer"),
                    Op::Regex | Op::NotRegex => unreachable!("handled by the regex arm"),
                };
                let plan = self.atom(Atom::Sql(sql))?;
                Ok(if negate {
                    Plan::Not(Box::new(plan))
                } else {
                    plan
                })
            }
            _ => unreachable!("values are typed by the lexer"),
        }
    }

    fn expr(&mut self, e: &Expr) -> Result<Plan, Error> {
        Ok(match e {
            Expr::And(a, b) => Plan::And(Box::new(self.expr(a)?), Box::new(self.expr(b)?)),
            Expr::Or(a, b) => Plan::Or(Box::new(self.expr(a)?), Box::new(self.expr(b)?)),
            Expr::Not(a) => Plan::Not(Box::new(self.expr(a)?)),
            Expr::Cond { field, op, value } => self.cond(*field, *op, value)?,
            Expr::Search(w) => {
                let field = |n: &str| *FIELDS.iter().find(|f| f.name == n).expect("field");
                let v = Value::Text(w.clone());
                let parts = [
                    self.cond(field("host"), Op::Contains, &v)?,
                    self.cond(field("target"), Op::Contains, &v)?,
                    self.cond(field("error"), Op::Contains, &v)?,
                    self.contains(Bytes::Head(Side::Request), w)?,
                    self.contains(Bytes::Head(Side::Response), w)?,
                    self.contains(Bytes::TextBody(Side::Request), w)?,
                    self.contains(Bytes::TextBody(Side::Response), w)?,
                ];
                parts
                    .into_iter()
                    .reduce(|a, b| Plan::Or(Box::new(a), Box::new(b)))
                    .expect("seven parts")
            }
        })
    }
}

/// Turn a `:` value into an SQLite GLOB pattern: `*` stays a wildcard, every
/// other GLOB metacharacter is literal.
fn glob_pattern(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn compile(q: &Query) -> Result<Compiled, Error> {
    let mut c = Compiled {
        plan: Plan::True,
        atoms: Vec::new(),
        params: Vec::new(),
    };
    if let Some(e) = &q.expr {
        c.plan = c.expr(e)?;
    }
    Ok(c)
}

// ---------------------------------------------------------------------------
// In-memory evaluation

impl Query {
    /// Whether SQL alone decides it: no head, body or regex condition. The
    /// site map takes only such filters.
    pub fn is_exact(&self) -> bool {
        compile(self).is_ok_and(|c| c.exact())
    }

    /// Whether a flow that is not (or not yet) stored matches: an in-flight
    /// message in the hook pipeline. Same parser and the same semantics as
    /// the SQL compiler, including missing values (no `id` before the flow
    /// is stored, no status or response before one arrives) and the
    /// full-text rules for bare words. Bodies are decoded as the store
    /// decodes them for search (chunked framing and content codings undone).
    pub fn matches_flow(&self, id: Option<i64>, flow: &NewFlow) -> bool {
        self.matches_flow_of(id, flow, None)
    }

    /// [`matches_flow`](Self::matches_flow) for browser traffic, whose
    /// `person` is whose listener it comes through.
    pub fn matches_flow_of(&self, id: Option<i64>, flow: &NewFlow, person: Option<&str>) -> bool {
        let Some(e) = &self.expr else {
            return true;
        };
        let mut view = View::new(id, flow);
        if let Some(p) = person {
            view.person = Some(p.to_string());
        }
        eval(e, &view)
    }
}

/// The values the SQL columns would hold for a flow. Bodies are decoded
/// (as the store does) only when a condition needs them.
struct View<'a> {
    id: Option<i64>,
    f: &'a NewFlow,
    path: &'a str,
    origin: String,
    /// The sender's name; for browser traffic, whose listener it comes
    /// through, which only the caller knows.
    person: Option<String>,
    ip: Option<String>,
    content_type: Option<String>,
    req_ct: Option<String>,
    req: std::cell::OnceCell<(Decoded, bool)>,
    resp: std::cell::OnceCell<(Decoded, bool)>,
}

impl<'a> View<'a> {
    fn new(id: Option<i64>, f: &'a NewFlow) -> Self {
        Self {
            id,
            path: crate::flows::path_of(&f.target),
            origin: f.origin.to_string(),
            person: crate::people::person_of(&f.origin),
            ip: f.ip.map(|ip| ip.to_string()),
            req_ct: crate::flows::content_type(&f.request.head),
            content_type: f
                .response
                .as_ref()
                .and_then(|r| crate::flows::content_type(&r.head)),
            req: std::cell::OnceCell::new(),
            resp: std::cell::OnceCell::new(),
            f,
        }
    }

    /// The decoded body of a side and whether the index would hold it.
    fn decoded(&self, side: Side) -> &(Decoded, bool) {
        let (cell, msg, ct) = match side {
            Side::Request => (&self.req, Some(&self.f.request), &self.req_ct),
            Side::Response => (&self.resp, self.f.response.as_ref(), &self.content_type),
        };
        cell.get_or_init(|| match msg {
            Some(m) => {
                let d = crate::flows::search_body(m, &DecodeLimits::default());
                let indexed = crate::flows::indexable(ct.as_deref(), &d);
                (d, indexed)
            }
            None => (Decoded::default(), false),
        })
    }

    fn int(&self, name: &str) -> Option<i64> {
        match name {
            "id" => self.id,
            "port" => Some(i64::from(self.f.port)),
            "status" => self.f.status.map(i64::from),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match name {
            "host" => Some(&self.f.host),
            "scheme" => Some(self.f.scheme.as_str()),
            "method" => Some(&self.f.method),
            "path" => Some(self.path),
            "target" => Some(&self.f.target),
            "origin" => Some(&self.origin),
            "ip" => self.ip.as_deref(),
            "content_type" => self.content_type.as_deref(),
            "error" => self.f.error.as_deref(),
            "req.trailers" => trailers_text(&self.f.request.trailers),
            "resp.trailers" => self
                .f
                .response
                .as_ref()
                .and_then(|r| trailers_text(&r.trailers)),
            // A flow not stored yet: only the proxy's is known.
            "component" => (self.f.origin == oxytalon_model::Origin::Proxy).then_some("proxy"),
            "person" => self.person.as_deref(),
            _ => None,
        }
    }

    fn head(&self, side: Side) -> &[u8] {
        match side {
            Side::Request => &self.f.request.head,
            Side::Response => self.f.response.as_ref().map_or(&[][..], |r| &r.head),
        }
    }

    fn body(&self, side: Side) -> &[u8] {
        &self.decoded(side).0.body
    }

    fn indexed(&self, side: Side) -> bool {
        self.decoded(side).1
    }

    /// Mirrors [`Compiled::contains`].
    fn contains(&self, bytes: Bytes, needle: &str) -> bool {
        let needle = needle.as_bytes().to_ascii_lowercase();
        match bytes {
            Bytes::Head(s) => contains_ci(self.head(s), &needle),
            Bytes::Body(s) => contains_ci(self.body(s), &needle),
            Bytes::TextBody(s) => self.indexed(s) && contains_ci(self.body(s), &needle),
        }
    }
}

/// Trailers as the column holds them: `NULL` (here `None`) when there are none.
fn trailers_text(t: &[u8]) -> Option<&str> {
    if t.is_empty() {
        None
    } else {
        std::str::from_utf8(t).ok()
    }
}

/// Mirrors [`Compiled::cond`]: SQL's `COALESCE(..., 0)` makes a missing value
/// false, and `!=` / `!~` are the negations.
fn eval_cond(v: &View<'_>, field: Field, op: Op, value: &Value) -> bool {
    match (field.kind, value) {
        (Kind::Head(s), Value::Text(t)) | (Kind::Body(s), Value::Text(t)) => {
            if matches!(op, Op::Regex | Op::NotRegex) {
                let bytes = match field.kind {
                    Kind::Head(_) => v.head(s),
                    _ => v.body(s),
                };
                let hit = regex::bytes::Regex::new(t).is_ok_and(|re| re.is_match(bytes));
                return if op == Op::NotRegex { !hit } else { hit };
            }
            let bytes = if matches!(field.kind, Kind::Head(_)) {
                Bytes::Head(s)
            } else {
                Bytes::Body(s)
            };
            let hit = v.contains(bytes, t);
            if op == Op::NotContains { !hit } else { hit }
        }
        (Kind::Int, Value::Int(n)) => {
            let hit = v.int(field.name).is_some_and(|x| match op {
                Op::Glob | Op::Eq | Op::Ne => x == *n,
                Op::Gt => x > *n,
                Op::Ge => x >= *n,
                Op::Lt => x < *n,
                Op::Le => x <= *n,
                Op::Contains | Op::NotContains | Op::Regex | Op::NotRegex => false,
            });
            if op == Op::Ne { !hit } else { hit }
        }
        (Kind::Int, Value::Set(ranges)) => {
            let hit = v
                .int(field.name)
                .is_some_and(|x| ranges.iter().any(|&(lo, hi)| lo <= x && x <= hi));
            if op == Op::Ne { !hit } else { hit }
        }
        (Kind::Text(_), Value::Text(t)) if matches!(op, Op::Regex | Op::NotRegex) => {
            let hit = v
                .text(field.name)
                .is_some_and(|c| regex::Regex::new(t).is_ok_and(|re| re.is_match(c)));
            if op == Op::NotRegex { !hit } else { hit }
        }
        (Kind::Text(ci), Value::Text(t)) => {
            let col = v.text(field.name).map(|c| {
                if ci {
                    std::borrow::Cow::Owned(c.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(c)
                }
            });
            let t = if ci {
                t.to_ascii_lowercase()
            } else {
                t.clone()
            };
            let hit = col.is_some_and(|c| match op {
                Op::Glob if t.contains('*') => glob_match(c.as_bytes(), t.as_bytes()),
                Op::Glob | Op::Eq | Op::Ne => *c == *t,
                Op::Contains | Op::NotContains => {
                    contains_ci(c.as_bytes(), t.to_ascii_lowercase().as_bytes())
                }
                Op::Gt | Op::Ge | Op::Lt | Op::Le | Op::Regex | Op::NotRegex => false,
            });
            if matches!(op, Op::Ne | Op::NotContains) {
                !hit
            } else {
                hit
            }
        }
        _ => false,
    }
}

fn eval(e: &Expr, v: &View<'_>) -> bool {
    match e {
        Expr::And(a, b) => eval(a, v) && eval(b, v),
        Expr::Or(a, b) => eval(a, v) || eval(b, v),
        Expr::Not(a) => !eval(a, v),
        Expr::Cond { field, op, value } => eval_cond(v, *field, *op, value),
        Expr::Search(w) => {
            let field = |n: &str| *FIELDS.iter().find(|f| f.name == n).expect("field");
            let t = Value::Text(w.clone());
            ["host", "target", "error"]
                .iter()
                .any(|n| eval_cond(v, field(n), Op::Contains, &t))
                || v.contains(Bytes::Head(Side::Request), w)
                || v.contains(Bytes::Head(Side::Response), w)
                || v.contains(Bytes::TextBody(Side::Request), w)
                || v.contains(Bytes::TextBody(Side::Response), w)
        }
    }
}

/// SQLite `GLOB` for the patterns [`glob_pattern`] produces: `*` matches any
/// run of bytes, everything else is literal.
fn glob_match(text: &[u8], pattern: &[u8]) -> bool {
    let parts: Vec<&[u8]> = pattern.split(|b| *b == b'*').collect();
    let (first, rest) = parts.split_first().expect("split yields one part");
    let Some(mut tail) = text.strip_prefix(*first) else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return tail.is_empty();
    };
    for part in middle {
        match tail.windows(part.len().max(1)).position(|w| w == *part) {
            Some(i) if !part.is_empty() => tail = &tail[i + part.len()..],
            _ if part.is_empty() => {}
            _ => return false,
        }
    }
    tail.len() >= last.len() && tail.ends_with(last)
}

/// Case-insensitive (ASCII) substring search; `needle` must already be lower case.
pub(crate) fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| {
        w.iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Expr {
        Query::parse(s)
            .unwrap_or_else(|e| panic!("{s}: {e}"))
            .expr
            .unwrap()
    }

    fn f(name: &str) -> Field {
        *FIELDS.iter().find(|f| f.name == name).unwrap()
    }

    fn c(name: &str, op: Op, v: Value) -> Expr {
        Expr::Cond {
            field: f(name),
            op,
            value: v,
        }
    }

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn and(a: Expr, b: Expr) -> Expr {
        Expr::And(Box::new(a), Box::new(b))
    }

    fn or(a: Expr, b: Expr) -> Expr {
        Expr::Or(Box::new(a), Box::new(b))
    }

    fn not(a: Expr) -> Expr {
        Expr::Not(Box::new(a))
    }

    #[test]
    fn parses_every_operator() {
        let cases = [
            ("status:200", c("status", Op::Glob, Value::Int(200))),
            ("status=200", c("status", Op::Eq, Value::Int(200))),
            ("status!=200", c("status", Op::Ne, Value::Int(200))),
            ("status>499", c("status", Op::Gt, Value::Int(499))),
            ("status>=500", c("status", Op::Ge, Value::Int(500))),
            ("port<1024", c("port", Op::Lt, Value::Int(1024))),
            ("id<=-1", c("id", Op::Le, Value::Int(-1))),
            ("host:*.acme.test", c("host", Op::Glob, t("*.acme.test"))),
            ("path~admin", c("path", Op::Contains, t("admin"))),
            ("error!~timeout", c("error", Op::NotContains, t("timeout"))),
            (
                r#"resp.body~"stack trace""#,
                c("resp.body", Op::Contains, t("stack trace")),
            ),
            ("origin:agent:*", c("origin", Op::Glob, t("agent:*"))),
            ("ip=10.0.0.1", c("ip", Op::Eq, t("10.0.0.1"))),
            (
                r#"target="a \"b\" \\c""#,
                c("target", Op::Eq, t(r#"a "b" \c"#)),
            ),
            (
                "content_type:application/json",
                c("content_type", Op::Glob, t("application/json")),
            ),
            ("req.head~cookie", c("req.head", Op::Contains, t("cookie"))),
            ("host~~^a.*z$", c("host", Op::Regex, t("^a.*z$"))),
            ("path!~~\\.php", c("path", Op::NotRegex, t("\\.php"))),
            (
                r#"resp.body~~"[0-9]{3}""#,
                c("resp.body", Op::Regex, t("[0-9]{3}")),
            ),
            // Optional namespace resolves to the same field as the bare name.
            ("resp.status>=500", c("status", Op::Ge, Value::Int(500))),
            ("req.host:acme.test", c("host", Op::Glob, t("acme.test"))),
            ("req.method:POST", c("method", Op::Glob, t("POST"))),
            (
                "resp.content_type:application/json",
                c("content_type", Op::Glob, t("application/json")),
            ),
            // Lists and ranges of an integer field, sorted and merged.
            (
                "id=4164,4161-4163,4170,4200..4300",
                c(
                    "id",
                    Op::Eq,
                    Value::Set(vec![(4161, 4164), (4170, 4170), (4200, 4300)]),
                ),
            ),
            (
                "status!=300-399",
                c("status", Op::Ne, Value::Set(vec![(300, 399)])),
            ),
            (
                "id:-5--3,7",
                c("id", Op::Glob, Value::Set(vec![(-5, -3), (7, 7)])),
            ),
            ("id=5,5,6", c("id", Op::Eq, Value::Set(vec![(5, 6)]))),
            ("password", Expr::Search("password".into())),
            (r#""stack trace""#, Expr::Search("stack trace".into())),
            ("and", Expr::Search("and".into())),
            ("/admin?x=1", Expr::Search("/admin?x=1".into())),
        ];
        for (input, want) in cases {
            assert_eq!(p(input), want, "{input}");
        }
        assert_eq!(Query::parse("  ").unwrap().expr, None);
    }

    #[test]
    fn precedence_and_grouping() {
        let a = || c("host", Op::Glob, t("a"));
        let b = || c("host", Op::Glob, t("b"));
        let s = || c("status", Op::Eq, Value::Int(500));
        assert_eq!(p("host:a OR host:b AND status=500"), or(a(), and(b(), s())));
        assert_eq!(p("host:a AND host:b OR status=500"), or(and(a(), b()), s()));
        assert_eq!(p("(host:a OR host:b) status=500"), and(or(a(), b()), s()));
        assert_eq!(p("NOT host:a host:b"), and(not(a()), b()));
        assert_eq!(p("NOT (host:a OR host:b)"), not(or(a(), b())));
        assert_eq!(p("NOT NOT host:a"), not(not(a())));
        assert_eq!(p("host:a OR host:b OR status=500"), or(or(a(), b()), s()));
        assert_eq!(p("((host:a))"), a());
    }

    #[test]
    fn errors_point_at_the_problem() {
        let cases = [
            ("hots:a", 0, "unknown field"),
            ("status>=500 AND hots:a", 16, "unknown field"),
            ("status:abc", 7, "integer"),
            ("status~5", 0, "does not support"),
            ("status~~5", 0, "does not support"),
            ("host>a", 0, "does not support"),
            ("resp.body:x", 0, "does not support"),
            ("host~~[", 6, "invalid regular expression"),
            ("resp.body~~\"(\"", 11, "invalid regular expression"),
            ("req.status:200", 0, "unknown field"),
            ("resp.host:x", 0, "unknown field"),
            ("host:", 5, "expected a value"),
            ("(host:a", 0, "never closed"),
            ("host:a)", 6, "unmatched"),
            ("host:a OR", 9, "end of the query"),
            ("AND host:a", 0, "found `AND`"),
            ("host:a AND OR host:b", 11, "found `OR`"),
            (r#"path~"abc"#, 5, "unterminated"),
            ("()", 1, "unexpected `)`"),
            ("é é hots:a", 4, "unknown field"),
            ("http://x", 0, "quote text"),
            ("id>1-5", 3, "needs `:`, `=` or `!=`"),
            ("id=1,,2", 3, "not an integer"),
            ("id=1-x", 3, "not an integer"),
            ("id=9-2", 3, "runs backwards"),
        ];
        let full = (0..MAX_SET)
            .map(|n| (n * 2).to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(Query::parse(&format!("id={full}")).is_ok());
        let long = (0..=MAX_SET)
            .map(|n| (n * 2).to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            Query::parse(&format!("id={long}"))
                .unwrap_err()
                .message
                .contains("more than")
        );
        for (input, pos, msg) in cases {
            let e = Query::parse(input).expect_err(input);
            assert_eq!(e.pos, pos, "{input}: {e}");
            assert!(e.message.contains(msg), "{input}: {e}");
        }
        let deep = "(".repeat(100) + "a" + &")".repeat(100);
        assert!(Query::parse(&deep).unwrap_err().message.contains("nested"));
        let nots = "NOT ".repeat(100) + "a";
        assert!(Query::parse(&nots).is_err());
        let e: Error = Query::parse("hots:a").unwrap_err().into();
        assert_eq!(e.code, oxytalon_model::ErrorCode::InvalidArgument);
        assert!(e.message.starts_with("invalid query at position 0:"));
    }

    fn sql(q: &str) -> (String, Vec<SqlValue>) {
        let c = compile(&Query::parse(q).unwrap()).unwrap();
        (c.candidates(), c.params)
    }

    fn txt(s: &str) -> SqlValue {
        SqlValue::Text(s.into())
    }

    #[test]
    fn compiles_to_parameterised_sql() {
        use SqlValue::Integer as I;
        let cases: Vec<(&str, &str, Vec<SqlValue>)> = vec![
            ("", "1", vec![]),
            ("status>=500", "COALESCE(status >= ?1, 0)", vec![I(500)]),
            (
                "status!=200",
                "(NOT COALESCE(status = ?1, 0))",
                vec![I(200)],
            ),
            (
                "host:API.acme.test",
                "COALESCE(lower(host) = ?1, 0)",
                vec![txt("api.acme.test")],
            ),
            (
                "host:*.Acme.test",
                "COALESCE(lower(host) GLOB ?1, 0)",
                vec![txt("*.acme.test")],
            ),
            (
                "path:/a?b[c]*",
                "COALESCE(path GLOB ?1, 0)",
                vec![txt("/a[?]b[[]c]*")],
            ),
            ("method=get", "COALESCE(method = ?1, 0)", vec![txt("get")]),
            (
                "path~ADM",
                "COALESCE(instr(lower(path), ?1) > 0, 0)",
                vec![txt("adm")],
            ),
            (
                "error!~x",
                "(NOT COALESCE(instr(lower(error), ?1) > 0, 0))",
                vec![txt("x")],
            ),
            (
                "host:a OR status=1 AND port=2",
                "(COALESCE(lower(host) = ?1, 0) OR (COALESCE(status = ?2, 0) AND COALESCE(port = ?3, 0)))",
                vec![txt("a"), I(1), I(2)],
            ),
            (
                r#"resp.body~"Stack \"""#,
                "((resp_body_indexed AND id IN (SELECT rowid FROM flows_fts WHERE flows_fts MATCH ?1)) OR (NOT resp_body_indexed AND COALESCE(resp_decoded_len, resp_body_len) >= ?2))",
                vec![txt(r#"{resp_body} : "Stack """"#), I(7)],
            ),
            (
                "req.body~ab",
                "COALESCE(req_decoded_len, req_body_len) >= ?1",
                vec![I(2)],
            ),
            // A negated byte condition cannot be narrowed: every row is a candidate.
            (
                "NOT resp.body~abc",
                "(NOT 0)",
                vec![txt("{resp_body} : \"abc\""), I(3)],
            ),
            (
                "resp.head!~abc",
                "(NOT 0)",
                vec![txt("{resp_head} : \"abc\"")],
            ),
            ("resp.body~\"\"", "1", vec![]),
        ];
        for (q, want_sql, want_params) in cases {
            let (s, params) = sql(q);
            assert_eq!(s, want_sql, "{q}");
            assert_eq!(params, want_params, "{q}");
        }
        // A bare word searches seven places; the SQL keeps values out of the text.
        let (s, params) = sql(r#""'; DROP TABLE flows; --""#);
        assert!(!s.contains("DROP"), "{s}");
        assert!(params.iter().any(|v| *v == txt("'; drop table flows; --")));
    }

    #[test]
    fn body_use_is_known() {
        let q = |s: &str| Query::parse(s).unwrap();
        assert!(!q("host:a status>=500 req.head~x").needs_body());
        assert!(q("host:a OR NOT resp.body~x").needs_body());
        assert!(q("host:a word").needs_body());
        assert!(!q("").needs_body());
    }

    #[test]
    fn exactness() {
        let c = |q: &str| compile(&Query::parse(q).unwrap()).unwrap();
        assert!(c("host:a status>=500").exact());
        assert!(!c("resp.body~x").exact());
        assert!(!c("word").exact());
        assert!(c("resp.body~\"\"").exact());
    }

    #[test]
    fn contains_is_ascii_case_insensitive() {
        assert!(contains_ci(b"xx Stack TRACE yy", b"stack trace"));
        assert!(!contains_ci(b"stack", b"stack trace"));
        assert!(contains_ci(b"\xff\x00ABC", b"abc"));
        assert!(contains_ci(b"", b""));
    }
}
