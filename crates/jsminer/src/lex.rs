//! A small JavaScript lexer: enough to tell string literals, template
//! literals, regular expressions, comments, identifiers and punctuation
//! apart, with byte offsets, so the extractors look at real strings and call
//! sites instead of raw text. It never fails: anything it does not
//! understand becomes a one-byte punctuation token.
//!
//! Template literals are cooked into one string with each `${expr}` replaced
//! by `{name}` (the last identifier of a plain member chain, else `{}`); the
//! tokens of the expressions follow the template token in the stream.

/// What a token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ident,
    Str,
    Template,
    Num,
    Regex,
    Punct,
}

/// One token. `value` holds the decoded text of strings and templates and
/// is empty for every other kind (use [`Lexed::text`]).
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub value: String,
}

/// A comment, by byte range (markers included).
#[derive(Debug, Clone, Copy)]
pub struct Comment {
    pub start: usize,
    pub end: usize,
}

/// The lexed script.
pub struct Lexed<'a> {
    pub src: &'a str,
    pub tokens: Vec<Token>,
    pub comments: Vec<Comment>,
    /// The token budget ran out before the end.
    pub truncated: bool,
}

impl<'a> Lexed<'a> {
    /// The source text of a token.
    pub fn text(&self, i: usize) -> &'a str {
        let t = &self.tokens[i];
        &self.src[t.start..t.end]
    }

    /// The text of a comment.
    pub fn comment(&self, c: &Comment) -> &'a str {
        &self.src[c.start..c.end]
    }
}

/// Keywords after which a `/` starts a regular expression.
const REGEX_AFTER: &[&str] = &[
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
];

/// Multi-byte punctuators, longest first.
const PUNCT: &[&str] = &[
    ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "&&", "||", "??", "?.", "++", "--", "<<", ">>",
    "<=", ">=", "**",
];

/// Lex `src`, stopping after `max_tokens` tokens.
pub fn lex(src: &str, max_tokens: usize) -> Lexed<'_> {
    let mut l = Lexer {
        src,
        b: src.as_bytes(),
        pos: 0,
        tokens: Vec::new(),
        comments: Vec::new(),
        max: max_tokens,
        truncated: false,
    };
    if l.b.starts_with(b"#!") {
        while l.pos < l.b.len() && l.b[l.pos] != b'\n' {
            l.pos += 1;
        }
    }
    let mut out = Vec::new();
    l.run(&mut out, false);
    Lexed {
        src,
        tokens: out,
        comments: l.comments,
        truncated: l.truncated,
    }
}

struct Lexer<'a> {
    src: &'a str,
    b: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    comments: Vec<Comment>,
    max: usize,
    truncated: bool,
}

impl Lexer<'_> {
    /// Lex into `out` until the end, or (inside a template expression)
    /// until the `}` that closes it, which is consumed.
    fn run(&mut self, out: &mut Vec<Token>, in_expr: bool) {
        let mut depth = 0usize;
        // For each open `(`, whether it is the head of an `if`, `while`,
        // `for` or `with`: after such a head a `/` starts a statement.
        let mut heads: Vec<bool> = Vec::new();
        let mut after_head = false;
        while self.pos < self.b.len() {
            if self.tokens.len() + out.len() >= self.max {
                self.truncated = true;
                self.pos = self.b.len();
                return;
            }
            let c = self.b[self.pos];
            if c.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            let start = self.pos;
            if c == b'/' && self.peek(1) == Some(b'/') {
                while self.pos < self.b.len() && self.b[self.pos] != b'\n' {
                    self.pos += 1;
                }
                self.comments.push(Comment {
                    start,
                    end: self.pos,
                });
                continue;
            }
            if c == b'/' && self.peek(1) == Some(b'*') {
                self.pos = match find(self.b, self.pos + 2, b"*/") {
                    Some(e) => e + 2,
                    None => self.b.len(),
                };
                self.comments.push(Comment {
                    start,
                    end: self.pos,
                });
                continue;
            }
            if c == b'"' || c == b'\'' {
                let value = self.string(c);
                out.push(tok(Kind::Str, start, self.pos, value));
                continue;
            }
            if c == b'`' {
                self.template(start, out);
                continue;
            }
            if is_ident_start(c) {
                while self.pos < self.b.len() && is_ident_part(self.b[self.pos]) {
                    self.pos += 1;
                }
                out.push(tok(Kind::Ident, start, self.pos, String::new()));
                continue;
            }
            if c.is_ascii_digit() || (c == b'.' && self.peek(1).is_some_and(|d| d.is_ascii_digit()))
            {
                self.pos += 1;
                while self.pos < self.b.len() {
                    let d = self.b[self.pos];
                    let exponent_sign = (d == b'+' || d == b'-')
                        && matches!(self.b[self.pos - 1], b'e' | b'E')
                        && !self.src[start..self.pos].starts_with("0x");
                    if d.is_ascii_alphanumeric() || d == b'.' || d == b'_' || exponent_sign {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                out.push(tok(Kind::Num, start, self.pos, String::new()));
                continue;
            }
            if c == b'/' && self.regex_allowed(out, after_head) && self.regex() {
                out.push(tok(Kind::Regex, start, self.pos, String::new()));
                continue;
            }
            match c {
                b'(' => heads.push(self.control_head(out)),
                b')' => after_head = heads.pop().unwrap_or(false),
                _ => {}
            }
            if in_expr {
                if c == b'{' {
                    depth += 1;
                } else if c == b'}' {
                    if depth == 0 {
                        self.pos += 1;
                        return;
                    }
                    depth -= 1;
                }
            }
            let len = PUNCT
                .iter()
                .find(|p| self.b[self.pos..].starts_with(p.as_bytes()))
                .map_or_else(|| utf8_len(c), |p| p.len());
            self.pos = (self.pos + len).min(self.b.len());
            while !self.src.is_char_boundary(self.pos) {
                self.pos += 1;
            }
            out.push(tok(Kind::Punct, start, self.pos, String::new()));
        }
    }

    fn peek(&self, n: usize) -> Option<u8> {
        self.b.get(self.pos + n).copied()
    }

    /// A `/` here starts a regular expression, judged by the previous token.
    fn regex_allowed(&self, out: &[Token], after_head: bool) -> bool {
        let Some(prev) = out.last() else {
            return true;
        };
        let text = &self.src[prev.start..prev.end];
        match prev.kind {
            Kind::Num | Kind::Str | Kind::Template | Kind::Regex => false,
            Kind::Ident => REGEX_AFTER.contains(&text) && !self.is_property(out, out.len() - 1),
            Kind::Punct if text == ")" => after_head,
            // A block ends here far more often than an object literal that
            // somebody divides.
            Kind::Punct => !matches!(text, "]" | "++" | "--"),
        }
    }

    /// The token at `i` is the name in `object.name`.
    fn is_property(&self, out: &[Token], i: usize) -> bool {
        i.checked_sub(1)
            .and_then(|p| out.get(p))
            .is_some_and(|t| matches!(&self.src[t.start..t.end], "." | "?."))
    }

    /// The `(` that comes next is the head of a control statement.
    fn control_head(&self, out: &[Token]) -> bool {
        let Some(last) = out.last() else {
            return false;
        };
        let mut i = out.len() - 1;
        let mut text = &self.src[last.start..last.end];
        if text == "await" && i > 0 {
            i -= 1;
            text = &self.src[out[i].start..out[i].end];
        }
        out[i].kind == Kind::Ident
            && matches!(text, "if" | "while" | "for" | "with")
            && !self.is_property(out, i)
    }

    /// Consume a regular expression literal starting at `/`; false (and
    /// nothing consumed) when the line ends before it closes.
    fn regex(&mut self) -> bool {
        let mut i = self.pos + 1;
        let mut class = false;
        while i < self.b.len() {
            match self.b[i] {
                b'\n' | b'\r' => return false,
                b'\\' => i += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => {
                    i += 1;
                    while i < self.b.len() && is_ident_part(self.b[i]) {
                        i += 1;
                    }
                    self.pos = i;
                    return true;
                }
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Consume a quoted string and return its value.
    fn string(&mut self, quote: u8) -> String {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == quote {
                self.pos += 1;
                return out;
            }
            if c == b'\n' {
                // Unterminated: stop at the line end.
                return out;
            }
            if c == b'\\' {
                self.escape(&mut out);
                continue;
            }
            let n = utf8_len(c);
            let end = (self.pos + n).min(self.b.len());
            out.push_str(self.src.get(self.pos..end).unwrap_or(""));
            self.pos = end;
        }
        out
    }

    /// Decode one escape sequence at `\`.
    fn escape(&mut self, out: &mut String) {
        self.pos += 1;
        let Some(c) = self.peek(0) else {
            return;
        };
        self.pos += 1;
        match c {
            b'n' => out.push('\n'),
            b't' => out.push('\t'),
            b'r' => out.push('\r'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'v' => out.push('\u{b}'),
            b'0' if !self.peek(0).is_some_and(|d| d.is_ascii_digit()) => out.push('\0'),
            b'\r' => {
                if self.peek(0) == Some(b'\n') {
                    self.pos += 1;
                }
            }
            b'\n' => {}
            b'x' => {
                if let Some(v) = self.hex(2) {
                    push_code(out, v);
                }
            }
            b'u' => {
                if self.peek(0) == Some(b'{') {
                    if let Some(e) = find(self.b, self.pos, b"}")
                        && e - self.pos <= 7
                    {
                        let v = u32::from_str_radix(&self.src[self.pos + 1..e], 16).ok();
                        self.pos = e + 1;
                        if let Some(v) = v {
                            push_code(out, v);
                        }
                    }
                } else if let Some(v) = self.hex(4) {
                    // Two escapes may make one character.
                    if (0xd800..0xdc00).contains(&v) && self.b[self.pos..].starts_with(b"\\u") {
                        let back = self.pos;
                        self.pos += 2;
                        match self.hex(4) {
                            Some(low) if (0xdc00..0xe000).contains(&low) => {
                                push_code(out, 0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00));
                                return;
                            }
                            _ => self.pos = back,
                        }
                    }
                    push_code(out, v);
                }
            }
            _ => {
                let start = self.pos - 1;
                let end = (start + utf8_len(c)).min(self.b.len());
                out.push_str(self.src.get(start..end).unwrap_or(""));
                self.pos = end;
            }
        }
    }

    fn hex(&mut self, n: usize) -> Option<u32> {
        let s = self.src.get(self.pos..self.pos + n)?;
        let v = u32::from_str_radix(s, 16).ok()?;
        self.pos += n;
        Some(v)
    }

    /// Consume a template literal; push it, then its expressions' tokens.
    fn template(&mut self, start: usize, out: &mut Vec<Token>) {
        self.pos += 1;
        let mut cooked = String::new();
        let mut inner = Vec::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'`' {
                self.pos += 1;
                break;
            }
            if c == b'\\' {
                self.escape(&mut cooked);
                continue;
            }
            if c == b'$' && self.peek(1) == Some(b'{') {
                self.pos += 2;
                let from = inner.len();
                self.run(&mut inner, true);
                cooked.push('{');
                cooked.push_str(&placeholder(self.src, &inner[from..]));
                cooked.push('}');
                continue;
            }
            let n = utf8_len(c);
            let end = (self.pos + n).min(self.b.len());
            cooked.push_str(self.src.get(self.pos..end).unwrap_or(""));
            self.pos = end;
        }
        out.push(tok(Kind::Template, start, self.pos, cooked));
        out.extend(inner);
    }
}

/// The name a template expression stands for: the last identifier of a
/// plain member chain (`user.id` gives `id`), else empty.
fn placeholder(src: &str, toks: &[Token]) -> String {
    let plain = toks.iter().enumerate().all(|(i, t)| {
        if i % 2 == 0 {
            t.kind == Kind::Ident
        } else {
            matches!(&src[t.start..t.end], "." | "?.")
        }
    });
    if plain && toks.len() % 2 == 1 {
        let t = &toks[toks.len() - 1];
        src[t.start..t.end].to_string()
    } else {
        String::new()
    }
}

fn tok(kind: Kind, start: usize, end: usize, value: String) -> Token {
    Token {
        kind,
        start,
        end,
        value,
    }
}

fn push_code(out: &mut String, v: u32) {
    out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80
}

fn is_ident_part(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn utf8_len(c: u8) -> usize {
    match c {
        0xf0.. => 4,
        0xe0.. => 3,
        0xc0.. => 2,
        _ => 1,
    }
}

pub(crate) fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}
