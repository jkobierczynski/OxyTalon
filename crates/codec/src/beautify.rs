//! A JavaScript beautifier: minified script laid out with one statement per
//! line and indented blocks, for reading.
//!
//! Only white space changes. Every token (strings, template literals,
//! regular expressions and comments too) keeps its exact bytes and its
//! place, so nothing is renamed, decoded or "simplified". A line break that
//! was there stays a line break, and new ones are only put where JavaScript
//! allows them without ending a statement, so the result means the same.
//!
//! There is no parser: [`scan`] splits the script into tokens and tells
//! blocks from objects and regular expressions from divisions by what comes
//! before them, and [`print`] lays them out. Nothing fails: text that is
//! not JavaScript, or a script cut at either end, still comes out with
//! every byte that is not white space.
//!
//! Work and output are bounded: one pass each, no recursion, indentation
//! stops growing at [`MAX_INDENT`] levels, and past the output limit the
//! rest is copied as it is.

use std::ops::Range;

/// Longest script beautified, in bytes.
pub const MAX_INPUT: usize = 16 << 20;
/// Output size after which the rest of the script is copied as it is.
pub const MAX_OUTPUT: usize = 64 << 20;
/// Levels of indentation drawn; deeper code stays at this one.
const MAX_INDENT: u32 = 40;
/// Objects and arrays up to this many bytes stay on one line.
const INLINE: usize = 60;
/// A line longer than this is broken after the next operator or comma.
const WIDTH: usize = 100;
/// The same for arithmetic and comparisons, which read better in one piece.
const WIDTH_TIGHT: usize = 150;

/// A beautified script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beautified {
    pub bytes: Vec<u8>,
    /// The output limit was reached: the rest is as it was.
    pub cut: bool,
}

/// Whether `src` is written for machines: long lines, or everything on one.
/// Script that is already laid out is better left as its author wrote it.
pub fn looks_minified(src: &[u8]) -> bool {
    let src = src.trim_ascii();
    let (mut lines, mut longest) = (0usize, 0usize);
    for l in src.split(|b| *b == b'\n') {
        lines += 1;
        longest = longest.max(l.len());
    }
    !src.is_empty() && (lines == 1 || longest >= 250 || src.len() / lines >= 80)
}

/// Lay `src` out for reading.
pub fn beautify(src: &[u8]) -> Beautified {
    beautify_within(src, MAX_OUTPUT)
}

/// The part of a beautified script that the tokens starting in `range` (bytes
/// of `src`) make. The whole script is read, so a window into a large one is
/// laid out as it is in the full text. `None` when no token starts there (the
/// window lies inside a long string, say).
pub fn beautify_range(src: &[u8], range: Range<usize>) -> Option<Beautified> {
    if src.len() > u32::MAX as usize / 2 {
        return None;
    }
    let tokens = scan(src);
    let first = tokens.partition_point(|t| (t.start as usize) < range.start);
    let last = tokens.partition_point(|t| (t.start as usize) < range.end);
    if first >= last {
        return None;
    }
    let mut marks = Marks {
        first,
        last,
        ..Default::default()
    };
    let mut whole = print(src, &tokens, MAX_OUTPUT, &mut marks);
    let from = marks.from?;
    whole.bytes.truncate(marks.to.unwrap_or(whole.bytes.len()));
    let mut bytes = b"  ".repeat(marks.indent as usize);
    bytes.extend_from_slice(&whole.bytes[from..]);
    Some(Beautified {
        bytes,
        cut: whole.cut,
    })
}

/// A beautified script and where byte `offset` of `src` ended up in it, so a
/// position a browser gives can be shown in the laid-out text. An offset
/// between two tokens is where the one before it ends.
pub fn beautify_at(src: &[u8], offset: usize) -> (Beautified, usize) {
    if src.len() > u32::MAX as usize / 2 {
        return (beautify(src), offset.min(src.len()));
    }
    let tokens = scan(src);
    let after = tokens.partition_point(|t| t.start as usize <= offset);
    let Some(i) = after.checked_sub(1) else {
        return (print(src, &tokens, MAX_OUTPUT, &mut Marks::default()), 0);
    };
    let mut marks = Marks {
        first: i,
        last: i + 1,
        ..Default::default()
    };
    let whole = print(src, &tokens, MAX_OUTPUT, &mut marks);
    let t = &tokens[i];
    let at = match marks.from {
        Some(from) => from + offset.min(t.end as usize) - t.start as usize,
        // Past where the output was cut: the rest is as it was.
        None => whole.bytes.len() - (src.len() - offset.min(src.len())),
    };
    (whole, at)
}

fn beautify_within(src: &[u8], max_output: usize) -> Beautified {
    // Offsets are kept in 32 bits.
    if src.len() > u32::MAX as usize / 2 {
        return Beautified {
            bytes: src.to_vec(),
            cut: true,
        };
    }
    print(src, &scan(src), max_output, &mut Marks::default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Word,
    Num,
    Str,
    Template,
    Regex,
    Punct,
    LineComment,
    BlockComment,
}

// What the scanner found out about a token.
/// A keyword used as one (not `a.return` or `{return: 1}`).
const KEYWORD: u16 = 1;
/// An operator before its operand: `-a`, `!a`, `++a`.
const PREFIX: u16 = 1 << 1;
/// On braces: a block (function, class or statement body), not an object.
const BLOCK: u16 = 1 << 2;
/// On braces: a new statement starts after the closing one. On a word: it
/// starts a statement.
const STATEMENT: u16 = 1 << 3;
/// On brackets: the contents go on lines of their own.
const BREAK: u16 = 1 << 4;
/// On parentheses: the head of `if`, `for`, `while`, `with`.
const HEAD: u16 = 1 << 5;
/// On parentheses: the parameters of a function expression. On a word: an
/// `async` that is no property.
const FN_EXPR: u16 = 1 << 6;
/// On parentheses and braces: of a `switch`.
const SWITCH: u16 = 1 << 7;
/// On braces: the body of a `do`.
const DO: u16 = 1 << 8;
/// On `:`: ends a `case`. On a word: `case` or `default` of a `switch`.
const CASE: u16 = 1 << 9;
/// On `:`: of a conditional expression.
const TERNARY: u16 = 1 << 10;
/// On `:`: ends a statement's label.
const LABEL: u16 = 1 << 11;
/// White space before the token; a line break; an empty line.
const SPACE: u16 = 1 << 12;
const LINE: u16 = 1 << 13;
const BLANK: u16 = 1 << 14;
/// A bracket whose partner was found.
const PAIRED: u16 = 1 << 15;

#[derive(Debug, Clone, Copy)]
struct Token {
    start: u32,
    end: u32,
    kind: Kind,
    flags: u16,
}

impl Token {
    fn has(&self, f: u16) -> bool {
        self.flags & f != 0
    }

    fn text<'a>(&self, src: &'a [u8]) -> &'a [u8] {
        &src[self.start as usize..self.end as usize]
    }

    fn is_comment(&self) -> bool {
        matches!(self.kind, Kind::LineComment | Kind::BlockComment)
    }
}

/// Keywords after which an operand comes (so `/` starts a regular
/// expression), or which take a space before `(`.
const KEYWORDS: &[&[u8]] = &[
    b"await",
    b"case",
    b"catch",
    b"const",
    b"default",
    b"delete",
    b"do",
    b"else",
    b"export",
    b"extends",
    b"finally",
    b"for",
    b"function",
    b"if",
    b"in",
    b"instanceof",
    b"new",
    b"return",
    b"switch",
    b"throw",
    b"try",
    b"typeof",
    b"var",
    b"void",
    b"while",
    b"with",
    b"yield",
];

/// Multi-byte punctuators, longest first.
const PUNCTUATORS: &[&[u8]] = &[
    b">>>=", b"...", b"===", b"!==", b"**=", b"<<=", b">>=", b">>>", b"&&=", b"||=", b"??=", b"=>",
    b"==", b"!=", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b"&&", b"||", b"??",
    b"?.", b"++", b"--", b"<<", b">>", b"<=", b">=", b"**",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Paren,
    Square,
    Block,
    Object,
    /// `${` inside the template literal whose token would be at `open`.
    Template,
}

/// A bracket not closed yet.
struct Context {
    kind: Open,
    /// Its token, or for a template the number of tokens before it.
    open: usize,
    /// Where a template literal starts.
    start: usize,
    /// White space before a template literal.
    before: u16,
    /// `?`s whose `:` has not come yet.
    ternaries: u32,
    /// A `case` or `default` whose `:` has not come yet.
    case: bool,
    /// `class` seen and its body not yet; true when it is an expression.
    class: Option<bool>,
    in_switch: bool,
    in_class: bool,
    /// Something inside goes on several lines.
    broken: bool,
}

impl Context {
    fn new(kind: Open, open: usize) -> Context {
        Context {
            kind,
            open,
            start: 0,
            before: 0,
            ternaries: 0,
            case: false,
            class: None,
            in_switch: false,
            in_class: false,
            broken: false,
        }
    }
}

struct Scanner<'a> {
    src: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    /// The newest token that is not a comment, and the one before it.
    last: Option<usize>,
    /// The innermost is last; the script itself is first and never closed.
    open: Vec<Context>,
}

fn scan(src: &[u8]) -> Vec<Token> {
    let mut s = Scanner {
        src,
        pos: 0,
        tokens: Vec::with_capacity(src.len() / 4),
        last: None,
        open: vec![Context::new(Open::Block, 0)],
    };
    s.run();
    s.tokens
}

impl Scanner<'_> {
    fn run(&mut self) {
        if self.src.starts_with(b"#!") {
            self.line_comment(0);
        }
        loop {
            let before = self.white_space();
            let Some(&c) = self.src.get(self.pos) else {
                break;
            };
            let start = self.pos;
            match c {
                b'/' if self.at(b"//") => self.line_comment(before),
                b'<' if self.at(b"<!--") => self.line_comment(before),
                b'/' if self.at(b"/*") => {
                    self.pos = find(self.src, start + 2, b"*/").map_or(self.src.len(), |e| e + 2);
                    self.push(Kind::BlockComment, start, before);
                }
                b'"' | b'\'' => {
                    self.string(c);
                    self.push(Kind::Str, start, before);
                }
                b'`' => {
                    self.pos += 1;
                    let mut t = Context::new(Open::Template, self.tokens.len());
                    t.start = start;
                    t.before = before;
                    self.open.push(t);
                    self.template_text();
                }
                _ if is_word_start(c) => {
                    self.pos += 1;
                    while self.src.get(self.pos).is_some_and(|c| is_word_part(*c)) {
                        self.pos += 1;
                    }
                    self.word(start, before);
                }
                b'0'..=b'9' => self.number(before),
                b'.' if self.src.get(start + 1).is_some_and(u8::is_ascii_digit) => {
                    self.number(before)
                }
                b'/' if self.operand_expected() && self.regex() => {
                    self.push(Kind::Regex, start, before)
                }
                _ => self.punctuator(c, before),
            }
        }
        // Cut before its end: what is open still goes on several lines.
        if let Some(t) = self.open.iter().position(|c| c.kind == Open::Template) {
            self.pos = self.src.len();
            self.open.truncate(t + 1);
            self.end_template();
        }
        for c in self.open.drain(1..) {
            if c.kind != Open::Paren {
                self.tokens[c.open].flags |= BREAK;
            }
        }
    }

    fn at(&self, s: &[u8]) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    /// Skip white space; the flags say what there was.
    fn white_space(&mut self) -> u16 {
        let from = self.pos;
        let mut lines = 0;
        while let Some(&c) = self.src.get(self.pos) {
            match c {
                b'\n' => lines += 1,
                b'\r' if self.src.get(self.pos + 1) != Some(&b'\n') => lines += 1,
                b'\r' | b' ' | b'\t' | 0x0b | 0x0c => {}
                _ => break,
            }
            self.pos += 1;
        }
        let mut f = if self.pos > from { SPACE } else { 0 };
        if lines > 0 {
            f |= LINE;
        }
        if lines > 1 {
            f |= BLANK;
        }
        f
    }

    fn push(&mut self, kind: Kind, start: usize, flags: u16) {
        let t = Token {
            start: start as u32,
            end: self.pos as u32,
            kind,
            flags,
        };
        if t.is_comment() {
            if kind == Kind::LineComment {
                self.context().broken = true;
            }
        } else {
            self.last = Some(self.tokens.len());
        }
        // An object written on several lines gets a line per property.
        if flags & LINE != 0 && self.context().kind == Open::Object {
            self.context().broken = true;
        }
        self.tokens.push(t);
    }

    fn context(&mut self) -> &mut Context {
        self.open.last_mut().expect("the script's own context")
    }

    fn line_comment(&mut self, before: u16) {
        let start = self.pos;
        while self
            .src
            .get(self.pos)
            .is_some_and(|c| !matches!(c, b'\n' | b'\r'))
        {
            self.pos += 1;
        }
        self.push(Kind::LineComment, start, before);
    }

    fn string(&mut self, quote: u8) {
        self.pos += 1;
        while let Some(&c) = self.src.get(self.pos) {
            match c {
                b'\\' if self.src[self.pos..].starts_with(b"\\\r\n") => self.pos += 3,
                b'\\' => self.pos += 2,
                // Not closed: it ends with its line.
                b'\n' | b'\r' => break,
                _ => {
                    self.pos += 1;
                    if c == quote {
                        break;
                    }
                }
            }
        }
        self.pos = self.pos.min(self.src.len());
    }

    /// Read a template literal's text up to its end or the next `${`.
    fn template_text(&mut self) {
        while let Some(&c) = self.src.get(self.pos) {
            match c {
                b'\\' => self.pos += 2,
                b'`' => {
                    self.pos += 1;
                    self.end_template();
                    return;
                }
                b'$' if self.at(b"${") => {
                    self.pos += 2;
                    // A regular expression may come first.
                    self.last = None;
                    return;
                }
                _ => self.pos += 1,
            }
        }
        self.pos = self.pos.min(self.src.len());
    }

    /// The whole literal is one token, expressions included.
    fn end_template(&mut self) {
        let Some(t) = self.open.pop() else { return };
        self.tokens.truncate(t.open);
        self.push(Kind::Template, t.start, t.before);
    }

    fn number(&mut self, before: u16) {
        let start = self.pos;
        let hex = self.src[start..].len() > 1
            && self.src[start] == b'0'
            && self.src[start + 1].is_ascii_alphabetic();
        let mut dot = false;
        while let Some(&c) = self.src.get(self.pos) {
            let exponent = !hex
                && matches!(c, b'+' | b'-')
                && matches!(self.src[self.pos - 1], b'e' | b'E')
                && self.pos > start;
            if c == b'.' && !dot && !hex {
                dot = true;
            } else if !(c.is_ascii_alphanumeric() || c == b'_' || exponent) {
                break;
            }
            self.pos += 1;
        }
        self.push(Kind::Num, start, before);
    }

    /// Read a regular expression at `/`; false (and nothing read) when its
    /// line ends first.
    fn regex(&mut self) -> bool {
        let mut class = false;
        let mut i = self.pos + 1;
        while let Some(&c) = self.src.get(i) {
            match c {
                b'\n' | b'\r' => return false,
                b'\\' => i += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => {
                    i += 1;
                    while self.src.get(i).is_some_and(|c| is_word_part(*c)) {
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

    fn last(&self) -> Option<&Token> {
        self.last.map(|i| &self.tokens[i])
    }

    fn last_is(&self, s: &[u8]) -> bool {
        self.last().is_some_and(|t| t.text(self.src) == s)
    }

    /// The token before `i` that is not a comment.
    fn before(&self, i: usize) -> Option<usize> {
        // Comments in a row are rare; do not walk far through them.
        (i.saturating_sub(8)..i)
            .rev()
            .find(|j| !self.tokens[*j].is_comment())
    }

    /// Whether an operand comes next (so `/` starts a regular expression
    /// and `-` is a sign), judged by the token before.
    fn operand_expected(&self) -> bool {
        let Some(t) = self.last() else { return true };
        match t.kind {
            Kind::Word => t.has(KEYWORD),
            Kind::Punct => match t.text(self.src) {
                b")" => t.has(HEAD),
                b"]" => false,
                b"}" => t.has(STATEMENT),
                b"++" | b"--" => t.has(PREFIX),
                _ => true,
            },
            _ => false,
        }
    }

    /// Whether a new statement starts here.
    fn statement_starts(&self, before: u16) -> bool {
        let Some(t) = self.last() else {
            return self.open.last().is_some_and(|c| c.kind == Open::Block);
        };
        match t.kind {
            Kind::Word if t.has(KEYWORD) => {
                matches!(
                    t.text(self.src),
                    b"else" | b"do" | b"try" | b"finally" | b"export" | b"default" | b"catch"
                )
            }
            Kind::Punct => match t.text(self.src) {
                b";" => true,
                b"{" => t.has(BLOCK),
                b"}" => t.has(STATEMENT) || before & LINE != 0,
                b")" => t.has(HEAD) || before & LINE != 0,
                b":" => t.has(CASE | LABEL),
                b"]" => before & LINE != 0,
                _ => false,
            },
            _ => before & LINE != 0,
        }
    }

    fn word(&mut self, start: usize, before: u16) {
        let text = &self.src[start..self.pos];
        let mut flags = before;
        if self.statement_starts(before)
            || (self.last_is(b"async") && self.last().is_some_and(|t| t.has(STATEMENT)))
        {
            flags |= STATEMENT;
        }
        let c = self.open.last().expect("the script's own context");
        // A name, whatever the word: `a.delete`, `{delete: 1}`, a method.
        let name = match self.last() {
            Some(t) if t.kind == Kind::Punct => match t.text(self.src) {
                b"." | b"?." => true,
                b"{" | b"," => c.kind == Open::Object || c.in_class,
                b";" | b"}" => c.in_class,
                _ => false,
            },
            _ => false,
        };
        let in_for = c.kind == Open::Paren && self.tokens[c.open].has(HEAD);
        if !name && (KEYWORDS.contains(&text) || (text == b"of" && in_for)) {
            flags |= KEYWORD;
            if matches!(text, b"case" | b"default") && c.in_switch {
                flags |= CASE;
                self.context().case = true;
            }
        } else if !name && text == b"async" {
            flags |= FN_EXPR;
        } else if !name && text == b"class" {
            self.context().class = Some(flags & STATEMENT == 0);
        }
        self.push(Kind::Word, start, flags);
    }

    fn punctuator(&mut self, c: u8, before: u16) {
        let start = self.pos;
        let mut len = PUNCTUATORS
            .iter()
            .find(|p| self.at(p))
            .map_or(1, |p| p.len());
        // `a?.5:1` is a conditional, not optional chaining.
        if self.at(b"?.") && self.src.get(start + 2).is_some_and(u8::is_ascii_digit) {
            len = 1;
        }
        self.pos += len;
        let mut flags = before;
        match c {
            b'(' if len == 1 => flags |= self.paren(),
            b'{' if len == 1 => {
                self.brace(start, before);
                return;
            }
            b'[' if len == 1 => {
                if !self.operand_expected() {
                    // `a[0]`: not an array.
                    flags |= HEAD;
                }
            }
            b')' | b']' | b'}' => {
                self.close(c, start, before);
                return;
            }
            b':' => {
                let ctx = self.context();
                if ctx.ternaries > 0 {
                    ctx.ternaries -= 1;
                    flags |= TERNARY;
                } else if ctx.case {
                    ctx.case = false;
                    flags |= CASE;
                } else if ctx.kind == Open::Block {
                    flags |= LABEL;
                }
            }
            b'?' if len == 1 => self.context().ternaries += 1,
            b';' | b',' => {
                let ctx = self.context();
                ctx.class = None;
                ctx.ternaries = 0;
            }
            b'+' | b'-' if len == 1 || start + 2 == self.pos && self.src[start + 1] == c => {
                // After a line break `++` belongs to what follows.
                if self.operand_expected() || (len == 2 && before & LINE != 0) {
                    flags |= PREFIX;
                }
            }
            b'!' | b'~' if len == 1 => flags |= PREFIX,
            b'*' if len == 1 => flags |= self.generator_star(),
            _ => {}
        }
        self.push(Kind::Punct, start, flags);
        let open = match c {
            b'(' => Open::Paren,
            b'[' => Open::Square,
            _ => return,
        };
        self.open.push(Context::new(open, self.tokens.len() - 1));
    }

    /// The `*` of `function*`, `yield*` and `*method() {}` multiplies
    /// nothing.
    fn generator_star(&self) -> u16 {
        let Some(t) = self.last() else { return 0 };
        let member = self
            .open
            .last()
            .is_some_and(|c| c.in_class || c.kind == Open::Object);
        match t.text(self.src) {
            b"function" | b"yield" if t.has(KEYWORD) => PREFIX | KEYWORD,
            b"async" | b"static" | b"{" | b"}" | b";" | b"," if member => PREFIX,
            _ => 0,
        }
    }

    /// What a `(` is, by the words before it.
    fn paren(&self) -> u16 {
        let Some(l) = self.last else { return 0 };
        let t = &self.tokens[l];
        if t.has(KEYWORD) {
            match t.text(self.src) {
                b"if" | b"for" | b"while" | b"with" => return HEAD,
                b"switch" => return SWITCH,
                // `for await (`
                b"await" => {
                    let f = self.before(l).map(|i| self.tokens[i]);
                    return match f {
                        Some(f) if f.has(KEYWORD) && f.text(self.src) == b"for" => HEAD,
                        _ => 0,
                    };
                }
                _ => {}
            }
        }
        // `function (`, `function name(`, `function* name(`
        let mut at = Some(l);
        for _ in 0..3 {
            let Some(i) = at else { break };
            let t = &self.tokens[i];
            if t.has(KEYWORD) && t.text(self.src) == b"function" {
                return if t.has(STATEMENT) { 0 } else { FN_EXPR };
            }
            at = self.before(i);
        }
        0
    }

    fn brace(&mut self, start: usize, before: u16) {
        let object = self.open.last().is_some_and(|c| c.kind == Open::Object);
        let class = self.context().class.take();
        let (mut flags, mut kind) = (before, Open::Block);
        let last = self.last().copied();
        let text = last.map_or(&b""[..], |t| t.text(self.src));
        if let Some(expression) = class {
            flags |= BLOCK;
            if !expression {
                flags |= STATEMENT;
            }
        } else if last.is_some_and(|t| t.kind == Kind::Punct) && text == b")" {
            let p = last.map_or(0, |t| t.flags);
            flags |= BLOCK | (p & SWITCH);
            if p & FN_EXPR == 0 && !object {
                flags |= STATEMENT;
            }
        } else if last.is_some_and(|t| t.kind == Kind::Punct) && text == b"=>" {
            flags |= BLOCK;
        } else if (self.statement_starts(before)
            && !matches!(text, b"export" | b"default")
            && !self.json_follows())
            || (text == b"static" && self.open.last().is_some_and(|c| c.in_class))
        {
            flags |= BLOCK | STATEMENT;
            if text == b"do" {
                flags |= DO;
            }
        } else {
            kind = Open::Object;
        }
        self.push(Kind::Punct, start, flags);
        let mut c = Context::new(kind, self.tokens.len() - 1);
        c.in_switch = flags & SWITCH != 0;
        c.in_class = class.is_some();
        self.open.push(c);
    }

    /// `"name":` follows the brace just read: an object, also where a block
    /// could be.
    fn json_follows(&self) -> bool {
        let skip = |mut i: usize| {
            while self.src.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            i
        };
        let i = skip(self.pos);
        // Names are short: look no further than one could be.
        let end = (i + 256).min(self.src.len());
        if self.src.get(i) != Some(&b'"') {
            return false;
        }
        self.src[i + 1..end]
            .iter()
            .position(|c| *c == b'"')
            .is_some_and(|n| self.src.get(skip(i + n + 2)) == Some(&b':'))
    }

    fn close(&mut self, c: u8, start: usize, before: u16) {
        let ctx = self.context();
        let matches = match ctx.kind {
            Open::Paren => c == b')',
            Open::Square => c == b']',
            Open::Block | Open::Object => c == b'}',
            Open::Template => c == b'}',
        };
        if ctx.kind == Open::Template && matches {
            self.template_text();
            return;
        }
        if !matches || self.open.len() == 1 {
            // Its partner is not in this script.
            let flags = if c == b'}' { BLOCK | STATEMENT } else { 0 };
            self.push(Kind::Punct, start, before | flags);
            return;
        }
        let ctx = self.open.pop().expect("more than the script's own context");
        let open = self.tokens[ctx.open];
        let empty = self.tokens.len() == ctx.open + 1;
        let first_on_new_line = self.tokens.get(ctx.open + 1).is_some_and(|t| t.has(LINE));
        let long = start - open.start as usize > INLINE || ctx.broken;
        let breaks = !empty
            && match ctx.kind {
                Open::Block => true,
                Open::Object => long || first_on_new_line,
                Open::Square => (long && !open.has(HEAD)) || first_on_new_line,
                Open::Paren | Open::Template => first_on_new_line,
            };
        let add = PAIRED | if breaks { BREAK } else { 0 };
        self.tokens[ctx.open].flags |= add;
        if breaks || ctx.broken {
            self.context().broken = true;
        }
        let kept = BLOCK | STATEMENT | HEAD | FN_EXPR | SWITCH | DO;
        self.push(Kind::Punct, start, before | add | (open.flags & kept));
    }
}

/// An open bracket while printing.
struct Frame {
    kind: u8,
    flags: u16,
    /// Indentation of the lines inside and of the closing bracket.
    indent: u32,
    outside: u32,
    /// Inside a `case` of a `switch`.
    in_case: bool,
}

/// Where a run of tokens ended up in the output.
#[derive(Default)]
struct Marks {
    /// The run: tokens `first..last`.
    first: usize,
    last: usize,
    /// Its bytes in the output (`to` unset: up to the end), and the
    /// indentation of the line it starts on.
    from: Option<usize>,
    to: Option<usize>,
    indent: u32,
}

fn print(src: &[u8], tokens: &[Token], max_output: usize, marks: &mut Marks) -> Beautified {
    let mut out: Vec<u8> = Vec::with_capacity((src.len() + src.len() / 2).min(max_output));
    let mut frames = vec![Frame {
        kind: b'{',
        flags: BLOCK | BREAK,
        indent: 0,
        outside: 0,
        in_case: false,
    }];
    let (mut line_start, mut line_indent) = (0usize, 0u32);
    // The token before, and the one before that is not a comment.
    let mut prev: Option<Token> = None;
    let mut code: Option<Token> = None;
    let mut before_code: Option<Token> = None;
    for (i, t) in tokens.iter().enumerate() {
        if i == marks.last {
            marks.to = Some(out.len());
        }
        if out.len() > max_output {
            out.extend_from_slice(&src[prev.map_or(0, |p| p.end as usize)..]);
            return Beautified {
                bytes: out,
                cut: true,
            };
        }
        let text = t.text(src);
        let punct = if t.kind == Kind::Punct { text } else { b"" };
        let mut t = *t;
        let closes = matches!(punct, b")" | b"]" | b"}") && t.has(PAIRED);
        let f = frames.last_mut().expect("the script's own frame");
        if t.has(CASE) && t.kind == Kind::Word {
            f.in_case = true;
        }
        if let Some(p) = prev {
            let column = out.len() - line_start;
            if breaks_before(src, &t, &p, code.as_ref(), before_code.as_ref(), f, column) {
                line_indent = if closes {
                    f.outside
                } else {
                    let extra = u32::from(f.in_case && !(t.has(CASE) && t.kind == Kind::Word));
                    f.indent + extra + u32::from(continues(src, &t, code.as_ref(), f))
                };
                out.push(b'\n');
                if t.has(BLANK) {
                    out.push(b'\n');
                }
                line_start = out.len();
                for _ in 0..line_indent.min(MAX_INDENT) {
                    out.extend_from_slice(b"  ");
                }
            } else if spaced(src, &p, &t, code.as_ref()) {
                out.push(b' ');
            }
        }
        if closes {
            frames.pop();
        }
        if i == marks.first {
            marks.from = Some(out.len());
            marks.indent = line_indent.min(MAX_INDENT);
        }
        // A short object that would not end on this line gets a line per
        // property as well.
        if punct == b"{"
            && t.flags & (PAIRED | BLOCK | BREAK) == PAIRED
            && !ends_within(
                src,
                &tokens[i..],
                WIDTH.saturating_sub(out.len() - line_start),
            )
        {
            t.flags |= BREAK;
        }
        out.extend_from_slice(text);
        // A template literal or comment may hold line breaks of its own.
        if matches!(t.kind, Kind::Template | Kind::BlockComment)
            && let Some(i) = text.iter().rposition(|c| *c == b'\n')
        {
            line_start = out.len() - (text.len() - i - 1);
        }
        if matches!(punct, b"(" | b"[" | b"{") && (t.has(PAIRED) || t.has(BREAK)) {
            frames.push(Frame {
                kind: punct[0],
                flags: t.flags,
                indent: line_indent + 1,
                outside: line_indent,
                in_case: false,
            });
        }
        prev = Some(t);
        if !t.is_comment() {
            before_code = code;
            code = Some(t);
        }
    }
    Beautified {
        bytes: out,
        cut: false,
    }
}

/// Whether the bracket `tokens` starts with is closed in the next `room`
/// bytes.
fn ends_within(src: &[u8], tokens: &[Token], room: usize) -> bool {
    let end = tokens[0].start as usize + room;
    let mut depth = 0usize;
    for t in tokens.iter().take_while(|t| t.end as usize <= end) {
        if t.kind == Kind::Punct {
            match t.text(src) {
                b"(" | b"[" | b"{" => depth += 1,
                b")" | b"]" | b"}" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// Whether `t` starts a new line. Every line break of the script stays, and
/// one is only added after `;`, `,`, `:`, an operator or a bracket, or
/// before a closing bracket: places where it cannot end a statement.
fn breaks_before(
    src: &[u8],
    t: &Token,
    prev: &Token,
    code: Option<&Token>,
    before_code: Option<&Token>,
    f: &Frame,
    column: usize,
) -> bool {
    if t.has(LINE) || prev.kind == Kind::LineComment {
        return true;
    }
    let Some(p) = code else { return false };
    let text = if t.kind == Kind::Punct {
        t.text(src)
    } else {
        b""
    };
    if matches!(text, b")" | b"]" | b"}")
        && (t.has(BREAK) || (t.has(PAIRED) && text == b"}" && f.flags & BREAK != 0))
    {
        return true;
    }
    // A comment stays beside what it was written beside.
    if t.is_comment() && t.has(SPACE) || p.kind != Kind::Punct {
        return text == b"}" && !t.has(PAIRED);
    }
    match p.text(src) {
        b"(" | b"[" | b"{" => p.has(BREAK),
        b";" => f.kind == b'{',
        b"}" if p.has(STATEMENT) => match t.kind {
            Kind::Punct => {
                !(matches!(
                    text,
                    b"," | b";" | b")" | b"]" | b"." | b"?." | b":" | b"=>"
                ) || (is_binary(src, t) && text != b"*"))
            }
            Kind::Word => match t.text(src) {
                b"else" | b"catch" | b"finally" => false,
                b"while" => !p.has(DO),
                _ => true,
            },
            _ => true,
        },
        // `import a, { b } from "c"`
        b"," if f.kind == b'{' && f.flags & BLOCK != 0 && text == b"{" => false,
        b"," if f.kind == b'{' => f.flags & BREAK != 0 || column > WIDTH,
        b"," => {
            let after_block = before_code
                .is_some_and(|b| b.kind == Kind::Punct && b.text(src) == b"}" && b.has(BREAK));
            column > WIDTH || (f.kind == b'[' && f.flags & BREAK != 0 && after_block)
        }
        b":" if p.has(CASE) => text != b"{",
        b"=" | b"=>" => false,
        b"&&" | b"||" | b"??" | b"?" | b":" => column > WIDTH && is_binary(src, p),
        _ => column > WIDTH_TIGHT && is_binary(src, p),
    }
}

/// Whether a line starting with `t` goes on with the statement (or the
/// object's value) before it, and is indented one level more.
fn continues(src: &[u8], t: &Token, code: Option<&Token>, f: &Frame) -> bool {
    if f.kind != b'{' {
        return false;
    }
    let Some(p) = code else { return false };
    if p.kind == Kind::Punct {
        match p.text(src) {
            b";" | b"{" | b"}" if !p.has(PAIRED) || p.has(BLOCK) || p.text(src) == b"{" => {
                return is_member(src, t);
            }
            b"," => return f.flags & BLOCK != 0,
            b":" => return p.has(TERNARY),
            _ if is_binary(src, p) => return true,
            _ => {}
        }
    }
    is_member(src, t) || (t.kind == Kind::Punct && is_binary(src, t))
}

fn is_member(src: &[u8], t: &Token) -> bool {
    t.kind == Kind::Punct && matches!(t.text(src), b"." | b"?.")
}

/// An operator between two operands (`?` and its `:` too).
fn is_binary(src: &[u8], t: &Token) -> bool {
    t.kind == Kind::Punct
        && !t.has(PREFIX)
        && match t.text(src) {
            b":" => t.has(TERNARY),
            b"(" | b")" | b"[" | b"]" | b"{" | b"}" | b"," | b";" | b"." | b"?." | b"..."
            | b"++" | b"--" | b"@" | b"\\" => false,
            _ => true,
        }
}

/// Whether a space goes between two tokens on one line.
fn spaced(src: &[u8], a: &Token, b: &Token, code: Option<&Token>) -> bool {
    if a.is_comment() || b.is_comment() {
        return true;
    }
    let (at, bt) = (a.text(src), b.text(src));
    let ap = if a.kind == Kind::Punct { at } else { b"" };
    let bp = if b.kind == Kind::Punct { bt } else { b"" };
    // A stray `\` (not JavaScript) would hide the space from what follows.
    if a.kind == Kind::Word && at.ends_with(b"\\") {
        return b.has(SPACE);
    }
    let wanted = if ap == b"{" || bp == b"}" {
        // `{ a: 1 }`, `{}`
        !(ap == b"{" && bp == b"}")
    } else if ap == b"*" && a.has(KEYWORD) {
        bp != b"("
    } else if (bp == b"*" && b.has(KEYWORD))
        || matches!(ap, b"(" | b"[" | b"." | b"?." | b"..." | b"@")
        || matches!(bp, b")" | b"]" | b"," | b";" | b"." | b"?.")
        || a.has(PREFIX)
    {
        false
    } else if matches!(ap, b"," | b";" | b":") || is_binary(src, a) {
        true
    } else if bp == b":" {
        b.has(TERNARY)
    } else if matches!(bp, b"++" | b"--") && !b.has(PREFIX) {
        false
    } else if is_binary(src, b) || bp == b"{" {
        true
    } else if matches!(bp, b"(" | b"[") || b.kind == Kind::Template {
        a.has(KEYWORD) || (a.kind == Kind::Word && a.has(FN_EXPR))
    } else {
        // Words, values and signs after a word, a value or a bracket.
        true
    };
    wanted || (b.has(SPACE) && joins(a, b, at, bt)) || code.is_none()
}

/// Two tokens that were apart and would read as something else together.
fn joins(a: &Token, b: &Token, at: &[u8], bt: &[u8]) -> bool {
    let mut both = at.to_vec();
    both.extend(bt.iter().take(3));
    let longer = |p: &[u8]| p.len() > at.len() && both.starts_with(p);
    (a.kind != Kind::Punct && b.kind != Kind::Punct)
        || (a.kind == Kind::Num && bt.starts_with(b"."))
        || (at.ends_with(b".") && b.kind == Kind::Num)
        || (at == b"." && bt.starts_with(b"."))
        || (a.kind == Kind::Punct
            && (PUNCTUATORS.iter().any(|p| longer(p))
                || [&b"//"[..], b"/*", b"<!--"].iter().any(|p| longer(p))))
}

fn is_word_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || matches!(c, b'_' | b'$' | b'#' | b'\\') || c >= 0x80
}

fn is_word_part(c: u8) -> bool {
    is_word_start(c) || c.is_ascii_digit()
}

fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

#[cfg(test)]
mod tests;
