//! GraphQL's lexical grammar (the October 2021 specification, section 2):
//! names, punctuators, numbers and strings (block strings included, with
//! their indentation removed). White space, commas, the byte order mark and
//! comments are skipped. Every token keeps its byte offset, so a parse
//! error can name where it happened.

use oxytalon_model::Error;

/// Most tokens one document may hold.
pub const MAX_TOKENS: usize = 2_000_000;

/// One token.
#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Name(String),
    /// `! $ & ( ) ... : = @ [ ] { | }`
    Punct(&'static str),
    /// A string's value, escapes decoded.
    Str(String),
    /// An integer or float, as written.
    Num(String),
}

/// A token and its byte offset.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub at: usize,
    /// Byte offset just past the token (for literals, the closing quote).
    pub end: usize,
}

fn err(at: usize, what: &str) -> Error {
    Error::invalid(format!("GraphQL: {what} at byte {at}"))
}

/// The tokens of a document.
pub fn lex(src: &str) -> Result<Vec<Token>, Error> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if out.len() >= MAX_TOKENS {
            return Err(err(i, &format!("more than {MAX_TOKENS} tokens")));
        }
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | b',' => i += 1,
            0xEF if src[i..].starts_with('\u{feff}') => i += 3,
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if src[i..].starts_with("\"\"\"") => {
                let (s, next) = block_string(src, i)?;
                out.push(Token {
                    tok: Tok::Str(s),
                    at: i,
                    end: next,
                });
                i = next;
            }
            b'"' => {
                let (s, next) = string(src, i)?;
                out.push(Token {
                    tok: Tok::Str(s),
                    at: i,
                    end: next,
                });
                i = next;
            }
            b'.' => {
                if src[i..].starts_with("...") {
                    out.push(Token {
                        tok: Tok::Punct("..."),
                        at: i,
                        end: i + 3,
                    });
                    i += 3;
                } else {
                    return Err(err(i, "a lone '.'"));
                }
            }
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|'
            | b'}' => {
                const P: [&str; 13] = [
                    "!", "$", "&", "(", ")", ":", "=", "@", "[", "]", "{", "|", "}",
                ];
                let p = P
                    .iter()
                    .find(|p| p.as_bytes()[0] == c)
                    .copied()
                    .unwrap_or("!");
                out.push(Token {
                    tok: Tok::Punct(p),
                    at: i,
                    end: i + 1,
                });
                i += 1;
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push(Token {
                    tok: Tok::Name(src[start..i].to_string()),
                    at: start,
                    end: i,
                });
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if b[i] == b'-' {
                    i += 1;
                }
                let digits = |i: &mut usize| {
                    let s = *i;
                    while *i < b.len() && b[*i].is_ascii_digit() {
                        *i += 1;
                    }
                    *i > s
                };
                if !digits(&mut i) {
                    return Err(err(start, "a number without digits"));
                }
                if i < b.len() && b[i] == b'.' {
                    i += 1;
                    if !digits(&mut i) {
                        return Err(err(start, "a number with no digits after '.'"));
                    }
                }
                if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                    i += 1;
                    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                        i += 1;
                    }
                    if !digits(&mut i) {
                        return Err(err(start, "a number with an empty exponent"));
                    }
                }
                out.push(Token {
                    tok: Tok::Num(src[start..i].to_string()),
                    at: start,
                    end: i,
                });
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(err(i, &format!("unexpected character {ch:?}")));
            }
        }
    }
    Ok(out)
}

/// A `"..."` string from `at`: its value and the offset after it.
fn string(src: &str, at: usize) -> Result<(String, usize), Error> {
    let b = src.as_bytes();
    let mut i = at + 1;
    let mut out = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => return Ok((out, i + 1)),
            b'\n' | b'\r' => return Err(err(at, "a string that runs past the line")),
            b'\\' => {
                let e = *b
                    .get(i + 1)
                    .ok_or_else(|| err(at, "an unterminated string"))?;
                i += 2;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = src
                            .get(i..i + 4)
                            .ok_or_else(|| err(at, "a short \\u escape"))?;
                        let n = u32::from_str_radix(hex, 16)
                            .map_err(|_| err(at, "a bad \\u escape"))?;
                        i += 4;
                        let ch = if (0xD800..0xDC00).contains(&n)
                            && src.get(i..i + 2) == Some("\\u")
                            && let Some(lo) = src
                                .get(i + 2..i + 6)
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .filter(|lo| (0xDC00..0xE000).contains(lo))
                        {
                            i += 6;
                            char::from_u32(0x10000 + ((n - 0xD800) << 10) + (lo - 0xDC00))
                        } else {
                            char::from_u32(n)
                        };
                        out.push(ch.unwrap_or('\u{fffd}'));
                    }
                    _ => return Err(err(i - 2, "an unknown escape")),
                }
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('\u{fffd}');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(err(at, "an unterminated string"))
}

/// A `"""..."""` block string from `at`.
fn block_string(src: &str, at: usize) -> Result<(String, usize), Error> {
    let mut i = at + 3;
    let mut raw = String::new();
    loop {
        let rest = src
            .get(i..)
            .ok_or_else(|| err(at, "an unterminated block string"))?;
        if rest.is_empty() {
            return Err(err(at, "an unterminated block string"));
        }
        if rest.starts_with("\\\"\"\"") {
            raw.push_str("\"\"\"");
            i += 4;
        } else if rest.starts_with("\"\"\"") {
            return Ok((block_value(&raw), i + 3));
        } else {
            let ch = rest.chars().next().unwrap_or('\u{fffd}');
            raw.push(ch);
            i += ch.len_utf8();
        }
    }
}

/// The spec's BlockStringValue: common indentation and blank first and
/// last lines removed.
fn block_value(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .split("\r\n")
        .flat_map(|l| l.split(['\n', '\r']))
        .collect();
    let indent = lines
        .iter()
        .skip(1)
        .filter_map(|l| {
            let n = l.len() - l.trim_start_matches([' ', '\t']).len();
            (n < l.len()).then_some(n)
        })
        .min()
        .unwrap_or(0);
    let mut out: Vec<String> = lines
        .iter()
        .enumerate()
        .map(|(n, l)| {
            if n == 0 {
                l.to_string()
            } else {
                l.get(indent..).unwrap_or("").to_string()
            }
        })
        .collect();
    let blank = |l: &String| l.trim_matches([' ', '\t']).is_empty();
    while out.first().is_some_and(blank) {
        out.remove(0);
    }
    while out.last().is_some_and(blank) {
        out.pop();
    }
    out.join("\n")
}

/// A cursor over tokens, shared by the SDL and document parsers.
pub(crate) struct Cursor {
    toks: Vec<Token>,
    pos: usize,
    end: usize,
}

impl Cursor {
    pub fn new(src: &str) -> Result<Self, Error> {
        let toks = lex(src)?;
        Ok(Self {
            toks,
            pos: 0,
            end: src.len(),
        })
    }

    pub fn done(&self) -> bool {
        self.pos >= self.toks.len()
    }

    pub fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    pub fn at(&self) -> usize {
        self.toks.get(self.pos).map(|t| t.at).unwrap_or(self.end)
    }

    pub fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|t| t.tok.clone());
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    pub fn error(&self, what: &str) -> Error {
        err(self.at(), what)
    }

    pub fn is_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::Punct(q)) if *q == p)
    }

    pub fn is_name(&self, n: &str) -> bool {
        matches!(self.peek(), Some(Tok::Name(m)) if m == n)
    }

    /// Take the punctuator if it is next.
    pub fn eat(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub fn expect(&mut self, p: &str) -> Result<(), Error> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(self.error(&format!("expected '{p}'")))
        }
    }

    pub fn name(&mut self) -> Result<String, Error> {
        match self.peek() {
            Some(Tok::Name(n)) => {
                let n = n.clone();
                self.pos += 1;
                Ok(n)
            }
            _ => Err(self.error("expected a name")),
        }
    }

    /// A description string, when one is next.
    pub fn description(&mut self) -> Option<String> {
        match self.peek() {
            Some(Tok::Str(s)) => {
                let s = s.clone();
                self.pos += 1;
                Some(s)
            }
            _ => None,
        }
    }

    /// A value (constant or with variables), as GraphQL text.
    pub fn value(&mut self, depth: u32) -> Result<String, Error> {
        if depth > 64 {
            return Err(self.error("values nested too deep"));
        }
        match self.next() {
            Some(Tok::Punct("$")) => Ok(format!("${}", self.name()?)),
            Some(Tok::Num(n)) => Ok(n),
            Some(Tok::Str(s)) => Ok(serde_json::Value::String(s).to_string()),
            Some(Tok::Name(n)) => Ok(n),
            Some(Tok::Punct("[")) => {
                let mut items = Vec::new();
                while !self.eat("]") {
                    if self.done() {
                        return Err(self.error("an unterminated list"));
                    }
                    items.push(self.value(depth + 1)?);
                }
                Ok(format!("[{}]", items.join(", ")))
            }
            Some(Tok::Punct("{")) => {
                let mut items = Vec::new();
                while !self.eat("}") {
                    let n = self.name()?;
                    self.expect(":")?;
                    items.push(format!("{n}: {}", self.value(depth + 1)?));
                }
                Ok(format!("{{{}}}", items.join(", ")))
            }
            _ => {
                self.pos = self.pos.saturating_sub(1);
                Err(self.error("expected a value"))
            }
        }
    }

    /// Directives (`@name(args)`), returned by name with whether
    /// `@deprecated` was among them.
    pub fn directives(&mut self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        while self.eat("@") {
            let n = self.name()?;
            if self.eat("(") {
                while !self.eat(")") {
                    self.name()?;
                    self.expect(":")?;
                    self.value(0)?;
                }
            }
            out.push(n);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_strings_and_numbers() {
        let t = lex("query Q($a: [Int!]! = -1.5e3) { f(s: \"x\\u00e9\\n\") ...F } # c").unwrap();
        let toks: Vec<Tok> = t.into_iter().map(|t| t.tok).collect();
        assert!(toks.contains(&Tok::Num("-1.5e3".into())));
        assert!(toks.contains(&Tok::Str("xé\n".into())));
        assert!(toks.contains(&Tok::Punct("...")));
        assert_eq!(toks.last(), Some(&Tok::Punct("}")));
    }

    #[test]
    fn block_strings_lose_their_indentation() {
        let t = lex("\"\"\"\n    Hello,\n      World!\n\n    Yours \\\"\"\"\n  \"\"\"").unwrap();
        assert_eq!(
            t[0].tok,
            Tok::Str("Hello,\n  World!\n\nYours \"\"\"".into())
        );
    }

    #[test]
    fn errors_name_the_byte() {
        let e = lex("{ a \"open").unwrap_err();
        assert!(e.message.contains("byte 4"), "{}", e.message);
        assert!(lex("{ a . }").is_err());
        assert!(lex("{ a ~ }").is_err());
    }
}
