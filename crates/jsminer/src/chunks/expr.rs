//! The file name function of a webpack runtime, as an expression that can
//! be worked out for a chunk id: strings, templates, `+`, `||`, `?:`,
//! `===` and lookups in object literals. Anything else (a call, another
//! variable) makes the function unreadable.

use std::collections::{BTreeSet, HashMap};

use crate::lex;

/// Nesting allowed in one function.
const MAX_DEPTH: usize = 60;
/// Most ids taken from one function.
const MAX_IDS: usize = 20_000;

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Text(String),
    /// The function's parameter: the chunk id.
    Id,
    /// `r.p`: the public path, which the caller puts in front.
    Public,
    /// `r.h()` or `r.h().slice(0,8)`: the hash of the build.
    Hash(usize),
    Undefined,
    Join(Vec<Expr>),
    Or(Vec<Expr>),
    Equal(Box<Expr>, Box<Expr>, bool),
    /// The value of the first test that holds, else the last one.
    If(Vec<(Expr, Expr)>, Box<Expr>),
    Lookup(HashMap<String, Expr>, Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Text(String),
    Bool(bool),
    Undefined,
}

impl Value {
    fn holds(&self) -> bool {
        match self {
            Value::Text(t) => !t.is_empty() && t != "0",
            Value::Bool(b) => *b,
            Value::Undefined => false,
        }
    }
}

/// A file name function.
#[derive(Debug)]
pub(super) struct Function(Expr);

impl Function {
    /// The ids the function names: the keys of its tables and what it
    /// compares its parameter with.
    pub fn ids(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        ids(&self.0, &mut out);
        out
    }

    /// The file name for `id`, without the public path. `None` when the
    /// function gives no name for it.
    pub fn name(&self, id: &str, hash: Option<&str>) -> Option<String> {
        match eval(&self.0, id, hash)? {
            Value::Text(t) if !t.is_empty() => Some(t),
            _ => None,
        }
    }
}

fn ids(e: &Expr, out: &mut BTreeSet<String>) {
    if out.len() >= MAX_IDS {
        return;
    }
    match e {
        Expr::Join(v) | Expr::Or(v) => v.iter().for_each(|e| ids(e, out)),
        Expr::Equal(a, b, _) => match (&**a, &**b) {
            (Expr::Id, Expr::Text(t)) | (Expr::Text(t), Expr::Id) => {
                out.insert(t.clone());
            }
            _ => {}
        },
        Expr::If(tests, last) => {
            for (c, v) in tests {
                ids(c, out);
                ids(v, out);
            }
            ids(last, out);
        }
        Expr::Lookup(map, key) if **key == Expr::Id => out.extend(map.keys().cloned()),
        _ => {}
    }
}

/// `None`: not a name (an undefined part, or a hash that is not known).
fn eval(e: &Expr, id: &str, hash: Option<&str>) -> Option<Value> {
    Some(match e {
        Expr::Text(t) => Value::Text(t.clone()),
        Expr::Id => Value::Text(id.to_string()),
        Expr::Public => Value::Text(String::new()),
        Expr::Hash(n) => {
            let hash = hash?;
            Value::Text(hash.get(..*n).unwrap_or(hash).to_string())
        }
        Expr::Undefined => Value::Undefined,
        Expr::Join(parts) => {
            let mut s = String::new();
            for p in parts {
                match eval(p, id, hash)? {
                    Value::Text(t) => s.push_str(&t),
                    _ => return None,
                }
            }
            Value::Text(s)
        }
        Expr::Or(v) => {
            let mut last = Value::Undefined;
            for e in v {
                last = eval(e, id, hash)?;
                if last.holds() {
                    break;
                }
            }
            last
        }
        Expr::Equal(a, b, same) => Value::Bool((eval(a, id, hash)? == eval(b, id, hash)?) == *same),
        Expr::If(tests, last) => {
            for (c, v) in tests {
                if eval(c, id, hash)?.holds() {
                    return eval(v, id, hash);
                }
            }
            eval(last, id, hash)?
        }
        Expr::Lookup(map, key) => match eval(key, id, hash)? {
            Value::Text(k) => match map.get(&k) {
                Some(v) => eval(v, id, hash)?,
                None => Value::Undefined,
            },
            _ => Value::Undefined,
        },
    })
}

/// A number as JavaScript writes it in a string: minifiers write 1000 as
/// `1e3`.
pub(super) fn number(t: &str) -> Option<String> {
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return Some(t.to_string());
    }
    let n: f64 = t.parse().ok()?;
    (n.fract() == 0.0 && (0.0..9e15).contains(&n)).then(|| format!("{}", n as u64))
}

/// Read the function at the start of `src`: `e=>...`, `(e)=>...` or
/// `function(e){...}`, whose body only returns.
pub(super) fn function(src: &str) -> Option<Function> {
    let mut p = Parser {
        src,
        b: src.as_bytes(),
        at: 0,
        param: "",
        depth: 0,
    };
    let block = if p.word("function") {
        p.name();
        p.eat("(").then_some(())?;
        p.param = p.name()?;
        (p.eat(")") && p.peek() == Some(b'{')).then_some(())?;
        true
    } else {
        let paren = p.eat("(");
        p.param = p.name()?;
        if paren {
            p.eat(")").then_some(())?;
        }
        p.eat("=>").then_some(())?;
        p.peek() == Some(b'{')
    };
    let body = if block {
        p.eat("{");
        p.returns()?
    } else {
        p.expr()?
    };
    Some(Function(body))
}

struct Parser<'a> {
    src: &'a str,
    b: &'a [u8],
    at: usize,
    param: &'a str,
    depth: usize,
}

fn choose(tests: Vec<(Expr, Expr)>, last: Expr) -> Expr {
    if tests.is_empty() {
        return last;
    }
    Expr::If(tests, Box::new(last))
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

impl<'a> Parser<'a> {
    fn space(&mut self) {
        loop {
            let rest = &self.b[self.at..];
            if rest.first().is_some_and(u8::is_ascii_whitespace) {
                self.at += 1;
            } else if rest.starts_with(b"//") {
                self.at += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            } else if rest.starts_with(b"/*") {
                self.at = lex::find(self.b, self.at + 2, b"*/").map_or(self.b.len(), |i| i + 2);
            } else {
                return;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.space();
        self.b.get(self.at).copied()
    }

    fn eat(&mut self, s: &str) -> bool {
        self.space();
        let yes = self.b[self.at..].starts_with(s.as_bytes());
        if yes {
            self.at += s.len();
        }
        yes
    }

    fn word(&mut self, w: &str) -> bool {
        self.space();
        let rest = &self.b[self.at..];
        let yes =
            rest.starts_with(w.as_bytes()) && !rest.get(w.len()).copied().is_some_and(word_byte);
        if yes {
            self.at += w.len();
        }
        yes
    }

    fn name(&mut self) -> Option<&'a str> {
        self.space();
        let start = self.at;
        while self.b.get(self.at).copied().is_some_and(word_byte) {
            self.at += 1;
        }
        let ok = self.at > start && !self.b[start].is_ascii_digit();
        ok.then(|| &self.src[start..self.at])
    }

    /// `if(c)return a;return b`
    fn returns(&mut self) -> Option<Expr> {
        let mut tests = Vec::new();
        loop {
            if self.word("if") {
                self.eat("(").then_some(())?;
                let test = self.expr()?;
                self.eat(")").then_some(())?;
                let block = self.eat("{");
                self.word("return").then_some(())?;
                let value = self.expr()?;
                self.eat(";");
                if block {
                    self.eat("}").then_some(())?;
                }
                tests.push((test, value));
            } else if self.word("return") {
                let last = self.expr()?;
                return Some(choose(tests, last));
            } else {
                return None;
            }
        }
    }

    fn expr(&mut self) -> Option<Expr> {
        self.depth += 1;
        (self.depth <= MAX_DEPTH).then_some(())?;
        // `a?b:c?d:e` is a list, not a nesting.
        let mut tests = Vec::new();
        let last = loop {
            let test = self.or()?;
            if self.peek() != Some(b'?') {
                break test;
            }
            self.at += 1;
            let value = self.expr()?;
            self.eat(":").then_some(())?;
            tests.push((test, value));
        };
        self.depth -= 1;
        Some(choose(tests, last))
    }

    fn or(&mut self) -> Option<Expr> {
        let mut parts = vec![self.equal()?];
        while self.eat("||") || self.eat("??") {
            parts.push(self.equal()?);
        }
        if parts.len() == 1 {
            return parts.pop();
        }
        Some(Expr::Or(parts))
    }

    fn equal(&mut self) -> Option<Expr> {
        let a = self.join()?;
        let same = if self.eat("===") || self.eat("==") {
            true
        } else if self.eat("!==") || self.eat("!=") {
            false
        } else {
            return Some(a);
        };
        Some(Expr::Equal(Box::new(a), Box::new(self.join()?), same))
    }

    fn join(&mut self) -> Option<Expr> {
        let first = self.value()?;
        let mut parts = vec![first];
        while self.peek() == Some(b'+') {
            self.at += 1;
            parts.push(self.value()?);
        }
        if parts.len() == 1 {
            return parts.pop();
        }
        Some(Expr::Join(parts))
    }

    fn value(&mut self) -> Option<Expr> {
        let mut e = match self.peek()? {
            b'"' | b'\'' => Expr::Text(self.string()?),
            b'`' => self.template()?,
            b'(' => {
                self.at += 1;
                let e = self.expr()?;
                self.eat(")").then_some(())?;
                e
            }
            b'{' => return self.table(),
            c if c.is_ascii_digit() => Expr::Text(self.digits()?),
            _ => match self.name()? {
                n if n == self.param => Expr::Id,
                "undefined" => Expr::Undefined,
                "String" => {
                    self.eat("(").then_some(())?;
                    let e = self.expr()?;
                    self.eat(")").then_some(())?;
                    e
                }
                _ => {
                    self.eat(".").then_some(())?;
                    match self.name()? {
                        "p" => Expr::Public,
                        "h" => {
                            (self.eat("(") && self.eat(")")).then_some(())?;
                            let mut n = usize::MAX;
                            if self.eat(".") {
                                let cut = self.word("slice") && self.eat("(");
                                (cut && self.digits()? == "0" && self.eat(",")).then_some(())?;
                                n = self.digits()?.parse().ok()?;
                                self.eat(")").then_some(())?;
                            }
                            Expr::Hash(n)
                        }
                        _ => return None,
                    }
                }
            },
        };
        // A table in parentheses is looked up from the outside.
        if let Expr::Lookup(map, key) = &e
            && **key == Expr::Undefined
        {
            let map = map.clone();
            e = self.lookup(map)?;
        }
        Some(e)
    }

    fn digits(&mut self) -> Option<String> {
        self.space();
        let start = self.at;
        while self.b.get(self.at).copied().is_some_and(word_byte) {
            self.at += 1;
        }
        number(&self.src[start..self.at])
    }

    fn string(&mut self) -> Option<String> {
        let start = self.at;
        let quote = self.b[start];
        let mut i = start + 1;
        while *self.b.get(i)? != quote {
            i += if self.b[i] == b'\\' { 2 } else { 1 };
        }
        self.at = i + 1;
        let raw = self.src.get(start..=i)?;
        if !raw.contains('\\') {
            return Some(raw[1..raw.len() - 1].to_string());
        }
        lex::lex(raw, 2).tokens.pop().map(|t| t.value)
    }

    fn template(&mut self) -> Option<Expr> {
        self.at += 1;
        let mut parts = vec![Expr::Text(String::new())];
        let mut from = self.at;
        loop {
            match *self.b.get(self.at)? {
                b'`' => {
                    parts.push(Expr::Text(self.src.get(from..self.at)?.to_string()));
                    self.at += 1;
                    return Some(Expr::Join(parts));
                }
                b'\\' => return None,
                b'$' if self.b.get(self.at + 1) == Some(&b'{') => {
                    parts.push(Expr::Text(self.src.get(from..self.at)?.to_string()));
                    self.at += 2;
                    parts.push(self.expr()?);
                    self.eat("}").then_some(())?;
                    from = self.at;
                }
                _ => self.at += 1,
            }
        }
    }

    /// `{12:"ab","admin":"cd"}[e]`; in parentheses the lookup follows them.
    fn table(&mut self) -> Option<Expr> {
        self.at += 1;
        let mut map = HashMap::new();
        while !self.eat("}") {
            let key = match self.peek()? {
                b'"' | b'\'' => self.string()?,
                c if c.is_ascii_digit() => self.digits()?,
                _ => self.name()?.to_string(),
            };
            self.eat(":").then_some(())?;
            let value = self.expr()?;
            map.insert(key, value);
            if !self.eat(",") {
                self.eat("}").then_some(())?;
                break;
            }
        }
        if self.peek() == Some(b'[') {
            return self.lookup(map);
        }
        Some(Expr::Lookup(map, Box::new(Expr::Undefined)))
    }

    fn lookup(&mut self, map: HashMap<String, Expr>) -> Option<Expr> {
        self.eat("[").then_some(())?;
        let key = self.expr()?;
        self.eat("]").then_some(())?;
        Some(Expr::Lookup(map, Box::new(key)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(src: &str) -> Vec<(String, String)> {
        let f = function(src).unwrap_or_else(|| panic!("not read: {src}"));
        f.ids()
            .into_iter()
            .filter_map(|id| f.name(&id, Some("full")).map(|n| (id, n)))
            .collect()
    }

    #[test]
    fn name_functions_are_worked_out_for_the_ids_they_name() {
        for src in [
            r#"e=>"js/"+({1:"admin"}[e]||e)+"."+{1:"aa",1e3:"bb"}[e]+".js",r.o=1"#,
            r#"function(e){return i.p+"js/"+({1:"admin"}[e]||e)+"."+{1:"aa",1e3:"bb"}[e]+".js"}(e)"#,
            r#"e=>`js/${1===e?"admin":e}.${({1:"aa",1000:"bb"})[e]}.js`"#,
            "(chunkId) => {\n // return url\n if (chunkId === 1) return \"js/admin.aa.js\";\n\
             return \"js/\" + chunkId + \".\" + {\"1000\":\"bb\"}[chunkId] + \".js\"; }",
            r#"e=>1===e?"js/admin.aa.js":1e3===e?"js/1000.bb.js":void 0"#
                .replace("void 0", "undefined")
                .as_str(),
        ] {
            assert_eq!(
                names(src),
                [
                    ("1".to_string(), "js/admin.aa.js".to_string()),
                    ("1000".to_string(), "js/1000.bb.js".to_string())
                ],
                "{src}"
            );
        }
    }

    #[test]
    fn what_is_not_understood_gives_nothing() {
        for src in [
            "e=>f(e)+\".js\"",
            "e=>{var t=1;return t+\".js\"}",
            "(e,t)=>e+\".js\"",
            "e=>e+",
            "e=>{",
            "function(){return 1}",
            "\"x.js\"",
            "e=>`a\\n${e}`",
            "é=>é",
            "",
        ] {
            assert!(function(src).is_none(), "{src}");
        }
        let f = function("e=>e+\".\"+{1:\"a\"}[e]+\".js\"").unwrap();
        assert_eq!(f.name("2", None), None, "an id without a hash has no file");
        let f = function("e=>e+\".\"+r.h()+\".js\"").unwrap();
        assert_eq!(f.name("2", None), None);
        assert_eq!(f.name("2", Some("ab")).as_deref(), Some("2.ab.js"));
        let f = function("e=>e+\".\"+r.h().slice(0,3)+\".js\"").unwrap();
        assert_eq!(f.name("2", Some("abcdef")).as_deref(), Some("2.abc.js"));
        assert_eq!(f.name("2", Some("ab")).as_deref(), Some("2.ab.js"));
    }

    #[test]
    fn hostile_nesting_is_refused() {
        assert!(function(&format!("e=>{}e{}", "(".repeat(9_999), ")".repeat(9_999))).is_none());
        assert!(function(&format!("e=>{}", "{a:".repeat(9_999))).is_none());
        assert!(function(&format!("e=>{}e", "e?".repeat(9_999))).is_none());
        // Long but flat is fine.
        for part in ["e===0?1:", "0||", "\"\"+"] {
            let f = function(&format!("e=>{}e", part.repeat(100_000))).unwrap();
            assert_eq!(f.name("7", None).as_deref(), Some("7"), "{part}");
        }
    }
}
