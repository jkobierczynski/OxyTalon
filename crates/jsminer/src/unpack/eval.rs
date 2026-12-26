//! Works out expressions that are constant, over the token stream. No
//! script runs: there are literals, operators, a few string functions,
//! constants, functions that only return an expression, and the string
//! decoders that [`super::strings`] recognised. Anything else has no value.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use crate::Cx;
use crate::lex::Kind;

use super::scope::{Decl, Scopes};
use super::strings::{Decoder, Table};
use super::syntax::{Range, expr_end, items, parameters, step};

/// Deepest nesting of calls, constants and operators.
const MAX_DEPTH: u32 = 120;
/// Most tokens looked at for one script.
const MAX_TOTAL: u64 = 40_000_000;
/// Longest function that is worked out.
const MAX_BODY: usize = 2_000;
/// Most tokens looked at for one expression.
const MAX_STEPS: u32 = 20_000;
/// Longest string made.
const MAX_STRING: usize = 1 << 20;

/// A value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Number(f64),
    Text(Rc<str>),
    Bool(bool),
    Undefined,
    Null,
    List(Rc<Vec<Value>>),
    /// The object literal of a binding.
    Object(u32),
    /// The function of a binding.
    Function(u32),
    /// The function that starts at a token.
    Closure(usize),
    Decoder(usize),
    Table(usize),
    /// `window`, `self` and friends.
    Global,
    /// A function of the language.
    Builtin(&'static str),
}

const BUILTINS: &[&str] = &[
    "parseInt",
    "parseFloat",
    "Number",
    "String",
    "atob",
    "unescape",
    "decodeURIComponent",
    "decodeURI",
];

/// What a decoder (its number) gave for an index and a key.
type Decoded = HashMap<(usize, usize, String), Option<Rc<str>>>;

/// What expressions are worked out against.
pub(crate) struct Evaluator<'a, 'b> {
    pub cx: &'b Cx<'a>,
    pub scopes: &'b Scopes<'a>,
    pub tables: Vec<Table>,
    pub decoders: Vec<Decoder>,
    /// The function that hands out a table.
    pub table_of: HashMap<u32, usize>,
    pub decoder_of: HashMap<u32, usize>,
    /// Properties of constant objects: the tokens of each value.
    objects: HashMap<u32, HashMap<String, Range>>,
    frames: RefCell<Vec<HashMap<u32, Option<Value>>>>,
    constants: RefCell<HashMap<u32, Option<Value>>>,
    decoded: RefCell<Decoded>,
    steps: Cell<u32>,
    total: Cell<u64>,
    depth: Cell<u32>,
    /// A decoder gave a string since this was reset.
    used: Cell<bool>,
}

impl<'a, 'b> Evaluator<'a, 'b> {
    pub fn new(cx: &'b Cx<'a>, scopes: &'b Scopes<'a>) -> Self {
        Evaluator {
            cx,
            scopes,
            tables: Vec::new(),
            decoders: Vec::new(),
            table_of: HashMap::new(),
            decoder_of: HashMap::new(),
            objects: HashMap::new(),
            frames: RefCell::new(Vec::new()),
            constants: RefCell::new(HashMap::new()),
            decoded: RefCell::new(HashMap::new()),
            steps: Cell::new(0),
            total: Cell::new(0),
            depth: Cell::new(0),
            used: Cell::new(false),
        }
    }

    /// Read the properties of every object that is never replaced:
    /// those of its literal and those set once afterwards.
    pub fn read_objects(&mut self) {
        let cx = self.cx;
        let mut objects: HashMap<u32, HashMap<String, Range>> = HashMap::new();
        let mut twice: Vec<(u32, String)> = Vec::new();
        for (id, b) in self.scopes.bindings.iter().enumerate() {
            let Some(init) = b.init else { continue };
            if b.writes > 0 || !cx.is(init.0, "{") || step(cx, init.0) != init.1 {
                continue;
            }
            let mut map = HashMap::new();
            for (key, _, value) in cx.object_keys(init.0) {
                if value.0 < value.1 && map.insert(key.clone(), value).is_some() {
                    twice.push((id as u32, key));
                }
            }
            objects.insert(id as u32, map);
        }
        for i in 0..cx.len() {
            // `name.key = value` and `name["key"] = value`.
            let (key, equals) = if cx.is(i + 1, ".") && cx.is(i + 3, "=") {
                (cx.text(i + 2).to_string(), i + 3)
            } else if cx.is(i + 1, "[") && cx.is(i + 3, "]") && cx.is(i + 4, "=") {
                match cx.literal(i + 2) {
                    Some(k) => (k.to_string(), i + 4),
                    None => continue,
                }
            } else {
                continue;
            };
            let Some(b) = self.scopes.resolve(cx, i) else {
                continue;
            };
            if let Some(map) = objects.get_mut(&b) {
                let value = (equals + 1, expr_end(cx, equals + 1, cx.len()));
                if map.insert(key.clone(), value).is_some() {
                    twice.push((b, key));
                }
            }
        }
        for (b, key) in twice {
            if let Some(map) = objects.get_mut(&b) {
                map.remove(&key);
            }
        }
        self.objects = objects;
    }

    /// Forget what was worked out with the tables as they were.
    pub fn tables_changed(&self) {
        self.constants.borrow_mut().clear();
    }

    /// The value of the expression that the tokens `range` are.
    pub fn eval(&self, range: Range) -> Option<Value> {
        self.steps.set(0);
        self.expression(range)
    }

    /// The value of `range` with one name standing for `value`.
    pub fn eval_with(&self, range: Range, name: u32, value: Value) -> Option<Value> {
        self.frames
            .borrow_mut()
            .push(HashMap::from([(name, Some(value))]));
        let v = self.eval(range);
        self.frames.borrow_mut().pop();
        v
    }

    /// The value of the name at `i` with the calls and properties that
    /// follow it until there is a string, where that ends, and whether a
    /// decoder had a part in it.
    pub fn eval_use(&self, i: usize) -> Option<(Value, usize, bool)> {
        self.steps.set(0);
        self.used.set(false);
        let mut p = Parser {
            e: self,
            at: i,
            end: self.cx.len(),
        };
        let mut v = p.primary()?;
        while !matches!(v, Value::Text(_)) {
            if !(p.is("(") || p.is("[") || p.is(".")) {
                return None;
            }
            v = p.postfix(v)?;
        }
        (p.at > i + 1).then_some((v, p.at, self.used.get()))
    }

    fn expression(&self, range: Range) -> Option<Value> {
        let mut p = Parser {
            e: self,
            at: range.0,
            end: range.1,
        };
        p.binary(0).filter(|_| p.at == range.1)
    }

    /// Count one more level of nesting for the time of `f`.
    fn nested(&self, f: impl FnOnce() -> Option<Value>) -> Option<Value> {
        if self.depth.get() >= MAX_DEPTH {
            return None;
        }
        self.depth.set(self.depth.get() + 1);
        let v = f();
        self.depth.set(self.depth.get() - 1);
        v
    }

    /// The value of a binding.
    pub fn binding(&self, b: u32) -> Option<Value> {
        for frame in self.frames.borrow().iter().rev() {
            if let Some(v) = frame.get(&b) {
                return v.clone();
            }
        }
        if let Some(&t) = self.table_of.get(&b) {
            return Some(Value::Table(t));
        }
        if let Some(&d) = self.decoder_of.get(&b) {
            return Some(Value::Decoder(d));
        }
        let known = self.scopes.bindings.get(b as usize)?;
        if known.writes > 0 || !matches!(known.decl, Decl::Variable | Decl::Function) {
            return None;
        }
        if known.function.is_some() {
            return Some(Value::Function(b));
        }
        let init = known.init?;
        if self.objects.contains_key(&b) {
            return Some(Value::Object(b));
        }
        // Inside a call a constant may depend on the arguments.
        let keep = self.frames.borrow().is_empty();
        if keep && let Some(v) = self.constants.borrow().get(&b) {
            return v.clone();
        }
        let v = self.expression(init);
        if keep {
            self.constants.borrow_mut().insert(b, v.clone());
        }
        v
    }

    /// The value of an object's property.
    fn property(&self, object: u32, key: &str) -> Option<Value> {
        let range = *self.objects.get(&object)?.get(key)?;
        if let Some(f) = super::syntax::function_at(self.cx, range.0)
            && f.end == range.1
        {
            return Some(Value::Closure(range.0));
        }
        self.expression(range)
    }

    fn call(&self, function: Value, args: Vec<Option<Value>>) -> Option<Value> {
        let cx = self.cx;
        match function {
            Value::Decoder(d) => {
                let index = to_number(args.first()?.as_ref()?)?;
                let key = match args.get(1) {
                    Some(Some(Value::Text(t))) => t.to_string(),
                    _ => String::new(),
                };
                self.decode(d, index, &key).map(Value::Text)
            }
            Value::Table(t) => Some(Value::Table(t)),
            Value::Builtin(name) => builtin(name, args.first()?.as_ref()?, args.get(1)),
            Value::Function(_) | Value::Closure(_) => {
                let f = match function {
                    Value::Function(b) => self.scopes.bindings[b as usize].function?,
                    Value::Closure(at) => super::syntax::function_at(cx, at)?,
                    _ => return None,
                };
                let result = returned(cx, f.body, f.block)?;
                let mut frame = HashMap::new();
                for (n, name) in parameters(cx, f.params).into_iter().enumerate() {
                    if let Some(b) = name.and_then(|t| self.scopes.resolve(cx, t)) {
                        let v = args.get(n).cloned().unwrap_or(Some(Value::Undefined));
                        frame.insert(b, v);
                    }
                }
                self.frames.borrow_mut().push(frame);
                let v = self.expression(result);
                self.frames.borrow_mut().pop();
                v
            }
            _ => None,
        }
    }

    /// The string a decoder gives for `index` and `key`.
    fn decode(&self, d: usize, index: f64, key: &str) -> Option<Rc<str>> {
        let decoder = &self.decoders[d];
        self.used.set(true);
        let table = &self.tables[decoder.table];
        if table.broken {
            return None;
        }
        let index = index + decoder.offset;
        if index < 0.0 || index.fract() != 0.0 || index >= table.strings.len() as f64 {
            return None;
        }
        let at = (index as usize + table.rotation) % table.strings.len();
        let id = (d, at, key.to_string());
        if let Some(v) = self.decoded.borrow().get(&id) {
            return v.clone();
        }
        let v = decoder.code.decode(&table.strings[at], key).map(Rc::from);
        self.decoded.borrow_mut().insert(id, v.clone());
        v
    }
}

/// The expression a function returns, when it does nothing before but
/// declare constants and functions.
pub(crate) fn returned(cx: &Cx<'_>, body: Range, block: bool) -> Option<Range> {
    if !block {
        return Some(body);
    }
    if body.1 - body.0 > MAX_BODY {
        return None;
    }
    let mut i = body.0;
    while i < body.1 {
        match cx.text(i) {
            ";" => i += 1,
            "var" | "let" | "const" => {
                while i < body.1 && !cx.is(i, ";") {
                    i = step(cx, i);
                }
            }
            "function" => i = super::syntax::function_at(cx, i)?.end,
            "return" => {
                let end = expr_end(cx, i + 1, body.1);
                return (end > i + 1).then_some((i + 1, end));
            }
            _ => return None,
        }
    }
    None
}

struct Parser<'a, 'b, 'c> {
    e: &'c Evaluator<'a, 'b>,
    at: usize,
    end: usize,
}

impl Parser<'_, '_, '_> {
    fn is(&self, p: &str) -> bool {
        self.at < self.end && self.e.cx.is(self.at, p)
    }

    fn binary(&mut self, least: u8) -> Option<Value> {
        let e = self.e;
        e.nested(|| self.operators(least))
    }

    fn operators(&mut self, least: u8) -> Option<Value> {
        let mut left = self.unary()?;
        while self.at < self.end && self.e.cx.kind(self.at) == Some(Kind::Punct) {
            let op = self.e.cx.text(self.at);
            let Some(level) = precedence(op) else { break };
            if level < least {
                break;
            }
            self.at += 1;
            let right = self.binary(if op == "**" { level } else { level + 1 })?;
            left = operate(op, &left, &right)?;
        }
        Some(left)
    }

    fn unary(&mut self) -> Option<Value> {
        let (steps, total) = (&self.e.steps, &self.e.total);
        steps.set(steps.get() + 1);
        total.set(total.get() + 1);
        if self.at >= self.end || steps.get() > MAX_STEPS || total.get() > MAX_TOTAL {
            return None;
        }
        let cx = self.e.cx;
        let op = cx.text(self.at);
        let kind = cx.kind(self.at);
        if kind == Some(Kind::Punct) && matches!(op, "-" | "+" | "!" | "~")
            || kind == Some(Kind::Ident) && op == "void"
        {
            self.at += 1;
            let e = self.e;
            let v = e.nested(|| self.unary())?;
            return Some(match op {
                "-" => Value::Number(-to_number(&v)?),
                "+" => Value::Number(to_number(&v)?),
                "~" => Value::Number(f64::from(!to_int(to_number(&v)?))),
                "!" => Value::Bool(!truthy(&v)),
                _ => Value::Undefined,
            });
        }
        let mut v = self.primary()?;
        while self.is(".") || self.is("[") || self.is("(") {
            v = self.postfix(v)?;
        }
        Some(v)
    }

    fn primary(&mut self) -> Option<Value> {
        let cx = self.e.cx;
        let i = self.at;
        let v = match cx.kind(i)? {
            Kind::Num => Value::Number(number(cx.text(i))?),
            Kind::Str => Value::Text(Rc::from(cx.tok(i).value.as_str())),
            Kind::Template if step(cx, i) == i + 1 => {
                Value::Text(Rc::from(cx.tok(i).value.as_str()))
            }
            Kind::Punct if self.is("(") => {
                let close = cx.close(i)?;
                self.at = close + 1;
                return self.e.expression((i + 1, close));
            }
            Kind::Punct if self.is("[") => {
                let close = cx.close(i)?;
                self.at = close + 1;
                let mut list = Vec::new();
                for r in items(cx, i) {
                    list.push(self.e.expression(r)?);
                }
                return Some(Value::List(Rc::new(list)));
            }
            Kind::Ident => match self.e.scopes.resolve(cx, i) {
                Some(b) => self.e.binding(b)?,
                None => match cx.text(i) {
                    "undefined" => Value::Undefined,
                    "null" => Value::Null,
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    "NaN" => Value::Number(f64::NAN),
                    "Infinity" => Value::Number(f64::INFINITY),
                    "window" | "self" | "globalThis" | "top" => Value::Global,
                    name => Value::Builtin(BUILTINS.iter().find(|b| **b == name)?),
                },
            },
            _ => return None,
        };
        self.at = i + 1;
        Some(v)
    }

    /// One property or call after `v`.
    fn postfix(&mut self, v: Value) -> Option<Value> {
        let cx = self.e.cx;
        if self.is("(") {
            let args = self.arguments()?;
            return self.e.call(v, args);
        }
        let key = if self.is(".") {
            self.at += 2;
            Value::Text(Rc::from(cx.text(self.at - 1)))
        } else if self.is("[") {
            let close = cx.close(self.at)?;
            let key = self.e.expression((self.at + 1, close))?;
            self.at = close + 1;
            key
        } else {
            return Some(v);
        };
        match &v {
            Value::Object(b) => return self.e.property(*b, &to_text(&key)?),
            Value::Global => {
                let name = to_text(&key)?;
                return BUILTINS
                    .iter()
                    .find(|b| **b == name)
                    .map(|b| Value::Builtin(b));
            }
            Value::Table(t) => {
                let table = &self.e.tables[*t];
                let at = to_number(&key)?;
                if at < 0.0 || at.fract() != 0.0 || at >= table.strings.len() as f64 {
                    return None;
                }
                let at = (at as usize + table.rotation) % table.strings.len();
                return Some(Value::Text(Rc::from(table.strings[at].as_str())));
            }
            _ => {}
        }
        if let (Value::Number(n), Value::List(l)) = (&key, &v) {
            return l.get(*n as usize).cloned();
        }
        let name = to_text(&key)?;
        if self.is("(") {
            let args: Option<Vec<Value>> = self.arguments()?.into_iter().collect();
            return method(&v, &name, &args?);
        }
        match (&v, name.as_str()) {
            (Value::Text(t), "length") => Some(Value::Number(t.encode_utf16().count() as f64)),
            (Value::List(l), "length") => Some(Value::Number(l.len() as f64)),
            _ => None,
        }
    }

    /// The arguments of the call at `(`; one without a value is `None`.
    fn arguments(&mut self) -> Option<Vec<Option<Value>>> {
        let cx = self.e.cx;
        let open = self.at;
        self.at = cx.close(open)? + 1;
        Some(
            items(cx, open)
                .into_iter()
                .map(|r| self.e.expression(r))
                .collect(),
        )
    }
}

fn precedence(op: &str) -> Option<u8> {
    Some(match op {
        "|" => 1,
        "^" => 2,
        "&" => 3,
        "==" | "!=" | "===" | "!==" => 4,
        "<" | ">" | "<=" | ">=" => 5,
        "<<" | ">>" | ">>>" => 6,
        "+" | "-" => 7,
        "*" | "/" | "%" => 8,
        "**" => 9,
        _ => return None,
    })
}

fn operate(op: &str, a: &Value, b: &Value) -> Option<Value> {
    if op == "+" && !(is_plain_number(a) && is_plain_number(b)) {
        let (a, b) = (to_text(a)?, to_text(b)?);
        if a.len() + b.len() > MAX_STRING {
            return None;
        }
        return Some(Value::Text(Rc::from(a + &b)));
    }
    if matches!(op, "===" | "!==" | "==" | "!=") {
        let same = match (a, b) {
            (Value::Number(x), Value::Number(y)) => x == y,
            (Value::Text(x), Value::Text(y)) => x == y,
            (Value::Bool(x), Value::Bool(y)) => x == y,
            _ => return None,
        };
        return Some(Value::Bool(same == op.starts_with('=')));
    }
    let (x, y) = (to_number(a)?, to_number(b)?);
    let shift = (to_int(y) & 31) as u32;
    Some(match op {
        "<" => Value::Bool(x < y),
        ">" => Value::Bool(x > y),
        "<=" => Value::Bool(x <= y),
        ">=" => Value::Bool(x >= y),
        _ => Value::Number(match op {
            "+" => x + y,
            "-" => x - y,
            "*" => x * y,
            "/" => x / y,
            "%" => x % y,
            "**" => x.powf(y),
            "|" => f64::from(to_int(x) | to_int(y)),
            "&" => f64::from(to_int(x) & to_int(y)),
            "^" => f64::from(to_int(x) ^ to_int(y)),
            "<<" => f64::from(to_int(x) << shift),
            ">>" => f64::from(to_int(x) >> shift),
            ">>>" => f64::from((to_int(x) as u32) >> shift),
            _ => return None,
        }),
    })
}

fn is_plain_number(v: &Value) -> bool {
    matches!(
        v,
        Value::Number(_) | Value::Bool(_) | Value::Undefined | Value::Null
    )
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Number(n) => *n != 0.0 && !n.is_nan(),
        Value::Text(t) => !t.is_empty(),
        Value::Bool(b) => *b,
        Value::Undefined | Value::Null => false,
        _ => true,
    }
}

/// JavaScript's `ToInt32`.
fn to_int(n: f64) -> i32 {
    if !n.is_finite() {
        return 0;
    }
    n.trunc().rem_euclid(4_294_967_296.0) as u32 as i32
}

fn to_number(v: &Value) -> Option<f64> {
    Some(match v {
        Value::Number(n) => *n,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Null => 0.0,
        Value::Undefined => f64::NAN,
        Value::Text(t) => {
            let t = t.trim();
            if t.is_empty() {
                0.0
            } else {
                number(t).or_else(|| t.parse().ok()).unwrap_or(f64::NAN)
            }
        }
        Value::List(l) if l.is_empty() => 0.0,
        _ => return None,
    })
}

fn to_text(v: &Value) -> Option<String> {
    Some(match v {
        Value::Text(t) => t.to_string(),
        Value::Number(n) => number_text(*n),
        Value::Bool(b) => b.to_string(),
        Value::Undefined => "undefined".into(),
        Value::Null => "null".into(),
        Value::List(l) => l
            .iter()
            .map(|v| match v {
                Value::Undefined | Value::Null => Some(String::new()),
                v => to_text(v),
            })
            .collect::<Option<Vec<_>>>()?
            .join(","),
        _ => return None,
    })
}

/// A number as JavaScript writes it (without exponents for big ones).
pub(crate) fn number_text(n: f64) -> String {
    if n.is_nan() {
        "NaN".into()
    } else if n.is_infinite() {
        if n > 0.0 { "Infinity" } else { "-Infinity" }.into()
    } else if n == 0.0 {
        "0".into()
    } else {
        format!("{n}")
    }
}

/// The value of a number literal.
pub(crate) fn number(s: &str) -> Option<f64> {
    let s = s.replace('_', "");
    let radix = |digits: &str, r: u32| u64::from_str_radix(digits, r).ok().map(|n| n as f64);
    match s.get(..2) {
        Some("0x" | "0X") => radix(&s[2..], 16),
        Some("0b" | "0B") => radix(&s[2..], 2),
        Some("0o" | "0O") => radix(&s[2..], 8),
        _ if s
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) =>
        {
            s.parse().ok()
        }
        _ => None,
    }
}

fn builtin(name: &str, v: &Value, second: Option<&Option<Value>>) -> Option<Value> {
    if name == "Number" {
        return to_number(v).map(Value::Number);
    }
    let text = to_text(v)?;
    Some(match name {
        "parseInt" => {
            let radix = match second {
                Some(r) => to_int(to_number(r.as_ref()?)?),
                None => 0,
            };
            Value::Number(parse_int(&text, radix)?)
        }
        "parseFloat" => {
            let t = text.trim_start();
            let len = t
                .bytes()
                .take_while(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-'))
                .count();
            Value::Number(t[..len].parse().unwrap_or(f64::NAN))
        }
        "String" => Value::Text(Rc::from(text)),
        "atob" => Value::Text(Rc::from(super::strings::atob(&text)?)),
        "unescape" => Value::Text(Rc::from(unescape(&text))),
        "decodeURIComponent" | "decodeURI" => Value::Text(Rc::from(percent_decode(&text)?)),
        _ => return None,
    })
}

/// `parseInt`: the digits a text starts with.
fn parse_int(s: &str, radix: i32) -> Option<f64> {
    let s = s.trim_start();
    let (negative, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let hex = s.starts_with("0x") || s.starts_with("0X");
    let (radix, s) = match radix {
        0 if hex => (16, &s[2..]),
        16 if hex => (16, &s[2..]),
        0 => (10, s),
        2..=36 => (radix as u32, s),
        _ => return None,
    };
    let mut n = 0.0;
    let mut any = false;
    for d in s.chars().map_while(|c| c.to_digit(radix)) {
        n = n * f64::from(radix) + f64::from(d);
        any = true;
    }
    Some(if !any {
        f64::NAN
    } else if negative {
        -n
    } else {
        n
    })
}

pub(crate) fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The old `unescape`: `%41` and `%u0041`.
fn unescape(s: &str) -> String {
    let mut units = Vec::new();
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        let hex = |from: usize, to: usize| {
            rest.get(from..to)
                .and_then(|h| u16::from_str_radix(h, 16).ok())
        };
        if c == '%' {
            if rest[1..].starts_with('u')
                && let Some(v) = hex(2, 6)
            {
                units.push(v);
                rest = &rest[6..];
                continue;
            }
            if let Some(v) = hex(1, 3) {
                units.push(v);
                rest = &rest[3..];
                continue;
            }
        }
        units.extend(c.encode_utf16(&mut [0; 2]).iter());
        rest = &rest[c.len_utf8()..];
    }
    String::from_utf16_lossy(&units)
}

/// A method of a string or a list.
fn method(v: &Value, name: &str, args: &[Value]) -> Option<Value> {
    if let (Value::Builtin("String"), "fromCharCode") = (v, name) {
        let units: Option<Vec<u16>> = args
            .iter()
            .map(|a| to_number(a).map(|n| to_int(n) as u16))
            .collect();
        return Some(Value::Text(Rc::from(String::from_utf16_lossy(&units?))));
    }
    let text = |s: String| Some(Value::Text(Rc::from(s)));
    match v {
        Value::Text(t) => {
            let first = args.first();
            match name {
                "split" => {
                    let by = match first? {
                        Value::Text(s) => s,
                        _ => return None,
                    };
                    let parts: Vec<Value> = if by.is_empty() {
                        t.chars()
                            .map(|c| Value::Text(Rc::from(c.to_string())))
                            .collect()
                    } else {
                        t.split(&**by).map(|p| Value::Text(Rc::from(p))).collect()
                    };
                    Some(Value::List(Rc::new(parts)))
                }
                "toString" | "trim" if args.is_empty() => {
                    text(if name == "trim" { t.trim() } else { t }.to_string())
                }
                "toLowerCase" => text(t.to_lowercase()),
                "toUpperCase" => text(t.to_uppercase()),
                "concat" => {
                    let mut out = t.to_string();
                    for a in args {
                        out.push_str(&to_text(a)?);
                    }
                    (out.len() <= MAX_STRING).then(|| text(out))?
                }
                "charAt" | "charCodeAt" | "slice" | "substring" | "substr" => {
                    let units: Vec<u16> = t.encode_utf16().collect();
                    let len = units.len() as f64;
                    let number = |n: usize, or: f64| match args.get(n) {
                        Some(a) => to_number(a).map(|v| if v.is_nan() { 0.0 } else { v.trunc() }),
                        None => Some(or),
                    };
                    let a = number(0, 0.0)?;
                    let from_end = |v: f64| {
                        if v < 0.0 {
                            (len + v).max(0.0)
                        } else {
                            v.min(len)
                        }
                    };
                    let (from, to) = match name {
                        "charAt" => (a, a + 1.0),
                        "charCodeAt" => {
                            let unit = (a >= 0.0).then(|| units.get(a as usize)).flatten()?;
                            return Some(Value::Number(f64::from(*unit)));
                        }
                        "slice" => (from_end(a), from_end(number(1, len)?)),
                        "substr" => {
                            let from = from_end(a);
                            (from, from + number(1, len)?)
                        }
                        _ => {
                            let (a, b) = (a.clamp(0.0, len), number(1, len)?.clamp(0.0, len));
                            (a.min(b), a.max(b))
                        }
                    };
                    let (from, to) = (from.clamp(0.0, len) as usize, to.clamp(0.0, len) as usize);
                    text(String::from_utf16_lossy(units.get(from..to).unwrap_or(&[])))
                }
                _ => None,
            }
        }
        Value::List(l) => match name {
            "reverse" => Some(Value::List(Rc::new(l.iter().rev().cloned().collect()))),
            "join" => {
                let by = match args.first() {
                    Some(a) => to_text(a)?,
                    None => ",".into(),
                };
                let parts: Option<Vec<String>> = l.iter().map(to_text).collect();
                let out = parts?.join(&by);
                (out.len() <= MAX_STRING).then(|| text(out))?
            }
            _ => None,
        },
        _ => None,
    }
}
