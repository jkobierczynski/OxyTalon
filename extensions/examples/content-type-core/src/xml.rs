//! XML, without a DTD: a document type is stepped over and the entities it
//! declares are not expanded.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::{MAX_DEPTH, MAX_ITEMS, Value, note, room};

const ATTRIBUTE: char = '@';
const TEXT: &str = "#text";
/// The root element of a document made from a value that names none.
const ROOT: &str = "root";
/// An entry of a list that has no name of its own.
const ITEM: &str = "item";

// ---- reading ---------------------------------------------------------------

/// The document as a map with one member, its root element.
pub fn parse(text: &str, notes: &mut Vec<String>) -> Result<Value, String> {
    let mut p = Parser {
        text,
        at: 0,
        items: 0,
        notes,
    };
    p.between()?;
    if p.peek() != Some(b'<') {
        return Err(p.wrong("no root element"));
    }
    let (name, value) = p.element(0)?;
    p.between()?;
    if p.at != text.len() {
        return Err(p.wrong("something after the root element"));
    }
    Ok(Value::Map(vec![(name, value)]))
}

/// The root element's content without its name.
pub fn drop_root(v: Value, notes: &mut Vec<String>) -> Value {
    match v {
        Value::Map(mut m) if m.len() == 1 && matches!(m[0].1, Value::Map(_)) => {
            let (name, inner) = m.remove(0);
            note(notes, &format!("The root element <{name}> was left out."));
            inner
        }
        v => v,
    }
}

struct Parser<'a, 'n> {
    text: &'a str,
    at: usize,
    items: usize,
    notes: &'n mut Vec<String>,
}

impl<'a> Parser<'a, '_> {
    fn wrong(&self, what: &str) -> String {
        format!("the body is not valid XML: {what} at byte {}", self.at)
    }

    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        let rest = self.rest();
        self.at += rest.len()
            - rest
                .trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n'])
                .len();
    }

    /// Up to `end`, which is stepped over.
    fn until(&mut self, end: &str) -> Result<&'a str, String> {
        let rest = self.rest();
        let i = rest
            .find(end)
            .ok_or_else(|| self.wrong(&format!("no {end:?} after this")))?;
        self.at += i + end.len();
        Ok(&rest[..i])
    }

    /// A comment or a processing instruction, if one is next.
    fn aside(&mut self) -> Result<bool, String> {
        if self.rest().starts_with("<!--") {
            self.at += 4;
            self.until("-->")?;
        } else if self.rest().starts_with("<?") {
            self.until("?>")?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// What may stand before and after the root element.
    fn between(&mut self) -> Result<(), String> {
        loop {
            self.space();
            if self.rest().starts_with("<!DOCTYPE") {
                self.doctype()?;
                note(
                    self.notes,
                    "The document type (DTD) was left out; its entities were not expanded.",
                );
            } else if !self.aside()? {
                return Ok(());
            }
        }
    }

    fn doctype(&mut self) -> Result<(), String> {
        let mut inside = false;
        loop {
            if self.aside()? {
                continue;
            }
            let c = self
                .peek()
                .ok_or_else(|| self.wrong("a document type without an end"))?;
            self.at += 1;
            match c {
                b'"' => drop(self.until("\"")?),
                b'\'' => drop(self.until("'")?),
                b'[' => inside = true,
                b']' => inside = false,
                b'>' if !inside => return Ok(()),
                // Stay on a character boundary.
                _ => {
                    while !self.text.is_char_boundary(self.at) {
                        self.at += 1;
                    }
                }
            }
        }
    }

    fn name(&mut self) -> Result<&'a str, String> {
        let rest = self.rest();
        let len = rest
            .find(|c: char| c.is_ascii_whitespace() || "<>/=\"'&".contains(c))
            .unwrap_or(rest.len());
        if len == 0 {
            return Err(self.wrong("no name"));
        }
        self.at += len;
        Ok(&rest[..len])
    }

    /// The element that starts here.
    fn element(&mut self, depth: usize) -> Result<(String, Value), String> {
        if depth > MAX_DEPTH {
            return Err(format!("the XML nests deeper than {MAX_DEPTH} levels"));
        }
        self.at += 1;
        let name = self.name()?;
        let mut members: Vec<(String, Value)> = Vec::new();
        loop {
            self.count()?;
            self.space();
            match self.peek() {
                Some(b'/') if self.rest().starts_with("/>") => {
                    self.at += 2;
                    return Ok((name.to_string(), finish(members, String::new())));
                }
                Some(b'>') => {
                    self.at += 1;
                    break;
                }
                _ => {}
            }
            let attribute = self.name()?;
            self.space();
            if self.peek() != Some(b'=') {
                return Err(self.wrong("an attribute without a value"));
            }
            self.at += 1;
            self.space();
            let quote = match self.peek() {
                Some(b'"') => "\"",
                Some(b'\'') => "'",
                _ => return Err(self.wrong("an attribute value without quotes")),
            };
            self.at += 1;
            let raw = self.until(quote)?;
            let mut value = String::new();
            self.decode(raw, &mut value);
            members.push((format!("{ATTRIBUTE}{attribute}"), Value::Str(value)));
        }

        let mut text = String::new();
        // Where each child is in `members`.
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        loop {
            let rest = self.rest();
            let plain = rest
                .find('<')
                .ok_or_else(|| self.wrong(&format!("<{name}> is not closed")))?;
            self.decode(&rest[..plain], &mut text);
            self.at += plain;
            if self.rest().starts_with("</") {
                let at = self.at;
                self.at += 2;
                let closed = self.name()?;
                self.space();
                if closed != name || self.peek() != Some(b'>') {
                    self.at = at;
                    return Err(self.wrong(&format!("<{name}> is not closed by </{name}>")));
                }
                self.at += 1;
                return Ok((name.to_string(), finish(members, text)));
            }
            if self.rest().starts_with("<![CDATA[") {
                self.at += 9;
                text.push_str(self.until("]]>")?);
            } else if !self.aside()? {
                let (child, value) = self.element(depth + 1)?;
                let Some(&i) = index.get(&child) else {
                    index.insert(child.clone(), members.len());
                    members.push((child, value));
                    continue;
                };
                match &mut members[i].1 {
                    Value::List(l) => l.push(value),
                    one => {
                        let first = core::mem::replace(one, Value::Null);
                        *one = Value::List(vec![first, value]);
                    }
                }
            }
        }
    }

    fn count(&mut self) -> Result<(), String> {
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(format!(
                "the XML has more than {MAX_ITEMS} elements and attributes"
            ));
        }
        Ok(())
    }

    /// Text with the character references and the five entities XML defines.
    fn decode(&mut self, raw: &str, out: &mut String) {
        let mut rest = raw;
        while let Some(i) = rest.find('&') {
            out.push_str(&rest[..i]);
            rest = &rest[i..];
            // References are short; a text full of `&` is not searched to its end.
            let end = rest.bytes().take(12).position(|b| b == b';');
            let known = end.and_then(|end| {
                let c = match &rest[1..end] {
                    "lt" => '<',
                    "gt" => '>',
                    "amp" => '&',
                    "quot" => '"',
                    "apos" => '\'',
                    e => {
                        let code = e.strip_prefix('#')?;
                        let code = match code.strip_prefix('x') {
                            Some(hex) => u32::from_str_radix(hex, 16),
                            None => code.parse(),
                        };
                        char::from_u32(code.ok()?)?
                    }
                };
                Some((c, end + 1))
            });
            match known {
                Some((c, len)) => {
                    out.push(c);
                    rest = &rest[len..];
                }
                None => {
                    note(
                        self.notes,
                        "An entity the document does not explain was kept as written.",
                    );
                    out.push('&');
                    rest = &rest[1..];
                }
            }
        }
        out.push_str(rest);
    }
}

fn finish(mut members: Vec<(String, Value)>, text: String) -> Value {
    if members.is_empty() {
        return Value::Str(text);
    }
    // White space between elements is only layout.
    let text = text.trim();
    if !text.is_empty() {
        members.push((TEXT.to_string(), Value::Str(text.to_string())));
    }
    Value::Map(members)
}

// ---- writing ---------------------------------------------------------------

pub fn write(v: &Value, root: &str, notes: &mut Vec<String>) -> Result<String, String> {
    let mut w = Writer {
        out: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        notes,
    };
    match v {
        // An object with one object in it already names its root.
        Value::Map(m) if root.is_empty() && m.len() == 1 && names_root(&m[0]) => {
            w.element(&m[0].0, &m[0].1)?;
        }
        v => {
            let root = if root.is_empty() { ROOT } else { root };
            w.whole(root, v)?;
        }
    }
    Ok(w.out)
}

fn names_root((name, value): &(String, Value)) -> bool {
    matches!(value, Value::Map(_)) && !name.starts_with([ATTRIBUTE, '#'])
}

struct Writer<'n> {
    out: String,
    notes: &'n mut Vec<String>,
}

impl Writer<'_> {
    /// One element, or one for each entry of a list.
    fn element(&mut self, name: &str, v: &Value) -> Result<(), String> {
        match v {
            Value::List(items) => {
                if items.is_empty() {
                    note(self.notes, "An empty list was left out.");
                }
                items.iter().try_for_each(|v| self.whole(name, v))
            }
            v => self.whole(name, v),
        }
    }

    /// Exactly one element; a list becomes `<item>`s inside it.
    fn whole(&mut self, name: &str, v: &Value) -> Result<(), String> {
        let name = &self.valid_name(name);
        self.out.push('<');
        self.out.push_str(name);
        let inside;
        match v {
            Value::Map(members) => {
                let attribute = |(k, v): &(String, Value)| {
                    let name = k.strip_prefix(ATTRIBUTE).filter(|n| !n.is_empty())?;
                    Some((name.to_string(), v.scalar()?.to_string()))
                };
                for (k, v) in members.iter().filter_map(attribute) {
                    let k = self.valid_name(&k);
                    self.out.push(' ');
                    self.out.push_str(&k);
                    self.out.push_str("=\"");
                    self.escape(&v, true);
                    self.out.push('"');
                }
                self.out.push('>');
                inside = self.out.len();
                for m in members.iter().filter(|m| attribute(m).is_none()) {
                    match m.1.scalar() {
                        Some(text) if m.0 == TEXT => self.escape(text, false),
                        _ => self.element(&m.0, &m.1)?,
                    }
                }
            }
            Value::List(items) => {
                self.out.push('>');
                inside = self.out.len();
                items.iter().try_for_each(|v| self.whole(ITEM, v))?;
            }
            v => {
                self.out.push('>');
                inside = self.out.len();
                self.escape(v.scalar().unwrap_or(""), false);
            }
        }
        if self.out.len() == inside {
            self.out.pop();
            self.out.push_str("/>");
        } else {
            self.out.push_str("</");
            self.out.push_str(name);
            self.out.push('>');
        }
        room(&self.out)
    }

    /// `name`, with what XML does not allow in a name replaced.
    fn valid_name(&mut self, name: &str) -> String {
        let first = |c: char| c.is_ascii_alphabetic() || c == '_' || c == ':' || !c.is_ascii();
        let mut out = String::with_capacity(name.len() + 1);
        if !name.starts_with(first) {
            out.push('_');
        }
        out.extend(name.chars().map(|c| {
            if first(c) || c.is_ascii_digit() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        }));
        if out != name {
            note(
                self.notes,
                &format!("{name:?} is not an XML name; it became {out}."),
            );
        }
        out
    }

    fn escape(&mut self, text: &str, attribute: bool) {
        for c in text.chars() {
            match c {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '>' => self.out.push_str("&gt;"),
                '"' if attribute => self.out.push_str("&quot;"),
                '\n' if attribute => self.out.push_str("&#10;"),
                '\t' if attribute => self.out.push_str("&#9;"),
                '\r' => self.out.push_str("&#13;"),
                c if c < ' ' && c != '\n' && c != '\t' => note(
                    self.notes,
                    "Control characters were left out: XML cannot hold them.",
                ),
                c => self.out.push(c),
            }
        }
    }
}
