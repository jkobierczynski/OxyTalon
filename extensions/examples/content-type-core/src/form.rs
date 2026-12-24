//! URL-encoded forms and multipart, both lists of fields whose names nest
//! with brackets.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::request::split_head;
use crate::{MAX_DEPTH, MAX_ITEMS, Value, note, room};

pub const BOUNDARY: &str = "----OxyTalonFormBoundary";

// ---- fields to a value -----------------------------------------------------

/// A field, or the fields whose names start with it.
#[derive(Default)]
struct Node {
    values: Vec<String>,
    members: Vec<(String, Node)>,
    /// Where each name is in `members`.
    index: BTreeMap<String, usize>,
    /// The index the next `[]` gets.
    next: usize,
}

impl Node {
    /// Put a value at `path`; false when a field of that name is in the way.
    fn insert(&mut self, path: &[&str], value: &str) -> bool {
        let Some((key, rest)) = path.split_first() else {
            if !self.members.is_empty() {
                return false;
            }
            self.values.push(value.to_string());
            return true;
        };
        if !self.values.is_empty() {
            return false;
        }
        let key = if key.is_empty() {
            Cow::Owned(self.next.to_string())
        } else {
            Cow::Borrowed(*key)
        };
        if let Ok(i) = key.parse::<usize>() {
            self.next = self.next.max(i.saturating_add(1));
        }
        let i = match self.index.get(key.as_ref()) {
            Some(&i) => i,
            None => {
                self.index.insert(key.to_string(), self.members.len());
                self.members.push((key.into_owned(), Node::default()));
                self.members.len() - 1
            }
        };
        self.members[i].1.insert(rest, value)
    }

    fn finish(mut self, top: bool) -> Value {
        if self.values.len() == 1 {
            return Value::Str(self.values.remove(0));
        }
        if !self.values.is_empty() {
            return Value::List(self.values.into_iter().map(Value::Str).collect());
        }
        // Numbered from 0 in order: a list.
        let list = !top
            && self
                .members
                .iter()
                .enumerate()
                .all(|(i, (k, _))| *k == i.to_string());
        let members = self.members.into_iter();
        if list {
            Value::List(members.map(|(_, n)| n.finish(false)).collect())
        } else {
            Value::Map(members.map(|(k, n)| (k, n.finish(false))).collect())
        }
    }
}

/// `a[b][]` as `a`, `b` and an empty key; any other name as it is.
fn path(name: &str) -> Vec<&str> {
    let nested = || {
        let (first, rest) = name.split_once('[')?;
        let inner = rest.strip_suffix(']')?;
        if first.is_empty() {
            return None;
        }
        let mut keys = alloc::vec![first];
        keys.extend(inner.split("]["));
        let plain = keys.iter().all(|k| !k.contains(['[', ']']));
        (plain && keys.len() <= MAX_DEPTH).then_some(keys)
    };
    nested().unwrap_or_else(|| alloc::vec![name])
}

fn tree(fields: Vec<(String, String)>, notes: &mut Vec<String>) -> Result<Value, String> {
    if fields.len() > MAX_ITEMS {
        return Err(format!("the body has more than {MAX_ITEMS} fields"));
    }
    let mut root = Node::default();
    if !fields
        .iter()
        .all(|(name, value)| root.insert(&path(name), value))
    {
        note(
            notes,
            "Names like a and a[b] contradict each other, so all names were kept as written.",
        );
        root = Node::default();
        for (name, value) in &fields {
            root.insert(&[name], value);
        }
    }
    Ok(root.finish(true))
}

// ---- a value to fields -----------------------------------------------------

/// Hand every value without members to `field`, under its nested name.
fn flatten(
    v: &Value,
    name: &mut String,
    notes: &mut Vec<String>,
    field: &mut impl FnMut(&str, &str) -> Result<(), String>,
) -> Result<(), String> {
    if let Some(text) = v.scalar() {
        if name.is_empty() {
            return Err("the body is a single value; a form needs names".to_string());
        }
        if *v == Value::Null {
            note(notes, "null became an empty value.");
        }
        return field(name, text);
    }
    let len = name.len();
    let mut member = |key: &str, v: &Value, notes: &mut Vec<String>| {
        if len == 0 {
            name.push_str(key);
        } else {
            name.push('[');
            name.push_str(key);
            name.push(']');
        }
        let done = flatten(v, name, notes, field);
        name.truncate(len);
        done
    };
    match v {
        Value::Map(m) if !m.is_empty() => m.iter().try_for_each(|(k, v)| member(k, v, notes)),
        Value::List(l) if !l.is_empty() => {
            let plain = len > 0 && l.iter().all(|v| v.scalar().is_some());
            l.iter().enumerate().try_for_each(|(i, v)| {
                let index = i.to_string();
                member(if plain { "" } else { &index }, v, notes)
            })
        }
        _ => {
            note(notes, "An empty object or list was left out.");
            Ok(())
        }
    }
}

// ---- application/x-www-form-urlencoded -------------------------------------

pub fn parse(text: &str, notes: &mut Vec<String>) -> Result<Value, String> {
    let mut fields = Vec::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        fields.push((decode(k)?, decode(v)?));
    }
    tree(fields, notes)
}

fn decode(text: &str) -> Result<String, String> {
    let raw = text.as_bytes();
    let hex = |i: usize| raw.get(i).and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a << 4 | b) as u8);
                i += 2;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| {
        let shown: String = text.chars().take(60).collect();
        format!("{shown:?} decodes to bytes that are not text, which would be lost")
    })
}

pub fn write(v: &Value, notes: &mut Vec<String>) -> Result<String, String> {
    let mut out = String::new();
    flatten(v, &mut String::new(), notes, &mut |name, value| {
        if !out.is_empty() {
            out.push('&');
        }
        encode(name, &mut out);
        out.push('=');
        encode(value, &mut out);
        room(&out)
    })?;
    Ok(out)
}

fn encode(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in text.bytes() {
        match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX[usize::from(b >> 4)] as char);
                out.push(HEX[usize::from(b & 15)] as char);
            }
        }
    }
}

// ---- multipart/form-data ---------------------------------------------------

/// The boundary of a multipart body given without its header.
pub fn guess_boundary(body: &str) -> Option<&str> {
    let (line, rest) = body.split_once('\n')?;
    let boundary = line.trim_end().strip_prefix("--")?;
    let headed = rest
        .get(..20)
        .is_some_and(|h| h.eq_ignore_ascii_case("content-disposition:"));
    (headed && !boundary.is_empty()).then_some(boundary)
}

/// A parameter of a header value: `name` in `form-data; name="a"`.
fn parameter<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = header;
    loop {
        rest = rest.split_once(';')?.1.trim_start();
        let (key, value) = rest.split_once('=')?;
        let (value, after) = match value.strip_prefix('"') {
            Some(v) => v.split_once('"')?,
            None => value.split_at(value.find(';').unwrap_or(value.len())),
        };
        if key.trim().eq_ignore_ascii_case(name) {
            return Some(value.trim());
        }
        rest = after;
    }
}

pub fn parse_multipart(
    body: &str,
    content_type: &str,
    notes: &mut Vec<String>,
) -> Result<Value, String> {
    let boundary = parameter(content_type, "boundary")
        .filter(|b| !b.is_empty())
        .or_else(|| guess_boundary(body))
        .ok_or("the multipart body has no boundary")?;
    let mark = format!("--{boundary}");
    // A boundary counts only at the start of a line.
    let marks: Vec<usize> = body
        .match_indices(&mark)
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || body.as_bytes()[i - 1] == b'\n')
        .collect();
    let closed = marks
        .last()
        .is_some_and(|i| body[i + mark.len()..].starts_with("--"));
    if marks.len() < 2 || !closed {
        return Err("the multipart body does not match its boundary".to_string());
    }
    let mut fields = Vec::new();
    for w in marks.windows(2) {
        let part = &body[w[0] + mark.len()..w[1]];
        let part = part.split_once('\n').map_or("", |(_, p)| p);
        let (head, value) = split_head(part);
        let value = value.strip_suffix('\n').unwrap_or(value);
        let value = value.strip_suffix('\r').unwrap_or(value);
        let disposition = head
            .split('\n')
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.trim().eq_ignore_ascii_case("content-disposition"))
            .map_or("", |(_, v)| v.trim());
        let name = parameter(disposition, "name").ok_or("a part of the body has no name")?;
        if let Some(file) = parameter(disposition, "filename") {
            note(
                notes,
                &format!("{name:?} was a file ({file}); only its content was kept."),
            );
        }
        let name = name
            .replace("%22", "\"")
            .replace("%0D", "\r")
            .replace("%0A", "\n");
        fields.push((name, value.to_string()));
    }
    tree(fields, notes)
}

/// The boundary used, and the body.
pub fn write_multipart(v: &Value, notes: &mut Vec<String>) -> Result<(String, String), String> {
    let mut fields = Vec::new();
    let mut size = 0;
    flatten(v, &mut String::new(), notes, &mut |name, value| {
        size += name.len() + value.len();
        fields.push((
            name.replace('"', "%22")
                .replace('\r', "%0D")
                .replace('\n', "%0A"),
            value.to_string(),
        ));
        if size > crate::MAX_OUTPUT {
            return Err(format!(
                "the converted body is over {} KB",
                crate::MAX_OUTPUT >> 10
            ));
        }
        Ok(())
    })?;
    // The boundary may not occur in a value.
    let mut boundary = BOUNDARY.to_string();
    while fields.iter().any(|(_, v)| v.contains(&boundary)) {
        boundary.push('x');
    }
    let mut out = String::new();
    for (name, value) in &fields {
        out.push_str("--");
        out.push_str(&boundary);
        out.push_str("\r\nContent-Disposition: form-data; name=\"");
        out.push_str(name);
        out.push_str("\"\r\n\r\n");
        out.push_str(value);
        out.push_str("\r\n");
        room(&out)?;
    }
    out.push_str("--");
    out.push_str(&boundary);
    out.push_str("--\r\n");
    Ok((boundary, out))
}
