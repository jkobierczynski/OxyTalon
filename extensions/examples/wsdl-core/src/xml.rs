//! A small namespace-aware XML reader: elements and attributes only, which
//! is all WSDL and XML Schema need. Text, comments and processing
//! instructions are skipped. A DOCTYPE is skipped too: no entity it declares
//! is ever expanded and nothing it names is ever fetched.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Deepest nesting read.
const MAX_DEPTH: usize = 200;
/// No node, no attribute.
const NONE: u32 = u32::MAX;

/// An element's index in its [`Doc`].
pub type Id = u32;

struct Attr<'a> {
    prefix: &'a str,
    name: &'a str,
    value: Cow<'a, str>,
}

struct Node<'a> {
    name: &'a str,
    /// The attribute holding this element's namespace URI.
    ns: u32,
    parent: u32,
    first: u32,
    next: u32,
    attrs: (u32, u32),
}

/// A parsed document. Element 0 is the root.
pub struct Doc<'a> {
    nodes: Vec<Node<'a>>,
    attrs: Vec<Attr<'a>>,
}

/// `prefix:name` cut in two; no prefix is the empty string.
pub fn split_name(s: &str) -> (&str, &str) {
    s.split_once(':').unwrap_or(("", s))
}

/// The five predefined entities and character references undone. Any other
/// entity stays as written.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let known = rest.find(';').and_then(|end| {
            let name = &rest[1..end];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => name
                    .strip_prefix("#x")
                    .map(|h| u32::from_str_radix(h, 16))
                    .or_else(|| name.strip_prefix('#').map(str::parse))
                    .and_then(Result::ok)
                    .and_then(char::from_u32),
            };
            c.map(|c| (c, end + 1))
        });
        let (c, len) = known.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[len..];
    }
    out.push_str(rest);
    out
}

/// Where the DOCTYPE starting at `text` ends, past its internal subset.
fn doctype_end(text: &str) -> Option<usize> {
    let mut quote = None;
    let mut subset = false;
    for (i, b) in text.bytes().enumerate() {
        match (quote, b) {
            (Some(q), _) if q == b => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b'[') => subset = true,
            (None, b']') => subset = false,
            (None, b'>') if !subset => return Some(i + 1),
            _ => {}
        }
    }
    None
}

impl<'a> Doc<'a> {
    pub fn parse(text: &'a str) -> Result<Doc<'a>, String> {
        let starts = text.bytes().filter(|b| *b == b'<').count();
        let mut doc = Doc {
            nodes: Vec::with_capacity(starts),
            attrs: Vec::with_capacity(starts),
        };
        // Open elements: the node, its name as written and its last child.
        let mut open: Vec<(Id, &'a str, Id)> = Vec::new();
        let mut at = 0;
        let err = |at: usize, what: &str| format!("not well-formed XML at byte {at}: {what}");
        while let Some(i) = text[at..].find('<') {
            at += i;
            let rest = &text[at..];
            let skip = if rest.starts_with("<!--") {
                rest.find("-->").map(|n| n + 3)
            } else if rest.starts_with("<![CDATA[") {
                rest.find("]]>").map(|n| n + 3)
            } else if rest.starts_with("<?") {
                rest.find("?>").map(|n| n + 2)
            } else if rest.starts_with("<!") {
                doctype_end(rest)
            } else {
                Some(0)
            };
            match skip {
                None => return Err(err(at, "a section is not closed")),
                Some(0) => {}
                Some(n) => {
                    at += n;
                    continue;
                }
            }
            if let Some(end) = rest.strip_prefix("</") {
                let n = end
                    .find('>')
                    .ok_or_else(|| err(at, "a tag is not closed"))?;
                let name = end[..n].trim_end();
                match open.pop() {
                    Some((_, want, _)) if want == name => {}
                    _ => return Err(err(at, &format!("</{name}> closes nothing"))),
                }
                at += n + 3;
                continue;
            }
            if open.is_empty() && !doc.nodes.is_empty() {
                return Err(err(at, "more than one root element"));
            }
            if open.len() >= MAX_DEPTH {
                return Err(err(at, "nested too deeply"));
            }
            let (name, len, closed) = doc
                .start_tag(rest, open.last().map_or(NONE, |o| o.0))
                .map_err(|e| err(at, &e))?;
            let id = doc.nodes.len() as Id - 1;
            if let Some(parent) = open.last_mut() {
                if parent.2 == NONE {
                    doc.nodes[parent.0 as usize].first = id;
                } else {
                    doc.nodes[parent.2 as usize].next = id;
                }
                parent.2 = id;
            }
            if !closed {
                open.push((id, name, NONE));
            }
            at += len;
        }
        if let Some((_, name, _)) = open.last() {
            return Err(err(text.len(), &format!("<{name}> is not closed")));
        }
        if doc.nodes.is_empty() {
            return Err("not XML: no element in it".to_string());
        }
        Ok(doc)
    }

    /// Read the start tag at the head of `tag` and add its node. Gives the
    /// name as written, the tag's length and whether it closed itself.
    fn start_tag(&mut self, tag: &'a str, parent: u32) -> Result<(&'a str, usize, bool), String> {
        let b = tag.as_bytes();
        let space = |c: u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
        // A name with its prefix and local part, and where it ends. Names and
        // values are read in one pass: a large document has to fit the fuel
        // of one call.
        let word = |mut i: usize| {
            let start = i;
            let mut colon = None;
            while i < b.len() && !space(b[i]) && !matches!(b[i], b'>' | b'/' | b'=' | b'<') {
                if b[i] == b':' && colon.is_none() {
                    colon = Some(i);
                }
                i += 1;
            }
            let parts = match colon {
                Some(c) => (&tag[start..c], &tag[c + 1..i]),
                None => ("", &tag[start..i]),
            };
            (&tag[start..i], parts, i)
        };
        let (written, (prefix, name), mut i) = word(1);
        if written.is_empty() {
            return Err("a tag without a name".to_string());
        }
        let first_attr = self.attrs.len() as u32;
        let closed = loop {
            while i < b.len() && space(b[i]) {
                i += 1;
            }
            match b.get(i) {
                None => return Err(format!("<{written}> is cut off")),
                Some(b'>') => break false,
                Some(b'/') if b.get(i + 1) == Some(&b'>') => {
                    i += 1;
                    break true;
                }
                _ => {}
            }
            let (attr, attr_parts, mut j) = word(i);
            while j < b.len() && space(b[j]) {
                j += 1;
            }
            if attr.is_empty() || b.get(j) != Some(&b'=') {
                return Err(format!("a bad attribute in <{written}>"));
            }
            j += 1;
            while j < b.len() && space(b[j]) {
                j += 1;
            }
            let quote = match b.get(j) {
                Some(q @ (b'"' | b'\'')) => *q,
                _ => return Err(format!("{attr} in <{written}> is not quoted")),
            };
            let from = j + 1;
            let mut end = from;
            let mut entities = false;
            while end < b.len() && b[end] != quote {
                entities |= b[end] == b'&';
                end += 1;
            }
            if end == b.len() {
                return Err(format!("{attr} in <{written}> is not closed"));
            }
            let value = &tag[from..end];
            self.attrs.push(Attr {
                prefix: attr_parts.0,
                name: attr_parts.1,
                value: if entities {
                    Cow::Owned(unescape(value))
                } else {
                    Cow::Borrowed(value)
                },
            });
            i = end + 1;
        };
        self.nodes.push(Node {
            name,
            ns: NONE,
            parent,
            first: NONE,
            next: NONE,
            attrs: (first_attr, self.attrs.len() as u32),
        });
        let id = self.nodes.len() as Id - 1;
        self.nodes[id as usize].ns = self.declaration(id, prefix);
        Ok((written, i + 1, closed))
    }

    /// The attribute that declares `prefix` (empty: the default namespace)
    /// where element `id` is.
    fn declaration(&self, id: Id, prefix: &str) -> u32 {
        let mut at = id;
        while at != NONE {
            let node = &self.nodes[at as usize];
            for i in node.attrs.0..node.attrs.1 {
                let a = &self.attrs[i as usize];
                let hit = if prefix.is_empty() {
                    a.prefix.is_empty() && a.name == "xmlns"
                } else {
                    a.prefix == "xmlns" && a.name == prefix
                };
                if hit {
                    return i;
                }
            }
            at = node.parent;
        }
        NONE
    }

    fn uri(&self, attr: u32) -> &str {
        self.attrs.get(attr as usize).map_or("", |a| &a.value)
    }

    pub fn name(&self, id: Id) -> &'a str {
        self.nodes[id as usize].name
    }

    pub fn ns(&self, id: Id) -> &str {
        self.uri(self.nodes[id as usize].ns)
    }

    pub fn is(&self, id: Id, ns: &str, name: &str) -> bool {
        self.name(id) == name && self.ns(id) == ns
    }

    /// An attribute without a prefix.
    pub fn attr(&self, id: Id, name: &str) -> Option<&str> {
        self.attr_ns(id, "", name)
    }

    /// An attribute in namespace `ns` (empty: without a prefix).
    pub fn attr_ns(&self, id: Id, ns: &str, name: &str) -> Option<&str> {
        let (from, to) = self.nodes[id as usize].attrs;
        self.attrs[from as usize..to as usize]
            .iter()
            .find(|a| {
                a.name == name
                    && if ns.is_empty() {
                        a.prefix.is_empty()
                    } else {
                        !a.prefix.is_empty() && self.uri(self.declaration(id, a.prefix)) == ns
                    }
            })
            .map(|a| &*a.value)
    }

    /// A QName written in an attribute of `id`, as namespace and local name.
    pub fn qname<'s>(&'s self, id: Id, value: &'s str) -> (&'s str, &'s str) {
        let (prefix, name) = split_name(value.trim());
        (self.uri(self.declaration(id, prefix)), name)
    }

    pub fn children(&self, id: Id) -> impl Iterator<Item = Id> + '_ {
        let mut at = self.nodes[id as usize].first;
        core::iter::from_fn(move || {
            (at != NONE).then(|| {
                let id = at;
                at = self.nodes[id as usize].next;
                id
            })
        })
    }

    /// The children named `name` in namespace `ns`.
    pub fn named<'s>(
        &'s self,
        id: Id,
        ns: &'s str,
        name: &'s str,
    ) -> impl Iterator<Item = Id> + 's {
        self.children(id).filter(move |c| self.is(*c, ns, name))
    }
}
