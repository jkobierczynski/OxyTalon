//! Request-body conversion for OxyTalon, pure and `no_std`.
//!
//! [`convert`] takes a request (or a body alone) and writes its body in
//! another format: JSON, XML, a URL-encoded form or multipart. An endpoint
//! that also reads a format it was not meant to often checks it less: XML
//! where JSON was expected opens the way to external entities, a form or
//! plain text to cross-site requests, and a filter may read only one of them.
//!
//! Every format is read into a [`Value`] and written from it:
//!
//! * XML attributes are members named `@name`; text beside attributes or
//!   child elements is `#text`; an element that repeats is a list.
//! * Form and multipart names nest with brackets: `user[name]`, `tags[]`,
//!   `items[0][id]`.
//! * JSON numbers keep the digits they were written with.
//!
//! What cannot be carried over exactly is said in [`Converted::notes`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod form;
mod json;
mod request;
mod xml;

#[cfg(test)]
mod tests;

/// Values nest this deep at most: a component's stack is small.
const MAX_DEPTH: usize = 64;
/// The most fields or elements read from a form or an XML document.
const MAX_ITEMS: usize = 2000;
/// The longest body written.
const MAX_OUTPUT: usize = 192 << 10;
const MAX_NOTES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Xml,
    Form,
    Multipart,
    /// The body as it is, sent as `text/plain`.
    Text,
}

impl Format {
    pub const NAMES: [&'static str; 5] = ["json", "xml", "form", "multipart", "text"];

    pub fn parse(name: &str) -> Option<Format> {
        Some(match name {
            "json" => Format::Json,
            "xml" => Format::Xml,
            "form" => Format::Form,
            "multipart" => Format::Multipart,
            "text" => Format::Text,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        Format::NAMES[self as usize]
    }
}

/// What every format is read into.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// A number, as written.
    Num(String),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    /// The text of a value without members, `None` for lists and maps.
    fn scalar(&self) -> Option<&str> {
        Some(match self {
            Value::Null => "",
            Value::Bool(true) => "true",
            Value::Bool(false) => "false",
            Value::Num(s) | Value::Str(s) => s,
            Value::List(_) | Value::Map(_) => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub to: Format,
    /// The root element for XML; empty picks one.
    pub root: String,
    /// Leave the root element out when reading XML.
    pub drop_root: bool,
    /// Write text that looks like a number or a boolean as one in JSON.
    pub typed: bool,
    /// Change the `Content-Type` header and keep the body.
    pub header_only: bool,
    /// The request comes from History, where a compressed or chunked body is
    /// shown decoded.
    pub captured: bool,
}

impl Options {
    pub fn to(to: Format) -> Options {
        Options {
            to,
            root: String::new(),
            drop_root: false,
            typed: false,
            header_only: false,
            captured: false,
        }
    }
}

#[derive(Debug)]
pub struct Converted {
    /// The format the body was in, when it was recognised.
    pub from: Option<Format>,
    /// The new `Content-Type`.
    pub content_type: String,
    /// The whole request, or the body when only a body was given.
    pub text: String,
    /// Whether `text` is a whole request.
    pub is_request: bool,
    pub notes: Vec<String>,
}

/// Convert a whole request, or a body alone.
pub fn convert(text: &str, opts: &Options) -> Result<Converted, String> {
    if text.contains('\u{fffd}') {
        return Err("the body holds bytes that are not text, which would be lost".to_string());
    }
    if !request::is_request(text) {
        let (from, b) = convert_body(text, "", opts)?;
        return Ok(Converted {
            from,
            content_type: b.content_type,
            text: b.body,
            is_request: false,
            notes: b.notes,
        });
    }
    let req = request::Request::parse(text, opts.captured)?;
    let (from, b) = convert_body(&req.body, req.content_type(), opts)?;
    Ok(Converted {
        from,
        text: req.with_body(&b.content_type, &b.body),
        content_type: b.content_type,
        is_request: true,
        notes: b.notes,
    })
}

/// The format a request's body is in, to offer another one.
pub fn format_of(text: &str, captured: bool) -> Result<Option<Format>, String> {
    if !request::is_request(text) {
        return Ok(detect(text, "").0);
    }
    let req = request::Request::parse(text, captured)?;
    Ok(detect(&req.body, req.content_type()).0)
}

struct Body {
    content_type: String,
    body: String,
    notes: Vec<String>,
}

/// The format of a body, and whether its `Content-Type` names another one.
fn detect(body: &str, content_type: &str) -> (Option<Format>, bool) {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let named = match base.as_str() {
        "application/x-www-form-urlencoded" => Some(Format::Form),
        "multipart/form-data" => Some(Format::Multipart),
        b if b.ends_with("/json") || b.ends_with("+json") => Some(Format::Json),
        b if b.ends_with("/xml") || b.ends_with("+xml") => Some(Format::Xml),
        _ => None,
    };
    let start = body.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    let looks = match start.as_bytes().first() {
        Some(b'{' | b'[') => Some(Format::Json),
        Some(b'<') => Some(Format::Xml),
        _ if form::guess_boundary(start).is_some() => Some(Format::Multipart),
        _ if start.contains('=') => Some(Format::Form),
        _ => None,
    };
    match (named, looks) {
        // Scripts often send JSON under the form type.
        (Some(Format::Form), Some(l @ (Format::Json | Format::Xml))) => (Some(l), true),
        (Some(n), _) => (Some(n), false),
        (None, l) => (l, false),
    }
}

fn convert_body(
    body: &str,
    content_type: &str,
    opts: &Options,
) -> Result<(Option<Format>, Body), String> {
    if body.trim().is_empty() {
        return Err("there is no body to convert".to_string());
    }
    let (from, mislabelled) = detect(body, content_type);
    let mut notes = Vec::new();
    if let Some(f) = from.filter(|_| mislabelled) {
        notes.push(format!(
            "The body is {}, although the Content-Type says {content_type}.",
            f.name()
        ));
    }
    let done = |body: String, boundary: &str, notes| {
        let content_type = match opts.to {
            Format::Json => "application/json".to_string(),
            Format::Xml => "application/xml".to_string(),
            Format::Form => "application/x-www-form-urlencoded".to_string(),
            Format::Multipart => format!("multipart/form-data; boundary={boundary}"),
            Format::Text => "text/plain".to_string(),
        };
        Body {
            content_type,
            body,
            notes,
        }
    };
    if opts.header_only || opts.to == Format::Text {
        return Ok((from, done(body.to_string(), form::BOUNDARY, notes)));
    }
    let format = from.ok_or("the body is not JSON, XML, a form or multipart")?;
    if format == opts.to && !mislabelled {
        return Err(format!("the body already is {}", format.name()));
    }

    let mut value = match format {
        Format::Json => json::parse(body)?,
        Format::Xml => xml::parse(body, &mut notes)?,
        Format::Form => form::parse(body.trim_end_matches(['\r', '\n']), &mut notes)?,
        Format::Multipart => form::parse_multipart(body, content_type, &mut notes)?,
        Format::Text => unreachable!("text is never detected"),
    };
    if format == Format::Xml && opts.drop_root {
        value = xml::drop_root(value, &mut notes);
    }
    let mut boundary = String::new();
    let out = match opts.to {
        Format::Json => json::write(&value, opts.typed)?,
        Format::Xml => xml::write(&value, opts.root.trim(), &mut notes)?,
        Format::Form => form::write(&value, &mut notes)?,
        Format::Multipart => {
            let (b, text) = form::write_multipart(&value, &mut notes)?;
            boundary = b;
            text
        }
        Format::Text => unreachable!("handled above"),
    };
    Ok((from, done(out, &boundary, notes)))
}

/// Refuse a body that has grown too long: a long name is written again for
/// every entry of its list.
fn room(out: &str) -> Result<(), String> {
    if out.len() > MAX_OUTPUT {
        return Err(format!(
            "the converted body is over {} KB",
            MAX_OUTPUT >> 10
        ));
    }
    Ok(())
}

/// Add a note once, and not too many of them.
fn note(notes: &mut Vec<String>, text: &str) {
    if notes.len() < MAX_NOTES && !notes.iter().any(|n| n == text) {
        notes.push(text.to_string());
    }
}

/// Standard base64, as the Decoder hands over a step's input.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut n) = (0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}
