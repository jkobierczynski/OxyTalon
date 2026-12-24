//! From a WSDL to SOAP requests, pure and `no_std`.
//!
//! [`Service::new`] takes a WSDL 1.1 document with the documents it imports,
//! [`Service::operations`] lists what can be called and [`Service::build`]
//! writes the request for one operation: SOAP 1.1 or 1.2, document or rpc
//! style, literal or encoded, with example values that fit the XML Schema
//! types. Nothing here touches the network: [`imports`] names the documents
//! still needed and the caller fetches them.
//!
//! What it cannot know it says in [`Built::notes`]: a value that has to match
//! a pattern, a choice between elements, a type nobody defined.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod schema;
#[cfg(test)]
mod tests;
pub mod url;
mod xml;

pub use schema::MARK;
use schema::{Loc, Set, Style, Type, WSDL, Writer, XSD, XSI, escape};
pub use xml::Doc;

const WSDL2: &str = "http://www.w3.org/ns/wsdl";
const SOAP11: &str = "http://schemas.xmlsoap.org/wsdl/soap/";
const SOAP12: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";
const ENVELOPE11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const ENVELOPE12: &str = "http://www.w3.org/2003/05/soap-envelope";

/// Operations listed of one WSDL.
pub const MAX_OPERATIONS: usize = 1000;

/// Whether a document looks like a WSDL.
pub fn is_wsdl(doc: &Doc) -> bool {
    doc.is(0, WSDL, "definitions")
}

/// The addresses of the documents that `doc`, read from `base`, builds on.
pub fn imports(base: &str, doc: &Doc) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |reference: Option<&str>| {
        if let Some(r) = reference.filter(|r| !r.trim().is_empty()) {
            let to = url::join(base, r);
            if to != base && !out.contains(&to) {
                out.push(to);
            }
        }
    };
    let mut schemas = Vec::new();
    if is_wsdl(doc) {
        for i in doc.named(0, WSDL, "import") {
            add(doc.attr(i, "location"));
        }
        for types in doc.named(0, WSDL, "types") {
            schemas.extend(doc.named(types, XSD, "schema"));
        }
    } else if doc.is(0, XSD, "schema") {
        schemas.push(0);
    }
    for s in schemas {
        for c in doc.children(s) {
            if doc.ns(c) == XSD && matches!(doc.name(c), "import" | "include" | "redefine") {
                add(doc.attr(c, "schemaLocation"));
            }
        }
    }
    out
}

/// A SOAP operation that can be called.
pub struct Operation<'a> {
    /// `Service.Port.Operation`, unique in its WSDL.
    pub id: String,
    pub name: &'a str,
    /// `1.1` or `1.2`.
    pub soap: &'static str,
    /// The endpoint the WSDL names; empty when it names none.
    pub address: &'a str,
    /// The operation in the binding, and in the port type.
    bound: Loc,
    declared: Option<Loc>,
    rpc: bool,
}

/// Operations found so far, with their ids.
#[derive(Default)]
struct Listed<'a> {
    operations: Vec<Operation<'a>>,
    ids: BTreeSet<String>,
}

/// How to write a request.
#[derive(Default)]
pub struct Options<'o> {
    /// Send to this address and not to the one in the WSDL.
    pub endpoint: &'o str,
    /// Header lines to add (`Name: value`).
    pub headers: &'o str,
    /// Also write what may be left out.
    pub optional: bool,
    /// Put [`MARK`]s around every value.
    pub marked: bool,
}

/// A request ready to send.
#[derive(Debug)]
pub struct Built {
    pub url: String,
    pub raw: String,
    pub notes: Vec<String>,
}

/// A WSDL with the documents it builds on.
pub struct Service<'a> {
    set: Set<'a>,
    title: &'a str,
}

impl<'a> Service<'a> {
    /// `docs` are the WSDL, then what it imports, each with the address it
    /// came from.
    pub fn new(docs: &'a [(&'a str, Doc<'a>)]) -> Result<Service<'a>, String> {
        let (_, first) = docs.first().ok_or("no document")?;
        if first.ns(0) == WSDL2 {
            return Err("this is a WSDL 2.0 document; only WSDL 1.1 is read".to_string());
        }
        if !is_wsdl(first) {
            return Err(format!(
                "not a WSDL: its first element is <{}>",
                first.name(0)
            ));
        }
        Ok(Service {
            set: Set::new(docs),
            title: first.attr(0, "name").unwrap_or(""),
        })
    }

    /// What the WSDL calls itself, or its first service.
    pub fn title(&self) -> &'a str {
        if !self.title.is_empty() {
            return self.title;
        }
        let first = self.set.wsdl_all("service").next();
        first.map_or("WSDL", |(name, _)| name)
    }

    /// The operations of every SOAP port, and of the SOAP bindings no port
    /// uses.
    pub fn operations(&self) -> Vec<Operation<'a>> {
        let mut out = Listed::default();
        let mut used = Vec::new();
        for (service, at) in self.set.wsdl_all("service") {
            for port in self.set.wsdl_children(at, "port") {
                let binding = self
                    .set
                    .attr(port, "binding")
                    .and_then(|b| self.set.wsdl_ref("binding", port, b));
                let Some(binding) = binding else { continue };
                used.push(binding);
                let doc = self.set.doc(port);
                let address = doc
                    .children(port.node)
                    .filter(|c| doc.name(*c) == "address")
                    .find_map(|c| doc.attr(c, "location"));
                let name = self.set.attr(port, "name").unwrap_or("");
                let prefix = format!("{service}.{name}");
                self.bound(binding, &prefix, address.unwrap_or(""), &mut out);
            }
        }
        for (name, binding) in self.set.wsdl_all("binding") {
            if !used.contains(&binding) {
                self.bound(binding, name, "", &mut out);
            }
        }
        out.operations
    }

    /// The operations of one binding.
    fn bound(&self, binding: Loc, prefix: &str, address: &'a str, out: &mut Listed<'a>) {
        let set = &self.set;
        let doc = set.doc(binding);
        let soap = doc.children(binding.node).find_map(|c| {
            let version = match doc.ns(c) {
                SOAP11 => "1.1",
                SOAP12 => "1.2",
                _ => return None,
            };
            (doc.name(c) == "binding").then_some((version, c))
        });
        let Some((soap, soap_binding)) = soap else {
            return;
        };
        let port_type = set
            .attr(binding, "type")
            .and_then(|t| set.wsdl_ref("portType", binding, t));
        let mut declared: BTreeMap<&str, Vec<Loc>> = BTreeMap::new();
        if let Some(p) = port_type {
            for o in set.wsdl_children(p, "operation") {
                let name = set.attr(o, "name").unwrap_or("");
                declared.entry(name).or_default().push(o);
            }
        }
        for bound in set.wsdl_children(binding, "operation") {
            if out.operations.len() >= MAX_OPERATIONS {
                return;
            }
            let name = set.attr(bound, "name").unwrap_or("");
            // An overloaded operation is told apart by its input's name.
            let input = |op| {
                let input = set.wsdl_children(op, "input").next()?;
                set.attr(input, "name")
            };
            let same_name = declared.get(name).map_or(&[][..], |o| o);
            let declared = same_name
                .iter()
                .find(|o| input(**o).is_some() && input(**o) == input(bound))
                .or(same_name.first())
                .copied();
            let style = soap_child(set, bound, "operation")
                .and_then(|o| set.attr(o, "style"))
                .or(doc.attr(soap_binding, "style"));
            let mut id = format!("{prefix}.{name}");
            let mut n = 2;
            while !out.ids.insert(id.clone()) {
                id = format!("{prefix}.{name}#{n}");
                n += 1;
            }
            out.operations.push(Operation {
                id,
                name,
                soap,
                address,
                bound,
                declared,
                rpc: style == Some("rpc"),
            });
        }
    }

    /// The request that calls `op`.
    pub fn build(&self, op: &Operation<'a>, options: &Options) -> Result<Built, String> {
        let set = &self.set;
        let given = options.endpoint.trim();
        let address = if given.is_empty() { op.address } else { given };
        if address.is_empty() {
            return Err("the WSDL names no address for this operation; give the endpoint".into());
        }
        let (scheme, authority, target) = url::split(address).ok_or_else(|| {
            format!("{address:?} is not an http or https address; give the endpoint")
        })?;

        let input = set.wsdl_children(op.bound, "input").next();
        let body = input.and_then(|i| soap_body(set, i));
        let encoded = body.and_then(|b| set.attr(b, "use")) == Some("encoded");
        let mut w = Writer::new(
            set,
            Style {
                optional: options.optional,
                marked: options.marked,
                encoded,
            },
        );

        // Header blocks the binding asks for.
        let mut head = String::new();
        for h in input.into_iter().flat_map(|i| set.children(i)) {
            if !is_soap(set, h, "header") {
                continue;
            }
            let message = set
                .attr(h, "message")
                .and_then(|m| set.wsdl_ref("message", h, m));
            let part = set.attr(h, "part");
            for p in message
                .into_iter()
                .flat_map(|m| set.wsdl_children(m, "part"))
            {
                if set.attr(p, "name") == part {
                    let ns = set.attr(h, "namespace").unwrap_or("");
                    self.part(&mut w, p, ns, &mut head, 2);
                }
            }
        }

        // The parts of the message that go into the body.
        let message = op
            .declared
            .and_then(|d| set.wsdl_children(d, "input").next())
            .and_then(|i| set.wsdl_ref("message", i, set.attr(i, "message")?));
        let only = body.and_then(|b| set.attr(b, "parts"));
        let parts: Vec<Loc> = message
            .into_iter()
            .flat_map(|m| set.wsdl_children(m, "part"))
            .filter(|p| {
                let name = set.attr(*p, "name").unwrap_or("");
                only.is_none_or(|o| o.split_ascii_whitespace().any(|n| n == name))
            })
            .collect();
        if message.is_none() {
            w.note("the operation's input message is not in the documents read".to_string());
        }
        let mut inner = String::new();
        if op.rpc {
            let ns = body
                .and_then(|b| set.attr(b, "namespace"))
                .unwrap_or(set.tns(op.bound));
            let tag = w.tag(ns, op.name);
            for p in parts {
                self.part(&mut w, p, "", &mut inner, 3);
            }
            let style = if encoded && op.soap == "1.1" {
                " soapenv:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\""
            } else {
                ""
            };
            inner = format!("    <{tag}{style}>\n{inner}    </{tag}>\n");
        } else {
            for p in parts {
                match set.attr(p, "type") {
                    Some(t) if set.attr(p, "element").is_none() => {
                        w.contents(set.qname(p, t), &mut inner, 2);
                    }
                    _ => self.part(&mut w, p, "", &mut inner, 2),
                }
            }
        }

        let envelope = if op.soap == "1.2" {
            ENVELOPE12
        } else {
            ENVELOPE11
        };
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<soapenv:Envelope xmlns:soapenv=\"{envelope}\""
        );
        if encoded && !w.prefixes.iter().any(|(n, _)| n == XSI) {
            w.tag(XSI, "type");
        }
        for (ns, prefix) in &w.prefixes {
            xml.push_str(&format!(" xmlns:{prefix}=\"{}\"", escape(ns)));
        }
        xml.push_str(">\n");
        if !head.is_empty() {
            xml.push_str(&format!("  <soapenv:Header>\n{head}  </soapenv:Header>\n"));
        }
        xml.push_str(&format!(
            "  <soapenv:Body>\n{inner}  </soapenv:Body>\n</soapenv:Envelope>\n"
        ));

        let action = soap_child(set, op.bound, "operation")
            .and_then(|o| set.attr(o, "soapAction"))
            .unwrap_or("");
        // A quote or a line break would end the header.
        let action: String = action
            .chars()
            .filter(|c| !c.is_control() && *c != '"')
            .collect();
        let kind = match (op.soap, action.as_str()) {
            ("1.2", "") => "Content-Type: application/soap+xml; charset=utf-8".to_string(),
            ("1.2", a) => {
                format!("Content-Type: application/soap+xml; charset=utf-8; action=\"{a}\"")
            }
            (_, a) => format!("Content-Type: text/xml; charset=utf-8\r\nSOAPAction: \"{a}\""),
        };
        let mut raw = format!("POST {target} HTTP/1.1\r\nHost: {authority}\r\n{kind}\r\n");
        for line in header_lines(options.headers)? {
            raw.push_str(&line);
            raw.push_str("\r\n");
        }
        raw.push_str(&format!("Content-Length: {}\r\n\r\n{xml}", xml.len()));
        Ok(Built {
            url: format!("{scheme}://{authority}{target}"),
            raw,
            notes: w.notes,
        })
    }

    /// Write one message part: the element it names, or an element of its
    /// own name with the type it names.
    fn part(&self, w: &mut Writer<'_, 'a>, part: Loc, ns: &str, out: &mut String, depth: usize) {
        let set = &self.set;
        if let Some(e) = set.attr(part, "element") {
            return w.global(set.qname(part, e), out, depth);
        }
        let ty = match set.attr(part, "type") {
            Some(t) => {
                let (ns, name) = set.qname(part, t);
                Type::Named(ns, name)
            }
            None => Type::Any,
        };
        let name = set.attr(part, "name").unwrap_or("part");
        w.typed(ns, name, ty, None, out, depth);
    }
}

fn is_soap(set: &Set, at: Loc, name: &str) -> bool {
    let doc = set.doc(at);
    doc.name(at.node) == name && matches!(doc.ns(at.node), SOAP11 | SOAP12)
}

fn soap_child(set: &Set, at: Loc, name: &str) -> Option<Loc> {
    set.children(at).find(|c| is_soap(set, *c, name))
}

/// The `soap:body` of an input, also inside a MIME multipart.
fn soap_body(set: &Set, input: Loc) -> Option<Loc> {
    soap_child(set, input, "body").or_else(|| {
        set.children(input)
            .flat_map(|multipart| set.children(multipart))
            .find_map(|part| soap_child(set, part, "body"))
    })
}

/// Extra header lines, checked: each `Name: value`.
pub fn header_lines(text: &str) -> Result<Vec<String>, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once(':') {
            Some((name, value))
                if !name.is_empty()
                    && !name.contains(|c: char| c.is_whitespace() || c.is_control())
                    && !value.contains(|c: char| c.is_control()) =>
            {
                Ok(l.to_string())
            }
            _ => Err(format!("{l:?} is not a header line (Name: value)")),
        })
        .collect()
}

/// A `GET` for a document, with extra header lines.
pub fn get(address: &str, headers: &[String]) -> Result<String, String> {
    let (_, authority, target) =
        url::split(address).ok_or_else(|| format!("{address:?} is not an http or https URL"))?;
    let mut raw = format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nAccept: */*\r\n");
    for h in headers {
        raw.push_str(h);
        raw.push_str("\r\n");
    }
    raw.push_str("Connection: close\r\n\r\n");
    Ok(raw)
}

/// An edited request as it goes on the wire: line ends in the head and
/// `Content-Length` put right, the body as it is.
pub fn on_the_wire(raw: &str) -> Result<String, String> {
    let (head, body) = [("\r\n\r\n", 4), ("\n\n", 2)]
        .iter()
        .filter_map(|(end, len)| raw.find(end).map(|i| (i, len)))
        .min()
        .map(|(i, len)| (&raw[..i], &raw[i + len..]))
        .ok_or("the request has no empty line after its headers")?;
    let mut out = String::with_capacity(raw.len() + 64);
    for line in head.lines() {
        let name = line.split(':').next().unwrap_or("");
        if !name.trim().eq_ignore_ascii_case("content-length") {
            out.push_str(line.trim_end());
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    Ok(out)
}
