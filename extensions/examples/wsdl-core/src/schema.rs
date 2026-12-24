//! Every definition of a set of WSDL and schema documents, by name, and the
//! example XML written from them.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::url;
use crate::xml::{Doc, Id};

pub const XSD: &str = "http://www.w3.org/2001/XMLSchema";
pub const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
pub const SOAPENC: &str = "http://schemas.xmlsoap.org/soap/encoding/";
pub const WSDL: &str = "http://schemas.xmlsoap.org/wsdl/";

/// Elements and attributes written for one request.
const MAX_ELEMENTS: usize = 2000;
/// How deep elements, and types built on types, are followed.
const MAX_DEPTH: usize = 40;
/// Notes kept for one request.
const MAX_NOTES: usize = 30;

/// Marks around every value, for the Intruder.
pub const MARK: char = '§';

/// A definition: its element, and the schema it stands in (an index into
/// `Set::schemas`; for WSDL definitions, their document's namespace).
#[derive(Clone, Copy, PartialEq)]
pub struct Loc {
    pub scope: u32,
    pub node: Id,
}

struct Scope<'a> {
    doc: &'a Doc<'a>,
    tns: &'a str,
    /// Included by a schema of another namespace, which it takes over.
    adopted: bool,
    elements_qualified: bool,
    attributes_qualified: bool,
}

/// Kind, namespace and name.
type Key<'a> = (&'a str, &'a str, &'a str);
type Names<'a> = BTreeMap<Key<'a>, Loc>;

/// The documents, with their definitions by kind, namespace and name.
pub struct Set<'a> {
    scopes: Vec<Scope<'a>>,
    schemas: Names<'a>,
    wsdl: Names<'a>,
    /// Types by the type they are derived from, and elements by the element
    /// they can stand in for.
    variants: BTreeMap<Key<'a>, Vec<(&'a str, &'a str)>>,
}

impl<'a> Set<'a> {
    /// `docs` are the documents with the addresses they came from.
    pub fn new(docs: &'a [(&'a str, Doc<'a>)]) -> Set<'a> {
        let mut set = Set {
            scopes: Vec::new(),
            schemas: BTreeMap::new(),
            wsdl: BTreeMap::new(),
            variants: BTreeMap::new(),
        };
        // Schemas to read: document, element, namespace taken over.
        let mut todo: Vec<(usize, Id, Option<&'a str>)> = Vec::new();
        for (i, (_, doc)) in docs.iter().enumerate() {
            if doc.is(0, XSD, "schema") {
                // One without a namespace may belong to those including it.
                if doc.attr(0, "targetNamespace").is_some() {
                    todo.push((i, 0, None));
                }
            } else if doc.is(0, WSDL, "definitions") {
                set.add_wsdl(doc);
                for types in doc.named(0, WSDL, "types") {
                    todo.extend(doc.named(types, XSD, "schema").map(|s| (i, s, None)));
                }
            }
        }
        let mut adopted: Vec<(usize, &'a str)> = Vec::new();
        let mut next = 0;
        while next < todo.len() || next == 0 {
            while let Some((i, node, take)) = todo.get(next).copied() {
                next += 1;
                let (base, doc) = &docs[i];
                let tns = take.unwrap_or(doc.attr(node, "targetNamespace").unwrap_or(""));
                set.add_schema(doc, node, tns, take.is_some());
                for c in doc.children(node) {
                    if !doc.is(c, XSD, "include") && !doc.is(c, XSD, "redefine") {
                        continue;
                    }
                    let at = url::join(base, doc.attr(c, "schemaLocation").unwrap_or(""));
                    let hit = docs.iter().position(|(u, d)| {
                        *u == at && d.is(0, XSD, "schema") && d.attr(0, "targetNamespace").is_none()
                    });
                    if let Some(j) = hit
                        && !adopted.contains(&(j, tns))
                    {
                        adopted.push((j, tns));
                        todo.push((j, 0, (!tns.is_empty()).then_some(tns)));
                    }
                }
            }
            // Those nobody includes have no namespace.
            for (i, (_, doc)) in docs.iter().enumerate() {
                if doc.is(0, XSD, "schema")
                    && doc.attr(0, "targetNamespace").is_none()
                    && !adopted.iter().any(|(j, _)| *j == i)
                {
                    adopted.push((i, ""));
                    todo.push((i, 0, None));
                }
            }
            if todo.is_empty() {
                break;
            }
        }
        set
    }

    fn add_wsdl(&mut self, doc: &'a Doc<'a>) {
        let tns = doc.attr(0, "targetNamespace").unwrap_or("");
        let scope = self.scopes.len() as u32;
        self.scopes.push(Scope {
            doc,
            tns,
            adopted: false,
            elements_qualified: false,
            attributes_qualified: false,
        });
        for node in doc.children(0) {
            if doc.ns(node) == WSDL
                && let Some(name) = doc.attr(node, "name")
            {
                self.wsdl
                    .entry((doc.name(node), tns, name))
                    .or_insert(Loc { scope, node });
            }
        }
    }

    fn add_schema(&mut self, doc: &'a Doc<'a>, node: Id, tns: &'a str, adopted: bool) {
        let scope = self.scopes.len() as u32;
        let qualified = |attr| doc.attr(node, attr) == Some("qualified");
        self.scopes.push(Scope {
            doc,
            tns,
            adopted,
            elements_qualified: qualified("elementFormDefault"),
            attributes_qualified: qualified("attributeFormDefault"),
        });
        for c in doc.children(node) {
            let Some(name) = doc.attr(c, "name").filter(|_| doc.ns(c) == XSD) else {
                continue;
            };
            let kind = match doc.name(c) {
                "complexType" | "simpleType" => "type",
                kind => kind,
            };
            let loc = Loc { scope, node: c };
            self.schemas.entry((kind, tns, name)).or_insert(loc);
            if kind == "type" {
                for content in doc.children(c) {
                    for step in doc.children(content) {
                        if let Some(base) = doc.attr(step, "base") {
                            self.add_variant(kind, loc, base, (tns, name));
                        }
                    }
                }
            } else if let Some(head) = doc.attr(c, "substitutionGroup") {
                self.add_variant(kind, loc, head, (tns, name));
            }
        }
    }

    fn add_variant(&mut self, kind: &'a str, at: Loc, of: &'a str, name: (&'a str, &'a str)) {
        let (ns, of) = self.qname(at, of);
        self.variants.entry((kind, ns, of)).or_default().push(name);
    }

    pub fn doc(&self, loc: Loc) -> &'a Doc<'a> {
        self.scopes[loc.scope as usize].doc
    }

    pub fn tns(&self, loc: Loc) -> &'a str {
        self.scopes[loc.scope as usize].tns
    }

    pub fn attr(&self, loc: Loc, name: &str) -> Option<&'a str> {
        self.doc(loc).attr(loc.node, name)
    }

    /// A QName written in an attribute of `loc`.
    pub fn qname(&self, loc: Loc, value: &'a str) -> (&'a str, &'a str) {
        let (ns, name) = self.doc(loc).qname(loc.node, value);
        let scope = &self.scopes[loc.scope as usize];
        if ns.is_empty() && scope.adopted {
            return (scope.tns, name);
        }
        (ns, name)
    }

    pub fn children(&self, loc: Loc) -> impl Iterator<Item = Loc> + 'a {
        self.doc(loc).children(loc.node).map(move |node| Loc {
            scope: loc.scope,
            node,
        })
    }

    /// The WSDL children of `loc` called `name`.
    pub fn wsdl_children(&self, loc: Loc, name: &'a str) -> impl Iterator<Item = Loc> + 'a {
        let doc = self.doc(loc);
        self.children(loc)
            .filter(move |c| doc.is(c.node, WSDL, name))
    }

    /// The WSDL definition an attribute of `at` names.
    pub fn wsdl_ref(&self, kind: &str, at: Loc, name: &'a str) -> Option<Loc> {
        let (ns, name) = self.qname(at, name);
        self.wsdl.get(&(kind, ns, name)).copied()
    }

    /// Every WSDL definition of one kind.
    pub fn wsdl_all(&self, kind: &'a str) -> impl Iterator<Item = (&'a str, Loc)> + '_ {
        self.wsdl
            .iter()
            .filter(move |((k, ..), _)| *k == kind)
            .map(|((_, _, name), loc)| (*name, *loc))
    }

    fn find(&self, kind: &str, (ns, name): (&str, &str)) -> Option<Loc> {
        self.schemas.get(&(kind, ns, name)).copied()
    }

    fn is_true(&self, loc: Loc, attr: &str) -> bool {
        matches!(self.attr(loc, attr), Some("true" | "1"))
    }

    /// What can really be sent where an abstract type or element is named.
    fn concrete(&self, kind: &'static str, name: (&str, &str)) -> Option<(&'a str, &'a str)> {
        let mut todo = self.variants.get(&(kind, name.0, name.1))?.clone();
        let mut i = 0;
        while i < todo.len() && i < 200 {
            let name = todo[i];
            if self
                .find(kind, name)
                .is_some_and(|l| !self.is_true(l, "abstract"))
            {
                return Some(name);
            }
            for n in self
                .variants
                .get(&(kind, name.0, name.1))
                .into_iter()
                .flatten()
            {
                if !todo.contains(n) {
                    todo.push(*n);
                }
            }
            i += 1;
        }
        None
    }
}

/// An element's type.
#[derive(Clone, Copy)]
pub enum Type<'a> {
    Named(&'a str, &'a str),
    Inline(Loc),
    /// None given: anything goes.
    Any,
}

/// How the example is written.
#[derive(Clone, Copy, Default)]
pub struct Style {
    /// Also write what may be left out.
    pub optional: bool,
    /// Put [`MARK`]s around every value.
    pub marked: bool,
    /// SOAP encoding: every element names its type.
    pub encoded: bool,
}

/// What an element holds: its attributes, and a text or child elements.
#[derive(Default)]
struct Content {
    attrs: String,
    names: Vec<String>,
    kids: String,
    text: Option<String>,
}

/// Writes example XML.
pub struct Writer<'s, 'a> {
    pub set: &'s Set<'a>,
    pub style: Style,
    /// Namespaces used so far, with their prefixes.
    pub prefixes: Vec<(String, String)>,
    pub notes: Vec<String>,
    /// The types being written, to see a type inside itself.
    within: Vec<Loc>,
    written: usize,
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

impl<'s, 'a> Writer<'s, 'a> {
    pub fn new(set: &'s Set<'a>, style: Style) -> Self {
        Writer {
            set,
            style,
            prefixes: Vec::new(),
            notes: Vec::new(),
            within: Vec::new(),
            written: 0,
        }
    }

    pub fn note(&mut self, note: String) {
        if self.notes.len() < MAX_NOTES && !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// `name` with a prefix for `ns`; without one when it has no namespace.
    pub fn tag(&mut self, ns: &str, name: &str) -> String {
        if ns.is_empty() {
            return name.to_string();
        }
        if let Some((_, p)) = self.prefixes.iter().find(|(n, _)| n == ns) {
            return format!("{p}:{name}");
        }
        let prefix = match ns {
            XSD => "xsd".to_string(),
            XSI => "xsi".to_string(),
            SOAPENC => "soapenc".to_string(),
            _ => {
                let own = |p: &&(String, String)| p.1.starts_with("ns");
                format!("ns{}", self.prefixes.iter().filter(own).count() + 1)
            }
        };
        let tag = format!("{prefix}:{name}");
        self.prefixes.push((ns.to_string(), prefix));
        tag
    }

    fn value(&self, v: &str) -> String {
        let v = escape(v);
        if self.style.marked {
            format!("{MARK}{v}{MARK}")
        } else {
            v
        }
    }

    /// Write the global element `name`.
    pub fn global(&mut self, name: (&'a str, &'a str), out: &mut String, depth: usize) {
        match self.set.find("element", name) {
            Some(loc) => self.element(loc, out, depth),
            None => {
                self.note(format!(
                    "element {} of {} is not defined in the documents read; it is left empty",
                    name.1, name.0
                ));
                let tag = self.tag(name.0, name.1);
                indent(out, depth);
                out.push_str(&format!("<{tag}/>\n"));
            }
        }
    }

    /// Write the element a declaration describes (or refers to).
    fn element(&mut self, loc: Loc, out: &mut String, depth: usize) {
        let set = self.set;
        if let Some(to) = set.attr(loc, "ref") {
            return self.global(set.qname(loc, to), out, depth);
        }
        let name = set.attr(loc, "name").unwrap_or("");
        let scope = &set.scopes[loc.scope as usize];
        let global = set.find("element", (scope.tns, name)) == Some(loc);
        if global && set.is_true(loc, "abstract") {
            match set.concrete("element", (scope.tns, name)) {
                Some(other) => {
                    self.note(format!("{name} is abstract; {} stands in for it", other.1));
                    return self.global(other, out, depth);
                }
                None => self.note(format!("{name} is abstract and nothing stands in for it")),
            }
        }
        let qualified = global
            || match set.attr(loc, "form") {
                Some(form) => form == "qualified",
                None => scope.elements_qualified,
            };
        let ns = if qualified { scope.tns } else { "" };
        let given = set.attr(loc, "fixed").or(set.attr(loc, "default"));
        self.typed(ns, name, type_of(set, loc), given, out, depth);
    }

    /// Write element `name` of type `ty`, with the value `given` when its
    /// declaration names one.
    pub fn typed(
        &mut self,
        ns: &str,
        name: &str,
        ty: Type<'a>,
        given: Option<&str>,
        out: &mut String,
        depth: usize,
    ) {
        self.written += 1;
        if self.written > MAX_ELEMENTS || depth > MAX_DEPTH {
            self.note("the message is too large; the rest of it is left out".to_string());
            return;
        }
        let set = self.set;
        let mut c = Content::default();
        let mut named = match ty {
            Type::Named(ns, name) => Some((ns, name)),
            _ => None,
        };
        let mut loc = match ty {
            Type::Named(ns, name) => set.find("type", (ns, name)),
            Type::Inline(loc) => Some(loc),
            Type::Any => None,
        };
        let mut say_type = self.style.encoded;
        if let (Some(at), Some(n)) = (loc, named)
            && set.is_true(at, "abstract")
        {
            match set.concrete("type", n) {
                Some(other) => {
                    self.note(format!(
                        "type {} of {name} is abstract; {} is used",
                        n.1, other.1
                    ));
                    named = Some(other);
                    loc = set.find("type", other);
                    say_type = true;
                }
                None => self.note(format!("type {} of {name} is abstract", n.1)),
            }
        }
        if let Some(n) = named.filter(|_| say_type) {
            let xsi = self.tag(XSI, "type");
            let ty = self.tag(n.0, n.1);
            c.attrs.push_str(&format!(" {xsi}=\"{ty}\""));
        }
        match loc {
            Some(at) if set.doc(at).name(at.node) == "complexType" => {
                if self.within.contains(&at) {
                    self.note(format!(
                        "{name} holds its own type again; it is left empty there"
                    ));
                } else {
                    self.within.push(at);
                    self.complex(at, &mut c, depth + 1);
                    self.within.pop();
                }
            }
            Some(at) => c.text = Some(self.simple(at, 0)),
            None => match named {
                Some((XSD | SOAPENC, "anyType" | "Array")) | None => {
                    self.note(format!("{name} may hold anything; it is left empty"));
                }
                Some((XSD | SOAPENC, t)) => c.text = Some(sample(t).to_string()),
                Some((ns, t)) => self.note(format!(
                    "type {t} of {ns} is not defined in the documents read; {name} is left empty"
                )),
            },
        }
        if let (Some(v), Some(_)) = (given, &c.text) {
            c.text = Some(v.to_string());
        }
        let tag = self.tag(ns, name);
        indent(out, depth);
        out.push_str(&format!("<{tag}{}", c.attrs));
        if let Some(text) = c.text {
            out.push_str(&format!(">{}</{tag}>\n", self.value(&text)));
        } else if c.kids.is_empty() {
            out.push_str("/>\n");
        } else {
            out.push_str(&format!(">\n{}", c.kids));
            indent(out, depth);
            out.push_str(&format!("</{tag}>\n"));
        }
    }

    /// The elements of a type, for a message part that is the whole body.
    pub fn contents(&mut self, name: (&'a str, &'a str), out: &mut String, depth: usize) {
        let mut c = Content::default();
        match self.set.find("type", name) {
            Some(at) if self.set.doc(at).name(at.node) == "complexType" => {
                self.within.push(at);
                self.complex(at, &mut c, depth);
                self.within.pop();
            }
            Some(at) => c.text = Some(self.simple(at, 0)),
            None if name.0 == XSD => c.text = Some(sample(name.1).to_string()),
            None => self.note(format!(
                "type {} of {} is not defined in the documents read",
                name.1, name.0
            )),
        }
        out.push_str(&c.kids);
        if let Some(t) = c.text {
            indent(out, depth);
            out.push_str(&format!("{}\n", self.value(&t)));
        }
    }

    /// The content of a complex type, or of a part of one.
    fn complex(&mut self, loc: Loc, c: &mut Content, depth: usize) {
        for child in self.set.children(loc) {
            match self.set.doc(child).name(child.node) {
                "simpleContent" | "complexContent" => {
                    for step in self.set.children(child) {
                        match self.set.doc(step).name(step.node) {
                            "extension" => self.derived(step, true, c, depth),
                            "restriction" => self.derived(step, false, c, depth),
                            _ => {}
                        }
                    }
                }
                "sequence" | "all" | "choice" | "group" => self.particle(child, c, depth),
                "attribute" => self.attribute(child, c),
                "attributeGroup" => {
                    let set = self.set;
                    if let Some(to) = set
                        .attr(child, "ref")
                        .and_then(|r| set.find("attributeGroup", set.qname(child, r)))
                        && !self.within.contains(&to)
                    {
                        self.within.push(to);
                        self.complex(to, c, depth);
                        self.within.pop();
                    }
                }
                _ => {}
            }
        }
    }

    /// A type built on another: the base's content first when it extends it.
    fn derived(&mut self, step: Loc, extends: bool, c: &mut Content, depth: usize) {
        let set = self.set;
        let base = set.qname(step, set.attr(step, "base").unwrap_or(""));
        if base == (SOAPENC, "Array") {
            return self.array(step, c, depth);
        }
        // What the base gives. A restriction repeats the elements it keeps,
        // but not the attributes.
        let mut from = Content::default();
        match set.find("type", base) {
            Some(at) if set.doc(at).name(at.node) == "complexType" => {
                if !self.within.contains(&at) {
                    self.within.push(at);
                    self.complex(at, &mut from, depth);
                    self.within.pop();
                }
            }
            Some(at) => from.text = Some(self.simple(at, 0)),
            None if base.0 == XSD && base.1 != "anyType" => {
                from.text = Some(sample(base.1).to_string());
            }
            None if base.0 == XSD => {}
            None => self.note(format!(
                "type {} of {} is not defined in the documents read",
                base.1, base.0
            )),
        }
        if !extends {
            from.kids.clear();
            if let Some(text) = &from.text {
                from.text = Some(self.facets(step, text));
            }
        }
        c.attrs.push_str(&from.attrs);
        c.names.append(&mut from.names);
        c.kids.push_str(&from.kids);
        c.text = from.text;
        self.complex(step, c, depth);
    }

    /// A SOAP-encoded array with one item.
    fn array(&mut self, step: Loc, c: &mut Content, depth: usize) {
        let set = self.set;
        let doc = set.doc(step);
        let of = set
            .children(step)
            .find_map(|a| Some((a, doc.attr_ns(a.node, WSDL, "arrayType")?)));
        let Some((at, of)) = of else {
            return self.complex(step, c, depth);
        };
        let (ns, name) = set.qname(at, of);
        let item = name.split('[').next().unwrap_or(name);
        let array = self.tag(SOAPENC, "arrayType");
        let ty = self.tag(ns, item);
        c.attrs.push_str(&format!(" {array}=\"{ty}[1]\""));
        self.typed("", "item", Type::Named(ns, item), None, &mut c.kids, depth);
    }

    fn optional(&self, loc: Loc) -> bool {
        self.set.attr(loc, "minOccurs") == Some("0")
    }

    /// Whether this element would hold a type that is being written.
    fn repeats(&self, loc: Loc) -> bool {
        let set = self.set;
        let mut at = loc;
        if let Some(to) = set.attr(loc, "ref") {
            match set.find("element", set.qname(loc, to)) {
                Some(l) => at = l,
                None => return false,
            }
        }
        let ty = match type_of(set, at) {
            Type::Named(ns, name) => set.find("type", (ns, name)),
            Type::Inline(l) => Some(l),
            Type::Any => None,
        };
        ty.is_some_and(|t| self.within.contains(&t))
    }

    fn particle(&mut self, loc: Loc, c: &mut Content, depth: usize) {
        let set = self.set;
        if set.attr(loc, "maxOccurs") == Some("0") || (self.optional(loc) && !self.style.optional) {
            return;
        }
        let times = set
            .attr(loc, "minOccurs")
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(1)
            .clamp(1, 3);
        for _ in 0..times {
            if self.written > MAX_ELEMENTS {
                return;
            }
            match set.doc(loc).name(loc.node) {
                "element" => {
                    if !(self.optional(loc) && self.repeats(loc)) {
                        self.element(loc, &mut c.kids, depth);
                    }
                }
                "sequence" | "all" => {
                    for child in set.children(loc) {
                        self.particle(child, c, depth);
                    }
                }
                "choice" => self.choice(loc, c, depth),
                "group" => {
                    let to = set
                        .attr(loc, "ref")
                        .and_then(|r| set.find("group", set.qname(loc, r)));
                    if let Some(to) = to.filter(|t| !self.within.contains(t)) {
                        self.within.push(to);
                        for child in set.children(to) {
                            self.particle(child, c, depth);
                        }
                        self.within.pop();
                    }
                }
                "any" => self.note(
                    "the schema allows any other element in one place; none is written".to_string(),
                ),
                _ => {}
            }
        }
    }

    /// Writes the first alternative that does not lead back into itself, and
    /// names the others.
    fn choice(&mut self, loc: Loc, c: &mut Content, depth: usize) {
        let set = self.set;
        let doc = set.doc(loc);
        let options: Vec<Loc> = set
            .children(loc)
            .filter(|o| doc.name(o.node) != "annotation")
            .collect();
        let element = |o: &Loc| doc.name(o.node) == "element";
        let Some(pick) = options
            .iter()
            .position(|o| !element(o) || !self.repeats(*o))
        else {
            return;
        };
        let label = |o: &Loc| {
            let name = set.attr(*o, "name").or(set.attr(*o, "ref"));
            crate::xml::split_name(name.unwrap_or("a group"))
                .1
                .to_string()
        };
        if options.len() > 1 {
            let others: Vec<String> = options
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != pick)
                .map(|(_, o)| label(o))
                .collect();
            self.note(format!(
                "a choice: {} is written; it could also be {}",
                label(&options[pick]),
                others.join(", ")
            ));
        }
        self.particle(options[pick], c, depth);
    }

    fn attribute(&mut self, loc: Loc, c: &mut Content) {
        let set = self.set;
        let usage = set.attr(loc, "use").unwrap_or("optional");
        if usage == "prohibited" || (usage != "required" && !self.style.optional) {
            return;
        }
        let mut at = loc;
        let mut ns = "";
        if let Some(to) = set.attr(loc, "ref") {
            let to = set.qname(loc, to);
            match set.find("attribute", to) {
                Some(l) => at = l,
                None => return,
            }
            ns = to.0;
        } else {
            let scope = &set.scopes[loc.scope as usize];
            let qualified = match set.attr(loc, "form") {
                Some(form) => form == "qualified",
                None => scope.attributes_qualified,
            };
            if qualified {
                ns = scope.tns;
            }
        }
        let Some(name) = set.attr(at, "name") else {
            return;
        };
        let tag = self.tag(ns, name);
        if c.names.contains(&tag) {
            return;
        }
        let fixed = |a: &str| set.attr(loc, a).or(set.attr(at, a));
        let value = match fixed("fixed").or(fixed("default")) {
            Some(v) => v.to_string(),
            None => match type_of(set, at) {
                Type::Named(ns, name) => match set.find("type", (ns, name)) {
                    Some(t) => self.simple(t, 0),
                    None => sample(name).to_string(),
                },
                Type::Inline(t) => self.simple(t, 0),
                Type::Any => sample("string").to_string(),
            },
        };
        self.written += 1;
        c.attrs
            .push_str(&format!(" {tag}=\"{}\"", self.value(&value)));
        c.names.push(tag);
    }

    /// An example value of a simple type.
    fn simple(&mut self, loc: Loc, depth: usize) -> String {
        let set = self.set;
        let one = |w: &mut Self, at: Loc, name: &'a str| {
            // A list or union names several types: the first will do.
            let name = name.split_ascii_whitespace().next().unwrap_or("");
            let (ns, name) = set.qname(at, name);
            match set.find("type", (ns, name)) {
                Some(t) if depth < MAX_DEPTH && set.doc(t).name(t.node) == "simpleType" => {
                    w.simple(t, depth + 1)
                }
                _ => sample(name).to_string(),
            }
        };
        for step in set.children(loc) {
            let kind = set.doc(step).name(step.node);
            let named = match kind {
                "restriction" => "base",
                "list" => "itemType",
                "union" => "memberTypes",
                _ => continue,
            };
            let value = match set.attr(step, named) {
                Some(name) => one(self, step, name),
                None => set
                    .children(step)
                    .find(|c| set.doc(*c).name(c.node) == "simpleType")
                    .filter(|_| depth < MAX_DEPTH)
                    .map_or(String::new(), |c| self.simple(c, depth + 1)),
            };
            return if kind == "restriction" {
                self.facets(step, &value)
            } else {
                value
            };
        }
        sample("string").to_string()
    }

    /// `value` made to fit a restriction's facets.
    fn facets(&mut self, step: Loc, value: &str) -> String {
        let set = self.set;
        let doc = set.doc(step);
        let mut value = value.to_string();
        for f in set.children(step) {
            let Some(v) = set.attr(f, "value") else {
                continue;
            };
            let len = value.chars().count();
            let number = |s: &str| s.parse::<f64>().ok();
            match doc.name(f.node) {
                "enumeration" => return v.to_string(),
                "pattern" => self.note(format!(
                    "a value has to match the pattern {v}; check {value:?}"
                )),
                facet @ ("length" | "minLength" | "maxLength") => {
                    let Ok(want) = v.parse::<usize>() else {
                        continue;
                    };
                    if len < want && facet != "maxLength" {
                        value.extend(core::iter::repeat_n('a', want.min(4096) - len.min(4096)));
                    } else if len > want && facet != "minLength" {
                        value = value.chars().take(want).collect();
                    }
                }
                facet @ ("fractionDigits" | "totalDigits") => {
                    let (Some((whole, rest)), Ok(max)) =
                        (value.split_once('.'), v.parse::<usize>())
                    else {
                        continue;
                    };
                    let max = match facet {
                        "fractionDigits" => max,
                        _ => max.saturating_sub(whole.trim_start_matches('-').len()),
                    };
                    let rest: String = rest.chars().take(max).collect();
                    value = if rest.is_empty() {
                        whole.to_string()
                    } else {
                        format!("{whole}.{rest}")
                    };
                }
                facet @ ("minInclusive" | "maxInclusive" | "minExclusive" | "maxExclusive") => {
                    // Dates and other values are not compared.
                    let (Some(have), Some(limit)) = (number(&value), number(v)) else {
                        continue;
                    };
                    let step = match facet {
                        "minExclusive" => 1.0,
                        "maxExclusive" => -1.0,
                        _ => 0.0,
                    };
                    let fits = match facet {
                        "minInclusive" => have >= limit,
                        "minExclusive" => have > limit,
                        "maxInclusive" => have <= limit,
                        _ => have < limit,
                    };
                    if !fits {
                        value = if step == 0.0 {
                            v.to_string()
                        } else {
                            (limit + step).to_string()
                        };
                    }
                }
                _ => {}
            }
        }
        value
    }
}

/// The type a declaration names, holds, or takes from the element it can
/// stand in for.
fn type_of<'a>(set: &Set<'a>, loc: Loc) -> Type<'a> {
    let mut at = loc;
    for _ in 0..MAX_DEPTH {
        if let Some(name) = set.attr(at, "type") {
            let (ns, name) = set.qname(at, name);
            return Type::Named(ns, name);
        }
        let inline = set
            .children(at)
            .find(|c| matches!(set.doc(*c).name(c.node), "complexType" | "simpleType"));
        if let Some(l) = inline {
            return Type::Inline(l);
        }
        let head = set
            .attr(at, "substitutionGroup")
            .and_then(|h| set.find("element", set.qname(at, h)));
        match head {
            Some(h) => at = h,
            None => break,
        }
    }
    Type::Any
}

/// An example of a built-in type.
fn sample(name: &str) -> &'static str {
    match name {
        "boolean" => "true",
        "byte" | "short" | "int" | "integer" | "long" | "unsignedByte" | "unsignedShort"
        | "unsignedInt" | "unsignedLong" | "positiveInteger" | "nonNegativeInteger" => "1",
        "negativeInteger" | "nonPositiveInteger" => "-1",
        "decimal" | "float" | "double" => "1.5",
        "date" => "2024-01-31",
        "dateTime" => "2024-01-31T12:00:00Z",
        "time" => "12:00:00",
        "duration" => "P1D",
        "gYear" => "2024",
        "gYearMonth" => "2024-01",
        "gMonth" => "--01",
        "gMonthDay" => "--01-31",
        "gDay" => "---31",
        "base64Binary" | "base64" => "ZXhhbXBsZQ==",
        "hexBinary" => "6578",
        "anyURI" => "https://example.com/",
        "language" => "en",
        _ => "example",
    }
}
