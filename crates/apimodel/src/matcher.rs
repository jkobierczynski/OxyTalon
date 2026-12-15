//! Path templates and the router that maps a request to its operation.
//!
//! A template is a path whose segments are literal, a parameter
//! (`{petId}`), or a mix of both (`{name}.{ext}`, `v{version}`). When
//! several templates match a path, the most specific one wins: more
//! literal segments first, then more literal characters, then fewer
//! parameters; `/users/me` beats `/users/{id}`.

use std::collections::BTreeMap;

use oxytalon_model::Error;
use serde::Serialize;

use crate::{Api, OpKind};

/// Longest template accepted.
const MAX_TEMPLATE: usize = 2048;
/// Most segments in a template or a matched path.
const MAX_SEGMENTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Lit(String),
    Param(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    Param(String),
    /// Literal text and parameters in one segment.
    Mixed(Vec<Part>),
}

/// A parsed path template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathTemplate {
    segs: Vec<Seg>,
}

impl PathTemplate {
    /// Parse `/pets/{petId}`. Empty segments (a doubled or trailing `/`)
    /// are dropped; braces must pair up and name a parameter.
    pub fn parse(template: &str) -> Result<Self, Error> {
        if template.len() > MAX_TEMPLATE {
            return Err(Error::invalid("path template too long"));
        }
        let mut segs = Vec::new();
        for raw in template.split('/').filter(|s| !s.is_empty()) {
            let mut parts = Vec::new();
            let mut rest = raw;
            while !rest.is_empty() {
                match rest.find('{') {
                    Some(0) => {
                        let end = rest.find('}').ok_or_else(|| {
                            Error::invalid(format!("unclosed {{ in path template {template:?}"))
                        })?;
                        let name = &rest[1..end];
                        if name.is_empty() || name.contains('{') {
                            return Err(Error::invalid(format!(
                                "bad parameter in path template {template:?}"
                            )));
                        }
                        // Two parameters with nothing between them cannot
                        // be told apart.
                        if matches!(parts.last(), Some(Part::Param(_))) {
                            return Err(Error::invalid(format!(
                                "adjacent parameters in path template {template:?}"
                            )));
                        }
                        parts.push(Part::Param(name.to_string()));
                        rest = &rest[end + 1..];
                    }
                    Some(i) => {
                        parts.push(Part::Lit(rest[..i].to_string()));
                        rest = &rest[i..];
                    }
                    None => {
                        if rest.contains('}') {
                            return Err(Error::invalid(format!(
                                "stray }} in path template {template:?}"
                            )));
                        }
                        parts.push(Part::Lit(rest.to_string()));
                        rest = "";
                    }
                }
            }
            segs.push(match parts.as_slice() {
                [Part::Lit(l)] => Seg::Lit(l.clone()),
                [Part::Param(p)] => Seg::Param(p.clone()),
                _ => Seg::Mixed(parts),
            });
            if segs.len() > MAX_SEGMENTS {
                return Err(Error::invalid("path template has too many segments"));
            }
        }
        Ok(Self { segs })
    }

    /// The parameter names, in order.
    pub fn params(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for s in &self.segs {
            match s {
                Seg::Param(p) => out.push(p.as_str()),
                Seg::Mixed(parts) => out.extend(parts.iter().filter_map(|p| match p {
                    Part::Param(n) => Some(n.as_str()),
                    Part::Lit(_) => None,
                })),
                Seg::Lit(_) => {}
            }
        }
        out
    }

    /// Match path segments; the parameters' values (percent-decoded) on
    /// success.
    fn matches(&self, path: &[&str]) -> Option<Vec<(String, String)>> {
        if path.len() != self.segs.len() {
            return None;
        }
        let mut out = Vec::new();
        for (seg, actual) in self.segs.iter().zip(path) {
            match seg {
                Seg::Lit(l) => {
                    if l != actual && *l != pct_decode(actual) {
                        return None;
                    }
                }
                Seg::Param(name) => out.push((name.clone(), pct_decode(actual))),
                Seg::Mixed(parts) => out.extend(match_mixed(parts, actual)?),
            }
        }
        Some(out)
    }

    /// (literal segments, literal characters, minus parameters): higher is
    /// more specific.
    fn specificity(&self) -> (usize, usize, isize) {
        let mut lit_segs = 0;
        let mut lit_chars = 0;
        let mut params = 0isize;
        for s in &self.segs {
            match s {
                Seg::Lit(l) => {
                    lit_segs += 1;
                    lit_chars += l.len();
                }
                Seg::Param(_) => params += 1,
                Seg::Mixed(parts) => {
                    for p in parts {
                        match p {
                            Part::Lit(l) => lit_chars += l.len(),
                            Part::Param(_) => params += 1,
                        }
                    }
                }
            }
        }
        (lit_segs, lit_chars, -params)
    }
}

/// Match a mixed segment: literals in order, each parameter taking the
/// shortest non-empty text before the next literal (the last one takes
/// the rest).
fn match_mixed(parts: &[Part], actual: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut rest = actual;
    let mut i = 0;
    while i < parts.len() {
        match &parts[i] {
            Part::Lit(l) => rest = rest.strip_prefix(l.as_str())?,
            Part::Param(name) => {
                let value = match parts.get(i + 1) {
                    Some(Part::Lit(next)) => {
                        // Skip the first byte so the value is never empty.
                        let first = rest.chars().next()?.len_utf8();
                        let at = rest[first..].find(next.as_str())? + first;
                        let v = &rest[..at];
                        rest = &rest[at..];
                        v
                    }
                    _ => std::mem::take(&mut rest),
                };
                if value.is_empty() {
                    return None;
                }
                out.push((name.clone(), pct_decode(value)));
            }
        }
        i += 1;
    }
    rest.is_empty().then_some(out)
}

/// Percent-decode, keeping invalid escapes as they are.
fn pct_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// The path segments of a request target: query and fragment dropped,
/// empty segments dropped. `None` past [`MAX_SEGMENTS`].
fn segments(target: &str) -> Option<Vec<&str>> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    // An absolute-form target (`http://host/path`) keeps only its path.
    let path = match path.find("://") {
        Some(i) => path[i + 3..].find('/').map_or("/", |j| &path[i + 3 + j..]),
        None => path,
    };
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    (segs.len() <= MAX_SEGMENTS).then_some(segs)
}

/// What a request matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Match {
    /// An operation: its index in [`Api::operations`] and the path
    /// parameters' values.
    Operation {
        index: usize,
        params: Vec<(String, String)>,
    },
    /// A documented path, but not with this method: the operations on
    /// that path.
    MethodNotDocumented { indexes: Vec<usize> },
    /// Nothing documented.
    None,
}

#[derive(Debug, Clone)]
struct Entry {
    index: usize,
    method: String,
    template: PathTemplate,
    /// The template's text, to group methods of one path.
    text: String,
}

/// Maps requests to the HTTP operations of one API. GraphQL operations
/// share their endpoint's path, so they are matched by [`Router::graphql`].
#[derive(Debug, Clone)]
pub struct Router {
    entries: Vec<Entry>,
    /// Server base paths, longest first; `""` last.
    bases: Vec<String>,
    /// GraphQL operations: (operation type, field) to index.
    graphql: BTreeMap<(String, String), usize>,
    /// The paths GraphQL operations are served at.
    graphql_paths: Vec<PathTemplate>,
}

impl Router {
    pub fn new(api: &Api) -> Self {
        let mut entries = Vec::new();
        let mut graphql = BTreeMap::new();
        let mut graphql_paths: Vec<PathTemplate> = Vec::new();
        for (index, op) in api.operations.iter().enumerate() {
            let Ok(template) = PathTemplate::parse(&op.path) else {
                continue;
            };
            match &op.kind {
                OpKind::Http => entries.push(Entry {
                    index,
                    method: op.method.to_ascii_uppercase(),
                    template,
                    text: op.path.trim_end_matches('/').to_string(),
                }),
                OpKind::Graphql {
                    operation_type,
                    field,
                } => {
                    graphql.insert((operation_type.clone(), field.clone()), index);
                    if !graphql_paths.contains(&template) {
                        graphql_paths.push(template);
                    }
                }
            }
        }
        // Most specific first; ties keep the description's order.
        entries.sort_by(|a, b| {
            b.template
                .specificity()
                .cmp(&a.template.specificity())
                .then(a.index.cmp(&b.index))
        });
        let mut bases: Vec<String> = api
            .servers
            .iter()
            .map(|s| s.base_path.trim_end_matches('/').to_string())
            .collect();
        bases.push(String::new());
        bases.sort_by_key(|b| std::cmp::Reverse(b.len()));
        bases.dedup();
        Self {
            entries,
            bases,
            graphql,
            graphql_paths,
        }
    }

    /// Match a method and request target (origin or absolute form; query
    /// ignored). A path under a server's base path is matched below it;
    /// a path that fits no base path is matched as it is.
    pub fn route(&self, method: &str, target: &str) -> Match {
        let Some(segs) = segments(target) else {
            return Match::None;
        };
        let method = method.to_ascii_uppercase();
        let mut path_only: Option<Vec<usize>> = None;
        for base in &self.bases {
            let base_segs: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() < base_segs.len() || segs[..base_segs.len()] != base_segs[..] {
                continue;
            }
            let rest = &segs[base_segs.len()..];
            // The most specific template with this method wins; when none
            // has it, the most specific matching path names what is
            // documented there.
            let mut hit_text: Option<&str> = None;
            for e in &self.entries {
                let Some(params) = e.template.matches(rest) else {
                    continue;
                };
                if e.method == method
                    // HEAD is answered by GET.
                    || (method == "HEAD" && e.method == "GET" && !self.has(&e.text, "HEAD"))
                {
                    return Match::Operation {
                        index: e.index,
                        params,
                    };
                }
                let text = *hit_text.get_or_insert(e.text.as_str());
                if e.text == text {
                    path_only.get_or_insert_with(Vec::new).push(e.index);
                }
            }
            if path_only.is_some() {
                break;
            }
        }
        match path_only {
            Some(mut indexes) => {
                indexes.sort_unstable();
                indexes.dedup();
                Match::MethodNotDocumented { indexes }
            }
            None => Match::None,
        }
    }

    fn has(&self, text: &str, method: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.text == text && e.method == method)
    }

    /// Whether `target` is one of the API's GraphQL endpoints.
    pub fn is_graphql_endpoint(&self, target: &str) -> bool {
        let Some(segs) = segments(target) else {
            return false;
        };
        self.graphql_paths
            .iter()
            .any(|t| t.matches(&segs).is_some())
    }

    /// The GraphQL operations a request selects, given its root fields as
    /// (operation type, field name). Fields the schema does not have are
    /// left out.
    pub fn graphql(&self, fields: &[(&str, &str)]) -> Vec<usize> {
        let mut out: Vec<usize> = fields
            .iter()
            .filter_map(|(t, f)| self.graphql.get(&(t.to_string(), f.to_string())).copied())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// A route for a path no operation documents, with values that look like
/// ids collapsed, so requests to one resource group together:
/// `/users/42/orders/9f86d081-...` becomes `/users/{id}/orders/{uuid}`.
pub fn infer_route(target: &str) -> String {
    let Some(segs) = segments(target) else {
        return "/".into();
    };
    let mut out = String::new();
    for s in segs {
        out.push('/');
        out.push_str(&collapse(s));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn collapse(seg: &str) -> String {
    let s = pct_decode(seg);
    let b = s.as_bytes();
    if !b.is_empty() && b.iter().all(u8::is_ascii_digit) {
        return "{id}".into();
    }
    if b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    {
        return "{uuid}".into();
    }
    if b.len() >= 16 && b.iter().all(u8::is_ascii_hexdigit) && b.iter().any(u8::is_ascii_digit) {
        return "{hash}".into();
    }
    if s.contains('@') && s.contains('.') {
        return "{email}".into();
    }
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let letters = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
    if b.len() >= 20 && digits >= 3 && letters >= 3 && !s.contains('.') {
        return "{token}".into();
    }
    seg.to_string()
}
