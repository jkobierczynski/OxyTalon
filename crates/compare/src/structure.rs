//! Structural comparison: both bodies flattened into paths (`$.user.role`,
//! `/html[1]/body[1]/form[1]/input[2]/@value`) with their kind and value,
//! then compared path by path. A whole added or removed subtree is
//! reported once, at its root.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::mask::Masker;

/// Most nodes read from one body; the rest are not compared.
pub const MAX_NODES: usize = 50_000;
/// Longest value kept in a change.
const MAX_VALUE: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Json,
    Xml,
    Html,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Xml => "xml",
            Format::Html => "html",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Only in B.
    Added,
    /// Only in A.
    Removed,
    /// In both, of a different kind (object and string, say).
    TypeChanged,
    /// In both, with a different value.
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathChange {
    pub path: String,
    pub kind: ChangeKind,
    /// The value (or node kind) in A and in B, cut short.
    pub a: Option<String>,
    pub b: Option<String>,
    /// A dynamic value (timestamp, token, ignored key): not a real difference.
    pub ignored: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructDiff {
    pub format: Format,
    pub a_nodes: usize,
    pub b_nodes: usize,
    /// Same paths and kinds (values may differ), ignored changes aside.
    pub same_shape: bool,
    /// Paths added, removed or of another kind (not ignored).
    pub shape_changes: usize,
    /// Paths whose value differs (not ignored).
    pub value_changes: usize,
    pub ignored: usize,
    pub changes: Vec<PathChange>,
    /// A body had more than [`MAX_NODES`] nodes.
    pub truncated: bool,
}

#[derive(Debug, Clone)]
struct Node {
    path: String,
    /// The last key or name (for dynamic-key checks).
    key: String,
    kind: &'static str,
    value: Option<String>,
    /// A value the document marks as dynamic (a hidden CSRF input's value).
    dynamic: bool,
}

/// Which structured format a body is in, from its content type or a sniff.
pub fn detect(content_type: &str, body: &str) -> Option<Format> {
    let ct = content_type.to_ascii_lowercase();
    let t = body.trim_start();
    if ct.contains("json") {
        return Some(Format::Json);
    }
    if ct.contains("html") {
        return Some(Format::Html);
    }
    if ct.contains("xml") {
        return Some(Format::Xml);
    }
    if (t.starts_with('{') || t.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(t).is_ok()
    {
        return Some(Format::Json);
    }
    if t.starts_with('<') {
        let head = t[..t.len().min(512)].to_ascii_lowercase();
        return Some(
            if head.contains("<html") || head.contains("<!doctype html") {
                Format::Html
            } else {
                Format::Xml
            },
        );
    }
    None
}

fn cut(s: &str) -> String {
    if s.chars().count() <= MAX_VALUE {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(MAX_VALUE).collect::<String>())
    }
}

fn json_nodes(v: &serde_json::Value) -> (Vec<Node>, bool) {
    fn walk(v: &serde_json::Value, path: String, key: String, out: &mut Vec<Node>) -> bool {
        if out.len() >= MAX_NODES {
            return false;
        }
        use serde_json::Value as V;
        let (kind, value) = match v {
            V::Null => ("null", None),
            V::Bool(b) => ("boolean", Some(b.to_string())),
            V::Number(n) => ("number", Some(n.to_string())),
            V::String(s) => ("string", Some(s.clone())),
            V::Array(a) => ("array", Some(format!("{} item(s)", a.len()))),
            V::Object(_) => ("object", None),
        };
        out.push(Node {
            path: path.clone(),
            key: key.clone(),
            kind,
            value,
            dynamic: false,
        });
        match v {
            V::Array(a) => a
                .iter()
                .enumerate()
                .all(|(i, x)| walk(x, format!("{path}[{i}]"), key.clone(), out)),
            V::Object(o) => o.iter().all(|(k, x)| {
                let p = if k.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    format!("{path}.{k}")
                } else {
                    format!("{path}[{k:?}]")
                };
                walk(x, p, k.clone(), out)
            }),
            _ => true,
        }
    }
    let mut out = Vec::new();
    let complete = walk(v, "$".into(), String::new(), &mut out);
    (out, !complete)
}

const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// A tolerant markup reader: elements, attributes and text, no entities
/// decoded, unclosed tags closed by their parent's end.
fn markup_nodes(s: &str, html: bool, masker: &Masker) -> (Vec<Node>, bool) {
    struct Open {
        name: String,
        path: String,
        counts: HashMap<String, usize>,
        text: String,
    }
    let mut out: Vec<Node> = Vec::new();
    let mut stack: Vec<Open> = vec![Open {
        name: String::new(),
        path: String::new(),
        counts: HashMap::new(),
        text: String::new(),
    }];
    let flush_text = |o: &mut Open, out: &mut Vec<Node>| {
        let t = o.text.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() && !o.path.is_empty() {
            out.push(Node {
                path: format!("{}/text()", o.path),
                key: o.name.clone(),
                kind: "text",
                value: Some(t),
                dynamic: false,
            });
        }
        o.text.clear();
    };
    let close = |stack: &mut Vec<Open>, out: &mut Vec<Node>| {
        if let Some(mut o) = stack.pop() {
            flush_text(&mut o, out);
        }
    };
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut truncated = false;
    while i < s.len() {
        if out.len() >= MAX_NODES {
            truncated = true;
            break;
        }
        if bytes[i] != b'<' {
            let end = s[i..].find('<').map_or(s.len(), |j| i + j);
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&s[i..end]);
                top.text.push(' ');
            }
            i = end;
            continue;
        }
        let rest = &s[i..];
        if rest.starts_with("<!--") {
            i = rest.find("-->").map_or(s.len(), |j| i + j + 3);
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            let end = rest.find("]]>").map_or(s.len(), |j| i + j);
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&s[i + 9..end.max(i + 9)]);
            }
            i = (end + 3).min(s.len());
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            i = rest.find('>').map_or(s.len(), |j| i + j + 1);
            continue;
        }
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = &rest[1..gt];
        i += gt + 1;
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim().to_ascii_lowercase();
            // Close up to the matching element, if it is open.
            if let Some(pos) = stack.iter().rposition(|o| o.name == name) {
                while stack.len() > pos.max(1) {
                    close(&mut stack, &mut out);
                }
            }
            continue;
        }
        let self_closing = tag.trim_end().ends_with('/');
        let tag = tag.trim_end().trim_end_matches('/');
        let name_end = tag.find(|c: char| c.is_whitespace()).unwrap_or(tag.len());
        let raw_name = &tag[..name_end];
        if raw_name.is_empty() {
            continue;
        }
        let name = if html {
            raw_name.to_ascii_lowercase()
        } else {
            raw_name.to_string()
        };
        let parent = stack.last_mut().expect("root");
        let n = parent.counts.entry(name.clone()).or_default();
        *n += 1;
        let path = format!("{}/{}[{}]", parent.path, name, n);
        out.push(Node {
            path: path.clone(),
            key: name.clone(),
            kind: "element",
            value: None,
            dynamic: false,
        });
        let attrs = parse_attrs(&tag[name_end..]);
        // `<input name="csrf_token" value="…">`, `<meta name="csrf-token" content="…">`.
        let dynamic_field = attrs.iter().any(|(k, v)| {
            (k.eq_ignore_ascii_case("name") || k.eq_ignore_ascii_case("id"))
                && masker.dynamic_key(v, "")
        });
        for (k, v) in attrs {
            let dynamic = dynamic_field
                && (k.eq_ignore_ascii_case("value") || k.eq_ignore_ascii_case("content"));
            out.push(Node {
                path: format!("{path}/@{k}"),
                key: k.clone(),
                kind: "attribute",
                value: Some(v),
                dynamic,
            });
        }
        let lname = name.to_ascii_lowercase();
        if html && (lname == "script" || lname == "style") && !self_closing {
            // Raw text up to the end tag.
            let end_tag = format!("</{lname}");
            let end = s[i..]
                .to_ascii_lowercase()
                .find(&end_tag)
                .map_or(s.len(), |j| i + j);
            let text = s[i..end].split_whitespace().collect::<Vec<_>>().join(" ");
            if !text.is_empty() {
                out.push(Node {
                    path: format!("{path}/text()"),
                    key: lname.clone(),
                    kind: "text",
                    value: Some(text),
                    dynamic: false,
                });
            }
            i = s[end..].find('>').map_or(s.len(), |j| end + j + 1);
            continue;
        }
        if self_closing || (html && VOID.contains(&lname.as_str())) {
            continue;
        }
        stack.push(Open {
            name,
            path,
            counts: HashMap::new(),
            text: String::new(),
        });
    }
    while stack.len() > 1 {
        close(&mut stack, &mut out);
    }
    (out, truncated)
}

fn parse_attrs(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' {
            i += 1;
        }
        if start == i {
            break;
        }
        let name = s[start..i].to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let vs = i + 1;
                let ve = s[vs..].find(q as char).map_or(s.len(), |j| vs + j);
                value = s[vs..ve].to_string();
                i = (ve + 1).min(b.len());
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = s[vs..i].to_string();
            }
        }
        out.push((name, value));
    }
    out
}

/// The parent of a path: `$.a.b` → `$.a`, `$.a[2]` → `$.a`, `/x[1]/@id` → `/x[1]`.
fn parent(path: &str) -> Option<&str> {
    let cut = if path.starts_with('/') {
        path.rfind('/')?
    } else {
        path.rfind(['.', '['])?
    };
    (cut > 0).then(|| &path[..cut])
}

/// Compare two bodies of `format`. `None` when one does not parse (JSON).
pub fn diff(format: Format, a: &str, b: &str, masker: &Masker) -> Option<StructDiff> {
    let ((na, ta), (nb, tb)) = match format {
        Format::Json => {
            let va: serde_json::Value = serde_json::from_str(a.trim()).ok()?;
            let vb: serde_json::Value = serde_json::from_str(b.trim()).ok()?;
            (json_nodes(&va), json_nodes(&vb))
        }
        Format::Xml | Format::Html => {
            let html = format == Format::Html;
            (markup_nodes(a, html, masker), markup_nodes(b, html, masker))
        }
    };
    let ib: HashMap<&str, usize> = nb
        .iter()
        .enumerate()
        .map(|(i, n)| (n.path.as_str(), i))
        .collect();
    let ia: HashMap<&str, usize> = na
        .iter()
        .enumerate()
        .map(|(i, n)| (n.path.as_str(), i))
        .collect();
    let mut changes = Vec::new();
    let mut gone: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for x in &na {
        match ib.get(x.path.as_str()) {
            None => {
                gone.insert(&x.path);
                if parent(&x.path).is_some_and(|p| gone.contains(p)) {
                    continue;
                }
                changes.push(PathChange {
                    path: x.path.clone(),
                    kind: ChangeKind::Removed,
                    a: Some(x.value.as_deref().map_or_else(|| x.kind.to_string(), cut)),
                    b: None,
                    ignored: masker.dynamic_key(&x.key, &x.path),
                });
            }
            Some(&j) => {
                let y = &nb[j];
                if x.kind != y.kind {
                    changes.push(PathChange {
                        path: x.path.clone(),
                        kind: ChangeKind::TypeChanged,
                        a: Some(x.kind.to_string()),
                        b: Some(y.kind.to_string()),
                        ignored: false,
                    });
                } else if x.value != y.value {
                    let (va, vb) = (
                        x.value.clone().unwrap_or_default(),
                        y.value.clone().unwrap_or_default(),
                    );
                    let ignored = x.dynamic
                        || y.dynamic
                        || masker.dynamic_key(&x.key, &x.path)
                        || masker.mask(&va).text == masker.mask(&vb).text;
                    changes.push(PathChange {
                        path: x.path.clone(),
                        kind: ChangeKind::Changed,
                        a: Some(cut(&va)),
                        b: Some(cut(&vb)),
                        ignored,
                    });
                }
            }
        }
    }
    let mut new: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for y in &nb {
        if ia.contains_key(y.path.as_str()) {
            continue;
        }
        new.insert(&y.path);
        if parent(&y.path).is_some_and(|p| new.contains(p)) {
            continue;
        }
        changes.push(PathChange {
            path: y.path.clone(),
            kind: ChangeKind::Added,
            a: None,
            b: Some(y.value.as_deref().map_or_else(|| y.kind.to_string(), cut)),
            ignored: masker.dynamic_key(&y.key, &y.path),
        });
    }
    let shape_changes = changes
        .iter()
        .filter(|c| !c.ignored && c.kind != ChangeKind::Changed)
        .count();
    let value_changes = changes
        .iter()
        .filter(|c| !c.ignored && c.kind == ChangeKind::Changed)
        .count();
    let ignored = changes.iter().filter(|c| c.ignored).count();
    Some(StructDiff {
        format,
        a_nodes: na.len(),
        b_nodes: nb.len(),
        same_shape: shape_changes == 0,
        shape_changes,
        value_changes,
        ignored,
        changes,
        truncated: ta || tb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> Masker {
        Masker::new(true, &[], &[]).unwrap()
    }

    #[test]
    fn json_paths() {
        let a = r#"{"user":{"id":7,"name":"alice","role":"user"},"items":[1,2],"csrf":"x1","at":"2026-12-07T10:00:00Z"}"#;
        let b = r#"{"user":{"id":7,"name":"alice","role":"admin","flags":{"beta":true}},"items":[1,2,3],"csrf":"y2","at":"2026-12-07T10:00:09Z"}"#;
        let d = diff(Format::Json, a, b, &masker()).unwrap();
        let find = |p: &str| {
            d.changes
                .iter()
                .find(|c| c.path == p)
                .unwrap_or_else(|| panic!("{p}: {d:#?}"))
        };
        assert_eq!(find("$.user.role").kind, ChangeKind::Changed);
        assert!(!find("$.user.role").ignored);
        // A new subtree once, at its root.
        assert_eq!(find("$.user.flags").kind, ChangeKind::Added);
        assert!(d.changes.iter().all(|c| c.path != "$.user.flags.beta"));
        assert_eq!(find("$.items[2]").kind, ChangeKind::Added);
        assert!(find("$.csrf").ignored, "dynamic key");
        assert!(find("$.at").ignored, "both timestamps");
        assert_eq!((d.shape_changes, d.value_changes), (2, 2), "{d:#?}");
        assert!(!d.same_shape);
        let t = diff(Format::Json, r#"{"a":1}"#, r#"{"a":"1"}"#, &masker()).unwrap();
        assert_eq!(t.changes[0].kind, ChangeKind::TypeChanged);
        assert!(diff(Format::Json, "{", "{}", &masker()).is_none());
    }

    #[test]
    fn markup_paths() {
        let a = r#"<!doctype html><html><body><h1>Hello alice</h1>
            <form><input type="hidden" name="csrf_token" value="abc123"><input name="q"></form>
            <ul><li>one</li><li>two</li></ul><script>var t = 1;</script></body></html>"#;
        let b = r#"<!doctype html><html><body><h1>Hello bob</h1>
            <form><input type="hidden" name="csrf_token" value="zzz999"><input name="q"></form>
            <ul><li>one</li></ul><p class=admin>Admin panel<br></p><script>var t = 1;</script></body></html>"#;
        let d = diff(Format::Html, a, b, &masker()).unwrap();
        let find = |p: &str| {
            d.changes
                .iter()
                .find(|c| c.path == p)
                .unwrap_or_else(|| panic!("{p}: {d:#?}"))
        };
        assert_eq!(
            find("/html[1]/body[1]/h1[1]/text()").b.as_deref(),
            Some("Hello bob")
        );
        assert!(find("/html[1]/body[1]/form[1]/input[1]/@value").ignored);
        assert_eq!(
            find("/html[1]/body[1]/ul[1]/li[2]").kind,
            ChangeKind::Removed
        );
        assert_eq!(find("/html[1]/body[1]/p[1]").kind, ChangeKind::Added);
        assert!(
            d.changes
                .iter()
                .all(|c| !c.path.starts_with("/html[1]/body[1]/p[1]/"))
        );
        assert_eq!(d.ignored, 1);
        let x = diff(
            Format::Xml,
            "<r><a id='1'>x</a><b/></r>",
            "<r><a id='2'>x</a><b/><c>new</c></r>",
            &masker(),
        )
        .unwrap();
        assert_eq!(x.changes.len(), 2, "{x:#?}");
        assert_eq!(detect("", " {\"a\":1}"), Some(Format::Json));
        assert_eq!(detect("text/html; charset=utf-8", ""), Some(Format::Html));
        assert_eq!(detect("", "<?xml version='1.0'?><r/>"), Some(Format::Xml));
        assert_eq!(detect("text/plain", "hello"), None);
    }
}
