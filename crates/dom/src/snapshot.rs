//! Page DOM snapshots: the JS that serializes a loaded page's DOM and
//! fingerprints its tag structure, and a parser that turns that structure back
//! into a tree for display.
//!
//! The scan captures one snapshot per page it visits. The browser has already
//! parsed the page, so [`SNAPSHOT_JS`] walks the live DOM and returns the
//! serialized markup (`document.documentElement.outerHTML`, size-capped) and a
//! compact **shape** string — every element's tag name and its attribute
//! *names*, nested, with all text and attribute *values* stripped — so two
//! pages built from the same template share one shape however different their
//! content. The shape carries no values and no payloads; the script only reads
//! the DOM and changes nothing.

use serde::{Deserialize, Serialize};

/// Serializes a loaded page's DOM and its tag-structure shape. Evaluated with
/// `Runtime.evaluate` (`returnByValue`), it returns a JSON string
/// `{ "html": string, "shape": string, "nodes": number, "truncated": bool }`.
/// It only reads the DOM.
pub const SNAPSHOT_JS: &str = include_str!("snapshot.js");

/// How deep [`parse_shape`] will descend before it stops (a guard against a
/// pathological shape string, not a real DOM).
const MAX_DEPTH: usize = 512;

/// One element in a page's tag structure: its tag name, its attribute names
/// (sorted, with values stripped) and its element children. Text nodes are
/// dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeNode {
    pub tag: String,
    pub attrs: Vec<String>,
    pub children: Vec<ShapeNode>,
}

impl ShapeNode {
    /// The number of elements in this subtree (itself included).
    pub fn count(&self) -> usize {
        1 + self.children.iter().map(ShapeNode::count).sum::<usize>()
    }
}

/// Parse a shape string (as [`SNAPSHOT_JS`] produces: `tag[attr,attr](child …)`)
/// into a tree. Tolerant — on a malformed tail it returns what it parsed, and
/// `None` only when there is no leading tag name at all.
pub fn parse_shape(s: &str) -> Option<ShapeNode> {
    let b = s.trim().as_bytes();
    let mut pos = 0usize;
    parse_node(b, &mut pos, 0)
}

fn parse_node(b: &[u8], pos: &mut usize, depth: usize) -> Option<ShapeNode> {
    if depth > MAX_DEPTH {
        return None;
    }
    let tag = parse_name(b, pos);
    if tag.is_empty() {
        return None;
    }
    let mut attrs = Vec::new();
    if b.get(*pos) == Some(&b'[') {
        *pos += 1;
        loop {
            let name = parse_name(b, pos);
            if !name.is_empty() {
                attrs.push(name);
            }
            match b.get(*pos) {
                Some(&b',') => *pos += 1,
                Some(&b']') => {
                    *pos += 1;
                    break;
                }
                _ => break,
            }
        }
    }
    let mut children = Vec::new();
    if b.get(*pos) == Some(&b'(') {
        *pos += 1;
        loop {
            while b.get(*pos) == Some(&b' ') {
                *pos += 1;
            }
            if b.get(*pos) == Some(&b')') {
                *pos += 1;
                break;
            }
            match parse_node(b, pos, depth + 1) {
                Some(c) => children.push(c),
                None => break,
            }
        }
    }
    Some(ShapeNode {
        tag,
        attrs,
        children,
    })
}

/// Read a run of name characters (`[a-z0-9:_-]`, as [`SNAPSHOT_JS`] emits).
fn parse_name(b: &[u8], pos: &mut usize) -> String {
    let start = *pos;
    while let Some(&c) = b.get(*pos) {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':') {
            *pos += 1;
        } else {
            break;
        }
    }
    String::from_utf8_lossy(&b[start..*pos]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_snapshot_script_only_reads_and_carries_no_payloads() {
        let js = SNAPSHOT_JS;
        assert!(js.contains("outerHTML"), "serializes the DOM");
        assert!(js.contains("tagName"), "walks elements");
        assert!(!js.contains("alert("), "no payload strings");
        assert!(!js.contains("<script"), "no markup payloads");
        // It must not touch the DOM: no assignment to a sink or a setter.
        assert!(!js.contains("innerHTML ="));
        assert!(!js.contains("document.write"));
    }

    #[test]
    fn a_shape_string_parses_into_a_tree() {
        let tree = parse_shape("html[lang](head(title meta[charset]) body[class](div[id](span)))")
            .unwrap();
        assert_eq!(tree.tag, "html");
        assert_eq!(tree.attrs, vec!["lang"]);
        assert_eq!(tree.children.len(), 2);
        let head = &tree.children[0];
        assert_eq!(head.tag, "head");
        assert_eq!(head.children[1].tag, "meta");
        assert_eq!(head.children[1].attrs, vec!["charset"]);
        let body = &tree.children[1];
        assert_eq!(body.tag, "body");
        assert_eq!(body.children[0].tag, "div");
        assert_eq!(body.children[0].children[0].tag, "span");
        assert_eq!(tree.count(), 7);
    }

    #[test]
    fn a_leaf_and_an_attribute_only_node_parse() {
        let leaf = parse_shape("span").unwrap();
        assert_eq!(leaf.tag, "span");
        assert!(leaf.attrs.is_empty() && leaf.children.is_empty());
        let attr = parse_shape("input[name,type,value]").unwrap();
        assert_eq!(attr.attrs, vec!["name", "type", "value"]);
        assert!(attr.children.is_empty());
    }

    #[test]
    fn same_structure_different_text_is_one_shape() {
        // Two pages from one template differ only in text/values (stripped),
        // so their shape strings — and thus their fingerprints — are equal.
        let a = "html(body(div[id](h1 p)))";
        let b = "html(body(div[id](h1 p)))";
        assert_eq!(parse_shape(a), parse_shape(b));
        let other = "html(body(div[id](h1 p span)))";
        assert_ne!(parse_shape(a), parse_shape(other));
    }

    #[test]
    fn a_malformed_tail_returns_what_parsed() {
        // Missing close paren: the div and its seen child still come back.
        let tree = parse_shape("div(span").unwrap();
        assert_eq!(tree.tag, "div");
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].tag, "span");
        // No leading name at all is None.
        assert!(parse_shape("(x)").is_none());
        assert!(parse_shape("").is_none());
    }
}
