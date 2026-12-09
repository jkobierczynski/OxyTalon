//! The declarative UI of extensions (phase 7, M5): the widget vocabulary a
//! view's `render` may return, the checks the host runs on it, and a text
//! rendering for the CLI, MCP and terminals.
//!
//! An extension runs in the daemon, which may be on another machine than
//! the person's screen, so it never draws: it returns a tree of nodes as
//! JSON, and each client draws the tree with its own components. The
//! vocabulary is fixed and versioned with the API ([`UI_VERSION`]); an
//! unknown node type or field is refused, never ignored, so a tree means
//! the same thing in every client.
//!
//! ```json
//! {"type": "column", "children": [
//!   {"type": "heading", "text": "JWT"},
//!   {"type": "editor", "id": "token", "label": "Token", "value": "eyJ..."},
//!   {"type": "button", "label": "Decode", "command": "decode"},
//!   {"type": "kv", "rows": [["alg", "HS256"], ["typ", "JWT"]]}
//! ]}
//! ```
//!
//! Inputs carry an `id`; a button runs one of the extension's own commands
//! (through the API, audited and approved like any other call) with its
//! `params` and the current form values, and the view is rendered again
//! with the command's result in its context.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The vocabulary version.
pub const UI_VERSION: &str = "0.1";
/// Deepest nesting of containers.
pub const MAX_DEPTH: usize = 12;
/// Most nodes in one tree.
pub const MAX_NODES: usize = 2000;
/// Most rows in one table or key-value list.
pub const MAX_ROWS: usize = 1000;
/// Most columns in one table.
pub const MAX_COLUMNS: usize = 32;
/// Longest text in one node.
pub const MAX_TEXT: usize = 256 << 10;

/// How a text node is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextStyle {
    #[default]
    Normal,
    Muted,
    Strong,
    Error,
}

/// One tab of a `tabs` node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabNode {
    pub title: String,
    #[serde(default)]
    pub children: Vec<Node>,
}

/// A node of a view's tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Node {
    Heading {
        text: String,
    },
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "is_default")]
        style: TextStyle,
    },
    /// A key-value list.
    Kv {
        rows: Vec<(String, String)>,
    },
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    /// Monospace text, shown as is (selectable, not editable).
    Code {
        text: String,
    },
    Separator,
    /// `value` from 0 to 1.
    Progress {
        value: f32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// A one-line (or, with `multiline`, wrapped) text field.
    Input {
        id: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        value: String,
        #[serde(default, skip_serializing_if = "is_default")]
        multiline: bool,
    },
    /// An editable monospace message: a request, a token, a document.
    Editor {
        id: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        value: String,
    },
    Number {
        id: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        value: f64,
    },
    /// One of `options`.
    Choice {
        id: String,
        #[serde(default)]
        label: String,
        options: Vec<String>,
        #[serde(default)]
        value: String,
    },
    Checkbox {
        id: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        value: bool,
    },
    /// Runs the extension's command `command` with `params` (an object)
    /// and the form values under `form`.
    Button {
        label: String,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<Map<String, Value>>,
    },
    Row {
        children: Vec<Node>,
    },
    Column {
        children: Vec<Node>,
    },
    /// A titled box.
    Group {
        title: String,
        children: Vec<Node>,
    },
    Tabs {
        tabs: Vec<TabNode>,
    },
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// Parse and check a tree a view returned. `commands` are the extension's
/// command names: a button may run only those.
pub fn check(json: &str, commands: &[&str]) -> Result<Node, Error> {
    let node: Node = serde_json::from_str(json)
        .map_err(|e| Error::invalid(format!("the view returned an invalid tree: {e}")))?;
    let mut c = Checker {
        commands,
        ids: BTreeSet::new(),
        nodes: 0,
    };
    c.node(&node, 1)?;
    Ok(node)
}

struct Checker<'a> {
    commands: &'a [&'a str],
    ids: BTreeSet<String>,
    nodes: usize,
}

fn text_ok(what: &str, s: &str) -> Result<(), Error> {
    if s.len() > MAX_TEXT {
        return Err(Error::invalid(format!(
            "the view's {what} is {} bytes; at most {MAX_TEXT}",
            s.len()
        )));
    }
    Ok(())
}

impl Checker<'_> {
    fn id(&mut self, id: &str) -> Result<(), Error> {
        let ok = (1..=40).contains(&id.len())
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok {
            return Err(Error::invalid(format!(
                "input id {id:?}: 1 to 40 letters, digits, '-' and '_'"
            )));
        }
        if !self.ids.insert(id.to_string()) {
            return Err(Error::invalid(format!("input id {id:?} is used twice")));
        }
        Ok(())
    }

    fn children(&mut self, list: &[Node], depth: usize) -> Result<(), Error> {
        if depth >= MAX_DEPTH {
            return Err(Error::invalid(format!(
                "the view nests deeper than {MAX_DEPTH} levels"
            )));
        }
        for n in list {
            self.node(n, depth + 1)?;
        }
        Ok(())
    }

    fn node(&mut self, n: &Node, depth: usize) -> Result<(), Error> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(Error::invalid(format!(
                "the view has more than {MAX_NODES} nodes"
            )));
        }
        match n {
            Node::Heading { text } | Node::Text { text, .. } | Node::Code { text } => {
                text_ok("text", text)
            }
            Node::Kv { rows } => {
                if rows.len() > MAX_ROWS {
                    return Err(Error::invalid(format!(
                        "a key-value list has more than {MAX_ROWS} rows"
                    )));
                }
                rows.iter().try_for_each(|(k, v)| {
                    text_ok("key", k)?;
                    text_ok("value", v)
                })
            }
            Node::Table { columns, rows } => {
                if columns.is_empty() || columns.len() > MAX_COLUMNS {
                    return Err(Error::invalid(format!(
                        "a table has 1 to {MAX_COLUMNS} columns"
                    )));
                }
                if rows.len() > MAX_ROWS {
                    return Err(Error::invalid(format!(
                        "a table has more than {MAX_ROWS} rows"
                    )));
                }
                for r in rows {
                    if r.len() != columns.len() {
                        return Err(Error::invalid(format!(
                            "a table row has {} cells for {} columns",
                            r.len(),
                            columns.len()
                        )));
                    }
                    r.iter().try_for_each(|c| text_ok("cell", c))?;
                }
                Ok(())
            }
            Node::Separator => Ok(()),
            Node::Progress { value, .. } => {
                if !(0.0..=1.0).contains(value) {
                    return Err(Error::invalid("a progress value is from 0 to 1"));
                }
                Ok(())
            }
            Node::Input { id, value, .. } | Node::Editor { id, value, .. } => {
                self.id(id)?;
                text_ok("value", value)
            }
            Node::Number { id, value, .. } => {
                self.id(id)?;
                if !value.is_finite() {
                    return Err(Error::invalid("a number is finite"));
                }
                Ok(())
            }
            Node::Choice {
                id, options, value, ..
            } => {
                self.id(id)?;
                if options.is_empty() || options.len() > 100 {
                    return Err(Error::invalid(format!("choice {id}: 1 to 100 options")));
                }
                if !value.is_empty() && !options.contains(value) {
                    return Err(Error::invalid(format!(
                        "choice {id}: the value {value:?} is not one of the options"
                    )));
                }
                Ok(())
            }
            Node::Checkbox { id, .. } => self.id(id),
            Node::Button {
                command, params, ..
            } => {
                if !self.commands.contains(&command.as_str()) {
                    return Err(Error::invalid(format!(
                        "a button runs command {command:?}, which the manifest does not declare"
                    )));
                }
                if let Some(p) = params
                    && p.contains_key("form")
                {
                    return Err(Error::invalid(
                        "a button's params may not use the key \"form\" (the form values go there)",
                    ));
                }
                Ok(())
            }
            Node::Row { children } | Node::Column { children } => self.children(children, depth),
            Node::Group { title, children } => {
                text_ok("title", title)?;
                self.children(children, depth)
            }
            Node::Tabs { tabs } => {
                if tabs.is_empty() || tabs.len() > 32 {
                    return Err(Error::invalid("tabs: 1 to 32 tabs"));
                }
                for t in tabs {
                    text_ok("title", &t.title)?;
                    self.children(&t.children, depth)?;
                }
                Ok(())
            }
        }
    }
}

/// The inputs of a tree with their values, as a button sends them under
/// `form`.
pub fn form_values(n: &Node) -> Map<String, Value> {
    let mut m = Map::new();
    walk(n, &mut |n| match n {
        Node::Input { id, value, .. }
        | Node::Editor { id, value, .. }
        | Node::Choice { id, value, .. } => {
            m.insert(id.clone(), Value::String(value.clone()));
        }
        Node::Number { id, value, .. } => {
            m.insert(id.clone(), serde_json::json!(value));
        }
        Node::Checkbox { id, value, .. } => {
            m.insert(id.clone(), Value::Bool(*value));
        }
        _ => {}
    });
    m
}

/// Call `f` on every node, parents first.
pub fn walk(n: &Node, f: &mut impl FnMut(&Node)) {
    f(n);
    match n {
        Node::Row { children } | Node::Column { children } | Node::Group { children, .. } => {
            children.iter().for_each(|c| walk(c, f))
        }
        Node::Tabs { tabs } => tabs
            .iter()
            .flat_map(|t| t.children.iter())
            .for_each(|c| walk(c, f)),
        _ => {}
    }
}

/// The params a button sends: its own params plus the form values under
/// `form`.
pub fn button_params(
    params: Option<&Map<String, Value>>,
    form: &Map<String, Value>,
) -> Map<String, Value> {
    let mut p = params.cloned().unwrap_or_default();
    p.insert("form".into(), Value::Object(form.clone()));
    p
}

/// A plain-text rendering, for the CLI, MCP and terminals. Inputs show
/// their id and value, buttons the command they run.
pub fn to_text(n: &Node) -> String {
    let mut out = String::new();
    text_into(n, 0, &mut out);
    out
}

fn text_into(n: &Node, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let line = |out: &mut String, s: &str| {
        for l in s.lines() {
            let _ = writeln!(out, "{pad}{l}");
        }
        if s.is_empty() {
            let _ = writeln!(out);
        }
    };
    match n {
        Node::Heading { text } => {
            line(out, &format!("== {text} =="));
        }
        Node::Text { text, style } => match style {
            TextStyle::Error => line(out, &format!("error: {text}")),
            TextStyle::Strong => line(out, &format!("*{text}*")),
            _ => line(out, text),
        },
        Node::Kv { rows } => {
            let w = rows
                .iter()
                .map(|(k, _)| k.chars().count())
                .max()
                .unwrap_or(0);
            for (k, v) in rows {
                line(out, &format!("{k:<w$}  {v}"));
            }
        }
        Node::Table { columns, rows } => {
            let mut w: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
            for r in rows {
                for (i, c) in r.iter().enumerate() {
                    w[i] = w[i].max(c.chars().count().min(60));
                }
            }
            let fmt = |cells: &[String]| {
                cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{:<1$}", cut(c, 60), w[i]))
                    .collect::<Vec<_>>()
                    .join(" | ")
                    .trim_end()
                    .to_string()
            };
            line(out, &fmt(columns));
            line(
                out,
                &w.iter()
                    .map(|n| "-".repeat(*n))
                    .collect::<Vec<_>>()
                    .join("-+-"),
            );
            for r in rows {
                line(out, &fmt(r));
            }
        }
        Node::Code { text } => {
            line(out, "```");
            line(out, text);
            line(out, "```");
        }
        Node::Separator => line(out, "----"),
        Node::Progress { value, label } => {
            let filled = (value * 20.0).round() as usize;
            let bar = format!(
                "[{}{}] {:.0}% {}",
                "#".repeat(filled),
                ".".repeat(20 - filled.min(20)),
                value * 100.0,
                label.as_deref().unwrap_or("")
            );
            line(out, bar.trim_end());
        }
        Node::Input {
            id, label, value, ..
        }
        | Node::Editor { id, label, value } => {
            line(out, &format!("[{id}] {label}:"));
            text_into(
                &Node::Code {
                    text: value.clone(),
                },
                indent + 1,
                out,
            );
        }
        Node::Number { id, label, value } => line(out, &format!("[{id}] {label}: {value}")),
        Node::Choice {
            id,
            label,
            options,
            value,
        } => line(
            out,
            &format!("[{id}] {label}: {value} (one of {})", options.join(", ")),
        ),
        Node::Checkbox { id, label, value } => line(
            out,
            &format!("[{id}] [{}] {label}", if *value { "x" } else { " " }),
        ),
        Node::Button {
            label,
            command,
            params,
        } => {
            let p = params
                .as_ref()
                .map(|p| format!(" {}", Value::Object(p.clone())))
                .unwrap_or_default();
            line(out, &format!("<{label}> runs {command}{p}"));
        }
        Node::Row { children } | Node::Column { children } => {
            children.iter().for_each(|c| text_into(c, indent, out))
        }
        Node::Group { title, children } => {
            line(out, &format!("-- {title} --"));
            children.iter().for_each(|c| text_into(c, indent + 1, out));
        }
        Node::Tabs { tabs } => {
            for t in tabs {
                line(out, &format!("-- tab: {} --", t.title));
                t.children
                    .iter()
                    .for_each(|c| text_into(c, indent + 1, out));
            }
        }
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = r#"{"type": "column", "children": [
        {"type": "heading", "text": "JWT"},
        {"type": "editor", "id": "token", "label": "Token", "value": "eyJ"},
        {"type": "row", "children": [
            {"type": "button", "label": "Decode", "command": "decode", "params": {"mode": "full"}},
            {"type": "checkbox", "id": "verify", "label": "Verify", "value": true}
        ]},
        {"type": "kv", "rows": [["alg", "HS256"]]},
        {"type": "table", "columns": ["claim", "value"], "rows": [["sub", "1"]]},
        {"type": "tabs", "tabs": [{"title": "Raw", "children": [{"type": "code", "text": "x"}]}]},
        {"type": "choice", "id": "alg", "options": ["none", "HS256"], "value": "none"},
        {"type": "number", "id": "n", "value": 3},
        {"type": "progress", "value": 0.5, "label": "half"},
        {"type": "text", "text": "bad", "style": "error"},
        {"type": "separator"}
    ]}"#;

    #[test]
    fn a_tree_is_checked_and_rendered_as_text() {
        let n = check(TREE, &["decode"]).unwrap();
        let form = form_values(&n);
        assert_eq!(form["token"], "eyJ");
        assert_eq!(form["verify"], true);
        assert_eq!(form["alg"], "none");
        assert_eq!(form["n"], 3.0);
        let t = to_text(&n);
        for want in [
            "== JWT ==",
            "[token] Token:",
            "<Decode> runs decode {\"mode\":\"full\"}",
            "[verify] [x] Verify",
            "alg  HS256",
            "claim | value",
            "-- tab: Raw --",
            "error: bad",
            "[##########..........] 50% half",
        ] {
            assert!(t.contains(want), "{want:?} missing in\n{t}");
        }
        let p = button_params(
            Some(&serde_json::from_str(r#"{"mode":"full"}"#).unwrap()),
            &form,
        );
        assert_eq!(p["mode"], "full");
        assert_eq!(p["form"]["token"], "eyJ");
        // A checked tree serialises to a tree that checks again.
        let again = serde_json::to_string(&n).unwrap();
        assert_eq!(check(&again, &["decode"]).unwrap(), n);
    }

    #[test]
    fn bad_trees_are_refused() {
        let cases: &[(&str, &str)] = &[
            (r#"{"type": "script", "src": "x"}"#, "unknown variant"),
            (
                r#"{"type": "text", "text": "a", "html": "<b>"}"#,
                "unknown field",
            ),
            (
                r#"{"type": "button", "label": "x", "command": "rm"}"#,
                "does not declare",
            ),
            (
                r#"{"type": "button", "label": "x", "command": "decode", "params": {"form": 1}}"#,
                "\"form\"",
            ),
            (
                r#"{"type": "row", "children": [{"type": "input", "id": "a"}, {"type": "checkbox", "id": "a"}]}"#,
                "used twice",
            ),
            (r#"{"type": "input", "id": "a b"}"#, "input id"),
            (
                r#"{"type": "table", "columns": ["a"], "rows": [["1", "2"]]}"#,
                "cells for",
            ),
            (r#"{"type": "progress", "value": 2}"#, "from 0 to 1"),
            (
                r#"{"type": "choice", "id": "c", "options": ["a"], "value": "b"}"#,
                "not one of",
            ),
            ("[]", "invalid tree"),
        ];
        for (tree, want) in cases {
            let e = check(tree, &["decode"]).unwrap_err();
            assert!(e.message.contains(want), "{tree}: {}", e.message);
        }
        let mut deep = String::from(r#"{"type": "text", "text": "x"}"#);
        for _ in 0..MAX_DEPTH + 1 {
            deep = format!(r#"{{"type": "column", "children": [{deep}]}}"#);
        }
        assert!(check(&deep, &[]).unwrap_err().message.contains("deeper"));
        let many = format!(
            r#"{{"type": "column", "children": [{}]}}"#,
            vec![r#"{"type": "separator"}"#; MAX_NODES + 1].join(",")
        );
        assert!(check(&many, &[]).unwrap_err().message.contains("nodes"));
    }
}
