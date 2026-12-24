//! Builders for the host's widget vocabulary.
//!
//! A view's `render` returns a widget tree as JSON text. These helpers
//! build that tree as [`crate::json::Json`] values, so escaping and
//! structure are handled for you. They mirror `oxytalon_model::ui::Node`
//! on the host; the host checks the tree it receives and draws it (egui in
//! the desktop app, text in the CLI and MCP).

extern crate alloc;
use crate::json::Json;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

fn node(ty: &str, mut fields: Vec<(&str, Json)>) -> Json {
    let mut pairs = vec![("type", Json::str(ty))];
    pairs.append(&mut fields);
    Json::obj(pairs)
}

/// A section heading.
pub fn heading(text: impl Into<String>) -> Json {
    node("heading", vec![("text", Json::Str(text.into()))])
}

/// A paragraph of text.
pub fn text(s: impl Into<String>) -> Json {
    node("text", vec![("text", Json::Str(s.into()))])
}

/// Text with a style (`normal`, `strong`, `muted`, `error`).
pub fn text_styled(s: impl Into<String>, style: &str) -> Json {
    node(
        "text",
        vec![("text", Json::Str(s.into())), ("style", Json::str(style))],
    )
}

/// A monospace code block.
pub fn code(s: impl Into<String>) -> Json {
    node("code", vec![("text", Json::Str(s.into()))])
}

/// A horizontal rule.
pub fn separator() -> Json {
    node("separator", vec![])
}

/// A label/value list.
pub fn kv(rows: &[(&str, &str)]) -> Json {
    let rows: Vec<Json> = rows
        .iter()
        .map(|(k, v)| Json::Arr(vec![Json::str(*k), Json::str(*v)]))
        .collect();
    node("kv", vec![("rows", Json::Arr(rows))])
}

/// A table. Every row has one cell per column.
pub fn table(columns: &[&str], rows: Vec<Vec<String>>) -> Json {
    let columns: Vec<Json> = columns.iter().map(|c| Json::str(*c)).collect();
    let rows: Vec<Json> = rows
        .into_iter()
        .map(|r| Json::Arr(r.into_iter().map(Json::Str).collect()))
        .collect();
    node(
        "table",
        vec![("columns", Json::Arr(columns)), ("rows", Json::Arr(rows))],
    )
}

/// A single-line text field. `id` names the value in the form context.
pub fn input(id: &str, label: &str, value: impl Into<String>) -> Json {
    node(
        "input",
        vec![
            ("id", Json::str(id)),
            ("label", Json::str(label)),
            ("value", Json::Str(value.into())),
        ],
    )
}

/// A multi-line text field.
pub fn textarea(id: &str, label: &str, value: impl Into<String>) -> Json {
    node(
        "input",
        vec![
            ("id", Json::str(id)),
            ("label", Json::str(label)),
            ("value", Json::Str(value.into())),
            ("multiline", Json::Bool(true)),
        ],
    )
}

/// A button that runs one of the extension's own commands. `params` is an
/// object merged with the view's form values when the command runs.
pub fn button(label: &str, command: &str, params: Option<Json>) -> Json {
    let mut fields = vec![("label", Json::str(label)), ("command", Json::str(command))];
    if let Some(p) = params {
        fields.push(("params", p));
    }
    node("button", fields)
}

/// A titled group with child nodes.
pub fn group(title: &str, children: Vec<Json>) -> Json {
    node(
        "group",
        vec![
            ("title", Json::str(title)),
            ("children", Json::Arr(children)),
        ],
    )
}

/// A vertical stack.
pub fn column(children: Vec<Json>) -> Json {
    node("column", vec![("children", Json::Arr(children))])
}

/// A horizontal row.
pub fn row(children: Vec<Json>) -> Json {
    node("row", vec![("children", Json::Arr(children))])
}

/// An editable monospace message: a token, a request, a document.
pub fn editor(id: &str, label: &str, value: impl Into<String>) -> Json {
    node(
        "editor",
        vec![
            ("id", Json::str(id)),
            ("label", Json::str(label)),
            ("value", Json::Str(value.into())),
        ],
    )
}

/// A checkbox. The form value comes back as a JSON bool.
pub fn checkbox(id: &str, label: &str, value: bool) -> Json {
    node(
        "checkbox",
        vec![
            ("id", Json::str(id)),
            ("label", Json::str(label)),
            ("value", Json::Bool(value)),
        ],
    )
}

/// One of `options`. The form value comes back as the chosen string.
pub fn choice(id: &str, label: &str, options: &[&str], value: impl Into<String>) -> Json {
    let options: Vec<Json> = options.iter().map(|o| Json::str(*o)).collect();
    node(
        "choice",
        vec![
            ("id", Json::str(id)),
            ("label", Json::str(label)),
            ("options", Json::Arr(options)),
            ("value", Json::Str(value.into())),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn a_table_has_columns_and_rows() {
        let t = table(&["Host", "Grade"], vec![vec!["a.test".into(), "A".into()]]);
        assert_eq!(
            t.to_string(),
            r#"{"type":"table","columns":["Host","Grade"],"rows":[["a.test","A"]]}"#
        );
    }
}
