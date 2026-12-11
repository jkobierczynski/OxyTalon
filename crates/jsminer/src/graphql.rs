//! GraphQL operations written in strings or `gql` templates: their type,
//! name and variables.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::json;

use crate::{Collector, Cx, ItemKind, extra};

fn op_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?s)^\s*(query|mutation|subscription|fragment)\b\s*([A-Za-z_][A-Za-z0-9_]*)?[^{]*\{",
        )
        .expect("graphql regex")
    })
}

fn var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:").expect("variable regex"))
}

fn field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{\s*([A-Za-z_][A-Za-z0-9_]*)").expect("field regex"))
}

pub(crate) fn run(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let Some(v) = cx.literal(i) else { continue };
        let Some(m) = op_re().captures(v) else {
            continue;
        };
        let kind = &m[1];
        let name = m.get(2).map_or("", |n| n.as_str());
        let tagged = i > 0 && (cx.ident(i - 1, "gql") || cx.ident(i - 1, "graphql"));
        // An English sentence starting with "query" is not an operation:
        // without a `gql` tag, ask for a name or a selection set.
        if !tagged && name.is_empty() && !v.contains('}') {
            continue;
        }
        let value = if name.is_empty() {
            let field = field_re()
                .captures(&v[m.get(0).map_or(0, |x| x.end() - 1)..])
                .map(|f| f[1].to_string())
                .unwrap_or_default();
            format!("{kind} {{{field}}}")
        } else {
            format!("{kind} {name}")
        };
        let at = cx.offset(i);
        let vars: Vec<String> = var_re()
            .captures_iter(v)
            .map(|x| x[1].to_string())
            .collect();
        for var in &vars {
            c.add(
                ItemKind::Param,
                var,
                at,
                extra([("from", json!("graphql")), ("operation", json!(value))]),
            );
        }
        c.add(
            ItemKind::Graphql,
            &value,
            at,
            extra([
                ("operation", json!(kind)),
                ("variables", json!(vars)),
                ("document", json!(crate::cut(v.trim(), 4096))),
            ]),
        );
    }
}
