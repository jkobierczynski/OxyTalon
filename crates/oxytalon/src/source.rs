//! `oxytalon flows source`: the code that sent a flow.

use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(clap::Args)]
pub(crate) struct SourceArgs {
    id: i64,
    /// Which call of the stack `flows show` lists, 0 the newest.
    #[arg(long, default_value_t = 0)]
    frame: usize,
    /// Lines to show, the call in the middle (at most 1000).
    #[arg(long, default_value_t = 40)]
    lines: usize,
    /// Show minified script as it was served.
    #[arg(long)]
    as_served: bool,
}

pub(crate) async fn source(a: SourceArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let req = json!({
        "flow": a.id, "frame": a.frame, "lines": a.lines, "as_served": a.as_served,
    });
    let r = c
        .get_request_code(pb::JsJsonRequest {
            json: req.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    let v: Value =
        serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))?;
    out.ok(&v, || human(&v));
    Ok(())
}

fn human(v: &Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or_default();
    let mut t = s("function").to_string();
    if !s("url").is_empty() {
        if !t.is_empty() {
            t.push(' ');
        }
        t += &format!("{}:{}", s("url"), v["line"]);
        if v["column"] != 0 {
            t += &format!(":{}", v["column"]);
        }
    }
    if let Some(id) = v["code_flow"].as_i64() {
        t += &format!("  (flow {id}");
        if v["beautified"] == true {
            t += ", laid out for reading";
        }
        t += ")";
    }
    for n in v["notes"].as_array().into_iter().flatten() {
        t += &format!("\nnote: {}", n.as_str().unwrap_or_default());
    }
    let from = v["from_line"].as_u64().unwrap_or(1);
    for (n, l) in (from..).zip(s("text").lines()) {
        let mark = if v["mark"]["line"] == n { '>' } else { ' ' };
        // The page's own text: nothing in it may steer the terminal.
        let l: String = l
            .chars()
            .map(|c| {
                if c.is_control() && c != '\t' {
                    '\u{fffd}'
                } else {
                    c
                }
            })
            .collect();
        t += &format!("\n{mark}{n:>6}  {l}");
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_calls_line_is_marked_and_the_pages_text_is_harmless() {
        let v = json!({
            "url": "https://a.test/a.js", "line": 1, "column": 9, "function": "f",
            "code_flow": 4, "beautified": true, "notes": ["cut"],
            "from_line": 9, "text": "a();\n\u{1b}[2Jb();\n", "mark": { "line": 10 },
        });
        assert_eq!(
            human(&v),
            "f https://a.test/a.js:1:9  (flow 4, laid out for reading)\nnote: cut\n      9  a();\n>    10  \u{fffd}[2Jb();"
        );
        let v = json!({ "url": "", "line": 0, "column": 0, "function": "run",
            "found": false, "notes": ["no web address"], "text": "", "mark": null });
        assert_eq!(human(&v), "run\nnote: no web address");
    }
}
