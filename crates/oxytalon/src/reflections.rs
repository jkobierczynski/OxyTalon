//! `oxytalon flows reflections`: where the values of a request come back in
//! its response, and how they were escaped.

use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::source::harmless;
use super::{Output, st};

pub(crate) async fn reflections(id: i64, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = c
        .flow_reflections(pb::SearchJsonRequest {
            json: json!({ "flow": id }).to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    let v: Value =
        serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))?;
    out.ok(&v, || human(&v));
    Ok(())
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn words(v: &Value, key: &str) -> String {
    let w: Vec<&str> = list(v, key).filter_map(Value::as_str).collect();
    w.join(", ")
}

/// Text of the target on one line.
fn line(v: &Value) -> String {
    harmless(
        &v.as_str()
            .unwrap_or_default()
            .replace(['\r', '\n', '\t'], " "),
    )
}

fn human(v: &Value) -> String {
    let mut t = String::new();
    for r in list(v, "reflections") {
        t += &format!("{} = {}\n", harmless(&words(r, "from")), line(&r["value"]));
        for p in list(r, "places") {
            let mut how = Vec::new();
            let raw = line(&p["unescaped"]);
            if !raw.trim().is_empty() {
                how.push(format!("unescaped {raw}"));
            }
            let by = words(p, "escaped");
            if !by.is_empty() {
                how.push(format!("{by}-escaped"));
            }
            let how = match how.is_empty() {
                true => String::new(),
                false => format!("  ({})", how.join("; ")),
            };
            t += &format!(
                "  {} @{}{how}  {}[{}]{}\n",
                p["part"].as_str().unwrap_or_default(),
                p["offset"],
                line(&p["before"]),
                line(&p["text"]),
                line(&p["after"]),
            );
        }
        if r["more"] == true {
            t += "  and more places\n";
        }
    }
    if t.is_empty() {
        t = format!("none of the request's {} values comes back\n", v["values"]);
    }
    for n in list(v, "notes") {
        t += &format!("note: {}\n", line(n));
    }
    t.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_say_how_they_were_written() {
        let v = json!({ "values": 2, "notes": ["cut"], "reflections": [{
            "from": ["query:q"], "value": "<b>",
            "places": [{ "part": "response.body", "offset": 7, "unescaped": ">",
                "escaped": ["html"], "before": "x\r\n", "text": "&lt;b>", "after": "\u{1b}y" }],
        }] });
        assert_eq!(
            human(&v),
            "query:q = <b>\n  response.body @7  (unescaped >; html-escaped)  x  [&lt;b>]\u{fffd}y\nnote: cut"
        );
        let none = json!({ "values": 2, "reflections": [], "notes": [] });
        assert_eq!(human(&none), "none of the request's 2 values comes back");
    }
}
