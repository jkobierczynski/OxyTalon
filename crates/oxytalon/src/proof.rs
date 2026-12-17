//! `oxytalon findings proof`: how to reproduce a finding by hand. The
//! request that showed it (raw, or as a curl command), what the response
//! must show, the control, and the last verification. Nothing is sent.

use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

pub(crate) async fn proof(
    c: &mut Client,
    out: &Output,
    id: i64,
    format: &str,
    redact: bool,
) -> Result<(), Error> {
    let r = c
        .get_finding_proof(pb::FindingsJsonRequest {
            json: json!({ "finding_id": id, "redact": redact }).to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    let v: Value =
        serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))?;
    match format {
        "raw" | "curl" => {
            let key = if format == "raw" { "raw" } else { "curl" };
            let Some(text) = v["request"][key].as_str() else {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::NotFound,
                    match key {
                        "raw" => format!("finding {id} has no stored request"),
                        _ => format!("finding {id} has no request a curl command can repeat"),
                    },
                ));
            };
            use std::io::Write;
            let mut so = std::io::stdout().lock();
            so.write_all(text.as_bytes())
                .and_then(|()| {
                    if text.ends_with('\n') {
                        Ok(())
                    } else {
                        so.write_all(b"\n")
                    }
                })
                .and_then(|()| so.flush())
                .map_err(|e| Error::internal(e.to_string()))?;
            Ok(())
        }
        _ => {
            out.ok(&v, || text(&v));
            Ok(())
        }
    }
}

/// The reproduction for people.
fn text(v: &Value) -> String {
    let mut s = format!(
        "finding {} ({} proof)",
        v["finding_id"],
        v["kind"].as_str().unwrap_or("?")
    );
    if let Some(p) = v["point"].as_str() {
        s.push_str(&format!(", point {p}"));
    }
    if let Some(p) = v["payload"].as_str() {
        s.push_str(&format!(", payload {p:?}"));
    }
    let mut n = 1;
    let q = &v["request"];
    if q.is_object() {
        s.push_str(&format!(
            "\n\n{n}. Send this request (flow {}, {} {}{}):\n\n{}",
            q["flow_id"],
            q["method"].as_str().unwrap_or(""),
            q["url"].as_str().unwrap_or(""),
            if q["redacted"].as_bool() == Some(true) {
                "; credentials redacted"
            } else {
                ""
            },
            q["raw"].as_str().unwrap_or("").trim_end()
        ));
        if q["truncated"].as_bool() == Some(true) {
            s.push_str("\n[cut]");
        }
        if q["curl"].is_string() {
            s.push_str("\n\n   (as curl: --format curl)");
        }
        n += 1;
    }
    s.push_str(&format!(
        "\n\n{n}. {}",
        v["look_for"].as_str().unwrap_or("")
    ));
    n += 1;
    if let Some(c) = v["control"].as_str() {
        s.push_str(&format!("\n{n}. Control: {c}"));
    }
    let l = &v["last_verification"];
    if l.is_object() {
        s.push_str(&format!(
            "\n\nlast verification: {} by {} ({}), flows {}",
            l["outcome"].as_str().unwrap_or("?"),
            l["verifier"].as_str().unwrap_or("?"),
            l["trigger"].as_str().unwrap_or("?"),
            l["flows"]
                .as_array()
                .map(|a| a
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join(", "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".into())
        ));
        if let Some(note) = l["note"].as_str() {
            s.push_str(&format!(": {note}"));
        }
    }
    s
}
