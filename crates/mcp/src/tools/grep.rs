//! `flows_grep`: find text or a regex in stored flows and get each match
//! with the bytes around it, instead of paging through a body by offset.
//! Read-only: nothing is sent, stored or audited.

use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{Args, R, Tool, ToolError, UNTRUSTED, obj, ro};
use crate::Ctx;
use crate::render::{self, MAX_PART_BYTES};

/// Matches per call by default and at most.
const DEFAULT_MATCHES: u32 = 10;
const MAX_MATCHES: u32 = 100;
/// Bytes of each match by default (a whole token or blob usually fits).
const DEFAULT_MATCH_BYTES: u32 = 2048;
/// Rendered matches stop at this many bytes of text, so the result stays
/// under the per-result cap; the rest is paged with `skip`.
const BUDGET: usize = 18 * 1024;

pub(super) fn handles(name: &str) -> bool {
    name == "flows_grep"
}

pub(super) fn tools() -> Vec<Tool> {
    vec![ro(
        "flows_grep",
        "Search inside stored flows",
        "Grep with context: find text or a regex in the heads and bodies of stored flows and get each match with the bytes before and after it, its byte offset, line and column. Name flows by ids, or give a flows_query filter to search the newest flows it selects. Bodies are searched decoded (chunked, gzip, br undone) unless raw=true; offsets are in the bytes searched, so flow_get with decoded=true and that offset reads on. Use a regex with a capture group (group=1) to pull out a value, e.g. pattern 'name=\"csrf\" value=\"([^\"]+)\"'. Rust regex syntax: no look-around or backreferences.",
        obj(
            json!({
                "pattern": { "type": "string", "description": "Text to find, or a regex with regex=true." },
                "regex": { "type": "boolean", "description": "pattern is a regex (case-sensitive unless it starts with (?i)). Default false: a literal, case-insensitive unless case_sensitive." },
                "case_sensitive": { "type": "boolean", "description": "For literals: match case exactly." },
                "ids": { "type": "array", "items": { "type": "integer" }, "maxItems": 200, "description": "Flows to search, in this order." },
                "filter": { "type": "string", "description": "When ids is not given: a flows_query expression; the newest matching flows are searched." },
                "max_flows": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Flows the filter selects (default 20)." },
                "parts": { "type": "array", "items": { "type": "string", "enum": ["request.head", "request.body", "response.head", "response.body", "request", "response", "heads", "bodies", "all"] }, "description": "Where to search (default all four parts)." },
                "raw": { "type": "boolean", "description": "Search bodies as captured instead of decoded." },
                "context_bytes": { "type": "integer", "minimum": 0, "maximum": 8192, "description": "Bytes of context on each side (default 80; 2048 with context_lines)." },
                "context_lines": { "type": "integer", "minimum": 0, "maximum": 50, "description": "Widen the context to this many whole lines on each side, within context_bytes." },
                "group": { "type": "integer", "minimum": 1, "description": "Also return this capture group of each regex match as group." },
                "max_match_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_PART_BYTES, "description": "Bytes of each match (default 2048, max 16384)." },
                "max_matches": { "type": "integer", "minimum": 1, "maximum": MAX_MATCHES, "description": "Matches to return (default 10, max 100)." },
                "skip": { "type": "integer", "minimum": 0, "description": "Skip this many matches first (next_skip of the previous call)." }
            }),
            &["pattern"],
        ),
    )]
}

pub(super) async fn call(ctx: &Ctx, _name: &str, a: &Args<'_>) -> R {
    let ids: Vec<i64> = match a.0.get("ids") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(v)) if v.len() <= 200 => v
            .iter()
            .map(|x| {
                x.as_i64()
                    .ok_or_else(|| ToolError::invalid("ids must hold integers"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(ToolError::invalid("ids is at most 200 flow ids")),
    };
    let filter = a.str("filter")?.unwrap_or_default();
    if ids.is_empty() && filter.trim().is_empty() {
        return Err(ToolError::invalid(
            "give ids, or a filter selecting the flows to search",
        ));
    }
    let u32_of = |k: &str, max: u32| -> Result<u32, ToolError> {
        Ok(a.uint(k)?.map_or(0, |n| n.min(u64::from(max)) as u32))
    };
    let skip = a.uint("skip")?.unwrap_or(0);
    let max_matches = match u32_of("max_matches", MAX_MATCHES)? {
        0 => DEFAULT_MATCHES,
        n => n,
    };
    let max_match_bytes = match u32_of("max_match_bytes", MAX_PART_BYTES)? {
        0 => DEFAULT_MATCH_BYTES,
        n => n,
    };
    let r = ctx
        .client()
        .search_flow_bodies(ctx.req(pb::SearchFlowBodiesRequest {
            hide_credentials: false,
            ids,
            filter,
            max_flows: u32_of("max_flows", 200)?,
            pattern: a.req_str("pattern")?,
            regex: a.flag("regex")?,
            case_sensitive: a.flag("case_sensitive")?,
            parts: a.strs("parts")?,
            raw: a.flag("raw")?,
            context_bytes: u32_of("context_bytes", 8192)?,
            context_lines: u32_of("context_lines", 50)?,
            max_matches,
            skip: skip.min(u64::from(u32::MAX)) as u32,
            max_match_bytes,
            group: u32_of("group", 1000)?,
        }))
        .await?
        .into_inner();
    Ok(render_reply(&r, skip))
}

fn text(v: &mut serde_json::Map<String, Value>, key: &str, b: &[u8]) -> usize {
    let (s, enc, _) = render::bytes_text(b);
    let n = s.len();
    v.insert(key.into(), json!(s));
    if enc != "utf8" {
        v.insert(format!("{key}_encoding"), json!(enc));
    }
    n
}

fn render_reply(r: &pb::SearchFlowBodiesReply, skip: u64) -> Value {
    let mut used = 0;
    let mut matches = Vec::new();
    let mut next_skip = r.next_skip;
    for (i, m) in r.matches.iter().enumerate() {
        if used > BUDGET && i > 0 {
            next_skip = Some(skip + i as u64);
            break;
        }
        let mut v = serde_json::Map::new();
        v.insert("flow_id".into(), json!(m.flow_id));
        v.insert("part".into(), json!(m.part));
        v.insert("offset".into(), json!(m.offset));
        v.insert("length".into(), json!(m.length));
        v.insert("line".into(), json!(m.line));
        v.insert("column".into(), json!(m.column));
        used += text(&mut v, "before", &m.before);
        used += text(&mut v, "match", &m.matched);
        if m.matched_truncated {
            v.insert(
                "match_truncated".into(),
                json!(format!(
                    "first {} of {} bytes; read on with flow_get id={}, offset={}{}",
                    m.matched.len(),
                    m.length,
                    m.flow_id,
                    m.offset + m.matched.len() as u64,
                    if m.part.ends_with(".body") {
                        ", decoded=true"
                    } else {
                        ""
                    }
                )),
            );
        }
        used += text(&mut v, "after", &m.after);
        if let Some(g) = &m.group {
            used += text(&mut v, "group", g);
        }
        used += 200;
        matches.push(Value::Object(v));
    }
    let flows: Vec<Value> = r
        .flows
        .iter()
        .filter(|f| f.hits > 0 || !f.notes.is_empty())
        .take(50)
        .map(|f| {
            let mut v = json!({
                "id": f.flow_id,
                "method": f.method,
                "url": render::clip(&f.url, render::MAX_FIELD),
                "status": f.status,
                "hits": f.hits,
            });
            if !f.notes.is_empty() {
                v["notes"] = json!(f.notes);
            }
            v
        })
        .collect();
    let mut v = json!({
        "matches": matches,
        "total_hits": r.total_hits,
        "flows_searched": r.flows.len(),
        "flows_with_hits": flows,
        "note": UNTRUSTED,
    });
    if r.total_capped {
        v["total_capped"] = json!("counting stopped at 10000 matches");
    }
    if let Some(n) = next_skip {
        v["next_skip"] = json!(n);
        v["more"] = json!(format!("call flows_grep again with skip={n}"));
    }
    if r.flows_limited {
        v["flows_limited"] =
            json!("the filter selects more flows than max_flows; narrow it or raise max_flows");
    }
    v
}
