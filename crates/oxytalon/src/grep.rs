//! `oxytalon flows grep`: find text or a regex in stored flows and print
//! each match with its context, like `grep -n`. A read: nothing is sent.

use clap::Args;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::hidden::Credentials;
use super::{Output, st};

#[derive(Args)]
pub(crate) struct GrepArgs {
    /// Text to find (a regex with --regex).
    pattern: String,
    /// Flows to search, in this order. Without ids, --filter selects them.
    #[arg(long = "id", value_name = "ID")]
    ids: Vec<i64>,
    /// A flow query; the newest matching flows are searched
    /// (`--filter 'host:app.test AND status:200'`).
    #[arg(long)]
    filter: Option<String>,
    /// Flows the filter selects (default 20, at most 200).
    #[arg(long, default_value_t = 0, hide_default_value = true)]
    max_flows: u32,
    /// The pattern is a regex (Rust syntax; case-sensitive unless it says
    /// `(?i)`). Without it the pattern is a literal, case-insensitive.
    #[arg(short = 'E', long)]
    regex: bool,
    /// Literals match case exactly.
    #[arg(short = 's', long)]
    case_sensitive: bool,
    /// Where to search: request.head, request.body, response.head,
    /// response.body, request, response, heads, bodies or all (default).
    /// Repeatable.
    #[arg(long = "part", value_name = "PART")]
    parts: Vec<String>,
    /// Search bodies as captured instead of decoded.
    #[arg(long)]
    raw: bool,
    /// Bytes of context on each side (default 80; 2048 with -C).
    #[arg(short = 'b', long, default_value_t = 0, hide_default_value = true)]
    context_bytes: u32,
    /// Whole lines of context on each side (within --context-bytes).
    #[arg(short = 'C', long, default_value_t = 0, hide_default_value = true)]
    context_lines: u32,
    /// Print this capture group of each regex match instead of the context.
    #[arg(short = 'g', long, default_value_t = 0, hide_default_value = true)]
    group: u32,
    /// Matches to show (default 20, at most 500).
    #[arg(short = 'm', long, default_value_t = 0, hide_default_value = true)]
    max_matches: u32,
    /// Skip this many matches first (the previous run's next_skip).
    #[arg(long, default_value_t = 0, hide_default_value = true)]
    skip: u32,
    /// Bytes of each match (default 4096, at most 65536).
    #[arg(long, default_value_t = 0, hide_default_value = true)]
    max_match_bytes: u32,
    #[command(flatten)]
    credentials: Credentials,
}

pub(crate) async fn grep(a: GrepArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    if a.ids.is_empty() && a.filter.as_deref().is_none_or(|f| f.trim().is_empty()) {
        return Err(Error::invalid(
            "name flows with --id, or select them with --filter",
        ));
    }
    let group = a.group;
    let r = c
        .search_flow_bodies(pb::SearchFlowBodiesRequest {
            ids: a.ids,
            filter: a.filter.unwrap_or_default(),
            max_flows: a.max_flows,
            pattern: a.pattern,
            regex: a.regex,
            case_sensitive: a.case_sensitive,
            parts: a.parts,
            raw: a.raw,
            context_bytes: a.context_bytes,
            context_lines: a.context_lines,
            max_matches: a.max_matches,
            skip: a.skip,
            max_match_bytes: a.max_match_bytes,
            group,
            hide_credentials: !a.credentials.include,
        })
        .await
        .map_err(st)?
        .into_inner();
    super::hidden::told(r.hidden.as_ref());
    out.ok(&r, || human(&r, group > 0));
    Ok(())
}

/// Bytes as one printable line: control bytes and non-UTF-8 escaped.
fn show(b: &[u8]) -> String {
    let mut s = String::new();
    for chunk in b.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '\n' => s.push_str("\\n"),
                '\r' => s.push_str("\\r"),
                '\t' => s.push_str("\\t"),
                '\\' => s.push_str("\\\\"),
                c if c.is_control() => s.push_str(&format!("\\u{{{:x}}}", c as u32)),
                c => s.push(c),
            }
        }
        for byte in chunk.invalid() {
            s.push_str(&format!("\\x{byte:02x}"));
        }
    }
    s
}

fn human(r: &pb::SearchFlowBodiesReply, group_only: bool) -> String {
    let mut lines = Vec::new();
    for m in &r.matches {
        let at = format!(
            "#{} {} {}:{} @{}",
            m.flow_id, m.part, m.line, m.column, m.offset
        );
        if group_only {
            let g = m.group.as_deref().map(show).unwrap_or_default();
            lines.push(format!("{at}: {g}"));
            continue;
        }
        let cut = if m.matched_truncated {
            format!("…(+{} bytes)", m.length - m.matched.len() as u64)
        } else {
            String::new()
        };
        lines.push(format!(
            "{at}: {}[{}{cut}]{}",
            show(&m.before),
            show(&m.matched),
            show(&m.after)
        ));
    }
    let flows_hit = r.flows.iter().filter(|f| f.hits > 0).count();
    let mut tail = format!(
        "{} match(es){} in {} of {} flow(s)",
        r.total_hits,
        if r.total_capped {
            " (counting stopped)"
        } else {
            ""
        },
        flows_hit,
        r.flows.len()
    );
    if let Some(n) = r.next_skip {
        tail.push_str(&format!("; more with --skip {n}"));
    }
    if r.flows_limited {
        tail.push_str("; the filter selects more flows (raise --max-flows)");
    }
    lines.push(tail);
    for f in &r.flows {
        for n in &f.notes {
            lines.push(format!("note: flow {}: {n}", f.flow_id));
        }
    }
    lines.join("\n")
}
