//! `oxytalon highlight` and `oxytalon extracts`: the Highlighter &
//! Extractor's rules (regexes that colour flows and keep the values they
//! match) and the values they found.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};

use super::{Output, st};

#[derive(Args, Clone, Default)]
pub(crate) struct RuleOpts {
    /// Display name.
    #[arg(long)]
    name: Option<String>,
    /// Group (Sensitive, Fingerprint, Endpoint...).
    #[arg(long)]
    group: Option<String>,
    /// any, head, body, request, request.head, request.body, response,
    /// response.head or response.body.
    #[arg(long)]
    part: Option<String>,
    /// A Rust regex over bytes; `(?i)` folds case.
    #[arg(long)]
    regex: Option<String>,
    /// The capture group kept as the value (0: the whole match).
    #[arg(long)]
    capture: Option<u32>,
    /// red, orange, yellow, green, cyan, blue, pink, magenta, gray, or none
    /// (extract only).
    #[arg(long)]
    color: Option<String>,
    /// A flow query limiting the flows the rule runs on (empty: all).
    #[arg(long)]
    when: Option<String>,
    /// Also raise an informational finding where it matches.
    #[arg(long, overrides_with = "no_finding")]
    finding: bool,
    #[arg(long, overrides_with = "finding")]
    no_finding: bool,
}

#[derive(Subcommand)]
pub(crate) enum HighlightCmd {
    /// The rules (the built-in defaults until changed).
    List,
    /// One rule in full.
    Show {
        id: String,
    },
    /// Add a rule (needs --regex).
    Add {
        id: String,
        #[command(flatten)]
        opts: RuleOpts,
        /// Add it switched off.
        #[arg(long)]
        disabled: bool,
    },
    /// Change a rule: only the options given change.
    Edit {
        id: String,
        #[command(flatten)]
        opts: RuleOpts,
    },
    /// Remove a rule.
    Rm {
        id: String,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    /// Put the built-in default rules back.
    Reset,
    /// Run rules on one stored flow without saving anything: every rule,
    /// the ids given, or a regex given here.
    Test {
        /// The flow.
        #[arg(long)]
        flow: i64,
        /// Only these rules.
        ids: Vec<String>,
        /// Try this regex instead of the saved rules.
        #[arg(long, conflicts_with = "ids")]
        regex: Option<String>,
        #[arg(long, requires = "regex")]
        part: Option<String>,
        #[arg(long, requires = "regex")]
        capture: Option<u32>,
    },
    /// Write the rules as JSON (to stdout, or a file).
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Replace the rules with a JSON file (an array of rules, as `export`
    /// writes).
    Import {
        file: PathBuf,
    },
    /// Run the current rules over every stored flow again (a passive
    /// rescan from the start; findings are not duplicated).
    Apply,
}

/// Arguments of `oxytalon extracts`.
#[derive(Args)]
pub(crate) struct ExtractsArgs {
    /// Only these rules (repeat).
    #[arg(long = "rule")]
    rules: Vec<String>,
    /// Only rules of this group.
    #[arg(long)]
    group: Option<String>,
    #[arg(long)]
    host: Option<String>,
    /// Only the values of this flow.
    #[arg(long)]
    flow: Option<i64>,
    /// Only values containing this text (case-insensitive).
    #[arg(long)]
    contains: Option<String>,
    /// At most this many values (up to 5000).
    #[arg(long, default_value_t = 500)]
    limit: u32,
    /// Write the values alone, one per line (a word list), to a file or `-`.
    #[arg(long)]
    out: Option<PathBuf>,
}

fn rule_line(r: &pb::HighlightRule) -> String {
    format!(
        "{} {:<20} {:<8} {:<13} {:<12} {}{}  /{}/",
        if r.enabled { "on " } else { "off" },
        r.id,
        r.color.as_deref().unwrap_or("-"),
        if r.part.is_empty() { "any" } else { &r.part },
        if r.group.is_empty() { "-" } else { &r.group },
        if r.name.is_empty() { &r.id } else { &r.name },
        if r.finding { " [finding]" } else { "" },
        r.regex
    )
}

fn rules_text(r: &pb::HighlightRulesReply) -> String {
    let mut s = format!(
        "{} rules{}\n",
        r.rules.len(),
        if r.defaults { " (the defaults)" } else { "" }
    );
    for x in &r.rules {
        s.push_str(&rule_line(x));
        s.push('\n');
    }
    s.trim_end().to_string()
}

fn not_found(id: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no highlight rule {id:?} (oxytalon highlight list)"),
    )
}

fn apply_opts(r: &mut pb::HighlightRule, o: &RuleOpts) {
    if let Some(v) = &o.name {
        r.name = v.clone();
    }
    if let Some(v) = &o.group {
        r.group = v.clone();
    }
    if let Some(v) = &o.part {
        r.part = v.clone();
    }
    if let Some(v) = &o.regex {
        r.regex = v.clone();
    }
    if let Some(v) = o.capture {
        r.capture = v;
    }
    if let Some(v) = &o.color {
        r.color = (!v.trim().is_empty() && v.trim() != "none").then(|| v.clone());
    }
    if let Some(v) = &o.when {
        r.when = (!v.trim().is_empty()).then(|| v.clone());
    }
    if o.finding {
        r.finding = true;
    }
    if o.no_finding {
        r.finding = false;
    }
}

async fn get(c: &mut Client) -> Result<pb::HighlightRulesReply, Error> {
    Ok(c.get_highlight_rules(pb::GetHighlightRulesRequest {})
        .await
        .map_err(st)?
        .into_inner())
}

async fn set(
    c: &mut Client,
    rules: Vec<pb::HighlightRule>,
) -> Result<pb::HighlightRulesReply, Error> {
    Ok(
        c.set_highlight_rules(pb::SetHighlightRulesRequest { rules })
            .await
            .map_err(st)?
            .into_inner(),
    )
}

fn write_out(path: &PathBuf, text: &str) -> Result<(), Error> {
    if path.as_os_str() == "-" {
        print!("{text}");
        return Ok(());
    }
    std::fs::write(path, text).map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

pub(crate) async fn highlight(
    cmd: HighlightCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let changed = |r: &pb::HighlightRulesReply, what: String| {
        out.ok(r, || {
            format!(
                "{what}; {} rules. Older flows: oxytalon highlight apply",
                r.rules.len()
            )
        })
    };
    match cmd {
        HighlightCmd::List => {
            let r = get(c).await?;
            out.ok(&r, || rules_text(&r));
        }
        HighlightCmd::Show { id } => {
            let r = get(c).await?;
            let x = r
                .rules
                .into_iter()
                .find(|x| x.id == id)
                .ok_or_else(|| not_found(&id))?;
            out.ok(&x, || {
                format!(
                    "{}\nname: {}\ngroup: {}\npart: {}\nregex: {}\ncapture: {}\ncolor: {}\nwhen: {}\nfinding: {}\nenabled: {}",
                    x.id,
                    x.name,
                    x.group,
                    if x.part.is_empty() { "any" } else { &x.part },
                    x.regex,
                    x.capture,
                    x.color.as_deref().unwrap_or("none"),
                    x.when.as_deref().unwrap_or("(all flows)"),
                    x.finding,
                    x.enabled
                )
            });
        }
        HighlightCmd::Add { id, opts, disabled } => {
            if opts.regex.is_none() {
                return Err(Error::invalid("a new rule needs --regex"));
            }
            let mut rules = get(c).await?.rules;
            if rules.iter().any(|x| x.id == id) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("rule {id:?} exists; use oxytalon highlight edit"),
                ));
            }
            let mut r = pb::HighlightRule {
                id: id.clone(),
                enabled: !disabled,
                ..Default::default()
            };
            apply_opts(&mut r, &opts);
            rules.push(r);
            let r = set(c, rules).await?;
            changed(&r, format!("added {id}"));
        }
        HighlightCmd::Edit { id, opts } => {
            let mut rules = get(c).await?.rules;
            let r = rules
                .iter_mut()
                .find(|x| x.id == id)
                .ok_or_else(|| not_found(&id))?;
            apply_opts(r, &opts);
            let r = set(c, rules).await?;
            changed(&r, format!("changed {id}"));
        }
        HighlightCmd::Rm { id } => {
            let mut rules = get(c).await?.rules;
            let n = rules.len();
            rules.retain(|x| x.id != id);
            if rules.len() == n {
                return Err(not_found(&id));
            }
            let r = set(c, rules).await?;
            changed(&r, format!("removed {id}"));
        }
        HighlightCmd::Enable { id } => {
            let r = switch(c, &id, true).await?;
            changed(&r, format!("enabled {id}"));
        }
        HighlightCmd::Disable { id } => {
            let r = switch(c, &id, false).await?;
            changed(&r, format!("disabled {id}"));
        }
        HighlightCmd::Reset => {
            let defaults = get(c).await?.default_rules;
            let r = set(c, defaults).await?;
            changed(&r, "the default rules are back".into());
        }
        HighlightCmd::Test {
            flow,
            ids,
            regex,
            part,
            capture,
        } => {
            let rules = match regex {
                Some(re) => vec![pb::HighlightRule {
                    id: "test".into(),
                    part: part.unwrap_or_default(),
                    regex: re,
                    capture: capture.unwrap_or(0),
                    enabled: true,
                    ..Default::default()
                }],
                None => {
                    let all = get(c).await?.rules;
                    if ids.is_empty() {
                        all
                    } else {
                        for id in &ids {
                            if !all.iter().any(|x| &x.id == id) {
                                return Err(not_found(id));
                            }
                        }
                        all.into_iter()
                            .filter(|x| ids.contains(&x.id))
                            .map(|x| pb::HighlightRule { enabled: true, ..x })
                            .collect()
                    }
                }
            };
            let r = c
                .test_highlight_rules(pb::TestHighlightRulesRequest {
                    rules,
                    flow_id: flow,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.rules.is_empty() {
                    return format!("flow {flow}: no rule matched");
                }
                let mut s = format!(
                    "flow {flow}: colour {}, rules {}\n",
                    r.color.as_deref().unwrap_or("none"),
                    r.rules.join(", ")
                );
                for h in &r.hits {
                    s.push_str(&format!("{:<20} {:<14} {}\n", h.rule, h.part, h.value));
                }
                if r.dropped > 0 {
                    s.push_str(&format!("({} more values not shown)\n", r.dropped));
                }
                s.trim_end().to_string()
            });
        }
        HighlightCmd::Export { out: path } => {
            let r = get(c).await?;
            let rules: Vec<serde_json::Value> = r.rules.iter().map(rule_json).collect();
            let text = serde_json::to_string_pretty(&rules)
                .map_err(|e| Error::internal(e.to_string()))?
                + "\n";
            match path {
                Some(p) => {
                    write_out(&p, &text)?;
                    out.ok(&serde_json::json!({ "rules": rules.len() }), || {
                        format!("{} rules written to {}", rules.len(), p.display())
                    });
                }
                None => out.ok(&rules, || text.trim_end().to_string()),
            }
        }
        HighlightCmd::Import { file } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
            let rules = parse_rules(&text)?;
            let r = set(c, rules).await?;
            changed(&r, format!("imported {}", file.display()));
        }
        HighlightCmd::Apply => {
            let mut total = pb::RescanPassiveReply::default();
            let mut restart = true;
            loop {
                let r = c
                    .rescan_passive(pb::RescanPassiveRequest {
                        batch: 2000,
                        restart,
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                restart = false;
                total.processed += r.processed;
                total.scanned += r.scanned;
                total.issues += r.issues;
                total.new_findings += r.new_findings;
                total.remaining = r.remaining;
                total.cursor = r.cursor;
                if r.remaining == 0 || r.processed == 0 {
                    break;
                }
            }
            out.ok(&total, || {
                format!(
                    "{} flows scanned again ({} with a response and in scope), {} new findings",
                    total.processed, total.scanned, total.new_findings
                )
            });
        }
    }
    Ok(())
}

async fn switch(c: &mut Client, id: &str, on: bool) -> Result<pb::HighlightRulesReply, Error> {
    let mut rules = get(c).await?.rules;
    let r = rules
        .iter_mut()
        .find(|x| x.id == id)
        .ok_or_else(|| not_found(id))?;
    r.enabled = on;
    set(c, rules).await
}

/// A rule as `export` writes it (the daemon's JSON form).
fn rule_json(r: &pb::HighlightRule) -> serde_json::Value {
    let mut v = serde_json::json!({ "id": r.id, "regex": r.regex });
    let m = v.as_object_mut().expect("object");
    if !r.name.is_empty() {
        m.insert("name".into(), r.name.clone().into());
    }
    if !r.group.is_empty() {
        m.insert("group".into(), r.group.clone().into());
    }
    m.insert(
        "part".into(),
        if r.part.is_empty() { "any" } else { &r.part }.into(),
    );
    if r.capture != 0 {
        m.insert("capture".into(), r.capture.into());
    }
    if let Some(c) = &r.color {
        m.insert("color".into(), c.clone().into());
    }
    if let Some(w) = &r.when {
        m.insert("when".into(), w.clone().into());
    }
    if r.finding {
        m.insert("finding".into(), true.into());
    }
    m.insert("enabled".into(), r.enabled.into());
    v
}

/// Rules from JSON (an array, as `export` writes), checked by the same
/// types the daemon uses.
fn parse_rules(text: &str) -> Result<Vec<pb::HighlightRule>, Error> {
    let rules: Vec<oxytalon_highlight::Rule> =
        serde_json::from_str(text).map_err(|e| Error::invalid(format!("not a rule list: {e}")))?;
    Ok(rules
        .into_iter()
        .map(oxytalon_api::convert::highlight_rule_to_pb)
        .collect())
}

pub(crate) async fn extracts(a: ExtractsArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = c
        .list_extracts(pb::ListExtractsRequest {
            flow_id: a.flow,
            rules: a.rules,
            group: a.group,
            host: a.host,
            contains: a.contains,
            limit: a.limit,
        })
        .await
        .map_err(st)?
        .into_inner();
    if let Some(path) = a.out {
        let mut seen = std::collections::BTreeSet::new();
        let mut text = String::new();
        for v in &r.values {
            if seen.insert(v.value.as_str()) {
                text.push_str(&v.value);
                text.push('\n');
            }
        }
        write_out(&path, &text)?;
        if path.as_os_str() != "-" {
            out.ok(&serde_json::json!({ "values": seen.len() }), || {
                format!("{} values written to {}", seen.len(), path.display())
            });
        }
        return Ok(());
    }
    out.ok(&r, || {
        if r.values.is_empty() {
            return "no values".into();
        }
        let mut s = String::new();
        for v in &r.values {
            s.push_str(&format!(
                "{:<20} {:>4} flows  {:<30} {}\n",
                v.rule,
                v.flows,
                v.hosts.join(","),
                v.value
            ));
        }
        s.trim_end().to_string()
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_rules_import_back() {
        let rules: Vec<pb::HighlightRule> = oxytalon_highlight::defaults()
            .into_iter()
            .map(oxytalon_api::convert::highlight_rule_to_pb)
            .collect();
        let json: Vec<_> = rules.iter().map(rule_json).collect();
        let text = serde_json::to_string(&json).unwrap();
        assert_eq!(parse_rules(&text).unwrap(), rules);
        assert!(parse_rules(r#"[{"id":"x","regex":"y","colour":"red"}]"#).is_err());
    }
}
