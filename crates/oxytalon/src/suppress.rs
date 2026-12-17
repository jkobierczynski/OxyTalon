//! `oxytalon findings suppress`: false-positive suppression rules. A rule
//! names a pattern (check, host, path, parameter, source globs; an evidence
//! regex) and an action: `hide` makes matching findings refuted (listed
//! greyed out; `findings list --hide-refuted` leaves them out), `downgrade`
//! caps them at tentative. Saving applies them to every stored finding;
//! taking a rule away gives the findings it held their tier back.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Args, Clone, Default)]
pub(crate) struct Pattern {
    /// Check id glob (`*` matches anything): `active/sql-injection`, `zap/10038*`.
    #[arg(long)]
    check: Option<String>,
    /// Host glob: `example.com`, `*.example.com`.
    #[arg(long)]
    host: Option<String>,
    /// Path glob: `/static/*`.
    #[arg(long)]
    path: Option<String>,
    /// Parameter glob: `query:utm_*`, `header:*`.
    #[arg(long)]
    param: Option<String>,
    /// Source glob: passive, active, template, miner, api...
    #[arg(long)]
    source: Option<String>,
    /// A regex searched in the evidence excerpt.
    #[arg(long)]
    evidence: Option<String>,
    /// hide (the finding becomes refuted) or downgrade (at most tentative).
    #[arg(long, value_parser = ["hide", "downgrade"])]
    action: Option<String>,
    /// Why (shown on the findings it suppresses).
    #[arg(long)]
    note: Option<String>,
}

impl Pattern {
    fn rule(&self, id: &str, enabled: bool) -> Value {
        let mut r = json!({ "id": id, "enabled": enabled });
        for (k, v) in [
            ("check", &self.check),
            ("host", &self.host),
            ("path", &self.path),
            ("param", &self.param),
            ("source", &self.source),
            ("evidence", &self.evidence),
            ("action", &self.action),
            ("note", &self.note),
        ] {
            if let Some(v) = v {
                r[k] = v.clone().into();
            }
        }
        r
    }
}

#[derive(Subcommand)]
pub(crate) enum SuppressCmd {
    /// The project's suppression rules, in order (the first match wins).
    List,
    /// Add a rule (at the end) and apply it. With --dry-run, show what it
    /// would match and save nothing.
    Add {
        /// `[a-z0-9-]`, unique.
        id: String,
        #[command(flatten)]
        pattern: Pattern,
        /// Add it switched off.
        #[arg(long)]
        disabled: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Change a rule's patterns, action or note (an empty value removes a pattern).
    Edit {
        id: String,
        #[command(flatten)]
        pattern: Pattern,
    },
    /// Remove rules; the findings they held get their tier back.
    Rm {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    /// What the saved rules (or the rules in --file) match among the stored
    /// findings. Saves nothing.
    Test {
        /// A JSON file of rules (an array, or `{"rules": [...]}`); `-` for stdin.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// "Suppress similar": a rule built from a finding (its check and host,
    /// its parameter on any path), shown with what it would match. --save
    /// adds it.
    Similar {
        finding: i64,
        #[arg(long, value_parser = ["hide", "downgrade"])]
        action: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        save: bool,
    },
    /// Write the rules as JSON (to share or keep with an engagement).
    Export {
        /// `-` (the default) for stdout.
        #[arg(long, default_value = "-")]
        out: PathBuf,
    },
    /// Read rules from a JSON file: rules with an id already saved replace
    /// it, the others are added; --replace drops the saved ones first.
    Import {
        file: PathBuf,
        #[arg(long)]
        replace: bool,
    },
    /// Remove every rule (needs --yes).
    Clear {
        #[arg(long)]
        yes: bool,
    },
}

fn req(v: Value) -> pb::FindingsJsonRequest {
    pb::FindingsJsonRequest {
        json: v.to_string(),
    }
}

fn reply(
    r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>,
) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

async fn rules(c: &mut Client) -> Result<Vec<Value>, Error> {
    let r = reply(c.get_suppress_rules(req(json!({}))).await)?;
    Ok(r["rules"].as_array().cloned().unwrap_or_default())
}

async fn save(c: &mut Client, rules: Vec<Value>) -> Result<Value, Error> {
    reply(c.set_suppress_rules(req(json!({ "rules": rules }))).await)
}

/// Rules from a file holding an array or `{"rules": [...]}`.
fn rules_of(path: &std::path::Path) -> Result<Vec<Value>, Error> {
    let bytes = super::ws::read_input(path)?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| Error::invalid(format!("{} is not JSON: {e}", path.display())))?;
    match v {
        Value::Array(a) => Ok(a),
        Value::Object(mut o) => match o.remove("rules") {
            Some(Value::Array(a)) => Ok(a),
            _ => Err(Error::invalid(
                "expected an array of rules or {\"rules\": [...]}",
            )),
        },
        _ => Err(Error::invalid(
            "expected an array of rules or {\"rules\": [...]}",
        )),
    }
}

fn id_of(r: &Value) -> &str {
    r["id"].as_str().unwrap_or("")
}

fn rule_line(r: &Value) -> String {
    let mut parts = Vec::new();
    for k in ["check", "host", "path", "param", "source", "evidence"] {
        if let Some(v) = r[k].as_str() {
            parts.push(format!("{k}={v}"));
        }
    }
    format!(
        "{:<24} {:<9} {:<3} {}{}",
        id_of(r),
        r["action"].as_str().unwrap_or("hide"),
        if r["enabled"].as_bool().unwrap_or(true) {
            "on"
        } else {
            "off"
        },
        parts.join(" "),
        r["note"]
            .as_str()
            .map(|n| format!("  # {n}"))
            .unwrap_or_default()
    )
}

fn applied_line(v: &Value) -> String {
    let a = &v["applied"];
    format!(
        "{} rules; {} findings newly suppressed, {} given their tier back",
        v["rules"].as_array().map_or(0, Vec::len),
        a["suppressed"].as_u64().unwrap_or(0),
        a["restored"].as_u64().unwrap_or(0)
    )
}

fn test_lines(tests: &Value) -> String {
    tests
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            let ids: Vec<String> = t["finding_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .take(20)
                .map(|i| format!("#{i}"))
                .collect();
            format!(
                "{:<24} matches {} (suppresses {}){}{}",
                t["rule"].as_str().unwrap_or(""),
                t["matches"].as_u64().unwrap_or(0),
                t["first"].as_u64().unwrap_or(0),
                if t["enabled"].as_bool().unwrap_or(true) {
                    ""
                } else {
                    " [off]"
                },
                if ids.is_empty() {
                    String::new()
                } else {
                    format!(": {}", ids.join(" "))
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn find<'a>(rules: &'a mut [Value], id: &str) -> Result<&'a mut Value, Error> {
    rules.iter_mut().find(|r| id_of(r) == id).ok_or_else(|| {
        Error::new(
            oxytalon_model::ErrorCode::NotFound,
            format!("no suppression rule {id:?}"),
        )
    })
}

pub(crate) async fn suppress(cmd: SuppressCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SuppressCmd::List => {
            let r = reply(c.get_suppress_rules(req(json!({}))).await)?;
            out.ok(&r, || {
                let rules = r["rules"].as_array().cloned().unwrap_or_default();
                if rules.is_empty() {
                    return "no suppression rules".into();
                }
                rules.iter().map(rule_line).collect::<Vec<_>>().join("\n")
            });
        }
        SuppressCmd::Add {
            id,
            pattern,
            disabled,
            dry_run,
        } => {
            let rule = pattern.rule(&id, !disabled);
            if dry_run {
                let r = reply(c.test_suppress_rules(req(json!({ "rules": [rule] }))).await)?;
                out.ok(&r, || test_lines(&r["tests"]));
                return Ok(());
            }
            let mut all = rules(c).await?;
            all.push(rule);
            let r = save(c, all).await?;
            out.ok(&r, || format!("added {id}; {}", applied_line(&r)));
        }
        SuppressCmd::Edit { id, pattern } => {
            let mut all = rules(c).await?;
            let r = find(&mut all, &id)?;
            let new = pattern.rule(&id, true);
            for k in [
                "check", "host", "path", "param", "source", "evidence", "action", "note",
            ] {
                match new[k].as_str() {
                    Some("") => {
                        if let Some(o) = r.as_object_mut() {
                            o.remove(k);
                        }
                    }
                    Some(v) => r[k] = v.into(),
                    None => {}
                }
            }
            let r = save(c, all).await?;
            out.ok(&r, || format!("changed {id}; {}", applied_line(&r)));
        }
        SuppressCmd::Rm { ids } => {
            let mut all = rules(c).await?;
            for id in &ids {
                find(&mut all, id)?;
            }
            all.retain(|r| !ids.iter().any(|i| i == id_of(r)));
            let r = save(c, all).await?;
            out.ok(&r, || {
                format!("removed {}; {}", ids.join(", "), applied_line(&r))
            });
        }
        SuppressCmd::Enable { id } => toggle(c, out, &id, true).await?,
        SuppressCmd::Disable { id } => toggle(c, out, &id, false).await?,
        SuppressCmd::Test { file } => {
            let rules = match file {
                Some(f) => rules_of(&f)?,
                None => rules(c).await?,
            };
            let r = reply(c.test_suppress_rules(req(json!({ "rules": rules }))).await)?;
            out.ok(&r, || {
                let t = test_lines(&r["tests"]);
                if t.is_empty() { "no rules".into() } else { t }
            });
        }
        SuppressCmd::Similar {
            finding,
            action,
            note,
            save: keep,
        } => {
            let mut s = reply(
                c.suggest_suppress_rule(req(json!({ "finding_id": finding })))
                    .await,
            )?;
            if let Some(a) = action {
                s["rule"]["action"] = a.into();
            }
            if let Some(n) = note {
                s["rule"]["note"] = n.into();
            }
            if keep {
                let mut all = rules(c).await?;
                all.push(s["rule"].clone());
                let r = save(c, all).await?;
                out.ok(&r, || {
                    format!("added {}; {}", id_of(&s["rule"]), applied_line(&r))
                });
            } else {
                out.ok(&s, || {
                    format!(
                        "{}\nmatches {} stored finding(s). Save it with --save.",
                        rule_line(&s["rule"]),
                        s["test"]["matches"].as_u64().unwrap_or(0)
                    )
                });
            }
        }
        SuppressCmd::Export { out: path } => {
            let all = rules(c).await?;
            let text = serde_json::to_string_pretty(&json!({ "rules": all }))
                .map_err(|e| Error::internal(e.to_string()))?
                + "\n";
            if path.as_os_str() == "-" {
                print!("{text}");
            } else {
                std::fs::write(&path, &text)
                    .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
                out.ok(&json!({ "rules": all.len(), "file": path }), || {
                    format!("{} rules written to {}", all.len(), path.display())
                });
            }
        }
        SuppressCmd::Import { file, replace } => {
            let new = rules_of(&file)?;
            let mut all = if replace { Vec::new() } else { rules(c).await? };
            for r in new {
                match all.iter_mut().find(|o| id_of(o) == id_of(&r)) {
                    Some(o) => *o = r,
                    None => all.push(r),
                }
            }
            let r = save(c, all).await?;
            out.ok(&r, || format!("imported; {}", applied_line(&r)));
        }
        SuppressCmd::Clear { yes } => {
            if !yes {
                return Err(Error::invalid(
                    "this removes every suppression rule; add --yes",
                ));
            }
            let r = save(c, Vec::new()).await?;
            out.ok(&r, || format!("cleared; {}", applied_line(&r)));
        }
    }
    Ok(())
}

async fn toggle(c: &mut Client, out: &Output, id: &str, on: bool) -> Result<(), Error> {
    let mut all = rules(c).await?;
    find(&mut all, id)?["enabled"] = on.into();
    let r = save(c, all).await?;
    out.ok(&r, || {
        format!(
            "{} {id}; {}",
            if on { "enabled" } else { "disabled" },
            applied_line(&r)
        )
    });
    Ok(())
}
