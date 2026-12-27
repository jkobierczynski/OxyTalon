//! `oxytalon intercept rules`: the interception rule tables (which proxied
//! requests and responses the intercept queue holds) and whether intercept
//! comes back on when the daemon starts.

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

/// Which table a command works on.
#[derive(Args, Clone, Copy)]
#[group(required = true, multiple = false)]
pub(crate) struct Table {
    /// The request table.
    #[arg(long)]
    request: bool,
    /// The response table.
    #[arg(long)]
    response: bool,
}

impl Table {
    fn rows<'a>(&self, r: &'a mut pb::InterceptRules) -> &'a mut Vec<pb::InterceptRule> {
        if self.request {
            &mut r.request
        } else {
            &mut r.response
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum RulesCmd {
    /// Both tables and the start-up behaviour (the defaults until changed).
    List,
    /// Add a row (at the end, or at --at).
    Add {
        #[command(flatten)]
        table: Table,
        /// domain, ip, protocol, method, url, file_extension, message,
        /// header, body, cookie_name, cookie_value, param_name, param_value,
        /// has_params, status, content_type, was_intercepted, was_modified.
        field: String,
        /// A case-insensitive regular expression (none for has_params,
        /// was_intercepted and was_modified).
        condition: Option<String>,
        /// Join to the row before with OR (default AND; AND binds tighter).
        #[arg(long)]
        or: bool,
        /// "Does not match".
        #[arg(long)]
        not: bool,
        /// Add it switched off.
        #[arg(long)]
        disabled: bool,
        /// 1-based position.
        #[arg(long)]
        at: Option<usize>,
    },
    /// Change a row: only the options given change.
    Edit {
        #[command(flatten)]
        table: Table,
        /// 1-based row number.
        n: usize,
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        condition: Option<String>,
        /// "and" or "or".
        #[arg(long)]
        join: Option<String>,
        /// true for "does not match".
        #[arg(long)]
        negate: Option<bool>,
    },
    /// Leave a host or a file type alone from now on: adds "and not" rows to
    /// both tables, so it is no longer held. What is held already stays.
    #[command(group(clap::ArgGroup::new("what").required(true)))]
    Skip {
        /// An exact host name or address.
        #[arg(long, group = "what")]
        host: Option<String>,
        /// A file name extension, such as `woff2`.
        #[arg(long, group = "what")]
        ext: Option<String>,
    },
    /// Remove a row.
    Rm {
        #[command(flatten)]
        table: Table,
        n: usize,
    },
    Enable {
        #[command(flatten)]
        table: Table,
        n: usize,
    },
    Disable {
        #[command(flatten)]
        table: Table,
        n: usize,
    },
    /// Move a row to another position.
    Move {
        #[command(flatten)]
        table: Table,
        n: usize,
        #[arg(long)]
        to: usize,
    },
    /// Put the default tables back (the start-up behaviour and the edit
    /// fixes are kept).
    Reset,
    /// What intercept does when the daemon starts: off (default) or restore
    /// (the settings last set).
    OnStart { mode: String },
    /// Queue edit fixes, applied when an edited message is forwarded (both
    /// on by default). Without options, shows them.
    Edits {
        /// Set Content-Length to the new body length when it changed
        /// (on/off).
        #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
        content_length: Option<bool>,
        /// Add the empty line a hand-edited head lacks and drop CR/LF left
        /// as the body of a request that declares none (on/off).
        #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
        newlines: Option<bool>,
    },
}

pub(crate) async fn rules(cmd: RulesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let reply = c
        .get_intercept_rules(pb::GetInterceptRulesRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut rules = reply.rules.clone().unwrap_or_default();
    let index = |rows: &Vec<pb::InterceptRule>, n: usize| -> Result<usize, Error> {
        if n == 0 || n > rows.len() {
            return Err(Error::invalid(format!(
                "no row {n}; the table has {} row(s)",
                rows.len()
            )));
        }
        Ok(n - 1)
    };
    match cmd {
        RulesCmd::List => {
            out.ok(&reply, || human_rules(&rules, reply.defaults));
            return Ok(());
        }
        RulesCmd::Add {
            table,
            field,
            condition,
            or,
            not,
            disabled,
            at,
        } => {
            let rows = table.rows(&mut rules);
            let row = pb::InterceptRule {
                enabled: !disabled,
                join: if or { "or" } else { "and" }.into(),
                field,
                negate: not,
                condition: condition.unwrap_or_default(),
            };
            match at {
                Some(at) if at >= 1 && at <= rows.len() + 1 => rows.insert(at - 1, row),
                Some(at) => {
                    return Err(Error::invalid(format!(
                        "--at {at}: positions run from 1 to {}",
                        rows.len() + 1
                    )));
                }
                None => rows.push(row),
            }
        }
        RulesCmd::Edit {
            table,
            n,
            field,
            condition,
            join,
            negate,
        } => {
            let rows = table.rows(&mut rules);
            let i = index(rows, n)?;
            let r = &mut rows[i];
            if let Some(f) = field {
                r.field = f;
            }
            if let Some(c) = condition {
                r.condition = c;
            }
            if let Some(j) = join {
                r.join = j;
            }
            if let Some(n) = negate {
                r.negate = n;
            }
        }
        RulesCmd::Skip { host, ext } => {
            use pb::skip_intercept_request::What;
            let what = host.map(What::Host).or(ext.map(What::FileExtension));
            let r = c
                .skip_intercept(pb::SkipInterceptRequest { what })
                .await
                .map_err(st)?
                .into_inner();
            let shown = r.rules.clone().unwrap_or_default();
            out.ok(&r, || human_rules(&shown, r.defaults));
            return Ok(());
        }
        RulesCmd::Rm { table, n } => {
            let rows = table.rows(&mut rules);
            let i = index(rows, n)?;
            rows.remove(i);
        }
        RulesCmd::Enable { table, n } | RulesCmd::Disable { table, n } => {
            let on = matches!(cmd, RulesCmd::Enable { .. });
            let rows = table.rows(&mut rules);
            let i = index(rows, n)?;
            rows[i].enabled = on;
        }
        RulesCmd::Move { table, n, to } => {
            let rows = table.rows(&mut rules);
            let i = index(rows, n)?;
            let j = index(rows, to)?;
            let r = rows.remove(i);
            rows.insert(j, r);
        }
        RulesCmd::Reset => {
            let kept = rules.clone();
            rules = reply.default_rules.clone().unwrap_or_default();
            rules.on_start = kept.on_start;
            rules.update_content_length = kept.update_content_length;
            rules.fix_newlines = kept.fix_newlines;
        }
        RulesCmd::Edits {
            content_length,
            newlines,
        } => {
            if content_length.is_none() && newlines.is_none() {
                let shown = rules.clone();
                out.ok(&reply, || human_rules(&shown, reply.defaults));
                return Ok(());
            }
            if let Some(on) = content_length {
                rules.update_content_length = Some(on);
            }
            if let Some(on) = newlines {
                rules.fix_newlines = Some(on);
            }
        }
        RulesCmd::OnStart { mode } => rules.on_start = mode,
    }
    let r = c.set_intercept_rules(rules).await.map_err(st)?.into_inner();
    let shown = r.rules.clone().unwrap_or_default();
    out.ok(&r, || human_rules(&shown, r.defaults));
    Ok(())
}

fn human_table(name: &str, rows: &[pb::InterceptRule]) -> String {
    let mut s = format!("{name}:");
    if rows.iter().all(|r| !r.enabled) {
        s += " (no enabled row: every message is held)";
    }
    for (i, r) in rows.iter().enumerate() {
        let join = if i == 0 {
            "   "
        } else if r.join == "or" {
            "or "
        } else {
            "and"
        };
        let cond = if r.condition.is_empty() {
            String::new()
        } else {
            format!(" /{}/", r.condition)
        };
        s += &format!(
            "\n  {:>2}. {} {join}{} {}{cond}",
            i + 1,
            if r.enabled { "on " } else { "off" },
            if r.negate { " not" } else { "" },
            r.field,
        );
    }
    s
}

fn human_rules(r: &pb::InterceptRules, defaults: bool) -> String {
    format!(
        "{}\n{}\nat start: intercept {}\nedited forwards: Content-Length update {}, newline fix {}{}",
        human_table("requests", &r.request),
        human_table("responses", &r.response),
        if r.on_start == "restore" {
            "restores the last settings"
        } else {
            "is off"
        },
        on_off(r.update_content_length.unwrap_or(true)),
        on_off(r.fix_newlines.unwrap_or(true)),
        if defaults {
            "\n(the default rules)"
        } else {
            ""
        }
    )
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}
