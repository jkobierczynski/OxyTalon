//! `oxytalon logger table|export|views`: the Logger's request table, its
//! saved views and its export (CSV or JSON lines).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::hidden::{Credentials, told_json};
use super::{Output, clip, st};

/// Which requests, in which columns.
#[derive(Args, Clone, Default)]
pub(crate) struct SelectArgs {
    /// A flow query. `#NAME` in it stands for the filter of that saved
    /// view: '#auth AND NOT #errors'.
    #[arg(default_value = "", hide_default_value = true)]
    query: String,
    /// A saved view: its columns, and its filter together with QUERY.
    #[arg(long, value_name = "NAME")]
    view: Option<String>,
    #[command(flatten)]
    columns: ColumnArgs,
    /// Oldest first instead of newest first.
    #[arg(long)]
    oldest_first: bool,
}

#[derive(Args, Clone, Default)]
pub(crate) struct ColumnArgs {
    /// A column: a field (see `logger columns`) or a header, as
    /// req:NAME or resp:NAME. Repeatable.
    #[arg(long = "column", value_name = "COLUMN")]
    columns: Vec<String>,
    /// A column holding what a regex captures, as TITLE=PART:REGEX. PART
    /// is request, response, or one of request.head, request.body,
    /// response.head, response.body. Shows the first capture group, or the
    /// whole match. Repeatable; placed after the other columns.
    #[arg(long = "extract", value_name = "TITLE=PART:REGEX", value_parser = parse_extract)]
    extracts: Vec<Value>,
}

impl ColumnArgs {
    fn json(&self) -> Vec<Value> {
        self.columns
            .iter()
            .map(|c| json!(c))
            .chain(self.extracts.iter().cloned())
            .collect()
    }
}

fn parse_extract(s: &str) -> Result<Value, String> {
    let (title, rest) = s.split_once('=').ok_or("give TITLE=PART:REGEX")?;
    let (part, regex) = rest.split_once(':').ok_or("give TITLE=PART:REGEX")?;
    Ok(json!({"title": title, "part": part, "regex": regex}))
}

#[derive(Args)]
pub(crate) struct TableArgs {
    #[command(flatten)]
    select: SelectArgs,
    /// Rows per page (up to 1000; 200 with --extract).
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Continue after this flow id (a page's `next`).
    #[arg(long, value_name = "ID")]
    after: Option<i64>,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Csv,
    Jsonl,
}

#[derive(Args)]
pub(crate) struct ExportArgs {
    #[command(flatten)]
    select: SelectArgs,
    /// The file to write on this machine; `-` for stdout.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    #[arg(long, value_enum, default_value = "csv")]
    format: Format,
    /// Rows at most (up to 100000).
    #[arg(long, default_value_t = 10_000)]
    max: usize,
    #[command(flatten)]
    credentials: Credentials,
}

#[derive(Subcommand)]
pub(crate) enum ViewsCmd {
    /// The saved views.
    List,
    /// Save a filter and its columns under a name, or replace that view.
    Save {
        /// a-z, 0-9 and -, starting with a letter.
        name: String,
        /// The filter (a flow query, which may name other views as #NAME).
        #[arg(default_value = "", hide_default_value = true)]
        query: String,
        #[command(flatten)]
        columns: ColumnArgs,
    },
    /// Delete a view.
    Rm { name: String },
    /// Back to the views a new project has.
    Reset {
        /// Confirm: your own views are lost.
        #[arg(long, required = true)]
        yes: bool,
    },
}

fn read(r: tonic::Response<pb::OrganizerJsonReply>) -> Result<Value, Error> {
    serde_json::from_str(&r.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

fn req(v: &Value) -> pb::LoggerJsonRequest {
    pb::LoggerJsonRequest {
        json: v.to_string(),
    }
}

/// A cell on one line. Values come from targets, so control characters
/// (terminal escapes too) are not printed.
fn cell(v: &Value) -> String {
    let text = match v {
        Value::Null => return String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let text: String = text
        .chars()
        .map(|c| if c.is_control() { '·' } else { c })
        .collect();
    clip(&text, 60)
}

fn grid(rows: &[Vec<String>]) -> String {
    let columns = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..columns)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    let line = |r: &Vec<String>| {
        let cells: Vec<String> = r
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        cells.join("  ").trim_end().to_string()
    };
    rows.iter().map(line).collect::<Vec<_>>().join("\n")
}

pub(crate) async fn table(a: TableArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = json!({
        "view": a.select.view,
        "query": a.select.query,
        "columns": a.select.columns.json(),
        "oldest_first": a.select.oldest_first,
        "limit": a.limit,
        "after": a.after,
    });
    let page = read(c.logger_table(req(&r)).await.map_err(st)?)?;
    out.ok(&page, || {
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let found = list(&page["rows"]);
        if found.is_empty() {
            return "no request matches".into();
        }
        let titles = list(&page["columns"]);
        let mut rows = vec![titles.iter().map(|c| cell(&c["title"])).collect()];
        rows.extend(
            found
                .iter()
                .map(|r| list(&r["cells"]).iter().map(cell).collect::<Vec<_>>()),
        );
        let mut text = grid(&rows);
        if let Some(n) = page["next"].as_i64() {
            text.push_str(&format!("\nmore: --after {n}"));
        }
        text
    });
    Ok(())
}

pub(crate) async fn export(a: ExportArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = json!({
        "view": a.select.view,
        "query": a.select.query,
        "columns": a.select.columns.json(),
        "oldest_first": a.select.oldest_first,
        "format": match a.format { Format::Csv => "csv", Format::Jsonl => "jsonl" },
        "max": a.max,
        "include_credentials": a.credentials.include,
    });
    let e = read(c.logger_export(req(&r)).await.map_err(st)?)?;
    told_json(&e);
    let content = e["content"].as_str().unwrap_or_default();
    let complete = e["complete"] == true;
    if a.out.as_os_str() == "-" {
        print!("{content}");
        if !complete {
            eprintln!("stopped after {} rows; more match", e["rows"]);
        }
        return Ok(());
    }
    std::fs::write(&a.out, content)
        .map_err(|e| Error::invalid(format!("{}: {e}", a.out.display())))?;
    let file = a.out.display().to_string();
    let done = json!({"file": file, "rows": e["rows"], "complete": complete});
    out.ok(&done, || {
        let more = if complete { "" } else { " (more match)" };
        format!("wrote {} rows to {file}{more}", e["rows"])
    });
    Ok(())
}

pub(crate) async fn columns(c: &mut Client, out: &Output) -> Result<(), Error> {
    let v = read(c.get_logger_views(req(&json!({}))).await.map_err(st)?)?;
    out.ok(&v["fields"], || {
        let mut rows: Vec<Vec<String>> = v["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| vec![cell(&f["key"]), cell(&f["help"])])
            .collect();
        rows.push(vec!["req:NAME".into(), "A request header".into()]);
        rows.push(vec!["resp:NAME".into(), "A response header".into()]);
        grid(&rows)
    });
    Ok(())
}

pub(crate) async fn views(cmd: ViewsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let change = match cmd {
        ViewsCmd::List => None,
        ViewsCmd::Save {
            name,
            query,
            columns,
        } => Some(json!({"save": {"name": name, "query": query, "columns": columns.json()}})),
        ViewsCmd::Rm { name } => Some(json!({ "delete": name })),
        ViewsCmd::Reset { .. } => Some(json!("reset")),
    };
    let v = match change {
        None => read(c.get_logger_views(req(&json!({}))).await.map_err(st)?)?,
        Some(change) => read(c.set_logger_view(req(&change)).await.map_err(st)?)?,
    };
    let list = json!({"is_default": v["is_default"], "views": v["views"]});
    out.ok(&list, || {
        let rows: Vec<Vec<String>> = v["views"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| {
                let columns = match v["columns"].as_array().map_or(0, Vec::len) {
                    0 => "default columns".to_string(),
                    n => format!("{n} columns"),
                };
                let query = match v["query"].as_str() {
                    None | Some("") => "(every request)".into(),
                    Some(_) => cell(&v["query"]),
                };
                vec![format!("#{}", cell(&v["name"])), columns, query]
            })
            .collect();
        if rows.is_empty() {
            "no saved views".into()
        } else {
            grid(&rows)
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extract_keeps_every_colon_and_equals_sign_of_its_regex() {
        assert_eq!(
            parse_extract("CSRF=response.body:name=\"csrf\" value=\"(a:b)\"").unwrap(),
            json!({"title": "CSRF", "part": "response.body", "regex": "name=\"csrf\" value=\"(a:b)\""})
        );
        assert!(parse_extract("CSRF").is_err());
        assert!(parse_extract("CSRF=body").is_err());
    }

    #[test]
    fn cells_from_targets_print_no_control_characters() {
        assert_eq!(cell(&json!("a\u{1b}[31m\nb")), "a·[31m·b");
        assert_eq!(cell(&Value::Null), "");
    }
}
