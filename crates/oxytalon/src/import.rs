//! `oxytalon import`: record an OpenAPI 3, Swagger 2 or HAR file as flows
//! (unsent requests tagged with their operation) to replay and scan.

use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ImportCmd {
    /// Import a file: each operation becomes a stored, unsent request.
    /// PUT, PATCH and DELETE operations are left out unless
    /// `--include-unsafe`. Sends nothing.
    Add {
        /// OpenAPI 3 or Swagger 2 (JSON or YAML), HAR, or a Postman
        /// collection (v2.x); `-` for stdin.
        file: PathBuf,
        /// What to call the import (default: the file name).
        #[arg(long)]
        name: Option<String>,
        /// Where the requests go, for example `https://LAB.web-security-academy.net`.
        /// Its scheme, host and port replace the file's; its path, when it
        /// has one, replaces the API's base path. Needed when the file
        /// names no server or a relative one.
        #[arg(long = "base-url")]
        base_url: Option<String>,
        /// Keep PUT, PATCH and DELETE operations.
        #[arg(long = "include-unsafe")]
        include_unsafe: bool,
        /// A Postman environment file; its enabled values override the
        /// collection's own `variable` entries.
        #[arg(long = "env")]
        env: Option<PathBuf>,
        /// Show what would be imported; record nothing.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// Imports, newest first.
    List,
    /// An import's requests (with their flow ids) and what was left out.
    Show { id: i64 },
}

pub(crate) async fn import(cmd: ImportCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        ImportCmd::Add {
            file,
            name,
            base_url,
            include_unsafe,
            env,
            dry_run,
        } => {
            let data = super::ws::read_input(&file)?;
            let env = match &env {
                Some(p) => super::ws::read_input(p)?,
                None => Vec::new(),
            };
            let name = name.unwrap_or_else(|| {
                file.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| n != "-")
                    .unwrap_or_else(|| "stdin".into())
            });
            let req = pb::ImportApiRequest {
                data,
                name,
                base_url,
                include_unsafe,
                dry_run,
                env,
                files: Vec::new(),
            };
            let reply = c.import_api(req).await.map_err(st)?.into_inner();
            out.ok(&reply, || human_report(&reply));
        }
        ImportCmd::List => {
            let reply = c
                .list_imports(pb::ListImportsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&reply, || {
                if reply.imports.is_empty() {
                    return "No imports yet (oxytalon import add FILE).".into();
                }
                reply
                    .imports
                    .iter()
                    .map(|i| {
                        format!(
                            "{:>4}  {:<8} {:<30} {} requests, {} left out  ({}, {})",
                            i.id,
                            i.kind,
                            i.name,
                            i.operations,
                            i.skipped,
                            i.title.as_deref().unwrap_or("-"),
                            i.created_by
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ImportCmd::Show { id } => {
            let reply = c
                .get_import(pb::GetImportRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&reply, || {
                let mut lines = Vec::new();
                if let Some(i) = &reply.import {
                    lines.push(format!(
                        "Import {} - {} ({}{})",
                        i.id,
                        i.name,
                        i.kind,
                        i.title
                            .as_deref()
                            .map(|t| format!(", {t}"))
                            .unwrap_or_default()
                    ));
                }
                lines.extend(reply.operations.iter().map(operation_line));
                lines.extend(skipped_lines(&reply.skipped));
                lines.join("\n")
            });
        }
    }
    Ok(())
}

fn operation_line(o: &pb::ImportOperation) -> String {
    let flow = o
        .flow_id
        .map(|f| format!("flow {f:<6}"))
        .unwrap_or_else(|| " ".repeat(11));
    let status = o.status.map(|s| format!(" [{s}]")).unwrap_or_default();
    let label = if o.operation.starts_with(&o.method) {
        String::new()
    } else {
        format!("  ({})", o.operation)
    };
    format!("  {flow} {} {}{status}{label}", o.method, o.url)
}

fn skipped_lines(skipped: &[pb::ImportSkipped]) -> Vec<String> {
    if skipped.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!("Left out {}:", skipped.len())];
    lines.extend(
        skipped
            .iter()
            .map(|s| format!("  {} - {}", s.label, s.reason)),
    );
    lines
}

pub(crate) fn human_report(r: &pb::ImportApiReply) -> String {
    let what = format!(
        "{} ({}{})",
        if r.operations.len() == 1 {
            "1 request".to_string()
        } else {
            format!("{} requests", r.operations.len())
        },
        r.kind,
        r.title
            .as_deref()
            .map(|t| format!(", {t}"))
            .unwrap_or_default()
    );
    let mut lines = vec![match &r.import {
        Some(i) => format!("Imported {what} from {} as import {}.", i.name, i.id),
        None => format!("Would import {what} (dry run; nothing recorded)."),
    }];
    lines.extend(r.operations.iter().map(operation_line));
    lines.extend(skipped_lines(&r.skipped));
    if !r.out_of_scope.is_empty() {
        lines.push("Out of scope (sending these will be refused; see --base-url):".into());
        lines.extend(
            r.out_of_scope
                .iter()
                .map(|h| format!("  {} ({} requests): {}", h.host, h.requests, h.reason)),
        );
    }
    if let Some(id) = r.api_id {
        lines.push(format!(
            "Stored API model {id} with {} operations (`oxytalon api show {id}`; scan it with `--api {id}`).",
            r.api_operations
        ));
    }
    if let Some(note) = &r.api_note {
        lines.push(note.clone());
    }
    if !r.api_skipped.is_empty() {
        lines.push(format!("The API model leaves out {}:", r.api_skipped.len()));
        lines.extend(
            r.api_skipped
                .iter()
                .take(20)
                .map(|s| format!("  {}: {}", s.label, s.reason)),
        );
    }
    if r.import.is_some() && !r.operations.is_empty() {
        lines.push(
            "Next: `oxytalon replay new --from-flow ID`, `oxytalon active scan --from-flow ID`, or `oxytalon access run --flow ID --profile P`.".into(),
        );
    }
    lines.join("\n")
}
