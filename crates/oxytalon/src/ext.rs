//! `oxytalon ext`: WebAssembly extensions in the project (phase 7, M3).
//! The bundle directory is read here, on the client: the manifest
//! (`oxytalon-extension.toml`) and the component it names.

use std::path::{Component as PathPart, Path, PathBuf};

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_ext::{MANIFEST_FILE, Manifest};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ExtCmd {
    /// Installed extensions: version, pinned hash, grants, whether loaded.
    List,
    /// One extension.
    Show { id: String },
    /// Install or update from a bundle directory (people only; the project
    /// must allow unsigned bundles: `oxytalon modules loadable --allow-unsigned`).
    Install {
        /// Directory holding oxytalon-extension.toml and the component.
        dir: PathBuf,
        /// Grant every capability the manifest asks for.
        #[arg(long)]
        grant: bool,
    },
    /// Set the granted capabilities (people only), e.g. `grant ID log storage`.
    Grant {
        id: String,
        capabilities: Vec<String>,
    },
    /// Load the extension (needs its capabilities granted).
    Enable { id: String },
    /// Unload it; its data is kept.
    Disable { id: String },
    /// Remove it (people only); its data stays unless --purge.
    Rm {
        id: String,
        #[arg(long)]
        purge: bool,
    },
    /// Its newest log lines.
    Log {
        id: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Run its payload generator and print the payloads (one per line,
    /// or as JSON).
    Generate {
        id: String,
        /// Parameters as JSON text.
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Run one of its commands (`ext show ID` lists them with their risk).
    Run {
        id: String,
        command: String,
        /// Parameters as JSON text.
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Render one of its views as text (`ext show ID` lists them). A
    /// message view needs --flow, a finding view --finding. Buttons show the
    /// command they run: run it with `ext run`, then render again with its
    /// result.
    View {
        id: String,
        view: String,
        /// The flow a message view is shown on.
        #[arg(long)]
        flow: Option<i64>,
        /// The finding a finding view is shown on.
        #[arg(long)]
        finding: Option<i64>,
        /// Form values as a JSON object.
        #[arg(long, default_value = "{}")]
        form: String,
        /// A command result as JSON (`{"command", "ok", "output"}`).
        #[arg(long)]
        result: Option<String>,
    },
    /// The message views of loaded extensions that apply to a flow.
    FlowViews { flow: i64 },
    /// The finding views of loaded extensions that apply to a finding.
    FindingViews { finding: i64 },
    /// Fill a History column (with `--flow`) or a status item (without one).
    Cell {
        id: String,
        /// The column or status item's name.
        name: String,
        /// The flow a History column is filled for.
        #[arg(long)]
        flow: Option<i64>,
    },
}

pub(crate) fn command_json(c: &pb::ExtensionCommandInfo) -> Value {
    json!({
        "name": c.name, "description": c.description, "risk": c.risk,
        "max_sends": c.max_sends,
        "params": serde_json::from_str::<Value>(&c.params_schema).unwrap_or(Value::Null),
    })
}

pub(crate) fn ext_json(x: &pb::ExtensionInfo) -> Value {
    json!({
        "id": x.id, "name": x.name, "version": x.version, "description": x.description,
        "sha256": x.sha256, "size": x.size, "requested": x.requested, "granted": x.granted,
        "missing_grants": x.missing_grants, "provides": x.provides, "enabled": x.enabled,
        "loaded": x.loaded,
        "fault": if x.fault.is_empty() { Value::Null } else { json!(x.fault) },
        "installed_ms": x.installed_ms, "updated_ms": x.updated_ms,
        "commands": x.commands.iter().map(command_json).collect::<Vec<_>>(),
        "hook": hook_json(x),
        "rules": x.rules.iter().map(|r| json!({
            "name": r.name, "rule_id": r.rule_id, "title": r.title, "severity": r.severity,
            "category": r.category, "scope": r.scope, "intrusive": r.intrusive,
            "max_requests": r.max_requests, "cwe": r.cwe,
        })).collect::<Vec<_>>(),
        "views": x.views.iter().map(|v| json!({
            "name": v.name, "view_id": v.view_id, "title": v.title, "kind": v.kind,
            "description": v.description,
            "when": if v.when.is_empty() { Value::Null } else { json!(v.when) },
        })).collect::<Vec<_>>(),
        "actions": x.actions.iter().map(|a| json!({
            "name": a.name, "action_id": a.action_id, "title": a.title,
            "description": a.description, "command": a.command, "target": a.target,
        })).collect::<Vec<_>>(),
        "transforms": x.transforms.iter().map(|t| json!({
            "name": t.name, "transform_id": t.transform_id, "title": t.title,
            "description": t.description, "command": t.command,
        })).collect::<Vec<_>>(),
        "columns": x.columns.iter().map(|c| json!({
            "name": c.name, "column_id": c.column_id, "title": c.title,
            "description": c.description, "command": c.command,
        })).collect::<Vec<_>>(),
        "statuses": x.statuses.iter().map(|s| json!({
            "name": s.name, "status_id": s.status_id, "title": s.title,
            "description": s.description, "command": s.command,
        })).collect::<Vec<_>>(),
    })
}

pub(crate) fn hook_json(x: &pb::ExtensionInfo) -> Value {
    match &x.hook {
        None => Value::Null,
        Some(h) => json!({
            "directions": h.directions, "body": h.body,
            "when": if h.when.is_empty() { Value::Null } else { json!(h.when) },
            "suspended": if h.suspended.is_empty() { Value::Null } else { json!(h.suspended) },
        }),
    }
}

fn line(x: &pb::ExtensionInfo) -> String {
    let state = if x.loaded {
        "loaded".to_string()
    } else if !x.fault.is_empty() {
        format!("faulted: {}", x.fault)
    } else if !x.missing_grants.is_empty() {
        format!("needs grant: {}", x.missing_grants.join(", "))
    } else if x.enabled {
        "enabled, not loaded".into()
    } else {
        "off".into()
    };
    format!(
        "{:<20} {:<10} {} [{}] {}",
        x.id,
        x.version,
        &x.sha256[..x.sha256.len().min(12)],
        x.provides.join(", "),
        state
    ) + &commands_line(x)
        + &hook_line(x)
        + &rules_line(x)
        + &views_line(x)
        + &actions_line(x)
        + &transforms_line(x)
        + &columns_line(x)
        + &statuses_line(x)
}

fn columns_line(x: &pb::ExtensionInfo) -> String {
    if x.columns.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .columns
        .iter()
        .map(|c| format!("{} (-> {})", c.name, c.command))
        .collect();
    format!("; columns: {}", list.join(", "))
}

fn statuses_line(x: &pb::ExtensionInfo) -> String {
    if x.statuses.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .statuses
        .iter()
        .map(|s| format!("{} (-> {})", s.name, s.command))
        .collect();
    format!("; status: {}", list.join(", "))
}

fn transforms_line(x: &pb::ExtensionInfo) -> String {
    if x.transforms.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .transforms
        .iter()
        .map(|t| format!("{} (-> {})", t.name, t.command))
        .collect();
    format!("; transforms: {}", list.join(", "))
}

fn views_line(x: &pb::ExtensionInfo) -> String {
    if x.views.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .views
        .iter()
        .map(|v| format!("{} ({})", v.name, v.kind))
        .collect();
    format!("; views: {}", list.join(", "))
}

fn actions_line(x: &pb::ExtensionInfo) -> String {
    if x.actions.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .actions
        .iter()
        .map(|a| format!("{} ({} -> {})", a.name, a.target, a.command))
        .collect();
    format!("; actions: {}", list.join(", "))
}

fn rules_line(x: &pb::ExtensionInfo) -> String {
    if x.rules.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .rules
        .iter()
        .map(|r| format!("{} ({}, {})", r.rule_id, r.severity, r.scope))
        .collect();
    format!("; active rules: {}", list.join(", "))
}

fn hook_line(x: &pb::ExtensionInfo) -> String {
    let Some(h) = &x.hook else {
        return String::new();
    };
    let mut s = format!("; hook: {}", h.directions.join(", "));
    if h.body {
        s.push_str(" with bodies");
    }
    if !h.when.is_empty() {
        s.push_str(&format!(" when {}", h.when));
    }
    if !h.suspended.is_empty() {
        s.push_str(&format!(" (SUSPENDED: {})", h.suspended));
    }
    s
}

fn commands_line(x: &pb::ExtensionInfo) -> String {
    if x.commands.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .commands
        .iter()
        .map(|c| format!("{} ({})", c.name, c.risk))
        .collect();
    format!("; commands: {}", list.join(", "))
}

/// Read a bundle directory: the manifest text and the component bytes.
pub(crate) fn read_bundle(dir: &Path) -> Result<(String, Vec<u8>), Error> {
    let mpath = dir.join(MANIFEST_FILE);
    let manifest = std::fs::read_to_string(&mpath).map_err(|e| {
        Error::new(
            ErrorCode::NotFound,
            format!("cannot read {}: {e}", mpath.display()),
        )
    })?;
    let m = Manifest::parse(&manifest)?;
    let rel = Path::new(&m.component);
    if rel.components().any(|c| !matches!(c, PathPart::Normal(_))) {
        return Err(Error::invalid(format!(
            "component {:?}: give a file inside the bundle directory",
            m.component
        )));
    }
    let cpath = dir.join(rel);
    let component = std::fs::read(&cpath).map_err(|e| {
        Error::new(
            ErrorCode::NotFound,
            format!("cannot read {}: {e}", cpath.display()),
        )
    })?;
    Ok((manifest, component))
}

pub(crate) async fn ext(cmd: ExtCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let one = |x: pb::ExtensionInfo, out: &Output| out.ok(&ext_json(&x), || line(&x));
    match cmd {
        ExtCmd::List => {
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r.extensions.iter().map(ext_json).collect();
            out.ok(&v, || {
                if r.extensions.is_empty() {
                    "no extensions installed".into()
                } else {
                    r.extensions.iter().map(line).collect::<Vec<_>>().join("\n")
                }
            });
        }
        ExtCmd::Show { id } => {
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let x = r
                .extensions
                .into_iter()
                .find(|x| x.id == id)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::NotFound,
                        format!("no extension {id:?} (oxytalon ext list)"),
                    )
                })?;
            one(x, out);
        }
        ExtCmd::Install { dir, grant } => {
            let (manifest, component) = read_bundle(&dir)?;
            let x = c
                .install_extension(pb::InstallExtensionRequest {
                    manifest,
                    component,
                    grant,
                })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Grant { id, capabilities } => {
            let x = c
                .grant_extension(pb::GrantExtensionRequest {
                    id,
                    granted: capabilities,
                })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Enable { id } => {
            let x = c
                .set_extension_enabled(pb::SetExtensionEnabledRequest { id, enabled: true })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Disable { id } => {
            let x = c
                .set_extension_enabled(pb::SetExtensionEnabledRequest { id, enabled: false })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Rm { id, purge } => {
            let x = c
                .uninstall_extension(pb::UninstallExtensionRequest { id, purge })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&json!({ "removed": x.id, "purged": purge }), || {
                format!(
                    "removed {}{}",
                    x.id,
                    if purge {
                        " and its data"
                    } else {
                        " (its data is kept)"
                    }
                )
            });
        }
        ExtCmd::Log { id, limit } => {
            let r = c
                .extension_log(pb::ExtensionLogRequest { id, limit })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .lines
                .iter()
                .map(|l| json!({ "id": l.id, "ts_ms": l.ts_ms, "level": l.level, "message": l.message }))
                .collect();
            out.ok(&v, || {
                r.lines
                    .iter()
                    .map(|l| format!("{} {:<5} {}", l.ts_ms, l.level, l.message))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Generate { id, params } => {
            let r = c
                .extension_generate(pb::ExtensionGenerateRequest { id, params })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .payloads
                .iter()
                .map(|p| match std::str::from_utf8(p) {
                    Ok(s) => json!(s),
                    Err(_) => {
                        json!({ "hex": p.iter().map(|b| format!("{b:02x}")).collect::<String>() })
                    }
                })
                .collect();
            out.ok(&json!({ "count": r.payloads.len(), "payloads": v }), || {
                r.payloads
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Run {
            id,
            command,
            params,
        } => {
            let r = c
                .run_extension_command(pb::RunExtensionCommandRequest {
                    id,
                    command,
                    params,
                })
                .await
                .map_err(st)?
                .into_inner();
            let output = serde_json::from_str::<Value>(&r.output).unwrap_or(json!(r.output));
            let v = json!({
                "extension": r.extension, "command": r.command, "risk": r.risk,
                "ok": r.error.is_empty(),
                "output": if r.error.is_empty() { output } else { Value::Null },
                "error": if r.error.is_empty() { Value::Null } else { json!(r.error) },
                "sends": r.sends, "flow_ids": r.flow_ids,
            });
            // The run happened (and is audited) even when the command
            // reports an error: the envelope says ok=false with it.
            out.ok(&v, || {
                let mut s = if r.error.is_empty() {
                    r.output.clone()
                } else {
                    format!("error: {}", r.error)
                };
                if !r.flow_ids.is_empty() {
                    s.push_str(&format!("\n(flows {:?})", r.flow_ids));
                }
                s
            });
        }
        ExtCmd::View {
            id,
            view,
            flow,
            finding,
            form,
            result,
        } => {
            let r = c
                .render_extension_view(pb::RenderExtensionViewRequest {
                    id,
                    view,
                    flow_id: flow.unwrap_or(0),
                    finding_id: finding.unwrap_or(0),
                    form_json: form,
                    result_json: result.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = json!({
                "extension": r.extension, "view": r.view, "title": r.title, "kind": r.kind,
                "tree": serde_json::from_str::<Value>(&r.tree_json).unwrap_or(Value::Null),
                "form": serde_json::from_str::<Value>(&r.form_json).unwrap_or(Value::Null),
                "text": r.text,
            });
            out.ok(&v, || {
                format!("# {} ({})\n{}", r.title, r.extension, r.text.trim_end())
            });
        }
        ExtCmd::FlowViews { flow } => {
            let r = c
                .extension_views_for_flow(pb::ExtensionViewsForFlowRequest { flow_id: flow })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .views
                .iter()
                .map(|v| {
                    json!({"extension": v.extension, "view": v.view, "title": v.title,
                           "description": v.description})
                })
                .collect();
            out.ok(&json!(v), || {
                r.views
                    .iter()
                    .map(|v| format!("{} {}  {}", v.extension, v.view, v.title))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::FindingViews { finding } => {
            let r = c
                .extension_views_for_finding(pb::ExtensionViewsForFindingRequest {
                    finding_id: finding,
                })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .views
                .iter()
                .map(|v| {
                    json!({"extension": v.extension, "view": v.view, "title": v.title,
                           "description": v.description})
                })
                .collect();
            out.ok(&json!(v), || {
                r.views
                    .iter()
                    .map(|v| format!("{} {}  {}", v.extension, v.view, v.title))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Cell { id, name, flow } => {
            let r = c
                .fill_extension_cell(pb::FillExtensionCellRequest {
                    id,
                    name,
                    flow_id: flow.unwrap_or(0),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&json!({ "text": r.text }), || r.text.clone());
        }
    }
    Ok(())
}
