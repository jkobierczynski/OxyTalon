//! `oxytalon modules`: the modules the daemon runs with, with the views and
//! context actions each registers (the module registry, phase 7 M1).

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ModulesCmd {
    /// Every module: id, kind (core or builtin), whether it is on, and what
    /// it registers.
    List,
    /// One module's views and actions.
    Show { id: String },
}

fn module_json(m: &pb::ModuleInfo) -> Value {
    json!({
        "id": m.id,
        "name": m.name,
        "version": m.version,
        "kind": m.kind,
        "description": m.description,
        "enabled": m.enabled,
        "views": m.views.iter().map(|v| json!({
            "id": v.id, "title": v.title, "hint": v.hint, "order": v.order,
        })).collect::<Vec<_>>(),
        "actions": m.actions.iter().map(|a| json!({
            "id": a.id, "title": a.title, "target": a.target,
            "view": if a.view.is_empty() { Value::Null } else { json!(a.view) },
        })).collect::<Vec<_>>(),
    })
}

pub(crate) async fn modules(cmd: ModulesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = c
        .get_modules(pb::GetModulesRequest {})
        .await
        .map_err(st)?
        .into_inner();
    match cmd {
        ModulesCmd::List => {
            let v: Vec<Value> = r.modules.iter().map(module_json).collect();
            out.ok(&v, || {
                r.modules
                    .iter()
                    .map(|m| {
                        let what: Vec<String> = m
                            .views
                            .iter()
                            .map(|v| format!("view {}", v.id))
                            .chain(m.actions.iter().map(|a| format!("action {}", a.id)))
                            .collect();
                        format!(
                            "{:<16} {:<8} {:<4} {}{}",
                            m.id,
                            m.kind,
                            if m.enabled { "on" } else { "off" },
                            m.name,
                            if what.is_empty() {
                                String::new()
                            } else {
                                format!("  ({})", what.join(", "))
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ModulesCmd::Show { id } => {
            let m = r.modules.iter().find(|m| m.id == id).ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no module {id:?} (oxytalon modules list)"),
                )
            })?;
            let v = module_json(m);
            out.ok(&v, || {
                let mut lines = vec![
                    format!("{} ({}, {})", m.name, m.id, m.kind),
                    format!(
                        "version {}, {}",
                        m.version,
                        if m.enabled { "on" } else { "off" }
                    ),
                    m.description.clone(),
                ];
                for view in &m.views {
                    lines.push(format!("view {}: {} ({})", view.id, view.title, view.hint));
                }
                for a in &m.actions {
                    lines.push(format!("action {}: {} on {}", a.id, a.title, a.target));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}
