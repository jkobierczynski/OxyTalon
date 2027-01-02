//! `oxytalon modules`: the modules the daemon runs with, with the views and
//! context actions each registers (the module registry, phase 7 M1), and
//! the per-project switches and loadable list (M2). `oxytalon init`'s
//! module flags are here too.

use std::collections::BTreeMap;

use clap::{Args, Subcommand};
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
    /// Switch a built-in module on in this project.
    Enable { id: String },
    /// Switch a built-in module off in this project (its data is kept).
    Disable { id: String },
    /// Show or change which modules may be loaded at all (people only).
    Loadable {
        /// Take these modules off the loadable list (they are switched off).
        #[arg(long, value_name = "ID")]
        deny: Vec<String>,
        /// Put these modules back on the list (then enable them).
        #[arg(long, value_name = "ID")]
        allow: Vec<String>,
        /// Allow unsigned extension bundles (used by the extension host).
        #[arg(long, conflicts_with = "no_unsigned")]
        allow_unsigned: bool,
        /// Refuse unsigned extension bundles (the default).
        #[arg(long)]
        no_unsigned: bool,
    },
}

/// The module flags of `oxytalon init`.
#[derive(Args, Debug, Default)]
pub(crate) struct InitModules {
    /// Switch every built-in module on.
    #[arg(long, conflicts_with_all = ["enable", "disable"])]
    all_modules: bool,
    /// Also switch on this module (repeat; e.g. scanner.active, oast, discover).
    #[arg(long, value_name = "ID")]
    enable: Vec<String>,
    /// Switch off this module (repeat).
    #[arg(long, value_name = "ID")]
    disable: Vec<String>,
    /// Do not copy the user's defaults for new projects
    /// (`oxytalon proxy defaults`) into this one.
    #[arg(long)]
    pub(crate) no_defaults: bool,
    /// Encrypt the whole project: traffic, notes, Replay sessions and
    /// everything else it stores. This is what happens without the switch
    /// too.
    #[arg(long)]
    encrypt: bool,
    /// Leave the project readable for whoever gets its files. Only its stored
    /// secrets are encrypted then. `oxytalon encrypt` encrypts it later.
    #[arg(long, conflicts_with_all = ["encrypt", "cipher"])]
    no_encrypt: bool,
    /// What the database is encrypted with. `aegis-256` is faster on a
    /// processor with AES instructions, as nearly every PC and Mac has, and
    /// much slower on one without.
    #[arg(long, value_enum, default_value = "chacha20-poly1305")]
    cipher: CipherArg,
}

#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
pub(crate) enum CipherArg {
    #[default]
    #[value(name = "chacha20-poly1305", alias = "chacha20")]
    ChaCha20,
    #[value(name = "aegis-256", alias = "aegis")]
    Aegis,
}

impl From<CipherArg> for oxytalon_core::Cipher {
    fn from(c: CipherArg) -> Self {
        match c {
            CipherArg::ChaCha20 => Self::ChaCha20,
            CipherArg::Aegis => Self::Aegis,
        }
    }
}

impl InitModules {
    /// With what the whole project is encrypted; `None` when it is not.
    pub(crate) fn cipher(&self) -> Option<oxytalon_core::Cipher> {
        (!self.no_encrypt).then(|| self.cipher.into())
    }

    pub(crate) fn is_default(&self) -> bool {
        !self.all_modules && self.enable.is_empty() && self.disable.is_empty()
    }

    pub(crate) fn choice(&self) -> oxytalon_core::modules::ModuleChoice {
        use oxytalon_core::modules::ModuleChoice;
        if self.all_modules {
            return ModuleChoice::All;
        }
        if self.is_default() {
            return ModuleChoice::Defaults;
        }
        let mut m = BTreeMap::new();
        for id in &self.enable {
            m.insert(id.clone(), true);
        }
        for id in &self.disable {
            m.insert(id.clone(), false);
        }
        ModuleChoice::Custom(m)
    }
}

fn loadable_json(l: &pb::ModuleLoadable) -> Value {
    json!({ "denied": l.denied, "allow_unsigned": l.allow_unsigned })
}

fn module_json(m: &pb::ModuleInfo) -> Value {
    json!({
        "id": m.id,
        "name": m.name,
        "version": m.version,
        "kind": m.kind,
        "description": m.description,
        "enabled": m.enabled,
        "loadable": m.loadable,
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
    let cmd = match cmd {
        ModulesCmd::Enable { .. } | ModulesCmd::Disable { .. } => {
            let (id, enabled) = match cmd {
                ModulesCmd::Enable { id } => (id, true),
                ModulesCmd::Disable { id } => (id, false),
                _ => unreachable!(),
            };
            let m = c
                .set_module_enabled(pb::SetModuleEnabledRequest { id, enabled })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&module_json(&m), || {
                format!("{} is {}", m.id, if m.enabled { "on" } else { "off" })
            });
            return Ok(());
        }
        ModulesCmd::Loadable {
            deny,
            allow,
            allow_unsigned,
            no_unsigned,
        } => {
            let mut l = c
                .get_module_loadable(pb::GetModuleLoadableRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let change = !deny.is_empty() || !allow.is_empty() || allow_unsigned || no_unsigned;
            if change {
                l.denied.retain(|d| !allow.contains(d));
                for d in deny {
                    if !l.denied.contains(&d) {
                        l.denied.push(d);
                    }
                }
                if allow_unsigned {
                    l.allow_unsigned = true;
                }
                if no_unsigned {
                    l.allow_unsigned = false;
                }
                l = c.set_module_loadable(l).await.map_err(st)?.into_inner();
            }
            out.ok(&loadable_json(&l), || {
                format!(
                    "not loadable: {}\nunsigned bundles: {}",
                    if l.denied.is_empty() {
                        "none".to_string()
                    } else {
                        l.denied.join(", ")
                    },
                    if l.allow_unsigned {
                        "allowed"
                    } else {
                        "refused"
                    }
                )
            });
            return Ok(());
        }
        other => other,
    };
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
        ModulesCmd::Enable { .. } | ModulesCmd::Disable { .. } | ModulesCmd::Loadable { .. } => {
            unreachable!("handled above")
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
