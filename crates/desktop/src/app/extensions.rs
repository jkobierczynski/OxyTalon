//! The Extensions section of the Project view: WASM extensions installed
//! in this project (M3), with enable and disable, granting the
//! capabilities they ask for, removal, their log, and installing a bundle
//! from a directory on this machine.
//!
//! The daemon checks, stores and runs extensions; this section only reads
//! the bundle's two files and shows replies. Whether unsigned bundles may
//! load at all is the loadable list's switch in the Modules section.

use std::path::PathBuf;

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, GREEN, RED};

#[derive(Debug, Default)]
pub struct ExtensionsUi {
    /// The installed extensions, once listed.
    list: Option<Vec<pb::ExtensionInfo>>,
    /// The bundle directory to install from.
    dir: String,
    /// Grant every capability the manifest asks for on install.
    grant: bool,
    /// The log shown, and whose.
    log: Option<(String, Vec<pb::ExtensionLogLine>)>,
    /// Remove its stored data too.
    purge: bool,
    /// Params typed per `extension/command`.
    params: std::collections::BTreeMap<String, String>,
    /// The last command run's result.
    run: Option<pb::ExtensionCommandReply>,
}

impl ExtensionsUi {
    pub fn set(&mut self, list: Vec<pb::ExtensionInfo>) {
        self.list = Some(list);
    }

    /// The installed extensions, once listed.
    pub fn list(&self) -> Option<&[pb::ExtensionInfo]> {
        self.list.as_deref()
    }

    /// Mark the list as being fetched (so it is fetched once per connection).
    pub fn mark_listing(&mut self) {
        self.list = Some(Vec::new());
    }

    /// The Decoder transforms the loaded extensions offer.
    pub fn transforms(&self) -> Vec<super::decoder::ExtTransform> {
        self.list
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.loaded)
            .flat_map(|e| {
                e.transforms.iter().map(|t| super::decoder::ExtTransform {
                    ext: e.id.clone(),
                    command: t.command.clone(),
                    title: t.title.clone(),
                })
            })
            .collect()
    }

    /// The History columns the loaded extensions offer, as
    /// (extension id, column name, title).
    pub fn columns(&self) -> Vec<(String, String, String)> {
        self.list
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.loaded)
            .flat_map(|e| {
                e.columns
                    .iter()
                    .map(move |c| (e.id.clone(), c.name.clone(), c.title.clone()))
            })
            .collect()
    }

    pub fn set_run(&mut self, r: pb::ExtensionCommandReply) {
        self.run = Some(r);
    }

    pub fn set_log(&mut self, id: String, lines: Vec<pb::ExtensionLogLine>) {
        self.log = Some((id, lines));
    }
}

/// What a row shows as its state.
pub fn state_label(e: &pb::ExtensionInfo) -> (&'static str, egui::Color32) {
    if e.loaded && e.hook.as_ref().is_some_and(|h| !h.suspended.is_empty()) {
        ("hook suspended", RED)
    } else if e.loaded {
        ("running", GREEN)
    } else if !e.fault.is_empty() {
        ("stopped", RED)
    } else if !e.missing_grants.is_empty() {
        ("needs grants", AMBER)
    } else if e.enabled {
        ("enabled", AMBER)
    } else {
        ("off", egui::Color32::GRAY)
    }
}

/// What a traffic hook sees, for the Provides column's tooltip.
pub fn hook_label(h: &pb::ExtensionHookInfo) -> String {
    let mut s = format!("traffic hook: {}", h.directions.join(" and "));
    if h.body {
        s.push_str(", with bodies");
    }
    if !h.when.is_empty() {
        s.push_str(&format!(", when {}", h.when));
    }
    if !h.suspended.is_empty() {
        s.push_str(&format!("\nSUSPENDED: {}", h.suspended));
    }
    s
}

/// The Provides column's tooltip: the hook and the active rules.
pub fn provides_tip(e: &pb::ExtensionInfo) -> String {
    let mut lines = Vec::new();
    if let Some(h) = &e.hook {
        lines.push(hook_label(h));
    }
    for r in &e.rules {
        lines.push(format!(
            "active rule {}: {} ({}, {}{})",
            r.rule_id,
            r.title,
            r.severity,
            r.scope,
            if r.intrusive { ", intrusive" } else { "" }
        ));
    }
    lines.join("\n")
}

/// How a command's risk reads in the list.
pub fn risk_label(c: &pb::ExtensionCommandInfo) -> String {
    match c.risk.as_str() {
        "send" => format!("send, up to {} request(s)", c.max_sends),
        other => other.to_string(),
    }
}

enum Act {
    Run(String, String, String),
    Enable(String, bool),
    Grant(String, Vec<String>),
    Remove(String),
    Log(String),
}

impl App {
    pub(super) fn extensions_reset(&mut self) {
        self.extensions.list = None;
        self.extensions.log = None;
    }

    pub(super) fn extensions_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Extensions");
        ui.label(
            RichText::new(
                "WebAssembly extensions installed in this project. An extension runs only with the \
                 capabilities a person granted it, and only while unsigned bundles are allowed \
                 above. Its stored data is kept when it is switched off.",
            )
            .weak(),
        );
        if self.extensions.list.is_none() && self.conn == crate::client::ConnState::Connected {
            // Read once per connection; a failure shows as an error.
            self.extensions.list = Some(Vec::new());
            self.backend.list_extensions();
        }
        let mut act: Option<Act> = None;
        let list = self.extensions.list.clone().unwrap_or_default();
        if list.is_empty() {
            ui.label(RichText::new("No extensions installed.").weak());
        } else {
            egui::Grid::new("extensions_grid")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    for h in ["Extension", "On", "State", "Provides", "Capabilities", ""] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for e in &list {
                        ui.label(format!("{} {}", e.name, e.version))
                            .on_hover_text(format!(
                                "{}\n{}\nsha256 {}",
                                e.id, e.description, e.sha256
                            ));
                        let mut on = e.enabled;
                        if ui.checkbox(&mut on, "").changed() {
                            act = Some(Act::Enable(e.id.clone(), on));
                        }
                        let (label, color) = state_label(e);
                        let r = ui.label(RichText::new(label).color(color));
                        if !e.fault.is_empty() {
                            r.on_hover_text(&e.fault);
                        } else if let Some(h) = e.hook.as_ref().filter(|h| !h.suspended.is_empty())
                        {
                            r.on_hover_text(&h.suspended);
                        }
                        let r = ui.label(e.provides.join(", "));
                        let tip = provides_tip(e);
                        if !tip.is_empty() {
                            r.on_hover_text(tip);
                        }
                        ui.horizontal(|ui| {
                            ui.label(if e.requested.is_empty() {
                                "none".to_owned()
                            } else {
                                e.requested.join(", ")
                            });
                            if !e.missing_grants.is_empty()
                                && ui
                                    .button("Grant")
                                    .on_hover_text(format!("Grant {}", e.missing_grants.join(", ")))
                                    .clicked()
                            {
                                act = Some(Act::Grant(e.id.clone(), e.requested.clone()));
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.button("Log").clicked() {
                                act = Some(Act::Log(e.id.clone()));
                            }
                            if ui.button("Remove").clicked() {
                                act = Some(Act::Remove(e.id.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
            self.commands_ui(ui, &list, &mut act);
            self.settings_ui(ui, &list);
            ui.checkbox(
                &mut self.extensions.purge,
                "Remove deletes the extension's stored data too",
            );
        }
        ui.horizontal(|ui| {
            ui.label("Install from directory:");
            ui.add(
                egui::TextEdit::singleline(&mut self.extensions.dir)
                    .hint_text("folder holding oxytalon-extension.toml")
                    .desired_width(crate::panes::z(320.0)),
            );
            ui.checkbox(&mut self.extensions.grant, "grant what it asks for");
            let dir = self.extensions.dir.trim().to_owned();
            if ui
                .add_enabled(!dir.is_empty(), egui::Button::new("Install"))
                .clicked()
            {
                self.backend
                    .install_extension(PathBuf::from(dir), self.extensions.grant);
            }
        });
        if let Some((id, lines)) = &self.extensions.log {
            ui.label(RichText::new(format!("Log of {id}")).strong());
            if lines.is_empty() {
                ui.label(RichText::new("Nothing logged.").weak());
            }
            egui::ScrollArea::vertical()
                .id_salt("extension_log")
                .max_height(crate::panes::z(160.0))
                .show(ui, |ui| {
                    for l in lines {
                        ui.monospace(format!("{} {:5} {}", l.ts_ms, l.level, l.message));
                    }
                });
        }
        if let Some(r) = &self.extensions.run {
            ui.label(RichText::new(format!("Last run: {} {}", r.extension, r.command)).strong());
            if r.error.is_empty() {
                ui.monospace(&r.output);
            } else {
                ui.label(RichText::new(format!("error: {}", r.error)).color(RED));
            }
            if !r.flow_ids.is_empty() {
                ui.label(
                    RichText::new(format!("{} send(s); flows {:?}", r.sends, r.flow_ids)).weak(),
                );
            }
        }
        match act {
            Some(Act::Run(id, command, params)) => {
                self.extensions.run = None;
                self.backend.run_extension_command(id, command, params);
            }
            Some(Act::Enable(id, on)) => self.backend.set_extension_enabled(id, on),
            Some(Act::Grant(id, caps)) => self.backend.grant_extension(id, caps),
            Some(Act::Remove(id)) => {
                if self.extensions.log.as_ref().is_some_and(|(l, _)| *l == id) {
                    self.extensions.log = None;
                }
                self.backend.uninstall_extension(id, self.extensions.purge);
            }
            Some(Act::Log(id)) => self.backend.extension_log(id),
            None => {}
        }
    }
}

impl App {
    /// Each loaded extension's commands, with a params field and Run.
    fn commands_ui(
        &mut self,
        ui: &mut egui::Ui,
        list: &[pb::ExtensionInfo],
        act: &mut Option<Act>,
    ) {
        let with: Vec<&pb::ExtensionInfo> =
            list.iter().filter(|e| !e.commands.is_empty()).collect();
        if with.is_empty() {
            return;
        }
        ui.label(RichText::new("Commands").strong());
        ui.label(
            RichText::new(
                "Parameters are JSON. A send command reaches targets only through this project's \
                 scope; its requests show in History as component ext:<id>.",
            )
            .weak(),
        );
        egui::Grid::new("extension_commands")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                for e in with {
                    for c in &e.commands {
                        let key = format!("{}/{}", e.id, c.name);
                        ui.label(&key).on_hover_text(&c.description);
                        ui.label(risk_label(c))
                            .on_hover_text(if c.params_schema.is_empty() {
                                "no params schema".to_string()
                            } else {
                                c.params_schema.clone()
                            });
                        let text = self
                            .extensions
                            .params
                            .entry(key)
                            .or_insert_with(|| "{}".into());
                        ui.add(
                            egui::TextEdit::singleline(text).desired_width(crate::panes::z(260.0)),
                        );
                        let params = text.clone();
                        if ui.add_enabled(e.loaded, egui::Button::new("Run")).clicked() {
                            *act = Some(Act::Run(e.id.clone(), c.name.clone(), params));
                        }
                        ui.end_row();
                    }
                }
            });
    }

    /// Each loaded extension's settings views, one collapsing panel each. A
    /// settings view is a configuration page for the extension itself; it
    /// renders like a tool view (no flow, no finding) and its buttons run the
    /// extension's commands, so it persists through the extension's own
    /// storage.
    fn settings_ui(&mut self, ui: &mut egui::Ui, list: &[pb::ExtensionInfo]) {
        let views: Vec<(String, String, String)> = list
            .iter()
            .filter(|e| e.loaded)
            .flat_map(|e| {
                e.views
                    .iter()
                    .filter(|v| v.kind == "settings")
                    .map(move |v| (e.id.clone(), v.name.clone(), v.title.clone()))
            })
            .collect();
        if views.is_empty() {
            return;
        }
        ui.label(RichText::new("Settings").strong());
        for (ext, view, title) in views {
            egui::CollapsingHeader::new(format!("{title}  ·  {ext}"))
                .id_salt(format!("ext-settings-{ext}/{view}"))
                .show(ui, |ui| {
                    self.ext_view_body(ui, &ext, &view, super::ext_views::ViewTarget::None);
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_labels() {
        let mut e = pb::ExtensionInfo::default();
        assert_eq!(state_label(&e).0, "off");
        e.enabled = true;
        assert_eq!(state_label(&e).0, "enabled");
        e.missing_grants = vec!["log".into()];
        assert_eq!(state_label(&e).0, "needs grants");
        e.fault = "out of fuel".into();
        assert_eq!(state_label(&e).0, "stopped");
        e.loaded = true;
        assert_eq!(state_label(&e).0, "running");
        e.hook = Some(pb::ExtensionHookInfo {
            directions: vec!["request".into()],
            suspended: "5 faults".into(),
            ..Default::default()
        });
        assert_eq!(state_label(&e).0, "hook suspended");
        assert!(hook_label(e.hook.as_ref().unwrap()).contains("SUSPENDED"));
        e.rules = vec![pb::ExtensionRuleInfo {
            rule_id: "ext:x/r".into(),
            title: "T".into(),
            severity: "low".into(),
            scope: "param".into(),
            ..Default::default()
        }];
        assert!(provides_tip(&e).contains("active rule ext:x/r: T (low, param)"));
    }

    #[test]
    fn risk_labels() {
        let mut c = pb::ExtensionCommandInfo {
            risk: "send".into(),
            max_sends: 3,
            ..Default::default()
        };
        assert_eq!(risk_label(&c), "send, up to 3 request(s)");
        c.risk = "read".into();
        assert_eq!(risk_label(&c), "read");
    }
}
