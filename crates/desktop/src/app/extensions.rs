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
}

impl ExtensionsUi {
    pub fn set(&mut self, list: Vec<pb::ExtensionInfo>) {
        self.list = Some(list);
    }

    pub fn set_log(&mut self, id: String, lines: Vec<pb::ExtensionLogLine>) {
        self.log = Some((id, lines));
    }
}

/// What a row shows as its state.
pub fn state_label(e: &pb::ExtensionInfo) -> (&'static str, egui::Color32) {
    if e.loaded {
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

enum Act {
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
                        }
                        ui.label(e.provides.join(", "));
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
                    .desired_width(320.0),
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
                .max_height(160.0)
                .show(ui, |ui| {
                    for l in lines {
                        ui.monospace(format!("{} {:5} {}", l.ts_ms, l.level, l.message));
                    }
                });
        }
        match act {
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
    }
}
