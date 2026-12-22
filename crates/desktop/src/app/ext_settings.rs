//! The settings form of an installed extension, drawn from what its
//! manifest declares (`GetExtensionSettings`). Only what the person changed
//! is sent, for exactly the component the form was drawn for. A secret can
//! be typed and removed, never read: the daemon only says whether one is
//! set, and what was typed is dropped once it is sent.

use std::collections::BTreeMap;

use egui::RichText;
use oxytalon_api::pb;
use serde_json::{Map, Value, json};

use super::extensions::{Pending, answer, rows, text};
use super::{AMBER, App, GREEN, RED};
use crate::client::MarketCall;
use crate::panes::z;

/// The **Settings…** button of an extension that has any; amber while it
/// asks for something.
pub(super) fn button(ui: &mut egui::Ui, e: &pb::ExtensionInfo) -> bool {
    if e.settings.is_empty() {
        return false;
    }
    let label = RichText::new("Settings…");
    if e.settings_needed.is_empty() {
        ui.button(label).clicked()
    } else {
        ui.button(label.color(AMBER))
            .on_hover_text(format!("Fill in {}", e.settings_needed.join(", ")))
            .clicked()
    }
}

/// What a field holds before it is saved.
#[derive(Default, PartialEq, Clone)]
struct Draft {
    /// As typed: a list one per line, a switch `true` or `false`, a secret
    /// empty until typed.
    text: String,
    /// Back to the default (a secret: remove it).
    clear: bool,
}

/// Not `Debug`: a draft may hold a secret.
pub(super) struct Form {
    id: String,
    /// The daemon's answer the fields are drawn from.
    view: Value,
    drafts: BTreeMap<String, Draft>,
    loading: Pending<Value>,
    saving: Pending<Value>,
    error: Option<String>,
    saved: bool,
}

/// The text a field starts with.
fn shown(x: &Value) -> String {
    match &x["value"] {
        Value::String(s) => s.clone(),
        Value::Array(l) => l.iter().map(text).collect::<Vec<_>>().join("\n"),
        Value::Null => String::new(),
        v => v.to_string(),
    }
}

impl Form {
    fn new(id: String) -> Self {
        Self {
            id,
            view: Value::Null,
            drafts: BTreeMap::new(),
            loading: None,
            saving: None,
            error: None,
            saved: false,
        }
    }

    /// Start again from what the daemon has.
    fn show(&mut self, view: Value) {
        self.drafts = rows(&view["settings"])
            .iter()
            .map(|x| {
                let d = Draft {
                    text: shown(x),
                    clear: false,
                };
                (text(&x["name"]), d)
            })
            .collect();
        self.view = view;
    }

    /// The value to send for setting `x`; `None` when it was not changed.
    fn change(&self, x: &Value) -> Result<Option<Value>, String> {
        let Some(d) = self.drafts.get(&text(&x["name"])) else {
            return Ok(None);
        };
        if d.clear {
            return Ok((x["set"] == true || !x["note"].is_null()).then_some(Value::Null));
        }
        if d.text == shown(x) {
            return Ok(None);
        }
        Ok(Some(match x["type"].as_str().unwrap_or_default() {
            "integer" if d.text.trim().is_empty() => Value::Null,
            "integer" => {
                let n: i64 = d
                    .text
                    .trim()
                    .parse()
                    .map_err(|_| format!("{}: a whole number", text(&x["title"])))?;
                json!(n)
            }
            "switch" => json!(d.text == "true"),
            "list" => json!(
                d.text
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
            ),
            _ => json!(d.text),
        }))
    }

    /// Everything changed, by name.
    fn changes(&self) -> Result<Map<String, Value>, String> {
        let mut m = Map::new();
        for x in rows(&self.view["settings"]) {
            if let Some(v) = self.change(x)? {
                m.insert(text(&x["name"]), v);
            }
        }
        Ok(m)
    }

    fn request(&self, values: Map<String, Value>) -> Value {
        json!({ "id": self.id, "values": values, "sha256": self.view["sha256"] })
    }
}

/// The range or length a field allows, as a hint.
fn limits(x: &Value) -> String {
    match (x["min"].as_i64(), x["max"].as_i64()) {
        (Some(a), Some(b)) => format!("{a} to {b}"),
        (Some(a), None) => format!("{a} or more"),
        (None, Some(b)) => format!("{b} or less"),
        (None, None) if x["type"] == "list" => "one per line".into(),
        _ => String::new(),
    }
}

fn field(ui: &mut egui::Ui, x: &Value, d: &mut Draft) {
    let kind = x["type"].as_str().unwrap_or_default();
    let before = d.text.clone();
    let wide = z(340.0);
    match kind {
        "switch" => {
            let mut on = d.text == "true";
            if ui.checkbox(&mut on, "").changed() {
                d.text = on.to_string();
            }
        }
        "choice" => {
            egui::ComboBox::from_id_salt("choice")
                .selected_text(if d.text.is_empty() {
                    "choose…"
                } else {
                    &d.text
                })
                .width(wide)
                .show_ui(ui, |ui| {
                    for o in rows(&x["options"]) {
                        let o = text(o);
                        ui.selectable_value(&mut d.text, o.clone(), o);
                    }
                });
        }
        "secret" if x["multiline"] != true => {
            let hint = if x["set"] == true {
                "set; type to replace"
            } else {
                "not set"
            };
            ui.add(
                egui::TextEdit::singleline(&mut d.text)
                    .password(true)
                    .hint_text(hint)
                    .desired_width(wide),
            );
        }
        "list" | "text" | "secret" if kind == "list" || x["multiline"] == true => {
            let hint = if kind == "secret" && x["set"] == true {
                "set; type to replace".to_owned()
            } else {
                limits(x)
            };
            egui::ScrollArea::vertical()
                .max_height(z(120.0))
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut d.text)
                            .hint_text(hint)
                            .desired_rows(3)
                            .desired_width(wide),
                    );
                });
        }
        _ => {
            ui.add(
                egui::TextEdit::singleline(&mut d.text)
                    .hint_text(limits(x))
                    .desired_width(if kind == "integer" { z(120.0) } else { wide }),
            );
        }
    }
    if d.text != before {
        d.clear = false;
    }
}

/// What stands beside a field: its state, and the button that clears it.
fn state(ui: &mut egui::Ui, x: &Value, d: &mut Draft) {
    let secret = x["type"] == "secret";
    if d.clear {
        ui.label(
            RichText::new(if secret {
                "will be removed"
            } else {
                "back to the default"
            })
            .color(AMBER),
        );
        if ui.button("Undo").clicked() {
            *d = Draft {
                text: shown(x),
                clear: false,
            };
        }
        return;
    }
    if let Some(n) = x["note"].as_str() {
        ui.label(RichText::new("does not fit").color(AMBER))
            .on_hover_text(n);
    } else if x["needed"] == true && d.text.is_empty() {
        ui.label(RichText::new("needs a value").color(AMBER));
    }
    if x["set"] == true {
        let label = if secret { "Remove" } else { "Default" };
        if ui.button(label).clicked() {
            *d = Draft {
                text: match &x["default"] {
                    _ if secret => String::new(),
                    v => shown(&json!({ "value": v })),
                },
                clear: true,
            };
        }
    }
}

impl App {
    pub(super) fn open_ext_settings(&mut self, id: String) {
        let mut f = Form::new(id);
        f.loading = Some(
            self.backend
                .market_json(MarketCall::Settings, json!({ "id": f.id })),
        );
        self.ext_form = Some(f);
    }

    pub(super) fn ext_settings_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut f) = self.ext_form.take() else {
            return;
        };
        match answer(&mut f.loading) {
            Some(Ok(v)) => f.show(v),
            Some(Err(e)) => f.error = Some(e),
            None => {}
        }
        match answer(&mut f.saving) {
            Some(Ok(v)) => {
                f.show(v);
                f.saved = true;
            }
            Some(Err(e)) => f.error = Some(e),
            None => {}
        }
        let changes = f.changes();
        let dirty = !matches!(&changes, Ok(m) if m.is_empty());
        let busy = f.loading.is_some() || f.saving.is_some();
        let (mut close, mut reload, mut save) = (false, false, false);
        egui::Modal::new(egui::Id::unique("ext-settings")).show(ctx, |ui| {
            ui.set_width(z(660.0));
            if f.view.is_null() {
                ui.heading(format!("Settings of {}", f.id));
            } else {
                ui.heading(format!(
                    "Settings of {} {}",
                    text(&f.view["name"]),
                    text(&f.view["version"])
                ));
            }
            ui.label(
                RichText::new(
                    "The extension reads these from its next call on. A secret goes to the \
                     extension and is never shown again; it is deleted when another publisher's \
                     version is installed or the extension is removed.",
                )
                .weak(),
            );
            let list = rows(&f.view["settings"]).to_vec();
            egui::ScrollArea::vertical()
                .max_height(ctx.content_rect().height() * 0.6)
                .show(ui, |ui| {
                    egui::Grid::new("ext-settings-form")
                        .num_columns(3)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            for x in &list {
                                let name = text(&x["name"]);
                                let Some(d) = f.drafts.get_mut(&name) else {
                                    continue;
                                };
                                let before = d.clone();
                                ui.push_id(&name, |ui| ui.label(text(&x["title"])))
                                    .inner
                                    .on_hover_text(&name);
                                ui.push_id((&name, "field"), |ui| {
                                    ui.vertical(|ui| {
                                        field(ui, x, d);
                                        let about = text(&x["description"]);
                                        if !about.is_empty() {
                                            ui.label(RichText::new(about).weak());
                                        }
                                    })
                                });
                                ui.push_id((&name, "state"), |ui| {
                                    ui.horizontal(|ui| state(ui, x, d))
                                });
                                ui.end_row();
                                if *d != before {
                                    f.saved = false;
                                }
                            }
                        });
                });
            if let Some(e) = changes.as_ref().err().or(f.error.as_ref()) {
                ui.label(RichText::new(e).color(RED));
            } else if f.saved {
                ui.label(RichText::new("Saved.").color(GREEN));
            }
            ui.horizontal(|ui| {
                let can = dirty && changes.is_ok() && !busy;
                save = ui.add_enabled(can, egui::Button::new("Save")).clicked();
                reload = ui
                    .add_enabled(!busy, egui::Button::new("Revert"))
                    .on_hover_text("Drop the changes and read the settings again")
                    .clicked();
                close = ui
                    .button(if dirty {
                        "Close without saving"
                    } else {
                        "Close"
                    })
                    .clicked();
                if busy {
                    ui.spinner();
                }
            });
        });
        if save && let Ok(m) = changes {
            f.error = None;
            f.saving = Some(
                self.backend
                    .market_json(MarketCall::SetSettings, f.request(m)),
            );
        }
        if reload {
            f.error = None;
            f.saved = false;
            f.loading = Some(
                self.backend
                    .market_json(MarketCall::Settings, json!({ "id": f.id })),
            );
        }
        if !close {
            self.ext_form = Some(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> Form {
        let mut f = Form::new("conf".into());
        f.show(json!({ "sha256": "ab", "settings": [
            { "name": "path", "title": "Path", "type": "text", "value": "/api", "default": "/api", "set": false },
            { "name": "n", "title": "Rounds", "type": "integer", "value": 3, "set": true },
            { "name": "on", "title": "On", "type": "switch", "set": false },
            { "name": "words", "title": "Words", "type": "list", "value": ["a", "b"], "set": true },
            { "name": "key", "title": "Key", "type": "secret", "set": true },
        ]}));
        f
    }

    fn typed(f: &mut Form, name: &str, t: &str) {
        f.drafts.get_mut(name).unwrap().text = t.into();
    }

    #[test]
    fn only_what_changed_is_sent_for_the_component_shown() {
        let mut f = form();
        assert!(f.changes().unwrap().is_empty());
        typed(&mut f, "n", " 5 ");
        typed(&mut f, "on", "true");
        typed(&mut f, "words", "a\n\nc d\n");
        typed(&mut f, "key", "hunter2");
        let m = f.changes().unwrap();
        assert_eq!(
            f.request(m),
            json!({ "id": "conf", "sha256": "ab", "values": {
                "n": 5, "on": true, "words": ["a", "c d"], "key": "hunter2",
            }})
        );
        typed(&mut f, "n", "five");
        assert!(f.changes().unwrap_err().contains("Rounds"));
        typed(&mut f, "n", "");
        assert_eq!(f.changes().unwrap()["n"], Value::Null);
        // The answer to a save brings no secret back into the field.
        let v = f.view.clone();
        f.show(v);
        assert!(f.drafts["key"].text.is_empty() && f.changes().unwrap().is_empty());
    }

    #[test]
    fn clearing_counts_only_for_what_is_set() {
        let mut f = form();
        for d in f.drafts.values_mut() {
            d.clear = true;
        }
        let m = f.changes().unwrap();
        assert_eq!(
            Value::Object(m),
            json!({ "n": null, "words": null, "key": null })
        );
    }
}
