//! The stored secrets in the Project view: which there are, by name, and
//! forgetting them. The app never has a value to show.

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::extensions::{Pending, answer};
use super::{App, RED};
use crate::state;

#[derive(Default)]
pub struct SecretsUi {
    /// As last listed.
    list: Option<Vec<Row>>,
    /// The key they are encrypted with: a line, and what is wrong with it.
    key: (String, Option<String>),
    listing: Pending<Value>,
    forgetting: Pending<Value>,
    /// The secret whose Forget was clicked once, or [`ALL`].
    confirm: Option<String>,
    /// What the last forgetting did, or why it or the list failed.
    note: Option<Result<String, String>>,
}

const ALL: &str = "*";

#[derive(Debug, PartialEq, Eq)]
struct Row {
    id: String,
    what: String,
    owner: String,
    name: String,
    set: String,
    used: String,
    expires: String,
    /// Why it cannot be forgotten.
    keep: Option<String>,
}

fn rows(v: &Value) -> Vec<Row> {
    let text = |s: &Value, k: &str| s[k].as_str().unwrap_or_default().to_string();
    let time = |s: &Value, k: &str| match s[k].as_i64() {
        Some(ms) => format!("{} {}", super::marketplace::day(&s[k]), state::clock(ms)),
        None => String::new(),
    };
    v["secrets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| Row {
            id: text(s, "id"),
            what: text(s, "what"),
            owner: s["owner_name"]
                .as_str()
                .map_or_else(|| text(s, "owner"), str::to_string),
            name: text(s, "name"),
            set: time(s, "set_ms"),
            used: time(s, "used_ms"),
            expires: time(s, "expires_ms"),
            keep: s["keep"].as_str().map(str::to_string),
        })
        .collect()
}

/// Where the key is, and what is wrong with it.
fn key(v: &Value) -> (String, Option<String>) {
    let k = &v["key"];
    let text = |f: &str| k[f].as_str().unwrap_or_default();
    let line = match text("state") {
        "open" => format!("Encrypted with the {} {}", text("holder"), text("place")),
        "unused" => format!(
            "Nothing is encrypted yet. The {} would be {}",
            text("holder"),
            text("place")
        ),
        "locked" => "Locked: no stored secret can be read or added.".into(),
        _ => String::new(),
    };
    (line, k["problem"].as_str().map(str::to_string))
}

/// One line on what a forgetting did.
fn summary(v: &Value) -> String {
    let n = v["forgotten"].as_array().map_or(0, Vec::len);
    let mut line = format!("{n} forgotten");
    let kept: Vec<String> = v["kept"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let t = |f: &str| k[f].as_str().unwrap_or_default();
            format!("{} ({})", t("id"), t("why"))
        })
        .collect();
    if !kept.is_empty() {
        line += &format!("; kept: {}", kept.join(", "));
    }
    line
}

impl App {
    pub(super) fn secrets_section(&mut self, ui: &mut egui::Ui) {
        let s = &mut self.secrets;
        if let Some(r) = answer(&mut s.listing) {
            match r {
                Ok(v) => {
                    s.key = key(&v);
                    s.list = Some(rows(&v));
                }
                Err(e) => {
                    s.list = Some(Vec::new());
                    s.note = Some(Err(e));
                }
            }
        }
        if let Some(r) = answer(&mut s.forgetting) {
            s.note = Some(r.map(|v| summary(&v)));
            s.list = None;
        }
        if s.list.is_none() && s.listing.is_none() {
            s.listing = Some(self.backend.list_secrets());
        }
        ui.heading("Stored secrets");
        ui.label(
            RichText::new(
                "Passwords, keys, tokens and cookies this project keeps, by name: their values are \
                 never shown. What uses one stays when it is forgotten and needs a new one; a client \
                 certificate goes with its key.",
            )
            .weak(),
        );
        if !s.key.0.is_empty() {
            ui.label(RichText::new(&s.key.0).weak());
        }
        if let Some(why) = &s.key.1 {
            ui.label(RichText::new(why).color(RED));
        }
        let mut forget = None;
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                s.list = None;
                s.note = None;
            }
            let any = s.list.iter().flatten().any(|r| r.keep.is_none());
            if any && confirm_button(ui, &mut s.confirm, ALL, "Forget all…", "Really forget all?")
            {
                forget = Some(json!({ "all": true }));
            }
            match &s.note {
                Some(Ok(t)) => ui.label(t),
                Some(Err(e)) => ui.label(RichText::new(e).color(RED)),
                None => ui.label(""),
            };
        });
        match s.list.as_deref() {
            None => {
                ui.label(RichText::new("Listing…").weak());
            }
            Some([]) => {
                ui.label(RichText::new("None.").weak());
            }
            Some(list) => {
                egui::Grid::new("stored-secrets")
                    .striped(true)
                    .num_columns(7)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "What",
                            "Of",
                            "Name",
                            "Set (UTC)",
                            "Last used (UTC)",
                            "Expires (UTC)",
                            "",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for r in list {
                            ui.label(&r.what).on_hover_text(&r.id);
                            ui.label(&r.owner);
                            ui.label(&r.name);
                            ui.label(&r.set);
                            ui.label(&r.used);
                            ui.label(&r.expires);
                            match &r.keep {
                                Some(why) => {
                                    ui.label(RichText::new("kept").weak()).on_hover_text(why);
                                }
                                None => {
                                    if confirm_button(
                                        ui,
                                        &mut s.confirm,
                                        &r.id,
                                        "Forget",
                                        "Really?",
                                    ) {
                                        forget = Some(json!({ "ids": [r.id] }));
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
            }
        }
        if let Some(req) = forget.filter(|_| s.forgetting.is_none()) {
            s.note = None;
            s.forgetting = Some(self.backend.forget_secrets(req));
        }
    }
}

/// A button that acts on its second click.
fn confirm_button(
    ui: &mut egui::Ui,
    confirm: &mut Option<String>,
    id: &str,
    first: &str,
    second: &str,
) -> bool {
    let asked = confirm.as_deref() == Some(id);
    let label = if asked {
        RichText::new(second).color(RED)
    } else {
        RichText::new(first)
    };
    if !ui.push_id(id, |ui| ui.button(label)).inner.clicked() {
        return false;
    }
    *confirm = (!asked).then(|| id.to_string());
    asked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_listed_by_name_and_say_what_stays() {
        let v = json!({ "secrets": [
            { "id": "session-profile/3/@access_token", "kind": "session-profile", "owner": "3",
              "owner_name": "alice", "name": "@access_token", "what": "issued access token",
              "set_ms": 1_798_417_517_000_i64 },
            { "id": "ca/project/ca_key", "kind": "ca", "owner": "project", "name": "ca_key",
              "what": "private key", "keep": "make a new one" },
        ]});
        let r = rows(&v);
        assert_eq!(r[0].owner, "alice");
        assert_eq!(r[0].id, "session-profile/3/@access_token");
        assert!(
            r[0].keep.is_none() && r[0].expires.is_empty() && r[0].set.starts_with("2026-12-28 ")
        );
        assert_eq!(r[1].owner, "project");
        assert_eq!(r[1].keep.as_deref(), Some("make a new one"));

        let away = json!({ "key": { "state": "locked", "holder": "key-file", "problem": "gone" }});
        let (line, why) = key(&away);
        assert!(line.starts_with("Locked"));
        assert_eq!(why.as_deref(), Some("gone"));
        assert_eq!(key(&json!({})), (String::new(), None), "an older daemon");

        let done = json!({ "forgotten": ["a"], "kept": [{ "id": "b", "why": "because" }] });
        assert_eq!(summary(&done), "1 forgotten; kept: b (because)");
    }

    #[test]
    fn forgetting_takes_a_second_click_on_the_same_secret() {
        let ctx = egui::Context::default();
        let mut confirm = None;
        let mut click = |id: &str| {
            let mut at = egui::Pos2::ZERO;
            let mut acted = false;
            let events = |at: egui::Pos2, pressed| egui::RawInput {
                events: vec![
                    egui::Event::PointerMoved(at),
                    egui::Event::PointerButton {
                        pos: at,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
                ..Default::default()
            };
            for step in 0..3 {
                let input = match step {
                    0 => egui::RawInput::default(),
                    n => events(at, n == 1),
                };
                let mut out = ctx.run_ui(input, |ui| {
                    at = ui.cursor().min + egui::vec2(6.0, 6.0);
                    acted |= confirm_button(ui, &mut confirm, id, "Forget", "Really?");
                });
                out.textures_delta.clear();
            }
            acted
        };
        assert!(!click("a"));
        assert!(!click("b"), "another secret starts again");
        assert!(click("b"));
        assert!(!click("b"));
    }
}
