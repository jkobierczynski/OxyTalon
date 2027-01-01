//! The stored secrets in the Project view: which there are, by name, and
//! forgetting them. The app never has a value to show.

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::extensions::{Pending, answer};
use super::{AMBER, App, RED};
use crate::state;

#[derive(Default)]
pub struct SecretsUi {
    /// As last listed.
    list: Option<Vec<Row>>,
    /// The key they are encrypted with.
    key: Key,
    listing: Pending<Value>,
    forgetting: Pending<Value>,
    /// The key is being asked for, moved or replaced.
    keying: Pending<Value>,
    /// A passphrase being typed, twice for a new one; gone once it is sent.
    typed: [String; 2],
    /// Makes each field a new one, so that undo cannot bring back what was
    /// typed in the one before.
    round: u32,
    /// The fields for a new passphrase are open.
    new_passphrase: bool,
    /// The secret whose Forget was clicked once, or [`ALL`].
    confirm: Option<String>,
    /// What the last action did, or why it or the list failed.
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
    /// The older copies of the project that may give it away.
    old: Vec<String>,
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
            old: s["old_copies"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|c| {
                    let how = match c["how"].as_str() {
                        Some("traffic") => "It may be in the recorded traffic of",
                        _ => "It can be read in",
                    };
                    format!("{how} copies made before {}", time(c, "before_ms"))
                })
                .collect(),
            keep: s["keep"].as_str().map(str::to_string),
        })
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Key {
    /// Where it is.
    line: String,
    problem: Option<String>,
    /// The keychain has a question for the person.
    can_ask: bool,
    /// It waits for the passphrase it is kept under.
    needs_passphrase: bool,
    /// It can be replaced by a new one.
    open: bool,
    /// Where else it could be kept: the name, and the button's text.
    others: &'static [(&'static str, &'static str)],
}

/// What a new project can be encrypted with, and not at all.
const CIPHERS: [(Option<&str>, &str); 3] = [
    (None, "not encrypted"),
    (Some("chacha20-poly1305"), "encrypted, ChaCha20-Poly1305"),
    (Some("aegis-256"), "encrypted, AEGIS-256"),
];

pub(super) fn cipher_choice(
    ui: &mut egui::Ui,
    chosen: &mut Option<&'static str>,
) -> egui::Response {
    let shown = CIPHERS.iter().find(|c| c.0 == *chosen).map_or("", |c| c.1);
    egui::ComboBox::from_id_salt("new-project-cipher")
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for (cipher, text) in CIPHERS {
                ui.selectable_value(chosen, cipher, text);
            }
        })
        .response
}

fn key(k: &Value) -> Key {
    let text = |f: &str| k[f].as_str().unwrap_or_default();
    let holder = text("holder");
    let place = match holder {
        "passphrase" => "under a passphrase".to_string(),
        "key-file" => format!("in the file {}", text("place")),
        _ => format!("in {}", text("place")),
    };
    let whole = k["encrypted"] == true;
    let line = match text("state") {
        "open" if whole => format!(
            "The whole project is encrypted ({}). The key is {place}.",
            text("cipher")
        ),
        "open" => format!("Encrypted. The key is {place}."),
        "unused" => format!("Nothing is encrypted yet. The key would be {place}."),
        "locked" => "Locked: no stored secret can be read or added.".into(),
        _ => String::new(),
    };
    Key {
        // A key that is away cannot be moved.
        others: match (text("state"), holder) {
            // These move the key as it is; a new one or a passphrase for a
            // whole project comes later.
            ("open", "key-file") if whole => &[("keychain", "Keep it in the keychain")],
            ("open", _) if whole => &[("key-file", "Keep it in a file")],
            ("open" | "unused", "key-file") => &[
                ("keychain", "Keep it in the keychain"),
                ("passphrase", "Keep it under a passphrase…"),
            ],
            ("open" | "unused", "passphrase") => &[
                ("keychain", "Keep it in the keychain"),
                ("key-file", "Keep it in a file"),
                ("passphrase", "Change the passphrase…"),
            ],
            ("open" | "unused", _) => &[
                ("key-file", "Keep it in a file"),
                ("passphrase", "Keep it under a passphrase…"),
            ],
            _ => &[],
        },
        open: text("state") == "open" && !whole,
        line,
        problem: k["problem"].as_str().map(str::to_string),
        can_ask: k["can_ask"] == true,
        needs_passphrase: k["needs_passphrase"] == true,
    }
}

/// One line on what an action on the key did: it answers with the key's
/// status, or for a new key also with how many secrets that encrypts.
fn keyed(v: &Value) -> String {
    let damaged = v["damaged"].as_array().map_or(0, Vec::len);
    match v["secrets"].as_u64() {
        None => "Done".into(),
        Some(n) if damaged == 0 => format!("A new key; {n} encrypted with it"),
        Some(n) => format!(
            "A new key; {n} encrypted with it. {damaged} are damaged and were left: forget \
             them and set them again"
        ),
    }
}

/// What is wrong with a new passphrase as typed, if anything.
fn passphrase_problem(typed: &[String; 2]) -> Option<&'static str> {
    if typed[0].chars().count() < 12 {
        Some("at least 12 characters")
    } else if typed[0] != typed[1] {
        Some("the two are not the same")
    } else {
        None
    }
}

/// A field for a passphrase, and whether Enter was pressed in it.
fn passphrase_field(ui: &mut egui::Ui, round: u32, text: &mut String, hint: &str) -> bool {
    let r = ui.add(
        egui::TextEdit::singleline(text)
            .password(true)
            .id_salt((hint, round))
            .hint_text(hint)
            .desired_width(crate::panes::z(220.0)),
    );
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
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
                    s.key = key(&v["key"]);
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
        if let Some(r) = answer(&mut s.keying) {
            s.note = Some(r.map(|v| {
                s.key = key(if v["key"].is_object() { &v["key"] } else { &v });
                keyed(&v)
            }));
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
        let mut ask = false;
        let mut to = None;
        let mut rotate = false;
        if !s.key.line.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&s.key.line).weak());
                ui.add_enabled_ui(s.keying.is_none(), |ui| {
                    if s.key.can_ask {
                        ask = ui
                            .button("Unlock…")
                            .on_hover_text(
                                "Let the keychain ask you. Its question appears on the computer \
                                 the project's daemon runs on.",
                            )
                            .clicked();
                    }
                    if s.key.needs_passphrase {
                        let enter = passphrase_field(ui, s.round, &mut s.typed[0], "passphrase");
                        ask = (ui.button("Unlock").clicked() || enter) && !s.typed[0].is_empty();
                    }
                    for &(holder, label) in s.key.others {
                        let clicked = ui
                            .button(label)
                            .on_hover_text(if holder == "passphrase" {
                                "For a project you copy to another computer: its files and the \
                                 passphrase are all it needs there. You give it again after every \
                                 start of the daemon."
                            } else {
                                "The project gets a new key there. The place it is in now keeps \
                                 its own, which other projects may use."
                            })
                            .clicked();
                        if clicked && holder == "passphrase" {
                            s.new_passphrase = !s.new_passphrase;
                            s.typed = Default::default();
                        } else if clicked {
                            to = Some(holder);
                        }
                    }
                    if s.key.open {
                        rotate = ui
                            .button("New key")
                            .on_hover_text(
                                "For when somebody may have had the key: every stored secret is \
                                 encrypted again with a new one, kept in the same place.",
                            )
                            .clicked();
                    }
                });
            });
        }
        if s.new_passphrase && !s.key.others.is_empty() {
            ui.horizontal_wrapped(|ui| {
                passphrase_field(ui, s.round, &mut s.typed[0], "new passphrase");
                let enter = passphrase_field(ui, s.round, &mut s.typed[1], "the same again");
                let problem = passphrase_problem(&s.typed);
                let ready = problem.is_none() && s.keying.is_none();
                let clicked = ui.add_enabled(ready, egui::Button::new("Use it")).clicked();
                if ready && (clicked || enter) {
                    to = Some("passphrase");
                }
                if ui.button("Cancel").clicked() {
                    s.new_passphrase = false;
                    s.round += 1;
                    s.typed = Default::default();
                }
                ui.label(
                    RichText::new(problem.unwrap_or(
                        "Nothing brings a forgotten passphrase back: the secrets are lost with it.",
                    ))
                    .weak(),
                );
            });
        }
        if ask || to.is_some() || rotate {
            let [typed, _] = std::mem::take(&mut s.typed);
            s.new_passphrase = false;
            s.round += 1;
            s.note = None;
            s.keying = Some(if let Some(holder) = to {
                let passphrase = (holder == "passphrase").then_some(typed);
                self.backend.move_secret_key(holder, passphrase)
            } else if rotate {
                self.backend.rotate_secret_key()
            } else {
                let passphrase = s.key.needs_passphrase.then_some(typed);
                self.backend.open_secret_key(passphrase)
            });
        }
        if let Some(why) = &s.key.problem {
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
                    .num_columns(8)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "What",
                            "Of",
                            "Name",
                            "Set (UTC)",
                            "Last used (UTC)",
                            "Expires (UTC)",
                            "Older copies",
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
                            if r.old.is_empty() {
                                ui.label("");
                            } else {
                                ui.label(RichText::new("may show it").color(AMBER))
                                    .on_hover_text(format!(
                                        "{}. That includes backups. Change it where it is valid, \
                                         then here.",
                                        r.old.join(".\n")
                                    ));
                            }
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
pub(super) fn confirm_button(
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
              "set_ms": 1_798_417_517_000_i64,
              "old_copies": [{ "before_ms": 1_798_417_517_000_i64, "how": "traffic" }] },
            { "id": "ca/project/ca_key", "kind": "ca", "owner": "project", "name": "ca_key",
              "what": "private key", "keep": "make a new one" },
        ]});
        let r = rows(&v);
        assert_eq!(r[0].owner, "alice");
        assert_eq!(r[0].id, "session-profile/3/@access_token");
        assert!(
            r[0].keep.is_none() && r[0].expires.is_empty() && r[0].set.starts_with("2026-12-28 ")
        );
        assert!(r[0].old[0].starts_with("It may be in the recorded traffic of copies"));
        assert!(r[1].old.is_empty());
        assert_eq!(r[1].owner, "project");
        assert_eq!(r[1].keep.as_deref(), Some("make a new one"));

        let away = key(&json!({
            "state": "locked", "holder": "keychain", "problem": "it asks", "can_ask": true
        }));
        assert!(away.line.starts_with("Locked") && away.can_ask);
        assert_eq!(away.problem.as_deref(), Some("it asks"));
        assert!(away.others.is_empty() && !away.open, "it cannot be moved");
        let file = key(&json!({ "state": "open", "holder": "key-file", "place": "/k" }));
        assert_eq!(file.line, "Encrypted. The key is in the file /k.");
        assert!(file.open && file.others.iter().any(|o| o.0 == "keychain"));
        assert!(file.others.iter().all(|o| o.0 != "key-file"));
        let k = json!({ "state": "locked", "holder": "passphrase", "needs_passphrase": true });
        assert!(key(&k).needs_passphrase && key(&k).others.is_empty());
        let k = key(&json!({ "state": "open", "holder": "passphrase" }));
        assert_eq!(k.line, "Encrypted. The key is under a passphrase.");
        assert_eq!(k.others.len(), 3, "it can be changed, too");
        assert_eq!(key(&json!(null)), Key::default(), "an older daemon");

        let done = json!({ "forgotten": ["a"], "kept": [{ "id": "b", "why": "because" }] });
        assert_eq!(summary(&done), "1 forgotten; kept: b (because)");
        assert_eq!(keyed(&json!({ "state": "open" })), "Done");
        assert!(keyed(&json!({ "secrets": 2, "damaged": ["x"] })).contains("1 are damaged"));
        let typed = |a: &str, b: &str| passphrase_problem(&[a.into(), b.into()]);
        assert!(typed("short", "short").is_some());
        assert!(typed("long enough now", "long enough not").is_some());
        assert_eq!(typed("long enough now", "long enough now"), None);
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
