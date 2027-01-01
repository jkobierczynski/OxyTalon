//! The stored secrets in the Project view: which there are, by name, and
//! forgetting them. The app never has a value to show. Here too: the key they
//! or the whole project are encrypted with, unlocking a project, its recovery
//! key and its backups.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::extensions::{Pending, answer};
use super::{AMBER, App, RED};
use crate::client::BackupRun;
use crate::state;
use oxytalon_api::pb;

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
    making_recovery: Pending<Value>,
    /// The recovery key just made, until the person has it: nothing can show
    /// it again.
    recovery: Option<String>,
    backup: Option<BackupForm>,
}

/// The backup being asked for, written or done.
struct BackupForm {
    to: String,
    typed: [String; 2],
    round: u32,
    run: Option<Running>,
    note: Option<Result<String, String>>,
}

/// A backup being written. It stops when it is no longer on view, as when
/// another project is opened, since nobody would hear how it ended.
struct Running {
    run: Arc<BackupRun>,
    answer: Pending<Value>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.run.stop.store(true, Ordering::Relaxed);
    }
}

/// Marks the second click on the button that replaces the recovery key.
const REPLACE: &str = "*recovery";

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
    /// It is the key of the whole project, not only of its secrets.
    whole: bool,
    under_passphrase: bool,
    recovery_key: bool,
    /// What the person should still do to not lose the project.
    advice: Option<String>,
}

/// What a new project can be encrypted with, and not at all.
const CIPHERS: [(Option<&str>, &str); 3] = [
    (Some("chacha20-poly1305"), "encrypted, ChaCha20-Poly1305"),
    (Some("aegis-256"), "encrypted, AEGIS-256"),
    (None, "not encrypted"),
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
        whole,
        under_passphrase: holder == "passphrase",
        recovery_key: k["recovery_key"] == true,
        advice: k["advice"].as_str().map(str::to_string),
    }
}

/// How a project that waits for its key can be opened.
#[derive(Debug, PartialEq, Eq)]
struct Waits {
    /// What can be typed, if anything.
    field: Option<&'static str>,
    /// The button that tries without it.
    button: Option<&'static str>,
}

fn waits(k: &pb::KeyStatus) -> Waits {
    let under = k.holder == "passphrase";
    Waits {
        field: match (under, k.recovery_key) {
            (true, true) => Some("passphrase or recovery key"),
            (true, false) => Some("passphrase"),
            (false, true) => Some("recovery key"),
            (false, false) => None,
        },
        button: match (under, k.can_ask) {
            (true, _) => None,
            (_, true) => Some("Unlock…"),
            // The key file is back, or the keychain is open again.
            _ => Some("Try again"),
        },
    }
}

/// One line on a finished backup.
fn backed_up(v: &Value, to: &str) -> String {
    let list = |k: &str| -> Vec<String> {
        let all = v[k].as_array().into_iter().flatten();
        all.filter_map(|o| o.as_str().map(str::to_string)).collect()
    };
    let opens = list("opens_with").join(" or the ");
    let size = super::jsminer::size_text(v["bytes"].as_i64().unwrap_or_default());
    let mut line = format!("{to} is written ({size}). It opens with the {opens}.");
    let damaged = list("damaged");
    if !damaged.is_empty() {
        line += &format!(
            " {} recorded bodies are damaged in the project, so not in it.",
            damaged.len()
        );
    }
    line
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
pub(super) fn passphrase_problem(typed: &[String; 2]) -> Option<&'static str> {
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

impl Key {
    /// The project can be read, so more can be made for it.
    fn open_now(&self) -> bool {
        !self.others.is_empty()
    }
}

/// What opens a backup made now without a passphrase of its own.
fn backup_opens(k: &Key) -> &'static str {
    if k.whole && (k.recovery_key || k.under_passphrase) {
        "The file is encrypted. Without a passphrase here it opens with what opens this project \
         on another computer: its recovery key or its passphrase."
    } else {
        "The file is encrypted, and only this passphrase will open it: nothing brings a \
         forgotten one back."
    }
}

/// What is missing before the backup can be written.
fn backup_problem(b: &BackupForm, k: &Key) -> Option<&'static str> {
    if b.to.trim().is_empty() {
        return Some("name a file");
    }
    if b.typed.iter().all(String::is_empty) {
        let opens = k.whole && (k.recovery_key || k.under_passphrase);
        return (!opens).then_some("give it a passphrase, or nobody could open it");
    }
    passphrase_problem(&b.typed)
}

impl SecretsUi {
    /// List again after a new connection. A recovery key on view stays: it
    /// cannot be shown a second time.
    pub(super) fn reload(&mut self) {
        let recovery = self.recovery.take();
        *self = Self {
            recovery,
            ..Default::default()
        };
    }
}

impl App {
    /// What a project that waits for its key shows in the place of everything
    /// else.
    pub(super) fn unlock_section(&mut self, ui: &mut egui::Ui, k: &pb::KeyStatus) {
        let s = &mut self.secrets;
        if let Some(Err(e)) = answer(&mut s.keying) {
            s.note = Some(Err(e));
        }
        ui.heading("This project is locked");
        ui.label("It is encrypted, and its server needs the key before anything can be shown.");
        if k.needs_passphrase {
            // The daemon's own words name the commands to type.
            ui.label(if k.recovery_key {
                "Its key is kept under a passphrase. The recovery key opens it too."
            } else {
                "Its key is kept under a passphrase."
            });
        } else if !k.problem.is_empty() {
            ui.label(RichText::new(&k.problem).color(AMBER));
        }
        let how = waits(k);
        let mut give = None;
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(s.keying.is_none(), |ui| {
                if let Some(hint) = how.field {
                    let enter = passphrase_field(ui, s.round, &mut s.typed[0], hint);
                    if (ui.button("Unlock").clicked() || enter) && !s.typed[0].is_empty() {
                        give = Some(Some(std::mem::take(&mut s.typed[0])));
                    }
                }
                if let Some(label) = how.button
                    && ui
                        .button(label)
                        .on_hover_text(
                            "Ask for the key where it is kept. A question of the keychain \
                             appears on the computer the project's server runs on.",
                        )
                        .clicked()
                {
                    give = Some(None);
                }
            });
            if s.keying.is_some() {
                ui.spinner();
            }
        });
        if let Some(Err(e)) = &s.note {
            ui.label(RichText::new(e).color(RED));
        }
        if let Some(passphrase) = give {
            s.round += 1;
            s.note = None;
            s.keying = Some(self.backend.open_secret_key(passphrase));
        }
    }

    /// The recovery key and the backups.
    fn keep_safe(&mut self, ui: &mut egui::Ui) {
        let s = &mut self.secrets;
        if let Some(r) = answer(&mut s.making_recovery) {
            match r {
                Ok(v) => {
                    s.recovery = v["recovery_key"].as_str().map(str::to_string);
                    s.list = None;
                }
                Err(e) => s.note = Some(Err(e)),
            }
        }
        if let Some(why) = &s.key.advice {
            ui.label(RichText::new(why).color(AMBER));
        }
        ui.horizontal_wrapped(|ui| {
            if s.key.whole && s.key.open_now() {
                let idle = s.making_recovery.is_none() && s.recovery.is_none();
                let had = s.key.recovery_key;
                let make = ui
                    .add_enabled_ui(idle, |ui| {
                        if had {
                            confirm_button(
                                ui,
                                &mut s.confirm,
                                REPLACE,
                                "New recovery key…",
                                "Really? The one before no longer opens this project",
                            )
                        } else {
                            ui.button("Make a recovery key…")
                                .on_hover_text(
                                    "A code to write down. It opens this project and its \
                                     backups when the computer or the passphrase is gone.",
                                )
                                .clicked()
                        }
                    })
                    .inner;
                if make {
                    s.note = None;
                    s.making_recovery = Some(self.backend.new_recovery_key(had));
                }
            }
            let name = self
                .status
                .as_ref()
                .and_then(|s| s.project.rsplit(['/', '\\']).find(|p| !p.is_empty()))
                .unwrap_or("project");
            if ui
                .add_enabled(s.backup.is_none(), egui::Button::new("Back up…"))
                .on_hover_text(
                    "Write the whole project into one encrypted file on this computer. \
                     `oxytalon restore` makes a project of it again.",
                )
                .clicked()
            {
                let to = crate::config::default_export_path(&format!("{name}.oxybackup"));
                s.backup = Some(BackupForm {
                    to: to.display().to_string(),
                    typed: Default::default(),
                    round: 0,
                    run: None,
                    note: None,
                });
            }
        });
        if let Some(code) = &s.recovery {
            let mut done = false;
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(RichText::new("The recovery key").strong());
                ui.label(RichText::new(code).font(crate::fonts::code(15.0)).strong());
                ui.label(
                    "It opens this project on any computer, and is not shown again. Write it \
                     down and keep it apart from the project: whoever has both can read \
                     everything. An earlier one still opens copies made before now.",
                );
                ui.horizontal(|ui| {
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(code.clone());
                    }
                    done = ui.button("I have it").clicked();
                });
            });
            if done {
                s.recovery = None;
            }
        }
        let key = &s.key;
        let Some(b) = &mut s.backup else { return };
        if let Some(r) = b.run.as_mut().and_then(|r| answer(&mut r.answer)) {
            b.run = None;
            b.note = Some(r.map(|v| backed_up(&v, &b.to)));
        }
        let (mut start, mut close) = (false, false);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new("Back up this project").strong());
            if let Some(r) = &b.run {
                let (done, total) = (
                    r.run.done.load(Ordering::Relaxed),
                    r.run.total.load(Ordering::Relaxed),
                );
                // An estimate, so it is not full before the answer is there.
                let part = (done as f32 / total.max(1) as f32).min(0.99);
                ui.add(egui::ProgressBar::new(part).desired_width(crate::panes::z(320.0)));
                close = ui.button("Stop").clicked();
                return;
            }
            ui.add_enabled_ui(!matches!(b.note, Some(Ok(_))), |ui| {
                ui.horizontal(|ui| {
                    ui.label("New file on this computer");
                    ui.add(
                        egui::TextEdit::singleline(&mut b.to).desired_width(crate::panes::z(420.0)),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("A passphrase of its own");
                    passphrase_field(ui, b.round, &mut b.typed[0], "passphrase for the backup");
                    passphrase_field(ui, b.round, &mut b.typed[1], "the same again");
                });
                ui.label(RichText::new(backup_opens(key)).weak());
            });
            ui.horizontal_wrapped(|ui| {
                if !matches!(b.note, Some(Ok(_))) {
                    let problem = backup_problem(b, key);
                    start = ui
                        .add_enabled(problem.is_none(), egui::Button::new("Write it"))
                        .clicked();
                    close = ui.button("Cancel").clicked();
                    if let Some(p) = problem {
                        ui.label(RichText::new(p).weak());
                    }
                } else {
                    close = ui.button("Close").clicked();
                }
            });
            match &b.note {
                Some(Ok(t)) => {
                    ui.label(t);
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(RED));
                }
                None => {}
            }
        });
        if close {
            s.backup = None;
        } else if start {
            let [typed, _] = std::mem::take(&mut b.typed);
            b.round += 1;
            b.note = None;
            let run = Arc::<BackupRun>::default();
            let to = PathBuf::from(b.to.trim());
            let passphrase = (!typed.is_empty()).then_some(typed);
            b.run = Some(Running {
                answer: Some(self.backend.backup(to, passphrase, run.clone())),
                run,
            });
        }
    }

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
                            .on_hover_text(if s.key.whole {
                                "The project keeps its key and only its place changes, so an \
                                 earlier copy still opens with what opened it then. To give the \
                                 project a new key: `oxytalon stop`, then `oxytalon encrypt \
                                 --again`."
                            } else if holder == "passphrase" {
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
                let lost = match (s.key.whole, s.key.recovery_key) {
                    (false, _) => {
                        "Nothing brings a forgotten passphrase back: the secrets are lost with it."
                    }
                    (true, false) => {
                        "Nothing brings a forgotten passphrase back: the whole project is lost \
                         with it, unless you make a recovery key."
                    }
                    (true, true) => "When you forget it, only the recovery key opens the project.",
                };
                ui.label(RichText::new(problem.unwrap_or(lost)).weak());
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
        if !s.key.whole && !s.key.line.is_empty() {
            ui.label(
                RichText::new(
                    "Recorded traffic, notes and Replay sessions of this project are not encrypted. \
                     To encrypt all of it: `oxytalon stop`, then `oxytalon encrypt`, in the \
                     project's directory.",
                )
                .weak(),
            );
        }
        self.keep_safe(ui);
        let s = &mut self.secrets;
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
    fn an_encrypted_project_says_how_it_can_be_opened_and_kept() {
        let whole = |holder: &str, recovery: bool| {
            key(&json!({
                "state": "open", "holder": holder, "place": "the keychain", "encrypted": true,
                "cipher": "aegis-256", "recovery_key": recovery,
                "advice": if recovery { Value::Null } else { "make one".into() },
            }))
        };
        let k = whole("keychain", false);
        assert!(
            k.line
                .starts_with("The whole project is encrypted (aegis-256)")
        );
        assert_eq!(k.advice.as_deref(), Some("make one"));
        assert!(
            !k.open,
            "only `oxytalon encrypt --again` gives it another key"
        );
        assert!(k.others.iter().any(|o| o.0 == "passphrase"));
        assert!(whole("keychain", true).advice.is_none());

        let form = |to: &str, a: &str, b: &str| BackupForm {
            to: to.into(),
            typed: [a.into(), b.into()],
            round: 0,
            run: None,
            note: None,
        };
        let pass = "long enough now";
        // One that nobody could open is not offered.
        assert!(backup_problem(&form("f", "", ""), &k).is_some());
        let file = key(&json!({ "state": "open", "holder": "passphrase" }));
        assert!(backup_problem(&form("f", "", ""), &file).is_some());
        assert_eq!(backup_problem(&form("f", pass, pass), &k), None);
        for safe in [whole("keychain", true), whole("passphrase", false)] {
            assert_eq!(backup_problem(&form("f", "", ""), &safe), None);
            assert!(backup_problem(&form("f", pass, "other"), &safe).is_some());
            assert!(backup_problem(&form(" ", "", ""), &safe).is_some());
        }
        let done = json!({ "bytes": 2048, "opens_with": ["recovery key", "own passphrase"],
                           "damaged": ["ab"] });
        assert_eq!(
            backed_up(&done, "/b"),
            "/b is written (2.0 KiB). It opens with the recovery key or the own passphrase. \
             1 recorded bodies are damaged in the project, so not in it."
        );

        let locked = |holder: &str, recovery_key, can_ask| {
            waits(&pb::KeyStatus {
                holder: holder.into(),
                recovery_key,
                can_ask,
                ..Default::default()
            })
        };
        assert_eq!(locked("passphrase", false, false).field, Some("passphrase"));
        assert_eq!(locked("passphrase", true, false).button, None);
        assert_eq!(locked("keychain", false, true).button, Some("Unlock…"));
        assert_eq!(locked("keychain", false, true).field, None);
        assert_eq!(locked("key-file", true, false).field, Some("recovery key"));
        assert_eq!(locked("key-file", true, false).button, Some("Try again"));
    }

    #[test]
    fn a_new_connection_keeps_the_recovery_key_on_view_and_stops_a_backup() {
        let run = Arc::<BackupRun>::default();
        let mut s = SecretsUi {
            recovery: Some("CODE".into()),
            backup: Some(BackupForm {
                to: "f".into(),
                typed: Default::default(),
                round: 0,
                run: Some(Running {
                    run: run.clone(),
                    answer: None,
                }),
                note: None,
            }),
            ..Default::default()
        };
        s.reload();
        assert_eq!(s.recovery.as_deref(), Some("CODE"));
        assert!(s.backup.is_none() && run.stop.load(Ordering::Relaxed));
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
