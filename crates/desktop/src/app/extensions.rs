//! The Extensions section of the Project view: WASM extensions installed
//! in this project (M3), with enable and disable, granting the
//! capabilities they ask for, removal, their log, and installing a bundle
//! from a directory on this machine.
//!
//! Installing goes through a review: the bundle is read, the daemon says who
//! signed it, which permissions it asks for and whether this project allows
//! it, and only then is there an Install button, for exactly the bytes
//! reviewed. Permissions are granted only when the person ticks the box.
//!
//! The daemon checks, stores and runs extensions; this section only reads
//! the bundle's files and shows replies. Whether unsigned bundles may
//! load at all is the loadable list's switch in the Modules section.

use std::path::PathBuf;

use std::sync::mpsc::{Receiver, TryRecvError};

use egui::RichText;
use oxytalon_api::pb;
use serde_json::Value;

use super::{AMBER, App, GREEN, RED};
use crate::client::{BundleSource, ExtensionBundle, PublisherCall};

pub(super) type Pending<T> = Option<Receiver<Result<T, String>>>;

#[derive(Debug, Default)]
pub struct ExtensionsUi {
    /// The installed extensions, once listed.
    list: Option<Vec<pb::ExtensionInfo>>,
    /// The bundle directory to install from.
    dir: String,
    /// The bundle read and what the daemon says installing it would do.
    review: Option<Review>,
    reviewing: Pending<(ExtensionBundle, Value)>,
    installing: Pending<pb::ExtensionInfo>,
    /// Why the last review, install or trust change failed.
    error: Option<String>,
    /// The publishers this project trusts.
    publishers: Vec<pb::ExtensionPublisher>,
    /// They were listed since the extensions last changed.
    publishers_listed: bool,
    asking: Pending<Vec<pb::ExtensionPublisher>>,
    /// A trust change is on its way: review and list again when it is done.
    trust_changed: bool,
    new_name: String,
    new_key: String,
    /// The publisher whose Remove was clicked once.
    confirm_remove: Option<String>,
    /// The log shown, and whose.
    log: Option<(String, Vec<pb::ExtensionLogLine>)>,
    /// Remove its stored data too.
    purge: bool,
    /// Params typed per `extension/command`.
    params: std::collections::BTreeMap<String, String>,
    /// The last command run's result.
    run: Option<pb::ExtensionCommandReply>,
}

/// A reviewed bundle, waiting for the person.
#[derive(Debug)]
struct Review {
    bundle: ExtensionBundle,
    item: ReviewItem,
    /// Grant the permissions shown.
    grant: bool,
}

/// What the daemon says installing one bundle would do, and the person's
/// answers to it. The marketplace shows one per extension it would install.
#[derive(Debug)]
pub(super) struct ReviewItem {
    pub(super) answer: Value,
    /// The confirmation the review asks for was given.
    pub(super) confirmed: bool,
    /// The name to trust its publisher under.
    trust_as: String,
}

impl Review {
    fn new(bundle: ExtensionBundle, answer: Value) -> Self {
        Review {
            bundle,
            item: ReviewItem::new(answer),
            grant: false,
        }
    }
}

impl ReviewItem {
    pub(super) fn new(answer: Value) -> Self {
        let trust_as = text(&answer["signature"]["publisher"]);
        ReviewItem {
            answer,
            confirmed: false,
            trust_as,
        }
    }

    /// Whether Install may be clicked: allowed, or refused only for
    /// something the person has now confirmed.
    pub(super) fn may_install(&self) -> bool {
        self.answer["refused"].is_null() || (self.confirm().is_some() && self.confirmed)
    }

    /// The confirmation the review asks for.
    pub(super) fn confirm(&self) -> Option<String> {
        self.answer["confirm"].as_str().map(str::to_owned)
    }

    /// The permissions it asks for that it does not have yet.
    pub(super) fn new_permissions(&self) -> usize {
        rows(&self.answer["permissions"])
            .iter()
            .filter(|p| p["granted"] != true)
            .count()
    }
}

pub(super) fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

pub(super) fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// The answer of a polled call, once it is there.
pub(super) fn answer<T>(rx: &mut Pending<T>) -> Option<Result<T, String>> {
    let r = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err("the request was dropped".into()),
    };
    *rx = None;
    Some(r)
}

impl ExtensionsUi {
    pub fn set(&mut self, list: Vec<pb::ExtensionInfo>) {
        self.list = Some(list);
        // Which extensions a publisher signed may have changed with it.
        self.publishers_listed = false;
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
    } else if !e.blocked.is_empty() {
        ("not allowed", RED)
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

/// Who signed an extension, as the list shows it.
pub fn signer_label(s: Option<&pb::ExtensionSignatureInfo>) -> (String, egui::Color32) {
    match s {
        None => ("unsigned".into(), AMBER),
        Some(s) if s.trusted => (s.publisher.clone(), GREEN),
        Some(s) => (format!("{} (not trusted)", s.publisher), RED),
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
    Settings(String),
}

impl App {
    pub(super) fn extensions_reset(&mut self) {
        self.extensions.list = None;
        self.extensions.log = None;
        self.extensions.publishers.clear();
        self.extensions.publishers_listed = false;
        // A review belongs to the project it was made for.
        self.extensions.review = None;
        self.extensions.reviewing = None;
        self.extensions.installing = None;
        self.extensions.asking = None;
        self.extensions.error = None;
    }

    pub(super) fn extensions_section(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Extensions");
            if ui
                .button("Marketplace…")
                .on_hover_text("Find, install and update extensions from a registry")
                .clicked()
            {
                self.view = super::View::Marketplace;
            }
        });
        ui.label(
            RichText::new(
                "WebAssembly extensions installed in this project. An extension runs only with the \
                 permissions a person granted it, and only when a publisher trusted below signed \
                 it, or while unsigned bundles are allowed above. Its stored data is kept when it \
                 is switched off.",
            )
            .weak(),
        );
        if self.extensions.list.is_none() && self.conn == crate::client::ConnState::Connected {
            // Read once per connection; a failure shows as an error.
            self.extensions.list = Some(Vec::new());
            self.backend.list_extensions();
        }
        self.extension_answers();
        let mut act: Option<Act> = None;
        let list = self.extensions.list.clone().unwrap_or_default();
        if list.is_empty() {
            ui.label(RichText::new("No extensions installed.").weak());
        } else {
            egui::Grid::new("extensions_grid")
                .striped(true)
                .num_columns(7)
                .show(ui, |ui| {
                    for h in [
                        "Extension",
                        "Publisher",
                        "On",
                        "State",
                        "Provides",
                        "Permissions",
                        "",
                    ] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for e in &list {
                        ui.label(format!("{} {}", e.name, e.version))
                            .on_hover_text(format!(
                                "{}\n{}\nsha256 {}",
                                e.id, e.description, e.sha256
                            ));
                        let (by, color) = signer_label(e.signature.as_ref());
                        let r = ui.label(RichText::new(by).color(color));
                        if let Some(s) = &e.signature {
                            r.on_hover_text(format!("{}\nfingerprint {}", s.key, s.fingerprint));
                        }
                        let mut on = e.enabled;
                        if ui.checkbox(&mut on, "").changed() {
                            act = Some(Act::Enable(e.id.clone(), on));
                        }
                        let (label, color) = state_label(e);
                        let r = ui.label(RichText::new(label).color(color));
                        if !e.blocked.is_empty() {
                            r.on_hover_text(&e.blocked);
                        } else if !e.fault.is_empty() {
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
                            if super::ext_settings::button(ui, e) {
                                act = Some(Act::Settings(e.id.clone()));
                            }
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
        self.install_ui(ui);
        self.publishers_ui(ui);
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
            Some(Act::Settings(id)) => self.open_ext_settings(id),
            None => {}
        }
    }
}

impl App {
    /// Take the answers that arrived since the last frame.
    fn extension_answers(&mut self) {
        let x = &mut self.extensions;
        match answer(&mut x.reviewing) {
            Some(Ok((bundle, v))) => x.review = Some(Review::new(bundle, v)),
            Some(Err(e)) => x.error = Some(e),
            None => {}
        }
        match answer(&mut x.installing) {
            Some(Ok(_)) => {
                x.review = None;
                self.backend.list_extensions();
            }
            Some(Err(e)) => x.error = Some(e),
            None => {}
        }
        match answer(&mut x.asking) {
            Some(Ok(l)) => {
                x.publishers = l;
                if std::mem::take(&mut x.trust_changed) {
                    x.new_name.clear();
                    x.new_key.clear();
                    self.backend.list_extensions();
                    // The review may be allowed now, or no longer.
                    if let Some(r) = x.review.take() {
                        x.reviewing =
                            Some(self.backend.review_extension(BundleSource::Read(r.bundle)));
                    }
                }
            }
            Some(Err(e)) => {
                x.error = Some(e);
                x.trust_changed = false;
            }
            None => {}
        }
        // Asked once per change, so a failure is not asked again every frame.
        if !x.publishers_listed
            && x.asking.is_none()
            && self.conn == crate::client::ConnState::Connected
        {
            x.publishers_listed = true;
            x.asking = Some(self.backend.extension_publishers(PublisherCall::List));
        }
    }

    fn change_trust(&mut self, call: PublisherCall) {
        self.extensions.error = None;
        self.extensions.confirm_remove = None;
        self.extensions.trust_changed = true;
        self.extensions.asking = Some(self.backend.extension_publishers(call));
    }

    /// Pick a bundle directory, then see what it is before installing it.
    fn install_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Install from directory:");
            ui.add(
                egui::TextEdit::singleline(&mut self.extensions.dir)
                    .hint_text("folder holding oxytalon-extension.toml")
                    .desired_width(crate::panes::z(320.0)),
            );
            let dir = self.extensions.dir.trim().to_owned();
            let idle = self.extensions.reviewing.is_none() && self.extensions.installing.is_none();
            if ui
                .add_enabled(idle && !dir.is_empty(), egui::Button::new("Review…"))
                .on_hover_text(
                    "Shows who signed it and the permissions it asks for. Installs nothing.",
                )
                .clicked()
            {
                self.extensions.error = None;
                self.extensions.review = None;
                self.extensions.reviewing = Some(
                    self.backend
                        .review_extension(BundleSource::Directory(PathBuf::from(dir))),
                );
            }
        });
        if let Some(e) = &self.extensions.error {
            ui.label(RichText::new(e).color(RED));
        }
        let busy = self.extensions.installing.is_some();
        let mut trust = None;
        let mut close = false;
        let mut install = false;
        if let Some(r) = &mut self.extensions.review {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                review_ui(ui, &mut r.item, &mut trust);
                if r.item.new_permissions() > 0 {
                    ui.checkbox(&mut r.grant, "Grant these permissions now")
                        .on_hover_text(
                            "Otherwise it is installed switched off until you grant them.",
                        );
                }
                ui.horizontal(|ui| {
                    install = ui
                        .add_enabled(!busy && r.item.may_install(), egui::Button::new("Install"))
                        .clicked();
                    close = ui.button("Cancel").clicked();
                });
            });
        }
        if install && let Some(r) = &self.extensions.review {
            self.extensions.error = None;
            self.extensions.installing = Some(self.backend.install_extension(
                r.bundle.clone(),
                r.grant,
                r.item.confirm().filter(|_| r.item.confirmed),
            ));
        }
        if close {
            self.extensions.review = None;
        }
        if let Some((name, key)) = trust {
            self.change_trust(PublisherCall::Trust { name, key });
        }
    }

    /// The publishers whose signed extensions this project runs.
    fn publishers_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Trusted publishers").strong());
        ui.label(
            RichText::new(
                "An extension signed by one of these may be installed and run here. Each \
                 permission still needs a person's grant. Compare a key with the one the publisher \
                 gives somewhere you already trust.",
            )
            .weak(),
        );
        let mut call = None;
        let l = self.extensions.publishers.clone();
        if !l.is_empty() {
            egui::Grid::new("extension_publishers")
                .striped(true)
                .num_columns(4)
                .show(ui, |ui| {
                    for p in &l {
                        ui.label(&p.name);
                        ui.monospace(short_fingerprint(&p.fingerprint))
                            .on_hover_text(format!("{}\nfingerprint {}", p.key, p.fingerprint));
                        ui.label(if p.extensions.is_empty() {
                            "none installed".to_owned()
                        } else {
                            p.extensions.join(", ")
                        });
                        let sure = self.extensions.confirm_remove.as_deref() == Some(&p.key);
                        let label = if sure {
                            "Really stop trusting?"
                        } else {
                            "Remove"
                        };
                        if ui
                            .button(label)
                            .on_hover_text(
                                "Its extensions stop. They stay installed, with their data.",
                            )
                            .clicked()
                        {
                            if sure {
                                call = Some(PublisherCall::Remove(p.key.clone()));
                            } else {
                                self.extensions.confirm_remove = Some(p.key.clone());
                            }
                        }
                        ui.end_row();
                    }
                });
        }
        ui.horizontal(|ui| {
            let x = &mut self.extensions;
            ui.add(
                egui::TextEdit::singleline(&mut x.new_name)
                    .hint_text("name")
                    .desired_width(crate::panes::z(140.0)),
            );
            ui.add(
                egui::TextEdit::singleline(&mut x.new_key)
                    .hint_text("ed25519:…")
                    .desired_width(crate::panes::z(340.0)),
            );
            let (name, key) = (x.new_name.trim().to_owned(), x.new_key.trim().to_owned());
            if ui
                .add_enabled(
                    !name.is_empty() && !key.is_empty(),
                    egui::Button::new("Trust publisher"),
                )
                .clicked()
            {
                call = Some(PublisherCall::Trust { name, key });
            }
        });
        if let Some(c) = call {
            self.change_trust(c);
        }
    }
}

/// The start of a fingerprint in groups of four, enough to tell keys apart
/// in a list; the whole one is in the tooltip.
pub(super) fn short_fingerprint(f: &str) -> String {
    let short: Vec<char> = f.chars().take(16).collect();
    short
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a person sees before installing: who made it, what it may do.
pub(super) fn review_ui(
    ui: &mut egui::Ui,
    r: &mut ReviewItem,
    trust: &mut Option<(String, String)>,
) {
    let a = r.answer.clone();
    ui.label(RichText::new(format!("{} {}", text(&a["name"]), text(&a["version"]))).strong());
    ui.label(text(&a["description"]));
    if let Some(v) = a["installed"]["version"].as_str() {
        ui.label(format!("{} of the installed {v}", text(&a["change"])));
    }
    let s = &a["signature"];
    match s["publisher"].as_str() {
        None => {
            ui.label(RichText::new("Not signed: nobody can say who made it.").color(AMBER));
        }
        Some(p) if s["trusted"] == true => {
            ui.label(RichText::new(format!("Signed by {p}, trusted here.")).color(GREEN));
        }
        Some(p) => {
            ui.label(
                RichText::new(format!(
                    "Signed by a key this project does not trust. It calls itself {p:?}; that is \
                     its own claim."
                ))
                .color(AMBER),
            );
            let key = text(&s["key"]);
            ui.monospace(&key);
            ui.monospace(format!("fingerprint {}", text(&s["fingerprint"])));
            ui.horizontal(|ui| {
                ui.label("Trust it as");
                ui.add(
                    egui::TextEdit::singleline(&mut r.trust_as)
                        .desired_width(crate::panes::z(180.0)),
                );
                let name = r.trust_as.trim().to_owned();
                if ui
                    .add_enabled(!name.is_empty(), egui::Button::new("Trust this publisher"))
                    .on_hover_text("Everything signed with this key may then be installed here.")
                    .clicked()
                {
                    *trust = Some((name, key));
                }
            });
        }
    }
    ui.label(RichText::new("Permissions it asks for").strong());
    let permissions = rows(&a["permissions"]);
    if permissions.is_empty() {
        ui.label("None.");
    }
    for p in permissions {
        ui.label(format!(
            "• {}: {}{}",
            text(&p["capability"]),
            text(&p["description"]),
            if p["granted"] == true {
                " (granted)"
            } else {
                ""
            }
        ));
    }
    ui.label(RichText::new("What it does").strong());
    for p in rows(&a["provides"]) {
        ui.label(format!("• {}", text(&p["description"])))
            .on_hover_text(text(&p["name"]));
    }
    for c in rows(&a["commands"]) {
        let risk = risk_label(&pb::ExtensionCommandInfo {
            risk: text(&c["risk"]),
            max_sends: c["max_sends"].as_u64().unwrap_or(0) as u32,
            ..Default::default()
        });
        ui.label(format!("• command {} ({risk})", text(&c["name"])))
            .on_hover_text(text(&c["description"]));
    }
    let settings = rows(&a["settings"]);
    if !settings.is_empty() {
        ui.label(RichText::new("What you can set").strong());
    }
    for x in settings {
        let asks = if x["required"] == true {
            ", asks to be filled in"
        } else {
            ""
        };
        ui.label(format!(
            "• {} ({}{asks})",
            text(&x["title"]),
            text(&x["type"])
        ))
        .on_hover_text(format!("{}\n{}", text(&x["name"]), text(&x["description"])));
    }
    if let Some(why) = a["refused"].as_str() {
        if s["trusted"] == false && r.confirm().is_none() {
            // The key and the button to trust it are above.
            ui.label(RichText::new("To install it, trust its publisher first.").color(RED));
        } else {
            ui.label(RichText::new(why).color(RED));
        }
        match r.confirm().as_deref() {
            Some("publisher_change") => {
                ui.checkbox(&mut r.confirmed, "I accept the change of publisher");
            }
            Some(_) => {
                ui.checkbox(&mut r.confirmed, "Install the older version");
            }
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
    fn a_blocked_extension_says_so_before_anything_else() {
        let e = pb::ExtensionInfo {
            enabled: true,
            blocked: "this project does not trust its publisher".into(),
            missing_grants: vec!["log".into()],
            ..Default::default()
        };
        assert_eq!(state_label(&e).0, "not allowed");
        assert_eq!(signer_label(None).0, "unsigned");
        let mut s = pb::ExtensionSignatureInfo {
            publisher: "Acme".into(),
            ..Default::default()
        };
        assert_eq!(signer_label(Some(&s)).0, "Acme (not trusted)");
        s.trusted = true;
        assert_eq!(signer_label(Some(&s)).0, "Acme");
    }

    #[test]
    fn install_waits_for_what_the_review_asks() {
        let review = ReviewItem::new;
        let permission = serde_json::json!([{ "capability": "log", "granted": false }]);
        let r = review(serde_json::json!({ "permissions": permission }));
        assert!(r.may_install());
        assert_eq!(r.new_permissions(), 1);
        assert!(!Review::new(ExtensionBundle::default(), r.answer).grant);
        // A refusal nobody can confirm away stays one.
        let mut r = review(serde_json::json!({ "refused": "not trusted" }));
        r.confirmed = true;
        assert!(!r.may_install());
        let mut r = review(serde_json::json!({ "refused": "older", "confirm": "downgrade" }));
        assert!(!r.may_install());
        r.confirmed = true;
        assert!(r.may_install());
        assert_eq!(
            short_fingerprint("0123456789abcdef99"),
            "0123 4567 89ab cdef"
        );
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
