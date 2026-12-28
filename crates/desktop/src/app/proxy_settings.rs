//! The Proxy view's **Settings** tab: one screen for the proxy's settings,
//! next to Intercept and the two match-and-replace tables. It starts with
//! the interception rules (which requests and responses intercept holds,
//! and whether intercept comes back on at start), then the proxy listeners
//! history logging and the CA; a later section (TLS pass-through) is added
//! here too.
//!
//! The tables are edited as a draft and saved whole with
//! `SetInterceptRules`; the daemon checks them (fields per table, regexes).

use eframe::egui::{self, RichText};
use oxytalon_api::pb;

use super::App;
use crate::client::Reply;

/// Every field, with whether the request and the response table take it,
/// and whether it is a yes/no field (no condition).
pub(crate) const FIELDS: &[(&str, &str, bool, bool, bool)] = &[
    ("domain", "Domain name", true, true, false),
    ("ip", "IP address", true, true, false),
    ("protocol", "Protocol", true, true, false),
    ("method", "HTTP method", true, true, false),
    ("url", "URL", true, true, false),
    ("file_extension", "File extension", true, true, false),
    ("message", "Whole message", true, true, false),
    ("header", "Any header", true, true, false),
    ("body", "Body", true, true, false),
    ("cookie_name", "Cookie name", true, true, false),
    ("cookie_value", "Cookie value", true, true, false),
    ("param_name", "Parameter name", true, false, false),
    ("param_value", "Parameter value", true, false, false),
    ("has_params", "Has parameters", true, true, true),
    ("status", "Status code", false, true, false),
    ("content_type", "Content type", false, true, false),
    (
        "was_intercepted",
        "Request was intercepted",
        false,
        true,
        true,
    ),
    ("was_modified", "Request was modified", false, true, true),
];

/// The field ids a table offers.
pub(crate) fn fields_for(response: bool) -> impl Iterator<Item = (&'static str, &'static str)> {
    FIELDS
        .iter()
        .filter(move |f| if response { f.3 } else { f.2 })
        .map(|f| (f.0, f.1))
}

pub(crate) fn field_label(id: &str) -> &str {
    FIELDS.iter().find(|f| f.0 == id).map_or(id, |f| f.1)
}

pub(crate) fn is_flag(id: &str) -> bool {
    FIELDS.iter().any(|f| f.0 == id && f.4)
}

/// A new row for a table: the first field it offers.
pub(crate) fn new_row(response: bool) -> pb::InterceptRule {
    pb::InterceptRule {
        enabled: true,
        join: "or".into(),
        field: if response { "status" } else { "domain" }.into(),
        negate: false,
        condition: String::new(),
    }
}

/// A short reading of a table for the summary line: `domain ~ /acme/ or
/// not method ~ /^get$/`.
pub(crate) fn describe(rows: &[pb::InterceptRule]) -> String {
    let on: Vec<_> = rows.iter().filter(|r| r.enabled).collect();
    if on.is_empty() {
        return "every message".into();
    }
    on.iter()
        .enumerate()
        .map(|(i, r)| {
            let join = if i == 0 {
                ""
            } else if r.join == "or" {
                "or "
            } else {
                "and "
            };
            let not = if r.negate { "not " } else { "" };
            let cond = if is_flag(&r.field) {
                String::new()
            } else {
                format!(" ~ /{}/", r.condition)
            };
            format!("{join}{not}{}{cond}", field_label(&r.field).to_lowercase())
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Default)]
pub(crate) struct ProxySettingsUi {
    loaded: bool,
    /// As saved in the daemon.
    saved: pb::InterceptRules,
    /// Being edited.
    draft: pb::InterceptRules,
    defaults: pb::InterceptRules,
    is_default: bool,
    ca: CaUi,
    listeners: ListenersUi,
    logging: LoggingUi,
    mods: ModsUi,
    connection: ConnectionUi,
    pwnfox: PwnFoxUi,
    collab: CollabEverywhereUi,
    user_defaults: DefaultsUi,
}

impl ProxySettingsUi {
    /// What is edited here, and whether it has unsaved changes.
    pub(super) fn unsaved(&self) -> [(&'static str, bool); 6] {
        [
            ("intercept.rules", self.dirty()),
            ("proxy.connection", self.connection.dirty()),
            ("collaborator.everywhere", self.collab.dirty()),
            ("proxy.response_mods", self.mods.dirty()),
            ("proxy.logging", self.logging.dirty()),
            ("proxy.listeners", self.listeners.dirty()),
        ]
    }

    pub(super) fn drop_edits(&mut self, thing: &str) {
        match thing {
            "intercept.rules" => self.draft = self.saved.clone(),
            "proxy.connection" => self.connection.draft = self.connection.saved,
            "collaborator.everywhere" => {
                let c = &mut self.collab;
                c.headers = c.saved.headers.join("\n");
                c.hosts = c.saved.hosts.join("\n");
            }
            "proxy.response_mods" => {
                self.mods.draft = self.mods.saved.clone();
                self.mods.armed = false;
            }
            "proxy.logging" => {
                let l = &mut self.logging;
                l.draft = l.saved.clone();
                l.extensions = l.saved.static_extensions.join(", ");
            }
            "proxy.listeners" => self.listeners.draft = self.listeners.saved.clone(),
            _ => {}
        }
    }

    /// Whether the settings tab was shown (and so follows changes).
    pub(crate) fn loaded(&self) -> bool {
        self.loaded
    }
}

/// HTTP version and connection forcing: saved and being edited.
#[derive(Default)]
pub(crate) struct ConnectionUi {
    reply: Option<pb::ProxyConnection>,
    saved: pb::ProxyConnectionSettings,
    draft: pb::ProxyConnectionSettings,
}

impl ConnectionUi {
    fn dirty(&self) -> bool {
        self.reply.is_some() && self.draft != self.saved
    }

    /// Take the daemon's settings, keeping edits in progress.
    fn take(&mut self, r: pb::ProxyConnection) {
        let s = r.settings.unwrap_or_default();
        if !self.dirty() || self.draft == s {
            self.draft = s;
        }
        self.saved = s;
        self.reply = Some(r);
    }
}

/// PwnFox support: the daemon's answer (the switch saves at once).
#[derive(Default)]
pub(crate) struct PwnFoxUi {
    reply: Option<pb::PwnFox>,
}

impl PwnFoxUi {
    /// Whether it is on (unset means on).
    pub(crate) fn enabled(&self) -> Option<bool> {
        self.reply
            .as_ref()
            .map(|r| r.settings.and_then(|s| s.enabled).unwrap_or(true))
    }
}

/// Collaborator Everywhere: the daemon's answer and the headers and host globs
/// being edited (one per line). Saved whole with `SetCollabEverywhere`.
#[derive(Default)]
pub(crate) struct CollabEverywhereUi {
    reply: Option<pb::CollabEverywhere>,
    saved: pb::CollabEverywhereSettings,
    /// Trust headers to inject into, one per line.
    headers: String,
    /// Host globs to inject into, one per line (empty = every in-scope host).
    hosts: String,
}

/// A text area with one entry per line, blanks and surrounding space dropped.
fn one_per_line(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

impl CollabEverywhereUi {
    /// The draft as settings: one entry per non-blank line.
    fn draft(&self) -> pb::CollabEverywhereSettings {
        pb::CollabEverywhereSettings {
            headers: one_per_line(&self.headers),
            hosts: one_per_line(&self.hosts),
        }
    }

    fn dirty(&self) -> bool {
        self.reply.is_some() && self.draft() != self.saved
    }

    /// Take the daemon's settings, keeping edits in progress.
    fn take(&mut self, r: pb::CollabEverywhere) {
        let s = r.settings.clone().unwrap_or_default();
        if !self.dirty() || self.draft() == s {
            self.headers = s.headers.join("\n");
            self.hosts = s.hosts.join("\n");
        }
        self.saved = s;
        self.reply = Some(r);
    }
}

/// The sections of the defaults file, with their labels.
pub(crate) const DEFAULT_SECTIONS: [(&str, &str); 8] = [
    ("interception", "Interception rules"),
    ("match_replace", "HTTP match and replace"),
    ("ws_match_replace", "WebSocket match and replace"),
    ("listeners", "Proxy listeners"),
    ("logging", "History logging"),
    ("response_mods", "Response modification"),
    ("connection", "HTTP version and connections"),
    ("suppress", "Findings suppression rules"),
];

/// The user's defaults for new projects: what the file holds and which
/// sections Save or Clear act on.
pub(crate) struct DefaultsUi {
    reply: Option<pb::ProjectDefaults>,
    /// Ticked sections, in [`DEFAULT_SECTIONS`] order.
    picked: [bool; DEFAULT_SECTIONS.len()],
    /// Clear was pressed once: the next click clears.
    clear_armed: bool,
}

impl Default for DefaultsUi {
    fn default() -> Self {
        Self {
            reply: None,
            picked: [true; DEFAULT_SECTIONS.len()],
            clear_armed: false,
        }
    }
}

impl DefaultsUi {
    /// The ticked sections to send: empty when all are ticked (the daemon
    /// reads that as every section), `None` when none is.
    pub(crate) fn sections(&self) -> Option<Vec<String>> {
        if self.picked.iter().all(|p| *p) {
            return Some(Vec::new());
        }
        let s: Vec<String> = DEFAULT_SECTIONS
            .iter()
            .zip(self.picked)
            .filter(|(_, p)| *p)
            .map(|((id, _), _)| id.to_string())
            .collect();
        (!s.is_empty()).then_some(s)
    }
}

/// `5 min ago` style ages.
fn ago(ms: i64) -> String {
    let s = (crate::state::now_ms() - ms).max(0) / 1000;
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

/// Response modification: saved and being edited, saved whole with
/// `SetResponseMods`.
#[derive(Default)]
pub(crate) struct ModsUi {
    reply: Option<pb::ResponseMods>,
    saved: Vec<pb::ResponseMod>,
    draft: Vec<pb::ResponseMod>,
    /// Save was pressed with a risky toggle newly on: the next click
    /// confirms it.
    armed: bool,
}

impl ModsUi {
    fn dirty(&self) -> bool {
        self.reply.is_some() && self.draft != self.saved
    }

    /// Take the daemon's settings, keeping edits in progress.
    fn take(&mut self, r: pb::ResponseMods) {
        if !self.dirty() || self.draft == r.mods {
            self.draft = r.mods.clone();
            self.armed = false;
        }
        self.saved = r.mods.clone();
        self.reply = Some(r);
    }

    /// Risky toggles the draft switches on that are off in the daemon:
    /// saving them needs a confirmation.
    pub(crate) fn needs_confirm(&self) -> Vec<&pb::ResponseModInfo> {
        let on = |rows: &[pb::ResponseMod], id: &str| rows.iter().any(|m| m.id == id && m.enabled);
        self.reply
            .iter()
            .flat_map(|r| &r.catalogue)
            .filter(|i| i.risky && on(&self.draft, &i.id) && !on(&self.saved, &i.id))
            .collect()
    }
}

/// History logging: saved and being edited, saved whole with
/// `SetProxyLogging`.
#[derive(Default)]
pub(crate) struct LoggingUi {
    reply: Option<pb::ProxyLogging>,
    saved: pb::ProxyLoggingSettings,
    draft: pb::ProxyLoggingSettings,
    /// The extensions as typed, comma-separated.
    extensions: String,
    /// The project's "hide refused" default was applied to History since
    /// connecting.
    hide_applied: bool,
}

/// Extensions typed as `png, .SVG  woff2` → `["png", "SVG", "woff2"]`
/// (the daemon lower-cases and checks them).
pub(crate) fn parse_extensions(text: &str) -> Vec<String> {
    text.split([',', ' ', '\t', '\n'])
        .map(|e| e.trim().trim_start_matches('.'))
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        .collect()
}

impl LoggingUi {
    fn draft_with_extensions(&self) -> pb::ProxyLoggingSettings {
        let mut d = self.draft.clone();
        d.static_extensions = parse_extensions(&self.extensions);
        d
    }

    fn dirty(&self) -> bool {
        self.reply.is_some() && self.draft_with_extensions() != self.saved
    }

    /// Take the daemon's settings, keeping edits in progress.
    fn take(&mut self, r: pb::ProxyLogging) {
        let editing = self.dirty();
        let s = r.settings.clone().unwrap_or_default();
        if !editing {
            self.draft = s.clone();
            self.extensions = s.static_extensions.join(", ");
        } else {
            // Pausing is not an edit: follow it.
            self.draft.paused = s.paused;
        }
        self.saved = s;
        self.reply = Some(r);
    }
}

/// The listener table: saved and being edited, saved whole with
/// `SetProxyListeners`.
#[derive(Default)]
pub(crate) struct ListenersUi {
    saved: Vec<pb::ProxyListener>,
    draft: Vec<pb::ProxyListener>,
    /// The unnamed listener `Start proxy` started, while it runs.
    adhoc: String,
    /// The unnamed listeners people started for themselves.
    people: Vec<pb::PersonListener>,
}

impl ListenersUi {
    fn dirty(&self) -> bool {
        // `running` is the daemon's, not an edit.
        self.draft.len() != self.saved.len()
            || self
                .draft
                .iter()
                .zip(&self.saved)
                .any(|(a, b)| !same_row(a, b))
    }

    /// Take the daemon's table, keeping edits in progress.
    fn take(&mut self, l: pb::ProxyListeners) {
        let editing = self.dirty();
        self.adhoc = l.adhoc_listen;
        self.people = l.people;
        if !editing {
            self.draft = l.listeners.clone();
        } else {
            // Keep the edits; refresh what runs.
            for d in &mut self.draft {
                d.running = l
                    .listeners
                    .iter()
                    .find(|r| r.name == d.name)
                    .map(|r| r.running.clone())
                    .unwrap_or_default();
            }
        }
        self.saved = l.listeners;
    }
}

fn same_row(a: &pb::ProxyListener, b: &pb::ProxyListener) -> bool {
    a.name == b.name
        && a.listen == b.listen
        && a.allow_remote == b.allow_remote
        && a.start_with_daemon == b.start_with_daemon
        && a.http1_only == b.http1_only
        && a.person == b.person
        && a.ca_page.unwrap_or(true) == b.ca_page.unwrap_or(true)
}

/// A new row: a free name and the next port after the table's highest.
pub(crate) fn new_listener(rows: &[pb::ProxyListener]) -> pb::ProxyListener {
    let name = (1..)
        .map(|i| format!("listener-{i}"))
        .find(|n| rows.iter().all(|r| &r.name != n))
        .unwrap_or_default();
    let port = rows
        .iter()
        .filter_map(|r| r.listen.parse::<std::net::SocketAddr>().ok())
        .map(|a| a.port())
        .filter(|p| *p != 0)
        .max()
        .map_or(8080, |p| p.saturating_add(1));
    pb::ProxyListener {
        name,
        listen: format!("127.0.0.1:{port}"),
        allow_remote: false,
        start_with_daemon: true,
        http1_only: false,
        ca_page: Some(true),
        person: String::new(),
        running: String::new(),
    }
}

/// The CA section: what the CA is, and the paths typed for export and import.
#[derive(Default)]
pub(crate) struct CaUi {
    info: Option<pb::CaInfo>,
    /// The CA changed since this app last launched a browser.
    relaunch: bool,
    export_cert: String,
    export_key: String,
    import_cert: String,
    import_key: String,
    /// Regenerate was clicked once; the second click does it.
    regen_armed: bool,
    /// The same for the export with the private key.
    export_armed: bool,
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

impl ProxySettingsUi {
    fn dirty(&self) -> bool {
        self.draft != self.saved
    }

    /// A new connection: read the logging settings afresh and apply the
    /// History default again.
    pub(crate) fn logging_reset(&mut self) {
        self.logging = LoggingUi::default();
    }

    /// History logging is paused in the daemon.
    pub(crate) fn recording_paused(&self) -> bool {
        self.logging.reply.is_some() && self.logging.saved.paused
    }

    /// The saved logging settings with recording paused or not, once the
    /// daemon has sent them.
    pub(crate) fn logging_with_paused(&self, paused: bool) -> Option<pb::ProxyLoggingSettings> {
        self.logging.reply.as_ref()?;
        let mut s = self.logging.saved.clone();
        s.paused = paused;
        Some(s)
    }
}

/// What a row's buttons asked for.
enum RowAction {
    Up(usize),
    Down(usize),
    Remove(usize),
}

fn table_ui(ui: &mut egui::Ui, id: &str, rows: &mut Vec<pb::InterceptRule>, response: bool) {
    let mut action = None;
    let row_h = crate::panes::z(22.0);
    egui::Grid::new(id)
        .num_columns(7)
        .spacing([crate::panes::z(8.0), crate::panes::z(4.0)])
        .min_row_height(row_h)
        .striped(true)
        .show(ui, |ui| {
            ui.label(RichText::new("On").strong());
            ui.label(RichText::new("Join").strong());
            ui.label(RichText::new("Match type").strong());
            ui.label(RichText::new("Relationship").strong());
            ui.label(RichText::new("Condition").strong());
            ui.label("");
            ui.end_row();
            let n = rows.len();
            for (i, r) in rows.iter_mut().enumerate() {
                ui.checkbox(&mut r.enabled, "");
                if i == 0 {
                    ui.label("");
                } else {
                    let or = r.join == "or";
                    egui::ComboBox::from_id_salt((id, "join", i))
                        .width(crate::panes::z(56.0))
                        .selected_text(if or { "Or" } else { "And" })
                        .show_ui(ui, |ui| {
                            if ui.selectable_label(!or, "And").clicked() {
                                r.join = "and".into();
                            }
                            if ui.selectable_label(or, "Or").clicked() {
                                r.join = "or".into();
                            }
                        });
                }
                egui::ComboBox::from_id_salt((id, "field", i))
                    .width(crate::panes::z(170.0))
                    .selected_text(field_label(&r.field))
                    .show_ui(ui, |ui| {
                        for (f, label) in fields_for(response) {
                            if ui.selectable_label(r.field == f, label).clicked() {
                                r.field = f.into();
                                if is_flag(f) {
                                    r.condition.clear();
                                }
                            }
                        }
                    });
                let flag = is_flag(&r.field);
                let (yes, no) = if flag {
                    ("Is true", "Is false")
                } else {
                    ("Matches", "Does not match")
                };
                egui::ComboBox::from_id_salt((id, "rel", i))
                    .width(crate::panes::z(120.0))
                    .selected_text(if r.negate { no } else { yes })
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(!r.negate, yes).clicked() {
                            r.negate = false;
                        }
                        if ui.selectable_label(r.negate, no).clicked() {
                            r.negate = true;
                        }
                    });
                ui.add_enabled(
                    !flag,
                    egui::TextEdit::singleline(&mut r.condition)
                        .id_salt((id, "cond", i))
                        .desired_width(crate::panes::z(320.0))
                        .font(crate::fonts::code(13.0))
                        .hint_text(if flag {
                            "(no condition)"
                        } else {
                            "regular expression, case-insensitive"
                        }),
                );
                ui.horizontal(|ui| {
                    if ui.add_enabled(i > 0, egui::Button::new("↑")).clicked() {
                        action = Some(RowAction::Up(i));
                    }
                    if ui.add_enabled(i + 1 < n, egui::Button::new("↓")).clicked() {
                        action = Some(RowAction::Down(i));
                    }
                    if ui.button("✕").on_hover_text("Remove the row").clicked() {
                        action = Some(RowAction::Remove(i));
                    }
                });
                ui.end_row();
            }
        });
    match action {
        Some(RowAction::Up(i)) => rows.swap(i, i - 1),
        Some(RowAction::Down(i)) => rows.swap(i, i + 1),
        Some(RowAction::Remove(i)) => {
            rows.remove(i);
        }
        None => {}
    }
    if ui.button("+ Add row").clicked() {
        let mut row = new_row(response);
        if rows.is_empty() {
            row.join = "and".into();
        }
        rows.push(row);
    }
}

impl App {
    pub(super) fn proxy_settings_reply(&mut self, r: Reply) {
        if let Reply::ProxyLogging(l) = r {
            let hide = l.settings.as_ref().is_some_and(|s| s.hide_refused);
            let lg = &mut self.proxy_settings.logging;
            lg.take(*l);
            if !lg.hide_applied {
                lg.hide_applied = true;
                if hide && !self.config.hide_out_of_scope {
                    self.config.hide_out_of_scope = true;
                    self.apply_filter();
                }
            }
            return;
        }
        if let Reply::ProxyListeners(l) = r {
            self.proxy_settings.listeners.take(l);
            return;
        }
        if let Reply::ResponseMods(m) = r {
            self.proxy_settings.mods.take(m);
            return;
        }
        if let Reply::ProxyConnection(c) = r {
            self.proxy_settings.connection.take(c);
            return;
        }
        if let Reply::PwnFox(p) = r {
            self.proxy_settings.pwnfox.reply = Some(p);
            return;
        }
        if let Reply::CollabEverywhere(c) = r {
            self.proxy_settings.collab.take(c);
            return;
        }
        if let Reply::ProjectDefaults(d) = r {
            let u = &mut self.proxy_settings.user_defaults;
            u.reply = Some(d);
            u.clear_armed = false;
            return;
        }
        if let Reply::CaInfo(i, changed) = r {
            let ca = &mut self.proxy_settings.ca;
            ca.info = Some(*i);
            ca.relaunch |= changed;
            ca.regen_armed = false;
            return;
        }
        if let Reply::InterceptRules(r) = r {
            let s = &mut self.proxy_settings;
            let rules = r.rules.unwrap_or_default();
            // Keep edits in progress when another client changed the rules.
            let editing = s.dirty();
            s.saved = rules.clone();
            s.defaults = r.default_rules.unwrap_or_default();
            s.is_default = r.defaults;
            if !editing || s.draft == rules {
                s.draft = rules;
            }
            s.loaded = true;
        }
    }

    /// The rules changed elsewhere: read them again if shown.
    pub(super) fn intercept_rules_changed(&mut self) {
        if self.proxy_settings.loaded {
            self.backend.intercept_rules();
        }
    }

    /// The listener table changed or a listener started or stopped.
    pub(super) fn proxy_listeners_changed(&mut self) {
        if self.proxy_settings.loaded {
            self.backend.proxy_listeners();
        }
    }

    /// The response modification settings changed: read them again if shown.
    pub(super) fn response_mods_changed(&mut self) {
        if self.proxy_settings.loaded {
            self.backend.response_mods();
        }
    }

    /// The CA was imported or regenerated (here or by another client).
    pub(super) fn ca_changed(&mut self) {
        self.proxy_settings.ca.relaunch = true;
        if self.proxy_settings.loaded {
            self.backend.ca_info();
        }
    }

    pub(super) fn proxy_settings_pane(&mut self, ui: &mut egui::Ui) {
        if !self.proxy_settings.loaded && self.backend.is_connected() {
            self.proxy_settings.loaded = true;
            self.backend.intercept_rules();
            self.backend.ca_info();
            self.backend.proxy_listeners();
            self.backend.response_mods();
            self.backend.proxy_connection();
            self.backend.pwnfox();
            self.backend.collab_everywhere();
            self.backend.project_defaults();
        }
        let dirty = self.proxy_settings.dirty();
        ui.horizontal(|ui| {
            if ui.add_enabled(dirty, egui::Button::new("Save")).clicked() {
                self.backend
                    .set_intercept_rules(self.proxy_settings.draft.clone());
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                self.proxy_settings.draft = self.proxy_settings.saved.clone();
            }
            if ui
                .button("Defaults")
                .on_hover_text("Put the default rule tables in the editor (Save to keep them)")
                .clicked()
            {
                let kept = self.proxy_settings.draft.clone();
                let d = &mut self.proxy_settings.draft;
                *d = self.proxy_settings.defaults.clone();
                d.on_start = kept.on_start;
                d.update_content_length = kept.update_content_length;
                d.fix_newlines = kept.fix_newlines;
            }
            if ui.button("Refresh").clicked() {
                self.backend.intercept_rules();
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            } else if self.proxy_settings.is_default {
                ui.label(RichText::new("default rules").weak());
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                let d = &mut self.proxy_settings.draft;
                ui.heading("Interception");
                ui.label(
                    RichText::new(
                        "When intercept is on, a message is held if its table says so (and the \
                         Intercept tab's filter, when set, matches). Rows are read in order; And \
                         binds tighter than Or. A table with no enabled row holds everything. \
                         Conditions are case-insensitive regular expressions.",
                    )
                    .weak(),
                );
                ui.add_space(crate::panes::z(6.0));
                ui.label(RichText::new("Intercept requests").strong());
                table_ui(ui, "icpt-req-rules", &mut d.request, false);
                ui.label(RichText::new(format!("Holds: {}", describe(&d.request))).weak());
                ui.add_space(crate::panes::z(10.0));
                ui.label(RichText::new("Intercept responses").strong());
                ui.label(
                    RichText::new("Only when \"Hold responses\" is ticked on the Intercept tab.")
                        .weak(),
                );
                table_ui(ui, "icpt-resp-rules", &mut d.response, true);
                ui.label(RichText::new(format!("Holds: {}", describe(&d.response))).weak());
                ui.add_space(crate::panes::z(10.0));
                ui.label(RichText::new("When the daemon starts").strong());
                let restore = d.on_start == "restore";
                if ui.radio(!restore, "Intercept is off").clicked() {
                    d.on_start = "off".into();
                }
                if ui
                    .radio(
                        restore,
                        "Restore the intercept settings last set (on or off)",
                    )
                    .clicked()
                {
                    d.on_start = "restore".into();
                }
                ui.add_space(crate::panes::z(10.0));
                ui.label(RichText::new("Edited messages in the queue").strong());
                edit_switch(
                    ui,
                    &mut d.update_content_length,
                    "Update Content-Length",
                    "When an edited message is forwarded and its body length changed, set \
                     Content-Length to it (not for Transfer-Encoding bodies). Switch off to send \
                     a wrong length on purpose.",
                );
                edit_switch(
                    ui,
                    &mut d.fix_newlines,
                    "Fix missing or stray newlines at the end of a request",
                    "Add the empty line a hand-edited head lacks, and drop CR/LF left as the \
                     whole body of a request that declares none.",
                );
                ui.add_space(crate::panes::z(14.0));
                self.logging_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.mods_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.connection_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.pwnfox_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.collab_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.panes_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.pipes_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.listeners_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.ca_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.network_section(ui);
                ui.add_space(crate::panes::z(14.0));
                self.user_defaults_section(ui);
            });
    }

    fn user_defaults_section(&mut self, ui: &mut egui::Ui) {
        let u = &mut self.proxy_settings.user_defaults;
        ui.heading("Defaults for new projects");
        ui.label(
            RichText::new(
                "Save this project's settings as the defaults `oxytalon init` copies into \
                 every new project (each project then keeps its own copy). Saved settings are \
                 those stored in the daemon: save the sections above first. Risky response \
                 modifications and a paused recording are not carried over.",
            )
            .weak(),
        );
        let Some(reply) = u.reply.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        ui.label(if reply.path.is_empty() {
            RichText::new(
                "The daemon has no place for a defaults file (set OXYTALON_DEFAULTS or HOME).",
            )
            .color(super::AMBER)
        } else if reply.exists {
            let when = if reply.saved_ms > 0 {
                format!(", saved {}", ago(reply.saved_ms))
            } else {
                String::new()
            };
            RichText::new(format!("File: {}{when}", reply.path))
        } else {
            RichText::new(format!(
                "No defaults yet (the file would be {}).",
                reply.path
            ))
            .weak()
        });
        ui.horizontal_wrapped(|ui| {
            for ((id, label), picked) in DEFAULT_SECTIONS.iter().zip(u.picked.iter_mut()) {
                let held = reply.sections.iter().any(|s| s == id);
                let mut text = RichText::new(*label);
                if held {
                    text = text.strong();
                }
                ui.checkbox(picked, text).on_hover_text(if held {
                    "In the defaults file"
                } else {
                    "Not in the defaults file"
                });
            }
        });
        let sections = u.sections();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    sections.is_some() && !reply.path.is_empty(),
                    egui::Button::new("Save as defaults"),
                )
                .on_hover_text(
                    "Write the ticked sections of this project's settings to the defaults file",
                )
                .clicked()
            {
                u.clear_armed = false;
                self.backend
                    .save_project_defaults(sections.clone().unwrap_or_default());
            }
            let clear = if u.clear_armed {
                "Click again to clear"
            } else {
                "Clear"
            };
            if ui
                .add_enabled(sections.is_some() && reply.exists, egui::Button::new(clear))
                .on_hover_text(
                    "Remove the ticked sections from the defaults file (all ticked: the file goes)",
                )
                .clicked()
            {
                if u.clear_armed {
                    u.clear_armed = false;
                    self.backend
                        .clear_project_defaults(sections.clone().unwrap_or_default());
                } else {
                    u.clear_armed = true;
                }
            }
            if ui.button("Refresh").clicked() {
                self.backend.project_defaults();
            }
        });
        for n in &reply.notes {
            ui.label(RichText::new(n).color(super::AMBER));
        }
    }

    fn logging_section(&mut self, ui: &mut egui::Ui) {
        let lg = &mut self.proxy_settings.logging;
        ui.heading("History logging");
        ui.label(
            RichText::new(
                "What the proxy records in History. The tools' own requests (Replay, scans, \
                 jobs) are always recorded. Out-of-scope requests are refused either way.",
            )
            .weak(),
        );
        let Some(reply) = lg.reply.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        ui.horizontal(|ui| {
            if lg.saved.paused {
                ui.label(RichText::new("● recording paused").color(super::AMBER));
                if ui
                    .button("Resume recording")
                    .on_hover_text("Store proxied traffic in History again")
                    .clicked()
                {
                    let mut s = lg.saved.clone();
                    s.paused = false;
                    self.backend.set_proxy_logging(s);
                }
            } else {
                ui.label(RichText::new("● recording").color(super::GREEN));
                if ui
                    .button("Pause recording")
                    .on_hover_text(
                        "The proxy keeps forwarding; nothing is stored until you resume (audited)",
                    )
                    .clicked()
                {
                    let mut s = lg.saved.clone();
                    s.paused = true;
                    self.backend.set_proxy_logging(s);
                }
            }
        });
        let d = &mut lg.draft;
        ui.checkbox(
            &mut d.record_refused,
            "Record refused (out-of-scope) requests",
        )
        .on_hover_text("Off: they are still refused, and counted instead of stored");
        ui.checkbox(
            &mut d.hide_refused,
            "Hide refused requests in History by default",
        )
        .on_hover_text(
            "Ticks History's \"Hide out of scope\" when a client connects; nothing is deleted",
        );
        ui.horizontal(|ui| {
            ui.label("Static assets");
            for (v, label, hover) in [
                ("record", "Record", "Record them like any other request"),
                (
                    "heads",
                    "Without bodies",
                    "Record the request and response heads, not the bodies",
                ),
                ("skip", "Don't record", "Count them, store nothing"),
            ] {
                let on = d.static_assets == v || (v == "record" && d.static_assets.is_empty());
                if ui.radio(on, label).on_hover_text(hover).clicked() {
                    d.static_assets = v.into();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Extensions");
            ui.add(
                egui::TextEdit::singleline(&mut lg.extensions)
                    .desired_width(crate::panes::z(420.0)),
            )
            .on_hover_text(
                "A path ending in one of these, or a response typed image, font, audio, video \
                 or CSS, is a static asset. Scripts are left out by default: JS Miner reads them.",
            );
        });
        ui.horizontal(|ui| {
            ui.label("Body bytes kept");
            let mut kib = lg.draft.capture_limit.unwrap_or(10 * 1024 * 1024) / 1024;
            if ui
                .add(
                    egui::DragValue::new(&mut kib)
                        .range(0..=64 * 1024)
                        .suffix(" KiB"),
                )
                .on_hover_text("Of each body; the rest is forwarded, not stored (at most 64 MiB)")
                .changed()
            {
                lg.draft.capture_limit = Some(kib * 1024);
            }
        });
        let n = reply.not_recorded_paused + reply.not_recorded_refused + reply.not_recorded_static;
        if n > 0 {
            ui.label(
                RichText::new(format!(
                    "Not recorded since the daemon started: {} while paused, {} refused, {} static assets",
                    reply.not_recorded_paused, reply.not_recorded_refused, reply.not_recorded_static
                ))
                .weak(),
            );
        }
        let dirty = lg.dirty();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(dirty, egui::Button::new("Save logging"))
                .clicked()
            {
                self.backend.set_proxy_logging(lg.draft_with_extensions());
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                lg.draft = lg.saved.clone();
                lg.extensions = lg.saved.static_extensions.join(", ");
            }
            if ui
                .button("Defaults")
                .on_hover_text("Put the defaults in the editor (Save to keep them)")
                .clicked()
                && let Some(def) = reply.defaults.clone()
            {
                let paused = lg.draft.paused;
                lg.extensions = def.static_extensions.join(", ");
                lg.draft = def;
                lg.draft.paused = paused;
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Reindex decoded bodies").clicked() {
                self.backend.reindex_flows();
            }
            ui.label(
                RichText::new(
                    "Decode the bodies of flows recorded before decoded search (gzip, br, \
                     chunked), so body search finds words in them.",
                )
                .weak(),
            );
        });
    }

    fn mods_section(&mut self, ui: &mut egui::Ui) {
        let m = &mut self.proxy_settings.mods;
        ui.heading("Response modification");
        ui.label(
            RichText::new(
                "Changes made to responses on their way to the browser. Each is off until \
                 ticked; the HTML ones apply to HTML responses, Remove Secure to any response \
                 setting cookies. A filter (flow query) narrows where one applies. History \
                 keeps the response as the server sent it.",
            )
            .weak(),
        );
        let Some(reply) = m.reply.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        egui::Grid::new("response-mods")
            .num_columns(3)
            .spacing([crate::panes::z(8.0), crate::panes::z(4.0)])
            .min_row_height(crate::panes::z(22.0))
            .striped(true)
            .show(ui, |ui| {
                ui.label(RichText::new("On").strong());
                ui.label(RichText::new("Change").strong());
                ui.label(RichText::new("Only where (flow query)").strong());
                ui.end_row();
                for info in &reply.catalogue {
                    let Some(row) = m.draft.iter_mut().find(|r| r.id == info.id) else {
                        continue;
                    };
                    ui.checkbox(&mut row.enabled, "");
                    let mut title = RichText::new(&info.title);
                    if info.risky {
                        title = title.color(super::AMBER);
                    }
                    let label = ui.label(title).on_hover_text(&info.description);
                    if info.risky {
                        label.on_hover_text("Risky: switching it on asks for a confirmation");
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut row.filter)
                            .hint_text("every response it fits")
                            .desired_width(crate::panes::z(320.0)),
                    );
                    ui.end_row();
                }
            });
        let dirty = m.dirty();
        let risky: Vec<pb::ResponseModInfo> = m.needs_confirm().into_iter().cloned().collect();
        if !dirty {
            m.armed = false;
        }
        if m.armed && !risky.is_empty() {
            let what = risky
                .iter()
                .map(|i| format!("{}: {}", i.title, i.description))
                .collect::<Vec<_>>()
                .join("\n");
            ui.label(RichText::new(format!("Confirm switching on:\n{what}")).color(super::AMBER));
        }
        let save_label = if m.armed && !risky.is_empty() {
            "Confirm and save"
        } else {
            "Save response changes"
        };
        let mut save = None;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(dirty, egui::Button::new(save_label))
                .clicked()
            {
                if risky.is_empty() {
                    save = Some(false);
                } else if m.armed {
                    save = Some(true);
                } else {
                    m.armed = true;
                }
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                m.draft = m.saved.clone();
                m.armed = false;
            }
            if ui
                .button("All off")
                .on_hover_text("Switch every change off and clear the filters (Save to keep it)")
                .clicked()
            {
                for r in &mut m.draft {
                    r.enabled = false;
                    r.filter.clear();
                }
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            }
        });
        if let Some(confirm) = save {
            m.armed = false;
            let draft = m.draft.clone();
            self.backend.set_response_mods(draft, confirm);
        }
    }

    fn connection_section(&mut self, ui: &mut egui::Ui) {
        let c = &mut self.proxy_settings.connection;
        ui.heading("HTTP version and connections");
        ui.label(
            RichText::new(
                "For HTTP/1.x traffic (HTTP/2 is never changed). HTTP/1.0 sends a chunked body \
                 with Content-Length and ends the connection after the message; Connection: \
                 close ends it on that side only. History keeps what the client sent.",
            )
            .weak(),
        );
        if c.reply.is_none() {
            ui.label(RichText::new("loading…").weak());
            return;
        }
        let d = &mut c.draft;
        ui.checkbox(
            &mut d.http10_requests,
            "Use HTTP/1.0 in requests to the server",
        )
        .on_hover_text("Downgrade the request line and drop keep-alive upstream");
        ui.checkbox(
            &mut d.http10_responses,
            "Use HTTP/1.0 in responses to the client",
        );
        ui.checkbox(&mut d.close_requests, "Set Connection: close on requests");
        ui.checkbox(&mut d.close_responses, "Set Connection: close on responses");
        let dirty = c.dirty();
        let mut save = false;
        ui.horizontal(|ui| {
            save = ui
                .add_enabled(dirty, egui::Button::new("Save connection settings"))
                .clicked();
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                c.draft = c.saved;
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            }
        });
        if save {
            let draft = c.draft;
            self.backend.set_proxy_connection(draft);
        }
    }

    fn pwnfox_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("PwnFox containers");
        ui.label(
            RichText::new(
                "The PwnFox Firefox extension adds X-PwnFox-Color (newer builds: X-PwnFoxy-Color) to every request a \
                 container tab sends. When on, the proxy removes the header and History highlights the \
                 flow with the container's colour (turquoise as cyan, purple as magenta), so \
                 each account you browse as keeps its colour. A highlight you set wins.",
            )
            .weak(),
        );
        let Some(on) = self.proxy_settings.pwnfox.enabled() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        let mut want = on;
        ui.checkbox(
            &mut want,
            "Remove the PwnFox header and highlight flows by container colour",
        );
        if want != on {
            self.backend.set_pwnfox(want);
        }
    }

    fn collab_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Collaborator Everywhere");
        ui.label(
            RichText::new(
                "When the Collaborator Everywhere module is on, the proxy adds a unique OAST \
                 payload to the trust headers below of every in-scope request you browse, so a \
                 blind SSRF or header-trust bug calls back out of band. Turn the module on under \
                 Project > Modules and configure OAST under Collaborator; the header is only \
                 added when the message has none of that name. Leave the hosts empty to inject \
                 into every in-scope host, or list host globs (name, *.domain, *) to narrow it.",
            )
            .weak(),
        );
        let c = &mut self.proxy_settings.collab;
        let Some(reply) = c.reply.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        if reply.is_default {
            ui.label(RichText::new("Using the default trust headers.").weak());
        }
        ui.add_space(crate::panes::z(4.0));
        ui.label(RichText::new("Trust headers (one per line)").strong());
        ui.add(
            egui::TextEdit::multiline(&mut c.headers)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .hint_text("X-Forwarded-Host"),
        );
        ui.add_space(crate::panes::z(4.0));
        ui.label(RichText::new("Hosts to inject into (one per line)").strong());
        ui.add(
            egui::TextEdit::multiline(&mut c.hosts)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text("empty = every in-scope host"),
        );
        if c.headers.trim().is_empty() {
            ui.label(RichText::new("No headers: nothing is injected.").color(super::AMBER));
        }
        let dirty = c.dirty();
        let mut save = false;
        ui.horizontal(|ui| {
            save = ui.add_enabled(dirty, egui::Button::new("Save")).clicked();
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                c.headers = c.saved.headers.join("\n");
                c.hosts = c.saved.hosts.join("\n");
            }
            if ui
                .button("Defaults")
                .on_hover_text("Put the default trust headers in the editor (Save to keep them)")
                .clicked()
            {
                c.headers = reply.default_headers.join("\n");
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            }
        });
        if save {
            let d = c.draft();
            self.backend.set_collab_everywhere(d.headers, d.hosts);
        }
    }

    fn listeners_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Proxy listeners");
        self.quick_proxy(ui);
        ui.add_space(crate::panes::z(6.0));
        let l = &mut self.proxy_settings.listeners;
        ui.label(
            RichText::new(
                "Saved listeners, on the daemon's machine. Those marked to start with the daemon \
                 start when it does. An address that is not loopback needs Remote. HTTP/1.1 only \
                 stops offering clients HTTP/2. Saving restarts a running listener whose row \
                 changed and stops one whose row is removed.",
            )
            .weak(),
        );
        let mut remove = None;
        let mut run: Option<(String, bool)> = None;
        egui::Grid::new("proxy-listeners")
            .num_columns(9)
            .striped(true)
            .show(ui, |ui| {
                for h in ["Name", "Address", "Person", "Remote", "With daemon", "HTTP/1.1 only", "CA page", "State", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for (i, row) in l.draft.iter_mut().enumerate() {
                    let saved = l.saved.iter().find(|s| s.name == row.name);
                    ui.add(egui::TextEdit::singleline(&mut row.name).desired_width(crate::panes::z(120.0)));
                    ui.add(egui::TextEdit::singleline(&mut row.listen).desired_width(crate::panes::z(170.0)));
                    ui.add(
                        egui::TextEdit::singleline(&mut row.person)
                            .desired_width(crate::panes::z(90.0))
                            .hint_text("shared"),
                    )
                    .on_hover_text(
                        "Whose listener it is, by the name in the project's list of accounts. \
                         Traffic through it is recorded under that name.",
                    );
                    ui.checkbox(&mut row.allow_remote, "")
                        .on_hover_text("Accept clients from other machines (needed for an address that is not loopback)");
                    ui.checkbox(&mut row.start_with_daemon, "")
                        .on_hover_text("Start this listener when the daemon starts");
                    ui.checkbox(&mut row.http1_only, "")
                        .on_hover_text("Offer clients only HTTP/1.1 in TLS (no HTTP/2)");
                    let mut page = row.ca_page.unwrap_or(true);
                    if ui
                        .checkbox(&mut page, "")
                        .on_hover_text("Serve the CA download page (http://oxytalon/) to browsers on this machine")
                        .changed()
                    {
                        row.ca_page = Some(page);
                    }
                    if row.running.is_empty() {
                        ui.label(RichText::new("stopped").weak());
                    } else {
                        ui.label(RichText::new(format!("● {}", row.running)).color(super::GREEN));
                    }
                    ui.horizontal(|ui| {
                        // Start and stop act on the saved row.
                        if let Some(s) = saved {
                            if s.running.is_empty() {
                                if ui.button("Start").clicked() {
                                    run = Some((s.name.clone(), true));
                                }
                            } else if ui.button("Stop").clicked() {
                                run = Some((s.name.clone(), false));
                            }
                        }
                        if ui.button("✕").on_hover_text("Remove (Save to keep)").clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            l.draft.remove(i);
        }
        if let Some((name, start)) = run {
            self.backend.run_proxy_listener(name, start);
        }
        let dirty = l.dirty();
        ui.horizontal(|ui| {
            if ui.button("Add listener").clicked() {
                let row = new_listener(&l.draft);
                l.draft.push(row);
            }
            if ui
                .add_enabled(dirty, egui::Button::new("Save listeners"))
                .clicked()
            {
                self.backend.set_proxy_listeners(l.draft.clone());
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                l.draft = l.saved.clone();
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(super::AMBER));
            }
        });
    }

    /// Start an unsaved listener at once, or stop every listener: what
    /// the Project view used to offer.
    fn quick_proxy(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| match self.proxy.as_ref().filter(|p| p.running) {
            Some(p) => {
                ui.label(
                    RichText::new(format!("● listening on {}", super::listening(p)))
                        .color(super::GREEN),
                );
                if ui
                    .button("Stop proxy")
                    .on_hover_text(
                        "Stop your listeners that run, saved ones included; those of others stay",
                    )
                    .clicked()
                {
                    self.backend.stop_proxy();
                }
            }
            None => {
                ui.label(RichText::new("● stopped").weak());
                ui.label("Listen");
                ui.add(
                    egui::TextEdit::singleline(&mut self.listen_input)
                        .desired_width(crate::panes::z(180.0))
                        .hint_text("daemon default"),
                )
                .on_hover_text("Address on the daemon's machine; empty uses the daemon's default");
                if ui
                    .button("Start proxy")
                    .on_hover_text(
                        "Start a listener now without saving it; add a row below to keep one",
                    )
                    .clicked()
                {
                    self.backend
                        .start_proxy(self.listen_input.trim().to_string());
                }
            }
        });
        let adhoc = &self.proxy_settings.listeners.adhoc;
        if !adhoc.is_empty() {
            ui.label(RichText::new(format!("Unsaved listener running on {adhoc}")).weak());
        }
        for p in &self.proxy_settings.listeners.people {
            let text = format!("Unsaved listener of {} running on {}", p.person, p.listen);
            ui.label(RichText::new(text).weak());
        }
    }

    fn ca_section(&mut self, ui: &mut egui::Ui) {
        let ca = &mut self.proxy_settings.ca;
        if ca.export_cert.is_empty() {
            ca.export_cert = crate::config::default_export_path("oxytalon-ca.pem")
                .display()
                .to_string();
            ca.export_key = crate::config::default_export_path("oxytalon-ca.key.pem")
                .display()
                .to_string();
        }
        ui.heading("CA certificate");
        ui.label(
            RichText::new(
                "The proxy signs the certificates it shows clients with this project's CA. \
                 Only a person can export its key, import another CA or make a new one; each \
                 is recorded in the audit log by the certificate's SHA-256. A browser on this \
                 machine that uses the proxy can download the certificate from \
                 http://oxytalon/ (switch it off per listener).",
            )
            .weak(),
        );
        match &ca.info {
            Some(i) => {
                egui::Grid::new("ca-info").num_columns(2).show(ui, |ui| {
                    ui.label("Subject");
                    ui.label(&i.subject);
                    ui.end_row();
                    ui.label("SHA-256");
                    ui.label(RichText::new(hex(&i.sha256)).monospace());
                    ui.end_row();
                    ui.label("Valid");
                    ui.label(format!("{} to {}", i.not_before, i.not_after));
                    ui.end_row();
                    ui.label("Origin");
                    ui.label(if i.imported { "imported" } else { "generated" });
                    ui.end_row();
                });
            }
            None => {
                ui.label(RichText::new("loading…").weak());
            }
        }
        if ca.relaunch {
            ui.label(
                RichText::new(
                    "The CA changed: relaunch managed browsers (they trust the old leaf key) and \
                     give other clients the new CA certificate.",
                )
                .color(super::AMBER),
            );
        }
        let w = crate::panes::z(380.0);
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("Export the certificate").strong());
        ui.horizontal(|ui| {
            ui.label("Certificate");
            ui.add(egui::TextEdit::singleline(&mut self.ca_path_input).desired_width(w));
            if ui
                .button("Save PEM")
                .on_hover_text("Write the CA certificate (no key) to this file on this machine")
                .clicked()
                && !self.ca_path_input.trim().is_empty()
            {
                self.backend
                    .export_ca(std::path::PathBuf::from(self.ca_path_input.trim()));
            }
        });
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("Export with private key").strong());
        ui.horizontal(|ui| {
            ui.label("Certificate");
            ui.add(egui::TextEdit::singleline(&mut ca.export_cert).desired_width(w));
        });
        ui.horizontal(|ui| {
            ui.label("Key (PKCS#8)");
            ui.add(egui::TextEdit::singleline(&mut ca.export_key).desired_width(w));
            let label = if ca.export_armed {
                "Click again to export the key"
            } else {
                "Export…"
            };
            if ui
                .button(label)
                .on_hover_text(
                    "Who has the key can read and change the traffic of every browser that \
                     trusts this CA. Write the certificate and its private key to these files on this machine \
                     (the key file must not exist yet; it is created owner-only)",
                )
                .clicked()
                && !ca.export_cert.trim().is_empty()
                && !ca.export_key.trim().is_empty()
            {
                if ca.export_armed {
                    self.backend
                        .export_ca_key(ca.export_cert.trim().into(), ca.export_key.trim().into());
                }
                ca.export_armed = !ca.export_armed;
            }
            if ca.export_armed && ui.button("Cancel").clicked() {
                ca.export_armed = false;
            }
        });
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("Import a CA").strong());
        ui.horizontal(|ui| {
            ui.label("Certificate");
            ui.add(
                egui::TextEdit::singleline(&mut ca.import_cert)
                    .hint_text("PEM file")
                    .desired_width(w),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Key (PKCS#8)");
            ui.add(
                egui::TextEdit::singleline(&mut ca.import_key)
                    .hint_text("unencrypted \"BEGIN PRIVATE KEY\" file")
                    .desired_width(w),
            );
            let ready = !ca.import_cert.trim().is_empty() && !ca.import_key.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Import"))
                .on_hover_text(
                    "Use this CA instead of the project's own (read from this machine). The key \
                     must belong to the certificate, which must be a CA.",
                )
                .clicked()
            {
                self.backend
                    .import_ca(ca.import_cert.trim().into(), ca.import_key.trim().into());
            }
        });
        ui.add_space(crate::panes::z(6.0));
        ui.horizontal(|ui| {
            let label = if ca.regen_armed {
                "Click again to regenerate"
            } else {
                "Regenerate CA…"
            };
            if ui
                .button(label)
                .on_hover_text(
                    "Throw away the CA and the leaf key and make new ones. Clients that trusted \
                     the old CA must be given the new one.",
                )
                .clicked()
            {
                if ca.regen_armed {
                    self.backend.regenerate_ca();
                    ca.regen_armed = false;
                } else {
                    ca.regen_armed = true;
                }
            }
            if ca.regen_armed && ui.button("Cancel").clicked() {
                ca.regen_armed = false;
            }
        });
    }
}

/// A queue edit switch; unset means on.
fn edit_switch(ui: &mut egui::Ui, value: &mut Option<bool>, label: &str, hover: &str) {
    let mut on = value.unwrap_or(true);
    if ui.checkbox(&mut on, label).on_hover_text(hover).changed() {
        *value = Some(on);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_sections_send_all_as_empty_and_none_as_nothing() {
        let mut u = DefaultsUi::default();
        assert_eq!(u.sections(), Some(Vec::new()));
        u.picked = [false; DEFAULT_SECTIONS.len()];
        assert_eq!(u.sections(), None);
        u.picked[1] = true;
        u.picked[3] = true;
        assert_eq!(
            u.sections(),
            Some(vec!["match_replace".to_string(), "listeners".to_string()])
        );
    }

    fn row(join: &str, field: &str, negate: bool, cond: &str) -> pb::InterceptRule {
        pb::InterceptRule {
            enabled: true,
            join: join.into(),
            field: field.into(),
            negate,
            condition: cond.into(),
        }
    }

    #[test]
    fn typed_extensions_are_split_on_commas_and_spaces() {
        assert_eq!(
            parse_extensions(" png, .SVG  woff2,,"),
            ["png", "SVG", "woff2"]
        );
        assert!(parse_extensions(" , ").is_empty());
    }

    #[test]
    fn risky_response_mods_need_a_confirmation_and_edits_survive_a_refresh() {
        let info = |id: &str, risky| pb::ResponseModInfo {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            risky,
        };
        let row = |id: &str, enabled| pb::ResponseMod {
            id: id.into(),
            enabled,
            filter: String::new(),
        };
        let reply = |mods: Vec<pb::ResponseMod>| pb::ResponseMods {
            mods,
            catalogue: vec![info("remove-css", false), info("remove-js", true)],
            is_default: false,
        };
        let mut m = ModsUi::default();
        m.take(reply(vec![
            row("remove-css", false),
            row("remove-js", false),
        ]));
        assert!(!m.dirty() && m.needs_confirm().is_empty());
        m.draft[0].enabled = true;
        assert!(m.dirty() && m.needs_confirm().is_empty());
        m.draft[1].enabled = true;
        let ids: Vec<&str> = m.needs_confirm().iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["remove-js"]);
        // Another client's change keeps the edits.
        m.take(reply(vec![
            row("remove-css", false),
            row("remove-js", false),
        ]));
        assert!(m.draft[1].enabled);
        // Once saved on, it is no longer newly risky.
        m.take(reply(vec![row("remove-css", true), row("remove-js", true)]));
        assert!(!m.dirty() && m.needs_confirm().is_empty());
    }

    #[test]
    fn logging_edits_survive_a_refresh_and_pausing_is_followed() {
        let mut lg = LoggingUi::default();
        let settings = pb::ProxyLoggingSettings {
            record_refused: true,
            static_assets: "record".into(),
            static_extensions: vec!["png".into()],
            capture_limit: Some(1024),
            ..Default::default()
        };
        let reply = |s: &pb::ProxyLoggingSettings| pb::ProxyLogging {
            settings: Some(s.clone()),
            ..Default::default()
        };
        lg.take(reply(&settings));
        assert!(!lg.dirty());
        lg.extensions = "png, gif".into();
        assert!(lg.dirty());
        let mut paused = settings.clone();
        paused.paused = true;
        lg.take(reply(&paused));
        assert!(lg.dirty() && lg.draft.paused);
        assert_eq!(lg.draft_with_extensions().static_extensions, ["png", "gif"]);
    }

    #[test]
    fn connection_edits_survive_a_refresh() {
        let reply = |on: bool| pb::ProxyConnection {
            settings: Some(pb::ProxyConnectionSettings {
                close_requests: on,
                ..Default::default()
            }),
            is_default: !on,
        };
        let mut c = ConnectionUi::default();
        c.take(reply(false));
        assert!(!c.dirty());
        c.draft.http10_requests = true;
        assert!(c.dirty());
        // Another client switches close_requests on: the edit stays.
        c.take(reply(true));
        assert!(c.draft.http10_requests && !c.draft.close_requests);
        assert!(c.saved.close_requests);
        // Saved as edited: the draft follows.
        c.draft.close_requests = true;
        c.take(pb::ProxyConnection {
            settings: Some(c.draft),
            is_default: false,
        });
        assert!(!c.dirty());
    }

    #[test]
    fn new_listeners_get_a_free_name_and_the_next_port() {
        let first = new_listener(&[]);
        assert_eq!(
            (first.name.as_str(), first.listen.as_str()),
            ("listener-1", "127.0.0.1:8080")
        );
        assert!(first.start_with_daemon && !first.allow_remote && !first.http1_only);
        let second = new_listener(std::slice::from_ref(&first));
        assert_eq!(
            (second.name.as_str(), second.listen.as_str()),
            ("listener-2", "127.0.0.1:8081")
        );
    }

    #[test]
    fn listener_edits_survive_a_refresh_of_what_runs() {
        let mut l = ListenersUi::default();
        let row = new_listener(&[]);
        l.take(pb::ProxyListeners {
            listeners: vec![row.clone()],
            adhoc_listen: String::new(),
            people: Vec::new(),
        });
        assert!(!l.dirty());
        l.draft[0].http1_only = true;
        assert!(l.dirty());
        let mut running = row.clone();
        running.running = "127.0.0.1:8080".into();
        l.take(pb::ProxyListeners {
            listeners: vec![running],
            adhoc_listen: String::new(),
            people: Vec::new(),
        });
        assert!(l.dirty() && l.draft[0].http1_only);
        assert_eq!(l.draft[0].running, "127.0.0.1:8080");
    }

    #[test]
    fn tables_offer_their_own_fields() {
        let req: Vec<_> = fields_for(false).map(|f| f.0).collect();
        let resp: Vec<_> = fields_for(true).map(|f| f.0).collect();
        assert!(req.contains(&"param_name") && !req.contains(&"status"));
        assert!(resp.contains(&"was_intercepted") && !resp.contains(&"param_value"));
        assert!(is_flag("has_params") && !is_flag("url"));
        assert_eq!(field_label("file_extension"), "File extension");
        assert_eq!(field_label("unknown"), "unknown");
    }

    #[test]
    fn describes_a_table() {
        assert_eq!(describe(&[]), "every message");
        let rows = vec![
            row("and", "file_extension", true, "^(js|css)$"),
            row("or", "has_params", false, ""),
        ];
        assert_eq!(
            describe(&rows),
            "not file extension ~ /^(js|css)$/ or has parameters"
        );
        let mut off = rows.clone();
        off[0].enabled = false;
        off[1].enabled = false;
        assert_eq!(describe(&off), "every message");
    }
}
