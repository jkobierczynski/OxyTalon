//! Scope in the app: the three layers in the Project view, the working
//! scope edited in place, the "New engagement" dialog, "Check a URL", and
//! the scope actions offered on hosts in History and the Site map.
//!
//! Every change is one call: `SetWorkingScope` (narrows only; the daemon
//! intersects it with the engagement) or `NewEngagement` (the only way to
//! widen, from the dialog after an explicit confirmation). Advice for a
//! host comes from `CheckScope`, so the daemon decides, not the app.

use std::collections::HashMap;

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::{AMBER, App, GREEN, RED};
use crate::client::{ApiError, CheckFor, Reply, ScopeCheck};
use crate::scope::{self, Advice, RuleDraft, ScopeDraft};

/// A host's scope, as the daemon last judged it.
#[derive(Debug, Clone, PartialEq)]
pub enum HostScope {
    Checking,
    Done(Advice),
    /// The check failed (the name does not resolve...).
    Failed(String),
}

pub struct EngagementDialog {
    name: String,
    draft: ScopeDraft,
    /// The host this dialog was opened for.
    host: Option<String>,
    sending: bool,
}

#[derive(Default)]
pub struct ScopeUi {
    /// The working scope being edited.
    working: ScopeDraft,
    /// Edited since it was loaded from the daemon.
    pub(super) dirty: bool,
    check_url: String,
    check: Option<Result<ScopeCheck, String>>,
    /// The last failed scope change.
    error: Option<ApiError>,
    dialog: Option<EngagementDialog>,
    hosts: HashMap<(String, u16), HostScope>,
}

pub fn layer_color(advice: &Advice) -> Color32 {
    match advice {
        Advice::InScope => GREEN,
        Advice::AddToWorking { .. } => AMBER,
        _ => RED,
    }
}

/// The allow and deny tables of a draft, with each row's error beside it.
/// Returns whether anything changed.
fn rules_editor(ui: &mut egui::Ui, salt: &str, draft: &mut ScopeDraft) -> bool {
    let errors = draft.errors();
    let mut changed = false;
    for (allow, title, color) in [(true, "Allow", GREEN), (false, "Deny", RED)] {
        ui.label(RichText::new(title).strong().color(color));
        let rows = if allow {
            &mut draft.allow
        } else {
            &mut draft.deny
        };
        let mut remove = None;
        if !rows.is_empty() {
            egui::Grid::new((salt, allow))
                .num_columns(6)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    for h in ["host pattern", "cidr", "ports", "path", "", ""] {
                        ui.label(RichText::new(h).weak());
                    }
                    ui.end_row();
                    for (i, r) in rows.iter_mut().enumerate() {
                        let field = |ui: &mut egui::Ui, v: &mut String, w: f32, hint: &str| {
                            // Sized explicitly: a grid cell would shrink it to
                            // the column's width from the frame before.
                            ui.add_sized(
                                [w, 20.0],
                                egui::TextEdit::singleline(v)
                                    .font(crate::fonts::code(13.0))
                                    .hint_text(hint),
                            )
                            .changed()
                        };
                        changed |= field(ui, &mut r.host, 330.0, "*.example.com");
                        changed |= field(ui, &mut r.cidr, 140.0, "10.0.0.0/8");
                        changed |= field(ui, &mut r.ports, 110.0, "443, 8000-8100");
                        changed |= field(ui, &mut r.path, 130.0, "/api");
                        if ui
                            .small_button("✕")
                            .on_hover_text("Remove this rule")
                            .clicked()
                        {
                            remove = Some(i);
                        }
                        match errors.iter().find(|e| e.allow == allow && e.row == i) {
                            Some(e) => ui.label(RichText::new(&e.message).color(RED)),
                            None => ui.label(""),
                        };
                        ui.end_row();
                    }
                });
        }
        if let Some(i) = remove {
            rows.remove(i);
            changed = true;
        }
        if ui
            .small_button(format!("+ {} rule", title.to_lowercase()))
            .clicked()
        {
            rows.push(RuleDraft::default());
            changed = true;
        }
    }
    changed
}

fn scopes(s: &Option<pb::StatusReply>) -> Option<&pb::Scopes> {
    s.as_ref().and_then(|s| s.scope.as_ref())
}

impl App {
    /// The engagement's rules and the working scope as the daemon has them.
    fn engagement_scope(&self) -> Option<pb::Scope> {
        scopes(&self.status).and_then(|s| s.engagement.clone())
    }

    fn working_scope(&self) -> Option<pb::Scope> {
        scopes(&self.status).and_then(|s| s.working.clone())
    }

    /// A status arrived: take the working scope unless it is being edited.
    pub(super) fn scope_on_status(&mut self) {
        if !self.scope.dirty {
            self.scope.working = ScopeDraft::from_pb(self.working_scope().as_ref());
        }
    }

    /// Scope changed somewhere: judge hosts again when they are next shown.
    pub(super) fn scope_changed(&mut self) {
        self.scope.hosts.clear();
        if let Some(Ok(c)) = &self.scope.check {
            let (h, p, path) = (c.host.clone(), c.port, c.path.clone());
            self.backend.check_scope(CheckFor::Url, h, p, path);
        }
    }

    pub(super) fn scope_reply(&mut self, r: Reply) {
        match r {
            Reply::ScopeChecked(c) => match c.purpose {
                CheckFor::Url => self.scope.check = Some(Ok(*c)),
                CheckFor::Host => {
                    let v = match &c.result {
                        Ok(r) => HostScope::Done(Advice::from_check(r)),
                        Err(e) => HostScope::Failed(e.to_string()),
                    };
                    self.scope.hosts.insert((c.host.clone(), c.port), v);
                }
            },
            Reply::WorkingScopeSet(s) => {
                self.log.info(match s {
                    Some(_) => "working scope set",
                    None => "working scope cleared: the engagement scope applies as is",
                });
                self.scope.dirty = false;
                self.scope.error = None;
                self.backend.status();
                self.scope_changed();
            }
            Reply::EngagementOpened(e) => {
                self.log.info(format!(
                    "engagement #{} \"{}\" opened; its scope is now locked",
                    e.id, e.name
                ));
                self.scope.dialog = None;
                self.scope.error = None;
                self.scope.dirty = false;
                self.backend.status();
                self.scope_changed();
            }
            _ => {}
        }
    }

    /// A scope change failed: show it where it was made.
    pub(super) fn scope_error(&mut self, op: &str, err: &ApiError) -> bool {
        match op {
            "SetWorkingScope" => {
                self.scope.error = Some(err.clone());
                false
            }
            "NewEngagement" => {
                if let Some(d) = &mut self.scope.dialog {
                    d.sending = false;
                }
                self.scope.error = Some(err.clone());
                false
            }
            _ => false,
        }
    }

    /// The daemon's judgement of `host:port`, asking for it once.
    pub(super) fn host_scope(&mut self, host: &str, port: u16) -> HostScope {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(s) = self.scope.hosts.get(&key) {
            return s.clone();
        }
        if self.backend.is_connected() && !host.is_empty() && port != 0 {
            self.scope.hosts.insert(key.clone(), HostScope::Checking);
            self.backend.check_scope(CheckFor::Host, key.0, port, None);
        }
        HostScope::Checking
    }

    /// The working scope to start an edit from: the current one, else the
    /// engagement's allow rules (no working scope narrows nothing).
    fn working_base(&self) -> ScopeDraft {
        match self.working_scope() {
            Some(w) => ScopeDraft::from_pb(Some(&w)),
            None => ScopeDraft::from_pb(self.engagement_scope().as_ref()).allow_only(),
        }
    }

    fn send_working(&mut self, draft: ScopeDraft) {
        match draft.validate() {
            Ok(s) => self.backend.set_working_scope(Some(s)),
            Err(e) => self.scope.error = Some(ApiError::local(e)),
        }
    }

    /// Allow `pattern` in the working scope. The daemon still requires the
    /// engagement to allow it: this narrows the engagement, never widens it.
    pub(super) fn add_to_working(&mut self, pattern: &str) {
        let mut d = self.working_base();
        d.allow_host(pattern);
        self.send_working(d);
    }

    pub(super) fn exclude_from_working(&mut self, pattern: &str) {
        let mut d = self.working_base();
        d.deny_host(pattern);
        self.send_working(d);
    }

    /// Open the "New engagement" dialog, prefilled from the current
    /// engagement, with `host` added when given. Nothing is sent until the
    /// person confirms in the dialog.
    pub(super) fn open_engagement_dialog(&mut self, host: Option<String>) {
        let current = self.status.as_ref().and_then(|s| s.engagement.as_ref());
        let mut draft = ScopeDraft::from_pb(self.engagement_scope().as_ref());
        if let Some(h) = &host {
            draft.allow_host(h);
        }
        if draft.allow.is_empty() {
            draft.allow.push(RuleDraft::default());
        }
        let name = match &host {
            Some(h) => scope::widened_name(current.map(|e| e.name.as_str()), h),
            None => current.map(|e| e.name.clone()).unwrap_or_default(),
        };
        self.scope.error = None;
        self.scope.dialog = Some(EngagementDialog {
            name,
            draft,
            host,
            sending: false,
        });
    }

    /// The advice for a host and the buttons that act on it.
    pub(super) fn scope_actions(&mut self, ui: &mut egui::Ui, host: &str, port: u16) {
        let state = self.host_scope(host, port);
        ui.horizontal_wrapped(|ui| match state {
            HostScope::Checking => {
                ui.label(RichText::new(format!("checking scope of {host}:{port}…")).weak());
            }
            HostScope::Failed(e) => {
                ui.label(RichText::new(format!("scope check failed: {e}")).color(AMBER));
            }
            HostScope::Done(a) => {
                ui.label(RichText::new(a.summary()).color(layer_color(&a)));
                self.advice_buttons(ui, host, &a);
            }
        });
    }

    /// The buttons for one piece of advice (also used in context menus).
    pub(super) fn advice_buttons(&mut self, ui: &mut egui::Ui, host: &str, a: &Advice) {
        let wild = scope::parent_wildcard(host);
        match a {
            Advice::InScope => {
                if ui
                    .button(format!("Exclude {host} from working scope"))
                    .on_hover_text("Adds a deny rule to the working scope (narrows only)")
                    .clicked()
                {
                    self.exclude_from_working(host);
                    ui.close();
                }
            }
            Advice::AddToWorking { .. } => {
                if ui
                    .button(format!("Add {host} to working scope"))
                    .on_hover_text("The engagement allows it; the working scope does not yet")
                    .clicked()
                {
                    self.add_to_working(host);
                    ui.close();
                }
                if let Some(w) = &wild
                    && ui.button(format!("Add {w} to working scope")).clicked()
                {
                    self.add_to_working(w);
                    ui.close();
                }
            }
            Advice::NewEngagement { .. } => {
                if ui
                    .button(format!("New engagement with {host} added…"))
                    .on_hover_text(
                        "Opens the New engagement dialog prefilled from the current one. \
                         Nothing changes until you confirm there.",
                    )
                    .clicked()
                {
                    self.open_engagement_dialog(Some(host.to_string()));
                    ui.close();
                }
                if let Some(w) = &wild
                    && ui
                        .button(format!("New engagement with {w} added…"))
                        .clicked()
                {
                    self.open_engagement_dialog(Some(w.clone()));
                    ui.close();
                }
            }
            Advice::System { .. } => {
                ui.label(
                    RichText::new("only the administrator's system scope file can allow it").weak(),
                );
            }
        }
    }

    /// Scope items for a host's context menu.
    pub(super) fn scope_menu(&mut self, ui: &mut egui::Ui, host: &str, port: u16) {
        match self.host_scope(host, port) {
            HostScope::Checking => {
                ui.label(RichText::new("checking scope…").weak());
            }
            HostScope::Failed(e) => {
                ui.label(RichText::new(e).color(AMBER));
            }
            HostScope::Done(a) => {
                ui.label(RichText::new(a.summary()).color(layer_color(&a)));
                self.advice_buttons(ui, host, &a);
            }
        }
        if ui.button("Show in Site map").clicked() {
            self.sitemap_focus_host(host);
            ui.close();
        }
    }

    // ---- Project view ----------------------------------------------------

    pub(super) fn scope_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Scope");
        ui.label(
            RichText::new(
                "A target must pass every layer. The system and engagement layers are locked; \
                 the working scope narrows within the engagement and can never widen it.",
            )
            .weak(),
        );
        let Some(sc) = scopes(&self.status).cloned() else {
            return;
        };
        let engagement = self.status.as_ref().and_then(|s| s.engagement.clone());
        super::scope_layer(
            ui,
            "System",
            Some(&sc.system_state),
            &sc.system_error,
            sc.system.as_ref(),
        );
        ui.horizontal_wrapped(|ui| {
            super::scope_layer(ui, "Engagement", None, "", sc.engagement.as_ref());
        });
        ui.horizontal(|ui| {
            if let Some(e) = &engagement {
                ui.label(RichText::new(format!("#{} {} · locked", e.id, e.name)).weak());
            }
            if ui
                .button(if engagement.is_some() {
                    "New engagement…"
                } else {
                    "Open an engagement…"
                })
                .on_hover_text(
                    "Engagements are write-once: widening scope means a new one, prefilled from \
                     this one. Logged in the audit log.",
                )
                .clicked()
            {
                self.open_engagement_dialog(None);
            }
        });
        ui.add_space(crate::panes::z(6.0));
        ui.horizontal(|ui| {
            ui.label(RichText::new("Working:").strong());
            ui.label(
                RichText::new(match (&sc.working, self.scope.dirty) {
                    (_, true) => "edited, not applied".to_string(),
                    (Some(_), false) => "set".to_string(),
                    (None, false) => "not set: the engagement scope applies as is".to_string(),
                })
                .color(if self.scope.dirty {
                    AMBER
                } else {
                    ui.visuals().weak_text_color()
                }),
            );
        });
        if engagement.is_none() {
            ui.label(
                RichText::new("Open an engagement first; the working scope narrows it.")
                    .color(AMBER),
            );
        } else {
            if rules_editor(ui, "working-rules", &mut self.scope.working) {
                self.scope.dirty = true;
            }
            let validation = self.scope.working.validate();
            ui.horizontal(|ui| {
                if self.scope.working.allow.is_empty()
                    && ui
                        .button("Start from the engagement's rules")
                        .on_hover_text(
                            "Copy the engagement's allow rules, then remove what you do not need",
                        )
                        .clicked()
                {
                    self.scope.working = ScopeDraft::from_pb(sc.engagement.as_ref()).allow_only();
                    self.scope.dirty = true;
                }
                if ui
                    .add_enabled(
                        self.scope.dirty && validation.is_ok(),
                        egui::Button::new("Apply"),
                    )
                    .on_hover_text("SetWorkingScope (audited)")
                    .clicked()
                    && let Ok(s) = &validation
                {
                    self.backend.set_working_scope(Some(s.clone()));
                }
                if ui
                    .add_enabled(self.scope.dirty, egui::Button::new("Revert"))
                    .clicked()
                {
                    self.scope.dirty = false;
                    self.scope_on_status();
                }
                if ui
                    .add_enabled(
                        sc.working.is_some(),
                        egui::Button::new("Clear working scope"),
                    )
                    .on_hover_text("Remove the working scope: the engagement scope applies as is")
                    .clicked()
                {
                    self.backend.set_working_scope(None);
                }
                if self.scope.dirty
                    && let Err(e) = &validation
                {
                    ui.label(RichText::new(e).color(RED));
                }
            });
        }
        if let Some(e) = &self.scope.error
            && self.scope.dialog.is_none()
        {
            ui.label(RichText::new(e.to_string()).color(RED));
        }
        ui.add_space(crate::panes::z(6.0));
        self.check_url_ui(ui);
    }

    fn check_url_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Check a URL").strong());
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.scope.check_url)
                    .desired_width(crate::panes::z(420.0))
                    .font(crate::fonts::code(13.0))
                    .hint_text("https://0ac5….web-security-academy.net/my-account"),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Check").clicked() || enter) && !self.scope.check_url.trim().is_empty() {
                match oxytalon_model::target::parse(self.scope.check_url.trim(), None) {
                    Ok(t) => {
                        self.scope.check = None;
                        self.backend
                            .check_scope(CheckFor::Url, t.host, t.port, t.path);
                    }
                    Err(e) => self.scope.check = Some(Err(e.message)),
                }
            }
        });
        let Some(check) = self.scope.check.clone() else {
            return;
        };
        match check {
            Err(e) => {
                ui.label(RichText::new(e).color(RED));
            }
            Ok(c) => match &c.result {
                Err(e) => {
                    ui.label(RichText::new(format!("{}:{}: {e}", c.host, c.port)).color(RED));
                }
                Ok(r) => {
                    let a = Advice::from_check(r);
                    ui.label(
                        RichText::new(format!(
                            "{} {}:{}{} — {}",
                            if r.allowed { "✔" } else { "✘" },
                            c.host,
                            c.port,
                            c.path.as_deref().unwrap_or(""),
                            a.summary()
                        ))
                        .color(layer_color(&a))
                        .strong(),
                    );
                    for d in &r.addresses {
                        ui.label(
                            RichText::new(format!(
                                "  {} {}{}",
                                d.ip,
                                if d.allowed { "allowed" } else { "refused" },
                                if d.allowed {
                                    String::new()
                                } else {
                                    format!(" by the {} scope: {}", d.layer, d.reason)
                                }
                            ))
                            .monospace()
                            .color(if d.allowed {
                                GREEN
                            } else {
                                RED
                            }),
                        );
                    }
                    let host = c.host.clone();
                    ui.horizontal_wrapped(|ui| self.advice_buttons(ui, &host, &a));
                }
            },
        }
    }

    /// The "New engagement" dialog, when open.
    pub(super) fn engagement_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.scope.dialog.take() else {
            return;
        };
        let current = self.engagement_scope();
        let mut keep = true;
        egui::Modal::new(egui::Id::unique("new-engagement")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(780.0));
            ui.heading("New engagement");
            ui.label(
                RichText::new(
                    "An engagement's scope is locked once opened. This opens a new one (the old \
                     one stays on record) and writes it to the audit log.",
                )
                .weak(),
            );
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut d.name)
                        .hint_text("for example portswigger-labs")
                        .desired_width(crate::panes::z(420.0)),
                );
            });
            if let Some(h) = &d.host {
                ui.label(
                    RichText::new(format!(
                        "Prefilled from the current engagement, with {h} added."
                    ))
                    .weak(),
                );
            }
            egui::ScrollArea::vertical()
                .max_height(crate::panes::z(320.0))
                .show(ui, |ui| {
                    rules_editor(ui, "engagement-rules", &mut d.draft);
                });
            ui.horizontal(|ui| {
                if let Some(h) = d.host.clone()
                    && let Some(w) = scope::parent_wildcard(&h)
                    && ui
                        .button(format!("Use {w} instead"))
                        .on_hover_text("For platforms that give every lab its own host")
                        .clicked()
                {
                    d.draft
                        .allow
                        .retain(|r| r.to_pb() != RuleDraft::for_target(&h).to_pb());
                    d.draft.allow_host(&w);
                    d.host = Some(w);
                }
                if current.is_some() && ui.button("Reset to the current engagement").clicked() {
                    d.draft = ScopeDraft::from_pb(current.as_ref());
                }
            });
            let validation = d.draft.validate();
            ui.separator();
            match &validation {
                Ok(s) => {
                    let change = scope::scope_change(current.as_ref(), s);
                    if current.is_some() && change.is_empty() {
                        ui.label(RichText::new("Same rules as the current engagement.").weak());
                    }
                    for line in change {
                        ui.label(RichText::new(&line).monospace().color(
                            if line.starts_with("+ allow") || line.starts_with("- deny") {
                                AMBER
                            } else {
                                ui.visuals().text_color()
                            },
                        ));
                    }
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(RED));
                }
            }
            if let Some(e) = &self.scope.error {
                ui.label(RichText::new(e.to_string()).color(RED));
            }
            ui.horizontal(|ui| {
                let ok = validation.is_ok() && !d.name.trim().is_empty() && !d.sending;
                if ui
                    .add_enabled(
                        ok,
                        egui::Button::new(RichText::new("Open engagement").strong()),
                    )
                    .on_hover_text("NewEngagement: the new scope is locked from now on")
                    .clicked()
                    && let Ok(s) = validation.clone()
                {
                    d.sending = true;
                    self.scope.error = None;
                    self.backend.new_engagement(d.name.trim().to_string(), s);
                }
                if ui.button("Cancel").clicked() {
                    keep = false;
                }
                if d.sending {
                    ui.label(RichText::new("opening…").weak());
                } else if let Some(why) = open_blocked(&d.name, validation.is_ok()) {
                    ui.label(RichText::new(why).color(AMBER));
                }
            });
        });
        if keep && self.scope.dialog.is_none() {
            self.scope.dialog = Some(d);
        }
    }
}

/// Why "Open engagement" is disabled, when it is.
fn open_blocked(name: &str, scope_ok: bool) -> Option<&'static str> {
    match (name.trim().is_empty(), scope_ok) {
        (true, true) => Some("Give the engagement a name."),
        (true, false) => Some("Give the engagement a name and fix the scope above."),
        (false, false) => Some("Fix the scope above."),
        (false, true) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::open_blocked;

    #[test]
    fn says_why_an_engagement_cannot_open() {
        assert_eq!(open_blocked(" ", true), Some("Give the engagement a name."));
        assert_eq!(open_blocked("lab", false), Some("Fix the scope above."));
        assert!(open_blocked("", false).unwrap().contains("name and fix"));
        assert_eq!(open_blocked("lab", true), None);
    }
}
