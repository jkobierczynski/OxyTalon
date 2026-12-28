//! The Sessions view: session profiles (cookie jar, variables, extraction
//! and injection rules, macros, and from `session_auth` the credential,
//! request signer and secrets) for Replay and the Fuzzer. Macro steps are
//! taken from flows (the History selection) or replay sessions; "Test
//! macro" runs one and shows what it extracted. Every action is one call on
//! the backend; the daemon checks and applies it.

use egui::{Color32, RichText};
use oxytalon_api::pb;
use pb::update_session_profile_request::Change;

use super::{AMBER, App, GREEN, RED};
use crate::client::Reply;
use crate::state;

const EXTRACT_LOCATIONS: [&str; 6] = ["form", "meta", "json", "regex", "header", "cookie"];
const INJECT_LOCATIONS: [&str; 5] = ["body", "query", "param", "header", "cookie"];
const TRIGGERS: [(&str, &str); 4] = [
    ("before", "before every request"),
    ("every:", "every N requests"),
    ("on-status:", "on status, then retry once"),
    ("manual", "only when run by hand"),
];

pub struct SessionsUi {
    pub list: Vec<pb::SessionProfile>,
    selected: Option<String>,
    new_name: String,
    // Rule form.
    rule_inject: bool,
    rule_var: String,
    rule_location: usize,
    rule_name: String,
    rule_raw: bool,
    // Macro form.
    macro_name: String,
    macro_trigger: usize,
    macro_trigger_arg: String,
    /// `flow:ID` or `replay:NAME`, one per line.
    macro_steps: String,
    /// `VAR=LOCATION:NAME`, one per line.
    macro_extract: String,
    // Variables, cookies, tracking.
    var_name: String,
    var_value: String,
    seed_flow: String,
    track: String,
    /// The last "Test macro" run, for the profile it ran on.
    test: Option<(String, pb::RunSessionMacroReply)>,
    testing: Option<String>,
    pub(super) stale: bool,
    /// Credential, signer and secret editors.
    pub(super) auth: super::session_auth::AuthUi,
    /// The session check's form and last test.
    pub(super) check: super::session_check::CheckUi,
}

impl Default for SessionsUi {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            selected: None,
            new_name: String::new(),
            rule_inject: false,
            rule_var: "csrf".into(),
            rule_location: 0,
            rule_name: "csrf".into(),
            rule_raw: false,
            macro_name: "login".into(),
            macro_trigger: 0,
            macro_trigger_arg: String::new(),
            macro_steps: String::new(),
            macro_extract: "csrf=form:csrf".into(),
            var_name: String::new(),
            var_value: String::new(),
            seed_flow: String::new(),
            track: String::new(),
            test: None,
            testing: None,
            stale: true,
            auth: Default::default(),
            check: Default::default(),
        }
    }
}

impl SessionsUi {
    /// Profile names, for the pickers in Replay and the Fuzzer.
    pub fn names(&self) -> Vec<String> {
        self.list.iter().map(|p| p.name.clone()).collect()
    }

    fn current(&self) -> Option<&pb::SessionProfile> {
        let name = self.selected.as_ref()?;
        self.list.iter().find(|p| &p.name == name)
    }

    fn trigger(&self) -> String {
        let (t, _) = TRIGGERS[self.macro_trigger];
        if t.ends_with(':') {
            format!("{t}{}", self.macro_trigger_arg.trim())
        } else {
            t.to_string()
        }
    }
}

/// A picker for a session profile: `(none)` or one of `names`.
pub fn picker(ui: &mut egui::Ui, id: &str, value: &mut String, names: &[String]) -> bool {
    let mut changed = false;
    egui::ComboBox::from_id_salt(id)
        .selected_text(if value.is_empty() {
            "(no session)".to_string()
        } else {
            value.clone()
        })
        .show_ui(ui, |ui| {
            changed |= ui
                .selectable_value(value, String::new(), "(no session)")
                .changed();
            for n in names {
                changed |= ui.selectable_value(value, n.clone(), n).changed();
            }
        });
    changed
}

/// `flow:12` / `replay:login` lines as job sources.
pub(super) fn step_sources(text: &str) -> Result<Vec<pb::JobSource>, String> {
    use pb::job_source::Source;
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let s = match l.split_once(':') {
                Some(("flow", id)) => Source::FlowId(
                    id.trim()
                        .trim_start_matches('#')
                        .parse()
                        .map_err(|_| format!("{l:?}: flow:ID needs a number"))?,
                ),
                Some(("replay", n)) if !n.trim().is_empty() => Source::Session(n.trim().into()),
                _ => return Err(format!("{l:?}: write flow:ID or replay:NAME")),
            };
            Ok(pb::JobSource { source: Some(s) })
        })
        .collect()
}

fn spec_rules(text: &str) -> Vec<pb::SessionRule> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| pb::SessionRule {
            kind: "extract".into(),
            text: l.to_string(),
            enabled: true,
            ..Default::default()
        })
        .collect()
}

impl App {
    pub(super) fn sessions_reload(&mut self) {
        self.backend.list_sessions();
        self.profiles.stale = false;
    }

    pub(super) fn sessions_event(&mut self, kind: &pb::event::Kind) {
        if let pb::event::Kind::SessionChanged(_) = kind {
            self.profiles.stale = true;
        }
    }

    /// Reload when profiles changed (at most once a frame).
    pub(super) fn sessions_tick(&mut self) {
        if self.profiles.stale && self.backend.is_connected() {
            self.sessions_reload();
        }
    }

    pub(super) fn sessions_reply(&mut self, r: Reply) {
        match r {
            Reply::Sessions(list) => {
                self.profiles.list = list;
                if self.profiles.current().is_none() {
                    self.profiles.selected = self.profiles.list.first().map(|p| p.name.clone());
                }
            }
            Reply::SessionSaved(p) => {
                self.session_auth_saved(&p);
                let name = p.name.clone();
                match self.profiles.list.iter_mut().find(|x| x.id == p.id) {
                    Some(x) => *x = *p,
                    None => self.profiles.list.push(*p),
                }
                self.profiles.selected = Some(name);
            }
            Reply::SessionDeleted(name) => {
                self.log.info(format!("deleted session profile {name}"));
                self.profiles.list.retain(|p| p.name != name);
                if self.profiles.selected.as_deref() == Some(name.as_str()) {
                    self.profiles.selected = self.profiles.list.first().map(|p| p.name.clone());
                }
                if self.replay_profile == name {
                    self.replay_profile.clear();
                }
                if self.fuzzer.cur().form.session_profile == name {
                    self.fuzzer.cur_mut().form.session_profile.clear();
                }
            }
            Reply::MacroRun(r) => {
                let profile = self.profiles.testing.take().unwrap_or_default();
                let n = r.extracted.len();
                self.log.info(format!(
                    "macro ran: {} step(s), {n} value(s) extracted",
                    r.steps.len()
                ));
                if let Some(p) = r.profile.clone() {
                    match self.profiles.list.iter_mut().find(|x| x.id == p.id) {
                        Some(x) => *x = p,
                        None => self.profiles.list.push(p),
                    }
                }
                self.profiles.test = Some((profile, *r));
            }
            Reply::CheckRun(r) => {
                let profile = self.profiles.check.running.take().unwrap_or_default();
                let (said, _) = super::session_check::said(r.logged_in);
                self.log.info(format!(
                    "session check: {said}{}",
                    if r.relogged_in {
                        format!(
                            "; logged in again, then {}",
                            super::session_check::said(r.logged_in_after).0
                        )
                    } else {
                        String::new()
                    }
                ));
                if let Some(p) = r.profile.clone() {
                    match self.profiles.list.iter_mut().find(|x| x.id == p.id) {
                        Some(x) => *x = p,
                        None => self.profiles.list.push(p),
                    }
                }
                self.profiles.check.result = Some((profile, *r));
            }
            _ => {}
        }
    }

    pub(super) fn sessions_error(&mut self, op: &str) {
        if op == "RunSessionMacro" {
            self.profiles.testing = None;
        }
        if op == "RunSessionCheck" {
            self.profiles.check.running = None;
        }
    }

    pub(super) fn update_selected(&mut self, change: Change) {
        if let Some(name) = self.profiles.selected.clone() {
            self.backend.update_session(name, change);
        }
    }

    pub(super) fn sessions_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("sessions-list")
            .resizable(true)
            .default_size(240.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.sessions_list(ui);
            });
        egui::ScrollArea::vertical()
            .id_salt("session-detail")
            .auto_shrink(false)
            .show(ui, |ui| self.session_detail(ui));
    }

    fn sessions_list(&mut self, ui: &mut egui::Ui) {
        ui.strong("Session profiles");
        ui.label(
            RichText::new(
                "A cookie jar, variables, rules and macros, used by Replay and the Fuzzer.",
            )
            .weak(),
        );
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.profiles.new_name)
                    .id_salt("session-new-name")
                    .desired_width(crate::panes::z(130.0))
                    .hint_text("new profile"),
            );
            let name = self.profiles.new_name.trim().to_string();
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new("Create"))
                .clicked()
            {
                self.backend.create_session(name);
                self.profiles.new_name.clear();
            }
        });
        ui.separator();
        let keys = crate::nav::ListNav::begin(
            ui,
            0..self.profiles.list.len(),
            self.profiles
                .list
                .iter()
                .position(|p| self.profiles.selected.as_deref() == Some(p.name.as_str())),
        );
        let mut pick = keys.pick.map(|i| self.profiles.list[i].name.clone());
        for (i, p) in self.profiles.list.iter().enumerate() {
            let selected = self.profiles.selected.as_deref() == Some(p.name.as_str());
            let r = ui.selectable_label(
                selected,
                RichText::new(format!(
                    "{}   {} rule(s) · {} macro(s) · {} cookie(s)",
                    p.name,
                    p.rules.len(),
                    p.macros.len(),
                    p.cookies.len()
                )),
            );
            keys.row(i, &r);
            if r.clicked() {
                pick = Some(p.name.clone());
            }
        }
        if self.profiles.list.is_empty() {
            ui.label(RichText::new("No profiles yet.").weak());
        }
        if let Some(n) = pick {
            self.profiles.selected = Some(n);
        }
    }

    fn session_detail(&mut self, ui: &mut egui::Ui) {
        let Some(p) = self.profiles.current().cloned() else {
            ui.label(RichText::new("Create or select a session profile.").weak());
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.heading(&p.name);
            ui.label(
                RichText::new(format!(
                    "#{} · {} request(s) sent with it · changed {} UTC",
                    p.id,
                    p.requests,
                    state::clock(p.updated_ms)
                ))
                .weak(),
            );
            let mut jar = p.use_jar;
            if ui
                .checkbox(&mut jar, "use the cookie jar")
                .on_hover_text(
                    "Merge the jar's cookies into each request and store Set-Cookie from responses",
                )
                .changed()
            {
                self.update_selected(Change::UseJar(jar));
            }
            if ui
                .button(RichText::new("Delete").color(RED))
                .on_hover_text("Delete the profile (flows it sent stay)")
                .clicked()
            {
                self.backend.delete_session(p.name.clone());
            }
        });
        if !p.locked.is_empty() {
            // What it holds is not here to show, and nothing can change it.
            ui.separator();
            ui.label(RichText::new(locked_text(&p.locked)).color(AMBER));
            return;
        }
        ui.separator();
        self.session_credential(ui, &p);
        ui.separator();
        self.session_signer(ui, &p);
        ui.separator();
        self.session_secrets(ui, &p);
        ui.separator();
        self.session_rules(ui, &p);
        ui.separator();
        self.session_macros(ui, &p);
        ui.separator();
        self.session_check(ui, &p);
        ui.separator();
        self.session_state(ui, &p);
    }

    fn session_rules(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        ui.strong("Rules");
        ui.label(
            RichText::new(
                "Extract: response → variable. Inject: variable → request. {{name}} in a request is replaced without a rule.",
            )
            .weak(),
        );
        let mut remove = None;
        egui::Grid::new("session-rules")
            .num_columns(3)
            .spacing([12.0, 2.0])
            .striped(true)
            .show(ui, |ui| {
                for r in &p.rules {
                    ui.label(RichText::new(format!("#{}", r.id)).monospace());
                    let color = if r.kind == "extract" { GREEN } else { AMBER };
                    ui.label(RichText::new(&r.text).monospace().color(color));
                    if ui.small_button("Remove").clicked() {
                        remove = Some(r.id);
                    }
                    ui.end_row();
                }
            });
        if p.rules.is_empty() {
            ui.label(RichText::new("No rules.").weak());
        }
        if let Some(id) = remove {
            self.update_selected(Change::RemoveRule(id));
        }
        let s = &mut self.profiles;
        let mut add = false;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("rule-kind")
                .selected_text(if s.rule_inject { "inject" } else { "extract" })
                .width(70.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_value(&mut s.rule_inject, false, "extract")
                        .changed()
                        | ui.selectable_value(&mut s.rule_inject, true, "inject")
                            .changed()
                    {
                        s.rule_location = 0;
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut s.rule_var)
                    .id_salt("rule-var")
                    .desired_width(crate::panes::z(80.0))
                    .hint_text("variable"),
            );
            ui.label(if s.rule_inject { "into" } else { "from" });
            let locations: &[&str] = if s.rule_inject {
                &INJECT_LOCATIONS
            } else {
                &EXTRACT_LOCATIONS
            };
            s.rule_location = s.rule_location.min(locations.len() - 1);
            egui::ComboBox::from_id_salt("rule-location")
                .selected_text(locations[s.rule_location])
                .width(70.0)
                .show_ui(ui, |ui| {
                    for (i, l) in locations.iter().enumerate() {
                        ui.selectable_value(&mut s.rule_location, i, *l);
                    }
                });
            let hint = match locations[s.rule_location] {
                "regex" => "pattern (group 1 if any)",
                "json" => "data.token",
                _ => "name",
            };
            ui.add(
                egui::TextEdit::singleline(&mut s.rule_name)
                    .id_salt("rule-name")
                    .desired_width(crate::panes::z(200.0))
                    .hint_text(hint),
            );
            if s.rule_inject {
                ui.checkbox(&mut s.rule_raw, "raw")
                    .on_hover_text("Do not percent-encode query and form values");
            }
            add = ui.button("Add rule").clicked();
        });
        if add {
            let locations: &[&str] = if s.rule_inject {
                &INJECT_LOCATIONS
            } else {
                &EXTRACT_LOCATIONS
            };
            let rule = pb::SessionRule {
                kind: if s.rule_inject { "inject" } else { "extract" }.into(),
                text: format!(
                    "{}={}:{}",
                    s.rule_var.trim(),
                    locations[s.rule_location],
                    s.rule_name
                ),
                raw: s.rule_raw,
                enabled: true,
                ..Default::default()
            };
            self.update_selected(Change::AddRule(rule));
        }
    }

    fn session_macros(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        ui.strong("Macros");
        let mut remove = None;
        let mut test = None;
        for m in &p.macros {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&m.name).strong());
                    ui.label(RichText::new(format!("({})", m.trigger)).weak());
                    let busy = self.profiles.testing.is_some();
                    if ui
                        .add_enabled(!busy, egui::Button::new("Test macro"))
                        .on_hover_text("Run its requests now and show what they extract")
                        .clicked()
                    {
                        test = Some(m.name.clone());
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(m.name.clone());
                    }
                });
                for (i, s) in m.steps.iter().enumerate() {
                    ui.label(
                        RichText::new(format!("{}. {}  {}", i + 1, s.target, s.request_line))
                            .monospace(),
                    );
                }
                for r in &m.extract {
                    ui.label(
                        RichText::new(format!("   {}", r.text))
                            .monospace()
                            .color(GREEN),
                    );
                }
            });
        }
        if let Some(n) = remove {
            self.update_selected(Change::RemoveMacro(n));
        }
        if let Some(n) = test {
            self.profiles.testing = Some(p.name.clone());
            self.backend.run_session_macro(p.name.clone(), n);
        }
        self.macro_test_result(ui, p);
        ui.add_space(crate::panes::z(4.0));
        ui.label(RichText::new("New macro").strong());
        let mut add = false;
        let selected_flow = self.selected_flow;
        let replay_name = self
            .replay
            .as_ref()
            .and_then(|r| r.session.as_ref().map(|s| s.name.clone()));
        let s = &mut self.profiles;
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.macro_name)
                    .id_salt("macro-name")
                    .desired_width(crate::panes::z(100.0))
                    .hint_text("name"),
            );
            egui::ComboBox::from_id_salt("macro-trigger")
                .selected_text(TRIGGERS[s.macro_trigger].1)
                .show_ui(ui, |ui| {
                    for (i, (_, label)) in TRIGGERS.iter().enumerate() {
                        ui.selectable_value(&mut s.macro_trigger, i, *label);
                    }
                });
            if TRIGGERS[s.macro_trigger].0.ends_with(':') {
                ui.add(
                    egui::TextEdit::singleline(&mut s.macro_trigger_arg)
                        .id_salt("macro-trigger-arg")
                        .desired_width(crate::panes::z(80.0))
                        .hint_text(if s.macro_trigger == 1 { "N" } else { "403,401" }),
                );
            }
        });
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label("Steps, in order (flow:ID or replay:NAME)");
                ui.add(
                    egui::TextEdit::multiline(&mut s.macro_steps)
                        .id_salt("macro-steps")
                        .desired_rows(3)
                        .desired_width(crate::panes::z(260.0))
                        .hint_text("flow:12\nreplay:login"),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            selected_flow.is_some(),
                            egui::Button::new(match selected_flow {
                                Some(id) => format!("+ flow #{id} (History)"),
                                None => "+ History selection".into(),
                            }),
                        )
                        .on_hover_text("Add the flow selected in History as the next step")
                        .clicked()
                        && let Some(id) = selected_flow
                    {
                        if !s.macro_steps.is_empty() && !s.macro_steps.ends_with('\n') {
                            s.macro_steps.push('\n');
                        }
                        s.macro_steps.push_str(&format!("flow:{id}\n"));
                    }
                    if let Some(name) = &replay_name
                        && ui
                            .button(format!("+ replay {name}"))
                            .on_hover_text("Add the replay session open in Replay")
                            .clicked()
                    {
                        if !s.macro_steps.is_empty() && !s.macro_steps.ends_with('\n') {
                            s.macro_steps.push('\n');
                        }
                        s.macro_steps.push_str(&format!("replay:{name}\n"));
                    }
                });
            });
            ui.vertical(|ui| {
                ui.label("Extract from every step (VAR=LOCATION:NAME)");
                ui.add(
                    egui::TextEdit::multiline(&mut s.macro_extract)
                        .id_salt("macro-extract")
                        .desired_rows(3)
                        .desired_width(crate::panes::z(260.0))
                        .hint_text("csrf=form:csrf\ntoken=json:data.token"),
                );
                add = ui.button("Add macro").clicked();
            });
        });
        if add {
            match step_sources(&s.macro_steps) {
                Ok(steps) if !steps.is_empty() => {
                    let m = pb::AddSessionMacro {
                        name: s.macro_name.trim().to_string(),
                        trigger: s.trigger(),
                        steps,
                        extract: spec_rules(&s.macro_extract),
                    };
                    s.macro_steps.clear();
                    self.update_selected(Change::AddMacro(m));
                }
                Ok(_) => self
                    .log
                    .info("add at least one step: flow:ID or replay:NAME"),
                Err(e) => self.log.info(format!("macro steps: {e}")),
            }
        }
    }

    fn macro_test_result(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        if self.profiles.testing.as_deref() == Some(p.name.as_str()) {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("running the macro…");
            });
            return;
        }
        let Some((name, r)) = self.profiles.test.clone() else {
            return;
        };
        if name != p.name {
            return;
        }
        let mut open = None;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.strong("Test macro: result");
            egui::Grid::new("macro-test-steps")
                .num_columns(4)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    for s in &r.steps {
                        ui.label(format!("{}. {}", s.step, s.r#macro));
                        let (text, color) = match (s.status, &s.error, s.refused) {
                            (_, _, true) => ("refused (scope)".to_string(), RED),
                            (Some(st), _, _) if st < 400 => (st.to_string(), GREEN),
                            (Some(st), _, _) => (st.to_string(), AMBER),
                            (None, Some(e), _) => (e.clone(), RED),
                            (None, None, _) => ("-".into(), Color32::GRAY),
                        };
                        ui.label(RichText::new(text).color(color));
                        ui.label(RichText::new(&s.request_line).monospace());
                        if let Some(f) = s.flow_id
                            && ui.link(format!("flow #{f}")).clicked()
                        {
                            open = Some(f);
                        }
                        ui.end_row();
                    }
                });
            if r.extracted.is_empty() {
                ui.label(RichText::new("Nothing extracted.").color(AMBER));
            }
            egui::Grid::new("macro-test-values")
                .num_columns(3)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    for e in &r.extracted {
                        ui.label(RichText::new(&e.variable).strong());
                        ui.label(RichText::new(clip(&e.value, 80)).monospace().color(GREEN));
                        ui.label(RichText::new(&e.rule).weak());
                        ui.end_row();
                    }
                });
        });
        if let Some(f) = open {
            self.open_in_history(f);
        }
    }

    fn session_state(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        ui.strong("Variables");
        egui::Grid::new("session-vars")
            .num_columns(3)
            .spacing([12.0, 2.0])
            .striped(true)
            .show(ui, |ui| {
                for v in &p.variables {
                    ui.label(RichText::new(&v.name).strong());
                    ui.label(RichText::new(clip(&v.value, 80)).monospace());
                    ui.label(
                        RichText::new(format!("{} · {} UTC", v.source, state::clock(v.updated_ms)))
                            .weak(),
                    );
                    ui.end_row();
                }
            });
        if p.variables.is_empty() {
            ui.label(RichText::new("No values yet: run a macro or send with the profile.").weak());
        }
        if !p.sent.is_empty() {
            let mut forget = false;
            ui.horizontal(|ui| {
                ui.label("Agents may send");
                forget = ui
                    .button("Forget all")
                    .on_hover_text("An agent's next send to these sites waits for a person again")
                    .clicked();
            });
            for s in &p.sent {
                ui.label(format!("{} to {}", s.what, s.to))
                    .on_hover_text(format!("{}, {} UTC", s.by, state::clock(s.at_ms)));
            }
            if forget {
                self.update_selected(Change::ForgetSent(true));
            }
        }
        let mut set = None;
        ui.horizontal(|ui| {
            let s = &mut self.profiles;
            ui.add(
                egui::TextEdit::singleline(&mut s.var_name)
                    .id_salt("var-name")
                    .desired_width(crate::panes::z(90.0))
                    .hint_text("name"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut s.var_value)
                    .id_salt("var-value")
                    .desired_width(crate::panes::z(220.0))
                    .hint_text("value"),
            );
            let name = s.var_name.trim().to_string();
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new("Set"))
                .clicked()
            {
                set = Some((name.clone(), Some(s.var_value.clone())));
            }
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new("Remove"))
                .clicked()
            {
                set = Some((name, None));
            }
        });
        if let Some((name, value)) = set {
            self.update_selected(Change::SetVariable(pb::SetSessionVariable { name, value }));
        }
        ui.add_space(crate::panes::z(6.0));
        ui.horizontal(|ui| {
            ui.strong(format!("Cookie jar ({})", p.cookies.len()));
            if ui.small_button("Clear").clicked() {
                self.update_selected(Change::ClearJar(true));
            }
        });
        egui::Grid::new("session-cookies")
            .num_columns(4)
            .spacing([12.0, 2.0])
            .striped(true)
            .show(ui, |ui| {
                for c in &p.cookies {
                    ui.label(RichText::new(&c.name).strong());
                    ui.label(RichText::new(clip(&c.value, 60)).monospace());
                    ui.label(format!(
                        "{}{}{}",
                        if c.host_only { "" } else { "." },
                        c.domain,
                        c.path
                    ));
                    let mut flags = Vec::new();
                    if c.secure {
                        flags.push("secure".to_string());
                    }
                    if c.http_only {
                        flags.push("httponly".into());
                    }
                    flags.push(match c.expires_ms {
                        Some(ms) => format!("expires {} UTC", state::clock(ms)),
                        None => "session".into(),
                    });
                    ui.label(RichText::new(flags.join(" · ")).weak());
                    ui.end_row();
                }
            });
        let mut seed = None;
        let mut track = None;
        let selected_flow = self.selected_flow;
        ui.horizontal_wrapped(|ui| {
            let s = &mut self.profiles;
            ui.label("Take the cookies of flow");
            ui.add(
                egui::TextEdit::singleline(&mut s.seed_flow)
                    .id_salt("seed-flow")
                    .desired_width(crate::panes::z(60.0))
                    .hint_text(selected_flow.map(|f| f.to_string()).unwrap_or_default()),
            );
            if ui.button("Take").clicked() {
                seed = s.seed_flow.trim().parse().ok().or(selected_flow);
            }
            ui.separator();
            ui.label("Track browser cookies for");
            if s.track.is_empty() && !p.track_hosts.is_empty() {
                s.track = p.track_hosts.join(" ");
            }
            ui.add(
                egui::TextEdit::singleline(&mut s.track)
                    .id_salt("track-hosts")
                    .desired_width(crate::panes::z(200.0))
                    .hint_text("host *.domain (empty: off)"),
            );
            if ui
                .button("Apply")
                .on_hover_text("Proxied traffic to these hosts updates the jar")
                .clicked()
            {
                track = Some(s.track.split_whitespace().map(str::to_string).collect());
            }
        });
        if let Some(id) = seed {
            self.update_selected(Change::SeedJarFromFlow(id));
        }
        if let Some(hosts) = track {
            self.update_selected(Change::SetTrackHosts(pb::SessionHosts { hosts }));
        }
    }
}

/// What a profile that cannot be decrypted shows in the place of its parts.
fn locked_text(why: &str) -> String {
    format!(
        "This profile can't be used now, and its rules, macros, cookies and variables can't be shown: {why}. See Stored secrets in the Project view."
    )
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n).collect();
    out.push('…');
    out
}
