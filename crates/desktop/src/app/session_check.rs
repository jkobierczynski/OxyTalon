//! The Sessions view's **Session check** section: a request that tells
//! whether the profile is still logged in, what its answer looks like, and
//! the macro that logs in again when it says logged out. **Test check**
//! runs it now (with **Check and log in again**, the macro too).

use egui::{Color32, RichText};
use oxytalon_api::pb;
use pb::update_session_profile_request::Change;

use super::{AMBER, App, GREEN, RED};

/// The form and the last test.
pub struct CheckUi {
    /// `flow:ID` or `replay:NAME`.
    pub request: String,
    /// The condition describes a logged-out answer.
    pub logged_out: bool,
    /// Statuses, comma-separated.
    pub statuses: String,
    pub pattern: String,
    pub every: u32,
    pub login: String,
    /// The profile the form was last filled from.
    filled_for: Option<i64>,
    /// The last test, for the profile it ran on.
    pub(super) result: Option<(String, pb::RunSessionCheckReply)>,
    pub(super) running: Option<String>,
}

impl Default for CheckUi {
    fn default() -> Self {
        Self {
            request: String::new(),
            logged_out: false,
            statuses: "200".into(),
            pattern: String::new(),
            every: 0,
            login: "login".into(),
            filled_for: None,
            result: None,
            running: None,
        }
    }
}

/// The statuses typed (`200, 302`), or what is wrong with them.
pub(super) fn parse_statuses(text: &str) -> Result<Vec<u32>, String> {
    text.split([',', ' '])
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse::<u32>()
                .ok()
                .filter(|n| (100..=599).contains(n))
                .ok_or_else(|| format!("{s:?} is not a status (100 to 599)"))
        })
        .collect()
}

/// The change that sets the check from the form.
pub(super) fn set_change(c: &CheckUi) -> Result<Change, String> {
    let step = super::sessions::step_sources(&c.request)?
        .into_iter()
        .next()
        .ok_or("give the check's request: flow:ID or replay:NAME")?;
    let statuses = parse_statuses(&c.statuses)?;
    let pattern = c.pattern.trim();
    if statuses.is_empty() && pattern.is_empty() {
        return Err("give statuses, a pattern or both".into());
    }
    if c.login.trim().is_empty() {
        return Err("name the macro that logs in again".into());
    }
    Ok(Change::SetCheck(pb::SetSessionCheck {
        step: Some(step),
        expect: if c.logged_out {
            "logged_out"
        } else {
            "logged_in"
        }
        .into(),
        statuses,
        pattern: (!pattern.is_empty()).then(|| pattern.to_string()),
        every: c.every,
        login: c.login.trim().to_string(),
    }))
}

/// What a test said, in words.
pub(super) fn said(v: Option<bool>) -> (&'static str, Color32) {
    match v {
        Some(true) => ("logged in", GREEN),
        Some(false) => ("logged out", RED),
        None => ("no answer", AMBER),
    }
}

impl App {
    pub(super) fn session_check(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        ui.strong("Session check").on_hover_text(
            "A request that tells whether the profile is still logged in (e.g. GET /account). \
             When its answer says logged out, the login macro runs. It runs before every N-th \
             request with the profile and every N-th action of a browser crawl (0: only by hand; \
             a browser crawl still logs in again when its traffic meets an on-match macro).",
        );
        // Fill the form from the stored check when another profile is shown.
        let c = &mut self.profiles.check;
        if c.filled_for != Some(p.id) {
            c.filled_for = Some(p.id);
            if let Some(ch) = &p.check {
                c.logged_out = ch.expect == "logged_out";
                c.statuses = ch
                    .statuses
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                c.pattern = ch.pattern.clone().unwrap_or_default();
                c.every = ch.every;
                c.login = ch.login.clone();
            } else if let Some(m) = p.macros.first() {
                c.login = m.name.clone();
            }
        }
        let mut run = None;
        let mut remove = false;
        match &p.check {
            Some(ch) => {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(&ch.text).monospace());
                    ui.horizontal(|ui| {
                        let busy = self.profiles.check.running.is_some();
                        if ui
                            .add_enabled(!busy, egui::Button::new("Test check"))
                            .on_hover_text("Send the check request now and say what it found")
                            .clicked()
                        {
                            run = Some(false);
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Check and log in again"))
                            .on_hover_text(
                                "Send the check; when it says logged out, run the login macro and check again",
                            )
                            .clicked()
                        {
                            run = Some(true);
                        }
                        if ui.small_button("Remove").clicked() {
                            remove = true;
                        }
                    });
                });
            }
            None => {
                ui.label(RichText::new("No session check.").weak());
            }
        }
        if let Some(relogin) = run {
            self.profiles.check.running = Some(p.name.clone());
            self.backend.run_session_check(p.name.clone(), relogin);
        }
        if remove {
            self.update_selected(Change::RemoveCheck(true));
        }
        self.check_result(ui, p);

        let selected_flow = self.selected_flow;
        let macros: Vec<String> = p.macros.iter().map(|m| m.name.clone()).collect();
        let c = &mut self.profiles.check;
        let mut set = false;
        egui::Grid::new("session-check-form")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Request");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut c.request)
                            .id_salt("check-request")
                            .desired_width(crate::panes::z(180.0))
                            .hint_text("flow:ID or replay:NAME"),
                    );
                    if let Some(id) = selected_flow
                        && ui
                            .small_button(format!("flow #{id}"))
                            .on_hover_text("Use the flow selected in History")
                            .clicked()
                    {
                        c.request = format!("flow:{id}");
                    }
                });
                ui.end_row();
                ui.label("Its answer");
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("check-expect")
                        .selected_text(if c.logged_out {
                            "means logged out when"
                        } else {
                            "means logged in when"
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut c.logged_out, false, "means logged in when");
                            ui.selectable_value(&mut c.logged_out, true, "means logged out when");
                        });
                    ui.label("status");
                    ui.add(
                        egui::TextEdit::singleline(&mut c.statuses)
                            .id_salt("check-statuses")
                            .desired_width(crate::panes::z(70.0))
                            .hint_text("200"),
                    );
                    ui.label("or matches");
                    ui.add(
                        egui::TextEdit::singleline(&mut c.pattern)
                            .id_salt("check-pattern")
                            .desired_width(crate::panes::z(160.0))
                            .hint_text("(?i)log out"),
                    );
                });
                ui.end_row();
                ui.label("Log in with");
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("check-login")
                        .selected_text(if c.login.is_empty() {
                            "(macro)"
                        } else {
                            c.login.as_str()
                        })
                        .show_ui(ui, |ui| {
                            for m in &macros {
                                ui.selectable_value(&mut c.login, m.clone(), m);
                            }
                        });
                    ui.label("check every");
                    ui.add(egui::DragValue::new(&mut c.every).range(0..=100_000));
                    ui.label("request(s)").on_hover_text(
                        "0: only by hand and when a browser crawl's traffic looks logged out",
                    );
                });
                ui.end_row();
                ui.label("");
                set = ui
                    .add_enabled(!macros.is_empty(), egui::Button::new("Set check"))
                    .on_disabled_hover_text("Add the login macro first")
                    .clicked();
                ui.end_row();
            });
        if set {
            match set_change(&self.profiles.check) {
                Ok(change) => self.update_selected(change),
                Err(e) => self.log.info(format!("session check: {e}")),
            }
        }
    }

    fn check_result(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        if self.profiles.check.running.as_deref() == Some(p.name.as_str()) {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("checking…");
            });
            return;
        }
        let Some((name, r)) = self.profiles.check.result.clone() else {
            return;
        };
        if name != p.name {
            return;
        }
        let mut open = None;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (text, color) = said(r.logged_in);
                ui.label("Check:");
                ui.label(RichText::new(text).color(color).strong());
                if let Some(st) = r.status {
                    ui.label(RichText::new(format!("status {st}")).weak());
                }
                if let Some(f) = r.flow_id
                    && ui.link(format!("flow #{f}")).clicked()
                {
                    open = Some(f);
                }
                if let Some(e) = &r.error {
                    ui.label(RichText::new(e).color(RED));
                }
            });
            if r.relogged_in {
                for s in &r.steps {
                    ui.horizontal(|ui| {
                        ui.label(format!("login {} step {}", s.r#macro, s.step));
                        if let Some(st) = s.status {
                            ui.label(RichText::new(st.to_string()).weak());
                        }
                        if let Some(f) = s.flow_id
                            && ui.link(format!("flow #{f}")).clicked()
                        {
                            open = Some(f);
                        }
                    });
                }
                let (text, color) = said(r.logged_in_after);
                ui.horizontal(|ui| {
                    ui.label("After logging in again:");
                    ui.label(RichText::new(text).color(color).strong());
                });
            }
        });
        if let Some(f) = open {
            self.open_in_history(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_are_read_and_checked() {
        assert_eq!(parse_statuses("200, 302 401").unwrap(), vec![200, 302, 401]);
        assert_eq!(parse_statuses("").unwrap(), Vec::<u32>::new());
        assert!(parse_statuses("20").is_err());
        assert!(parse_statuses("ok").is_err());
    }

    #[test]
    fn the_form_becomes_a_change() {
        let mut c = CheckUi {
            request: "flow:12".into(),
            logged_out: true,
            statuses: "302".into(),
            pattern: "(?i)sign in".into(),
            every: 5,
            login: "login".into(),
            ..CheckUi::default()
        };
        let Change::SetCheck(s) = set_change(&c).unwrap() else {
            panic!("a set_check change");
        };
        assert_eq!(s.expect, "logged_out");
        assert_eq!(s.statuses, vec![302]);
        assert_eq!(s.pattern.as_deref(), Some("(?i)sign in"));
        assert_eq!(s.every, 5);
        assert_eq!(
            s.step.and_then(|j| j.source),
            Some(pb::job_source::Source::FlowId(12))
        );
        c.statuses.clear();
        c.pattern.clear();
        assert!(set_change(&c).is_err());
        c.statuses = "200".into();
        c.request.clear();
        assert!(set_change(&c).is_err());
    }
}
