//! The Agent view: pending approvals with the exact bytes, approve and
//! reject, the agent policy and budget, the kill switch, and a live feed of
//! what agents did. Every action is one call on the backend.

use egui::{Color32, Key, KeyboardShortcut, Modifiers, RichText};
use oxytalon_api::pb;

use super::{AMBER, App, GREEN, RED};
use crate::client::Reply;
use crate::editor::ByteEditor;
use crate::state::{self, Agents};

pub struct AgentUi {
    pub state: Agents,
    selected: Option<u64>,
    view: ByteEditor,
    /// Which approval the byte view shows.
    shown: Option<u64>,
    reject_reason: String,
    focus_reason: bool,
    budget_input: String,
    stop_reason: String,
    /// An approve or reject is on its way for this id.
    deciding: Option<u64>,
}

impl Default for AgentUi {
    fn default() -> Self {
        Self {
            state: Agents::default(),
            selected: None,
            view: ByteEditor::new("approval-bytes", true),
            shown: None,
            reject_reason: String::new(),
            focus_reason: false,
            budget_input: String::new(),
            stop_reason: String::new(),
            deciding: None,
        }
    }
}

impl App {
    pub(super) fn agent_reload(&mut self) {
        self.backend.list_approvals();
        self.backend.get_agent_policy();
        self.backend.agent_feed();
    }

    pub(super) fn agent_event(&mut self, actor: &str, kind: &pb::event::Kind) {
        use pb::event::Kind as K;
        match kind {
            K::ApprovalRequested(r) => {
                self.log.info(format!(
                    "approval #{} requested by {actor}: {}",
                    r.id, r.summary
                ));
                self.backend.list_approvals();
                self.backend.agent_feed();
                if self.agent.selected.is_none() {
                    self.select_approval(r.id);
                }
            }
            K::ApprovalDecided(d) => {
                self.backend.list_approvals();
                self.backend.agent_feed();
                self.backend.get_agent_policy();
                if self.agent.selected == Some(d.id) {
                    self.backend.get_approval(d.id);
                }
            }
            K::AgentPolicyChanged(_) => self.backend.get_agent_policy(),
            K::FlowRecorded(f) if f.origin.starts_with("agent:") => self.backend.agent_feed(),
            _ => {}
        }
    }

    pub(super) fn agent_reply(&mut self, r: Reply) {
        match r {
            Reply::Approvals(list) => {
                self.agent.state.on_list(list);
                if self.agent.selected.is_none()
                    && let Some(first) = self.agent.state.pending().first().map(|a| a.id)
                {
                    self.select_approval(first);
                }
            }
            Reply::Approval(a) => {
                if Some(a.id) == self.agent.selected {
                    self.agent.view.set(a.request.clone());
                    self.agent.shown = Some(a.id);
                }
                self.agent.state.on_approval(*a);
            }
            Reply::Decided(a) => {
                self.agent.deciding = None;
                let id = a.id;
                let line = match (a.state.as_str(), &a.outcome) {
                    ("rejected", _) => format!("rejected approval #{id}"),
                    (_, Some(o)) if o.ok => format!(
                        "approved #{id}: ran{}",
                        o.flow_id
                            .map(|f| format!(", flow #{f}"))
                            .unwrap_or_default()
                    ),
                    (_, Some(o)) => format!(
                        "approved #{id}, but it failed: [{}] {}",
                        o.code.clone().unwrap_or_default(),
                        o.message
                    ),
                    _ => format!("approved #{id}"),
                };
                self.log.info(line);
                self.agent.state.on_approval(*a);
                // Move on to the next pending one.
                if self.agent.selected == Some(id) {
                    match self.agent.state.next_pending(id) {
                        Some(n) => self.select_approval(n),
                        None => self.backend.get_approval(id),
                    }
                }
                self.backend.agent_feed();
            }
            Reply::AgentPolicy(p) => {
                self.agent.budget_input = p.max_requests_per_hour.to_string();
                self.agent.state.policy = Some(p);
            }
            Reply::AgentFeed(flows, audit) => self.agent.state.set_feed(&flows, &audit),
            _ => {}
        }
    }

    pub(super) fn agent_error(&mut self, op: &'static str) {
        if matches!(op, "Approve" | "Reject") {
            self.agent.deciding = None;
            self.backend.list_approvals();
        }
    }

    fn select_approval(&mut self, id: u64) {
        if self.agent.selected != Some(id) {
            self.agent.selected = Some(id);
            self.agent.reject_reason.clear();
            self.agent.shown = None;
            self.agent.view.set(Vec::new());
        }
        self.backend.get_approval(id);
    }

    fn selected_pending(&self) -> Option<u64> {
        let id = self.agent.selected?;
        self.agent
            .state
            .approvals
            .iter()
            .find(|a| a.id == id && a.state == "pending")
            .map(|a| a.id)
            .filter(|_| self.agent.deciding.is_none())
    }

    fn approve_selected(&mut self) {
        if let Some(id) = self.selected_pending() {
            self.agent.deciding = Some(id);
            self.backend.approve(id);
        }
    }

    fn reject_selected(&mut self) {
        if let Some(id) = self.selected_pending() {
            self.agent.deciding = Some(id);
            let reason = std::mem::take(&mut self.agent.reject_reason);
            self.backend.reject(id, reason.trim().to_string());
        }
    }

    pub(super) fn stop_agents(&mut self) {
        let reason = std::mem::take(&mut self.agent.stop_reason);
        self.backend.stop_agents(reason.trim().to_string());
    }

    /// Ctrl+Shift+K stops every agent from any view.
    pub(super) fn agent_global_shortcuts(&mut self, ctx: &egui::Context) {
        let k = KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, Key::K);
        if ctx.input_mut(|i| i.consume_shortcut(&k)) {
            let stopped = self.agent.state.policy.as_ref().is_some_and(|p| p.stopped);
            if !stopped {
                self.stop_agents();
            }
        }
    }

    /// In the Agent view: Ctrl+Enter approves, Ctrl+D rejects (with the
    /// reason typed), Ctrl+R focuses the reason.
    pub(super) fn agent_shortcuts(&mut self, ctx: &egui::Context) {
        let cmd = |k| KeyboardShortcut::new(Modifiers::COMMAND, k);
        let pressed = |s: KeyboardShortcut| ctx.input_mut(|i| i.consume_shortcut(&s));
        if pressed(cmd(Key::Enter)) {
            self.approve_selected();
        }
        if pressed(cmd(Key::D)) {
            self.reject_selected();
        }
        if pressed(cmd(Key::R)) {
            self.agent.focus_reason = true;
        }
    }

    /// The tab label: pending count, and a warning when agents are stopped.
    pub(super) fn agent_tab_label(&self) -> RichText {
        let n = self.agent.state.pending_count();
        let stopped = self.agent.state.policy.as_ref().is_some_and(|p| p.stopped);
        let text = if n > 0 {
            format!("Agent ({n})")
        } else {
            "Agent".into()
        };
        if stopped {
            RichText::new(format!("{text} ■")).color(RED)
        } else if n > 0 {
            RichText::new(text).color(AMBER)
        } else {
            RichText::new(text)
        }
    }

    pub(super) fn agent_view(&mut self, ui: &mut egui::Ui) {
        self.policy_bar(ui);
        ui.separator();
        crate::panes::Pane::left("approvals")
            .resizable(true)
            .default_size(380.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.approval_list(ui);
            });
        crate::panes::Pane::bottom("agent-feed")
            .resizable(true)
            .default_size(220.0)
            .show(ui, |ui| self.feed(ui));
        crate::panes::rest(ui, "agent-feed", true, |ui| self.approval_detail(ui));
    }

    fn policy_bar(&mut self, ui: &mut egui::Ui) {
        let Some(p) = self.agent.state.policy.clone() else {
            ui.label(RichText::new("Loading the agent policy…").weak());
            return;
        };
        ui.horizontal(|ui| {
            ui.strong("Policy");
            let mut mode = p.mode.clone();
            let ask = ui
                .radio_value(&mut mode, "ask".to_string(), "Ask")
                .on_hover_text("Every agent action that sends traffic or changes state waits here for you");
            let auto = ui
                .radio_value(&mut mode, "auto".to_string(), "Auto")
                .on_hover_text("Agents may send and change within scope and budget without asking");
            if (ask.changed() || auto.changed()) && mode != p.mode {
                self.backend.set_agent_policy(Some(mode), None);
            }
            ui.separator();
            ui.label("Budget");
            ui.add(
                egui::TextEdit::singleline(&mut self.agent.budget_input)
                    .id_salt("agent-budget")
                    .desired_width(crate::panes::z(60.0)),
            );
            ui.label("requests / agent / hour (0: no limit)");
            let parsed = self.agent.budget_input.trim().parse::<u32>().ok();
            if ui
                .add_enabled(
                    parsed.is_some_and(|n| n != p.max_requests_per_hour),
                    egui::Button::new("Set"),
                )
                .clicked()
            {
                self.backend.set_agent_policy(None, parsed);
            }
            if !p.usage.is_empty() {
                ui.separator();
                let used: Vec<String> = p
                    .usage
                    .iter()
                    .map(|u| format!("{} {}", u.agent, u.requests_last_hour))
                    .collect();
                ui.label(RichText::new(format!("used: {}", used.join(", "))).weak());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if p.stopped {
                    if ui
                        .button(RichText::new("Resume agents").color(GREEN))
                        .clicked()
                    {
                        self.backend.resume_agents();
                    }
                    ui.label(
                        RichText::new(format!(
                            "■ AGENTS STOPPED by {}{}",
                            p.stopped_by.as_deref().unwrap_or("?"),
                            p.stop_reason
                                .as_deref()
                                .map(|r| format!(": {r}"))
                                .unwrap_or_default()
                        ))
                        .color(RED)
                        .strong(),
                    );
                } else {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("■ STOP ALL AGENTS")
                                    .color(Color32::WHITE)
                                    .strong(),
                            )
                            .fill(RED),
                        )
                        .on_hover_text("Kill switch (Ctrl+Shift+K): refuse every agent call and reject everything pending")
                        .clicked()
                    {
                        self.stop_agents();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.agent.stop_reason)
                            .id_salt("stop-reason")
                            .desired_width(crate::panes::z(160.0))
                            .hint_text("reason (optional)"),
                    );
                }
            });
        });
    }

    fn approval_list(&mut self, ui: &mut egui::Ui) {
        let pending: Vec<pb::Approval> = self.agent.state.pending().into_iter().cloned().collect();
        ui.strong(format!("Pending ({})", pending.len()));
        if pending.is_empty() {
            ui.label(
                RichText::new(
                    "Nothing waits for you. Agent actions that need approval appear here.",
                )
                .weak(),
            );
        }
        let row = |ui: &mut egui::Ui, a: &pb::Approval, selected: bool| {
            let color = match a.state.as_str() {
                "pending" => AMBER,
                "rejected" => RED,
                _ if a.outcome.as_ref().is_some_and(|o| !o.ok) => RED,
                _ => GREEN,
            };
            let text = format!(
                "#{} {} {} · {}",
                a.id,
                a.actor.trim_start_matches("agent:"),
                a.action,
                a.summary
            );
            ui.selectable_label(selected, RichText::new(text).monospace().color(color))
                .on_hover_text(&a.summary)
        };
        let decided: Vec<pb::Approval> = self.agent.state.decided().take(100).cloned().collect();
        let keys = crate::nav::ListNav::begin(
            ui,
            pending.iter().chain(&decided).map(|a| a.id),
            self.agent.selected,
        );
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("approvals-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                for a in &pending {
                    let r = row(ui, a, Some(a.id) == self.agent.selected);
                    keys.row(a.id, &r);
                    if r.clicked() {
                        pick = Some(a.id);
                    }
                }
                ui.add_space(crate::panes::z(8.0));
                ui.strong("Decided");
                if decided.is_empty() {
                    ui.label(RichText::new("None yet.").weak());
                }
                for a in &decided {
                    let r = row(ui, a, Some(a.id) == self.agent.selected);
                    keys.row(a.id, &r);
                    if r.clicked() {
                        pick = Some(a.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_approval(id);
        }
    }

    fn approval_detail(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.agent.selected else {
            ui.label(RichText::new("Select an approval.").weak());
            return;
        };
        let Some(a) = self
            .agent
            .state
            .approvals
            .iter()
            .find(|a| a.id == id)
            .cloned()
        else {
            ui.label("Loading…");
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("#{} {} by {}", a.id, a.action, a.actor))
                    .strong()
                    .monospace(),
            );
            if let Some(t) = &a.target {
                ui.label(RichText::new(format!("→ {t}")).monospace());
            }
            ui.label(
                RichText::new(format!(
                    "requested {} UTC · {} · {}",
                    state::clock(a.created_ms),
                    a.class,
                    a.state
                ))
                .weak(),
            );
        });
        ui.label(&a.summary);
        if let Some(w) = &a.budget_warning {
            ui.label(RichText::new(format!("Over budget now: {w}")).color(AMBER));
        }
        match a.state.as_str() {
            "pending" => {
                let busy = self.agent.deciding == Some(id);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(RichText::new("Approve").strong().color(GREEN)),
                        )
                        .on_hover_text("Run it exactly as shown (Ctrl+Enter). Scope still applies.")
                        .clicked()
                    {
                        self.approve_selected();
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new(RichText::new("Reject").color(RED)))
                        .on_hover_text("Ctrl+D; the agent sees the reason")
                        .clicked()
                    {
                        self.reject_selected();
                    }
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.agent.reject_reason)
                            .id_salt("reject-reason")
                            .desired_width(crate::panes::z(360.0))
                            .hint_text("reason for the agent (Ctrl+R)"),
                    );
                    if self.agent.focus_reason {
                        r.request_focus();
                        self.agent.focus_reason = false;
                    }
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        self.reject_selected();
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            }
            _ => {
                let mut line = format!("{} by {}", a.state, a.decided_by.as_deref().unwrap_or("?"));
                if let Some(ms) = a.decided_ms {
                    line.push_str(&format!(" at {} UTC", state::clock(ms)));
                }
                if let Some(r) = &a.reason {
                    line.push_str(&format!(": {r}"));
                }
                ui.label(RichText::new(line).strong());
                if let Some(o) = &a.outcome {
                    let text = if o.ok {
                        format!(
                            "ran: ok{}",
                            o.flow_id
                                .map(|f| format!(", flow #{f}"))
                                .unwrap_or_default()
                        )
                    } else {
                        format!(
                            "ran: [{}] {}",
                            o.code.clone().unwrap_or_default(),
                            o.message
                        )
                    };
                    ui.label(RichText::new(text).color(if o.ok { GREEN } else { RED }));
                }
            }
        }
        ui.label(
            RichText::new(format!("arguments: {}", a.args_json))
                .monospace()
                .weak(),
        );
        if a.request_len > 0 {
            ui.label(
                RichText::new(format!(
                    "Exact bytes it {} ({} bytes):",
                    if a.class == "send" {
                        "sends"
                    } else {
                        "forwards or drops"
                    },
                    a.request_len
                ))
                .strong(),
            );
            if self.agent.shown == Some(id) {
                self.agent.view.show(ui);
            } else {
                ui.spinner();
            }
        }
    }

    fn feed(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("What agents did");
            ui.label(RichText::new("flows sent by agents and audit entries, newest first").weak());
            if ui.small_button("Refresh").clicked() {
                self.backend.agent_feed();
            }
        });
        let mut open = None;
        egui::ScrollArea::vertical()
            .id_salt("agent-feed-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                if self.agent.state.feed.is_empty() {
                    ui.label(RichText::new("No agent activity yet.").weak());
                }
                for e in &self.agent.state.feed {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(state::clock(e.ts_ms)).monospace().weak());
                        let who = if e.actor.starts_with("agent:") {
                            RichText::new(&e.actor).monospace().color(super::BLUE)
                        } else {
                            RichText::new(&e.actor).monospace()
                        };
                        ui.label(who);
                        match e.flow_id {
                            Some(id) => {
                                if ui.link(RichText::new(&e.text).monospace()).clicked() {
                                    open = Some(id);
                                }
                            }
                            None => {
                                ui.label(RichText::new(&e.text).monospace());
                            }
                        }
                    });
                }
            });
        if let Some(id) = open {
            self.open_in_history(id);
        }
    }
}
