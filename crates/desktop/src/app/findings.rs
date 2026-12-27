//! The Findings view: findings of the passive checks with a severity and
//! status filter, the detail with evidence and a jump to the flow, and
//! status changes. Every action is one call on the backend.

use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::{AMBER, App, BLUE, GREEN, RED, verification};
use crate::client::Reply;
use crate::state;

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
const STATUSES: [(&str, &str); 6] = [
    ("", "all"),
    ("open,confirmed", "open or confirmed"),
    ("open", "open"),
    ("confirmed", "confirmed"),
    ("false_positive", "false positive"),
    ("fixed", "fixed"),
];

pub fn severity_color(s: &str) -> Color32 {
    match s {
        "critical" => Color32::from_rgb(200, 40, 120),
        "high" => RED,
        "medium" => AMBER,
        "low" => BLUE,
        _ => Color32::GRAY,
    }
}

fn status_label(s: &str) -> &str {
    match s {
        "false_positive" => "false positive",
        other => other,
    }
}

pub struct FindingsUi {
    list: Vec<pb::Finding>,
    counts: Option<pb::FindingCounts>,
    /// Shown severities, in [`SEVERITIES`] order.
    show: [bool; 5],
    /// Index into [`STATUSES`].
    status: usize,
    /// Shown tiers among confirmed, likely and tentative (refuted is the
    /// saved `findings_hide_refuted`).
    tiers: [bool; 3],
    /// Only the findings this job found.
    job: Option<i64>,
    /// The job field as typed.
    job_text: String,
    pub(super) selected: Option<i64>,
    detail: Option<pb::GetFindingReply>,
    note: String,
    passive: Option<pb::PassiveScanStatusReply>,
    /// Scan-to-scan diff: the two job ids and the last result.
    diff_was: String,
    diff_now: String,
    diff: Option<pb::FindingsDiffReply>,
    /// New events arrived since the last listing.
    stale: bool,
    last_load: Option<Instant>,
    scroll_to_selected: bool,
    /// Rows the list showed last frame: what Page Up and Page Down move.
    page: usize,
}

impl Default for FindingsUi {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            counts: None,
            show: [true; 5],
            status: 0,
            tiers: [true; 3],
            job: None,
            job_text: String::new(),
            selected: None,
            detail: None,
            note: String::new(),
            passive: None,
            diff_was: String::new(),
            diff_now: String::new(),
            diff: None,
            stale: false,
            last_load: None,
            scroll_to_selected: false,
            page: 20,
        }
    }
}

impl FindingsUi {
    fn filter(&self, show_refuted: bool) -> pb::FindingFilter {
        let all = self.show.iter().all(|s| *s);
        pb::FindingFilter {
            severities: if all {
                Vec::new()
            } else {
                SEVERITIES
                    .iter()
                    .zip(self.show)
                    .filter(|(_, on)| *on)
                    .map(|(s, _)| s.to_string())
                    .collect()
            },
            statuses: STATUSES[self.status]
                .0
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            tiers: tier_filter(self.tiers, show_refuted),
            job_id: self.job,
            ..Default::default()
        }
    }
}

/// A typed job id (`12` or `#12`); anything else means every job.
fn parse_job(text: &str) -> Option<i64> {
    text.trim()
        .trim_start_matches('#')
        .parse()
        .ok()
        .filter(|n: &i64| *n > 0)
}

/// The tiers to ask for: empty when every tier is shown (refuted
/// included), else the ticked ones.
fn tier_filter(tiers: [bool; 3], show_refuted: bool) -> Vec<String> {
    if show_refuted && tiers.iter().all(|t| *t) {
        return Vec::new();
    }
    verification::TIERS
        .iter()
        .zip(tiers.into_iter().chain([show_refuted]))
        .filter(|(_, on)| *on)
        .map(|(t, _)| t.to_string())
        .collect()
}

impl App {
    /// The filter the list shows (also what "Retest listed" retests).
    fn findings_filter(&self) -> pb::FindingFilter {
        self.findings.filter(!self.config.findings_hide_refuted)
    }

    /// Show the Findings view narrowed to the findings job `id` found.
    pub(super) fn findings_of_job(&mut self, id: i64) {
        self.findings.job = Some(id);
        self.findings.job_text = id.to_string();
        self.findings.selected = None;
        self.findings.detail = None;
        self.view = super::View::Findings;
        self.findings_reload();
    }

    /// How many findings the list shows.
    pub(super) fn findings_listed(&self) -> usize {
        self.findings.list.len()
    }

    pub(super) fn findings_reload(&mut self) {
        let no_tier = self.findings.tiers.iter().all(|t| !t) && self.config.findings_hide_refuted;
        if self.findings.show.iter().all(|s| !s) || no_tier {
            self.findings.list.clear();
        } else {
            self.backend.list_findings(self.findings_filter());
        }
        self.backend.passive_status();
        if let Some(id) = self.findings.selected {
            self.backend.get_finding(id);
            self.verify_load(id);
        }
        self.findings.stale = false;
        self.findings.last_load = Some(Instant::now());
    }

    pub(super) fn findings_event(&mut self, kind: &pb::event::Kind) {
        use pb::event::Kind as K;
        match kind {
            K::FindingRaised(f) => {
                if f.reopened {
                    self.log.info(format!(
                        "finding #{} reopened: seen again in flow #{}",
                        f.id, f.flow_id
                    ));
                }
                self.findings.stale = true;
            }
            K::FindingChanged(_) | K::CheckChanged(_) | K::SuppressRulesChanged(_) => {
                self.findings.stale = true
            }
            _ => {}
        }
    }

    /// Reload at most twice a second while findings keep arriving.
    pub(super) fn findings_tick(&mut self, ctx: &egui::Context) {
        if !self.findings.stale || !self.backend.is_connected() {
            return;
        }
        let wait = Duration::from_millis(500);
        match self.findings.last_load.map(|t| t.elapsed()) {
            Some(e) if e < wait => ctx.request_repaint_after(wait - e),
            _ => self.findings_reload(),
        }
    }

    pub(super) fn findings_reply(&mut self, r: Reply) {
        match r {
            Reply::Findings(f) => {
                self.findings.list = f.findings;
                self.findings.counts = f.counts;
                if self.findings.selected.is_none()
                    && let Some(first) = self.findings.list.first().map(|f| f.id)
                {
                    self.select_finding(first);
                }
            }
            Reply::Finding(d) => {
                if d.finding.as_ref().map(|f| f.id) == self.findings.selected {
                    if let Some(f) = &d.finding
                        && self.ext_may_have_flow_views()
                        && self.ext_views.finding_views.as_ref().map(|(i, _)| *i) != Some(f.id)
                    {
                        self.backend.ext_finding_views(f.id);
                    }
                    self.findings.detail = Some(*d);
                }
            }
            Reply::FindingsDiff(d) => {
                self.findings.diff = Some(*d);
            }
            Reply::FindingUpdated(f) => {
                self.log.info(format!(
                    "finding #{} marked {}",
                    f.id,
                    status_label(&f.status)
                ));
                self.findings.note.clear();
                self.findings_reload();
            }
            Reply::PassiveStatus(s) => self.findings.passive = Some(s),
            _ => {}
        }
    }

    /// Select finding `id` (from another view).
    pub(super) fn findings_select(&mut self, id: i64) {
        self.select_finding(id);
        self.findings.scroll_to_selected = true;
    }

    fn select_finding(&mut self, id: i64) {
        if self.findings.selected != Some(id) {
            self.findings.selected = Some(id);
            self.findings.detail = None;
            self.findings.note.clear();
            self.ext_views.finding_tab = None;
        }
        self.backend.get_finding(id);
        self.verify_load(id);
    }

    fn set_selected_status(&mut self, status: &'static str) {
        if let Some(id) = self.findings.selected {
            let note = self.findings.note.trim().to_string();
            self.backend
                .set_finding_status(id, status, (!note.is_empty()).then_some(note));
        }
    }

    /// Up, Down, Page Up, Page Down, Home and End move the selection when
    /// no text field has focus.
    pub(super) fn findings_shortcuts(&mut self, ctx: &egui::Context) {
        let Some(nav) = crate::nav::read(ctx) else {
            return;
        };
        let list = &self.findings.list;
        if list.is_empty() {
            return;
        }
        let pos = self
            .findings
            .selected
            .and_then(|id| list.iter().position(|f| f.id == id));
        let Some(next) = nav.target(pos, list.len(), self.findings.page) else {
            return;
        };
        let id = list[next].id;
        self.select_finding(id);
        self.findings.scroll_to_selected = true;
    }

    pub(super) fn findings_tab_label(&self, title: &str) -> RichText {
        match &self.findings.counts {
            Some(c) if c.open > 0 => {
                let text = format!("{title} ({})", c.open);
                if c.critical + c.high > 0 {
                    RichText::new(text).color(RED)
                } else {
                    RichText::new(text)
                }
            }
            _ => RichText::new(title),
        }
    }

    pub(super) fn findings_view(&mut self, ui: &mut egui::Ui) {
        self.verify_poll();
        self.findings_bar(ui);
        ui.separator();
        crate::panes::Pane::left("findings-list")
            .resizable(true)
            .default_size(560.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.findings_list(ui);
            });
        egui::ScrollArea::vertical()
            .id_salt("finding-detail")
            .auto_shrink(false)
            .show(ui, |ui| self.finding_detail(ui));
    }

    fn findings_bar(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.strong("Severity");
            let counts = self.findings.counts.unwrap_or_default();
            let n = [
                counts.critical,
                counts.high,
                counts.medium,
                counts.low,
                counts.info,
            ];
            for (i, sev) in SEVERITIES.iter().enumerate() {
                let label = RichText::new(format!("{sev} ({})", n[i])).color(severity_color(sev));
                changed |= ui.checkbox(&mut self.findings.show[i], label).changed();
            }
            ui.separator();
            ui.strong("Status");
            egui::ComboBox::from_id_salt("finding-status-filter")
                .selected_text(STATUSES[self.findings.status].1)
                .show_ui(ui, |ui| {
                    for (i, (_, label)) in STATUSES.iter().enumerate() {
                        changed |= ui
                            .selectable_value(&mut self.findings.status, i, *label)
                            .changed();
                    }
                });
            ui.separator();
            ui.strong("Verified");
            let tn = [counts.confirmed, counts.likely, counts.tentative];
            for (i, tier) in verification::TIERS[..3].iter().enumerate() {
                changed |= ui
                    .checkbox(
                        &mut self.findings.tiers[i],
                        RichText::new(format!("{tier} ({})", tn[i]))
                            .color(verification::tier_color(tier)),
                    )
                    .changed();
            }
            let mut show_refuted = !self.config.findings_hide_refuted;
            if ui
                .checkbox(&mut show_refuted, format!("Show refuted ({})", counts.refuted))
                .on_hover_text(
                    "Findings a verifier showed the payload did not cause, or a suppression \
                     rule hides. Shown greyed out.",
                )
                .changed()
            {
                self.config.findings_hide_refuted = !show_refuted;
                self.save_config();
                changed = true;
            }
            ui.separator();
            ui.strong("Job");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.findings.job_text)
                    .hint_text("any")
                    .desired_width(crate::panes::z(56.0)),
            );
            let r = r.on_hover_text(
                "Only the findings this job found: one of its requests showed them, or it \
                 verified or retested them. A job id from the Dashboard.",
            );
            if r.lost_focus() || r.changed() && self.findings.job_text.is_empty() {
                let job = parse_job(&self.findings.job_text);
                if job != self.findings.job {
                    self.findings.job = job;
                    changed = true;
                }
            }
            if self.findings.job.is_some() && ui.small_button("✕").on_hover_text("Every job").clicked() {
                self.findings.job = None;
                self.findings.job_text.clear();
                changed = true;
            }
            ui.separator();
            if ui
                .add_enabled(!self.findings.list.is_empty(), egui::Button::new("Retest listed…"))
                .on_hover_text("Retest every finding the filter selects (a retest job)")
                .clicked()
            {
                let filter = self.findings_filter();
                self.open_retest(None, filter);
            }
            if ui
                .button("Suppression rules…")
                .on_hover_text("The project's false-positive suppression rules")
                .clicked()
            {
                self.open_rule_editor();
            }
            if ui.button("Refresh").clicked() {
                changed = true;
            }
            ui.separator();
            if ui
                .button("Rescan flows")
                .on_hover_text(
                    "Run the enabled checks over every stored flow again (findings are not duplicated)",
                )
                .clicked()
            {
                self.log.info("rescanning stored flows…");
                self.backend.rescan_passive(true);
            }
            ui.separator();
            ui.collapsing("Diff two scans", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Was job");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.findings.diff_was)
                            .id_salt("diff-was")
                            .desired_width(crate::panes::z(60.0)),
                    );
                    ui.label("Now job");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.findings.diff_now)
                            .id_salt("diff-now")
                            .desired_width(crate::panes::z(60.0)),
                    );
                    let was = self.findings.diff_was.trim().parse::<i64>().ok();
                    let now = self.findings.diff_now.trim().parse::<i64>().ok();
                    if ui
                        .add_enabled(was.is_some() && now.is_some(), egui::Button::new("Diff"))
                        .on_hover_text(
                            "Which findings the later scan saw again, which are new, which it did \
                             not see again, and which marked fixed came back. Both scans are \
                             finished job ids (Fuzzer job list).",
                        )
                        .clicked()
                    {
                        let (was, now) = (was.expect("checked"), now.expect("checked"));
                        self.backend.findings_diff(was, now);
                    }
                });
                if let Some(d) = self.findings.diff.clone() {
                    let mut class = |ui: &mut egui::Ui, name: &str, list: &[pb::Finding]| {
                        ui.label(format!("{name} ({}):", list.len()));
                        for x in list {
                            let row = format!(
                                "  #{} {} [{}] {}",
                                x.id, x.severity, x.check_id, x.url
                            );
                            if ui.selectable_label(false, row).clicked() {
                                self.select_finding(x.id);
                            }
                        }
                    };
                    egui::ScrollArea::vertical()
                        .id_salt("findings-diff")
                        .max_height(crate::panes::z(220.0))
                        .show(ui, |ui| {
                            class(ui, "Still present", &d.still_present);
                            class(ui, "New", &d.new);
                            class(
                                ui,
                                "Not seen (by the later scan; retest before calling it fixed)",
                                &d.not_seen,
                            );
                            class(ui, "Reopened (marked fixed, seen again)", &d.reopened);
                        });
                }
            });
            if let Some(p) = &self.findings.passive {
                ui.label(
                    RichText::new(format!(
                        "{} of {} checks enabled · since the daemon started: {} flows scanned, {} skipped",
                        p.checks_enabled, p.checks_total, p.scanned, p.skipped
                    ))
                    .weak(),
                )
                .on_hover_text(
                    "Live scanning of recorded flows. Skipped: refused (no response) or out of scope. Rescans are not counted here.",
                );
                if p.dropped > 0 {
                    ui.label(
                        RichText::new(format!(
                            "{} flows not scanned (queue full): rescan",
                            p.dropped
                        ))
                        .color(RED),
                    );
                }
            }
        });
        if changed {
            self.findings.selected = None;
            self.findings.detail = None;
            self.findings_reload();
        }
    }

    fn findings_list(&mut self, ui: &mut egui::Ui) {
        let mut pick = None;
        let scroll = std::mem::take(&mut self.findings.scroll_to_selected);
        let mut row_h = 0.0f32;
        let out = egui::ScrollArea::vertical()
            .id_salt("findings-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                // Cut long titles and paths at the pane's edge: extended text
                // would hold the pane at its widest row and the divider could
                // not be dragged narrower.
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                if self.findings.list.is_empty() {
                    ui.label(
                        RichText::new(
                            "No findings match. Passive checks run on every in-scope flow the proxy records.",
                        )
                        .weak(),
                    );
                }
                for f in &self.findings.list {
                    let selected = Some(f.id) == self.findings.selected;
                    let refuted = f.tier == "refuted";
                    let r = ui
                        .horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{:<8}", f.severity))
                                    .monospace()
                                    .strong()
                                    .color(if refuted {
                                        Color32::GRAY
                                    } else {
                                        severity_color(&f.severity)
                                    }),
                            );
                            ui.label(
                                RichText::new(format!("{:<9}", f.tier))
                                    .monospace()
                                    .color(verification::tier_color(&f.tier)),
                            )
                            .on_hover_text(match &f.suppressed_by {
                                Some(r) => format!("verification tier; suppressed by rule {r}"),
                                None => "verification tier".to_string(),
                            });
                            let mut text = format!("#{} {}", f.id, f.title);
                            if f.occurrences > 1 {
                                text.push_str(&format!(" ×{}", f.occurrences));
                            }
                            let mut rt = RichText::new(text);
                            if matches!(f.status.as_str(), "false_positive" | "fixed") {
                                rt = rt.weak().strikethrough();
                            } else if refuted {
                                rt = rt.weak().italics();
                            }
                            let resp = ui.selectable_label(selected, rt).on_hover_text(format!(
                                "{} · {} · {}",
                                f.url,
                                status_label(&f.status),
                                f.tier
                            ));
                            ui.label(RichText::new(format!("{}{}", f.host, f.path)).weak());
                            resp
                        })
                        .inner;
                    if row_h == 0.0 {
                        row_h = r.rect.height() + ui.spacing().item_spacing.y;
                    }
                    if r.clicked() {
                        pick = Some(f.id);
                    }
                    if selected && scroll {
                        r.scroll_to_me(None);
                    }
                }
            });
        self.findings.page = crate::nav::page_rows(out.inner_rect.height(), row_h);
        crate::nav::note_list(ui.ctx(), out.inner_rect);
        if let Some(id) = pick {
            self.select_finding(id);
        }
    }

    fn finding_detail(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.findings.selected else {
            ui.label(RichText::new("Select a finding.").weak());
            return;
        };
        let Some(d) = self.findings.detail.clone() else {
            ui.spinner();
            return;
        };
        let Some(f) = d.finding else { return };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(f.severity.to_uppercase())
                    .strong()
                    .color(severity_color(&f.severity)),
            );
            ui.heading(format!("#{id} {}", f.title));
        });
        egui::Grid::new("finding-meta")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                let mut row = |k: &str, v: String| {
                    ui.label(RichText::new(k).strong());
                    ui.label(v);
                    ui.end_row();
                };
                row("URL", f.url.clone());
                if let Some(p) = &f.param {
                    row("Parameter", p.clone());
                }
                row(
                    "Check",
                    format!(
                        "{} (confidence {}, one finding per {})",
                        f.check_id, f.confidence, f.dedup
                    ),
                );
                if !f.source.is_empty() && f.source != "passive" {
                    row("Source", f.source.clone());
                }
                if let Some(p) = &f.payload {
                    row("Payload", format!("{p:?}"));
                }
                row(
                    "Seen",
                    format!(
                        "{} flow{} · first {} UTC · last update {} UTC",
                        f.occurrences,
                        if f.occurrences == 1 { "" } else { "s" },
                        state::clock(f.created_ms),
                        state::clock(f.updated_ms)
                    ),
                );
                let mut status = status_label(&f.status).to_string();
                if let Some(by) = &f.status_by {
                    status.push_str(&format!(" (by {by}"));
                    if let Some(ms) = f.status_ms {
                        status.push_str(&format!(", {} UTC", state::clock(ms)));
                    }
                    status.push(')');
                }
                if let Some(n) = &f.status_note {
                    status.push_str(&format!(": {n}"));
                }
                row("Status", status);
            });
        ui.add_space(crate::panes::z(4.0));
        ui.horizontal(|ui| {
            for (status, label, color) in [
                ("confirmed", "Confirm", GREEN),
                ("false_positive", "False positive", Color32::GRAY),
                ("fixed", "Fixed", BLUE),
                ("open", "Reopen", AMBER),
            ] {
                if ui
                    .add_enabled(
                        f.status != status,
                        egui::Button::new(RichText::new(label).color(color)),
                    )
                    .clicked()
                {
                    self.set_selected_status(status);
                }
            }
            if f.source == "manual"
                && ui
                    .button("Edit…")
                    .on_hover_text("Change this finding: it was recorded by hand")
                    .clicked()
            {
                self.edit_finding_form(&f);
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.findings.note)
                    .id_salt("finding-note")
                    .desired_width(crate::panes::z(320.0))
                    .hint_text("note (why; kept in the audit log)"),
            );
        });
        ui.add_space(crate::panes::z(4.0));
        if self.modules.enabled("workflows") {
            ui.horizontal(|ui| {
                self.workflow_run_submenu(ui, super::workflow_menu::Target::Finding(id));
            });
        }
        self.verify_section(ui, &f, &d.verifications);
        // Extension context actions for a finding, each running its command
        // with {"finding": id}; the result shows in a modal.
        let ext = self.modules.ext_actions("finding");
        if !ext.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Extensions:").weak());
                self.ext_action_items(ui, "finding", &serde_json::json!({ "finding": id }));
            });
        }
        ui.separator();
        // An extension may add finding views as tabs here; a selected one
        // replaces the built-in detail below (the header above stays).
        if self.ext_finding_tabs(ui, id) {
            return;
        }
        self.notes_line(ui, crate::notebook::Ref::finding(id));
        ui.label(&f.description);
        ui.add_space(crate::panes::z(6.0));
        if let Some(e) = &f.evidence {
            ui.horizontal(|ui| {
                ui.strong("Evidence");
                let range = match (e.start, e.end) {
                    (Some(a), Some(b)) => format!(", bytes {a}–{b}"),
                    _ => String::new(),
                };
                ui.label(
                    RichText::new(format!("in the {}{range}", e.location.replace('_', " "))).weak(),
                );
                if let Some(flow) = e.flow_id
                    && ui.link(format!("Open flow #{flow} in History")).clicked()
                {
                    self.open_flow(flow);
                }
                if ui
                    .link("Trace in Logger")
                    .on_hover_text("The request that raised it, its response, analysis and flows")
                    .clicked()
                {
                    self.logger_trace_finding(f.id);
                }
                if ui
                    .link("Save to Organizer…")
                    .on_hover_text("File this finding as evidence: a collection, tags, a note")
                    .clicked()
                {
                    self.organizer_save_form(super::organizer::SaveTarget::Finding(f.id));
                }
            });
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(&e.excerpt).monospace());
            });
        }
        ui.add_space(crate::panes::z(6.0));
        ui.strong("Remediation");
        ui.label(&f.remediation);
        ui.add_space(crate::panes::z(6.0));
        let mut class = Vec::new();
        if let Some(a) = &f.zap_alert {
            class.push(format!("ZAP alert {a}"));
        }
        if let Some(c) = f.cwe {
            class.push(format!("CWE-{c}"));
        }
        if let Some(w) = f.wasc {
            class.push(format!("WASC-{w}"));
        }
        if !class.is_empty() {
            ui.label(RichText::new(class.join(", ")).weak());
        }
        if !f.references.is_empty() {
            ui.strong("References");
            for r in &f.references {
                // Shown as text: the link targets come from the check, but
                // opening them is the user's call.
                ui.label(RichText::new(r).monospace().weak());
            }
        }
        ui.add_space(crate::panes::z(6.0));
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "Flows ({}{})",
                d.occurrences.len(),
                if (d.occurrences.len() as u64) < f.occurrences {
                    format!(" newest of {}", f.occurrences)
                } else {
                    String::new()
                }
            ));
            for o in &d.occurrences {
                if ui.link(format!("#{}", o.flow_id)).clicked() {
                    self.open_flow(o.flow_id);
                }
            }
        });
    }

    fn open_flow(&mut self, id: i64) {
        self.open_in_history(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_narrows_the_filter() {
        assert_eq!(parse_job("12"), Some(12));
        assert_eq!(parse_job(" #7 "), Some(7));
        assert_eq!(parse_job(""), None);
        assert_eq!(parse_job("0"), None);
        assert_eq!(parse_job("x"), None);
        let mut f = FindingsUi::default();
        assert_eq!(f.filter(true).job_id, None);
        f.job = Some(12);
        assert_eq!(f.filter(true).job_id, Some(12));
    }
}
