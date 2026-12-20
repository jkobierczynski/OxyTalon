//! The Access control view: run the access-control scans over recorded
//! flows — replay them under other identities (identity replay), swap other
//! identities' object ids into one (horizontal IDOR), or replay one as a
//! lower identity as-is and with other verbs (vertical checks) — and read
//! the results: each run's matrix (rows are what was replayed, columns the
//! identities, each cell the verdict, a click opens the replay in History),
//! the runs of this session, and the access findings the daemon has stored.
//! Synchronous sends, like the CLI; every request goes through the daemon's
//! scope-checked connector. "Access check…" on a History flow opens this view
//! with the flow filled in.

use std::sync::mpsc::Receiver;

use egui::RichText;
use oxytalon_api::pb;

use super::findings::severity_color;
use super::{AMBER, App, GREEN, RED, View};
use crate::client::{AccessReport, ApiError, Reply};

/// The scan kinds the view offers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Identity,
    Horizontal,
    Vertical,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Identity => "Identity replay",
            Mode::Horizontal => "Horizontal IDOR",
            Mode::Vertical => "Vertical checks",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Mode::Identity => {
                "Replay the flows under each identity and compare the replies with the baseline. A served same-resource reply is broken access control."
            }
            Mode::Horizontal => {
                "Swap each identity's own object ids into the flow's id slots and compare. A served same-resource reply is an insecure direct object reference."
            }
            Mode::Vertical => {
                "Replay the flow as each lower identity as-is (route) and with each other method. A served same-resource reply is vertical privilege escalation."
            }
        }
    }
}

/// One finished run, kept for this session.
struct Run {
    title: String,
    report: AccessReport,
}

pub(super) struct AccessUi {
    mode: Mode,
    /// Flow ids, comma or space separated.
    flows: String,
    /// Comma-separated identity names; `unauthenticated` is built in.
    profiles: String,
    /// For the horizontal mode: `profile=flow[,flow…]` per line.
    swaps: String,
    /// For the vertical mode: methods to swap to (comma separated).
    methods: String,
    /// The identities should be denied the request (a role model): matches
    /// are then High instead of Low.
    expect_denied: bool,
    busy: bool,
    /// What the running scan is (its title once it answers).
    pending: Option<String>,
    error: Option<String>,
    /// This session's runs, newest last.
    runs: Vec<Run>,
    /// The run shown, an index into `runs`.
    shown: Option<usize>,
    /// The stored access findings.
    findings: Option<Result<Vec<pb::Finding>, String>>,
    findings_rx: Option<Receiver<Result<pb::ListFindingsReply, String>>>,
    profiles_asked: bool,
}

impl Default for AccessUi {
    fn default() -> Self {
        Self {
            mode: Mode::Identity,
            flows: String::new(),
            profiles: "unauthenticated".to_string(),
            swaps: String::new(),
            methods: String::new(),
            expect_denied: false,
            busy: false,
            pending: None,
            error: None,
            runs: Vec::new(),
            shown: None,
            findings: None,
            findings_rx: None,
            profiles_asked: false,
        }
    }
}

/// Split a comma or space separated list.
fn list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Flow ids from the form (`#12` and `12` both read).
fn flow_ids(s: &str) -> Result<Vec<i64>, String> {
    list(s)
        .iter()
        .map(|f| {
            f.trim_start_matches('#')
                .parse::<i64>()
                .map_err(|_| format!("{f:?} is not a flow id"))
        })
        .collect()
}

/// The horizontal mode's swaps: `profile=flow[,flow…]` per line.
fn swaps(s: &str) -> Result<Vec<pb::IdSwap>, String> {
    let mut out = Vec::new();
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((profile, flows)) = line.split_once('=') else {
            return Err("each swap line is profile=flow[,flow…]".to_string());
        };
        out.push(pb::IdSwap {
            profile: profile.trim().to_string(),
            source_flows: flow_ids(flows)?,
        });
    }
    if out.is_empty() {
        return Err("name at least one swap: profile=flow[,flow…]".to_string());
    }
    Ok(out)
}

impl App {
    /// "Access check…" on a History flow: the Access control view, with the
    /// flow filled in.
    pub(super) fn open_access_flow(&mut self, id: i64) {
        self.view = View::Access;
        self.access.flows = id.to_string();
        self.access.error = None;
    }

    pub(super) fn access_reply(&mut self, r: Reply) {
        let Reply::AccessScan(report) = r else {
            return;
        };
        let a = &mut self.access;
        a.busy = false;
        let title = a.pending.take().unwrap_or_else(|| "access check".into());
        a.runs.push(Run {
            title,
            report: *report,
        });
        a.shown = Some(a.runs.len() - 1);
        // New findings may have been raised.
        a.findings_rx = Some(self.backend.findings_polled(access_filter()));
    }

    /// A failed access scan: shown in the view.
    pub(super) fn access_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if !op.starts_with("RunAccessScan")
            && !op.starts_with("RunHorizontalScan")
            && !op.starts_with("RunVerticalScan")
        {
            return false;
        }
        self.access.busy = false;
        self.access.pending = None;
        self.access.error = Some(format!("[{}] {}", err.code, err.message));
        true
    }

    pub(super) fn access_view(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.access.findings_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.access.findings_rx = None;
                    self.access.findings = Some(r.map(|r| r.findings));
                }
                Err(_) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100)),
            }
        }
        if self.backend.is_connected() {
            if self.access.findings.is_none() && self.access.findings_rx.is_none() {
                self.access.findings_rx = Some(self.backend.findings_polled(access_filter()));
            }
            if self.profiles.list.is_empty() && !self.access.profiles_asked {
                self.access.profiles_asked = true;
                self.backend.list_sessions();
            }
        }
        egui::ScrollArea::vertical()
            .id_salt("access-view")
            .show(ui, |ui| {
                ui.heading("Access control");
                ui.label(
                    RichText::new(
                        "Sends real requests through the daemon (out-of-scope ones are refused \
                         and never sent). Identities are session profiles; `unauthenticated` is \
                         the built-in anonymous identity (no session, Cookie and Authorization \
                         stripped). For a whole API, use the API view's Authorization matrix; \
                         for a crawl as each role, the multi-role-access playbook.",
                    )
                    .weak(),
                );
                ui.horizontal(|ui| {
                    if ui.button("API authorization matrix").clicked() {
                        self.view = View::Api;
                    }
                    if ui.button("Playbooks").clicked() {
                        self.view = View::Playbooks;
                    }
                    if ui
                        .button("Access requests in History")
                        .on_hover_text("History filtered to the replays access checks sent")
                        .clicked()
                    {
                        self.filter_input = "component=access".to_string();
                        self.apply_filter();
                        self.view = View::History;
                    }
                });
                ui.separator();
                self.access_form(ui);
                ui.separator();
                self.access_runs(ui);
                ui.separator();
                self.access_findings(ui);
            });
    }

    fn access_form(&mut self, ui: &mut egui::Ui) {
        let mut run = false;
        let a = &mut self.access;
        ui.horizontal(|ui| {
            for m in [Mode::Identity, Mode::Horizontal, Mode::Vertical] {
                ui.selectable_value(&mut a.mode, m, m.label());
            }
        });
        ui.label(RichText::new(a.mode.hint()).weak());
        ui.add_space(crate::panes::z(6.0));
        egui::Grid::new("access-form")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label(if a.mode == Mode::Identity {
                    "Flows"
                } else {
                    "Flow"
                });
                ui.add(
                    egui::TextEdit::singleline(&mut a.flows)
                        .desired_width(crate::panes::z(360.0))
                        .hint_text(if a.mode == Mode::Identity {
                            "History flow ids, e.g. 12, 15"
                        } else {
                            "one History flow id"
                        }),
                );
                ui.end_row();
                if a.mode != Mode::Horizontal {
                    ui.label("Identities");
                    ui.add(
                        egui::TextEdit::singleline(&mut a.profiles)
                            .desired_width(crate::panes::z(360.0))
                            .hint_text("comma separated, e.g. user, unauthenticated"),
                    );
                    ui.end_row();
                }
                if a.mode == Mode::Horizontal {
                    ui.label("Swaps");
                    ui.add(
                        egui::TextEdit::multiline(&mut a.swaps)
                            .desired_width(crate::panes::z(360.0))
                            .desired_rows(3)
                            .hint_text("one per identity: profile=flow[,flow…]\ne.g. user=12,13"),
                    );
                    ui.end_row();
                }
                if a.mode == Mode::Vertical {
                    ui.label("Methods");
                    ui.add(
                        egui::TextEdit::singleline(&mut a.methods)
                            .desired_width(crate::panes::z(360.0))
                            .hint_text("comma separated; empty = GET, POST, PUT, PATCH, DELETE"),
                    );
                    ui.end_row();
                }
                if a.mode != Mode::Horizontal {
                    ui.label("");
                    ui.checkbox(
                        &mut a.expect_denied,
                        "These identities should be denied (rate matches High)",
                    )
                    .on_hover_text(
                        "Without it, a same-resource reply is a Low, unconfirmed finding: \
                         identities of equal privilege, or a page everyone may see, get the \
                         same reply by design.",
                    );
                    ui.end_row();
                }
            });
        if !self.profiles.list.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Profiles:").weak());
                let mut names: Vec<String> = vec!["unauthenticated".to_string()];
                names.extend(self.profiles.list.iter().map(|p| p.name.clone()));
                for name in names {
                    if ui
                        .small_button(&name)
                        .on_hover_text("Add to the identities")
                        .clicked()
                    {
                        let a = &mut self.access;
                        if a.mode == Mode::Horizontal {
                            if !a.swaps.is_empty() && !a.swaps.ends_with('\n') {
                                a.swaps.push('\n');
                            }
                            a.swaps.push_str(&format!("{name}="));
                        } else if !list(&a.profiles).contains(&name) {
                            if !a.profiles.trim().is_empty() {
                                a.profiles.push_str(", ");
                            }
                            a.profiles.push_str(&name);
                        }
                    }
                }
            });
        }
        let a = &mut self.access;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !a.busy,
                    egui::Button::new(if a.busy { "Sending…" } else { "Run" }),
                )
                .clicked()
            {
                run = true;
            }
            if a.busy {
                ui.spinner();
            }
            if let Some(e) = &a.error {
                ui.label(RichText::new(e).color(RED));
            }
        });
        if run {
            self.access_run();
        }
    }

    fn access_runs(&mut self, ui: &mut egui::Ui) {
        ui.strong("Runs this session");
        if self.access.runs.is_empty() {
            ui.label(RichText::new("No access check has run since the app started.").weak());
            return;
        }
        let mut pick = None;
        ui.horizontal_wrapped(|ui| {
            for (i, r) in self.access.runs.iter().enumerate().rev() {
                let label = if r.report.findings > 0 {
                    RichText::new(format!("{} · {} new", r.title, r.report.findings)).color(RED)
                } else {
                    RichText::new(&r.title)
                };
                if ui
                    .selectable_label(self.access.shown == Some(i), label)
                    .clicked()
                {
                    pick = Some(i);
                }
            }
        });
        if let Some(i) = pick {
            self.access.shown = Some(i);
        }
        let Some(r) = self.access.shown.and_then(|i| self.access.runs.get(i)) else {
            return;
        };
        let mut open = None;
        ui.horizontal(|ui| {
            ui.strong(&r.title);
            if r.report.findings > 0 {
                ui.label(RichText::new(format!("{} new finding(s)", r.report.findings)).color(RED));
            } else {
                ui.label(RichText::new("no new findings").weak());
            }
        });
        egui::ScrollArea::horizontal()
            .id_salt("access-matrix")
            .show(ui, |ui| {
                egui::Grid::new("access-matrix-grid")
                    .striped(true)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("");
                        for col in &r.report.columns {
                            ui.strong(RichText::new(col).small());
                        }
                        ui.end_row();
                        for row in &r.report.rows {
                            ui.strong(RichText::new(&row.label).small());
                            for cell in &row.cells {
                                match cell {
                                    Some(cell) => {
                                        let color = cell_color(&cell.verdict);
                                        let text = if cell.similarity > 0.0 {
                                            format!(
                                                "{} · {} · {:.0}%",
                                                cell.verdict,
                                                cell.test_status,
                                                cell.similarity * 100.0
                                            )
                                        } else {
                                            format!("{} · {}", cell.verdict, cell.test_status)
                                        };
                                        let resp = ui.add(
                                            egui::Label::new(
                                                RichText::new(text).color(color).small(),
                                            )
                                            .sense(egui::Sense::click()),
                                        );
                                        if let Some(f) = cell.test_flow
                                            && resp
                                                .on_hover_text(format!(
                                                    "Click: the replay (flow #{f}) in History"
                                                ))
                                                .clicked()
                                        {
                                            open = Some(f);
                                        }
                                    }
                                    None => {
                                        ui.label(RichText::new("—").weak().small());
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
            });
        if let Some(f) = open {
            self.open_in_history(f);
        }
    }

    fn access_findings(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Access findings");
            if ui.button("Refresh").clicked() {
                self.access.findings_rx = Some(self.backend.findings_polled(access_filter()));
            }
        });
        let list = match &self.access.findings {
            None => {
                ui.spinner();
                return;
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
                return;
            }
            Some(Ok(l)) => l.clone(),
        };
        if list.is_empty() {
            ui.label(RichText::new("No access-control findings stored.").weak());
            return;
        }
        let mut open = None;
        egui::Grid::new("access-findings")
            .num_columns(5)
            .striped(true)
            .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                for h in ["Severity", "Tier", "Title", "Where", "Parameter"] {
                    ui.label(RichText::new(h).strong().small());
                }
                ui.end_row();
                for f in &list {
                    ui.label(
                        RichText::new(f.severity.to_uppercase())
                            .small()
                            .color(severity_color(&f.severity)),
                    );
                    ui.label(RichText::new(&f.tier).small());
                    if ui
                        .link(&f.title)
                        .on_hover_text("Open in the Findings view")
                        .clicked()
                    {
                        open = Some(f.id);
                    }
                    ui.label(RichText::new(&f.url).monospace().small());
                    ui.label(
                        RichText::new(f.param.as_deref().unwrap_or(""))
                            .monospace()
                            .small(),
                    );
                    ui.end_row();
                }
            });
        if let Some(id) = open {
            self.view = View::Findings;
            self.findings_reload();
            self.findings_select(id);
        }
    }

    fn access_run(&mut self) {
        let a = &mut self.access;
        a.error = None;
        let flows = match flow_ids(&a.flows) {
            Ok(f) if !f.is_empty() => f,
            Ok(_) => {
                a.error = Some("name a flow id (from History)".to_string());
                return;
            }
            Err(e) => {
                a.error = Some(e);
                return;
            }
        };
        if a.mode != Mode::Identity && flows.len() != 1 {
            a.error = Some(format!("{} takes one flow", a.mode.label()));
            return;
        }
        let profiles = list(&a.profiles);
        if a.mode != Mode::Horizontal && profiles.is_empty() {
            a.error = Some("name at least one identity".to_string());
            return;
        }
        let ids = flows
            .iter()
            .map(|f| format!("#{f}"))
            .collect::<Vec<_>>()
            .join(", ");
        match a.mode {
            Mode::Identity => {
                self.backend.run_access_scan(pb::RunAccessScanRequest {
                    flows,
                    profiles,
                    baseline_profile: None,
                    similarity: 0.0,
                    expect_denied: a.expect_denied,
                });
            }
            Mode::Horizontal => {
                let sw = match swaps(&a.swaps) {
                    Ok(s) => s,
                    Err(e) => {
                        a.error = Some(e);
                        return;
                    }
                };
                self.backend
                    .run_horizontal_scan(pb::RunHorizontalScanRequest {
                        flow: flows[0],
                        swaps: sw,
                        similarity: 0.0,
                    });
            }
            Mode::Vertical => {
                self.backend.run_vertical_scan(pb::RunVerticalScanRequest {
                    flow: flows[0],
                    profiles,
                    methods: list(&a.methods),
                    similarity: 0.0,
                    expect_denied: a.expect_denied,
                });
            }
        }
        a.busy = true;
        a.pending = Some(format!("{} {ids}", a.mode.label()));
    }
}

/// The stored access-control findings.
fn access_filter() -> pb::FindingFilter {
    pb::FindingFilter {
        source: Some("access".to_string()),
        ..Default::default()
    }
}

/// The color a verdict cell gets.
fn cell_color(verdict: &str) -> egui::Color32 {
    match verdict {
        "same resource" => RED,
        "enforced" => GREEN,
        "different" => AMBER,
        _ => egui::Color32::GRAY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flows_and_lists_read_loosely() {
        assert_eq!(flow_ids("12, #15 7").unwrap(), vec![12, 15, 7]);
        assert!(flow_ids("12, x").is_err());
        assert_eq!(list(" a, b ,,c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn swaps_need_a_profile_and_flows() {
        let s = swaps("alice=1,2\n\nbob = 3").unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].profile, "alice");
        assert_eq!(s[0].source_flows, vec![1, 2]);
        assert_eq!(s[1].source_flows, vec![3]);
        assert!(swaps("alice").is_err());
        assert!(swaps("").is_err());
    }
}
