//! The "Access check…" dialog: run the access-control scans over a recorded
//! flow from History — replay it under other identities (identity replay),
//! swap other identities' object ids into it (horizontal IDOR), or replay it
//! as a lower identity as-is and with other verbs (vertical checks). The
//! results are a matrix: rows are what was replayed, columns the identities,
//! each cell the verdict. Synchronous sends, like the CLI; every request goes
//! through the daemon's scope-checked connector.

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, GREEN, RED};
use crate::client::{ApiError, Reply};

/// The scan kinds the dialog offers.
#[derive(Clone, Copy, PartialEq, Eq)]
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
                "Replay the flow under each identity and compare the replies with the baseline. A served same-resource reply is broken access control."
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

pub struct AccessDialog {
    flow: i64,
    mode: Mode,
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
    pub(super) error: Option<String>,
}

#[derive(Default)]
pub(super) struct AccessUi {
    dialog: Option<AccessDialog>,
}

impl App {
    /// "Access check…" on a History flow.
    pub(super) fn open_access_flow(&mut self, id: i64) {
        self.access.dialog = Some(AccessDialog {
            flow: id,
            mode: Mode::Identity,
            profiles: "unauthenticated".to_string(),
            swaps: String::new(),
            methods: String::new(),
            expect_denied: false,
            busy: false,
            error: None,
        });
    }

    pub(super) fn access_reply(&mut self, r: Reply) {
        let Reply::AccessScan(report) = r else {
            return;
        };
        let Some(d) = &mut self.access.dialog else {
            return;
        };
        d.busy = false;
        // Keep the dialog open: the matrix is the result view.
        self.access_matrix = Some(*report);
    }

    /// A failed access scan: shown in the dialog.
    pub(super) fn access_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if !op.starts_with("RunAccessScan")
            && !op.starts_with("RunHorizontalScan")
            && !op.starts_with("RunVerticalScan")
        {
            return false;
        }
        if let Some(d) = &mut self.access.dialog {
            d.busy = false;
            d.error = Some(format!("[{}] {}", err.code, err.message));
            return true;
        }
        false
    }

    /// The "Access check" dialog, when open.
    pub(super) fn access_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.access.dialog.take() else {
            return;
        };
        let mut run = None;
        let mut close = false;
        egui::Modal::new(egui::Id::unique("access-check")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(760.0));
            ui.heading(format!("Access check: flow #{}", d.flow));
            ui.label(
                RichText::new(
                    "Sends real requests through the daemon (out-of-scope ones are refused \
                     and never sent). Identities are session profiles; `unauthenticated` is \
                     the built-in anonymous identity (no session, Cookie and Authorization \
                     stripped).",
                )
                .weak(),
            );
            ui.add_space(crate::panes::z(6.0));
            ui.horizontal(|ui| {
                for m in [Mode::Identity, Mode::Horizontal, Mode::Vertical] {
                    ui.selectable_value(&mut d.mode, m, m.label());
                }
            });
            ui.label(RichText::new(d.mode.hint()).weak());
            ui.add_space(crate::panes::z(6.0));
            egui::Grid::new("access-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    if d.mode != Mode::Horizontal {
                        ui.label("Identities");
                        ui.add(
                            egui::TextEdit::singleline(&mut d.profiles)
                                .desired_width(crate::panes::z(360.0))
                                .hint_text("comma separated, e.g. user, unauthenticated"),
                        );
                        ui.end_row();
                    }
                    if d.mode == Mode::Horizontal {
                        ui.label("Swaps");
                        ui.add(
                            egui::TextEdit::multiline(&mut d.swaps)
                                .desired_width(crate::panes::z(360.0))
                                .desired_rows(3)
                                .hint_text(
                                    "one per identity: profile=flow[,flow…]\ne.g. user=12,13",
                                ),
                        );
                        ui.end_row();
                    }
                    if d.mode == Mode::Vertical {
                        ui.label("Methods");
                        ui.add(
                            egui::TextEdit::singleline(&mut d.methods)
                                .desired_width(crate::panes::z(360.0))
                                .hint_text(
                                    "comma separated; empty = GET, POST, PUT, PATCH, DELETE",
                                ),
                        );
                        ui.end_row();
                    }
                    if d.mode != Mode::Horizontal {
                        ui.label("");
                        ui.checkbox(
                            &mut d.expect_denied,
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
            ui.add_space(crate::panes::z(6.0));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !d.busy,
                        egui::Button::new(if d.busy { "Sending…" } else { "Run" }),
                    )
                    .clicked()
                {
                    run = Some(());
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
                if let Some(e) = &d.error {
                    ui.label(RichText::new(e).color(RED));
                }
            });

            // The matrix, when a scan has run.
            if let Some(m) = &self.access_matrix {
                ui.add_space(crate::panes::z(8.0));
                ui.separator();
                ui.horizontal(|ui| {
                    ui.strong("Matrix");
                    if m.findings > 0 {
                        ui.label(
                            RichText::new(format!("{} new finding(s)", m.findings)).color(RED),
                        );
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
                                for col in &m.columns {
                                    ui.strong(RichText::new(col).small());
                                }
                                ui.end_row();
                                for row in &m.rows {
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
                                                    format!(
                                                        "{} · {}",
                                                        cell.verdict, cell.test_status
                                                    )
                                                };
                                                ui.label(RichText::new(text).color(color).small());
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
            }
        });
        if close {
            self.access_matrix = None;
        } else {
            self.access.dialog = Some(d);
        }
        if run.is_some() {
            self.access_run();
        }
    }

    fn access_run(&mut self) {
        let Some(d) = &self.access.dialog else {
            return;
        };
        let mode = d.mode;
        let profiles_text = d.profiles.clone();
        let swaps_text = d.swaps.clone();
        let methods_text = d.methods.clone();
        let flow = d.flow;
        let expect_denied = d.expect_denied;
        if let Some(dd) = &mut self.access.dialog {
            dd.busy = true;
            dd.error = None;
        }
        self.access_matrix = None;
        match mode {
            Mode::Identity => {
                self.backend.run_access_scan(pb::RunAccessScanRequest {
                    flows: vec![flow],
                    profiles: profiles_text
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                    baseline_profile: None,
                    similarity: 0.0,
                    expect_denied,
                });
            }
            Mode::Horizontal => {
                let mut swaps = Vec::new();
                for line in swaps_text.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let Some((profile, flows)) = line.split_once('=') else {
                        if let Some(dd) = &mut self.access.dialog {
                            dd.busy = false;
                            dd.error = Some("each swap line is profile=flow[,flow…]".to_string());
                        }
                        return;
                    };
                    swaps.push(pb::IdSwap {
                        profile: profile.trim().to_string(),
                        source_flows: flows
                            .split(',')
                            .filter_map(|f| f.trim().parse::<i64>().ok())
                            .collect(),
                    });
                }
                self.backend
                    .run_horizontal_scan(pb::RunHorizontalScanRequest {
                        flow,
                        swaps,
                        similarity: 0.0,
                    });
            }
            Mode::Vertical => {
                self.backend.run_vertical_scan(pb::RunVerticalScanRequest {
                    flow,
                    profiles: profiles_text
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                    methods: methods_text
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                    similarity: 0.0,
                    expect_denied,
                });
            }
        }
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
