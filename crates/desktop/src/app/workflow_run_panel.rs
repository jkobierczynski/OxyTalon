//! A small floating panel for a workflow run started from a right-click
//! "Run workflow ▸" menu. A menu pick starts a detached `workflow_run`
//! job on the Dashboard; without this panel the run would be silent. The
//! panel opens at once, follows the job's progress and shows the result,
//! so the person always gets direct feedback.

use egui::{Color32, RichText};
use oxytalon_api::pb;
use serde_json::Value;

use super::{AMBER, App, GREEN, RED};

/// How the run looks right now, for colouring and wording.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Pending,
    Running,
    Done,
    Failed,
}

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Tone::Pending => Color32::GRAY,
            Tone::Running => AMBER,
            Tone::Done => GREEN,
            Tone::Failed => RED,
        }
    }
}

/// A snapshot of the run's job, copied out of the job list so the window
/// closure does not borrow the app.
struct Snap {
    state: String,
    sent: u64,
    total: u64,
    summary: Option<Value>,
}

impl Snap {
    fn of(j: &pb::Job) -> Self {
        Snap {
            state: j.state.clone(),
            sent: j.sent,
            total: j.total,
            summary: j
                .summary_json
                .as_ref()
                .and_then(|s| serde_json::from_str(s).ok()),
        }
    }
}

/// The live run panel.
pub(super) struct RunPanel {
    /// The workflow's menu label, shown as the heading.
    pub label: String,
    /// What the run is about ("request #12", a URL, …), from `Target::describe`.
    pub target: String,
    /// The job id, once the detached run reports it.
    pub job: Option<i64>,
    /// A start error (the run never began).
    pub error: Option<String>,
    /// Whether the summary has been asked for once it went terminal.
    pub summary_fetched: bool,
    /// The person closed the panel.
    pub closed: bool,
}

impl RunPanel {
    pub fn new(label: String, target: String) -> Self {
        Self {
            label,
            target,
            job: None,
            error: None,
            summary_fetched: false,
            closed: false,
        }
    }
}

/// The headline tone and line for the run's current state.
pub fn status(error: Option<&str>, state: Option<&str>, sent: u64, total: u64) -> (Tone, String) {
    if let Some(e) = error {
        return (Tone::Failed, format!("Could not start: {e}"));
    }
    match state {
        None => (Tone::Pending, "Starting…".into()),
        Some(s) if super::fuzzer::is_live(s) => {
            let line = if total > 0 {
                format!("Running — {sent}/{total} request(s) sent")
            } else {
                format!("Running — {sent} request(s) sent")
            };
            (Tone::Running, line)
        }
        Some("done") => (Tone::Done, "Finished".into()),
        Some("cancelled") => (Tone::Failed, "Cancelled".into()),
        Some("failed") => (Tone::Failed, "Failed".into()),
        Some(other) => (Tone::Done, other.to_string()),
    }
}

/// How many findings the run raised (the summary carries a list).
pub fn finding_count(v: &Value) -> u64 {
    match v.get("findings") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::Array(a)) => a.len() as u64,
        _ => 0,
    }
}

/// The label/value rows to show from a finished run's summary.
pub fn summary_rows(v: &Value) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    if let Some(s) = v.get("status").and_then(Value::as_str) {
        rows.push(("Status".into(), s.to_string()));
    }
    if let Some(n) = v.get("steps_run").and_then(Value::as_u64) {
        rows.push(("Steps run".into(), n.to_string()));
    }
    if let Some(n) = v.get("sends").and_then(Value::as_u64) {
        rows.push(("Requests sent".into(), n.to_string()));
    }
    rows.push(("Findings".into(), finding_count(v).to_string()));
    rows
}

/// The run's output line, if it has one.
pub fn output_of(v: &Value) -> Option<String> {
    v.get("output")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The last log lines of the summary (already capped by the daemon).
pub fn log_lines(v: &Value) -> Vec<String> {
    v.get("log")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|l| l.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

impl App {
    /// Draw the live run panel, if one is open, and act on its buttons.
    pub(super) fn run_panel_window(&mut self, ctx: &egui::Context) {
        let Some(mut panel) = self.run_panel.take() else {
            return;
        };

        // The detached run is a `workflow_run` job; read its live state.
        let snap = panel
            .job
            .and_then(|id| self.fuzzer.all_jobs().find(|j| j.id == id).map(Snap::of));
        let state = snap.as_ref().map(|s| s.state.as_str());
        let (tone, headline) = status(
            panel.error.as_deref(),
            state,
            snap.as_ref().map_or(0, |s| s.sent),
            snap.as_ref().map_or(0, |s| s.total),
        );
        let live = snap
            .as_ref()
            .is_some_and(|s| super::fuzzer::is_live(&s.state));
        let have_summary = snap.as_ref().and_then(|s| s.summary.as_ref()).is_some();

        // Once the run is terminal, ask for its summary once. The job is in
        // the list by now (an unknown `JobUpdated` reloads it), so the
        // `Reply::Job` lands in place and the summary shows next frame.
        let mut fetch = None;
        if !live
            && panel.error.is_none()
            && !panel.summary_fetched
            && !have_summary
            && let Some(id) = panel.job
            && state.is_some()
        {
            panel.summary_fetched = true;
            fetch = Some(id);
        }

        let mut open_dashboard = None;
        let mut open_console = false;
        let mut window_open = true;
        egui::Window::new("Workflow run")
            .collapsible(false)
            .resizable(false)
            .open(&mut window_open)
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0])
            .show(ctx, |ui| {
                ui.set_min_width(crate::panes::z(360.0));
                ui.label(RichText::new(&panel.label).strong());
                ui.label(RichText::new(format!("on {}", panel.target)).weak());
                ui.add_space(crate::panes::z(4.0));
                ui.label(RichText::new(&headline).color(tone.color()));

                if let Some(s) = snap.as_ref().and_then(|s| s.summary.as_ref()) {
                    ui.separator();
                    egui::Grid::new("workflow-run-summary")
                        .num_columns(2)
                        .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
                        .show(ui, |ui| {
                            for (k, v) in summary_rows(s) {
                                ui.label(RichText::new(k).weak());
                                ui.label(v);
                                ui.end_row();
                            }
                        });
                    if let Some(out) = output_of(s) {
                        ui.add_space(crate::panes::z(4.0));
                        ui.label(RichText::new("Output").weak());
                        ui.label(RichText::new(out).monospace());
                    }
                    let log = log_lines(s);
                    if !log.is_empty() {
                        ui.add_space(crate::panes::z(4.0));
                        ui.collapsing("Log", |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(crate::panes::z(140.0))
                                .show(ui, |ui| {
                                    for line in &log {
                                        ui.label(RichText::new(line).monospace());
                                    }
                                });
                        });
                    }
                }

                ui.add_space(crate::panes::z(6.0));
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(panel.job.is_some(), egui::Button::new("Open in Dashboard"))
                        .on_hover_text(
                            "Show this run among all jobs, with its results and findings",
                        )
                        .clicked()
                    {
                        open_dashboard = panel.job;
                    }
                    if ui
                        .button("Open console")
                        .on_hover_text(
                            "Open the Console view to watch any shell command this \
                             workflow started",
                        )
                        .clicked()
                    {
                        open_console = true;
                    }
                    if ui.button("Close").clicked() {
                        panel.closed = true;
                    }
                });
            });

        if let Some(id) = fetch {
            self.backend.get_job(id);
        }
        if let Some(id) = open_dashboard {
            self.open_job(id);
            panel.closed = true;
        }
        if open_console {
            self.view = crate::app::View::Console;
        }
        if !window_open {
            panel.closed = true;
        }
        if !panel.closed {
            // Keep ticking while the run is live or its summary is pending.
            if live || (!have_summary && panel.error.is_none()) {
                ctx.request_repaint_after(std::time::Duration::from_millis(400));
            }
            self.run_panel = Some(panel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_reads_the_state() {
        assert_eq!(status(None, None, 0, 0).0, Tone::Pending);
        let (tone, line) = status(None, Some("running"), 3, 10);
        assert_eq!(tone, Tone::Running);
        assert_eq!(line, "Running — 3/10 request(s) sent");
        // A passive workflow sends nothing, so no total.
        assert_eq!(
            status(None, Some("running"), 0, 0).1,
            "Running — 0 request(s) sent"
        );
        assert_eq!(status(None, Some("done"), 0, 0).0, Tone::Done);
        assert_eq!(status(None, Some("cancelled"), 0, 0).0, Tone::Failed);
        assert_eq!(status(None, Some("failed"), 0, 0).0, Tone::Failed);
        assert_eq!(status(Some("boom"), None, 0, 0).0, Tone::Failed);
    }

    #[test]
    fn summary_rows_and_findings() {
        let v = json!({
            "status": "ok",
            "steps_run": 4,
            "sends": 2,
            "findings": [{"id": 1}, {"id": 2}, {"id": 3}],
            "output": "token=abc",
            "log": ["step 1", "step 2"],
        });
        assert_eq!(finding_count(&v), 3);
        let rows = summary_rows(&v);
        assert_eq!(rows[0], ("Status".into(), "ok".into()));
        assert_eq!(rows[1], ("Steps run".into(), "4".into()));
        assert_eq!(rows[2], ("Requests sent".into(), "2".into()));
        assert_eq!(rows[3], ("Findings".into(), "3".into()));
        assert_eq!(output_of(&v).as_deref(), Some("token=abc"));
        assert_eq!(log_lines(&v), vec!["step 1", "step 2"]);
    }

    #[test]
    fn empty_output_is_none() {
        assert_eq!(output_of(&json!({"output": ""})), None);
        assert_eq!(output_of(&json!({})), None);
        assert_eq!(finding_count(&json!({"findings": 5})), 5);
        assert_eq!(finding_count(&json!({})), 0);
    }
}
