//! The Playbooks view: start a built-in playbook (a chain of jobs under one
//! approval) and follow its runs. The left column lists the runs (playbook
//! jobs from the shared job list), the right side the start form or the
//! selected run: each step with its state, the job it started (opened in the
//! view that shows that job's results) and its note. Nothing here has engine
//! logic: it uses `ListPlaybooks`, `StartPlaybook`, the job list and
//! `ControlJob`.

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use egui::RichText;
use oxytalon_api::pb;
use serde::Deserialize;
use serde_json::{Value, json};

use super::fuzzer::is_live;
use super::{AMBER, App, GREEN, RED, View};

/// How often the job list is asked for again while the view is on screen
/// (job events keep it live in between).
const REFRESH: Duration = Duration::from_secs(3);

/// One built-in playbook, as `ListPlaybooks` gives it.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub(super) struct Template {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub modules: Vec<String>,
}

impl Template {
    /// Whether the playbook runs on a stored API model (one it does not
    /// infer itself first).
    fn needs_api(&self) -> bool {
        self.steps.iter().any(|s| s.starts_with("api "))
            && !self.steps.iter().any(|s| s.contains("infer"))
    }

    /// Whether the playbook crawls as each identity (session profiles).
    fn needs_identities(&self) -> bool {
        self.steps
            .iter()
            .any(|s| s.contains("each role") || s.contains("authz"))
    }

    /// Whether the playbook starts from seed URLs.
    fn needs_seeds(&self) -> bool {
        !self.needs_api() || self.steps.iter().any(|s| s.contains("crawl"))
    }
}

/// One step of a run, from the job's summary (or its plan before it ran).
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct StepRow {
    pub step: String,
    pub state: String,
    pub child_job: Option<i64>,
    pub sent: u64,
    pub estimated: Option<u64>,
    pub note: String,
}

/// The steps of a playbook job: the outcomes it recorded, then the planned
/// steps it has not reached yet.
pub(super) fn step_rows(job: &pb::Job) -> Vec<StepRow> {
    let config: Value = serde_json::from_str(&job.config_json).unwrap_or(Value::Null);
    let summary: Value = job
        .summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Null);
    let planned: Vec<&Value> = config["steps"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let mut rows: Vec<StepRow> = summary["steps"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|o| StepRow {
                    step: o["step"].as_str().unwrap_or("").to_string(),
                    state: o["state"].as_str().unwrap_or("").to_string(),
                    child_job: o["child_job"].as_i64(),
                    sent: o["sent"].as_u64().unwrap_or(0),
                    estimated: None,
                    note: o["note"].as_str().unwrap_or("").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    // A crawl-as-each-role step has one outcome per identity: count the
    // planned steps covered by distinct step labels in order.
    let mut covered = 0;
    let mut last: Option<&str> = None;
    for r in &rows {
        if last != Some(r.step.as_str()) {
            covered += 1;
            last = Some(r.step.as_str());
        }
    }
    let live = is_live(&job.state);
    for (i, p) in planned.iter().enumerate().skip(covered) {
        rows.push(StepRow {
            step: p["step"].as_str().unwrap_or("").to_string(),
            state: if live && i == covered && job.state != "preview" {
                "running".to_string()
            } else if job.state == "preview" || live {
                "planned".to_string()
            } else {
                "not run".to_string()
            },
            child_job: None,
            sent: 0,
            estimated: p["estimated_requests"].as_u64(),
            note: String::new(),
        });
    }
    rows
}

/// The start request for the form.
pub(super) fn start_request(
    template: &str,
    seeds: &str,
    api: &str,
    identities: &str,
    session: &str,
    dry_run: bool,
) -> Result<Value, String> {
    let seeds: Vec<&str> = seeds
        .split(|c: char| c == '\n' || c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let api = api.trim();
    let api: i64 = if api.is_empty() {
        0
    } else {
        api.trim_start_matches('#')
            .parse()
            .map_err(|_| format!("the API model is a number (got {api:?})"))?
    };
    let identities: Vec<&str> = identities
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let session = session.trim();
    Ok(json!({
        "name": template,
        "seeds": seeds,
        "api": api,
        "identities": identities,
        "session_profile": (!session.is_empty()).then_some(session),
        "dry_run": dry_run,
    }))
}

#[derive(Default)]
pub struct PlaybooksUi {
    templates: Vec<Template>,
    templates_rx: Option<Receiver<Result<Value, String>>>,
    templates_error: Option<String>,
    /// The chosen template, an index into `templates`.
    template: usize,
    seeds: String,
    api: String,
    identities: String,
    session: String,
    start_rx: Option<Receiver<Result<pb::Job, String>>>,
    /// The last preview (dry run).
    plan: Option<pb::Job>,
    error: Option<String>,
    /// The run shown on the right; `None` shows the start form.
    selected: Option<i64>,
    last_load: Option<Instant>,
    /// The session profiles were asked for (for the identity buttons).
    profiles_asked: bool,
}

impl App {
    /// Show playbook run `id` (from the Dashboard or another view).
    pub(super) fn open_playbook_run(&mut self, id: i64) {
        self.view = View::Playbooks;
        self.playbooks.selected = Some(id);
    }

    /// Open job `id` in the view that shows its results: Intruder for fuzz
    /// and race jobs, Playbooks for playbook runs, the Attack surface for
    /// mining jobs, else the Findings view. The kind comes from the job list.
    pub(super) fn open_job(&mut self, id: i64) {
        let kind = self
            .fuzzer
            .jobs
            .iter()
            .find(|j| j.id == id)
            .map(|j| j.kind.clone())
            .unwrap_or_default();
        match kind.as_str() {
            "fuzz" | "race" => {
                self.view = View::Fuzzer;
                self.select_job(id);
            }
            "playbook" => self.open_playbook_run(id),
            "param_mine" => self.open_mining_run(id),
            _ => {
                self.view = View::Findings;
                self.findings_reload();
            }
        }
    }

    fn playbooks_poll(&mut self) {
        let p = &mut self.playbooks;
        if let Some(rx) = &p.templates_rx
            && let Ok(r) = rx.try_recv()
        {
            p.templates_rx = None;
            match r
                .and_then(|v| serde_json::from_value::<Vec<Template>>(v).map_err(|e| e.to_string()))
            {
                Ok(t) => {
                    p.templates = t;
                    p.templates_error = None;
                    if p.template >= p.templates.len() {
                        p.template = 0;
                    }
                }
                Err(e) => p.templates_error = Some(e),
            }
        }
        if let Some(rx) = &p.start_rx
            && let Ok(r) = rx.try_recv()
        {
            p.start_rx = None;
            match r {
                Ok(job) if job.id == 0 || job.state == "preview" => {
                    p.plan = Some(job);
                    p.error = None;
                }
                Ok(job) => {
                    p.plan = None;
                    p.error = None;
                    p.selected = Some(job.id);
                    if !self.fuzzer.jobs.iter().any(|j| j.id == job.id) {
                        self.fuzzer.jobs.insert(0, job);
                    }
                }
                Err(e) => p.error = Some(e),
            }
        }
    }

    pub(super) fn playbooks_view(&mut self, ui: &mut egui::Ui) {
        self.playbooks_poll();
        if self.backend.is_connected() {
            if self.playbooks.templates.is_empty()
                && self.playbooks.templates_rx.is_none()
                && self.playbooks.templates_error.is_none()
            {
                self.playbooks.templates_rx = Some(self.backend.list_playbooks());
            }
            if self
                .playbooks
                .last_load
                .is_none_or(|t| t.elapsed() >= REFRESH)
            {
                self.playbooks.last_load = Some(Instant::now());
                self.backend.list_jobs();
            }
        }
        if self.playbooks.templates_rx.is_some() || self.playbooks.start_rx.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        crate::panes::Pane::left("playbook-runs")
            .resizable(true)
            .default_size(280.0)
            .min_size(180.0)
            .show(ui, |ui| self.playbook_runs(ui));
        egui::ScrollArea::vertical()
            .id_salt("playbook-main")
            .show(ui, |ui| match self.playbooks.selected {
                Some(id) => self.playbook_run(ui, id),
                None => self.playbook_form(ui),
            });
    }

    fn playbook_runs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Runs");
            if ui
                .button("New run")
                .on_hover_text("Start a playbook")
                .clicked()
            {
                self.playbooks.selected = None;
            }
        });
        let runs: Vec<pb::Job> = self
            .fuzzer
            .jobs
            .iter()
            .filter(|j| j.kind == "playbook")
            .cloned()
            .collect();
        if runs.is_empty() {
            ui.label(RichText::new("No playbook has run yet.").weak());
            return;
        }
        let mut pick = None;
        egui::ScrollArea::vertical()
            .id_salt("playbook-run-list")
            .show(ui, |ui| {
                for j in &runs {
                    let cfg: Value = serde_json::from_str(&j.config_json).unwrap_or(Value::Null);
                    let name = cfg["name"].as_str().unwrap_or("playbook");
                    let text = format!("#{} {name}", j.id);
                    let resp = ui
                        .selectable_label(self.playbooks.selected == Some(j.id), text)
                        .on_hover_text(&j.target);
                    ui.label(RichText::new(&j.state).small().color(state_color(&j.state)));
                    if resp.clicked() {
                        pick = Some(j.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.playbooks.selected = Some(id);
        }
    }

    fn playbook_form(&mut self, ui: &mut egui::Ui) {
        ui.heading("Start a playbook");
        ui.label(
            RichText::new(
                "A playbook chains jobs (crawl, discovery, mining, scans, report) and waits for \
                 each before the next. Agents need one approval for the whole chain; every \
                 request goes through scope like any other job.",
            )
            .weak(),
        );
        if let Some(e) = &self.playbooks.templates_error {
            ui.label(RichText::new(e).color(RED));
            if ui.button("Try again").clicked() {
                self.playbooks.templates_error = None;
            }
            return;
        }
        if self.playbooks.templates.is_empty() {
            ui.spinner();
            return;
        }
        let p = &mut self.playbooks;
        ui.add_space(crate::panes::z(6.0));
        egui::ComboBox::from_id_salt("playbook-template")
            .selected_text(p.templates[p.template].title.clone())
            .width(crate::panes::z(320.0))
            .show_ui(ui, |ui| {
                for (i, t) in p.templates.iter().enumerate() {
                    if ui.selectable_value(&mut p.template, i, &t.title).changed() {
                        p.plan = None;
                    }
                }
            });
        let t = p.templates[p.template].clone();
        ui.label(&t.description);
        ui.label(RichText::new(t.steps.join("  →  ")).monospace().small());
        if !t.modules.is_empty() {
            ui.label(
                RichText::new(format!("Needs the modules: {}", t.modules.join(", ")))
                    .weak()
                    .small(),
            );
        }
        ui.add_space(crate::panes::z(6.0));
        egui::Grid::new("playbook-form")
            .num_columns(2)
            .spacing([crate::panes::z(12.0), crate::panes::z(6.0)])
            .show(ui, |ui| {
                if t.needs_seeds() {
                    ui.label("Seed URLs");
                    ui.add(
                        egui::TextEdit::multiline(&mut p.seeds)
                            .desired_rows(3)
                            .desired_width(crate::panes::z(420.0))
                            .hint_text("one per line, e.g. https://app.example/"),
                    );
                    ui.end_row();
                }
                if t.needs_api() {
                    ui.label("API model");
                    ui.add(
                        egui::TextEdit::singleline(&mut p.api)
                            .desired_width(crate::panes::z(120.0))
                            .hint_text("id from the API view"),
                    );
                    ui.end_row();
                }
                if t.needs_identities() {
                    ui.label("Identities");
                    ui.add(
                        egui::TextEdit::singleline(&mut p.identities)
                            .desired_width(crate::panes::z(420.0))
                            .hint_text("session profile names, comma separated"),
                    );
                    ui.end_row();
                }
                ui.label("Session profile");
                ui.add(
                    egui::TextEdit::singleline(&mut p.session)
                        .desired_width(crate::panes::z(200.0))
                        .hint_text("optional"),
                );
                ui.end_row();
            });
        if t.needs_identities() && !self.profiles.list.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Profiles:").weak());
                for prof in &self.profiles.list {
                    if ui.small_button(&prof.name).clicked() {
                        let p = &mut self.playbooks;
                        if !p.identities.trim().is_empty() {
                            p.identities.push_str(", ");
                        }
                        p.identities.push_str(&prof.name);
                    }
                }
            });
        }
        let busy = self.playbooks.start_rx.is_some();
        let mut send = None;
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                if ui.button("Preview").clicked() {
                    send = Some(true);
                }
                if ui
                    .button(RichText::new("Start playbook").strong())
                    .on_hover_text("Starts the first step now; the others follow in order")
                    .clicked()
                {
                    send = Some(false);
                }
            });
            if busy {
                ui.spinner();
            }
        });
        if let Some(e) = &self.playbooks.error {
            ui.label(RichText::new(e).color(RED));
        }
        if let Some(plan) = &self.playbooks.plan {
            ui.separator();
            ui.strong("Plan");
            if let Some(m) = &plan.message {
                ui.label(m);
            }
            step_table(ui, &step_rows(plan), &mut None);
        }
        if let Some(dry_run) = send {
            let p = &self.playbooks;
            match start_request(&t.id, &p.seeds, &p.api, &p.identities, &p.session, dry_run) {
                Ok(req) => {
                    self.playbooks.error = None;
                    self.playbooks.start_rx = Some(self.backend.start_playbook(req));
                }
                Err(e) => self.playbooks.error = Some(e),
            }
        }
        if t.needs_identities()
            && self.profiles.list.is_empty()
            && !self.playbooks.profiles_asked
            && self.backend.is_connected()
        {
            // Fill the profile buttons once.
            self.playbooks.profiles_asked = true;
            self.backend.list_sessions();
        }
    }

    fn playbook_run(&mut self, ui: &mut egui::Ui, id: i64) {
        let Some(job) = self.fuzzer.jobs.iter().find(|j| j.id == id).cloned() else {
            ui.label(RichText::new(format!("Run #{id} is not in the job list.")).weak());
            return;
        };
        let cfg: Value = serde_json::from_str(&job.config_json).unwrap_or(Value::Null);
        let name = cfg["name"].as_str().unwrap_or("playbook").to_string();
        ui.horizontal(|ui| {
            ui.heading(format!("#{id} {name}"));
            ui.label(RichText::new(&job.state).color(state_color(&job.state)));
        });
        let seeds: Vec<&str> = cfg["seeds"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !seeds.is_empty() {
            ui.label(format!("Seeds: {}", seeds.join(", ")));
        }
        if let Some(api) = cfg["api"].as_i64() {
            ui.label(format!("API model #{api}"));
        }
        let ids: Vec<&str> = cfg["identities"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !ids.is_empty() {
            ui.label(format!("Identities: {}", ids.join(", ")));
        }
        ui.label(
            RichText::new(format!(
                "Started by {} · step {} of {} · {} new flows",
                job.actor,
                job.sent.min(job.total),
                job.total,
                job.summary_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .and_then(|v| v["new_flows"].as_u64())
                    .unwrap_or(0),
            ))
            .weak(),
        );
        if let Some(m) = &job.message {
            ui.label(RichText::new(m).color(AMBER));
        }
        ui.horizontal(|ui| {
            if is_live(&job.state) && ui.button("Cancel run").clicked() {
                self.backend.control_job(id, "cancel");
            }
            if ui
                .button("Findings")
                .on_hover_text("Open the Findings view")
                .clicked()
            {
                self.view = View::Findings;
                self.findings_reload();
            }
            if ui
                .button("Run again…")
                .on_hover_text("Fill the start form with this run's settings")
                .clicked()
            {
                let p = &mut self.playbooks;
                if let Some(i) = p.templates.iter().position(|t| t.id == name) {
                    p.template = i;
                }
                p.seeds = seeds.join("\n");
                p.api = cfg["api"]
                    .as_i64()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                p.identities = ids.join(", ");
                p.session = cfg["session"].as_str().unwrap_or("").to_string();
                p.plan = None;
                p.selected = None;
            }
        });
        ui.separator();
        let mut open = None;
        step_table(ui, &step_rows(&job), &mut open);
        if let Some(child) = open {
            self.open_job(child);
        }
    }
}

/// The steps of a run as a table; a child job's button sets `open`.
fn step_table(ui: &mut egui::Ui, rows: &[StepRow], open: &mut Option<i64>) {
    egui::Grid::new(ui.next_auto_id())
        .num_columns(5)
        .striped(true)
        .spacing([crate::panes::z(12.0), crate::panes::z(4.0)])
        .show(ui, |ui| {
            for h in ["#", "Step", "State", "Job", "Requests / note"] {
                ui.label(RichText::new(h).strong().small());
            }
            ui.end_row();
            for (i, r) in rows.iter().enumerate() {
                ui.label(RichText::new((i + 1).to_string()).small());
                ui.label(&r.step);
                ui.label(RichText::new(&r.state).color(state_color(&r.state)));
                match r.child_job {
                    Some(c) => {
                        if ui
                            .small_button(format!("#{c}"))
                            .on_hover_text("Open this job's results")
                            .clicked()
                        {
                            *open = Some(c);
                        }
                    }
                    None => {
                        ui.label("");
                    }
                }
                let mut text = match r.estimated {
                    Some(e) => format!("up to {e}"),
                    None if r.child_job.is_some() => format!("{} sent", r.sent),
                    None => String::new(),
                };
                if !r.note.is_empty() {
                    if !text.is_empty() {
                        text.push_str(" · ");
                    }
                    text.push_str(&r.note);
                }
                ui.label(RichText::new(text).small());
                ui.end_row();
            }
        });
}

fn state_color(state: &str) -> egui::Color32 {
    match state {
        "done" | "finished" => GREEN,
        "failed" | "error" | "cancelled" | "interrupted" | "refused" => RED,
        "running" | "paused" => AMBER,
        _ => egui::Color32::GRAY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(state: &str, config: Value, summary: Option<Value>) -> pb::Job {
        pb::Job {
            id: 3,
            kind: "playbook".into(),
            state: state.into(),
            config_json: config.to_string(),
            summary_json: summary.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn steps_show_outcomes_then_the_rest_of_the_plan() {
        let config = json!({"steps": [
            {"step": "discover", "estimated_requests": 5},
            {"step": "active scan", "estimated_requests": 2000},
            {"step": "report", "estimated_requests": 0},
        ]});
        let summary = json!({"steps": [
            {"index": 0, "step": "discover", "child_job": 7, "state": "finished", "sent": 5, "note": null},
        ], "new_flows": 9});
        let rows = step_rows(&job("running", config.clone(), Some(summary)));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].child_job, Some(7));
        assert_eq!(rows[0].state, "finished");
        assert_eq!(rows[1].state, "running");
        assert_eq!(rows[1].estimated, Some(2000));
        assert_eq!(rows[2].state, "planned");

        let preview = step_rows(&job("preview", config.clone(), None));
        assert!(preview.iter().all(|r| r.state == "planned"));
        let ended = step_rows(&job("cancelled", config, None));
        assert!(ended.iter().all(|r| r.state == "not run"));
    }

    #[test]
    fn one_crawl_per_role_covers_one_planned_step() {
        let config = json!({"steps": [
            {"step": "crawl as each role", "estimated_requests": 4000},
            {"step": "infer API model", "estimated_requests": 0},
        ]});
        let summary = json!({"steps": [
            {"step": "crawl as each role", "child_job": 1, "state": "finished", "sent": 3, "note": "alice"},
            {"step": "crawl as each role", "child_job": 2, "state": "finished", "sent": 4, "note": "bob"},
        ]});
        let rows = step_rows(&job("running", config, Some(summary)));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].step, "infer API model");
        assert_eq!(rows[2].state, "running");
    }

    #[test]
    fn the_request_parses_the_form() {
        let r = start_request(
            "api-assessment",
            "https://a.test/\nhttps://b.test/ ",
            "#4",
            "alice, bob,",
            "",
            true,
        )
        .unwrap();
        assert_eq!(r["name"], "api-assessment");
        assert_eq!(r["seeds"], json!(["https://a.test/", "https://b.test/"]));
        assert_eq!(r["api"], 4);
        assert_eq!(r["identities"], json!(["alice", "bob"]));
        assert_eq!(r["session_profile"], Value::Null);
        assert_eq!(r["dry_run"], true);
        assert!(start_request("x", "", "four", "", "", false).is_err());
    }

    #[test]
    fn templates_say_what_they_need() {
        let t = |steps: &[&str]| Template {
            id: "t".into(),
            title: String::new(),
            description: String::new(),
            steps: steps.iter().map(|s| s.to_string()).collect(),
            modules: Vec::new(),
        };
        let api = t(&["api coverage", "api undocumented", "active scan", "report"]);
        assert!(api.needs_api() && !api.needs_seeds());
        let roles = t(&["crawl as each role", "infer API model", "api authz matrix"]);
        assert!(roles.needs_identities() && roles.needs_seeds() && !roles.needs_api());
        let sweep = t(&["browser crawl", "discover", "active scan"]);
        assert!(sweep.needs_seeds() && !sweep.needs_api() && !sweep.needs_identities());
    }
}
