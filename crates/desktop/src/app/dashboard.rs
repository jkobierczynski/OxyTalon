//! The Dashboard view: four summary cards and the jobs of every tool, with
//! per-job actions. It is a read-only aggregation over data other views
//! already load: the all-kinds job list the Fuzzer keeps live (shared), the
//! agent approvals, and every finding (fetched apart from the Findings view
//! so the two never disturb each other). Nothing here changes the engine; a
//! job action reuses the existing control RPCs.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::fuzzer::is_live;
use super::{AMBER, App, BLUE, GREEN, RED, View};

/// How often the summary cards and lists refresh while the Dashboard is on
/// screen (the running-jobs card and table also update live from job events).
const REFRESH: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct DashboardUi {
    /// Every finding (default filter), kept apart from the Findings view, for
    /// the "new findings today" card.
    findings: Option<pb::ListFindingsReply>,
    /// Kind filter: `None` = every kind, else a display label ([`kind_label`]).
    kind: Option<String>,
    /// State filter: an index into [`STATE_FILTERS`].
    state: usize,
    /// Started-by filter: an index into [`ACTOR_FILTERS`].
    actor: usize,
    /// The "Remove finished" button is awaiting a confirming second click.
    confirm_remove_all: bool,
    /// The resource pools with their live budgets, as last loaded.
    pools: Option<pb::ResourcePools>,
    /// An editable copy of the pool table (the daemon checks it on save).
    pool_draft: Vec<pb::ResourcePool>,
    /// The draft differs from what is saved.
    pools_dirty: bool,
    /// When the summaries were last refreshed.
    last_load: Option<Instant>,
}

impl DashboardUi {
    pub fn on_findings(&mut self, r: &pb::ListFindingsReply) {
        self.findings = Some(r.clone());
    }

    /// Take a fresh pool read; reseed the draft unless it has unsaved edits.
    pub fn on_pools(&mut self, r: &pb::ResourcePools) {
        if !self.pools_dirty {
            self.pool_draft = r.pools.iter().filter_map(|v| v.pool.clone()).collect();
        }
        self.pools = Some(r.clone());
    }
}

/// A filter: its label and the predicate it applies to a job field.
type Filter = (&'static str, fn(&str) -> bool);

/// State filter: label and the predicate over a job state.
const STATE_FILTERS: &[Filter] = &[
    ("state: any", |_| true),
    ("state: live", is_live),
    ("state: finished", |s| !is_live(s)),
];

/// Started-by filter: label and the predicate over a job actor.
const ACTOR_FILTERS: &[Filter] = &[
    ("started by: anyone", |_| true),
    ("started by: people", |a| a.starts_with("user:")),
    ("started by: agents", |a| a.starts_with("agent:")),
    ("started by: system", |a| {
        !a.starts_with("user:") && !a.starts_with("agent:")
    }),
];

/// What a clicked job button asks for; applied after the row loop so the
/// loop can borrow the job list immutably.
enum DashAct {
    /// Open a fuzz/race job in the Intruder view.
    Open(i64),
    /// Show the Findings view (a scan job's findings).
    Findings,
    Control(i64, &'static str),
    Continue(i64),
    Remove(i64),
    RemoveAll,
}

/// A fuzz or race job belongs in the Intruder view.
fn is_intruder(kind: &str) -> bool {
    kind == "fuzz" || kind == "race"
}

/// A short, friendly name for a job kind (the internal kind is snake_case).
fn kind_label(kind: &str) -> String {
    match kind {
        "fuzz" | "race" => "intruder".to_string(),
        other => other.replace('_', " "),
    }
}

/// How a job's actor reads in the "Started by" column.
fn started_by(actor: &str) -> String {
    if let Some(name) = actor.strip_prefix("user:") {
        name.to_string()
    } else if actor == "system" {
        "system".to_string()
    } else {
        actor.to_string()
    }
}

/// Group a count with thin spaces, like the cards ("8 412").
fn sep(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    let bytes = digits.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push('\u{2009}');
        }
        out.push(*b as char);
    }
    out
}

/// Host (and non-default port) of a job target, dropping the scheme and the
/// `" HTTP/x"` suffix. Input is `"scheme://host:port HTTP/x"`.
fn pretty_host(target: &str) -> String {
    let head = target.split_whitespace().next().unwrap_or(target);
    let rest = head.split("://").nth(1).unwrap_or(head);
    rest.trim_end_matches('/').to_string()
}

/// A best-effort human detail for a job from its config JSON: the first of a
/// few common descriptive keys. Any parse failure yields nothing.
fn detail_from_config(config_json: Option<&str>) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(config_json?).ok()?;
    for key in ["name", "title", "path", "route", "url", "query"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str())
            && !s.is_empty()
        {
            let s = s.trim();
            if s.len() > 60 {
                let mut end = 60;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                return Some(format!("{}…", &s[..end]));
            }
            return Some(s.to_string());
        }
    }
    None
}

/// The "Name / target" cell: a config detail and the host, or the host alone.
fn target_cell(job: &pb::Job) -> String {
    let host = pretty_host(&job.target);
    let config = Some(job.config_json.as_str()).filter(|s| !s.is_empty());
    match detail_from_config(config) {
        Some(d) if !host.is_empty() => format!("{d} · {host}"),
        Some(d) => d,
        None => host,
    }
}

/// The progress cell text: `sent / total` when a total is known, else the
/// number sent.
fn progress_text(job: &pb::Job) -> String {
    if job.total > 0 {
        format!("{} / {}", sep(job.sent), sep(job.total))
    } else {
        format!("{} sent", sep(job.sent))
    }
}

/// The findings cell: a scan's new findings, a retest's still-present count,
/// or `—` for a job with no findings notion.
fn findings_cell(job: &pb::Job) -> String {
    let Some(v) = job
        .summary_json
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    else {
        return "—".to_string();
    };
    if job.kind == "retest"
        && let Some(n) = v.get("still_present").and_then(|x| x.as_u64())
    {
        return format!("{n} still present");
    }
    match v.get("new_findings").and_then(|x| x.as_u64()) {
        Some(n) => n.to_string(),
        None => "—".to_string(),
    }
}

fn state_color(state: &str) -> Color32 {
    match state {
        "running" | "queued" => GREEN,
        "paused" => AMBER,
        "done" => BLUE,
        "failed" | "interrupted" => RED,
        _ => Color32::GRAY,
    }
}

/// Unix-ms now, and the start of the current UTC day (the app shows times in
/// UTC, so "today" is the UTC day).
fn now_and_day_start() -> (i64, i64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    (now, now - now.rem_euclid(86_400_000))
}

/// Findings first seen since `since_ms`: the count, and how many of those are
/// confirmed High (the card's subtitle).
fn findings_today(findings: &[pb::Finding], since_ms: i64) -> (u64, u64) {
    let today = findings.iter().filter(|f| f.created_ms >= since_ms);
    let mut count = 0;
    let mut confirmed_high = 0;
    for f in today {
        count += 1;
        if f.tier == "confirmed" && f.severity == "high" {
            confirmed_high += 1;
        }
    }
    (count, confirmed_high)
}

/// Severity breakdown order, most severe first.
const SEVERITY_ORDER: [&str; 5] = ["critical", "high", "medium", "low", "info"];

/// Status breakdown order, each a stored key and its display label.
const STATUS_ORDER: [(&str, &str); 4] = [
    ("open", "open"),
    ("confirmed", "confirmed"),
    ("false_positive", "false positive"),
    ("fixed", "fixed"),
];

/// Count findings by severity in [`SEVERITY_ORDER`] (every row kept, zeros
/// included, so the panel is stable), with any unknown severity gathered into
/// a trailing "other" row when it occurs.
fn severity_counts(findings: &[pb::Finding]) -> Vec<(&'static str, u64)> {
    let mut counts = [0u64; SEVERITY_ORDER.len()];
    let mut other = 0u64;
    for f in findings {
        match SEVERITY_ORDER.iter().position(|s| *s == f.severity) {
            Some(i) => counts[i] += 1,
            None => other += 1,
        }
    }
    let mut out: Vec<(&'static str, u64)> = SEVERITY_ORDER.iter().copied().zip(counts).collect();
    if other > 0 {
        out.push(("other", other));
    }
    out
}

/// Count findings by status in [`STATUS_ORDER`] (every row kept), with any
/// unknown status gathered into a trailing "other" row when it occurs. Labels
/// are the display labels.
fn status_counts(findings: &[pb::Finding]) -> Vec<(&'static str, u64)> {
    let mut counts = [0u64; STATUS_ORDER.len()];
    let mut other = 0u64;
    for f in findings {
        match STATUS_ORDER.iter().position(|(key, _)| *key == f.status) {
            Some(i) => counts[i] += 1,
            None => other += 1,
        }
    }
    let mut out: Vec<(&'static str, u64)> = STATUS_ORDER
        .iter()
        .map(|(_, label)| *label)
        .zip(counts)
        .collect();
    if other > 0 {
        out.push(("other", other));
    }
    out
}

/// A dot colour for a status row (unknown statuses fall through to grey).
fn status_color(label: &str) -> Color32 {
    match label {
        "open" => BLUE,
        "confirmed" => RED,
        "fixed" => GREEN,
        _ => Color32::GRAY,
    }
}

/// Requests sent by jobs whose run overlapped the last hour (started before
/// now and not finished before the hour began). A live-dashboard proxy for
/// "requests last hour".
fn requests_last_hour(jobs: &[pb::Job], now_ms: i64) -> u64 {
    let hour_ago = now_ms - 3_600_000;
    jobs.iter()
        .filter(|j| {
            let started = j.started_ms.unwrap_or(j.created_ms);
            started <= now_ms && j.finished_ms.map(|f| f >= hour_ago).unwrap_or(true)
        })
        .map(|j| j.sent)
        .sum()
}

fn matches_filters(job: &pb::Job, kind: Option<&str>, state: usize, actor: usize) -> bool {
    if let Some(k) = kind
        && kind_label(&job.kind) != k
    {
        return false;
    }
    STATE_FILTERS
        .get(state)
        .map(|f| (f.1)(&job.state))
        .unwrap_or(true)
        && ACTOR_FILTERS
            .get(actor)
            .map(|f| (f.1)(&job.actor))
            .unwrap_or(true)
}

impl App {
    pub(super) fn dashboard_view(&mut self, ui: &mut egui::Ui) {
        let stale = self
            .dashboard
            .last_load
            .map(|t| t.elapsed() >= REFRESH)
            .unwrap_or(true);
        if stale {
            self.dashboard.last_load = Some(Instant::now());
            self.backend.list_jobs();
            self.backend.dashboard_findings();
            self.backend.list_approvals();
            self.backend.resource_pools();
            ui.ctx().request_repaint_after(REFRESH);
        }

        self.dashboard_cards(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_findings_stats(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_pools(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_jobs(ui);
    }

    /// The resource pools: a shared concurrency and rate budget jobs draw
    /// from. Edited as a draft and saved as a table (the daemon checks it);
    /// pools in use show their live budget.
    fn dashboard_pools(&mut self, ui: &mut egui::Ui) {
        let live = |name: &str| {
            self.dashboard
                .pools
                .as_ref()
                .and_then(|p| {
                    p.pools
                        .iter()
                        .find(|v| v.pool.as_ref().is_some_and(|p| p.name == name))
                })
                .cloned()
        };
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Resource pools");
                ui.label(
                    RichText::new("shared concurrency and rate budgets")
                        .weak()
                        .small(),
                );
            });
            ui.label(
                RichText::new(
                    "A job draws from a pool when it names one (the Intruder form's \
                     Resource pool field); every job on a pool shares its budget.",
                )
                .weak()
                .small(),
            );
            ui.add_space(crate::panes::z(4.0));
            let mut remove: Option<usize> = None;
            for i in 0..self.dashboard.pool_draft.len() {
                let name = self.dashboard.pool_draft[i].name.clone();
                ui.horizontal(|ui| {
                    let p = &mut self.dashboard.pool_draft[i];
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut p.name)
                                .desired_width(crate::panes::z(120.0))
                                .hint_text("name"),
                        )
                        .changed()
                    {
                        self.dashboard.pools_dirty = true;
                    }
                    ui.label("concurrency");
                    if ui
                        .add(egui::DragValue::new(&mut p.max_concurrency).range(1..=64))
                        .changed()
                    {
                        self.dashboard.pools_dirty = true;
                    }
                    ui.label("rate/s");
                    if ui
                        .add(
                            egui::DragValue::new(&mut p.rate_per_s)
                                .range(0.1..=1000.0)
                                .speed(0.5),
                        )
                        .changed()
                    {
                        self.dashboard.pools_dirty = true;
                    }
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut p.description)
                                .desired_width(crate::panes::z(160.0))
                                .hint_text("note"),
                        )
                        .changed()
                    {
                        self.dashboard.pools_dirty = true;
                    }
                    if ui.button("✖").on_hover_text("Remove this pool").clicked() {
                        remove = Some(i);
                    }
                });
                if let Some(v) = live(&name) {
                    let text = if v.jobs > 0 {
                        format!(
                            "   in use: {} job(s), {} in flight, {:.1}/s at concurrency {}",
                            v.jobs, v.in_flight, v.rate_per_s, v.concurrency
                        )
                    } else {
                        "   idle".to_string()
                    };
                    ui.label(RichText::new(text).weak().small());
                }
            }
            if let Some(i) = remove {
                self.dashboard.pool_draft.remove(i);
                self.dashboard.pools_dirty = true;
            }
            ui.add_space(crate::panes::z(4.0));
            ui.horizontal(|ui| {
                if ui.button("➕ Add pool").clicked() {
                    self.dashboard.pool_draft.push(pb::ResourcePool {
                        name: format!("pool-{}", self.dashboard.pool_draft.len() + 1),
                        max_concurrency: 4,
                        rate_per_s: 10.0,
                        description: String::new(),
                    });
                    self.dashboard.pools_dirty = true;
                }
                ui.add_enabled_ui(self.dashboard.pools_dirty, |ui| {
                    if ui.button("Save pools").clicked() {
                        self.backend
                            .set_resource_pools(self.dashboard.pool_draft.clone());
                        self.dashboard.pools_dirty = false;
                    }
                    if ui.button("Revert").clicked() {
                        if let Some(p) = &self.dashboard.pools {
                            self.dashboard.pool_draft =
                                p.pools.iter().filter_map(|v| v.pool.clone()).collect();
                        } else {
                            self.dashboard.pool_draft.clear();
                        }
                        self.dashboard.pools_dirty = false;
                    }
                });
            });
        });
    }

    /// Two side-by-side panels breaking the findings down by severity and by
    /// status. Read from the same findings list the cards use.
    fn dashboard_findings_stats(&self, ui: &mut egui::Ui) {
        let Some(reply) = self.dashboard.findings.as_ref() else {
            return;
        };
        let findings = &reply.findings;
        let total = findings.len() as u64;
        let sev = severity_counts(findings);
        let stat = status_counts(findings);
        ui.columns(2, |cols| {
            breakdown_panel(
                &mut cols[0],
                "Findings by severity",
                total,
                &sev,
                super::findings::severity_color,
            );
            breakdown_panel(
                &mut cols[1],
                "Findings by status",
                total,
                &stat,
                status_color,
            );
        });
    }

    fn dashboard_cards(&mut self, ui: &mut egui::Ui) {
        let (now_ms, day_start) = now_and_day_start();
        let running = self
            .fuzzer
            .jobs
            .iter()
            .filter(|j| is_live(&j.state))
            .count();
        let reqs = requests_last_hour(&self.fuzzer.jobs, now_ms);
        let (new_findings, confirmed_high) = self
            .dashboard
            .findings
            .as_ref()
            .map(|r| findings_today(&r.findings, day_start))
            .unwrap_or((0, 0));
        let approvals = self.agent.state.pending_count();

        ui.columns(4, |cols| {
            card(&mut cols[0], "Running jobs", &running.to_string(), None);
            card(
                &mut cols[1],
                "Requests last hour",
                &sep(reqs),
                Some("Requests sent by jobs that ran at some point in the last hour"),
            );
            let sub = (confirmed_high > 0).then(|| format!("{confirmed_high} confirmed High"));
            card_with_sub(
                &mut cols[2],
                "New findings today",
                &sep(new_findings),
                sub.as_deref(),
            );
            card(
                &mut cols[3],
                "Agent approvals waiting",
                &approvals.to_string(),
                (approvals > 0).then_some("Approve or reject them in the Agent view"),
            );
        });
    }

    fn dashboard_jobs(&mut self, ui: &mut egui::Ui) {
        // Toolbar: the three filters and Remove finished.
        let mut act: Option<DashAct> = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong("Jobs");
            if ui.small_button("Refresh").clicked() {
                self.dashboard.last_load = None;
            }

            let kinds = present_kinds(&self.fuzzer.jobs);
            let current = self.dashboard.kind.clone().unwrap_or_default();
            egui::ComboBox::from_id_salt("dash-kind")
                .selected_text(if current.is_empty() {
                    "all kinds".to_string()
                } else {
                    current.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.dashboard.kind, None, "all kinds");
                    for k in &kinds {
                        ui.selectable_value(&mut self.dashboard.kind, Some(k.clone()), k);
                    }
                });

            egui::ComboBox::from_id_salt("dash-state")
                .selected_text(STATE_FILTERS[self.dashboard.state].0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in STATE_FILTERS.iter().enumerate() {
                        ui.selectable_value(&mut self.dashboard.state, i, *label);
                    }
                });

            egui::ComboBox::from_id_salt("dash-actor")
                .selected_text(ACTOR_FILTERS[self.dashboard.actor].0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in ACTOR_FILTERS.iter().enumerate() {
                        ui.selectable_value(&mut self.dashboard.actor, i, *label);
                    }
                });

            let finished = self
                .fuzzer
                .jobs
                .iter()
                .filter(|j| !is_live(&j.state))
                .count();
            if self.dashboard.confirm_remove_all {
                if ui
                    .small_button(RichText::new(format!("Remove {finished}?")).color(RED))
                    .clicked()
                {
                    act = Some(DashAct::RemoveAll);
                }
                if ui.small_button("Keep").clicked() {
                    self.dashboard.confirm_remove_all = false;
                }
            } else if ui
                .add_enabled(finished > 0, egui::Button::new("Remove finished").small())
                .on_hover_text(
                    "Remove every finished job and its results (live jobs stay; the flows \
                     they recorded stay in History)",
                )
                .clicked()
            {
                self.dashboard.confirm_remove_all = true;
            }
        });

        ui.separator();

        let kind_f = self.dashboard.kind.clone();
        let state_f = self.dashboard.state;
        let actor_f = self.dashboard.actor;
        egui::ScrollArea::vertical()
            .id_salt("dash-jobs-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let shown: Vec<&pb::Job> = self
                    .fuzzer
                    .jobs
                    .iter()
                    .filter(|j| matches_filters(j, kind_f.as_deref(), state_f, actor_f))
                    .collect();
                if shown.is_empty() {
                    ui.add_space(crate::panes::z(6.0));
                    ui.label(RichText::new("No jobs match.").weak());
                    return;
                }
                egui::Grid::new("dash-jobs")
                    .striped(true)
                    .num_columns(8)
                    .spacing([crate::panes::z(14.0), crate::panes::z(6.0)])
                    .show(ui, |ui| {
                        for h in [
                            "#",
                            "Kind",
                            "Name / target",
                            "Started by",
                            "State",
                            "Progress",
                            "Findings",
                            "",
                        ] {
                            ui.label(RichText::new(h).weak());
                        }
                        ui.end_row();

                        for j in shown {
                            ui.monospace(j.id.to_string());
                            ui.label(kind_label(&j.kind));
                            ui.label(target_cell(j)).on_hover_text(&j.target);
                            ui.label(started_by(&j.actor));

                            let state = match &j.message {
                                Some(m) if !is_live(&j.state) && !m.is_empty() => {
                                    format!("{}: {m}", j.state)
                                }
                                _ => j.state.clone(),
                            };
                            ui.label(RichText::new(state).color(state_color(&j.state)));

                            ui.label(progress_text(j)).on_hover_text(if j.refused > 0 {
                                format!("{} refused by scope", j.refused)
                            } else {
                                String::new()
                            });
                            ui.label(findings_cell(j));

                            ui.horizontal(|ui| row_actions(ui, j, &mut act));
                            ui.end_row();
                        }
                    });
            });

        match act {
            Some(DashAct::Open(id)) => {
                self.view = View::Fuzzer;
                self.select_job(id);
            }
            Some(DashAct::Findings) => {
                self.view = View::Findings;
                self.findings_reload();
            }
            Some(DashAct::Control(id, op)) => self.backend.control_job(id, op),
            Some(DashAct::Continue(id)) => self.backend.continue_fuzz(id),
            Some(DashAct::Remove(id)) => self.backend.delete_jobs(vec![id], false),
            Some(DashAct::RemoveAll) => {
                self.backend.delete_jobs(Vec::new(), true);
                self.dashboard.confirm_remove_all = false;
            }
            None => {}
        }
    }
}

/// The distinct kind labels present in the job list, for the kind filter.
fn present_kinds(jobs: &[pb::Job]) -> Vec<String> {
    let mut v: Vec<String> = jobs.iter().map(|j| kind_label(&j.kind)).collect();
    v.sort();
    v.dedup();
    v
}

/// The action buttons for one job row.
fn row_actions(ui: &mut egui::Ui, job: &pb::Job, act: &mut Option<DashAct>) {
    let id = job.id;
    let live = is_live(&job.state);

    if is_intruder(&job.kind) {
        if ui
            .button("Open in Intruder")
            .on_hover_text("Show this attack's results in the Intruder view")
            .clicked()
        {
            *act = Some(DashAct::Open(id));
        }
    } else if ui
        .button("Findings")
        .on_hover_text("Open the Findings view")
        .clicked()
    {
        *act = Some(DashAct::Findings);
    }

    if job.state == "paused" {
        if ui.button("Resume").clicked() {
            *act = Some(DashAct::Control(id, "resume"));
        }
    } else if ui
        .add_enabled(live && job.kind == "fuzz", egui::Button::new("Pause"))
        .clicked()
    {
        *act = Some(DashAct::Control(id, "pause"));
    }

    if live {
        if ui.button(RichText::new("Cancel").color(RED)).clicked() {
            *act = Some(DashAct::Control(id, "cancel"));
        }
    } else {
        if job.kind == "fuzz"
            && job.state != "done"
            && ui
                .button("Continue")
                .on_hover_text(
                    "Send the requests this job never tested; tested ones are not sent again",
                )
                .clicked()
        {
            *act = Some(DashAct::Continue(id));
        }
        if ui
            .button("Remove")
            .on_hover_text("Remove this job and its results; its flows stay in History")
            .clicked()
        {
            *act = Some(DashAct::Remove(id));
        }
    }
}

/// A breakdown panel: a titled group with one coloured row per category and
/// its count, the count strong when non-zero.
fn breakdown_panel(
    ui: &mut egui::Ui,
    title: &str,
    total: u64,
    rows: &[(&str, u64)],
    color: impl Fn(&str) -> Color32,
) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("{title} ({} total)", sep(total))).weak());
            if total == 0 {
                ui.label(RichText::new("No findings yet.").weak());
                return;
            }
            egui::Grid::new(("dash-breakdown", title))
                .num_columns(2)
                .spacing([crate::panes::z(12.0), crate::panes::z(4.0)])
                .show(ui, |ui| {
                    for (label, n) in rows {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("●").color(color(label)));
                            ui.label(*label);
                        });
                        let t = RichText::new(sep(*n));
                        ui.label(if *n > 0 { t.strong() } else { t.weak() });
                        ui.end_row();
                    }
                });
        });
    });
}

/// A summary card: a weak title over a big value.
fn card(ui: &mut egui::Ui, title: &str, value: &str, hover: Option<&str>) {
    card_inner(ui, title, value, None, hover);
}

/// A summary card with a subtitle under the value.
fn card_with_sub(ui: &mut egui::Ui, title: &str, value: &str, sub: Option<&str>) {
    card_inner(ui, title, value, sub, None);
}

fn card_inner(ui: &mut egui::Ui, title: &str, value: &str, sub: Option<&str>, hover: Option<&str>) {
    let r = egui::Frame::group(ui.style())
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical(|ui| {
                ui.label(RichText::new(title).weak());
                ui.label(RichText::new(value).size(crate::panes::z(26.0)).strong());
                match sub {
                    Some(s) => {
                        ui.label(RichText::new(s).weak().color(AMBER));
                    }
                    None => {
                        // Keep a one-card-tall footprint whether or not there
                        // is a subtitle.
                        ui.label(RichText::new(" ").weak());
                    }
                }
            });
        })
        .response;
    if let Some(h) = hover {
        r.on_hover_text(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: i64, kind: &str, state: &str, actor: &str) -> pb::Job {
        pb::Job {
            id,
            kind: kind.into(),
            actor: actor.into(),
            state: state.into(),
            target: "https://host:443 HTTP/1.1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn kind_labels_are_friendly() {
        assert_eq!(kind_label("fuzz"), "intruder");
        assert_eq!(kind_label("race"), "intruder");
        assert_eq!(kind_label("active_scan"), "active scan");
        assert_eq!(kind_label("param_mine"), "param mine");
        assert!(is_intruder("fuzz") && is_intruder("race"));
        assert!(!is_intruder("active_scan"));
    }

    #[test]
    fn started_by_reads_the_actor() {
        assert_eq!(started_by("user:jurgen"), "jurgen");
        assert_eq!(started_by("agent:claude"), "agent:claude");
        assert_eq!(started_by("system"), "system");
    }

    #[test]
    fn thousands_use_thin_spaces() {
        assert_eq!(sep(3), "3");
        assert_eq!(sep(412), "412");
        assert_eq!(sep(8412), "8\u{2009}412");
        assert_eq!(sep(1_200_000), "1\u{2009}200\u{2009}000");
    }

    #[test]
    fn host_and_target_detail() {
        assert_eq!(
            pretty_host("https://192.168.56.102:443 HTTP/1.1"),
            "192.168.56.102:443"
        );
        let mut j = job(1, "fuzz", "running", "user:jurgen");
        j.config_json = r#"{"name":"login brute force"}"#.into();
        assert_eq!(target_cell(&j), "login brute force · host:443");
        j.config_json = "{}".into();
        assert_eq!(target_cell(&j), "host:443");
        j.config_json = "not json".into();
        assert_eq!(target_cell(&j), "host:443");
    }

    #[test]
    fn progress_and_findings_cells() {
        let mut j = job(1, "fuzz", "running", "user:jurgen");
        j.sent = 412;
        j.total = 1200;
        assert_eq!(progress_text(&j), "412 / 1\u{2009}200");
        j.total = 0;
        j.sent = 61;
        assert_eq!(progress_text(&j), "61 sent");

        let mut scan = job(2, "active_scan", "done", "agent:claude");
        assert_eq!(findings_cell(&scan), "—");
        scan.summary_json = Some(r#"{"new_findings":4}"#.into());
        assert_eq!(findings_cell(&scan), "4");
        let mut retest = job(3, "retest", "done", "user:jurgen");
        retest.summary_json = Some(r#"{"still_present":3}"#.into());
        assert_eq!(findings_cell(&retest), "3 still present");
    }

    #[test]
    fn findings_today_counts_confirmed_high() {
        let mk = |ms: i64, tier: &str, sev: &str| pb::Finding {
            created_ms: ms,
            tier: tier.into(),
            severity: sev.into(),
            ..Default::default()
        };
        let day = 86_400_000;
        let list = vec![
            mk(day + 10, "confirmed", "high"),
            mk(day + 20, "confirmed", "high"),
            mk(day + 30, "likely", "high"),
            mk(day + 40, "confirmed", "low"),
            mk(day - 10, "confirmed", "high"), // yesterday
        ];
        let (count, high) = findings_today(&list, day);
        assert_eq!(count, 4);
        assert_eq!(high, 2);
    }

    #[test]
    fn severity_and_status_breakdowns_group_findings() {
        let mk = |sev: &str, status: &str| pb::Finding {
            severity: sev.into(),
            status: status.into(),
            ..Default::default()
        };
        let list = vec![
            mk("high", "open"),
            mk("high", "confirmed"),
            mk("medium", "open"),
            mk("low", "fixed"),
            mk("critical", "false_positive"),
            mk("bogus", "triaged"), // unknown severity and status
        ];

        let sev = severity_counts(&list);
        // Every known severity kept in order, zeros included, then "other".
        assert_eq!(
            sev,
            vec![
                ("critical", 1),
                ("high", 2),
                ("medium", 1),
                ("low", 1),
                ("info", 0),
                ("other", 1),
            ]
        );

        let stat = status_counts(&list);
        assert_eq!(
            stat,
            vec![
                ("open", 2),
                ("confirmed", 1),
                ("false positive", 1),
                ("fixed", 1),
                ("other", 1),
            ]
        );

        // No unknowns: no "other" row, zeros still kept.
        let clean = vec![mk("high", "open"), mk("high", "open")];
        let sev = severity_counts(&clean);
        assert_eq!(sev.len(), SEVERITY_ORDER.len());
        assert!(sev.iter().all(|(l, _)| *l != "other"));
        assert_eq!(status_counts(&clean).len(), STATUS_ORDER.len());
    }

    #[test]
    fn requests_last_hour_covers_overlapping_jobs() {
        let now = 100 * 3_600_000; // some hour boundary
        let hour_ago = now - 3_600_000;
        let mut running = job(1, "fuzz", "running", "u");
        running.started_ms = Some(now - 90 * 60_000); // 90 min ago, still live
        running.sent = 500;
        let mut recent = job(2, "active_scan", "done", "a");
        recent.started_ms = Some(hour_ago + 60_000);
        recent.finished_ms = Some(now - 60_000);
        recent.sent = 300;
        let mut old = job(3, "fuzz", "done", "u");
        old.started_ms = Some(now - 5 * 3_600_000);
        old.finished_ms = Some(now - 4 * 3_600_000); // ended 4h ago
        old.sent = 999;
        let jobs = vec![running, recent, old];
        assert_eq!(requests_last_hour(&jobs, now), 800);
    }

    #[test]
    fn filters_select_by_kind_state_and_actor() {
        let j = job(1, "fuzz", "running", "agent:claude");
        assert!(matches_filters(&j, None, 0, 0));
        assert!(matches_filters(&j, Some("intruder"), 1, 2));
        assert!(!matches_filters(&j, Some("active scan"), 0, 0));
        assert!(!matches_filters(&j, None, 2, 0)); // finished only
        assert!(!matches_filters(&j, None, 0, 1)); // people only
    }
}
