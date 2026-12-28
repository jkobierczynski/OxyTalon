//! The Dashboard view: four summary cards and everything that sends traffic,
//! with filters: the jobs of every tool, with per-job actions, and what was
//! sent outside a job ([`super::dash_sends`]). It is a read-only aggregation
//! over data other views already load: the all-kinds job list the Fuzzer
//! keeps live (shared), the agent approvals, and every finding (fetched apart
//! from the Findings view so the two never disturb each other). Nothing here
//! changes the engine; a job action reuses the existing control RPCs.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use crate::client::LoggerCall;

use super::dash_sends::{self, Run, Sends};
use super::fuzzer::is_live;
use super::replay_closed::ago;
use super::{AMBER, App, BLUE, GREEN, RED, View};

/// How often the summary cards and lists refresh while the Dashboard is on
/// screen (the running-jobs card and table also update live from job events).
const REFRESH: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct DashboardUi {
    /// Every finding (default filter), kept apart from the Findings view, for
    /// the "new findings today" card.
    findings: Option<pb::ListFindingsReply>,
    /// What was sent outside a job.
    sends: Sends,
    filters: Filters,
    /// The "Remove finished" button is awaiting a confirming second click.
    confirm_remove_all: bool,
    /// When the summaries were last refreshed.
    last_load: Option<Instant>,
}

impl DashboardUi {
    pub fn on_findings(&mut self, r: &pb::ListFindingsReply) {
        self.findings = Some(r.clone());
    }
}

/// What the list shows. The default shows everything.
#[derive(Debug, Clone, Default, PartialEq)]
struct Filters {
    /// An index into [`SHOW`].
    show: usize,
    /// `None` = every kind, else a display label ([`kind_label`]).
    kind: Option<String>,
    /// An index into [`STATES`].
    state: usize,
    actor: Who,
    /// An index into [`PERIODS`].
    period: usize,
    /// Part of the name, the target or who started it.
    text: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
enum Who {
    #[default]
    Anyone,
    People,
    Agents,
    System,
    /// One person or agent, as recorded (`agent:NAME`).
    One(String),
}

const SHOW: [&str; 3] = ["jobs and single sends", "jobs", "single sends"];
const STATES: [&str; 3] = ["any state", "running now", "finished"];
/// How long ago something was last active, and its label.
const PERIODS: [(&str, i64); 4] = [
    ("any time", i64::MAX),
    ("last hour", 3_600_000),
    ("last 24 hours", 86_400_000),
    ("last 7 days", 7 * 86_400_000),
];

impl Who {
    fn label(&self) -> String {
        match self {
            Who::Anyone => "anyone".into(),
            Who::People => "people".into(),
            Who::Agents => "agents".into(),
            Who::System => "system".into(),
            Who::One(actor) => started_by(actor),
        }
    }

    fn holds(&self, actor: &str) -> bool {
        let person = actor.starts_with("user:");
        let agent = actor.starts_with("agent:");
        match self {
            Who::Anyone => true,
            Who::People => person,
            Who::Agents => agent,
            Who::System => !person && !agent,
            Who::One(one) => one == actor,
        }
    }
}

/// A line of the list.
#[derive(Clone, Copy)]
enum Line<'a> {
    Job(&'a pb::Job),
    Sent(&'a Run),
}

impl Line<'_> {
    fn is_live(self, now_ms: i64) -> bool {
        match self {
            Line::Job(j) => is_live(&j.state),
            Line::Sent(r) => r.is_live(now_ms),
        }
    }

    /// When it was last active: now, for a job that is running.
    fn last_ms(self, now_ms: i64) -> i64 {
        match self {
            Line::Job(j) if is_live(&j.state) => now_ms,
            Line::Job(j) => j.finished_ms.or(j.started_ms).unwrap_or(j.created_ms),
            Line::Sent(r) => r.last_ms,
        }
    }

    fn started_ms(self) -> i64 {
        match self {
            Line::Job(j) => j.started_ms.unwrap_or(j.created_ms),
            Line::Sent(r) => r.first_ms,
        }
    }

    fn kind(self) -> String {
        match self {
            Line::Job(j) => kind_label(&j.kind),
            Line::Sent(r) => dash_sends::kind_label(&r.kind),
        }
    }

    fn actor(&self) -> &str {
        match self {
            Line::Job(j) => &j.actor,
            Line::Sent(r) => &r.actor,
        }
    }

    fn name(self) -> String {
        match self {
            Line::Job(j) => target_cell(j),
            Line::Sent(r) => r.name(),
        }
    }
}

impl Filters {
    fn matches(&self, line: Line<'_>, now_ms: i64) -> bool {
        let shown = match line {
            Line::Job(_) => self.show != 2,
            Line::Sent(_) => self.show != 1,
        };
        let state = match self.state {
            1 => line.is_live(now_ms),
            2 => !line.is_live(now_ms),
            _ => true,
        };
        let period = PERIODS.get(self.period).map_or(i64::MAX, |p| p.1);
        let text = self.text.trim().to_lowercase();
        shown
            && state
            && self.kind.as_ref().is_none_or(|k| line.kind() == *k)
            && self.actor.holds(line.actor())
            && now_ms - line.last_ms(now_ms) <= period
            && (text.is_empty()
                || line.name().to_lowercase().contains(&text)
                || line.actor().to_lowercase().contains(&text))
    }
}

/// Everything listed that the filters let through: what runs now first, then
/// by when it was last active.
fn lines<'a>(
    jobs: impl Iterator<Item = &'a pb::Job>,
    sends: &'a [Run],
    filters: &Filters,
    now_ms: i64,
) -> Vec<Line<'a>> {
    let mut out: Vec<Line<'a>> = jobs
        .map(Line::Job)
        .chain(sends.iter().map(Line::Sent))
        .filter(|l| filters.matches(*l, now_ms))
        .collect();
    out.sort_by_key(|l| std::cmp::Reverse((l.last_ms(now_ms), l.started_ms())));
    out
}

/// What a clicked job button asks for; applied after the row loop so the
/// loop can borrow the job list immutably.
enum DashAct {
    /// Open a job in the view that shows its results ([`App::open_job`]).
    Open(i64),
    /// Show the Findings view narrowed to the findings this job found.
    Findings(i64),
    /// Show the requests of a run in History: its flow query, and whether
    /// some were refused.
    History(String, bool),
    /// Load older jobs and older sends.
    Older,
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

/// The host of a job. A scan of several targets has only their number as its
/// target ("3 target(s)"); its config lists them.
fn job_host(job: &pb::Job) -> String {
    if !job.target.ends_with("target(s)") {
        return pretty_host(&job.target);
    }
    let config: Option<serde_json::Value> = serde_json::from_str(&job.config_json).ok();
    let mut hosts: Vec<String> = Vec::new();
    for t in config
        .as_ref()
        .and_then(|v| v["targets"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_str())
    {
        let host = pretty_host(t);
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    match hosts.as_slice() {
        [] => job.target.clone(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    }
}

/// The "Name / target" cell: a config detail and the host, or the host alone.
fn target_cell(job: &pb::Job) -> String {
    let host = job_host(job);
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
        "running" | "queued" | "sending" => GREEN,
        "paused" => AMBER,
        "done" | "sent" => BLUE,
        "failed" | "interrupted" | "refused" => RED,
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
fn requests_last_hour<'a>(jobs: impl IntoIterator<Item = &'a pb::Job>, now_ms: i64) -> u64 {
    let hour_ago = now_ms - 3_600_000;
    jobs.into_iter()
        .filter(|j| {
            let started = j.started_ms.unwrap_or(j.created_ms);
            started <= now_ms && j.finished_ms.map(|f| f >= hour_ago).unwrap_or(true)
        })
        .map(|j| j.sent)
        .sum()
}

/// The same for what was sent outside a job.
fn sent_last_hour(sends: &[Run], now_ms: i64) -> u64 {
    sends
        .iter()
        .filter(|r| r.last_ms >= now_ms - 3_600_000)
        .map(|r| r.requests.saturating_sub(r.refused()))
        .sum()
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
            if self.dashboard.sends.idle() {
                let req = self.dashboard.sends.request();
                let answer = self.backend.logger_json(LoggerCall::Sends, req);
                self.dashboard.sends.ask(answer);
            }
            ui.ctx().request_repaint_after(REFRESH);
        }
        self.dashboard.sends.poll();

        self.dashboard_cards(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_findings_stats(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_pools(ui);
        ui.add_space(crate::panes::z(10.0));
        self.dashboard_traffic(ui);
    }

    /// The resource pools, read-only: each pool's configured budget and its
    /// live usage. The table is edited in the Project view.
    fn dashboard_pools(&mut self, ui: &mut egui::Ui) {
        let views: Vec<pb::ResourcePoolView> = self
            .pools
            .pools
            .as_ref()
            .map(|p| p.pools.clone())
            .unwrap_or_default();
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Resource pools");
                ui.label(
                    RichText::new("shared concurrency and rate budgets")
                        .weak()
                        .small(),
                );
            });
            if views.is_empty() {
                ui.label(
                    RichText::new(
                        "No pools defined. Add one in the Project view, then name it on a \
                         scan form so its jobs share one budget.",
                    )
                    .weak()
                    .small(),
                );
                return;
            }
            ui.add_space(crate::panes::z(4.0));
            egui::Grid::new("pool-usage")
                .num_columns(3)
                .spacing([crate::panes::z(16.0), crate::panes::z(4.0)])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("pool").strong());
                    ui.label(RichText::new("budget").strong());
                    ui.label(RichText::new("usage").strong());
                    ui.end_row();
                    for v in &views {
                        let Some(cfg) = &v.pool else { continue };
                        ui.vertical(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&cfg.name).monospace())
                                    .wrap_mode(egui::TextWrapMode::Extend),
                            );
                            if cfg.default_pool {
                                ui.label(
                                    RichText::new("default: every job without a pool").small(),
                                );
                            }
                            if !cfg.description.is_empty() {
                                ui.label(RichText::new(&cfg.description).weak().small());
                            }
                        });
                        ui.add(
                            egui::Label::new(format!(
                                "{} concurrent · {:.1}/s",
                                cfg.max_concurrency, cfg.rate_per_s
                            ))
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                        if v.jobs > 0 {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} job(s) · {} in flight · {:.1}/s at concurrency {}",
                                        v.jobs, v.in_flight, v.rate_per_s, v.concurrency
                                    ))
                                    .color(GREEN),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        } else {
                            ui.label(RichText::new("idle").weak());
                        }
                        ui.end_row();
                    }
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
        let running = self.fuzzer.all_jobs().filter(|j| is_live(&j.state)).count();
        let reqs = requests_last_hour(self.fuzzer.all_jobs(), now_ms)
            + sent_last_hour(&self.dashboard.sends.runs, now_ms);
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
                Some(
                    "Requests of the jobs that ran at some point in the last hour, and of \
                     what was sent outside a job in it",
                ),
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

    fn dashboard_traffic(&mut self, ui: &mut egui::Ui) {
        let (now_ms, _) = now_and_day_start();
        let mut act: Option<DashAct> = None;
        ui.horizontal_wrapped(|ui| self.dashboard_toolbar(ui, &mut act));
        ui.separator();
        if let Some(e) = &self.dashboard.sends.error {
            ui.colored_label(RED, format!("What was sent outside a job: {e}"));
        }

        egui::ScrollArea::both()
            .id_salt("dash-traffic-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let sends = &self.dashboard.sends;
                let filters = &self.dashboard.filters;
                let shown = lines(self.fuzzer.all_jobs(), &sends.runs, filters, now_ms);
                if shown.is_empty() {
                    ui.add_space(crate::panes::z(6.0));
                    let nothing = if *filters == Filters::default() {
                        "Nothing sent yet."
                    } else {
                        "Nothing matches the filters."
                    };
                    ui.label(RichText::new(nothing).weak());
                } else {
                    egui::Grid::new("dash-traffic")
                        .striped(true)
                        .num_columns(9)
                        .spacing([crate::panes::z(14.0), crate::panes::z(6.0)])
                        .show(ui, |ui| {
                            for h in [
                                "Job",
                                "When",
                                "Kind",
                                "Name / target",
                                "Started by",
                                "State",
                                "Requests",
                                "Findings",
                                "",
                            ] {
                                ui.label(RichText::new(h).weak());
                            }
                            ui.end_row();
                            for line in &shown {
                                line_row(ui, *line, now_ms, &mut act);
                                ui.end_row();
                            }
                        });
                }
                ui.add_space(crate::panes::z(6.0));
                ui.horizontal(|ui| self.dashboard_footer(ui, &mut act));
            });

        match act {
            Some(DashAct::Open(id)) => self.open_job(id),
            Some(DashAct::Findings(id)) => self.findings_of_job(id),
            Some(DashAct::History(query, refused)) => self.sends_in_history(query, refused),
            Some(DashAct::Older) => {
                let oldest = self.fuzzer.all_jobs().map(|j| j.id).min();
                if let Some(before) = oldest.filter(|_| !self.fuzzer.older_end) {
                    self.fuzzer.older_loading = true;
                    self.backend.list_older_jobs(before);
                }
                self.dashboard.sends.load_older();
                self.dashboard.last_load = None;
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

    /// The filters and Remove finished.
    fn dashboard_toolbar(&mut self, ui: &mut egui::Ui, act: &mut Option<DashAct>) {
        ui.strong("Everything that sends traffic").on_hover_text(
            "Every job, and what a person or an agent sent outside one: Replay, WebSocket \
             messages, access checks, session macros, extension commands. Requests of one \
             tool to one host that follow each other are one line.\nWhat browsers send \
             through the proxy is in History.",
        );
        if ui.small_button("Refresh").clicked() {
            self.dashboard.last_load = None;
        }

        let (now_ms, _) = now_and_day_start();
        let everything = lines(
            self.fuzzer.all_jobs(),
            &self.dashboard.sends.runs,
            &Filters::default(),
            now_ms,
        );
        let kinds = distinct(everything.iter().map(|l| l.kind()));
        let actors = distinct(everything.iter().map(|l| l.actor().to_string()));
        let f = &mut self.dashboard.filters;

        egui::ComboBox::from_id_salt("dash-show")
            .selected_text(SHOW[f.show])
            .show_ui(ui, |ui| {
                for (i, label) in SHOW.iter().enumerate() {
                    ui.selectable_value(&mut f.show, i, *label);
                }
            });
        egui::ComboBox::from_id_salt("dash-kind")
            .selected_text(f.kind.clone().unwrap_or_else(|| "all kinds".into()))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut f.kind, None, "all kinds");
                for k in kinds {
                    ui.selectable_value(&mut f.kind, Some(k.clone()), k);
                }
            });
        egui::ComboBox::from_id_salt("dash-state")
            .selected_text(STATES[f.state])
            .show_ui(ui, |ui| {
                for (i, label) in STATES.iter().enumerate() {
                    ui.selectable_value(&mut f.state, i, *label);
                }
            });
        egui::ComboBox::from_id_salt("dash-actor")
            .selected_text(format!("by {}", f.actor.label()))
            .show_ui(ui, |ui| {
                for who in [Who::Anyone, Who::People, Who::Agents, Who::System] {
                    let label = who.label();
                    ui.selectable_value(&mut f.actor, who, label);
                }
                ui.separator();
                for one in actors.into_iter().filter(|a| a != "system") {
                    let who = Who::One(one);
                    let label = who.label();
                    ui.selectable_value(&mut f.actor, who, label);
                }
            });
        egui::ComboBox::from_id_salt("dash-period")
            .selected_text(PERIODS[f.period].0)
            .show_ui(ui, |ui| {
                for (i, (label, _)) in PERIODS.iter().enumerate() {
                    ui.selectable_value(&mut f.period, i, *label);
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut f.text)
                .hint_text("name, host or agent")
                .desired_width(crate::panes::z(150.0)),
        );
        if *f != Filters::default() && ui.small_button("Clear filters").clicked() {
            *f = Filters::default();
        }

        let finished = self
            .fuzzer
            .all_jobs()
            .filter(|j| !is_live(&j.state))
            .count();
        if self.dashboard.confirm_remove_all {
            if ui
                .small_button(RichText::new(format!("Remove {finished} jobs?")).color(RED))
                .clicked()
            {
                *act = Some(DashAct::RemoveAll);
            }
            if ui.small_button("Keep").clicked() {
                self.dashboard.confirm_remove_all = false;
            }
        } else if ui
            .add_enabled(
                finished > 0,
                egui::Button::new("Remove finished jobs").small(),
            )
            .on_hover_text(
                "Remove every finished job and its results, whatever the filters show (live \
                 jobs stay; the flows they recorded stay in History)",
            )
            .clicked()
        {
            self.dashboard.confirm_remove_all = true;
        }
    }

    fn dashboard_footer(&self, ui: &mut egui::Ui, act: &mut Option<DashAct>) {
        let jobs = self.fuzzer.all_jobs().count();
        let sends = &self.dashboard.sends;
        let requests: u64 = sends.runs.iter().map(|r| r.requests).sum();
        ui.label(
            RichText::new(format!(
                "{} job(s) and {} request(s) outside a job loaded",
                sep(jobs as u64),
                sep(requests)
            ))
            .weak(),
        );
        if self.fuzzer.older_loading {
            ui.spinner();
        } else if !self.fuzzer.older_end || sends.can_load_older() {
            if ui
                .button("Load older")
                .on_hover_text("List older jobs, and older requests sent outside a job")
                .clicked()
            {
                *act = Some(DashAct::Older);
            }
        } else if sends.full() {
            ui.label(RichText::new("· older requests outside a job are in the Logger").weak());
        } else if jobs > 0 || requests > 0 {
            ui.label(RichText::new("· everything is listed").weak());
        }
    }

    /// Show a run's requests in History.
    fn sends_in_history(&mut self, query: String, refused: bool) {
        self.filter_input = query;
        if refused && self.config.hide_out_of_scope {
            self.config.hide_out_of_scope = false;
            self.save_config();
            self.log.info(
                "History shows out-of-scope requests again: some of the requests you opened \
                 were refused by scope",
            );
        }
        self.apply_filter();
        self.view = View::History;
    }
}

/// The cells of one line.
fn line_row(ui: &mut egui::Ui, line: Line<'_>, now_ms: i64, act: &mut Option<DashAct>) {
    let clock = super::collaborator::clock;
    match line {
        Line::Job(j) => ui.monospace(j.id.to_string()),
        Line::Sent(_) => ui.label(RichText::new("—").weak()),
    };
    let last = line.last_ms(now_ms);
    let when = if line.is_live(now_ms) {
        "now".to_string()
    } else {
        match ago(last, now_ms).as_str() {
            "just now" => "just now".into(),
            t => format!("{t} ago"),
        }
    };
    ui.label(when).on_hover_text(format!(
        "Started {}, last active {} (UTC)",
        clock(line.started_ms()),
        clock(last)
    ));
    ui.label(line.kind());
    let name = ui.label(line.name());
    match line {
        Line::Job(j) => name.on_hover_text(&j.target),
        Line::Sent(r) => name.on_hover_text(r.details()),
    };
    ui.label(started_by(line.actor()));
    match line {
        Line::Job(j) => {
            let state = match &j.message {
                Some(m) if !is_live(&j.state) && !m.is_empty() => format!("{}: {m}", j.state),
                _ => j.state.clone(),
            };
            ui.label(RichText::new(state).color(state_color(&j.state)));
            let sent = ui.label(progress_text(j));
            if j.refused > 0 {
                sent.on_hover_text(format!("{} refused by scope", j.refused));
            }
            ui.label(findings_cell(j));
            ui.horizontal(|ui| row_actions(ui, j, act));
        }
        Line::Sent(r) => {
            let state = r.state(now_ms);
            ui.label(RichText::new(state).color(state_color(state)));
            ui.label(sep(r.requests)).on_hover_text(r.results_line());
            ui.label("—");
            if ui
                .button("Show in History")
                .on_hover_text("Show these requests in History")
                .clicked()
            {
                *act = Some(DashAct::History(r.query.clone(), r.refused() > 0));
            }
        }
    }
}

/// The different values, sorted.
fn distinct(values: impl Iterator<Item = String>) -> Vec<String> {
    let set: std::collections::BTreeSet<String> = values.collect();
    set.into_iter().collect()
}

/// The action buttons for one job row.
fn row_actions(ui: &mut egui::Ui, job: &pb::Job, act: &mut Option<DashAct>) {
    let id = job.id;
    let live = is_live(&job.state);

    let (label, hover) = if is_intruder(&job.kind) {
        (
            "Open in Intruder",
            "Show this attack's results in the Intruder view",
        )
    } else if job.kind == "playbook" {
        (
            "Open run",
            "Show this playbook's steps in the Playbooks view",
        )
    } else if job.kind == "param_mine" {
        (
            "Open finds",
            "Show what this mining run found in the Attack surface view",
        )
    } else {
        (
            "Results",
            "Show every request this job sent and its result, in the Intruder view",
        )
    };
    if ui.button(label).on_hover_text(hover).clicked() {
        *act = Some(DashAct::Open(id));
    }
    if ui
        .button("Findings")
        .on_hover_text("Show only the findings this job found")
        .clicked()
    {
        *act = Some(DashAct::Findings(id));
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

        // A scan of several targets names them, not only their number.
        j.target = "3 target(s)".into();
        assert_eq!(target_cell(&j), "3 target(s)");
        j.config_json =
            r#"{"targets":["http://a:80 HTTP/1.1","http://a:80 HTTP/2","http://b:80 HTTP/1.1"]}"#
                .into();
        assert_eq!(target_cell(&j), "a:80 and 1 more");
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

    fn run(kind: &str, actor: &str, host: &str, last_ms: i64) -> Run {
        Run {
            kind: kind.into(),
            actor: actor.into(),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            first_ms: last_ms - 1_000,
            last_ms,
            requests: 2,
            ..Default::default()
        }
    }

    #[test]
    fn jobs_and_sends_are_one_list_by_last_activity() {
        let now = 10_000_000;
        let mut old = job(1, "active_scan", "done", "user:jurgen");
        old.finished_ms = Some(now - 5_000_000);
        let live = job(2, "fuzz", "running", "agent:claude");
        let jobs = [old, live];
        let sends = [
            run("replay", "agent:claude", "a.test", now - 60_000),
            run("access", "user:jurgen", "b.test", now - 6_000_000),
        ];
        let kinds = |f: &Filters| -> Vec<String> {
            lines(jobs.iter(), &sends, f, now)
                .iter()
                .map(|l| l.kind())
                .collect()
        };
        let mut f = Filters::default();
        let all = ["intruder", "replay", "active scan", "access check"];
        assert_eq!(kinds(&f), all);

        f.show = 1;
        assert_eq!(kinds(&f), ["intruder", "active scan"]);
        f.show = 2;
        assert_eq!(kinds(&f), ["replay", "access check"]);
        f = Filters {
            kind: Some("replay".into()),
            ..Default::default()
        };
        assert_eq!(kinds(&f), ["replay"]);
        f = Filters {
            state: 1,
            ..Default::default()
        };
        assert_eq!(kinds(&f), ["intruder"]);
        f.state = 2;
        assert_eq!(kinds(&f), all[1..]);
        f = Filters {
            period: 1,
            ..Default::default()
        };
        assert_eq!(kinds(&f), all[..2]);
        f = Filters {
            text: " B.test ".into(),
            ..Default::default()
        };
        assert_eq!(kinds(&f), ["access check"]);
        assert_eq!(sent_last_hour(&sends, now), 2);
    }

    #[test]
    fn who_started_it_is_a_group_or_one_of_them() {
        assert!(Who::People.holds("user:jurgen") && !Who::People.holds("agent:claude"));
        assert!(Who::Agents.holds("agent:claude") && !Who::Agents.holds("system"));
        assert!(Who::System.holds("system") && !Who::System.holds("user:jurgen"));
        let one = Who::One("agent:claude".into());
        assert!(one.holds("agent:claude") && !one.holds("agent:claude@remote"));
        assert_eq!(Who::default(), Who::Anyone);
    }
}
