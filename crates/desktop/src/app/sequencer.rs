//! The Sequencer view: how random are the tokens an application issues
//! (session ids, password-reset and CSRF tokens)? Capture them by sending a
//! request from History many times, or paste tokens, and read the report:
//! the effective entropy and its rating, the issues found, per-position and
//! per-bit charts, FIPS 140-2, compression and ordering.
//!
//! The daemon sends (through its scope check) and analyses; this view only
//! asks and draws.

use std::time::{Duration, Instant};

use egui::{Color32, RichText, Sense, Stroke, Vec2};
use oxytalon_api::pb;
use oxytalon_sequencer::{Analysis, Location, Rating, Severity};

use super::fuzzer::is_live;
use super::{AMBER, App, BLUE, GREEN, RED, View, sessions};
use crate::client::{ApiError, Reply};

/// How often a running capture is polled.
const POLL: Duration = Duration::from_millis(1000);
/// Tokens shown in the Tokens tab.
const MAX_TOKENS: u32 = 1000;
/// Height of the charts.
const CHART_HEIGHT: f32 = 110.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Report,
    Tokens,
}

pub struct SequencerUi {
    // The form.
    /// The flow whose request is sent (0: none).
    flow_id: i64,
    /// `GET https://host:443/path` of that flow, once read.
    flow_label: String,
    /// Cookies the flow's response sets: the likely tokens.
    cookies: Vec<String>,
    location: Location,
    name: String,
    regex: String,
    samples: u32,
    rate: f64,
    concurrency: u32,
    keep_cookies: bool,
    max_minutes: u64,
    session_profile: String,
    busy: bool,
    /// The last preview (a job with id 0 and state "preview"), or why it failed.
    preview: Option<Result<pb::Job, String>>,
    /// Tokens pasted to analyse, one per line.
    paste: String,
    // The captures.
    jobs: Vec<pb::Job>,
    loaded: bool,
    selected: Option<i64>,
    job: Option<pb::Job>,
    tokens: Vec<String>,
    /// The capture seen finished (its last tokens and analysis read once).
    final_read: Option<i64>,
    last_poll: Option<Instant>,
    // The report.
    /// The analysis shown: of a capture (`Some(id)`) or of pasted tokens.
    analysis: Option<(Option<i64>, Analysis)>,
    analysis_error: Option<String>,
    analyzing: bool,
    tab: Tab,
}

impl Default for SequencerUi {
    fn default() -> Self {
        SequencerUi {
            flow_id: 0,
            flow_label: String::new(),
            cookies: Vec::new(),
            location: Location::Cookie,
            name: String::new(),
            regex: String::new(),
            samples: 200,
            rate: 10.0,
            concurrency: 1,
            keep_cookies: false,
            max_minutes: 0,
            session_profile: String::new(),
            busy: false,
            preview: None,
            paste: String::new(),
            jobs: Vec::new(),
            loaded: false,
            selected: None,
            job: None,
            tokens: Vec::new(),
            final_read: None,
            last_poll: None,
            analysis: None,
            analysis_error: None,
            analyzing: false,
            tab: Tab::Report,
        }
    }
}

impl SequencerUi {
    /// Why the form cannot start yet, if it cannot.
    fn missing(&self) -> Option<&'static str> {
        if self.flow_id <= 0 {
            Some("pick a flow (right-click one in History)")
        } else if self.location != Location::Body && self.name.trim().is_empty() {
            Some("name the cookie or header")
        } else if self.location == Location::Body && self.regex.trim().is_empty() {
            Some("the body needs a regex")
        } else {
            None
        }
    }

    fn request(&self, dry_run: bool) -> pb::StartSequencerCaptureRequest {
        pb::StartSequencerCaptureRequest {
            source: Some(pb::JobSource {
                source: Some(pb::job_source::Source::FlowId(self.flow_id)),
            }),
            location: self.location.as_str().into(),
            name: if self.location == Location::Body {
                String::new()
            } else {
                self.name.trim().to_string()
            },
            regex: Some(self.regex.trim().to_string()).filter(|r| !r.is_empty()),
            samples: self.samples,
            rate_per_s: self.rate,
            concurrency: self.concurrency,
            keep_cookies: self.keep_cookies,
            record_all: false,
            max_duration_ms: self.max_minutes * 60_000,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|p| !p.is_empty()),
            dry_run,
        }
    }

    /// Fill the form from a capture's settings (its `config_json`).
    fn load(&mut self, cfg: &serde_json::Value, flow_id: Option<i64>) {
        if let Ok(x) = serde_json::from_value::<oxytalon_sequencer::Extract>(cfg["extract"].clone())
        {
            self.location = x.location;
            self.name = x.name;
            self.regex = x.regex.unwrap_or_default();
        }
        let d = SequencerUi::default();
        self.samples = cfg["samples"].as_u64().map_or(d.samples, |v| v as u32);
        self.rate = cfg["rate_per_s"].as_f64().unwrap_or(d.rate);
        self.concurrency = cfg["concurrency"].as_u64().map_or(1, |v| v as u32);
        self.keep_cookies = !cfg["strip_cookies"].as_bool().unwrap_or(true);
        self.max_minutes = cfg["max_duration_ms"]
            .as_u64()
            .unwrap_or(0)
            .div_ceil(60_000);
        self.session_profile = cfg["session"].as_str().unwrap_or_default().to_string();
        if let Some(id) = flow_id {
            self.flow_id = id;
        }
        self.preview = None;
    }
}

/// Tokens from pasted text: one per line, blank lines skipped.
fn token_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// The cookie most likely to hold a token: a session-like name first, else
/// the first one set.
fn likely_token(cookies: &[String]) -> Option<&str> {
    const HINTS: [&str; 7] = ["sess", "sid", "token", "auth", "csrf", "xsrf", "id"];
    HINTS
        .iter()
        .find_map(|h| cookies.iter().find(|c| c.to_ascii_lowercase().contains(h)))
        .or(cookies.first())
        .map(String::as_str)
}

fn rating_color(r: Rating) -> Color32 {
    match r {
        Rating::Predictable | Rating::VeryPoor => RED,
        Rating::Poor => AMBER,
        Rating::Reasonable => BLUE,
        Rating::Good | Rating::Excellent => GREEN,
    }
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::High => RED,
        Severity::Medium => AMBER,
        Severity::Low => BLUE,
        Severity::Info => Color32::GRAY,
    }
}

fn state_color(state: &str) -> Color32 {
    match state {
        "running" | "queued" => BLUE,
        "paused" => AMBER,
        "done" => GREEN,
        "failed" | "interrupted" => RED,
        _ => Color32::GRAY,
    }
}

/// A coloured dot, then text in the theme's colour (readable on every theme).
fn dot_label(ui: &mut egui::Ui, color: Color32, text: impl Into<String>) -> egui::Response {
    ui.horizontal(|ui| {
        ui.label(RichText::new("●").color(color));
        ui.label(text.into());
    })
    .response
}

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

/// The capture's headline from its summary: `123 bits · good`.
fn headline(j: &pb::Job) -> Option<(u64, String)> {
    let s: serde_json::Value = serde_json::from_str(j.summary_json.as_deref()?).ok()?;
    Some((
        s["effective_bits"].as_u64()?,
        s["rating"].as_str()?.to_string(),
    ))
}

impl App {
    pub(super) fn sequencer_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Sequencer || !self.backend.is_connected() {
            return;
        }
        if !self.seq.loaded {
            self.seq.loaded = true;
            self.backend.list_sequencer_jobs();
        }
        let live = self.seq.job.as_ref().is_some_and(|j| is_live(&j.state));
        let Some(id) = self.seq.selected.filter(|_| live) else {
            return;
        };
        match self.seq.last_poll.map(|t| t.elapsed()) {
            Some(e) if e < POLL => ctx.request_repaint_after(POLL - e),
            _ => {
                self.seq.last_poll = Some(Instant::now());
                self.backend.get_sequencer_job(id);
                self.backend.sequencer_tokens(id, MAX_TOKENS);
                ctx.request_repaint_after(POLL);
            }
        }
    }

    pub(super) fn sequencer_reset(&mut self) {
        // Keep the form and pasted tokens; forget the project's captures.
        let form = std::mem::take(&mut self.seq);
        self.seq = SequencerUi {
            flow_id: 0,
            flow_label: String::new(),
            cookies: Vec::new(),
            busy: false,
            preview: None,
            paste: form.paste.clone(),
            analysis: form.analysis.clone().filter(|(job, _)| job.is_none()),
            ..SequencerUi {
                location: form.location,
                name: form.name,
                regex: form.regex,
                samples: form.samples,
                rate: form.rate,
                concurrency: form.concurrency,
                keep_cookies: form.keep_cookies,
                max_minutes: form.max_minutes,
                ..SequencerUi::default()
            }
        };
    }

    /// Show the Sequencer with flow `id` as the request (from History).
    pub(super) fn sequencer_from_flow(&mut self, id: i64) {
        self.seq.flow_id = id;
        self.seq.flow_label.clear();
        self.seq.cookies.clear();
        self.seq.preview = None;
        self.backend.sequencer_flow(id);
        self.view = View::Sequencer;
    }

    pub(super) fn sequencer_reply(&mut self, r: Reply) {
        let s = &mut self.seq;
        match r {
            Reply::SeqStarted(j) => {
                s.busy = false;
                if j.state == "preview" {
                    s.preview = Some(Ok(*j));
                } else {
                    self.log
                        .info(format!("started sequencer capture #{}", j.id));
                    s.preview = None;
                    let id = j.id;
                    s.jobs.retain(|x| x.id != id);
                    s.jobs.insert(0, (*j).clone());
                    self.select_capture(id);
                }
            }
            Reply::SeqJobs(jobs) => {
                s.jobs = jobs;
                if s.selected.is_none()
                    && s.analysis.is_none()
                    && let Some(id) = s.jobs.first().map(|j| j.id)
                {
                    self.select_capture(id);
                }
            }
            Reply::SeqJob(j) => {
                if let Some(x) = s.jobs.iter_mut().find(|x| x.id == j.id) {
                    *x = (*j).clone();
                }
                if s.selected == Some(j.id) {
                    // Once finished: the last tokens and the analysis, once.
                    if !is_live(&j.state) && s.final_read != Some(j.id) {
                        s.final_read = Some(j.id);
                        self.backend.sequencer_tokens(j.id, MAX_TOKENS);
                        if j.sent > 0 {
                            s.analyzing = true;
                            s.analysis_error = None;
                            self.backend.analyze_tokens(Some(j.id), Vec::new());
                        }
                    }
                    s.job = Some(*j);
                }
            }
            Reply::SeqTokens(id, tokens) if s.selected == Some(id) => {
                s.tokens = tokens;
            }
            Reply::SeqAnalysis(job, a) => {
                s.analyzing = false;
                s.analysis_error = None;
                // A capture's analysis only if it is still the one shown.
                if job.is_none() || job == s.selected {
                    s.analysis = Some((job, *a));
                    s.tab = Tab::Report;
                    if job.is_none() {
                        s.selected = None;
                        s.job = None;
                    }
                }
            }
            Reply::SeqFlow(id, target, cookies) if s.flow_id == id => {
                s.flow_label = target;
                if s.location == Location::Cookie
                    && (s.name.is_empty() || !cookies.contains(&s.name))
                    && let Some(best) = likely_token(&cookies)
                {
                    s.name = best.to_string();
                }
                s.cookies = cookies;
            }
            _ => {}
        }
    }

    pub(super) fn sequencer_error(&mut self, op: &str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "StartSequencerCapture" => {
                self.seq.busy = false;
                self.seq.preview = Some(Err(msg));
                true
            }
            "AnalyzeTokens" => {
                self.seq.analyzing = false;
                self.seq.analysis_error = Some(msg);
                true
            }
            "SequencerFlow" => {
                self.seq.flow_label =
                    format!("flow #{} could not be read: {msg}", self.seq.flow_id);
                true
            }
            _ => false,
        }
    }

    fn select_capture(&mut self, id: i64) {
        let s = &mut self.seq;
        if s.selected != Some(id) {
            s.selected = Some(id);
            s.job = s.jobs.iter().find(|j| j.id == id).cloned();
            s.tokens.clear();
            s.final_read = None;
            s.last_poll = None;
            s.analysis = None;
            s.analysis_error = None;
            s.analyzing = false;
        }
        self.backend.get_sequencer_job(id);
        self.backend.sequencer_tokens(id, MAX_TOKENS);
    }

    pub(super) fn sequencer_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("seq-form")
            .resizable(true)
            .default_size(370.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                egui::ScrollArea::vertical()
                    .id_salt("seq-form-scroll")
                    .auto_shrink(false)
                    .max_height(ui.available_height() * 0.68)
                    .show(ui, |ui| {
                        self.sequencer_form(ui);
                        ui.separator();
                        self.sequencer_paste(ui);
                    });
                ui.separator();
                self.sequencer_list(ui);
            });
        if self.seq.job.is_some() || self.seq.analysis.is_some() || self.seq.analyzing {
            self.sequencer_detail(ui);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "Test how random session ids, password-reset tokens and CSRF tokens are. \
                     Right-click a flow in History and choose Send to Sequencer, pick where the \
                     token is, and start a capture: the request is sent many times and each \
                     new token is collected and analysed. Or paste tokens to analyse them.",
                );
            });
        }
    }

    fn sequencer_form(&mut self, ui: &mut egui::Ui) {
        ui.heading("New capture");
        let names = self.profiles.names();
        let selected_flow = self.selected_flow;
        let s = &mut self.seq;
        let mut read_flow = None;
        egui::Grid::new("seq-form-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Request").on_hover_text(
                    "The flow whose request is sent again and again (its target too)",
                );
                ui.horizontal(|ui| {
                    ui.label("flow #");
                    let r = ui.add(egui::DragValue::new(&mut s.flow_id).range(0..=i64::MAX));
                    if r.lost_focus() || r.drag_stopped() {
                        read_flow = Some(s.flow_id);
                    }
                    if let Some(id) = selected_flow
                        && ui
                            .small_button("Selected")
                            .on_hover_text(format!("Use flow #{id}, selected in History"))
                            .clicked()
                    {
                        s.flow_id = id;
                        read_flow = Some(id);
                    }
                });
                ui.end_row();
                if !s.flow_label.is_empty() {
                    ui.label("");
                    ui.label(RichText::new(&s.flow_label).weak().monospace());
                    ui.end_row();
                }
                ui.label("Token in");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut s.location, Location::Cookie, "Cookie")
                        .on_hover_text("The value a Set-Cookie header in the response gives");
                    ui.radio_value(&mut s.location, Location::Header, "Header")
                        .on_hover_text("A response header, such as Location");
                    ui.radio_value(&mut s.location, Location::Body, "Body")
                        .on_hover_text("The response body, through a regex");
                });
                ui.end_row();
                if s.location != Location::Body {
                    ui.label(if s.location == Location::Cookie {
                        "Cookie name"
                    } else {
                        "Header name"
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut s.name)
                            .hint_text(if s.location == Location::Cookie {
                                "SESSIONID"
                            } else {
                                "Location"
                            })
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                }
                if s.location == Location::Cookie && !s.cookies.is_empty() {
                    ui.label("");
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("set by this response:").weak());
                        for c in &s.cookies {
                            if ui.selectable_label(s.name == *c, c).clicked() {
                                s.name = c.clone();
                            }
                        }
                    });
                    ui.end_row();
                }
                ui.label("Regex").on_hover_text(
                    "Narrow the value: its first group, else the whole match. Needed for the body.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut s.regex)
                        .hint_text(if s.location == Location::Body {
                            "\"csrf\":\"([^\"]+)\""
                        } else {
                            "optional, e.g. token=([^&]+)"
                        })
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Samples").on_hover_text(
                    "Tokens to collect. 100 shows gross patterns; 1,000 or more finds subtler \
                     ones and runs the FIPS tests on short tokens.",
                );
                ui.add(egui::DragValue::new(&mut s.samples).range(20..=20_000));
                ui.end_row();
                ui.label("Rate").on_hover_text("Requests per second");
                ui.add(
                    egui::DragValue::new(&mut s.rate)
                        .range(0.1..=1000.0)
                        .speed(0.5)
                        .suffix(" /s"),
                );
                ui.end_row();
                ui.label("In flight")
                    .on_hover_text("Requests at once. Tokens keep the order they were sent in.");
                ui.add(egui::DragValue::new(&mut s.concurrency).range(1..=8));
                ui.end_row();
                ui.label("Max minutes")
                    .on_hover_text("Stop after this long (0: no limit)");
                ui.add(egui::DragValue::new(&mut s.max_minutes).range(0..=10_000));
                ui.end_row();
                ui.label("Session").on_hover_text(
                    "Send logged in (for tokens only a user gets, such as a CSRF token): the \
                     profile's macros run first and its cookies go into each request",
                );
                sessions::picker(ui, "seq-session-profile", &mut s.session_profile, &names);
                ui.end_row();
            });
        ui.checkbox(&mut s.keep_cookies, "Keep the request's cookies")
            .on_hover_text(
                "Off: the Cookie header is removed, so each response issues a new session. \
                 On: sent as captured (for tokens tied to a session).",
            );

        let missing = s.missing();
        let ready = missing.is_none() && !s.busy && self.backend.is_connected();
        let mut go = None;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, egui::Button::new("Preview"))
                .on_hover_text("Check the settings; send nothing")
                .clicked()
            {
                go = Some(true);
            }
            if ui
                .add_enabled(ready, egui::Button::new("Start capture"))
                .on_hover_text("Send the request, collect the tokens, analyse them")
                .clicked()
            {
                go = Some(false);
            }
            if self.seq.busy {
                ui.spinner();
            } else if let Some(m) = missing {
                ui.label(RichText::new(m).weak());
            }
        });
        match &self.seq.preview {
            Some(Ok(j)) => {
                let plan = j
                    .message
                    .clone()
                    .unwrap_or_else(|| format!("{} sample(s) from {}", j.total, j.target));
                ui.label(format!("Plan: {plan}. Nothing was sent."));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
            }
            None => {}
        }
        if let Some(id) = read_flow.filter(|id| *id > 0) {
            self.seq.flow_label.clear();
            self.seq.cookies.clear();
            self.backend.sequencer_flow(id);
        }
        if let Some(dry_run) = go {
            self.seq.busy = true;
            self.seq.preview = None;
            self.backend.start_sequencer(self.seq.request(dry_run));
        }
    }

    fn sequencer_paste(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Analyse tokens")
            .id_salt("seq-paste")
            .default_open(false)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "Paste tokens from anywhere, one per line, in the order they were \
                         issued (at least 20).",
                    )
                    .weak(),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut self.seq.paste)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY),
                );
                let tokens = token_lines(&self.seq.paste);
                ui.horizontal(|ui| {
                    let ok = tokens.len() >= oxytalon_sequencer::MIN_SAMPLES
                        && !self.seq.analyzing
                        && self.backend.is_connected();
                    if ui.add_enabled(ok, egui::Button::new("Analyse")).clicked() {
                        self.seq.analyzing = true;
                        self.seq.analysis_error = None;
                        self.backend.analyze_tokens(None, tokens.clone());
                    }
                    ui.label(RichText::new(format!("{} token(s)", tokens.len())).weak());
                });
            });
    }

    fn sequencer_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Captures");
            if ui.small_button("Refresh").clicked() {
                self.backend.list_sequencer_jobs();
            }
        });
        if self.seq.jobs.is_empty() {
            ui.label(RichText::new("none yet").color(Color32::GRAY));
            return;
        }
        let keys =
            crate::nav::ListNav::begin(ui, self.seq.jobs.iter().map(|j| j.id), self.seq.selected);
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("seq-jobs-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                for j in &self.seq.jobs {
                    let result = match headline(j) {
                        Some((bits, rating)) => format!(" · {bits} bits, {rating}"),
                        None => format!(" · {}/{}", j.sent, j.total),
                    };
                    let selected = self.seq.selected == Some(j.id);
                    let r = ui.horizontal(|ui| {
                        ui.label(RichText::new("●").color(state_color(&j.state)));
                        ui.selectable_label(selected, format!("#{} {}{result}", j.id, j.state))
                    });
                    keys.row(j.id, &r.inner);
                    if r.inner.on_hover_text(&j.target).clicked() {
                        pick = Some(j.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_capture(id);
        }
    }

    fn sequencer_detail(&mut self, ui: &mut egui::Ui) {
        if let Some(j) = self.seq.job.clone() {
            ui.horizontal(|ui| {
                ui.heading(format!("Capture #{}", j.id));
                ui.label(RichText::new("●").color(state_color(&j.state)));
                ui.label(&j.state);
                if is_live(&j.state) {
                    ui.spinner();
                }
            });
            ui.label(RichText::new(format!("{} · by {}", j.target, j.actor)).weak());
            let summary: serde_json::Value = j
                .summary_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            ui.label(format!(
                "{} of {} sent · {} token(s) from {} · {} without one · {} refused · {} error(s)",
                j.sent,
                j.total,
                summary["captured"].as_u64().unwrap_or(0),
                summary["token"].as_str().unwrap_or("?"),
                summary["missing"].as_u64().unwrap_or(0),
                j.refused,
                j.errors
            ));
            if let Some(m) = &j.message {
                ui.label(RichText::new(m).color(AMBER));
            }
            if summary["finding"].as_bool() == Some(true) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("●").color(RED));
                    ui.label("Raised a finding: weak token randomness (CWE-330).");
                    if ui.small_button("Findings").clicked() {
                        self.view = View::Findings;
                    }
                });
            }
            ui.horizontal(|ui| {
                let toggle = match j.state.as_str() {
                    "running" | "queued" => Some(("Pause", "pause")),
                    "paused" => Some(("Resume", "resume")),
                    _ => None,
                };
                if let Some((label, op)) = toggle
                    && ui.button(label).clicked()
                {
                    self.backend.control_sequencer(j.id, op);
                }
                if is_live(&j.state) && ui.button("Cancel").clicked() {
                    self.backend.control_sequencer(j.id, "cancel");
                }
                let enough = self.seq.tokens.len() >= oxytalon_sequencer::MIN_SAMPLES;
                if ui
                    .add_enabled(
                        enough && !self.seq.analyzing,
                        egui::Button::new(if is_live(&j.state) {
                            "Analyse so far"
                        } else {
                            "Analyse again"
                        }),
                    )
                    .clicked()
                {
                    self.seq.analyzing = true;
                    self.seq.analysis_error = None;
                    self.backend.analyze_tokens(Some(j.id), Vec::new());
                }
                if ui
                    .button("Capture again…")
                    .on_hover_text("Put this capture's settings in the form")
                    .clicked()
                {
                    let cfg = serde_json::from_str(&j.config_json).unwrap_or_default();
                    // The first kept flow is the request it sent.
                    self.seq.load(&cfg, None);
                }
            });
        } else {
            ui.heading("Pasted tokens");
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.seq.tab, Tab::Report, "Report");
            if self.seq.job.is_some() {
                ui.selectable_value(
                    &mut self.seq.tab,
                    Tab::Tokens,
                    format!("Tokens ({})", self.seq.tokens.len()),
                );
            }
            if self.seq.analyzing {
                ui.spinner();
                ui.label(RichText::new("analysing…").weak());
            }
        });
        if let Some(e) = &self.seq.analysis_error {
            ui.label(RichText::new(e).color(RED));
        }
        match self.seq.tab {
            Tab::Tokens if self.seq.job.is_some() => self.sequencer_tokens(ui),
            _ => match self.seq.analysis.as_ref().map(|(_, a)| a.clone()) {
                Some(a) => {
                    egui::ScrollArea::vertical()
                        .id_salt("seq-report")
                        .auto_shrink(false)
                        .show(ui, |ui| report(ui, &a));
                }
                None if !self.seq.analyzing => {
                    ui.label(
                        RichText::new(
                            "The report appears when the capture ends (or use Analyse so far).",
                        )
                        .weak(),
                    );
                }
                None => {}
            },
        }
    }

    fn sequencer_tokens(&mut self, ui: &mut egui::Ui) {
        let tokens = &self.seq.tokens;
        if tokens.is_empty() {
            ui.label(RichText::new("No tokens yet.").weak());
            return;
        }
        ui.horizontal(|ui| {
            if ui.small_button("Copy all").clicked() {
                ui.ctx().copy_text(tokens.join("\n"));
            }
            if ui
                .small_button("To the paste box")
                .on_hover_text("Edit them and analyse the result")
                .clicked()
            {
                self.seq.paste = tokens.join("\n");
            }
            if tokens.len() as u32 >= MAX_TOKENS {
                ui.label(RichText::new(format!("the first {MAX_TOKENS} shown")).weak());
            }
        });
        let row = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
        let rows_keep = crate::panes::rows(ui, "tokens", row);
        let rows_out = rows_keep
            .area(
                egui::ScrollArea::both()
                    .id_salt("seq-tokens")
                    .auto_shrink([false, false]),
            )
            .show_rows(ui, row, self.seq.tokens.len(), |ui, range| {
                for i in range {
                    super::fixed_row(ui, row, |ui| {
                        ui.label(
                            RichText::new(format!("{:>5}  {}", i, self.seq.tokens[i])).monospace(),
                        )
                    });
                }
            });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
    }
}

/// The analysis, as a report.
fn report(ui: &mut egui::Ui, a: &Analysis) {
    // The headline: rating and a meter of the effective bits.
    ui.horizontal(|ui| {
        ui.label(RichText::new("●").size(22.0).color(rating_color(a.rating)));
        ui.label(
            RichText::new(format!(
                "{} — {} effective bits",
                a.rating.label().to_uppercase(),
                a.effective_bits
            ))
            .size(20.0)
            .strong(),
        );
    });
    meter(ui, a);
    ui.label(&a.summary);
    ui.add_space(crate::panes::z(6.0));

    egui::Grid::new("seq-facts")
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            let mut fact = |k: &str, v: String| {
                ui.label(RichText::new(k).weak());
                ui.label(v);
                ui.end_row();
            };
            fact(
                "Samples",
                format!(
                    "{} ({} distinct, {} duplicate)",
                    a.samples, a.distinct, a.duplicates
                ),
            );
            fact(
                "Length",
                if a.min_len == a.max_len {
                    format!("{} characters", a.min_len)
                } else {
                    format!(
                        "{} to {} characters (mean {:.1})",
                        a.min_len, a.max_len, a.mean_len
                    )
                },
            );
            fact(
                "Alphabet",
                format!(
                    "{} ({} symbols, {} bit(s) each{}{})",
                    a.charset.kind,
                    a.charset.alphabet.chars().count(),
                    a.charset.bits_per_char,
                    if a.charset.as_number {
                        ", read as one number"
                    } else {
                        ""
                    },
                    if a.charset.padding_removed {
                        ", padding removed"
                    } else {
                        ""
                    }
                ),
            );
            fact(
                "Entropy",
                format!(
                    "characters {:.1} of {:.1} bits · bits {} of {} pass",
                    a.char_entropy_bits,
                    a.max_entropy_bits,
                    a.effective_bits,
                    a.bits.len()
                ),
            );
            if !a.common_prefix.is_empty() {
                fact("Fixed prefix", format!("{:?}", a.common_prefix));
            }
            if !a.common_suffix.is_empty() {
                fact("Fixed suffix", format!("{:?}", a.common_suffix));
            }
            if let Some(c) = &a.compression {
                fact(
                    "Compression",
                    format!(
                        "{} → {} bytes ({})",
                        c.input_bytes,
                        c.compressed_bytes,
                        pct(c.ratio)
                    ),
                );
            }
            if let Some(s) = &a.sequence {
                let mut v = format!(
                    "{} of {} consecutive pairs increase",
                    pct(s.increasing),
                    s.pairs
                );
                if let Some(d) = &s.constant_delta {
                    v += &format!(", always by {d}");
                } else if let Some(d) = s
                    .median_delta
                    .as_ref()
                    // With random bits after a counter, the step is noise.
                    .filter(|_| !(0.1..=0.9).contains(&s.increasing) && a.effective_bits < 32)
                {
                    v += &format!(", median step {d}");
                }
                if let Some(t) = &s.timestamp {
                    v += &format!(" · looks like {t}");
                }
                fact("Order", v);
            }
            if let Some(r) = &a.most_repeated {
                fact("Most repeated", format!("{} ({}×)", r.token, r.count));
            }
        });

    if !a.issues.is_empty() {
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("Issues").strong());
        for i in &a.issues {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("●").color(severity_color(i.severity)));
                ui.label(RichText::new(&i.title).strong());
                ui.label(&i.detail);
            });
        }
    }

    ui.add_space(crate::panes::z(8.0));
    ui.label(RichText::new("Character positions").strong())
        .on_hover_text(
            "Per position: entropy over the alphabet's maximum. Red: the characters are not \
             spread evenly (chi-square, 1% level) or never change.",
        );
    position_chart(ui, a);
    ui.add_space(crate::panes::z(6.0));
    ui.label(RichText::new("Bits").strong()).on_hover_text(
        "Per bit: the share of ones (the line is 50%). Green bits pass the monobit, transition \
         and correlation tests at the 1% level: they are the effective entropy.",
    );
    bit_chart(ui, a);

    ui.add_space(crate::panes::z(8.0));
    ui.label(RichText::new("FIPS 140-2").strong());
    match &a.fips {
        Some(f) => {
            egui::Grid::new("seq-fips")
                .num_columns(3)
                .spacing([12.0, 3.0])
                .striped(true)
                .show(ui, |ui| {
                    let mut row = |name: &str, value: String, range: &str, pass: bool| {
                        dot_label(ui, if pass { GREEN } else { RED }, name);
                        ui.label(value);
                        ui.label(RichText::new(range).weak());
                        ui.end_row();
                    };
                    row(
                        "Monobit",
                        format!("{} ones", f.monobit_ones),
                        "9,725 < ones < 10,275",
                        f.monobit_pass,
                    );
                    row(
                        "Poker",
                        format!("{:.2}", f.poker),
                        "2.16 < X < 46.17",
                        f.poker_pass,
                    );
                    row(
                        "Runs",
                        format!("zeros {:?} · ones {:?}", f.runs_zeros, f.runs_ones),
                        "runs of 1 to 6+ in range",
                        f.runs_pass,
                    );
                    row(
                        "Long run",
                        format!("longest {}", f.longest_run),
                        "below 26",
                        f.long_run_pass,
                    );
                });
        }
        None => {
            ui.label(
                RichText::new("Not run: the samples give fewer than 20,000 bits. Capture more.")
                    .weak(),
            );
        }
    }
    ui.add_space(crate::panes::z(8.0));
    ui.label(RichText::new(oxytalon_sequencer::CAVEAT).weak().italics());
}

/// The effective bits on a scale with the rating bands.
fn meter(ui: &mut egui::Ui, a: &Analysis) {
    let top = (a.bits.len() as f32).max(128.0);
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width().min(560.0), 14.0),
        Sense::hover(),
    );
    let p = ui.painter_at(rect);
    let v = ui.visuals();
    p.rect_filled(rect, 3.0, v.extreme_bg_color);
    let w = rect.width() * (a.effective_bits as f32 / top).min(1.0);
    let filled = egui::Rect::from_min_size(rect.min, Vec2::new(w, rect.height()));
    p.rect_filled(filled, 3.0, rating_color(a.rating));
    for mark in [32.0, 64.0, 112.0] {
        let x = rect.left() + rect.width() * mark / top;
        p.line_segment(
            [egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())],
            Stroke::new(1.0, v.text_color()),
        );
    }
    ui.label(
        RichText::new(format!(
            "marks: 32 · 64 (OWASP minimum) · 112 bits; scale to {top:.0}"
        ))
        .weak()
        .small(),
    );
}

/// Bars over `n` slots; `bar(i)` gives (height 0..1, pass, hover text).
fn bars(
    ui: &mut egui::Ui,
    n: usize,
    midline: Option<f32>,
    bar: impl Fn(usize) -> (f32, bool, String),
) {
    if n == 0 {
        ui.label(RichText::new("none").weak());
        return;
    }
    let width = ui.available_width().max(120.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, CHART_HEIGHT), Sense::hover());
    let p = ui.painter_at(rect);
    let v = ui.visuals();
    p.rect_filled(rect, 2.0, v.extreme_bg_color);
    let slot = rect.width() / n as f32;
    let gap = if slot > 4.0 { 1.0 } else { 0.0 };
    for i in 0..n {
        let (h, pass, _) = bar(i);
        let h = h.clamp(0.0, 1.0) * (rect.height() - 2.0);
        let x = rect.left() + slot * i as f32;
        let r = egui::Rect::from_min_max(
            egui::pos2(x + gap / 2.0, rect.bottom() - h.max(1.0)),
            egui::pos2(x + slot - gap / 2.0, rect.bottom()),
        );
        p.rect_filled(r, 0.0, if pass { GREEN } else { RED });
    }
    if let Some(m) = midline {
        let y = rect.bottom() - m * (rect.height() - 2.0);
        p.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1.0, v.text_color().gamma_multiply(0.6)),
        );
    }
    if let Some(pos) = resp.hover_pos() {
        let i = (((pos.x - rect.left()) / slot) as usize).min(n - 1);
        let (_, _, text) = bar(i);
        resp.on_hover_text_at_pointer(text);
    }
}

fn position_chart(ui: &mut egui::Ui, a: &Analysis) {
    bars(ui, a.positions.len(), None, |i| {
        let p = &a.positions[i];
        let h = if p.max_bits > 0.0 {
            (p.entropy_bits / p.max_bits) as f32
        } else {
            0.0
        };
        let text = format!(
            "position {}: {} distinct of {} samples\nentropy {:.2} of {:.2} bits\nchi-square p {}\n{}",
            p.index,
            p.distinct,
            p.present,
            p.entropy_bits,
            p.max_bits,
            p.chi2_p.map_or("-".into(), |x| format!("{x:.4}")),
            if p.pass { "pass" } else { "FAIL" }
        );
        (h, p.pass, text)
    });
}

fn bit_chart(ui: &mut egui::Ui, a: &Analysis) {
    bars(ui, a.bits.len(), Some(0.5), |i| {
        let b = &a.bits[i];
        let text = format!(
            "bit {} (character {})\nones {} (monobit p {:.4})\nflips {} (transition p {})\ncorrelated with the next bit: {}\n{}",
            b.index,
            b.char_index,
            pct(b.ones),
            b.monobit_p,
            b.flips.map_or("-".into(), pct),
            b.transition_p.map_or("-".into(), |x| format!("{x:.4}")),
            if b.correlated { "yes" } else { "no" },
            if b.pass { "pass" } else { "FAIL" }
        );
        (b.ones as f32, b.pass, text)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_from_the_form() {
        let mut s = SequencerUi::default();
        assert!(s.missing().is_some());
        s.flow_id = 12;
        s.name = " SID ".into();
        s.max_minutes = 2;
        assert_eq!(s.missing(), None);
        let r = s.request(true);
        assert_eq!(
            r.source.and_then(|x| x.source),
            Some(pb::job_source::Source::FlowId(12))
        );
        assert_eq!((r.location.as_str(), r.name.as_str()), ("cookie", "SID"));
        assert_eq!(
            (r.regex, r.keep_cookies, r.max_duration_ms),
            (None, false, 120_000)
        );
        assert!(r.dry_run);
        s.location = Location::Body;
        assert!(s.missing().is_some(), "the body needs a regex");
        s.regex = "t=(\\w+)".into();
        assert_eq!(s.request(false).name, "");
    }

    #[test]
    fn capture_again_loads_the_settings() {
        let mut s = SequencerUi::default();
        let cfg = serde_json::json!({
            "extract": { "location": "header", "name": "Location", "regex": "t=(\\w+)" },
            "samples": 500, "rate_per_s": 2.5, "concurrency": 3,
            "strip_cookies": false, "max_duration_ms": 90_000, "session": "lab"
        });
        s.load(&cfg, Some(7));
        assert_eq!(s.location, Location::Header);
        assert_eq!(
            (s.name.as_str(), s.regex.as_str()),
            ("Location", "t=(\\w+)")
        );
        assert_eq!((s.samples, s.rate, s.concurrency), (500, 2.5, 3));
        assert!(s.keep_cookies);
        assert_eq!((s.max_minutes, s.flow_id), (2, 7));
        assert_eq!(s.session_profile, "lab");
    }

    #[test]
    fn pasted_tokens_and_headline() {
        assert_eq!(token_lines(" a \n\n b\r\n"), ["a", "b"]);
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(likely_token(&c(&["theme", "SID"])), Some("SID"));
        assert_eq!(
            likely_token(&c(&["lang", "JSESSIONID", "csrftoken"])),
            Some("JSESSIONID")
        );
        assert_eq!(likely_token(&c(&["theme"])), Some("theme"));
        assert_eq!(likely_token(&[]), None);
        let j = pb::Job {
            summary_json: Some(r#"{"effective_bits":70,"rating":"reasonable"}"#.into()),
            ..Default::default()
        };
        assert_eq!(headline(&j), Some((70, "reasonable".into())));
    }
}
