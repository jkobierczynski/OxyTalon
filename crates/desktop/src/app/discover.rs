//! The Discovery view: content discovery under one or more URLs (built-in
//! wordlists for directories, files, configuration files and API
//! descriptions, backups of what is found, your own words, names already
//! seen on the host, routes in responses, parameters), watch it run, and
//! read what it found. Each request is a flow in History (component
//! `discover`); a hit opens its flow.
//!
//! Before the first name of a kind in a directory the daemon requests a
//! random one, so a catch-all page, a redirect to login or a custom error
//! is not reported. At the end, large groups of identical successful
//! answers are flagged as likely false positives and hidden by default.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::fuzzer::is_live;
use super::{AMBER, App, BLUE, GREEN, RED, View, sessions, status_color};
use crate::client::{ApiError, Reply};

/// Height of one hit row.
const ROW_HEIGHT_PT: f32 = 20.0;

/// The row height at the zoom of the pane being drawn.
fn row_height() -> f32 {
    crate::panes::z(ROW_HEIGHT_PT)
}
/// How often a running discovery is polled.
const POLL: Duration = Duration::from_millis(1000);
/// Hits read per discovery (the daemon's result page limit).
const MAX_ROWS: u32 = 1000;
/// Most bytes read from a wordlist file.
const MAX_WORDLIST: u64 = 16 << 20;
/// The built-in lists, with what each holds.
const LISTS: [(&str, &str); 5] = [
    ("dirs", "Directory names (admin/, backup/, api/ …)"),
    ("files", "File names, bare and with each extension"),
    (
        "config",
        "Configuration files and exposed artifacts: .env, .git/HEAD, web.config, dumps, logs",
    ),
    (
        "api",
        "API descriptions and framework endpoints: swagger, openapi, actuator, graphql",
    ),
    (
        "backups",
        "Backup and editor leftovers of every file found: .bak, ~, .swp, _old",
    ),
];
const DEFAULT_EXTENSIONS: &str = "php, asp, aspx, jsp, html, js, json, txt";

pub struct DiscoverUi {
    // The form.
    /// Start URLs, one per line.
    urls: String,
    lists: [bool; 5],
    /// Custom words, one per line.
    words: String,
    /// A wordlist file on this computer, read when the discovery starts.
    wordlist: String,
    extensions: String,
    observed: bool,
    routes: bool,
    params: bool,
    max_depth: u32,
    max_requests: u64,
    rate: f64,
    max_minutes: u64,
    /// Path prefixes never requested, separated by spaces or commas.
    exclude: String,
    session_profile: String,
    /// SecLists size: 0 none, then [`SECLISTS`].
    seclists: usize,
    /// Where the daemon found SecLists (None: not asked yet).
    wordlists: Option<pb::WordlistSettings>,
    busy: bool,
    /// The last preview (a job with id 0 and state "preview"), or why it failed.
    preview: Option<Result<pb::Job, String>>,
    // The discoveries.
    jobs: Vec<pb::Job>,
    loaded: bool,
    selected: Option<i64>,
    job: Option<pb::Job>,
    hits: Vec<pb::JobResult>,
    /// Hide the hits flagged as likely false positives.
    hide_lookalikes: bool,
    /// Show only hits whose URL, class or kind contains this.
    filter: String,
    /// The hit row the keys or a click selected (its `seq`).
    row: Option<u64>,
    final_read: Option<i64>,
    last_poll: Option<Instant>,
}

impl Default for DiscoverUi {
    fn default() -> Self {
        DiscoverUi {
            urls: String::new(),
            lists: [true; 5],
            words: String::new(),
            wordlist: String::new(),
            extensions: DEFAULT_EXTENSIONS.into(),
            observed: true,
            routes: true,
            params: true,
            max_depth: 3,
            max_requests: 5000,
            rate: 20.0,
            max_minutes: 0,
            exclude: "/logout".into(),
            session_profile: String::new(),
            seclists: 0,
            wordlists: None,
            busy: false,
            preview: None,
            jobs: Vec::new(),
            loaded: false,
            selected: None,
            job: None,
            hits: Vec::new(),
            hide_lookalikes: true,
            filter: String::new(),
            row: None,
            final_read: None,
            last_poll: None,
        }
    }
}

/// SecLists sizes the form offers (index 1 on; 0 is none).
const SECLISTS: [&str; 3] = ["small", "medium", "large"];

/// What the SecLists row explains: where it was found, or how to get it.
fn seclists_hint(w: Option<&pb::WordlistSettings>) -> String {
    let base = "Also use SecLists' content and parameter lists of this size. SecLists is \
                never downloaded: the daemon uses the copy it finds";
    match w {
        Some(w) if !w.root.is_empty() => format!("{base}, here {}", w.root),
        Some(w) => format!(
            "{base}, and found none. Install it (apt install seclists, or git clone \
             https://github.com/danielmiessler/SecLists), set $SECLISTS for the daemon, or \
             name its directory with `oxytalon wordlists dirs --set DIR`. Looked in: {}",
            w.searched.join(", ")
        ),
        None => base.to_string(),
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

fn word_lines(s: &str) -> impl Iterator<Item = String> + '_ {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
}

impl DiscoverUi {
    fn url_list(&self) -> Vec<String> {
        word_lines(&self.urls).collect()
    }

    /// Fill the form from a discovery's settings (its `config_json`).
    fn load(&mut self, cfg: &serde_json::Value) {
        let strings = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let urls = strings(&cfg["urls"]);
        if urls.is_empty() {
            return;
        }
        let d = DiscoverUi::default();
        self.urls = urls.join("\n");
        let lists = strings(&cfg["lists"]);
        for (i, (name, _)) in LISTS.iter().enumerate() {
            self.lists[i] = lists.iter().any(|l| l == name);
        }
        let exts = strings(&cfg["extensions"]);
        self.extensions = if exts.is_empty() {
            DEFAULT_EXTENSIONS.into()
        } else {
            exts.join(", ")
        };
        self.observed = cfg["observed"].as_bool().unwrap_or(true);
        self.routes = cfg["routes"].as_bool().unwrap_or(true);
        self.params = cfg["params"].as_bool().unwrap_or(true);
        self.max_depth = cfg["max_depth"].as_u64().map_or(d.max_depth, |v| v as u32);
        self.max_requests = cfg["max_requests"].as_u64().unwrap_or(d.max_requests);
        self.rate = cfg["rate_per_s"].as_f64().unwrap_or(d.rate);
        self.max_minutes = cfg["max_duration_ms"]
            .as_u64()
            .unwrap_or(0)
            .div_ceil(60_000);
        self.exclude = strings(&cfg["exclude"]).join(", ");
        self.session_profile = cfg["session"].as_str().unwrap_or_default().to_string();
        self.seclists = cfg["seclists"]
            .as_str()
            .and_then(|z| SECLISTS.iter().position(|x| *x == z))
            .map_or(0, |i| i + 1);
        self.preview = None;
    }

    /// The request, with the wordlist file read; an error names the file.
    fn request(&self, dry_run: bool) -> Result<pb::StartDiscoveryRequest, String> {
        let mut words: Vec<String> = word_lines(&self.words).collect();
        let path = self.wordlist.trim();
        if !path.is_empty() {
            let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
            if meta.len() > MAX_WORDLIST {
                return Err(format!("{path}: larger than {} MiB", MAX_WORDLIST >> 20));
            }
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            words.extend(word_lines(&String::from_utf8_lossy(&bytes)));
        }
        let exts = split_list(&self.extensions)
            .into_iter()
            .map(|e| e.trim_start_matches('.').to_string())
            .collect::<Vec<_>>();
        Ok(pb::StartDiscoveryRequest {
            urls: self.url_list(),
            lists: LISTS
                .iter()
                .zip(self.lists)
                .filter(|(_, on)| *on)
                .map(|((n, _), _)| n.to_string())
                .collect(),
            words,
            extensions: exts,
            observed: Some(self.observed),
            params: Some(self.params),
            routes: Some(self.routes),
            max_depth: Some(self.max_depth),
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            max_duration_ms: self.max_minutes * 60_000,
            exclude: split_list(&self.exclude),
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|p| !p.is_empty()),
            dry_run,
            seclists: self
                .seclists
                .checked_sub(1)
                .and_then(|i| SECLISTS.get(i))
                .map(|z| z.to_string())
                .unwrap_or_default(),
        })
    }

    fn nothing_to_try(&self) -> bool {
        !self.lists.iter().any(|on| *on)
            && word_lines(&self.words).next().is_none()
            && self.wordlist.trim().is_empty()
            && self.seclists == 0
            && !self.observed
    }
}

/// One hit, from the result's `extra_json`.
#[derive(Debug, PartialEq)]
struct Hit {
    url: String,
    kind: String,
    class: String,
    reason: String,
    location: Option<String>,
}

fn hit_of(r: &pb::JobResult) -> Hit {
    let e: serde_json::Value = r
        .extra_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let s = |k: &str| e[k].as_str().unwrap_or("-").to_string();
    Hit {
        url: s("url"),
        kind: s("kind"),
        class: s("class"),
        reason: s("reason"),
        location: e["location"].as_str().map(str::to_string),
    }
}

fn summary_of(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

/// The sequence numbers flagged as likely false positives.
fn lookalikes(j: &pb::Job) -> HashSet<u64> {
    summary_of(j)["likely_false_positives"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_u64()).collect())
        .unwrap_or_default()
}

fn class_color(class: &str) -> Option<Color32> {
    match class {
        "found" | "reflected" | "changes_response" => Some(GREEN),
        "directory" => Some(BLUE),
        "auth" | "forbidden" | "method" => Some(AMBER),
        "server_error" => Some(RED),
        _ => None,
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

/// Monospace text in parts, each in its colour (`None`: the theme's text colour).
fn sections(ui: &egui::Ui, parts: &[(String, Option<Color32>)]) -> egui::text::LayoutJob {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let text = ui.visuals().text_color();
    let mut job = egui::text::LayoutJob::default();
    for (s, c) in parts {
        job.append(
            s,
            0.0,
            egui::TextFormat::simple(font.clone(), c.unwrap_or(text)),
        );
    }
    job
}

impl App {
    pub(super) fn discover_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Discovery || !self.backend.is_connected() {
            return;
        }
        if !self.discover.loaded {
            self.discover.loaded = true;
            self.backend.list_discover_jobs();
            self.backend.wordlist_settings();
        }
        let live = self
            .discover
            .job
            .as_ref()
            .is_some_and(|j| is_live(&j.state));
        let Some(id) = self.discover.selected.filter(|_| live) else {
            return;
        };
        match self.discover.last_poll.map(|t| t.elapsed()) {
            Some(e) if e < POLL => ctx.request_repaint_after(POLL - e),
            _ => {
                self.discover.last_poll = Some(Instant::now());
                self.backend.get_discover_job(id);
                self.backend.discover_hits(id, MAX_ROWS);
                ctx.request_repaint_after(POLL);
            }
        }
    }

    pub(super) fn discover_reset(&mut self) {
        // Keep the form; forget the project's discoveries.
        let form = std::mem::take(&mut self.discover);
        self.discover = DiscoverUi {
            jobs: Vec::new(),
            loaded: false,
            selected: None,
            job: None,
            hits: Vec::new(),
            row: None,
            final_read: None,
            last_poll: None,
            preview: None,
            busy: false,
            wordlists: None,
            ..form
        };
    }

    pub(super) fn discover_reply(&mut self, r: Reply) {
        match r {
            Reply::DiscoverStarted(j) => {
                self.discover.busy = false;
                if j.state == "preview" {
                    self.discover.preview = Some(Ok(*j));
                } else {
                    self.log.info(format!("started discovery #{}", j.id));
                    self.discover.preview = None;
                    let id = j.id;
                    self.discover.jobs.retain(|x| x.id != id);
                    self.discover.jobs.insert(0, (*j).clone());
                    self.select_discover(id);
                }
            }
            Reply::DiscoverJobs(jobs) => {
                self.discover.jobs = jobs;
                if self.discover.selected.is_none()
                    && let Some(id) = self.discover.jobs.first().map(|j| j.id)
                {
                    self.select_discover(id);
                }
            }
            Reply::DiscoverJob(j) => {
                if let Some(x) = self.discover.jobs.iter_mut().find(|x| x.id == j.id) {
                    *x = (*j).clone();
                }
                if self.discover.selected == Some(j.id) {
                    if !is_live(&j.state) && self.discover.final_read != Some(j.id) {
                        self.discover.final_read = Some(j.id);
                        self.backend.discover_hits(j.id, MAX_ROWS);
                    }
                    self.discover.job = Some(*j);
                }
            }
            Reply::DiscoverHits(id, reply) if self.discover.selected == Some(id) => {
                self.discover.hits = reply.results;
            }
            Reply::Wordlists(w) => self.discover.wordlists = Some(*w),
            _ => {}
        }
    }

    pub(super) fn discover_error(&mut self, op: &str, err: &ApiError) -> bool {
        if op == "StartDiscovery" {
            self.discover.busy = false;
            self.discover.preview = Some(Err(format!("[{}] {}", err.code, err.message)));
            return true;
        }
        false
    }

    fn select_discover(&mut self, id: i64) {
        let d = &mut self.discover;
        if d.selected != Some(id) {
            d.selected = Some(id);
            d.job = d.jobs.iter().find(|j| j.id == id).cloned();
            d.hits.clear();
            d.final_read = None;
            d.last_poll = None;
        }
        self.backend.get_discover_job(id);
        self.backend.discover_hits(id, MAX_ROWS);
    }

    pub(super) fn discover_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("discover-form")
            .resizable(true)
            .default_size(380.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                egui::ScrollArea::vertical()
                    .id_salt("discover-form-scroll")
                    .auto_shrink(false)
                    .max_height(ui.available_height() * 0.7)
                    .show(ui, |ui| self.discover_form(ui));
                ui.separator();
                self.discover_list(ui);
            });
        if self.discover.job.is_some() {
            self.discover_detail(ui);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "Find what nothing links to: directories, files, backups, configuration \
                     files and exposed artifacts, API descriptions, routes named in scripts and \
                     parameters. Answers that look like the site's \"not found\" are left out. \
                     Requests outside scope are refused, never sent.",
                );
            });
        }
    }

    fn discover_form(&mut self, ui: &mut egui::Ui) {
        ui.heading("New discovery");
        let names = self.profiles.names();
        let d = &mut self.discover;
        ui.label("URLs, one per line (each one's directory is searched)");
        ui.add(
            egui::TextEdit::multiline(&mut d.urls)
                .hint_text("https://shop.example/")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.label("Built-in lists");
        ui.horizontal_wrapped(|ui| {
            for (i, (name, what)) in LISTS.iter().enumerate() {
                ui.checkbox(&mut d.lists[i], *name).on_hover_text(*what);
            }
        });
        ui.label("Your words, one per line")
            .on_hover_text("Tried as directories and as files (bare and with each extension)");
        ui.add(
            egui::TextEdit::multiline(&mut d.words)
                .hint_text("internal\nexport.csv")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        egui::Grid::new("discover-form-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Wordlist file").on_hover_text(
                    "A file on this computer, one entry per line, # comments; read when you \
                     press Preview or Start",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut d.wordlist)
                        .hint_text("/path/to/words.txt")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Extensions")
                    .on_hover_text("Tried with each file name (commas or spaces)");
                ui.add(egui::TextEdit::singleline(&mut d.extensions).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("Max depth").on_hover_text(
                    "Directories found are searched in turn, this deep (0: the start \
                     directories only)",
                );
                ui.add(egui::DragValue::new(&mut d.max_depth).range(0..=16));
                ui.end_row();
                ui.label("Max requests");
                ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=100_000));
                ui.end_row();
                ui.label("Rate").on_hover_text(
                    "Requests per second; halved each time the server answers 429 or 503",
                );
                ui.add(
                    egui::DragValue::new(&mut d.rate)
                        .range(0.1..=1000.0)
                        .speed(0.5)
                        .suffix(" /s"),
                );
                ui.end_row();
                ui.label("Max minutes")
                    .on_hover_text("Stop after this long (0: no limit)");
                ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=10_000));
                ui.end_row();
                ui.label("Never request")
                    .on_hover_text("Path prefixes left alone, like /logout (commas or spaces)");
                ui.add(egui::TextEdit::singleline(&mut d.exclude).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("Session").on_hover_text(
                    "Discover logged in: the profile's macros run first and its cookie jar and \
                     variables go into each request (Sessions view)",
                );
                sessions::picker(
                    ui,
                    "discover-session-profile",
                    &mut d.session_profile,
                    &names,
                );
                ui.end_row();
                let found = d.wordlists.as_ref().map(|w| w.root.clone());
                ui.label("SecLists")
                    .on_hover_text(seclists_hint(d.wordlists.as_ref()));
                ui.horizontal(|ui| {
                    let label = |i: usize| {
                        i.checked_sub(1)
                            .and_then(|i| SECLISTS.get(i))
                            .copied()
                            .unwrap_or("no")
                    };
                    egui::ComboBox::from_id_salt("discover-seclists")
                        .selected_text(label(d.seclists))
                        .show_ui(ui, |ui| {
                            for i in 0..=SECLISTS.len() {
                                ui.selectable_value(&mut d.seclists, i, label(i));
                            }
                        });
                    match found.as_deref() {
                        Some("") => {
                            ui.weak("not found on the daemon's machine");
                        }
                        Some(root) => {
                            ui.weak(root);
                        }
                        None => {}
                    }
                });
                ui.end_row();
            });
        ui.checkbox(&mut d.observed, "Try names already seen on the host")
            .on_hover_text("Directory, file and parameter names from recorded flows");
        ui.checkbox(&mut d.routes, "Try routes named in responses")
            .on_hover_text("Quoted paths in JavaScript, JSON and HTML: \"/api/v2/users\"");
        ui.checkbox(&mut d.params, "Find parameters of the endpoints found")
            .on_hover_text(
                "Names sent in batches; a reflected value or a changed response names one",
            );

        let empty = d.url_list().is_empty();
        let ready = !empty && !d.nothing_to_try() && !d.busy && self.backend.is_connected();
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
                .add_enabled(ready, egui::Button::new("Start discovery"))
                .on_hover_text("Send the requests, each recorded as a flow")
                .clicked()
            {
                go = Some(false);
            }
            if self.discover.busy {
                ui.spinner();
            } else if empty {
                ui.label(RichText::new("add a URL").weak());
            } else if self.discover.nothing_to_try() {
                ui.label(RichText::new("choose a list or add words").weak());
            }
        });
        match &self.discover.preview {
            Some(Ok(j)) => {
                let plan = j
                    .message
                    .clone()
                    .unwrap_or_else(|| format!("up to {} request(s) under {}", j.total, j.target));
                ui.label(format!("Plan: {plan}. Nothing was sent."));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
            }
            None => {}
        }
        if let Some(dry_run) = go {
            self.discover.preview = None;
            match self.discover.request(dry_run) {
                Ok(req) => {
                    self.discover.busy = true;
                    self.backend.start_discovery(req);
                }
                Err(e) => self.discover.preview = Some(Err(e)),
            }
        }
    }

    fn discover_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Discoveries");
            if ui.small_button("Refresh").clicked() {
                self.backend.list_discover_jobs();
            }
        });
        if self.discover.jobs.is_empty() {
            ui.label(RichText::new("none yet").color(Color32::GRAY));
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            self.discover.jobs.iter().map(|j| j.id),
            self.discover.selected,
        );
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("discover-jobs-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                for j in &self.discover.jobs {
                    let found = summary_of(j)["hits"].as_u64().unwrap_or(0);
                    let text = sections(
                        ui,
                        &[
                            ("● ".into(), Some(state_color(&j.state))),
                            (
                                format!("#{} {} · {} sent · {found} found", j.id, j.state, j.sent),
                                None,
                            ),
                        ],
                    );
                    let r = ui
                        .selectable_label(self.discover.selected == Some(j.id), text)
                        .on_hover_text(&j.target);
                    keys.row(j.id, &r);
                    if r.clicked() {
                        pick = Some(j.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_discover(id);
        }
    }

    fn discover_detail(&mut self, ui: &mut egui::Ui) {
        let Some(j) = self.discover.job.clone() else {
            return;
        };
        ui.horizontal(|ui| {
            ui.heading(format!("Discovery #{}", j.id));
            let state = sections(
                ui,
                &[
                    ("● ".into(), Some(state_color(&j.state))),
                    (j.state.clone(), None),
                ],
            );
            ui.label(state);
            if is_live(&j.state) {
                ui.spinner();
            }
        });
        ui.label(RichText::new(format!("{} · by {}", j.target, j.actor)).weak());
        let s = summary_of(&j);
        let n = |k: &str| s[k].as_u64().unwrap_or(0);
        let flagged = lookalikes(&j);
        ui.label(format!(
            "{} sent of up to {} · {} found · {} directories searched · {} routes and {} parameters · {} not-found lookalikes left out · {} refused by scope · {} error(s)",
            j.sent,
            j.total,
            n("hits"),
            n("directories"),
            n("routes"),
            n("params"),
            n("soft_404"),
            j.refused,
            j.errors
        ));
        if n("throttled") > 0 {
            ui.label(
                RichText::new(format!(
                    "Throttled {} time(s): slowed to {}/s",
                    n("throttled"),
                    s["rate_per_s"].as_f64().unwrap_or(0.0)
                ))
                .color(AMBER),
            );
        }
        if let Some(why) = s["stopped"].as_str() {
            ui.label(RichText::new(format!("Stopped early: {why}")).color(AMBER));
        }
        if let Some(dirs) = s["catch_all"].as_array()
            && !dirs.is_empty()
        {
            let dirs: Vec<&str> = dirs.iter().filter_map(|d| d.as_str()).collect();
            ui.label(
                RichText::new(format!(
                    "Left as catch-all (every name answered alike): {}",
                    dirs.join(", ")
                ))
                .color(AMBER),
            );
        }
        if let Some(m) = &j.message {
            ui.label(RichText::new(m).color(AMBER));
        }
        let ids: Vec<i64> = self
            .discover
            .hits
            .iter()
            .filter(|h| !(self.discover.hide_lookalikes && flagged.contains(&h.seq)))
            .filter_map(|h| h.flow_id)
            .collect();
        ui.horizontal(|ui| {
            let toggle = match j.state.as_str() {
                "running" | "queued" => Some(("Pause", "pause")),
                "paused" => Some(("Resume", "resume")),
                _ => None,
            };
            if let Some((label, op)) = toggle
                && ui.button(label).clicked()
            {
                self.backend.control_discover(j.id, op);
            }
            if is_live(&j.state) && ui.button("Cancel").clicked() {
                self.backend.control_discover(j.id, "cancel");
            }
            if self.modules.has_action("active.scan_flows")
                && ui
                    .add_enabled(!ids.is_empty(), egui::Button::new("Active scan…"))
                    .on_hover_text("Scan what was found (you review the plan first)")
                    .clicked()
            {
                self.open_active_flows(
                    ids.clone(),
                    format!("discovery #{} ({} hit(s))", j.id, ids.len()),
                );
            }
            if ui
                .add_enabled(!ids.is_empty(), egui::Button::new("Show in History"))
                .on_hover_text("Filter History to what was found")
                .clicked()
            {
                self.filter_input = super::ids_filter(&ids);
                self.apply_filter();
                self.view = View::History;
            }
            if ui
                .button("Discover again…")
                .on_hover_text("Put this discovery's URLs and settings in the form")
                .clicked()
            {
                let cfg = serde_json::from_str(&j.config_json).unwrap_or_default();
                self.discover.load(&cfg);
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.discover.hide_lookalikes,
                format!("Hide likely false positives ({})", flagged.len()),
            )
            .on_hover_text(
                "Hits that answered with the same successful page as many others: usually a \
                 catch-all the not-found check missed",
            );
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.discover.filter)
                    .hint_text("url, class or kind")
                    .desired_width(crate::panes::z(200.0)),
            );
        });
        ui.separator();
        self.discover_rows(ui, &flagged);
    }

    /// The hits, one per line; a click opens the flow in History.
    fn discover_rows(&mut self, ui: &mut egui::Ui, flagged: &HashSet<u64>) {
        let d = &self.discover;
        let needle = d.filter.trim().to_ascii_lowercase();
        let rows: Vec<(&pb::JobResult, Hit)> = d
            .hits
            .iter()
            .filter(|r| !(d.hide_lookalikes && flagged.contains(&r.seq)))
            .map(|r| (r, hit_of(r)))
            .filter(|(_, h)| {
                needle.is_empty()
                    || h.url.to_ascii_lowercase().contains(&needle)
                    || h.class.contains(&needle)
                    || h.kind.contains(&needle)
            })
            .collect();
        if rows.is_empty() {
            ui.label(RichText::new("Nothing found yet.").weak());
            return;
        }
        ui.label(
            RichText::new(format!(
                "{:>5}  {:>6}  {:<16}  {:<7}  {}",
                "#", "STATUS", "CLASS", "KIND", "URL"
            ))
            .monospace()
            .strong(),
        );
        let default = ui.visuals().text_color();
        let job = d.selected;
        let mut act = None;
        // Up, Down, Page Up, Page Down, Home and End move the selected row.
        let keys = crate::nav::ListNav::begin(ui, rows.iter().map(|(r, _)| r.seq), d.row);
        let mut row = keys.pick.or(d.row);
        let sel_bg = ui.visuals().selection.bg_fill;
        let rows_keep = crate::panes::rows(ui, "found", row_height());
        let mut area = rows_keep.area(
            egui::ScrollArea::both()
                .id_salt("discover-rows")
                .auto_shrink([false, false]),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_height() + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let rows_out = area.show_rows(ui, row_height(), rows.len(), |ui, range| {
            for (r, h) in &rows[range] {
                let lookalike = flagged.contains(&r.seq);
                let status = r.status.map_or("-".into(), |s| s.to_string());
                let mut tail = format!("  {:<7}  {}", h.kind, h.url);
                if let Some(l) = &h.location {
                    tail += &format!("  → {l}");
                }
                if lookalike {
                    tail += "  ≈ lookalike";
                }
                let text = sections(
                    ui,
                    &[
                        (format!("{:>5}  ", r.seq), None),
                        (
                            format!("{status:>6}"),
                            Some(status_color(r.status, false, default)),
                        ),
                        (format!("  {:<16}", h.class), class_color(&h.class)),
                        (tail, lookalike.then_some(Color32::GRAY)),
                    ],
                );
                let resp = super::fixed_row(ui, row_height(), |ui| {
                    if row == Some(r.seq) {
                        ui.painter().rect_filled(ui.max_rect(), 2.0, sel_bg);
                    }
                    ui.add(egui::Label::new(text).sense(egui::Sense::click()))
                });
                if keys.pick == Some(r.seq) {
                    resp.scroll_to_me(None);
                }
                if resp.clicked() || resp.secondary_clicked() {
                    row = Some(r.seq);
                }
                let resp = resp.on_hover_text(format!("{}\n{}", h.reason, super::crawl::MENU_HINT));
                if let Some(a) = super::history::result_menu(&resp, job, r.seq, r.flow_id) {
                    act = Some(a);
                }
            }
        });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
        self.discover.row = row;
        if let Some(a) = act {
            self.result_menu_act(a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_from_the_form() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("w.txt");
        std::fs::write(&file, "# mine\nsecret\n\nold-admin\n").unwrap();
        let mut d = DiscoverUi {
            urls: " https://a.test/app/ \n\n".into(),
            words: "internal\n".into(),
            wordlist: file.to_str().unwrap().into(),
            extensions: ".php, bak".into(),
            exclude: "/logout, /signout".into(),
            max_minutes: 2,
            ..DiscoverUi::default()
        };
        d.lists[0] = false; // dirs
        let r = d.request(true).unwrap();
        assert_eq!(r.urls, ["https://a.test/app/"]);
        assert_eq!(r.lists, ["files", "config", "api", "backups"]);
        assert_eq!(r.words, ["internal", "secret", "old-admin"]);
        assert_eq!(r.extensions, ["php", "bak"]);
        assert_eq!(r.exclude, ["/logout", "/signout"]);
        assert_eq!(r.max_duration_ms, 120_000);
        assert_eq!(r.max_depth, Some(3));
        assert_eq!(
            (r.observed, r.params, r.routes),
            (Some(true), Some(true), Some(true))
        );
        assert!(r.dry_run && r.session_profile.is_none());
        assert_eq!(r.seclists, "");

        d.wordlist = dir.path().join("missing").to_str().unwrap().into();
        assert!(d.request(false).unwrap_err().contains("missing"));

        d.lists = [false; 5];
        d.words.clear();
        d.wordlist.clear();
        assert!(!d.nothing_to_try(), "names seen still count");
        d.observed = false;
        assert!(d.nothing_to_try());
        d.seclists = 2;
        assert!(!d.nothing_to_try(), "SecLists counts");
        assert_eq!(d.request(false).unwrap().seclists, "medium");
    }

    #[test]
    fn the_seclists_hint_says_where_or_how() {
        let mut w = pb::WordlistSettings {
            root: "/usr/share/seclists".into(),
            ..Default::default()
        };
        assert!(seclists_hint(Some(&w)).contains("/usr/share/seclists"));
        w.root.clear();
        w.searched = vec!["/opt/SecLists".into()];
        let h = seclists_hint(Some(&w));
        assert!(
            h.contains("found none") && h.contains("/opt/SecLists"),
            "{h}"
        );
    }

    #[test]
    fn discover_again_loads_the_settings() {
        let mut d = DiscoverUi::default();
        d.load(&serde_json::json!({
            "urls": ["https://a.test/", "https://b.test/x/"],
            "lists": ["config", "backups"], "extensions": ["php"],
            "observed": false, "params": false, "routes": true,
            "max_depth": 1, "max_requests": 300, "rate_per_s": 4.0,
            "max_duration_ms": 61_000, "exclude": ["/logout"], "session": "lab",
            "seclists": "large"
        }));
        assert_eq!(d.seclists, 3);
        assert_eq!(d.urls, "https://a.test/\nhttps://b.test/x/");
        assert_eq!(d.lists, [false, false, true, false, true]);
        assert_eq!(d.extensions, "php");
        assert!(!d.observed && !d.params && d.routes);
        assert_eq!(
            (d.max_depth, d.max_requests, d.rate, d.max_minutes),
            (1, 300, 4.0, 2)
        );
        assert_eq!(
            (d.exclude.as_str(), d.session_profile.as_str()),
            ("/logout", "lab")
        );
    }

    #[test]
    fn reads_a_hit_and_the_lookalikes() {
        let r = pb::JobResult {
            seq: 4,
            extra_json: Some(
                r#"{"url":"https://a.test/admin","kind":"dir","class":"directory","reason":"301 to the same path with a slash","location":"/admin/"}"#
                    .into(),
            ),
            ..Default::default()
        };
        let h = hit_of(&r);
        assert_eq!(
            h,
            Hit {
                url: "https://a.test/admin".into(),
                kind: "dir".into(),
                class: "directory".into(),
                reason: "301 to the same path with a slash".into(),
                location: Some("/admin/".into()),
            }
        );
        let j = pb::Job {
            summary_json: Some(r#"{"hits":9,"likely_false_positives":[2,3,5]}"#.into()),
            ..Default::default()
        };
        assert_eq!(lookalikes(&j), HashSet::from([2, 3, 5]));
    }
}
