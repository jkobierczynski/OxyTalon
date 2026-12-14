//! The Crawler view: crawl a site from seed URLs (links, GET forms,
//! `robots.txt` and its sitemaps), watch it run, and browse the pages it
//! fetched. Each page is a flow in History: click one to open it there,
//! filter History to all of them, or scan them with **Active scan…**.
//!
//! With the `crawl.browser` module on, **Browser** mode crawls a
//! single-page app in a headless browser instead (`crawl_browser.rs`).
//!
//! Every request goes through the daemon's scope check: a page outside the
//! engagement is refused and counted, never fetched. **Preview** shows the
//! plan without sending anything.

use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::crawl_browser::{self, BrowserForm};
use super::fuzzer::is_live;
use super::{AMBER, App, BLUE, GREEN, RED, View, sessions, status_color};
use crate::client::{ApiError, Reply};

/// Height of one page row.
const ROW_HEIGHT_PT: f32 = 20.0;

/// The row height at the zoom of the pane being drawn.
fn row_height() -> f32 {
    crate::panes::z(ROW_HEIGHT_PT)
}
/// Hover hint of a job result row (Crawler, Discovery).
pub(super) const MENU_HINT: &str =
    "Right-click: open in History, send to Replay, save to Organizer";
/// How often a running crawl is polled.
const POLL: Duration = Duration::from_millis(1000);
/// Pages read per crawl (the daemon's page limit).
const MAX_ROWS: u32 = 1000;

pub struct CrawlUi {
    // The form.
    /// Browser mode (module `crawl.browser`): a headless browser runs the app.
    browser: bool,
    /// The browser crawl's own fields.
    pub(super) b: BrowserForm,
    /// Seed URLs, one per line.
    seeds: String,
    max_depth: u32,
    max_pages: u64,
    per_host: u64,
    rate: f64,
    max_minutes: u64,
    cross_host: bool,
    /// Extra hostnames to allow, separated by spaces or commas.
    extra_hosts: String,
    forms: bool,
    submit_forms: bool,
    robots: bool,
    session_profile: String,
    busy: bool,
    /// The last preview (a job with id 0 and state "preview"), or why it failed.
    preview: Option<Result<pb::Job, String>>,
    // The crawls.
    jobs: Vec<pb::Job>,
    loaded: bool,
    selected: Option<i64>,
    job: Option<pb::Job>,
    pages: Vec<pb::JobResult>,
    /// Search over the selected crawl's pages: every word must occur in the
    /// URL, status, "found by" or error (case-insensitive).
    search: String,
    /// The page row the keys or a click selected (its `seq`).
    row: Option<u64>,
    /// Pages fetched once the crawl was seen finished (so the last ones are read once).
    final_read: Option<i64>,
    last_poll: Option<Instant>,
}

impl Default for CrawlUi {
    fn default() -> Self {
        CrawlUi {
            browser: false,
            b: BrowserForm::default(),
            seeds: String::new(),
            max_depth: 3,
            max_pages: 500,
            per_host: 0,
            rate: 10.0,
            max_minutes: 0,
            cross_host: false,
            extra_hosts: String::new(),
            forms: true,
            submit_forms: false,
            robots: true,
            session_profile: String::new(),
            busy: false,
            preview: None,
            jobs: Vec::new(),
            loaded: false,
            selected: None,
            job: None,
            pages: Vec::new(),
            search: String::new(),
            row: None,
            final_read: None,
            last_poll: None,
        }
    }
}

impl CrawlUi {
    fn seed_list(&self) -> Vec<String> {
        self.seeds
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Fill the form from a crawl job's settings (its `config_json`).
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
        let seeds = strings(&cfg["seeds"]);
        if seeds.is_empty() {
            return;
        }
        let d = CrawlUi::default();
        self.seeds = seeds.join("\n");
        self.browser = cfg.get("max_states").is_some();
        if self.browser {
            let b = &mut self.b;
            let db = BrowserForm::default();
            b.max_states = cfg["max_states"].as_u64().unwrap_or(db.max_states);
            b.max_actions = cfg["max_actions_per_state"]
                .as_u64()
                .unwrap_or(db.max_actions);
            b.max_requests = cfg["max_requests"].as_u64().unwrap_or(db.max_requests);
            b.action_timeout_s = cfg["action_timeout_ms"]
                .as_u64()
                .map_or(db.action_timeout_s, |v| v.div_ceil(1000));
            b.quiet_ms = cfg["quiet_ms"].as_u64().unwrap_or(db.quiet_ms);
            b.js_seeds = cfg["js_seeds"].as_bool().unwrap_or(false);
            b.load_assets = cfg["load_assets"].as_bool().unwrap_or(false);
            // Only the names were kept: the values are typed again.
            b.form_values = cfg["form_values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str())
                .map(|n| format!("{n}="))
                .collect::<Vec<_>>()
                .join("\n");
            self.forms = cfg["fill_forms"].as_bool().unwrap_or(true);
            self.submit_forms = cfg["submit_posts"].as_bool().unwrap_or(false);
        }
        self.extra_hosts = strings(&cfg["extra_hosts"]).join(", ");
        self.max_depth = cfg["max_depth"].as_u64().map_or(d.max_depth, |v| v as u32);
        self.max_pages = cfg["max_pages"].as_u64().unwrap_or(d.max_pages);
        self.per_host = cfg["per_host"].as_u64().unwrap_or(0);
        self.cross_host = !cfg["same_host"].as_bool().unwrap_or(true);
        if !self.browser {
            self.forms = cfg["include_forms"].as_bool().unwrap_or(true);
            self.submit_forms = cfg["submit_forms"].as_bool().unwrap_or(false);
        }
        self.robots = cfg["follow_robots"].as_bool().unwrap_or(true);
        self.rate = cfg["rate_per_s"].as_f64().unwrap_or(d.rate);
        self.max_minutes = cfg["max_duration_ms"]
            .as_u64()
            .unwrap_or(0)
            .div_ceil(60_000);
        self.session_profile = cfg["session"].as_str().unwrap_or_default().to_string();
        self.preview = None;
    }

    fn hosts(&self) -> Vec<String> {
        self.extra_hosts
            .split([',', ' ', '\n'])
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn browser_request(&self, dry_run: bool) -> pb::StartBrowserCrawlRequest {
        pb::StartBrowserCrawlRequest {
            seeds: self.seed_list(),
            max_states: self.b.max_states,
            max_depth: self.max_depth,
            max_actions_per_state: self.b.max_actions,
            same_host: !self.cross_host,
            extra_hosts: self.hosts(),
            fill_forms: self.forms,
            submit_posts: self.submit_forms,
            form_values: crawl_browser::form_values(&self.b.form_values),
            max_requests: self.b.max_requests,
            rate_per_s: self.rate,
            action_timeout_ms: self.b.action_timeout_s * 1000,
            quiet_ms: self.b.quiet_ms,
            max_duration_ms: self.max_minutes * 60_000,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|p| !p.is_empty()),
            dry_run,
            js_seeds: self.b.js_seeds,
            load_assets: self.b.load_assets,
        }
    }

    fn request(&self, dry_run: bool) -> pb::StartCrawlRequest {
        pb::StartCrawlRequest {
            seeds: self.seed_list(),
            max_depth: self.max_depth,
            max_pages: self.max_pages,
            per_host: self.per_host,
            same_host: !self.cross_host,
            extra_hosts: self.hosts(),
            include_forms: self.forms,
            submit_forms: self.submit_forms,
            follow_robots: self.robots,
            rate_per_s: self.rate,
            max_duration_ms: self.max_minutes * 60_000,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|p| !p.is_empty()),
            dry_run,
        }
    }
}

/// One page of a crawl: its URL, depth and how it was found, from the
/// result's `extra_json` and payload.
struct Page<'a> {
    url: String,
    method: String,
    depth: Option<u64>,
    via: &'a str,
}

fn page_of(r: &pb::JobResult) -> Page<'_> {
    let e: serde_json::Value = r
        .extra_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    Page {
        url: e["url"].as_str().unwrap_or("-").to_string(),
        method: e["method"].as_str().unwrap_or("").to_string(),
        depth: e["depth"].as_u64(),
        via: r
            .payloads
            .first()
            .and_then(|p| p.value.as_deref())
            .unwrap_or("-"),
    }
}

/// Whether a page row matches a search: every word (lower case) occurs in its
/// URL, status (`refused` for refused requests), "found by" or error.
fn page_matches(r: &pb::JobResult, words: &[String]) -> bool {
    if words.is_empty() {
        return true;
    }
    let p = page_of(r);
    let status = if r.refused {
        "refused".to_string()
    } else {
        r.status.map_or(String::new(), |s| s.to_string())
    };
    let hay = format!(
        "{}\n{status}\n{}\n{}",
        p.url,
        p.via,
        r.error.as_deref().unwrap_or("")
    )
    .to_lowercase();
    words.iter().all(|w| hay.contains(w.as_str()))
}

/// The search box's words, lower-cased.
fn search_words(search: &str) -> Vec<String> {
    search.split_whitespace().map(str::to_lowercase).collect()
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

fn state_color(state: &str) -> Color32 {
    match state {
        "running" | "queued" => BLUE,
        "paused" => AMBER,
        "done" => GREEN,
        "failed" | "interrupted" => RED,
        _ => Color32::GRAY,
    }
}

impl App {
    pub(super) fn crawl_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Crawler || !self.backend.is_connected() {
            return;
        }
        if !self.crawl.loaded {
            self.crawl.loaded = true;
            self.backend.list_crawl_jobs();
        }
        let live = self.crawl.job.as_ref().is_some_and(|j| is_live(&j.state));
        let Some(id) = self.crawl.selected.filter(|_| live) else {
            return;
        };
        match self.crawl.last_poll.map(|t| t.elapsed()) {
            Some(e) if e < POLL => ctx.request_repaint_after(POLL - e),
            _ => {
                self.crawl.last_poll = Some(Instant::now());
                self.backend.get_crawl_job(id);
                self.backend.crawl_pages(id, MAX_ROWS);
                ctx.request_repaint_after(POLL);
            }
        }
    }

    pub(super) fn crawl_reset(&mut self) {
        // Keep the form; forget the project's crawls.
        let form = std::mem::take(&mut self.crawl);
        self.crawl = CrawlUi {
            jobs: Vec::new(),
            loaded: false,
            selected: None,
            job: None,
            pages: Vec::new(),
            row: None,
            final_read: None,
            last_poll: None,
            preview: None,
            busy: false,
            ..form
        };
    }

    /// Show the Crawler with `url` as the seed (from the site map).
    pub(super) fn crawl_from(&mut self, url: String) {
        self.crawl.seeds = url;
        self.crawl.preview = None;
        self.view = View::Crawler;
    }

    pub(super) fn crawl_reply(&mut self, r: Reply) {
        match r {
            Reply::CrawlStarted(j) => {
                self.crawl.busy = false;
                if j.state == "preview" {
                    self.crawl.preview = Some(Ok(*j));
                } else {
                    self.log.info(format!("started crawl #{}", j.id));
                    self.crawl.preview = None;
                    let id = j.id;
                    self.crawl.jobs.retain(|x| x.id != id);
                    self.crawl.jobs.insert(0, (*j).clone());
                    self.select_crawl(id);
                }
            }
            Reply::CrawlJobs(jobs) => {
                self.crawl.jobs = jobs;
                if self.crawl.selected.is_none()
                    && let Some(id) = self.crawl.jobs.first().map(|j| j.id)
                {
                    self.select_crawl(id);
                }
            }
            Reply::CrawlJob(j) => {
                if let Some(x) = self.crawl.jobs.iter_mut().find(|x| x.id == j.id) {
                    *x = (*j).clone();
                }
                if self.crawl.selected == Some(j.id) {
                    // Read the last pages once the crawl is seen finished.
                    if !is_live(&j.state) && self.crawl.final_read != Some(j.id) {
                        self.crawl.final_read = Some(j.id);
                        self.backend.crawl_pages(j.id, MAX_ROWS);
                    }
                    self.crawl.job = Some(*j);
                }
            }
            Reply::CrawlPages(id, reply) if self.crawl.selected == Some(id) => {
                self.crawl.pages = reply.results;
            }
            Reply::BrowserCrawlSettings(s) => self.browser_crawl_settings_reply(s),
            _ => {}
        }
    }

    pub(super) fn crawl_error(&mut self, op: &str, err: &ApiError) -> bool {
        if op == "StartCrawl" || op == "StartBrowserCrawl" {
            self.crawl.busy = false;
            self.crawl.preview = Some(Err(format!("[{}] {}", err.code, err.message)));
            return true;
        }
        false
    }

    fn select_crawl(&mut self, id: i64) {
        let c = &mut self.crawl;
        if c.selected != Some(id) {
            c.selected = Some(id);
            c.job = c.jobs.iter().find(|j| j.id == id).cloned();
            c.pages.clear();
            c.final_read = None;
            c.last_poll = None;
        }
        self.backend.get_crawl_job(id);
        self.backend.crawl_pages(id, MAX_ROWS);
    }

    pub(super) fn crawl_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("crawl-form")
            .resizable(true)
            .default_size(360.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                egui::ScrollArea::vertical()
                    .id_salt("crawl-form-scroll")
                    .auto_shrink(false)
                    .max_height(ui.available_height() * 0.62)
                    .show(ui, |ui| self.crawl_form(ui));
                ui.separator();
                self.crawl_list(ui);
            });
        if self.crawl.job.is_some() {
            self.crawl_detail(ui);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "Crawl a site from one or more seed URLs: links, GET forms, robots.txt and \
                     its sitemaps, or (Browser mode) run a JavaScript app in a headless browser \
                     and click through it. Each request becomes a flow in History that you can \
                     replay, fuzz or scan. Requests outside scope are refused, never sent.",
                );
            });
        }
    }

    fn crawl_form(&mut self, ui: &mut egui::Ui) {
        ui.heading("New crawl");
        let browser_on = self.modules.enabled("crawl.browser");
        if !browser_on {
            self.crawl.browser = false;
        }
        if browser_on {
            ui.horizontal(|ui| {
                let c = &mut self.crawl;
                if ui
                    .selectable_value(&mut c.browser, false, "Links")
                    .on_hover_text("Fetch pages and follow links, forms, robots.txt and sitemaps")
                    .changed()
                    | ui.selectable_value(&mut c.browser, true, "Browser (JavaScript)")
                        .on_hover_text(
                            "Run the app in a headless browser: client routes, clicks, menus, \
                             forms and the API calls scripts make",
                        )
                        .changed()
                {
                    c.preview = None;
                }
            });
        }
        let names = self.profiles.names();
        let c = &mut self.crawl;
        ui.label("Seed URLs, one per line");
        ui.add(
            egui::TextEdit::multiline(&mut c.seeds)
                .hint_text("https://shop.example/")
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        egui::Grid::new("crawl-form-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                if c.browser {
                    ui.label("Max depth")
                        .on_hover_text("Actions in a row from a seed (clicks, links, forms)");
                    ui.add(egui::DragValue::new(&mut c.max_depth).range(1..=50));
                    ui.end_row();
                } else {
                    ui.label("Max depth")
                        .on_hover_text("Links followed from a seed (the seed is depth 0)");
                    ui.add(egui::DragValue::new(&mut c.max_depth).range(0..=50));
                    ui.end_row();
                    ui.label("Max pages");
                    ui.add(egui::DragValue::new(&mut c.max_pages).range(1..=100_000));
                    ui.end_row();
                    ui.label("Per host")
                        .on_hover_text("Page cap per host (0: none)");
                    ui.add(egui::DragValue::new(&mut c.per_host).range(0..=100_000));
                    ui.end_row();
                }
                ui.label("Rate").on_hover_text("Requests per second");
                ui.add(
                    egui::DragValue::new(&mut c.rate)
                        .range(0.1..=1000.0)
                        .speed(0.5)
                        .suffix(" /s"),
                );
                ui.end_row();
                ui.label("Max minutes")
                    .on_hover_text("Stop after this long (0: no limit)");
                ui.add(egui::DragValue::new(&mut c.max_minutes).range(0..=10_000));
                ui.end_row();
                ui.label("Session").on_hover_text(
                    "Crawl logged in: the profile's macros run first and its cookie jar and \
                     variables go into each request (Sessions view)",
                );
                sessions::picker(ui, "crawl-session-profile", &mut c.session_profile, &names);
                ui.end_row();
                ui.label("Also allow").on_hover_text(
                    "Extra hostnames to follow besides the seeds' (spaces or commas). They \
                     must still be in scope.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut c.extra_hosts)
                        .hint_text("api.shop.example")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });
        ui.checkbox(&mut c.cross_host, "Follow links to other hosts")
            .on_hover_text("Off: stay on the seed hosts (and 'Also allow'). Scope still applies.");
        if c.browser {
            ui.checkbox(&mut c.forms, "Fill and submit GET forms");
        } else {
            ui.checkbox(&mut c.forms, "Turn GET forms into requests");
        }
        ui.checkbox(&mut c.submit_forms, "Also submit POST forms")
            .on_hover_text("Off by default: a POST can change data on the site");
        if !c.browser {
            ui.checkbox(&mut c.robots, "Obey robots.txt and read its sitemaps");
        }
        if self.crawl.browser {
            self.crawl_browser_form(ui);
        }

        let ready =
            !self.crawl.seed_list().is_empty() && !self.crawl.busy && self.backend.is_connected();
        let mut go = None;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, egui::Button::new("Preview"))
                .on_hover_text("Check the seeds and limits; send nothing")
                .clicked()
            {
                go = Some(true);
            }
            if ui
                .add_enabled(ready, egui::Button::new("Start crawl"))
                .on_hover_text(if self.crawl.browser {
                    "Start the browser on the daemon's host; every request it makes is recorded as a flow"
                } else {
                    "Fetch the pages, each recorded as a flow"
                })
                .clicked()
            {
                go = Some(false);
            }
            if self.crawl.busy {
                ui.spinner();
            } else if self.crawl.seed_list().is_empty() {
                ui.label(RichText::new("add a seed URL").weak());
            }
        });
        match &self.crawl.preview {
            Some(Ok(j)) => {
                let plan = j
                    .message
                    .clone()
                    .unwrap_or_else(|| format!("up to {} page(s) from {}", j.total, j.target));
                ui.label(format!("Plan: {plan}. Nothing was sent."));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
            }
            None => {}
        }
        if let Some(dry_run) = go {
            self.crawl.busy = true;
            self.crawl.preview = None;
            if self.crawl.browser {
                self.backend
                    .start_browser_crawl(self.crawl.browser_request(dry_run));
            } else {
                self.backend.start_crawl(self.crawl.request(dry_run));
            }
        }
    }

    fn crawl_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Crawls");
            if ui.small_button("Refresh").clicked() {
                self.backend.list_crawl_jobs();
            }
        });
        if self.crawl.jobs.is_empty() {
            ui.label(RichText::new("none yet").color(Color32::GRAY));
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            self.crawl.jobs.iter().map(|j| j.id),
            self.crawl.selected,
        );
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("crawl-jobs-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                for j in &self.crawl.jobs {
                    let text = sections(
                        ui,
                        &[
                            ("● ".into(), Some(state_color(&j.state))),
                            match crawl_browser::kind_tag(&j.kind) {
                                Some((t, c)) => (t.into(), Some(c)),
                                None => (String::new(), None),
                            },
                            (
                                format!(
                                    "#{} {} · {} {}{}",
                                    j.id,
                                    j.state,
                                    j.sent,
                                    if j.kind == "browser_crawl" {
                                        "request(s)"
                                    } else {
                                        "page(s)"
                                    },
                                    if j.refused > 0 {
                                        format!(" · {} refused", j.refused)
                                    } else {
                                        String::new()
                                    }
                                ),
                                None,
                            ),
                        ],
                    );
                    let r = ui
                        .selectable_label(self.crawl.selected == Some(j.id), text)
                        .on_hover_text(&j.target);
                    keys.row(j.id, &r);
                    if r.clicked() {
                        pick = Some(j.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_crawl(id);
        }
    }

    fn crawl_detail(&mut self, ui: &mut egui::Ui) {
        let Some(j) = self.crawl.job.clone() else {
            return;
        };
        ui.horizontal(|ui| {
            ui.heading(format!("Crawl #{}", j.id));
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
        let summary: serde_json::Value = j
            .summary_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let browser = j.kind == "browser_crawl";
        if !browser {
            let discovered = summary["discovered"].as_u64().unwrap_or(0);
            let excluded = summary["excluded"].as_u64().unwrap_or(0);
            ui.label(format!(
                "{} page(s) fetched · {} discovered · {} left out (other hosts, robots.txt or limits) · {} refused by scope · {} error(s)",
                j.sent, discovered, excluded, j.refused, j.errors
            ));
        }
        if let Some(m) = &j.message {
            ui.label(RichText::new(m).color(AMBER));
        }
        let words = search_words(&self.crawl.search);
        let shown: Vec<usize> = (0..self.crawl.pages.len())
            .filter(|&i| page_matches(&self.crawl.pages[i], &words))
            .collect();
        let ids: Vec<i64> = shown
            .iter()
            .filter_map(|&i| self.crawl.pages[i].flow_id)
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
                self.backend.control_crawl(j.id, op);
            }
            if is_live(&j.state) && ui.button("Cancel").clicked() {
                self.backend.control_crawl(j.id, "cancel");
            }
            if self.modules.has_action("active.scan_flows")
                && ui
                    .add_enabled(!ids.is_empty(), egui::Button::new("Active scan…"))
                    .on_hover_text(
                        "Scan the pages listed below (all of them, or those the search keeps); \
                         you review the plan first",
                    )
                    .clicked()
            {
                self.open_active_flows(
                    ids.clone(),
                    format!("crawl #{} ({} page(s))", j.id, ids.len()),
                );
            }
            if ui
                .add_enabled(!ids.is_empty(), egui::Button::new("Show in History"))
                .on_hover_text("Filter History to the pages listed below")
                .clicked()
            {
                self.filter_input = super::ids_filter(&ids);
                self.apply_filter();
                self.view = View::History;
            }
            if ui
                .button("Crawl again…")
                .on_hover_text("Put this crawl's seeds and settings in the form")
                .clicked()
            {
                let cfg = serde_json::from_str(&j.config_json).unwrap_or_default();
                self.crawl.load(&cfg);
            }
        });
        if browser && !self.crawl_browser_detail(ui, &summary) {
            return;
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Search");
            ui.add(
                egui::TextEdit::singleline(&mut self.crawl.search)
                    .id_salt("crawl-search")
                    .hint_text("words in the URL, status, found by or error")
                    .desired_width(crate::panes::z(320.0)),
            )
            .on_hover_text(
                "Every word must match (case-insensitive), e.g. `404`, `refused`, `/admin form`",
            );
            if !self.crawl.search.is_empty() && ui.small_button("✖").clicked() {
                self.crawl.search.clear();
            }
            if !words.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{} of {} page(s)",
                        shown.len(),
                        self.crawl.pages.len()
                    ))
                    .weak(),
                );
            }
        });
        self.crawl_rows(ui, &shown);
    }

    /// The pages, one per line; a right-click opens the flow in History or
    /// files the page in the Organizer.
    fn crawl_rows(&mut self, ui: &mut egui::Ui, shown: &[usize]) {
        let pages = &self.crawl.pages;
        if pages.is_empty() {
            ui.label(RichText::new("No pages yet.").weak());
            return;
        }
        if shown.is_empty() {
            ui.label(RichText::new("No page matches the search.").weak());
            return;
        }
        let browser = self
            .crawl
            .job
            .as_ref()
            .is_some_and(|j| j.kind == "browser_crawl");
        let header = if browser {
            format!(
                "{:>5}  {:>7}  {:<7}  {}",
                "#", "STATUS", "METHOD", "URL  (ACTION)"
            )
        } else {
            format!(
                "{:>5}  {:>7}  {:>5}  {:<8}  {}",
                "#", "STATUS", "DEPTH", "FOUND BY", "URL"
            )
        };
        ui.label(RichText::new(header).monospace().strong());
        let default = ui.visuals().text_color();
        let job = self.crawl.selected;
        let mut act = None;
        // Up, Down, Page Up, Page Down, Home and End move the selected row.
        let keys =
            crate::nav::ListNav::begin(ui, shown.iter().map(|&i| pages[i].seq), self.crawl.row);
        let mut row = keys.pick.or(self.crawl.row);
        let sel_bg = ui.visuals().selection.bg_fill;
        let rows_keep = crate::panes::rows(ui, "pages", row_height());
        let mut area = rows_keep.area(
            egui::ScrollArea::both()
                .id_salt("crawl-rows")
                .auto_shrink([false, false]),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_height() + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let rows_out = area.show_rows(ui, row_height(), shown.len(), |ui, range| {
            for r in shown[range].iter().map(|&i| &pages[i]) {
                let p = page_of(r);
                let status = if r.refused {
                    "refused".to_string()
                } else {
                    r.status.map_or("-".into(), |s| s.to_string())
                };
                let color = if r.refused {
                    AMBER
                } else {
                    status_color(r.status, r.error.is_some(), default)
                };
                // Only the status is coloured, so rows stay readable on every theme.
                let text = sections(
                    ui,
                    &[
                        (format!("{:>5}  ", r.seq), None),
                        (format!("{status:>7}"), Some(color)),
                        (
                            if browser {
                                format!("  {:<7}  {}  ({})", p.method, p.url, p.via)
                            } else {
                                format!(
                                    "  {:>5}  {:<8}  {}",
                                    p.depth.map_or("-".into(), |d| d.to_string()),
                                    p.via,
                                    p.url
                                )
                            },
                            None,
                        ),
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
                let hover = match &r.error {
                    Some(e) => format!("{e}\n{MENU_HINT}"),
                    None => MENU_HINT.into(),
                };
                let resp = resp.on_hover_text(hover);
                if let Some(a) = super::history::result_menu(&resp, job, r.seq, r.flow_id) {
                    act = Some(a);
                }
            }
        });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
        self.crawl.row = row;
        if let Some(a) = act {
            self.result_menu_act(a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_keeps_matching_pages() {
        let page = |seq, status: Option<u32>, refused, url: &str, via: &str| pb::JobResult {
            seq,
            status,
            refused,
            extra_json: Some(serde_json::json!({ "url": url, "depth": 1 }).to_string()),
            payloads: vec![pb::OptionalText {
                value: Some(via.into()),
            }],
            ..Default::default()
        };
        let pages = [
            page(1, Some(200), false, "https://a.test/Admin/login", "link"),
            page(2, Some(404), false, "https://a.test/missing", "robots"),
            page(3, None, true, "https://other.test/", "link"),
        ];
        let hits = |q: &str| -> Vec<u64> {
            let w = search_words(q);
            pages
                .iter()
                .filter(|p| page_matches(p, &w))
                .map(|p| p.seq)
                .collect()
        };
        assert_eq!(hits(""), [1, 2, 3]);
        assert_eq!(hits("admin"), [1]);
        assert_eq!(hits("404"), [2]);
        assert_eq!(hits("REFUSED"), [3]);
        assert_eq!(hits("a.test link"), [1]);
        assert_eq!(hits("robots missing"), [2]);
        assert_eq!(hits("nothing"), Vec::<u64>::new());
    }

    #[test]
    fn request_from_the_form() {
        let c = CrawlUi {
            seeds: " https://a.test/ \n\nhttps://b.test/x\n".into(),
            extra_hosts: "api.a.test, cdn.a.test".into(),
            cross_host: true,
            max_minutes: 2,
            ..CrawlUi::default()
        };
        let r = c.request(true);
        assert_eq!(r.seeds, ["https://a.test/", "https://b.test/x"]);
        assert_eq!(r.extra_hosts, ["api.a.test", "cdn.a.test"]);
        assert!(!r.same_host && r.include_forms && r.follow_robots && !r.submit_forms);
        assert_eq!(r.max_duration_ms, 120_000);
        assert_eq!(r.session_profile, None);
        assert!(r.dry_run);
    }

    #[test]
    fn reads_a_page_row() {
        let r = pb::JobResult {
            seq: 3,
            payloads: vec![pb::OptionalText {
                value: Some("form".into()),
            }],
            extra_json: Some(r#"{"url":"https://a.test/search?q=x","depth":2}"#.into()),
            ..Default::default()
        };
        let p = page_of(&r);
        assert_eq!(p.url, "https://a.test/search?q=x");
        assert_eq!(p.depth, Some(2));
        assert_eq!(p.via, "form");
    }

    #[test]
    fn browser_request_and_crawl_again() {
        let mut c = CrawlUi {
            seeds: "https://app.test/".into(),
            browser: true,
            max_depth: 4,
            ..CrawlUi::default()
        };
        c.b.form_values = "Email=a@b.test".into();
        let r = c.browser_request(true);
        assert_eq!(r.seeds, ["https://app.test/"]);
        assert_eq!((r.max_states, r.max_depth, r.max_requests), (300, 4, 2000));
        assert!(r.same_host && r.fill_forms && !r.submit_posts && r.dry_run);
        assert_eq!(r.form_values[0].name, "email");
        assert_eq!(r.action_timeout_ms, 15_000);
        assert!(!r.js_seeds && !r.load_assets);
        let mut again = CrawlUi::default();
        again.load(&serde_json::json!({
            "seeds": ["https://app.test/"], "max_states": 20, "max_depth": 3,
            "max_actions_per_state": 9, "max_requests": 150, "same_host": true,
            "fill_forms": false, "submit_posts": true, "form_values": ["email"],
            "rate_per_s": 2.0, "action_timeout_ms": 9000, "quiet_ms": 300,
            "js_seeds": true, "load_assets": false
        }));
        assert!(again.browser && !again.forms && again.submit_forms);
        assert!(again.b.js_seeds && !again.b.load_assets);
        assert_eq!(
            (
                again.b.max_states,
                again.b.max_actions,
                again.b.max_requests
            ),
            (20, 9, 150)
        );
        assert_eq!((again.b.action_timeout_s, again.b.quiet_ms), (9, 300));
        assert_eq!(again.b.form_values, "email=");
    }

    #[test]
    fn crawl_again_loads_the_settings() {
        let mut c = CrawlUi::default();
        let cfg = serde_json::json!({
            "seeds": ["https://a.test/", "https://b.test/"],
            "max_depth": 5, "max_pages": 40, "per_host": 7, "same_host": false,
            "extra_hosts": ["x.test"], "include_forms": false, "submit_forms": true,
            "follow_robots": false, "rate_per_s": 2.5, "max_duration_ms": 90_000,
            "session": "lab"
        });
        c.load(&cfg);
        assert_eq!(c.seeds, "https://a.test/\nhttps://b.test/");
        assert_eq!((c.max_depth, c.max_pages, c.per_host), (5, 40, 7));
        assert!(c.cross_host && !c.forms && c.submit_forms && !c.robots);
        assert_eq!((c.rate, c.max_minutes), (2.5, 2));
        assert_eq!(
            (c.extra_hosts.as_str(), c.session_profile.as_str()),
            ("x.test", "lab")
        );
        // The form round-trips into the same request.
        let r = c.request(false);
        assert_eq!(r.seeds.len(), 2);
        assert_eq!(r.session_profile.as_deref(), Some("lab"));
    }
}
