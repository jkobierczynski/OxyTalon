//! The Site map view: recorded flows as a tree of hosts and path segments
//! (`SiteMap` RPC, one level per expansion), with counts, methods, status
//! classes and scope refusals per node; hosts coloured by `CheckScope`.
//! Clicking a node filters the flow list beside it (the History table and
//! detail) with the node's query. New flows refresh what is open, at most
//! once a second.
//!
//! "Run templates…" on a node opens a dialog for a template scan of its
//! origin (or of every site map origin): template directories, filters,
//! opt-ins and limits, with a preview of the plan. The scan shows in the
//! Fuzzer's job list; its findings in Findings. "Active scan…" opens the
//! active-scan dialog for the node's host and path subtree.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use egui::{Color32, Key, RichText};
use oxytalon_api::pb;

use super::scope::{HostScope, layer_color};
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply, SiteMapKey};
use crate::scope::Advice;

/// Children loaded per expanded node.
const CHILDREN: u32 = 500;
/// Hosts per page.
const HOSTS: u32 = 300;

type NodeKey = (String, String);

#[derive(Default)]
pub struct SiteMapUi {
    pub(super) filter: String,
    /// The query for the flow list beside the tree: the selected node's
    /// flows within [`Self::applied`], or the applied filter when no node
    /// is selected. Separate from History's own filter input.
    pub(super) flow_filter: String,
    /// Clauses added with a row's **Filter** menu in the Site map, kept
    /// on top of the node's query until cleared or another node is chosen,
    /// so sorting, reconnecting or a view switch does not drop them.
    row_filter: String,
    applied: String,
    generation: u64,
    hosts: Vec<pb::SiteNode>,
    hosts_next: Option<String>,
    loaded: bool,
    /// Children per (host, path); a host's own key has an empty path.
    children: HashMap<NodeKey, Vec<pb::SiteNode>>,
    /// Nodes with more children than were loaded.
    more: HashSet<NodeKey>,
    expanded: HashSet<NodeKey>,
    selected: Option<NodeKey>,
    /// The selected node's own flow query (without the site map filter),
    /// so a new filter can narrow its flow list again.
    selected_query: Option<String>,
    /// `applied` has been initialised from the saved Site map settings
    /// (first load, or after a project switch).
    settings_applied: bool,
    error: Option<ApiError>,
    window_limited: bool,
    stale: bool,
    last_load: Option<Instant>,
    templates: Option<TemplateDialog>,
    /// A node the keys just selected: scroll its row into view.
    reveal: Option<NodeKey>,
}

/// The "Run templates" dialog.
pub struct TemplateDialog {
    url: String,
    from_sitemap: bool,
    hosts: String,
    /// One directory per line (on the daemon's machine).
    dirs: String,
    ids: String,
    tags: String,
    exclude_tags: String,
    include_tags: String,
    severities: [bool; 5],
    concurrency: u32,
    per_host: u32,
    rate: f64,
    max_requests: u64,
    /// Index into [`super::active::VERIFICATION`].
    verification: usize,
    pool: String,
    /// Session profile name (empty = none): templates run authenticated.
    session_profile: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

const TEMPLATE_SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

impl TemplateDialog {
    fn new(url: String) -> Self {
        TemplateDialog {
            url,
            from_sitemap: false,
            hosts: String::new(),
            dirs: String::new(),
            ids: String::new(),
            tags: String::new(),
            exclude_tags: String::new(),
            include_tags: String::new(),
            severities: [true; 5],
            concurrency: 4,
            per_host: 4,
            rate: 10.0,
            max_requests: 10_000,
            verification: 1,
            pool: String::new(),
            session_profile: String::new(),
            busy: false,
            plan: None,
        }
    }

    fn request(&self, dry_run: bool) -> pb::StartTemplateScanRequest {
        let list = |s: &str| -> Vec<String> {
            s.split([',', '\n'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        };
        let all = self.severities.iter().all(|s| *s);
        pb::StartTemplateScanRequest {
            dirs: self
                .dirs
                .lines()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect(),
            filter: Some(pb::TemplateFilter {
                ids: list(&self.ids),
                tags: list(&self.tags),
                exclude_tags: list(&self.exclude_tags),
                include_tags: list(&self.include_tags),
                severities: if all {
                    Vec::new()
                } else {
                    TEMPLATE_SEVERITIES
                        .iter()
                        .zip(self.severities)
                        .filter(|(_, on)| *on)
                        .map(|(s, _)| s.to_string())
                        .collect()
                },
                authors: Vec::new(),
            }),
            targets: Some(pb::TemplateTargets {
                urls: list(&self.url),
                from_sitemap: self.from_sitemap,
                hosts: if self.from_sitemap {
                    list(&self.hosts)
                } else {
                    Vec::new()
                },
                api: None,
            }),
            limits: Some(pb::TemplateScanLimits {
                concurrency: self.concurrency,
                rate_per_s: self.rate,
                per_host: self.per_host,
                max_requests: self.max_requests,
                timeout_ms: 0,
            }),
            dry_run,
            verification: super::active::VERIFICATION[self.verification].into(),
            pool: self.pool.trim().to_string(),
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

impl SiteMapUi {
    /// A loaded node by host and path.
    fn node(&self, host: &str, path: &str) -> Option<&pb::SiteNode> {
        self.hosts
            .iter()
            .chain(self.children.values().flatten())
            .find(|n| n.host == host && n.path == path)
    }
}

fn key(n: &pb::SiteNode) -> NodeKey {
    (n.host.clone(), n.path.clone())
}

fn class_color(class: &str) -> Color32 {
    match class {
        "2xx" => GREEN,
        "3xx" => BLUE,
        "4xx" => AMBER,
        "5xx" | "refused" => RED,
        _ => Color32::GRAY,
    }
}

fn classes(n: &pb::SiteNode) -> Vec<(&'static str, u64)> {
    [
        ("1xx", n.status_1xx),
        ("2xx", n.status_2xx),
        ("3xx", n.status_3xx),
        ("4xx", n.status_4xx),
        ("5xx", n.status_5xx),
        ("none", n.no_response.saturating_sub(n.refused)),
        ("refused", n.refused),
    ]
    .into_iter()
    .filter(|(_, v)| *v > 0)
    .collect()
}

/// The flow-pane query for the Site map: `applied` narrowed to the selected
/// node, plus scope refusals when **Hide out of scope** is on.
fn sitemap_flow_query(
    applied: &str,
    selected: Option<&str>,
    row_filter: &str,
    in_scope_only: bool,
) -> String {
    let applied = applied.trim();
    let node = selected.map(str::trim).filter(|q| !q.is_empty());
    let mut base = match node {
        Some(q) if applied.is_empty() => q.to_string(),
        Some(q) => format!("({applied}) AND {q}"),
        None => applied.to_string(),
    };
    let row = row_filter.trim();
    if !row.is_empty() {
        base = super::history::and_filter(&base, &format!("({row})"));
    }
    if in_scope_only {
        crate::history_filter::combine(&base, super::IN_SCOPE_ONLY)
    } else {
        base
    }
}

/// A node as a URL to crawl from: its first scheme and port (the default
/// port left out), and its path with a trailing slash.
fn node_url(n: &pb::SiteNode) -> String {
    let scheme = n.schemes.first().cloned().unwrap_or_else(|| "https".into());
    let default = if scheme == "http" { 80 } else { 443 };
    let port = n.ports.first().copied().unwrap_or(default);
    let host = if n.host.contains(':') {
        format!("[{}]", n.host)
    } else {
        n.host.clone()
    };
    let port = if port == default {
        String::new()
    } else {
        format!(":{port}")
    };
    let path = if n.path.starts_with('/') {
        n.path.trim_end_matches('/')
    } else {
        ""
    };
    format!("{scheme}://{host}{port}{path}/")
}

impl App {
    fn sitemap_request(&mut self, host: Option<String>, under: String, after: Option<String>) {
        self.sitemap_ensure_applied();
        let k = SiteMapKey {
            generation: self.sitemap.generation,
            host: host.clone(),
            under,
            after,
        };
        let limit = if host.is_none() { HOSTS } else { CHILDREN };
        self.backend
            .site_map(k, self.sitemap.applied.clone(), 1, limit);
    }

    /// Load the hosts and every open node again (filter applied, or new flows).
    pub(super) fn sitemap_reload(&mut self) {
        self.sitemap_ensure_applied();
        self.sitemap.stale = false;
        self.sitemap.last_load = Some(Instant::now());
        if !self.backend.is_connected() {
            return;
        }
        self.sitemap_request(None, String::new(), None);
        let open: Vec<NodeKey> = self.sitemap.expanded.iter().cloned().collect();
        for (h, p) in open {
            self.sitemap_request(Some(h), p, None);
        }
    }

    /// Apply saved Site map settings before the first load (or after a
    /// project switch) without discarding a query typed in the field.
    fn sitemap_ensure_applied(&mut self) {
        if self.sitemap.settings_applied {
            return;
        }
        let settings = self
            .config
            .sitemap_filter
            .query_for(crate::history_filter::Target::SiteMap)
            .unwrap_or_default();
        self.sitemap.applied =
            crate::history_filter::combine(self.sitemap.filter.trim(), &settings);
        self.sitemap.settings_applied = true;
    }

    /// Rebuild `flow_filter` from the applied filter, selected node and
    /// Hide out of scope, without touching the list yet.
    pub(super) fn sitemap_sync_flow_filter(&mut self) {
        self.sitemap_ensure_applied();
        let q = self.sitemap.selected_query.clone();
        self.sitemap.flow_filter = sitemap_flow_query(
            &self.sitemap.applied,
            q.as_deref(),
            &self.sitemap.row_filter,
            self.config.sitemap_in_scope_only,
        );
    }

    /// Narrow the Site map's flow list by a row menu's clause. Kept until
    /// cleared or another node is chosen.
    pub(super) fn sitemap_add_row_filter(&mut self, clause: &str) {
        self.sitemap.row_filter = super::history::and_filter(&self.sitemap.row_filter, clause);
        self.sitemap_refresh_flow_query();
    }

    fn sitemap_clear_row_filter(&mut self) {
        self.sitemap.row_filter.clear();
        self.sitemap_refresh_flow_query();
    }

    /// Rebuild the flow-pane query from the applied filter, selected node
    /// and Hide out of scope, and reload the list if the Site map is open.
    fn sitemap_refresh_flow_query(&mut self) {
        self.sitemap_sync_flow_filter();
        self.apply_sitemap_filter();
    }

    pub(super) fn sitemap_apply(&mut self) {
        let settings = self
            .config
            .sitemap_filter
            .query_for(crate::history_filter::Target::SiteMap)
            .unwrap_or_default();
        let s = &mut self.sitemap;
        s.applied = crate::history_filter::combine(s.filter.trim(), &settings);
        s.settings_applied = true;
        s.generation += 1;
        s.hosts.clear();
        s.hosts_next = None;
        s.children.clear();
        s.more.clear();
        s.error = None;
        s.loaded = false;
        self.sitemap_reload();
        // The flow pane follows the filter: the selected node's flows
        // within it, or every flow it keeps when no node is selected.
        self.sitemap_refresh_flow_query();
    }

    /// Reload the shared flow list with the Site map's flow query. Only
    /// when the Site map is on screen: History keeps its own query and
    /// reloads it when opened.
    pub(super) fn apply_sitemap_filter(&mut self) {
        if self.view != View::SiteMap {
            return;
        }
        let q = self.sitemap.flow_filter.trim().to_string();
        self.start_history(q, self.history.oldest_first);
    }

    pub(super) fn sitemap_reset(&mut self) {
        self.sitemap = SiteMapUi::default();
    }

    pub(super) fn sitemap_event(&mut self, kind: &pb::event::Kind) {
        if let pb::event::Kind::FlowRecorded(_) = kind {
            self.sitemap.stale = true;
        }
    }

    /// Refresh at most once a second while flows arrive and the view is open.
    pub(super) fn sitemap_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::SiteMap {
            return;
        }
        if !self.sitemap.loaded && self.sitemap.last_load.is_none() {
            self.sitemap_apply();
            return;
        }
        if !self.sitemap.stale || !self.backend.is_connected() {
            return;
        }
        let wait = Duration::from_secs(1);
        match self.sitemap.last_load.map(|t| t.elapsed()) {
            Some(e) if e < wait => ctx.request_repaint_after(wait - e),
            _ => self.sitemap_reload(),
        }
    }

    pub(super) fn sitemap_reply(&mut self, r: Reply) {
        if let Reply::TemplateScan(j) = r {
            let Some(d) = &mut self.sitemap.templates else {
                return;
            };
            d.busy = false;
            if j.state == "preview" {
                d.plan = Some(Ok(*j));
            } else {
                self.sitemap.templates = None;
                self.fuzzer_reply(Reply::JobStarted(j));
                self.view = View::Fuzzer;
            }
            return;
        }
        let Reply::SiteMap(k, result) = r else { return };
        if k.generation != self.sitemap.generation {
            return;
        }
        let page = match *result {
            Ok(p) => p,
            Err(e) => {
                self.sitemap.error = Some(e);
                return;
            }
        };
        let s = &mut self.sitemap;
        s.error = None;
        s.window_limited = page.window_limited;
        match k.host {
            None => {
                if k.after.is_none() {
                    s.hosts = page.nodes;
                } else {
                    s.hosts.extend(page.nodes);
                }
                s.hosts_next = page.next_after;
                s.loaded = true;
            }
            Some(h) => {
                let nk = (h, k.under);
                if page.next_after.is_some() {
                    s.more.insert(nk.clone());
                } else {
                    s.more.remove(&nk);
                }
                s.children.insert(nk, page.nodes);
            }
        }
    }

    /// A failed template scan start or preview: shown in the dialog.
    pub(super) fn templates_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartTemplateScan" {
            return false;
        }
        match &mut self.sitemap.templates {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
        }
    }

    fn open_templates(&mut self, n: &pb::SiteNode) {
        let scheme = n.schemes.first().cloned().unwrap_or_else(|| "https".into());
        let port = n
            .ports
            .first()
            .copied()
            .unwrap_or(if scheme == "http" { 80 } else { 443 });
        let host = if n.host.contains(':') {
            format!("[{}]", n.host)
        } else {
            n.host.clone()
        };
        let path = if n.path.starts_with('/') {
            n.path.trim_end_matches('/')
        } else {
            ""
        };
        self.sitemap.templates = Some(TemplateDialog::new(format!(
            "{scheme}://{host}:{port}{path}/"
        )));
    }

    /// The "Run templates" dialog, when open.
    fn templates_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.sitemap.templates.take() else {
            return;
        };
        let pool_names = self.pools.names();
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("run-templates")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(720.0));
            ui.heading("Run templates");
            ui.label(
                RichText::new(
                    "Nuclei-format HTTP templates, run by the daemon through the scope-checked \
                     connector. Templates come from the project's template directories, \
                     <project>/checks/ and the directories below; nothing is downloaded.",
                )
                .weak(),
            );
            egui::Grid::new("templates-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Targets");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.url)
                            .desired_width(crate::panes::z(520.0))
                            .hint_text("https://app.test/ (comma-separated)"),
                    );
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut d.from_sitemap, "and every site map origin");
                        if d.from_sitemap {
                            ui.add(
                                egui::TextEdit::singleline(&mut d.hosts)
                                    .desired_width(crate::panes::z(260.0))
                                    .hint_text("only hosts: *.example.com"),
                            );
                        }
                    });
                    ui.end_row();
                    ui.label("Template dirs");
                    ui.add(
                        egui::TextEdit::multiline(&mut d.dirs)
                            .desired_rows(2)
                            .desired_width(crate::panes::z(520.0))
                            .hint_text("/path/to/nuclei-templates/http (one per line; optional)"),
                    );
                    ui.end_row();
                    ui.label("Template ids");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.ids)
                            .desired_width(crate::panes::z(520.0)),
                    );
                    ui.end_row();
                    ui.label("Tags");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.tags)
                            .desired_width(crate::panes::z(520.0))
                            .hint_text("cve, exposure, misconfig, panel, tech"),
                    );
                    ui.end_row();
                    ui.label("Exclude tags");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.exclude_tags)
                            .desired_width(crate::panes::z(520.0)),
                    );
                    ui.end_row();
                    ui.label("Opt in to");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.include_tags)
                            .desired_width(crate::panes::z(520.0))
                            .hint_text("dos, intrusive, fuzz, bruteforce (excluded by default)"),
                    );
                    ui.end_row();
                    ui.label("Severities");
                    ui.horizontal(|ui| {
                        for (i, s) in TEMPLATE_SEVERITIES.iter().enumerate() {
                            ui.checkbox(&mut d.severities[i], *s);
                        }
                    });
                    ui.end_row();
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("concurrent");
                        ui.add(egui::DragValue::new(&mut d.concurrency).range(1..=64));
                        ui.label("per host");
                        ui.add(egui::DragValue::new(&mut d.per_host).range(1..=64));
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=1_000_000));
                    });
                    ui.end_row();
                    ui.label("Verify matches");
                    ui.horizontal(|ui| {
                        for (i, s) in super::active::VERIFICATION.iter().enumerate() {
                            ui.radio_value(&mut d.verification, i, *s);
                        }
                    })
                    .response
                    .on_hover_text(
                        "Run each matching template again, then below a path that does not \
                         exist; the outcome sets the finding's tier (a catch-all that matches \
                         there too is refuted). Standard verifies Medium and above within a \
                         fifth of the request budget; thorough every match within half of it.",
                    );
                    ui.end_row();
                    ui.label("Resource pool");
                    super::pools::pool_picker(ui, "templates-pool", &mut d.pool, &pool_names);
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: scan authenticated"),
                    );
                    ui.end_row();
                });
            if !d.include_tags.trim().is_empty() {
                ui.label(
                    RichText::new(
                        "Opted-in templates may change state on the target or load it heavily.",
                    )
                    .color(AMBER),
                );
            }
            ui.separator();
            match &d.plan {
                None => {}
                Some(Ok(j)) => {
                    ui.label(RichText::new(j.message.as_deref().unwrap_or_default()).strong());
                    let c: serde_json::Value =
                        serde_json::from_str(&j.config_json).unwrap_or_default();
                    egui::ScrollArea::vertical()
                        .max_height(crate::panes::z(160.0))
                        .show(ui, |ui| {
                            for (label, key) in
                                [("Filtered out", "filtered_by"), ("Skipped", "skipped_by")]
                            {
                                if let Some(a) = c[key].as_array().filter(|a| !a.is_empty()) {
                                    ui.label(RichText::new(label).weak());
                                    for r in a {
                                        ui.label(
                                            RichText::new(format!(
                                                "  {:>6}  {}",
                                                r[1],
                                                r[0].as_str().unwrap_or_default()
                                            ))
                                            .monospace()
                                            .small(),
                                        );
                                    }
                                }
                            }
                        });
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(RED));
                }
            }
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!d.busy, |ui| {
                    if ui.button("Preview").clicked() {
                        send = Some(true);
                    }
                    if ui
                        .button(RichText::new("Start scan").strong())
                        .on_hover_text("Sends requests to the targets (in scope only)")
                        .clicked()
                    {
                        send = Some(false);
                    }
                });
                if ui.button("Close").clicked() {
                    keep = false;
                }
                if d.busy {
                    ui.spinner();
                }
            });
        });
        if let Some(dry_run) = send {
            d.busy = true;
            d.plan = None;
            self.backend.start_template_scan(d.request(dry_run));
        }
        if keep {
            self.sitemap.templates = Some(d);
        }
    }

    /// Show `host` in the Site map, opened and selected.
    pub(super) fn sitemap_focus_host(&mut self, host: &str) {
        self.view = View::SiteMap;
        self.sitemap_ensure_applied();
        let k = (host.to_ascii_lowercase(), String::new());
        if self.sitemap.expanded.insert(k.clone()) {
            self.sitemap_request(Some(k.0.clone()), String::new(), None);
        }
        self.sitemap.selected = Some(k.clone());
        self.sitemap.selected_query = Some(format!("host:\"{}\"", k.0));
        self.sitemap.row_filter.clear();
        self.sitemap_refresh_flow_query();
        if !self.sitemap.loaded {
            self.sitemap_reload();
        }
    }

    fn sitemap_select(&mut self, n: &pb::SiteNode) {
        self.sitemap_ensure_applied();
        self.sitemap.selected = Some(key(n));
        self.sitemap.selected_query = Some(n.query.clone());
        self.sitemap.row_filter.clear();
        self.sitemap_refresh_flow_query();
    }

    /// A node's flow query within the site map's filter.
    fn node_query(&self, query: &str) -> String {
        if self.sitemap.applied.is_empty() {
            query.to_string()
        } else {
            format!("({}) AND {}", self.sitemap.applied, query)
        }
    }

    fn sitemap_toggle(&mut self, n: &pb::SiteNode) {
        let k = key(n);
        if !self.sitemap.expanded.remove(&k) {
            self.sitemap.expanded.insert(k.clone());
            if !self.sitemap.children.contains_key(&k) {
                self.sitemap_request(Some(k.0), k.1, None);
            }
        }
    }

    /// Whether the tree leaves this host out: "In scope only" is on and
    /// the scope check says it is not in scope (or its name does not
    /// resolve). Hosts still being checked are hidden until the answer
    /// comes, so out-of-scope hosts never flash into the filtered tree.
    fn sitemap_hidden(&mut self, n: &pb::SiteNode) -> bool {
        if !self.config.sitemap_in_scope_only {
            return false;
        }
        let port = n.ports.first().map_or(443, |p| *p as u16);
        if n.host.is_empty() || port == 0 {
            // No scope check can be asked for it, so it can never be shown
            // as in scope; count it as hidden, not as still checking.
            return true;
        }
        match self.host_scope(&n.host, port) {
            HostScope::Done(a) => !matches!(a, Advice::InScope),
            HostScope::Checking => true,
            HostScope::Failed(_) => true,
        }
    }

    /// The hosts the tree shows, in order; how many are hidden; and how
    /// many of those are still waiting for their scope check.
    fn sitemap_shown_hosts(&mut self) -> (Vec<pb::SiteNode>, usize, usize) {
        let hosts = self.sitemap.hosts.clone();
        let (mut shown, mut hidden, mut checking) = (Vec::new(), 0, 0);
        for h in hosts {
            if self.sitemap_hidden(&h) {
                hidden += 1;
                let port = h.ports.first().map_or(443, |p| *p as u16);
                if !h.host.is_empty()
                    && port != 0
                    && matches!(self.host_scope(&h.host, port), HostScope::Checking)
                {
                    checking += 1;
                }
            } else {
                shown.push(h);
            }
        }
        (shown, hidden, checking)
    }

    /// The URL of the node selected in the tree.
    pub(super) fn sitemap_selected_url(&self) -> Option<String> {
        let selected = self.sitemap.selected.as_ref()?;
        let rows = self.sitemap_rows(&self.sitemap.hosts);
        rows.iter().find(|n| key(n) == *selected).map(node_url)
    }

    /// Every row of the tree as drawn (open nodes' children included), in
    /// order: what the arrow keys move through.
    fn sitemap_rows(&self, hosts: &[pb::SiteNode]) -> Vec<pb::SiteNode> {
        fn walk(s: &SiteMapUi, nodes: &[pb::SiteNode], out: &mut Vec<pb::SiteNode>) {
            for n in nodes {
                out.push(n.clone());
                let k = key(n);
                if n.has_children
                    && s.expanded.contains(&k)
                    && let Some(c) = s.children.get(&k)
                {
                    walk(s, c, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.sitemap, hosts, &mut out);
        out
    }

    /// Pack the tree's rows as the Appearance window's density says:
    /// less space between rows and no padding above and below the names.
    fn sitemap_density(&self, ui: &mut egui::Ui) {
        let density = self.appearance.applied.layout.sitemap_rows;
        if density == crate::layout::Density::Normal {
            return;
        }
        let text_h = ui.fonts_mut(|f| f.row_height(&crate::fonts::code(13.0)));
        let s = ui.spacing_mut();
        s.item_spacing.y = density.row_gap(s.item_spacing.y);
        s.interact_size.y = density.row_height(s.interact_size.y, text_h);
        s.button_padding.y = 0.0;
    }

    fn node_row(&mut self, ui: &mut egui::Ui, n: &pb::SiteNode, depth: usize) {
        let k = key(n);
        let expandable = n.has_children;
        let open = self.sitemap.expanded.contains(&k);
        let port = n.ports.first().map_or(443, |p| *p as u16);
        let row = ui.horizontal(|ui| {
            ui.add_space(depth as f32 * 16.0);
            let arrow = if !expandable {
                " "
            } else if open {
                "▾"
            } else {
                "▸"
            };
            if ui
                .add_enabled_ui(expandable, |ui| {
                    let h = ui.spacing().interact_size.y;
                    ui.add_sized([14.0, h], egui::Button::new(arrow).frame(false))
                })
                .inner
                .clicked()
            {
                self.sitemap_toggle(n);
            }
            if n.path.is_empty() {
                let (c, tip) = match self.host_scope(&n.host, port) {
                    HostScope::Done(a) => (layer_color(&a), a.summary()),
                    HostScope::Checking => (Color32::GRAY, "checking scope…".into()),
                    HostScope::Failed(e) => (AMBER, e),
                };
                ui.label(RichText::new("●").color(c)).on_hover_text(tip);
            }
            let selected = self.sitemap.selected.as_ref() == Some(&k);
            let mut text = RichText::new(&n.name).font(crate::fonts::code(13.0));
            if n.path.is_empty() {
                text = text.strong();
            }
            let r = ui.selectable_label(selected, text).on_hover_text(&n.query);
            if self.sitemap.reveal.as_ref() == Some(&k) {
                self.sitemap.reveal = None;
                r.scroll_to_me(None);
            }
            if r.clicked() {
                self.sitemap_select(n);
            }
            if r.double_clicked() && expandable {
                self.sitemap_toggle(n);
            }
            ui.label(RichText::new(n.flows.to_string()).weak());
            ui.label(RichText::new(n.methods.join(",")).small());
            for (c, v) in classes(n) {
                ui.label(
                    RichText::new(format!("{c} {v}"))
                        .small()
                        .color(class_color(c)),
                );
            }
            r
        });
        let host = n.host.clone();
        let query = n.query.clone();
        row.inner.context_menu(|ui| {
            if ui.button("Show flows").clicked() {
                self.sitemap_select(n);
                ui.close();
            }
            if ui.button("Show in History").clicked() {
                self.sitemap_select(n);
                self.filter_input = self.sitemap.flow_filter.clone();
                self.view = View::History;
                ui.close();
            }
            if ui.button("Copy query").clicked() {
                ui.ctx().copy_text(query.clone());
                ui.close();
            }
            if ui
                .button("Send to Intruder")
                .on_hover_text("Load the newest request under this node into Intruder")
                .clicked()
            {
                self.fuzz_query(self.node_query(&query));
                ui.close();
            }
            if self.modules.has_action("templates.run") && ui.button("Run templates…").clicked() {
                self.open_templates(n);
                ui.close();
            }
            if self.modules.has_action("active.scan_node") && ui.button("Active scan…").clicked()
            {
                self.open_active_subtree(&n.host, &n.path);
                ui.close();
            }
            if self.modules.has_action("smuggle.scan_node")
                && ui
                    .button("Smuggle scan…")
                    .on_hover_text("Test this subtree for HTTP request smuggling (intrusive)")
                    .clicked()
            {
                self.open_smuggle_subtree(&n.host, &n.path);
                ui.close();
            }
            if self.modules.has_action("dom.scan_node")
                && ui
                    .button("DOM scan…")
                    .on_hover_text("Scan this URL for DOM XSS and open redirection in a browser")
                    .clicked()
            {
                self.open_dom_url(node_url(n));
                ui.close();
            }
            if self.modules.has_action("upload.scan_node")
                && ui
                    .button("Upload scan…")
                    .on_hover_text(
                        "Test the file-upload requests under this subtree (filter bypass, \
                         traversal, OAST-confirmed execution); intrusive",
                    )
                    .clicked()
            {
                self.open_upload_subtree(&n.host, &n.path);
                ui.close();
            }
            if self.modules.has_action("mine.node") && ui.button("Mine params…").clicked() {
                self.open_mine_subtree(&n.host, &n.path);
                ui.close();
            }
            if self.modules.has_action("auth.send_node")
                && ui
                    .button("Auth workbench…")
                    .on_hover_text("Prefill a redirect-URI scan with this URL")
                    .clicked()
            {
                self.open_auth_url(node_url(n));
                ui.close();
            }
            if self.modules.has_action("jsminer.node")
                && ui
                    .button("JS Miner…")
                    .on_hover_text("The scripts JS Miner analysed under this node")
                    .clicked()
            {
                self.open_js_node(&n.host, &n.path);
                ui.close();
            }
            if ui
                .button("Find references")
                .on_hover_text("Search the captured responses for links to this node and below")
                .clicked()
            {
                self.search_references(&node_url(n));
                ui.close();
            }
            if ui.button("Crawl from here…").clicked() {
                self.crawl_from(node_url(n));
                ui.close();
            }
            self.workflow_run_submenu(ui, super::workflow_menu::Target::Endpoint(node_url(n)));
            if !self.modules.ext_actions("site_node").is_empty() {
                let params = serde_json::json!({
                    "node": { "host": n.host, "path": n.path, "query": n.query }
                });
                self.ext_action_items(ui, "site_node", &params);
            }
            ui.separator();
            self.scope_menu(ui, &host, port);
        });
    }

    fn children_rows(&mut self, ui: &mut egui::Ui, k: &NodeKey, depth: usize) {
        let Some(nodes) = self.sitemap.children.get(k).cloned() else {
            ui.horizontal(|ui| {
                ui.add_space(depth as f32 * 16.0 + 20.0);
                ui.label(RichText::new("loading…").weak());
            });
            return;
        };
        for n in &nodes {
            self.node_row(ui, n, depth);
            let nk = key(n);
            if n.has_children && self.sitemap.expanded.contains(&nk) {
                self.children_rows(ui, &nk, depth + 1);
            }
        }
        if self.sitemap.more.contains(k) {
            ui.horizontal(|ui| {
                ui.add_space(depth as f32 * 16.0 + 20.0);
                ui.label(
                    RichText::new(format!(
                        "only the first {CHILDREN} shown: narrow with the filter"
                    ))
                    .color(AMBER),
                );
            });
        }
    }

    pub(super) fn sitemap_view(&mut self, ui: &mut egui::Ui) {
        let (hosts, hidden, checking) = self.sitemap_shown_hosts();
        ui.horizontal(|ui| {
            ui.label("Filter");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.sitemap.filter)
                    .id_salt("sitemap-filter")
                    .desired_width(crate::panes::z(360.0))
                    .font(crate::fonts::code(13.0))
                    .hint_text("method:POST, status>=400, NOT host:*.google.com"),
            );
            self.filter_button(ui, crate::history_filter::Target::SiteMap);
            if (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                || ui.button("Apply").clicked()
            {
                self.sitemap_apply();
            }
            if ui.button("Refresh").clicked() {
                self.sitemap_reload();
            }
            if ui.button("Collapse all").clicked() {
                self.sitemap.expanded.clear();
            }
            if ui
                .checkbox(&mut self.config.sitemap_in_scope_only, "Hide out of scope")
                .on_hover_text(
                    "Show only hosts in the working scope (checked per host and its first \
                     port; path rules are not applied to the tree)",
                )
                .changed()
            {
                self.save_config();
                self.sitemap_refresh_flow_query();
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "{} hosts{}{}",
                    self.sitemap.hosts.len(),
                    if hidden > 0 {
                        if checking > 0 {
                            format!(" · {checking} checking scope…")
                        } else {
                            format!(" · {hidden} out of scope hidden")
                        }
                    } else {
                        String::new()
                    },
                    if self.sitemap.window_limited {
                        " · newest 100000 flows counted"
                    } else {
                        ""
                    }
                ))
                .weak(),
            );
        });
        if let Some(e) = &self.sitemap.error {
            ui.label(RichText::new(e.to_string()).color(RED));
        }
        crate::panes::Pane::left("sitemap-tree")
            .resizable(true)
            .default_size(520.0)
            .min_size(240.0)
            .show(ui, |ui| {
                // Up, Down, Page Up, Page Down, Home and End move the
                // selected node through the rows as drawn.
                let rows = self.sitemap_rows(&hosts);
                let selected = self.sitemap.selected.clone();
                let keys = crate::nav::ListNav::begin(
                    ui,
                    0..rows.len(),
                    selected.and_then(|s| rows.iter().position(|n| key(n) == s)),
                );
                if let Some(n) = keys.pick.and_then(|i| rows.get(i)) {
                    self.sitemap.reveal = Some(key(n));
                    self.sitemap_select(n);
                }
                egui::ScrollArea::both()
                    .id_salt("sitemap-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        self.sitemap_density(ui);
                        if hosts.is_empty() && hidden > 0 {
                            ui.label(
                                RichText::new(if checking > 0 {
                                    "Checking scope…"
                                } else {
                                    "Every host is out of scope: untick Hide out of scope."
                                })
                                .weak(),
                            );
                        } else if hosts.is_empty() {
                            ui.label(
                                RichText::new(if self.sitemap.loaded {
                                    "No flows match. Browse through the proxy, or change the filter."
                                } else {
                                    "Loading…"
                                })
                                .weak(),
                            );
                        }
                        for h in &hosts {
                            self.node_row(ui, h, 0);
                            let k = key(h);
                            if self.sitemap.expanded.contains(&k) {
                                self.children_rows(ui, &k, 1);
                            }
                        }
                        if let Some(next) = self.sitemap.hosts_next.clone()
                            && ui.button("More hosts…").clicked()
                        {
                            self.sitemap_request(None, String::new(), Some(next));
                        }
                    });
            });
        // The selected node: its scope and its flows.
        if let Some((host, path)) = self.sitemap.selected.clone() {
            let port = self
                .sitemap
                .hosts
                .iter()
                .find(|h| h.host == host)
                .and_then(|h| h.ports.first())
                .map_or(443, |p| *p as u16);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{host}{}",
                        if path.is_empty() { "" } else { &path }
                    ))
                    .strong()
                    .monospace(),
                );
                if ui.button("Open in History").clicked() {
                    self.filter_input = self.sitemap.flow_filter.clone();
                    self.view = View::History;
                }
                if !self.sitemap.row_filter.is_empty() {
                    ui.label(
                        RichText::new(format!("and {}", self.sitemap.row_filter))
                            .monospace()
                            .weak(),
                    )
                    .on_hover_text("Added with a row's Filter menu");
                    if ui
                        .small_button("Clear filter")
                        .on_hover_text("Show every flow of this node again")
                        .clicked()
                    {
                        self.sitemap_clear_row_filter();
                    }
                }
                if ui
                    .button("Send to Intruder")
                    .on_hover_text("Load the newest request under this node into Intruder")
                    .clicked()
                    && let Some(q) = self.sitemap.node(&host, &path).map(|n| n.query.clone())
                {
                    self.fuzz_query(self.node_query(&q));
                }
                if self.modules.has_action("templates.run") && ui.button("Run templates…").clicked()
                {
                    let node = self
                        .sitemap
                        .hosts
                        .iter()
                        .find(|h| h.host == host)
                        .cloned()
                        .map(|mut n| {
                            n.path = path.clone();
                            n
                        });
                    if let Some(n) = node {
                        self.open_templates(&n);
                    }
                }
                if self.modules.has_action("active.scan_node")
                    && ui
                        .button("Active scan…")
                        .on_hover_text(
                            "Run the active-scan rules over this subtree's recorded requests",
                        )
                        .clicked()
                {
                    self.open_active_subtree(&host, &path);
                }
                if self.modules.has_action("smuggle.scan_node")
                    && ui
                        .button("Smuggle scan…")
                        .on_hover_text("Test this subtree for HTTP request smuggling (intrusive)")
                        .clicked()
                {
                    self.open_smuggle_subtree(&host, &path);
                }
                if self.modules.has_action("mine.node")
                    && ui
                        .button("Mine params…")
                        .on_hover_text(
                            "Param Miner: find hidden inputs across this subtree's requests",
                        )
                        .clicked()
                {
                    self.open_mine_subtree(&host, &path);
                }
                let node = self
                    .sitemap
                    .hosts
                    .iter()
                    .find(|h| h.host == host)
                    .cloned()
                    .map(|mut n| {
                        n.path = path.clone();
                        n
                    });
                if self.modules.has_action("auth.send_node")
                    && ui
                        .button("Auth workbench…")
                        .on_hover_text("Prefill a redirect-URI scan with this URL")
                        .clicked()
                    && let Some(n) = node.clone()
                {
                    self.open_auth_url(node_url(&n));
                }
                if self.modules.has_action("dom.scan_node")
                    && ui
                        .button("DOM scan…")
                        .on_hover_text(
                            "Scan this URL for DOM XSS and open redirection in a browser",
                        )
                        .clicked()
                    && let Some(n) = node.clone()
                {
                    self.open_dom_url(node_url(&n));
                }
                if self.modules.has_action("upload.scan_node")
                    && ui
                        .button("Upload scan…")
                        .on_hover_text(
                            "Test the file-upload requests under this subtree (intrusive)",
                        )
                        .clicked()
                {
                    self.open_upload_subtree(&host, &path);
                }
                if self.modules.has_action("jsminer.node")
                    && ui
                        .button("JS Miner…")
                        .on_hover_text("The scripts JS Miner analysed under this node")
                        .clicked()
                    && let Some(n) = node.clone()
                {
                    self.open_js_node(&n.host, &n.path);
                }
                if let Some(n) = node
                    && ui
                        .button("Crawl from here…")
                        .on_hover_text("Open the Crawler with this node as the seed")
                        .clicked()
                {
                    self.crawl_from(node_url(&n));
                }
            });
            self.scope_actions(ui, &host, port);
        } else {
            ui.label(RichText::new("Select a node to see its flows.").weak());
        }
        crate::panes::Pane::bottom("flow-detail")
            .resizable(true)
            .default_size(330.0)
            .min_size(120.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.flow_detail(ui)
            });
        // The flows of the selected node take the keys when the pointer
        // is over them (or the pane around them).
        if let Some(nav) = crate::nav::take(ui, ui.available_rect_before_wrap()) {
            self.history_nav(nav);
        }
        crate::panes::rest(ui, "flow-detail", true, |ui| self.flow_table(ui));
        self.templates_dialog(ui.ctx());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history_filter::{HistoryFilter, Target};
    use oxytalon_store::query::Query;

    #[test]
    fn flow_query_keeps_status_and_hides_out_of_scope() {
        let mut f = HistoryFilter::default();
        f.status[2] = false; // 4xx off
        let applied = crate::history_filter::combine("", &f.query_for(Target::SiteMap).unwrap());
        let q = sitemap_flow_query(&applied, Some("host:\"acme.test\""), "", true);
        assert!(q.contains("status!=400-499"), "{q}");
        assert!(q.ends_with(r#"AND NOT error~"out of scope""#), "{q}");
        assert!(Query::parse(&q).unwrap().is_exact(), "{q}");
        assert_eq!(
            sitemap_flow_query("", None, "", true),
            r#"NOT error~"out of scope""#
        );
        assert_eq!(sitemap_flow_query("", None, "", false), "");
    }

    #[test]
    fn a_row_filter_stays_on_top_of_the_node_query() {
        let q = sitemap_flow_query(
            "status!=400-499",
            Some("host:\"acme.test\""),
            "method=POST",
            true,
        );
        assert!(q.contains("host:\"acme.test\""), "{q}");
        assert!(q.contains("(method=POST)"), "{q}");
        assert!(q.ends_with(r#"AND NOT error~"out of scope""#), "{q}");
        assert!(Query::parse(&q).unwrap().is_exact(), "{q}");
        assert_eq!(
            sitemap_flow_query("", None, "method=POST", false),
            "(method=POST)"
        );
    }
}
