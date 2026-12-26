//! The JS Miner view (module `jsminer`): the scripts, inline pages, source
//! maps and map sources the daemon analysed, what it found in each one
//! (endpoints, parameters, hosts, GraphQL operations, secrets, source maps,
//! weaknesses, scripts loaded later), an on-demand analysis of one flow, and
//! the jobs that fetch source maps and the scripts a site loads later. The daemon does the analysis; this view only asks and shows.

use eframe::egui::{self, RichText};
use oxytalon_api::pb;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AMBER, App, View};
use crate::client::{ApiError, JsKind, Reply};

/// Asset kinds as the daemon names them ("" = any).
const ASSET_KINDS: [&str; 5] = ["", "script", "inline", "map", "source"];
/// Source-map states ("" = any).
const MAP_STATES: [&str; 7] = [
    "",
    "none",
    "referenced",
    "inline",
    "captured",
    "fetched",
    "missing",
];
/// Item kinds ("" = any).
const ITEM_KINDS: [&str; 9] = [
    "",
    "endpoint",
    "param",
    "host",
    "graphql",
    "secret",
    "sourcemap",
    "weakness",
    "chunk",
];
/// Rows asked for per page.
const PAGE: usize = 200;

/// One analysed asset, as `ListJsAssets` returns it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct JsAsset {
    pub hash: String,
    pub kind: String,
    pub url: String,
    pub host: String,
    pub size: i64,
    pub truncated: bool,
    pub notes: Vec<String>,
    pub first_flow: Option<i64>,
    pub last_flow: Option<i64>,
    pub flows: i64,
    pub map_url: Option<String>,
    pub map_state: String,
    pub parent: Option<String>,
    pub items: i64,
}

/// One item, as `ListJsItems` returns it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct JsItem {
    pub id: i64,
    pub asset: String,
    pub asset_url: String,
    pub host: String,
    pub kind: String,
    pub value: String,
    pub line: i64,
    pub col: i64,
    pub snippet: String,
}

/// `GetJsAsset`'s reply.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct AssetDetail {
    pub asset: JsAsset,
    pub flows: Vec<i64>,
    pub items_by_kind: serde_json::Map<String, Value>,
    pub derived: Vec<JsAsset>,
}

#[derive(Default)]
pub struct JsUi {
    loaded: bool,
    // Asset filters.
    host: String,
    kind: usize,
    map_state: usize,
    contains: String,
    assets: Vec<JsAsset>,
    total_assets: i64,
    total_items: i64,
    /// The asset shown on the right (its hash).
    selected: Option<String>,
    detail: Option<AssetDetail>,
    // Item filters.
    item_kind: usize,
    item_contains: String,
    items: Vec<JsItem>,
    next_after: Option<i64>,
    /// An on-demand analysis of a flow (`AnalyzeJs`) not yet mined.
    analysis: Option<Value>,
    error: Option<String>,
    // Source-map fetch.
    fetch_guess: bool,
    fetch_busy: bool,
    fetch_plan: Option<Result<pb::Job, String>>,
    // Fetch of the scripts a site loads later.
    chunks_retry: bool,
    chunks_once: bool,
}

fn opt(s: &str) -> Option<&str> {
    let s = s.trim();
    (!s.is_empty()).then_some(s)
}

impl JsUi {
    /// The `ListJsAssets` request for the filters.
    pub(crate) fn assets_request(&self) -> Value {
        json!({
            "host": opt(&self.host),
            "kind": opt(ASSET_KINDS[self.kind]),
            "map_state": opt(MAP_STATES[self.map_state]),
            "contains": opt(&self.contains),
            "limit": PAGE,
        })
    }

    /// The `ListJsItems` request: the selected asset's items, or every
    /// asset's when none is selected; `after` pages on.
    pub(crate) fn items_request(&self, after: Option<i64>) -> Value {
        json!({
            "asset": self.selected,
            "kind": opt(ITEM_KINDS[self.item_kind]),
            "host": if self.selected.is_none() { opt(&self.host) } else { None },
            "contains": opt(&self.item_contains),
            "after": after,
            "limit": PAGE,
        })
    }

    /// The source-map fetch request: the selected asset, or every script
    /// with a referenced map (on the host filter, when set).
    pub(crate) fn fetch_request(&self, dry_run: bool) -> pb::StartJsMapFetchRequest {
        pb::StartJsMapFetchRequest {
            assets: self.selected.iter().cloned().collect(),
            host: if self.selected.is_none() {
                opt(&self.host).map(str::to_string)
            } else {
                None
            },
            guess: self.fetch_guess,
            dry_run,
            ..Default::default()
        }
    }

    /// The request for the scripts loaded later: those the selected asset
    /// names, or every script does (on the host filter, when set).
    pub(crate) fn chunks_request(&self, dry_run: bool) -> pb::StartJsChunkFetchRequest {
        pb::StartJsChunkFetchRequest {
            assets: self.selected.iter().cloned().collect(),
            host: if self.selected.is_none() {
                opt(&self.host).map(str::to_string)
            } else {
                None
            },
            retry: self.chunks_retry,
            follow: Some(!self.chunks_once),
            dry_run,
            ..Default::default()
        }
    }
}

/// Parse `ListJsAssets`'s reply: the assets and the totals.
pub(crate) fn parse_assets(v: &Value) -> (Vec<JsAsset>, i64, i64) {
    let assets = v
        .get("assets")
        .cloned()
        .and_then(|a| serde_json::from_value(a).ok())
        .unwrap_or_default();
    let n = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(0);
    (assets, n("total_assets"), n("total_items"))
}

/// Parse `ListJsItems`'s reply: the items and the id to page on from.
pub(crate) fn parse_items(v: &Value) -> (Vec<JsItem>, Option<i64>) {
    let items = v
        .get("items")
        .cloned()
        .and_then(|a| serde_json::from_value(a).ok())
        .unwrap_or_default();
    (items, v.get("next_after").and_then(Value::as_i64))
}

pub(super) fn cut(s: &str, n: usize) -> String {
    let s = s.replace(['\n', '\r'], " ");
    if s.chars().count() <= n {
        s
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push('…');
        t
    }
}

pub(super) fn size_text(n: i64) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MiB", n as f64 / (1 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn combo(ui: &mut egui::Ui, id: &str, label: &str, opts: &[&str], sel: &mut usize) -> bool {
    let before = *sel;
    ui.label(label);
    egui::ComboBox::from_id_salt(id)
        .selected_text(if opts[*sel].is_empty() {
            "any"
        } else {
            opts[*sel]
        })
        .show_ui(ui, |ui| {
            for (i, o) in opts.iter().enumerate() {
                ui.selectable_value(sel, i, if o.is_empty() { "any" } else { o });
            }
        });
    *sel != before
}

impl App {
    pub(super) fn jsminer_view(&mut self, ui: &mut egui::Ui) {
        if self.unpack.is_some() {
            self.unpack_view(ui);
            return;
        }
        if !self.js.loaded && self.backend.is_connected() {
            self.reload_js();
        }
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            ui.heading("JS Miner");
            if ui.button("Refresh").clicked() {
                reload = true;
            }
            ui.label(
                RichText::new(format!(
                    "{} asset(s), {} item(s)",
                    self.js.total_assets, self.js.total_items
                ))
                .weak(),
            );
            ui.separator();
            ui.label("Host");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.js.host)
                        .desired_width(crate::panes::z(140.0)),
                )
                .lost_focus();
            reload |= combo(ui, "js-kind", "Kind", &ASSET_KINDS, &mut self.js.kind);
            reload |= combo(ui, "js-map", "Map", &MAP_STATES, &mut self.js.map_state);
            ui.label("URL");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.js.contains)
                        .desired_width(crate::panes::z(160.0)),
                )
                .lost_focus();
        });
        ui.label(
            RichText::new(
                "Scripts, inline pages and source maps from in-scope proxied traffic, each \
                 analysed once. Values are shown whole here; findings and reports redact \
                 secrets.",
            )
            .weak(),
        );
        if let Some(e) = &self.js.error {
            ui.colored_label(AMBER, e);
        }
        ui.separator();
        if reload {
            self.reload_js();
        }
        crate::panes::Pane::left("js-assets")
            .resizable(true)
            .default_size(520.0)
            .min_size(280.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.js_assets_table(ui);
            });
        egui::ScrollArea::vertical()
            .id_salt("js-right")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.js.analysis.is_some() {
                    self.js_analysis_panel(ui);
                    ui.separator();
                }
                self.js_detail(ui);
                self.js_fetch_panel(ui);
                ui.separator();
                self.js_items_table(ui);
            });
    }

    fn reload_js(&mut self) {
        self.js.loaded = true;
        self.js.error = None;
        self.backend
            .js_json(JsKind::Assets, self.js.assets_request());
        self.reload_js_items();
        if let Some(h) = self.js.selected.clone() {
            self.backend
                .js_json(JsKind::Asset, json!({ "hash": h, "flows": 50 }));
        }
    }

    fn reload_js_items(&mut self) {
        self.backend
            .js_json(JsKind::Items, self.js.items_request(None));
    }

    pub(super) fn select_js_asset(&mut self, hash: Option<String>) {
        self.js.selected = hash.clone();
        self.js.detail = None;
        self.js.fetch_plan = None;
        self.js.items.clear();
        self.js.next_after = None;
        if let Some(h) = hash {
            self.backend
                .js_json(JsKind::Asset, json!({ "hash": h, "flows": 50 }));
        }
        self.reload_js_items();
    }

    fn js_assets_table(&mut self, ui: &mut egui::Ui) {
        if self.js.assets.is_empty() {
            ui.label(
                RichText::new("No JavaScript analysed yet. Browse the target through the proxy.")
                    .weak(),
            );
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            0..self.js.assets.len(),
            self.js
                .assets
                .iter()
                .position(|a| self.js.selected.as_deref() == Some(a.hash.as_str())),
        );
        let mut pick: Option<String> = keys.pick.map(|i| self.js.assets[i].hash.clone());
        egui::ScrollArea::both()
            .id_salt("js-assets")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("js-assets-grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["Kind", "URL", "Size", "Items", "Map"] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for (i, a) in self.js.assets.iter().enumerate() {
                            let on = self.js.selected.as_deref() == Some(a.hash.as_str());
                            ui.label(RichText::new(&a.kind).small());
                            let r = ui
                                .selectable_label(
                                    on,
                                    RichText::new(cut(&a.url, 80)).monospace().small(),
                                )
                                .on_hover_text(format!("{}\nsha256 {}", a.url, a.hash));
                            keys.row(i, &r);
                            if r.clicked() {
                                pick = Some(a.hash.clone());
                            }
                            ui.label(RichText::new(size_text(a.size)).small());
                            ui.label(RichText::new(a.items.to_string()).small());
                            ui.label(RichText::new(&a.map_state).small());
                            ui.end_row();
                        }
                    });
            });
        if let Some(h) = pick {
            self.select_js_asset(Some(h));
        }
    }

    fn js_detail(&mut self, ui: &mut egui::Ui) {
        let Some(sel) = self.js.selected.clone() else {
            ui.label(
                RichText::new("Items of every asset. Pick an asset on the left for its own.")
                    .weak(),
            );
            return;
        };
        let mut open_flow = None;
        let mut pick = None;
        let mut clear = false;
        let mut unpack = None;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Asset").strong());
            ui.label(RichText::new(&sel[..sel.len().min(16)]).monospace());
            if ui.button("All assets").clicked() {
                clear = true;
            }
            // Maps, and what came out of another asset, are not responses
            // with a script.
            let script = self.js.detail.as_ref().filter(|d| {
                d.asset.parent.is_none() && matches!(d.asset.kind.as_str(), "script" | "inline")
            });
            if let Some(flow) = script.and_then(|d| d.flows.first())
                && ui
                    .button("Unpack")
                    .on_hover_text(
                        "Split the bundle into its modules and decode the strings of \
                         obfuscated code",
                    )
                    .clicked()
            {
                unpack = Some(*flow);
            }
        });
        if let Some(flow) = unpack {
            self.unpack_flow(flow);
            return;
        }
        match &self.js.detail {
            None => {
                ui.label(RichText::new("loading…").weak());
            }
            Some(d) => {
                let a = &d.asset;
                egui::Grid::new("js-detail-grid")
                    .num_columns(2)
                    .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        ui.label("URL");
                        ui.label(RichText::new(&a.url).monospace());
                        ui.end_row();
                        ui.label("Kind");
                        ui.label(format!(
                            "{}, {}{}",
                            a.kind,
                            size_text(a.size),
                            if a.truncated {
                                " (analysed in part)"
                            } else {
                                ""
                            }
                        ));
                        ui.end_row();
                        ui.label("Source map");
                        ui.label(match &a.map_url {
                            Some(u) => format!("{} ({u})", a.map_state),
                            None => a.map_state.clone(),
                        });
                        ui.end_row();
                        if let Some(p) = &a.parent {
                            ui.label("From");
                            if ui
                                .link(RichText::new(&p[..p.len().min(16)]).monospace())
                                .clicked()
                            {
                                pick = Some(p.clone());
                            }
                            ui.end_row();
                        }
                        ui.label("Found");
                        let kinds: Vec<String> = d
                            .items_by_kind
                            .iter()
                            .map(|(k, n)| format!("{k} {n}"))
                            .collect();
                        ui.label(if kinds.is_empty() {
                            "nothing".to_string()
                        } else {
                            kinds.join(", ")
                        });
                        ui.end_row();
                        ui.label("Flows");
                        ui.horizontal_wrapped(|ui| {
                            for f in &d.flows {
                                if ui
                                    .link(format!("#{f}"))
                                    .on_hover_text("Show in History")
                                    .clicked()
                                {
                                    open_flow = Some(*f);
                                }
                            }
                            if (d.flows.len() as i64) < a.flows {
                                ui.label(RichText::new(format!("of {}", a.flows)).weak());
                            }
                        });
                        ui.end_row();
                        if !a.notes.is_empty() {
                            ui.label("Notes");
                            ui.label(RichText::new(a.notes.join("; ")).weak());
                            ui.end_row();
                        }
                    });
                if !d.derived.is_empty() {
                    ui.label(RichText::new("Derived assets").strong());
                    for c in &d.derived {
                        if ui
                            .link(format!("{} {}", c.kind, cut(&c.url, 90)))
                            .on_hover_text(&c.hash)
                            .clicked()
                        {
                            pick = Some(c.hash.clone());
                        }
                    }
                }
            }
        }
        if clear {
            self.select_js_asset(None);
        } else if let Some(h) = pick {
            self.select_js_asset(Some(h));
        }
        if let Some(id) = open_flow {
            self.open_in_history(id);
        }
    }

    /// The fetch jobs: preview, then start `js_map_fetch` (source maps) or
    /// `js_chunk_fetch` (scripts loaded later).
    fn js_fetch_panel(&mut self, ui: &mut egui::Ui) {
        let (target, chunks) = match &self.js.detail {
            Some(d) if self.js.selected.is_some() => {
                if !matches!(d.asset.kind.as_str(), "script" | "inline") {
                    return;
                }
                (
                    "this asset's source map",
                    "the scripts this asset loads later",
                )
            }
            _ if self.js.selected.is_some() => return,
            _ => (
                "every referenced source map (on the host filter, when set)",
                "every script the site loads later (on the host filter, when set)",
            ),
        };
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Fetch").strong());
            ui.label(target);
            ui.checkbox(&mut self.js.fetch_guess, "guess .map")
                .on_hover_text("Also try the script's URL with .map added when it names no map");
            let busy = self.js.fetch_busy;
            if ui
                .add_enabled(!busy, egui::Button::new("Preview"))
                .on_hover_text("List the map URLs the job would ask for; nothing is sent")
                .clicked()
            {
                self.js.fetch_busy = true;
                self.backend.js_map_fetch(self.js.fetch_request(true));
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Fetch maps"))
                .on_hover_text(
                    "Start a job that sends one GET per map URL through the scope check; \
                     fetched maps and their sources are analysed",
                )
                .clicked()
            {
                self.js.fetch_busy = true;
                self.backend.js_map_fetch(self.js.fetch_request(false));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Fetch").strong());
            ui.label(chunks).on_hover_text(
                "Bundlers split a site's code into files that load only when a page needs \
                 them. The captured scripts name them all, those of pages you never \
                 opened included.",
            );
            let mut follow = !self.js.chunks_once;
            ui.checkbox(&mut follow, "go on with what they name")
                .on_hover_text("Also fetch the scripts that the fetched ones name");
            self.js.chunks_once = !follow;
            ui.checkbox(&mut self.js.chunks_retry, "ask again")
                .on_hover_text("Also ask for URLs that were answered before without a script");
            let busy = self.js.fetch_busy;
            if ui
                .add_enabled(!busy, egui::Button::new("Preview scripts"))
                .on_hover_text("List the script URLs the job would ask for; nothing is sent")
                .clicked()
            {
                self.js.fetch_busy = true;
                self.backend.js_chunk_fetch(self.js.chunks_request(true));
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Fetch scripts"))
                .on_hover_text(
                    "Start a job that sends one GET per script URL through the scope check; \
                     fetched scripts are analysed like captured ones",
                )
                .clicked()
            {
                self.js.fetch_busy = true;
                self.backend.js_chunk_fetch(self.js.chunks_request(false));
            }
        });
        if let Some(plan) = &self.js.fetch_plan {
            match plan {
                Ok(j) => {
                    let what = if j.kind == "js_chunk_fetch" {
                        "script"
                    } else {
                        "map"
                    };
                    ui.colored_label(
                        AMBER,
                        format!("preview: {} {what} URL(s) to fetch", j.total),
                    );
                    if let Ok(v) = serde_json::from_str::<Value>(&j.config_json)
                        && let Some(urls) = v.get("urls").and_then(Value::as_array)
                    {
                        for u in urls.iter().filter_map(Value::as_str) {
                            ui.label(RichText::new(u).monospace().small());
                        }
                    }
                }
                Err(e) => {
                    ui.colored_label(AMBER, e);
                }
            }
        }
    }

    fn js_items_table(&mut self, ui: &mut egui::Ui) {
        let mut reload = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Items").strong());
            reload |= combo(
                ui,
                "js-item-kind",
                "Kind",
                &ITEM_KINDS,
                &mut self.js.item_kind,
            );
            ui.label("Value");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.js.item_contains)
                        .desired_width(crate::panes::z(160.0)),
                )
                .lost_focus();
            if ui
                .button("Copy values")
                .on_hover_text("The distinct values shown, one per line (a wordlist)")
                .clicked()
            {
                let mut v: Vec<&str> = self.js.items.iter().map(|i| i.value.as_str()).collect();
                v.sort_unstable();
                v.dedup();
                ui.ctx().copy_text(v.join("\n"));
            }
        });
        if reload {
            self.js.items.clear();
            self.js.next_after = None;
            self.reload_js_items();
        }
        if self.js.items.is_empty() {
            ui.label(RichText::new("No items.").weak());
            return;
        }
        let all = self.js.selected.is_none();
        let mut pick = None;
        egui::Grid::new("js-items-grid")
            .num_columns(if all { 4 } else { 3 })
            .striped(true)
            .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                ui.label(RichText::new("Kind").strong().small());
                ui.label(RichText::new("Value").strong().small());
                ui.label(RichText::new("Line").strong().small());
                if all {
                    ui.label(RichText::new("Asset").strong().small());
                }
                ui.end_row();
                for it in &self.js.items {
                    ui.label(RichText::new(&it.kind).small());
                    let r = ui
                        .add(
                            egui::Label::new(RichText::new(cut(&it.value, 100)).monospace())
                                .sense(egui::Sense::click()),
                        )
                        .on_hover_text(format!("{}\n\n{}\n(click to copy)", it.value, it.snippet));
                    if r.clicked() {
                        ui.ctx().copy_text(it.value.clone());
                    }
                    ui.label(RichText::new(format!("{}:{}", it.line, it.col)).small());
                    if all
                        && ui
                            .link(RichText::new(cut(&it.asset_url, 60)).small())
                            .on_hover_text(&it.asset)
                            .clicked()
                    {
                        pick = Some(it.asset.clone());
                    }
                    ui.end_row();
                }
            });
        if let Some(after) = self.js.next_after
            && ui.button("More").clicked()
        {
            self.backend
                .js_json(JsKind::MoreItems, self.js.items_request(Some(after)));
        }
        if let Some(h) = pick {
            self.select_js_asset(Some(h));
        }
    }

    /// An on-demand analysis (`AnalyzeJs`) of a flow not yet mined.
    fn js_analysis_panel(&mut self, ui: &mut egui::Ui) {
        let Some(v) = &self.js.analysis else { return };
        let mut close = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Analysis").strong());
            ui.label(
                RichText::new(format!(
                    "{} {} ({}), not stored",
                    v.get("kind").and_then(Value::as_str).unwrap_or(""),
                    v.get("url").and_then(Value::as_str).unwrap_or(""),
                    size_text(v.get("size").and_then(Value::as_i64).unwrap_or(0)),
                ))
                .monospace(),
            );
            if ui.button("Close").clicked() {
                close = true;
            }
        });
        let report = v.get("report").cloned().unwrap_or(Value::Null);
        if let Some(hints) = report.get("hints").and_then(Value::as_array)
            && !hints.is_empty()
        {
            ui.label(RichText::new("Issues").strong());
            for h in hints {
                let s = |k: &str| h.get(k).and_then(Value::as_str).unwrap_or("");
                ui.label(format!(
                    "{} [{}] {} (line {})",
                    s("severity"),
                    s("check"),
                    s("title"),
                    h.get("line").and_then(Value::as_i64).unwrap_or(0)
                ));
            }
        }
        let items = report.get("items").and_then(Value::as_array);
        egui::Grid::new("js-analysis-grid")
            .num_columns(3)
            .striped(true)
            .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                for it in items.into_iter().flatten() {
                    let s = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or("");
                    ui.label(RichText::new(s("kind")).small());
                    ui.label(RichText::new(cut(s("value"), 100)).monospace())
                        .on_hover_text(s("snippet"));
                    ui.label(
                        RichText::new(format!(
                            "{}:{}",
                            it.get("line").and_then(Value::as_i64).unwrap_or(0),
                            it.get("col").and_then(Value::as_i64).unwrap_or(0)
                        ))
                        .small(),
                    );
                    ui.end_row();
                }
            });
        if close {
            self.js.analysis = None;
        }
    }

    pub(super) fn jsminer_reply(&mut self, r: Reply) {
        match r {
            Reply::Js(kind, v) => {
                self.js.error = None;
                match kind {
                    JsKind::Assets => {
                        let (a, ta, ti) = parse_assets(&v);
                        self.js.assets = a;
                        self.js.total_assets = ta;
                        self.js.total_items = ti;
                    }
                    JsKind::Asset => {
                        if let Ok(d) = serde_json::from_value::<AssetDetail>(*v)
                            && self.js.selected.as_deref() == Some(d.asset.hash.as_str())
                        {
                            self.js.detail = Some(d);
                        }
                    }
                    JsKind::Items => {
                        let (items, next) = parse_items(&v);
                        self.js.items = items;
                        self.js.next_after = next;
                    }
                    JsKind::MoreItems => {
                        let (items, next) = parse_items(&v);
                        self.js.items.extend(items);
                        self.js.next_after = next;
                    }
                    JsKind::Analyze => {
                        // Mined already: show the stored asset; else the
                        // analysis itself.
                        let stored = v
                            .get("stored")
                            .and_then(|s| s.get("hash"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        self.view = View::JsMiner;
                        match stored {
                            Some(h) => {
                                self.js.analysis = None;
                                self.select_js_asset(Some(h));
                            }
                            None => self.js.analysis = Some(*v),
                        }
                    }
                }
            }
            Reply::JsMapFetch(j) | Reply::JsChunkFetch(j) => {
                self.js.fetch_busy = false;
                if j.state == "preview" {
                    self.js.fetch_plan = Some(Ok(*j));
                } else {
                    self.js.fetch_plan = None;
                    let what = if j.kind == "js_chunk_fetch" {
                        "script"
                    } else {
                        "source-map"
                    };
                    self.log
                        .info(format!("{what} fetch started as job #{}", j.id));
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            _ => {}
        }
    }

    /// A failed JS Miner call: shown in the view. Returns whether it
    /// handled `op`.
    pub(super) fn jsminer_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "StartJsMapFetch" | "StartJsChunkFetch" => {
                self.js.fetch_busy = false;
                self.js.fetch_plan = Some(Err(msg));
                true
            }
            "ListJsAssets" | "GetJsAsset" | "ListJsItems" | "AnalyzeJs" => {
                if op == "AnalyzeJs" {
                    self.view = View::JsMiner;
                }
                self.js.error = Some(msg);
                true
            }
            _ => false,
        }
    }

    /// Context action `jsminer.analyze_flow`: analyse a flow's response and
    /// show the stored asset (or the analysis, when it was not mined).
    pub(super) fn open_js_flow(&mut self, id: i64) {
        self.backend.js_json(JsKind::Analyze, json!({ "flow": id }));
    }

    /// Context action `jsminer.node`: the assets of a site-map node.
    pub(super) fn open_js_node(&mut self, host: &str, path: &str) {
        self.js.host = host.to_string();
        self.js.contains = if path == "/" {
            String::new()
        } else {
            path.to_string()
        };
        self.js.kind = 0;
        self.js.map_state = 0;
        self.js.selected = None;
        self.js.detail = None;
        self.js.analysis = None;
        self.view = View::JsMiner;
        self.reload_js();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_follow_the_filters() {
        let mut ui = JsUi {
            host: " example.com ".into(),
            kind: 1,
            ..Default::default()
        };
        let r = ui.assets_request();
        assert_eq!(r["host"], "example.com");
        assert_eq!(r["kind"], "script");
        assert!(r["map_state"].is_null());
        // No asset: every asset's items on the host filter.
        let i = ui.items_request(None);
        assert!(i["asset"].is_null());
        assert_eq!(i["host"], "example.com");
        ui.selected = Some("ab".repeat(32));
        ui.item_kind = 5;
        let i = ui.items_request(Some(7));
        assert_eq!(i["asset"], "ab".repeat(32));
        assert!(i["host"].is_null());
        assert_eq!(i["kind"], "secret");
        assert_eq!(i["after"], 7);
        let f = ui.fetch_request(true);
        assert_eq!(f.assets, vec!["ab".repeat(32)]);
        assert!(f.host.is_none() && f.dry_run);
        ui.selected = None;
        let f = ui.fetch_request(false);
        assert!(f.assets.is_empty());
        assert_eq!(f.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn scripts_loaded_later_are_asked_for_the_selected_asset_or_the_host() {
        let mut ui = JsUi {
            host: "example.com".into(),
            ..Default::default()
        };
        let c = ui.chunks_request(true);
        assert!(c.assets.is_empty() && c.dry_run && !c.retry);
        assert_eq!(c.host.as_deref(), Some("example.com"));
        assert_eq!(c.follow, Some(true));
        ui.selected = Some("ab".repeat(32));
        ui.chunks_once = true;
        ui.chunks_retry = true;
        let c = ui.chunks_request(false);
        assert_eq!(c.assets, vec!["ab".repeat(32)]);
        assert!(c.host.is_none() && c.retry && !c.dry_run);
        assert_eq!(c.follow, Some(false));
    }

    #[test]
    fn replies_parse() {
        let v = json!({
            "assets": [{"hash": "h", "kind": "script", "url": "https://a/app.js",
                        "size": 10, "map_state": "referenced", "items": 3, "extra_field": 1}],
            "total_assets": 1, "total_items": 3,
        });
        let (a, ta, ti) = parse_assets(&v);
        assert_eq!((a.len(), ta, ti), (1, 1, 3));
        assert_eq!(a[0].map_state, "referenced");
        let v = json!({"items": [{"id": 4, "kind": "endpoint", "value": "/api"}], "next_after": 4});
        let (i, next) = parse_items(&v);
        assert_eq!(i[0].value, "/api");
        assert_eq!(next, Some(4));
        assert_eq!(size_text(2048), "2.0 KiB");
        assert_eq!(cut("abcdef", 3), "abc…");
    }
}
