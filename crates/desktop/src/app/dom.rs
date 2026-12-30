//! The DOM view and the "DOM scan…" dialog: scan page URLs for DOM-based
//! vulnerabilities (DOM XSS and client-side open redirection) in a headless
//! browser the daemon drives behind a private scope-checked listener. A target
//! URL comes from a History flow, a site-map node or the view's own entry. The
//! started scan shows in the Fuzzer's job list; its findings in Findings with
//! source "dom". Needs the `dom` module (which requires `crawl.browser`).

use egui::RichText;
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, DomKind, FlowPurpose, Reply};

pub struct DomDialog {
    /// The page URLs to scan (one per line in the editor).
    urls: String,
    max_pages: u64,
    per_page: u64,
    max_requests: u64,
    rate: f64,
    max_minutes: u64,
    /// The session profile to scan through, blank for none.
    session_profile: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

impl DomDialog {
    fn new(urls: String) -> Self {
        DomDialog {
            urls,
            max_pages: 50,
            per_page: 64,
            max_requests: 2000,
            rate: 10.0,
            max_minutes: 0,
            session_profile: String::new(),
            busy: false,
            plan: None,
        }
    }

    fn url_list(&self) -> Vec<String> {
        self.urls
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn request(&self, dry_run: bool) -> pb::StartDomScanRequest {
        pb::StartDomScanRequest {
            urls: self.url_list(),
            max_pages: self.max_pages,
            per_page: self.per_page,
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            nav_timeout_ms: 0,
            quiet_ms: 0,
            max_duration_ms: self.max_minutes * 60_000,
            dry_run,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Default)]
pub struct DomUi {
    dialog: Option<DomDialog>,
    /// The scan-entry URL box in the view.
    entry: String,
    /// The job id typed in to browse that scan's captured snapshots.
    job_input: String,
    /// The scan whose snapshots are loaded.
    job: Option<i64>,
    /// `DomShapes` reply: the structures grouped "1 structure, N pages".
    shapes: Option<Value>,
    /// The selected structure (a `shape_hash`), or None for every page.
    sel_shape: Option<String>,
    /// `DomSnapshots` reply: the pages of the selection.
    snapshots: Option<Value>,
    /// The selected page snapshot's id.
    sel_snapshot: Option<i64>,
    /// `DomSnapshot` reply: the selected snapshot and its tag-structure tree.
    snapshot: Option<Value>,
    /// Also fetch and show the serialized DOM of the selected page.
    show_dom: bool,
    busy: bool,
    error: Option<String>,
}

/// DOM text asked for at most (bytes) when `show_dom` is on.
const DOM_TEXT_CAP: u64 = 512 * 1024;

impl App {
    fn open_dom(&mut self, urls: String) {
        self.dom.dialog = Some(DomDialog::new(urls));
    }

    /// "DOM scan…" on a History flow: fetch it and use its request URL.
    pub(super) fn open_dom_flow(&mut self, id: i64) {
        self.backend
            .get_flow(id, 0, super::VIEW_BYTES, FlowPurpose::DomScan);
    }

    /// "DOM scan…" on a site-map node: scan the node URL.
    pub(super) fn open_dom_url(&mut self, url: String) {
        self.open_dom(url);
        self.view = View::Dom;
    }

    /// A flow fetched for a DOM scan: open the dialog on its request URL.
    pub(super) fn dom_from_flow(&mut self, f: pb::Flow) {
        match super::auth::request_url(&f) {
            Some(url) => self.open_dom_url(url),
            None => {
                self.log
                    .info(format!("flow #{} has no request line to scan", f.id));
                self.open_dom_url(String::new());
            }
        }
    }

    pub(super) fn dom_reply(&mut self, j: pb::Job) {
        let Some(d) = &mut self.dom.dialog else {
            return;
        };
        d.busy = false;
        if j.state == "preview" {
            d.plan = Some(Ok(j));
        } else {
            // Remember the scan so the DOM view can browse its snapshots later.
            self.dom.job_input = j.id.to_string();
            self.dom.dialog = None;
            self.fuzzer_reply(Reply::JobStarted(Box::new(j)));
            self.view = View::Fuzzer;
        }
    }

    /// Load a scan's captured structures (and then its pages).
    fn load_dom_job(&mut self, id: i64) {
        self.dom.job = Some(id);
        self.dom.shapes = None;
        self.dom.sel_shape = None;
        self.dom.snapshots = None;
        self.dom.sel_snapshot = None;
        self.dom.snapshot = None;
        self.dom.error = None;
        self.dom.busy = true;
        self.backend.dom_json(DomKind::Shapes, json!({ "job": id }));
        self.load_dom_snapshots();
    }

    /// Load the pages of the current scan, narrowed to the selected structure.
    fn load_dom_snapshots(&mut self) {
        let Some(job) = self.dom.job else {
            return;
        };
        let mut req = json!({ "job": job, "limit": 500 });
        if let Some(shape) = &self.dom.sel_shape {
            req["shape"] = json!(shape);
        }
        self.dom.busy = true;
        self.backend.dom_json(DomKind::Snapshots, req);
    }

    /// Fetch the selected page snapshot (its tree, and the DOM if asked).
    fn load_dom_snapshot(&mut self) {
        let Some(id) = self.dom.sel_snapshot else {
            return;
        };
        self.dom.busy = true;
        self.backend.dom_json(
            DomKind::Snapshot,
            json!({ "id": id, "dom": self.dom.show_dom, "max_dom": DOM_TEXT_CAP }),
        );
    }

    /// A DOM-scan read came back.
    pub(super) fn dom_read_reply(&mut self, kind: DomKind, v: Value) {
        self.dom.busy = false;
        self.dom.error = None;
        match kind {
            DomKind::Shapes => self.dom.shapes = Some(v),
            DomKind::Snapshots => self.dom.snapshots = Some(v),
            DomKind::Snapshot => self.dom.snapshot = Some(v),
        }
    }

    /// A failed DOM-scan read or start: shown in the dialog (start) or the
    /// view (reads).
    pub(super) fn dom_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        match op {
            "StartDomScan" => match &mut self.dom.dialog {
                Some(d) => {
                    d.busy = false;
                    d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                    true
                }
                None => false,
            },
            "DomShapes" | "DomSnapshots" | "DomSnapshot" => {
                self.dom.busy = false;
                self.dom.error = Some(format!("[{}] {}", err.code, err.message));
                true
            }
            _ => false,
        }
    }

    /// The "DOM scan" dialog, when open.
    pub(super) fn dom_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.dom.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("dom-scan")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(680.0));
            ui.heading("DOM security scan");
            ui.label(
                RichText::new(
                    "The daemon loads each page in a headless browser behind a private \
                     scope-checked listener (out-of-scope requests are refused and counted) and \
                     seeds a tracer into every source the page reads. A tracer that reaches a \
                     dangerous sink is a reach; where its break-out characters survive, a benign \
                     marker confirms it — a bare custom element that runs no code (DOM XSS) or an \
                     unregistrable .invalid URL the listener refuses (open redirect). Nothing of \
                     the scanner's own is sent to the target.",
                )
                .weak(),
            );
            ui.add_space(4.0);
            ui.label("Page URLs (one per line)");
            ui.add(
                egui::TextEdit::multiline(&mut d.urls)
                    .desired_rows(4)
                    .code_editor()
                    .hint_text("https://host/path#frag\nhttps://host/page?q=1")
                    .desired_width(f32::INFINITY),
            );
            egui::Grid::new("dom-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=100_000));
                    });
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.label("max pages");
                        ui.add(egui::DragValue::new(&mut d.max_pages).range(1..=200));
                        ui.label("probes/page");
                        ui.add(egui::DragValue::new(&mut d.per_page).range(1..=1000));
                        ui.label("max minutes (0: none)");
                        ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=10_000));
                    });
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .hint_text("none")
                            .desired_width(crate::panes::z(220.0)),
                    );
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "Runs a real browser against the pages. Scan only targets you are authorised \
                     to test.",
                )
                .color(AMBER),
            );
            ui.separator();
            match &d.plan {
                None => {}
                Some(Ok(j)) => {
                    ui.label(RichText::new(j.message.as_deref().unwrap_or_default()).strong());
                    let c: serde_json::Value =
                        serde_json::from_str(&j.config_json).unwrap_or_default();
                    if let Some(urls) = c["urls"].as_array() {
                        egui::ScrollArea::vertical()
                            .max_height(crate::panes::z(120.0))
                            .show(ui, |ui| {
                                for u in urls {
                                    ui.label(
                                        RichText::new(u.as_str().unwrap_or_default())
                                            .monospace()
                                            .small(),
                                    );
                                }
                            });
                    }
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(RED));
                }
            }
            let ready = !d.url_list().is_empty();
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!d.busy && ready, |ui| {
                    if ui.button("Preview").clicked() {
                        send = Some(true);
                    }
                    if ui
                        .button(RichText::new("Start scan").strong())
                        .on_hover_text("Load the pages in a browser (in scope only)")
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
            self.backend.start_dom_scan(d.request(dry_run));
        }
        if keep {
            self.dom.dialog = Some(d);
        }
    }

    /// The DOM tab: an intro and a URL-entry scan form.
    pub(super) fn dom_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("DOM security");
        ui.label(
            RichText::new(
                "Scan page URLs for DOM-based vulnerabilities — DOM XSS and client-side open \
                 redirection — by loading each page in a headless browser the daemon drives \
                 behind a private scope-checked listener. Start a scan from the History or Site \
                 map context menu (\"DOM scan…\"), or from a URL below. Findings land in Findings \
                 with source \"dom\"; the running scan shows in the Fuzzer's job list.",
            )
            .weak(),
        );
        ui.separator();
        ui.label(RichText::new("Scan a page URL").strong());
        ui.horizontal(|ui| {
            ui.label("URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.dom.entry)
                    .desired_width(crate::panes::z(420.0))
                    .hint_text("https://host/path#frag"),
            );
            let ready = !self.dom.entry.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("DOM scan…"))
                .on_hover_text("Open the scan dialog for this URL")
                .clicked()
            {
                let url = self.dom.entry.trim().to_string();
                self.open_dom(url);
            }
        });
        ui.add_space(8.0);
        ui.separator();
        self.dom_snapshots_section(ui);
    }

    /// The captured page structures of a scan, grouped "1 structure, N
    /// pages", with a page list and the selected page's tag-structure tree.
    fn dom_snapshots_section(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Captured page structures").strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.dom.job_input)
                    .desired_width(crate::panes::z(90.0))
                    .hint_text("scan #"),
            );
            let id = self.dom.job_input.trim().parse::<i64>().ok();
            if ui
                .add_enabled(id.is_some(), egui::Button::new("Load"))
                .on_hover_text("Load this DOM scan's captured page snapshots")
                .clicked()
                && let Some(id) = id
            {
                self.load_dom_job(id);
            }
            if self.dom.busy {
                ui.spinner();
            }
        });
        if let Some(e) = &self.dom.error {
            ui.label(RichText::new(e).color(RED));
        }
        if self.dom.job.is_none() {
            ui.label(
                RichText::new(
                    "Enter a DOM scan's job id (from the Fuzzer job list) to browse the page \
                     structures it captured. Pages built from the same template are grouped as \
                     one structure.",
                )
                .weak(),
            );
            return;
        }
        if let Some(shapes) = self.dom.shapes.clone() {
            let structures = shapes["structures"].as_u64().unwrap_or(0);
            let pages = shapes["pages"].as_u64().unwrap_or(0);
            ui.label(
                RichText::new(format!("{structures} structure(s) · {pages} page(s)")).strong(),
            );
            let empty = Vec::new();
            let groups = shapes["groups"].as_array().unwrap_or(&empty);
            ui.horizontal_wrapped(|ui| {
                let all = self.dom.sel_shape.is_none();
                if ui
                    .selectable_label(all, format!("All pages ({pages})"))
                    .clicked()
                    && !all
                {
                    self.dom.sel_shape = None;
                    self.load_dom_snapshots();
                }
                for g in groups {
                    let hash = g["shape_hash"].as_str().unwrap_or("");
                    let n = g["pages"].as_u64().unwrap_or(0);
                    let nodes = g["nodes"].as_u64().unwrap_or(0);
                    let sel = self.dom.sel_shape.as_deref() == Some(hash);
                    let label = format!("{n} page(s) · {nodes} nodes");
                    if ui
                        .selectable_label(sel, label)
                        .on_hover_text(format!(
                            "{}\nstructure {}",
                            g["example_url"].as_str().unwrap_or("-"),
                            &hash[..hash.len().min(12)]
                        ))
                        .clicked()
                        && !sel
                    {
                        self.dom.sel_shape = Some(hash.to_string());
                        self.load_dom_snapshots();
                    }
                }
            });
        }
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("dom-structures")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    self.dom_pages_list(&mut cols[0]);
                    self.dom_snapshot_detail(&mut cols[1]);
                });
            });
    }

    /// The pages (snapshots) of the current scan / selected structure.
    fn dom_pages_list(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Pages").strong());
        let Some(snaps) = self.dom.snapshots.clone() else {
            return;
        };
        let empty = Vec::new();
        let rows = snaps["snapshots"].as_array().unwrap_or(&empty);
        if rows.is_empty() {
            ui.label(RichText::new("no snapshots").weak());
            return;
        }
        for s in rows {
            let id = s["id"].as_i64().unwrap_or(0);
            let url = s["url"].as_str().unwrap_or("-");
            let nodes = s["nodes"].as_u64().unwrap_or(0);
            let sel = self.dom.sel_snapshot == Some(id);
            if ui
                .selectable_label(sel, format!("{} · {nodes} nodes", short_url(url)))
                .on_hover_text(url)
                .clicked()
                && !sel
            {
                self.dom.sel_snapshot = Some(id);
                self.load_dom_snapshot();
            }
        }
    }

    /// The selected page's tag-structure tree (and its DOM when asked).
    fn dom_snapshot_detail(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Structure").strong());
            if ui.checkbox(&mut self.dom.show_dom, "Show DOM").changed() {
                self.load_dom_snapshot();
            }
        });
        let Some(snap) = self.dom.snapshot.clone() else {
            ui.label(RichText::new("select a page").weak());
            return;
        };
        let s = &snap["snapshot"];
        ui.label(
            RichText::new(format!(
                "{} · {} nodes · {} bytes{}",
                s["url"].as_str().unwrap_or("-"),
                s["nodes"].as_u64().unwrap_or(0),
                s["dom_size"].as_u64().unwrap_or(0),
                if s["truncated"].as_bool().unwrap_or(false) {
                    " (truncated)"
                } else {
                    ""
                },
            ))
            .small()
            .monospace(),
        );
        match snap.get("tree") {
            Some(t) if !t.is_null() => draw_tree(ui, t, 0, 0),
            _ => {
                ui.label(RichText::new("no structure").weak());
            }
        }
        if let Some(dom) = snap.get("dom").and_then(Value::as_str) {
            ui.separator();
            ui.label(RichText::new("Serialized DOM").strong());
            let mut text = dom.to_string();
            ui.add(
                egui::TextEdit::multiline(&mut text)
                    .code_editor()
                    .desired_rows(10)
                    .desired_width(f32::INFINITY),
            );
            if snap["dom_truncated"].as_bool().unwrap_or(false) {
                ui.label(RichText::new("… (truncated)").weak());
            }
        }
    }
}

/// A short, right-trimmed URL for a list row (path and query, else the host).
fn short_url(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let path = rest.find('/').map(|i| &rest[i..]).unwrap_or("/");
    if path.chars().count() > 60 {
        let cut: String = path.chars().take(60).collect();
        format!("{cut}…")
    } else {
        path.to_string()
    }
}

/// Draw a tag-structure tree (a `ShapeNode` JSON value) as nested collapsible
/// headers. A leaf is a plain label; a node with children collapses.
fn draw_tree(ui: &mut egui::Ui, node: &Value, depth: usize, index: usize) {
    let tag = node["tag"].as_str().unwrap_or("?");
    let attrs = node["attrs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let label = if attrs.is_empty() {
        tag.to_string()
    } else {
        format!("{tag} [{attrs}]")
    };
    let empty = Vec::new();
    let children = node["children"].as_array().unwrap_or(&empty);
    if children.is_empty() {
        ui.label(RichText::new(format!("• {label}")).monospace());
        return;
    }
    egui::CollapsingHeader::new(
        RichText::new(format!("{label}  ({})", children.len())).monospace(),
    )
    .id_salt(("dom-node", depth, index))
    .default_open(depth < 2)
    .show(ui, |ui| {
        for (i, ch) in children.iter().enumerate() {
            draw_tree(ui, ch, depth + 1, i);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_lists_the_urls_and_folds_minutes() {
        let mut d = DomDialog::new("https://a.test/#x\n\nhttps://b.test/p?q=1\n".into());
        d.max_minutes = 2;
        d.max_pages = 10;
        d.session_profile = " staff ".into();
        let r = d.request(true);
        assert!(r.dry_run);
        assert_eq!(
            r.urls,
            vec![
                "https://a.test/#x".to_string(),
                "https://b.test/p?q=1".to_string()
            ]
        );
        assert_eq!(r.max_duration_ms, 120_000);
        assert_eq!(r.max_pages, 10);
        assert_eq!(r.session_profile.as_deref(), Some("staff"));
    }

    #[test]
    fn a_blank_session_profile_is_none() {
        let d = DomDialog::new("https://a.test/".into());
        assert!(d.request(false).session_profile.is_none());
    }

    #[test]
    fn an_empty_url_box_has_no_urls() {
        let d = DomDialog::new("   \n\n".into());
        assert!(d.url_list().is_empty());
        assert!(d.request(false).urls.is_empty());
    }

    #[test]
    fn short_url_keeps_the_path() {
        assert_eq!(short_url("https://app.test/a/b?q=1"), "/a/b?q=1");
        assert_eq!(short_url("http://app.test"), "/");
        let long = format!("https://app.test/{}", "x".repeat(80));
        assert!(short_url(&long).ends_with('…'));
        assert!(short_url(&long).len() <= 64);
    }
}
