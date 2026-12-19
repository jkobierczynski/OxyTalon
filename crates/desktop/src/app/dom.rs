//! The DOM view and the "DOM scan…" dialog: scan page URLs for DOM-based
//! vulnerabilities (DOM XSS and client-side open redirection) in a headless
//! browser the daemon drives behind a private scope-checked listener. A target
//! URL comes from a History flow, a site-map node or the view's own entry. The
//! started scan shows in the Fuzzer's job list; its findings in Findings with
//! source "dom". Needs the `dom` module (which requires `crawl.browser`).

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, FlowPurpose, Reply};

pub struct DomDialog {
    /// The page URLs to scan (one per line in the editor).
    urls: String,
    max_pages: u64,
    per_page: u64,
    max_requests: u64,
    rate: f64,
    max_minutes: u64,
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
        }
    }
}

#[derive(Default)]
pub struct DomUi {
    dialog: Option<DomDialog>,
    /// The scan-entry URL box in the view.
    entry: String,
}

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
            self.dom.dialog = None;
            self.fuzzer_reply(Reply::JobStarted(Box::new(j)));
            self.view = View::Fuzzer;
        }
    }

    /// A failed DOM scan start or preview: shown in the dialog when open.
    pub(super) fn dom_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartDomScan" {
            return false;
        }
        match &mut self.dom.dialog {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_lists_the_urls_and_folds_minutes() {
        let mut d = DomDialog::new("https://a.test/#x\n\nhttps://b.test/p?q=1\n".into());
        d.max_minutes = 2;
        d.max_pages = 10;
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
    }

    #[test]
    fn an_empty_url_box_has_no_urls() {
        let d = DomDialog::new("   \n\n".into());
        assert!(d.url_list().is_empty());
        assert!(d.request(false).urls.is_empty());
    }
}
