//! The Smuggler view and the "Smuggle scan…" dialog: test an endpoint for
//! HTTP request smuggling (CL.TE, TE.CL and the TE.TE header obfuscations) by
//! the daemon's timing + differential detection, with reproducible
//! verification. Targets come from a History flow, a site-map subtree or a raw
//! request typed in the view. The started scan shows in the Fuzzer's job list;
//! its findings in Findings with source "smuggle". Intrusive and opt-in.

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, Reply};

/// What the scan runs over.
#[derive(Clone)]
enum Target {
    Flow(i64),
    Subtree { host: String, path: String },
    Raw { url: String, request: String },
}

pub struct SmuggleDialog {
    target: Target,
    /// (technique, on) from `ListSmuggleTechniques`.
    techniques: Vec<(pb::SmuggleTechniqueInfo, bool)>,
    rate: f64,
    max_requests: u64,
    per_endpoint: u64,
    verify_rounds: u64,
    max_minutes: u64,
    pool: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

impl SmuggleDialog {
    fn new(target: Target) -> Self {
        SmuggleDialog {
            target,
            techniques: Vec::new(),
            rate: 5.0,
            max_requests: 1000,
            per_endpoint: 300,
            verify_rounds: 2,
            max_minutes: 0,
            pool: String::new(),
            busy: false,
            plan: None,
        }
    }

    fn title(&self) -> String {
        match &self.target {
            Target::Flow(id) => format!("flow #{id}"),
            Target::Subtree { host, path } if path.is_empty() => host.clone(),
            Target::Subtree { host, path } => format!("{host}{path}"),
            Target::Raw { url, .. } => url.clone(),
        }
    }

    fn set_techniques(&mut self, techniques: &[pb::SmuggleTechniqueInfo]) {
        self.techniques = techniques.iter().map(|t| (t.clone(), true)).collect();
    }

    fn request(&self, dry_run: bool) -> pb::StartSmuggleScanRequest {
        use pb::start_smuggle_scan_request::Targets;
        let targets = match &self.target {
            Target::Flow(id) => Targets::Flows(pb::FlowIds { ids: vec![*id] }),
            Target::Subtree { host, path } => Targets::Subtree(pb::SubtreeTarget {
                host: host.clone(),
                path: path.clone(),
            }),
            Target::Raw { url, request } => Targets::Raw(pb::RawTarget {
                url: url.trim().to_string(),
                request: request.clone().into_bytes(),
                sni: None,
                http_version: String::new(),
            }),
        };
        // The ticked technique ids; empty (none loaded yet, or all off) means
        // the whole catalogue to the daemon.
        let techniques: Vec<String> = self
            .techniques
            .iter()
            .filter(|(_, on)| *on)
            .map(|(t, _)| t.id.clone())
            .collect();
        pb::StartSmuggleScanRequest {
            targets: Some(targets),
            techniques,
            rate_per_s: self.rate,
            max_requests: self.max_requests,
            per_endpoint: self.per_endpoint,
            timing_timeout_ms: 0,
            diff_timeout_ms: 0,
            verify_rounds: self.verify_rounds,
            max_duration_ms: self.max_minutes * 60_000,
            pool: self.pool.trim().to_string(),
            dry_run,
        }
    }
}

#[derive(Default)]
pub struct SmugglerUi {
    dialog: Option<SmuggleDialog>,
    /// The technique catalogue, once read (shared by the view and the dialog).
    techniques: Option<Vec<pb::SmuggleTechniqueInfo>>,
    /// The raw-request scan form in the view.
    raw_url: String,
    raw_request: String,
}

impl App {
    fn open_smuggle(&mut self, target: Target) {
        let mut d = SmuggleDialog::new(target);
        if let Some(t) = &self.smuggler.techniques {
            d.set_techniques(t);
        }
        self.backend.smuggle_techniques();
        self.smuggler.dialog = Some(d);
    }

    /// "Smuggle scan…" on a History flow.
    pub(super) fn open_smuggle_flow(&mut self, id: i64) {
        self.open_smuggle(Target::Flow(id));
    }

    /// "Smuggle scan…" on a site-map node: its host and path subtree.
    pub(super) fn open_smuggle_subtree(&mut self, host: &str, path: &str) {
        let path = if path.starts_with('/') {
            path.trim_end_matches('/').to_string()
        } else {
            String::new()
        };
        self.open_smuggle(Target::Subtree {
            host: host.to_string(),
            path,
        });
    }

    pub(super) fn smuggle_reply(&mut self, r: Reply) {
        match r {
            Reply::SmuggleTechniques(t) => {
                if let Some(d) = &mut self.smuggler.dialog
                    && d.techniques.is_empty()
                {
                    d.set_techniques(&t);
                }
                self.smuggler.techniques = Some(t);
            }
            Reply::SmuggleScan(j) => {
                let Some(d) = &mut self.smuggler.dialog else {
                    return;
                };
                d.busy = false;
                if j.state == "preview" {
                    d.plan = Some(Ok(*j));
                } else {
                    self.smuggler.dialog = None;
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            _ => {}
        }
    }

    /// A failed smuggle scan start, preview or technique list: shown in the
    /// dialog when one is open.
    pub(super) fn smuggle_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartSmuggleScan" && op != "ListSmuggleTechniques" {
            return false;
        }
        match &mut self.smuggler.dialog {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
        }
    }

    /// The "Smuggle scan" dialog, when open.
    pub(super) fn smuggle_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.smuggler.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("smuggle-scan")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(680.0));
            ui.heading(format!("Smuggle scan: {}", d.title()));
            ui.label(
                RichText::new(
                    "Timing and differential probes for HTTP request smuggling, sent by the \
                     daemon through the scope-checked connector (out-of-scope requests are \
                     refused and counted). A timing probe only stalls the scanner's own \
                     connection; the differential test smuggles a benign prefix and reads it \
                     back on the scanner's own follow-up request, re-checked for \
                     reproducibility. Nothing state-changing is smuggled.",
                )
                .weak(),
            );
            egui::Grid::new("smuggle-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Techniques");
                    ui.vertical(|ui| {
                        if d.techniques.is_empty() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new("loading techniques…").weak());
                            });
                        } else {
                            let total = d.techniques.len();
                            let on = d.techniques.iter().filter(|(_, on)| *on).count();
                            ui.horizontal(|ui| {
                                if ui.small_button("All").clicked() {
                                    for (_, on) in &mut d.techniques {
                                        *on = true;
                                    }
                                }
                                if ui.small_button("None").clicked() {
                                    for (_, on) in &mut d.techniques {
                                        *on = false;
                                    }
                                }
                                ui.label(RichText::new(format!("{on} of {total} on")).weak());
                            });
                            egui::ScrollArea::vertical()
                                .max_height(crate::panes::z(180.0))
                                .show(ui, |ui| {
                                    for (t, on) in &mut d.techniques {
                                        ui.checkbox(on, format!("{}  ({})", t.label, t.id))
                                            .on_hover_text(&t.description);
                                    }
                                });
                        }
                    });
                    ui.end_row();
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=5000));
                    });
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.label("per endpoint");
                        ui.add(egui::DragValue::new(&mut d.per_endpoint).range(1..=5000));
                        ui.label("verify rounds");
                        ui.add(egui::DragValue::new(&mut d.verify_rounds).range(0..=20));
                        ui.label("max minutes (0: none)");
                        ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=10_000));
                    });
                    ui.end_row();
                    ui.label("Resource pool");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.pool)
                            .desired_width(crate::panes::z(220.0))
                            .hint_text("optional: share a budget (Dashboard)"),
                    )
                    .on_hover_text(
                        "Draw concurrency and rate from this named resource pool, shared with \
                         every other job on it, instead of the rate above. Leave empty to use \
                         the scan's own budget.",
                    );
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "Intrusive: a desync can affect the server's connection handling. Run only \
                     against targets you are authorised to test.",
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
                    if let Some(t) = c["targets"].as_array() {
                        egui::ScrollArea::vertical()
                            .max_height(crate::panes::z(120.0))
                            .show(ui, |ui| {
                                for x in t {
                                    ui.label(
                                        RichText::new(x.as_str().unwrap_or_default())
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
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!d.busy, |ui| {
                    if ui.button("Preview").clicked() {
                        send = Some(true);
                    }
                    if ui
                        .button(RichText::new("Start scan").strong())
                        .on_hover_text("Sends smuggling probes to the targets (in scope only)")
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
            self.backend.start_smuggle_scan(d.request(dry_run));
        }
        if keep {
            self.smuggler.dialog = Some(d);
        }
    }

    /// The Smuggler tab: the detection techniques and a raw-request scan entry.
    pub(super) fn smuggler_view(&mut self, ui: &mut egui::Ui) {
        if self.smuggler.techniques.is_none() {
            self.backend.smuggle_techniques();
            // Mark as requested so we do not fetch every frame.
            self.smuggler.techniques = Some(Vec::new());
        }
        ui.heading("Request smuggling");
        ui.label(
            RichText::new(
                "Detect HTTP request smuggling (CL.TE, TE.CL and TE.TE header obfuscations) by \
                 timing and differential testing, with reproducible verification. Start a scan \
                 from the History or Site map context menu (\"Smuggle scan…\"), or from a raw \
                 request below. Findings land in Findings with source \"smuggle\"; the running \
                 scan shows in the Fuzzer's job list.",
            )
            .weak(),
        );
        ui.separator();

        ui.collapsing("Techniques", |ui| {
            match self.smuggler.techniques.as_deref() {
                Some(t) if !t.is_empty() => {
                    egui::Grid::new("smuggle-techniques")
                        .num_columns(3)
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("ID").strong());
                            ui.label(RichText::new("Technique").strong());
                            ui.label(RichText::new("CWE").strong());
                            ui.end_row();
                            for x in t {
                                ui.label(RichText::new(&x.id).monospace())
                                    .on_hover_text(&x.description);
                                ui.label(&x.label);
                                ui.label(format!("CWE-{}", x.cwe));
                                ui.end_row();
                            }
                        });
                }
                _ => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("loading techniques…").weak());
                    });
                }
            }
            if ui.small_button("Refresh").clicked() {
                self.backend.smuggle_techniques();
            }
        });

        ui.separator();
        ui.label(RichText::new("Scan a raw request").strong());
        ui.horizontal(|ui| {
            ui.label("URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.smuggler.raw_url)
                    .desired_width(crate::panes::z(360.0))
                    .hint_text("https://host[:port]"),
            );
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.smuggler.raw_request)
                .desired_rows(6)
                .code_editor()
                .hint_text("POST /path HTTP/1.1\nHost: host\nContent-Length: 0\n\n"),
        );
        let ready = !self.smuggler.raw_url.trim().is_empty()
            && !self.smuggler.raw_request.trim().is_empty();
        if ui
            .add_enabled(ready, egui::Button::new("Smuggle scan…"))
            .on_hover_text("Open the scan dialog for this raw request")
            .clicked()
        {
            let (url, request) = (
                self.smuggler.raw_url.trim().to_string(),
                self.smuggler.raw_request.clone(),
            );
            self.open_smuggle(Target::Raw { url, request });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tech(id: &str) -> pb::SmuggleTechniqueInfo {
        pb::SmuggleTechniqueInfo {
            id: id.into(),
            label: id.to_uppercase(),
            description: String::new(),
            cwe: 444,
        }
    }

    #[test]
    fn the_request_names_the_ticked_techniques_and_targets() {
        let mut d = SmuggleDialog::new(Target::Subtree {
            host: "app.test".into(),
            path: "/api".into(),
        });
        d.set_techniques(&[tech("cl.te"), tech("te.cl")]);
        d.techniques[1].1 = false;
        d.verify_rounds = 3;
        let r = d.request(true);
        assert!(r.dry_run);
        assert_eq!(r.techniques, vec!["cl.te".to_string()]);
        assert_eq!(r.verify_rounds, 3);
        match r.targets.unwrap() {
            pb::start_smuggle_scan_request::Targets::Subtree(s) => {
                assert_eq!((s.host.as_str(), s.path.as_str()), ("app.test", "/api"));
            }
            _ => panic!("not a subtree"),
        }
    }

    #[test]
    fn a_raw_target_carries_the_request_bytes() {
        let d = SmuggleDialog::new(Target::Raw {
            url: "http://127.0.0.1".into(),
            request: "GET / HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        });
        match d.request(false).targets.unwrap() {
            pb::start_smuggle_scan_request::Targets::Raw(raw) => {
                assert_eq!(raw.url, "http://127.0.0.1");
                assert!(raw.request.starts_with(b"GET /"));
            }
            _ => panic!("not raw"),
        }
    }
}
