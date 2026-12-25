//! The Upload view and the "Upload scan…" dialog: test a multipart
//! file-upload request for filter bypasses, filename traversal and
//! execution/XXE/SSRF, run by the daemon's `upload_scan` job. Targets come
//! from a History flow, a site-map subtree or a raw request typed in the
//! view. A filter bypass that lands a file is only tentative; execution,
//! XXE and SSRF are confirmed only by an out-of-band callback keyed to the
//! uploaded file. The started scan shows in the Fuzzer's job list; its
//! findings in Findings with source "upload". Intrusive and opt-in.

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, Reply};

const STRENGTHS: [&str; 4] = ["low", "medium", "high", "insane"];

/// What the scan runs over.
#[derive(Clone)]
enum Target {
    Flow(i64),
    Subtree { host: String, path: String },
    Raw { url: String, request: String },
}

pub struct UploadDialog {
    target: Target,
    /// (technique, on) from `ListUploadTechniques`.
    techniques: Vec<(pb::UploadTechniqueInfo, bool)>,
    /// The multipart file field to attack; empty = the request's first file
    /// part (the daemon chooses).
    field: String,
    strength: usize,
    rate: f64,
    max_requests: u64,
    max_minutes: u64,
    session_profile: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

impl UploadDialog {
    fn new(target: Target) -> Self {
        UploadDialog {
            target,
            techniques: Vec::new(),
            field: String::new(),
            strength: 1,
            rate: 10.0,
            max_requests: 2000,
            max_minutes: 0,
            session_profile: String::new(),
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

    fn set_techniques(&mut self, techniques: &[pb::UploadTechniqueInfo]) {
        self.techniques = techniques.iter().map(|t| (t.clone(), true)).collect();
    }

    fn request(&self, dry_run: bool) -> pb::StartUploadScanRequest {
        use pb::start_upload_scan_request::Targets;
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
        pb::StartUploadScanRequest {
            targets: Some(targets),
            field: self.field.trim().to_string(),
            techniques,
            strength: STRENGTHS[self.strength].into(),
            rate_per_s: self.rate,
            max_requests: self.max_requests,
            timeout_ms: 0,
            max_duration_ms: self.max_minutes * 60_000,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|s| !s.is_empty()),
            dry_run,
        }
    }
}

#[derive(Default)]
pub struct UploadUi {
    dialog: Option<UploadDialog>,
    /// The technique catalogue, once read (shared by the view and the dialog).
    techniques: Option<Vec<pb::UploadTechniqueInfo>>,
    /// The raw-request scan form in the view.
    raw_url: String,
    raw_request: String,
}

impl App {
    fn open_upload(&mut self, target: Target) {
        let mut d = UploadDialog::new(target);
        if let Some(t) = &self.upload.techniques {
            d.set_techniques(t);
        }
        self.backend.upload_techniques();
        self.upload.dialog = Some(d);
    }

    /// "Upload scan…" on a History flow.
    pub(super) fn open_upload_flow(&mut self, id: i64) {
        self.open_upload(Target::Flow(id));
    }

    /// "Upload scan…" on a site-map node: its host and path subtree.
    pub(super) fn open_upload_subtree(&mut self, host: &str, path: &str) {
        let path = if path.starts_with('/') {
            path.trim_end_matches('/').to_string()
        } else {
            String::new()
        };
        self.open_upload(Target::Subtree {
            host: host.to_string(),
            path,
        });
    }

    pub(super) fn upload_reply(&mut self, r: Reply) {
        match r {
            Reply::UploadTechniques(t) => {
                if let Some(d) = &mut self.upload.dialog
                    && d.techniques.is_empty()
                {
                    d.set_techniques(&t);
                }
                self.upload.techniques = Some(t);
            }
            Reply::UploadScan(j) => {
                let Some(d) = &mut self.upload.dialog else {
                    return;
                };
                d.busy = false;
                if j.state == "preview" {
                    d.plan = Some(Ok(*j));
                } else {
                    self.upload.dialog = None;
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            _ => {}
        }
    }

    /// A failed upload scan start, preview or technique list: shown in the
    /// dialog when one is open.
    pub(super) fn upload_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartUploadScan" && op != "ListUploadTechniques" {
            return false;
        }
        match &mut self.upload.dialog {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
        }
    }

    /// The "Upload scan" dialog, when open.
    pub(super) fn upload_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.upload.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("upload-scan")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(680.0));
            ui.heading(format!("Upload scan: {}", d.title()));
            ui.label(
                RichText::new(
                    "File-upload probes sent by the daemon through the scope-checked connector \
                     (out-of-scope requests are refused and counted). A filter bypass that \
                     lands a file is reported as tentative; execution, XXE and SSRF are \
                     confirmed only by an out-of-band (OAST) callback keyed to the uploaded \
                     file. The payloads are harmless: they only call the OAST host.",
                )
                .weak(),
            );
            egui::Grid::new("upload-form")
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
                                        let label = if t.needs_oast {
                                            format!("{}  ({}, OAST)", t.title, t.id)
                                        } else {
                                            format!("{}  ({})", t.title, t.id)
                                        };
                                        let hint = if t.needs_oast {
                                            format!(
                                                "{}\n\nConfirmed only by an out-of-band callback.",
                                                t.description
                                            )
                                        } else {
                                            t.description.clone()
                                        };
                                        ui.checkbox(on, label).on_hover_text(hint);
                                    }
                                });
                        }
                    });
                    ui.end_row();
                    ui.label("File field");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.field)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: the multipart field to attack"),
                    );
                    ui.end_row();
                    ui.label("Strength");
                    ui.horizontal(|ui| {
                        for (i, s) in STRENGTHS.iter().enumerate() {
                            ui.radio_value(&mut d.strength, i, *s);
                        }
                    });
                    ui.end_row();
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=20_000));
                        ui.label("max minutes (0: none)");
                        ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=10_000));
                    });
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: scan authenticated"),
                    );
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "Intrusive: files are uploaded to the target. Run only against targets you \
                     are authorised to test.",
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
                        .on_hover_text("Uploads probe files to the targets (in scope only)")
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
            self.backend.start_upload_scan(d.request(dry_run));
        }
        if keep {
            self.upload.dialog = Some(d);
        }
    }

    /// The Upload tab: the techniques and a raw-request scan entry.
    pub(super) fn upload_view(&mut self, ui: &mut egui::Ui) {
        if self.upload.techniques.is_none() {
            self.backend.upload_techniques();
            // Mark as requested so we do not fetch every frame.
            self.upload.techniques = Some(Vec::new());
        }
        ui.heading("Upload scanner");
        ui.label(
            RichText::new(
                "Test multipart file-upload requests for filter bypasses, filename traversal \
                 and execution/XXE/SSRF. A bypass that lands a file is tentative; execution, \
                 XXE and SSRF are confirmed only by an out-of-band callback keyed to the \
                 uploaded file. Start a scan from the History or Site map context menu \
                 (\"Upload scan…\"), or from a raw request below. Findings land in Findings \
                 with source \"upload\"; the running scan shows in the Fuzzer's job list.",
            )
            .weak(),
        );
        ui.separator();

        ui.collapsing("Techniques", |ui| {
            match self.upload.techniques.as_deref() {
                Some(t) if !t.is_empty() => {
                    egui::Grid::new("upload-techniques")
                        .num_columns(3)
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("ID").strong());
                            ui.label(RichText::new("Technique").strong());
                            ui.label(RichText::new("Confirmed by").strong());
                            ui.end_row();
                            for x in t {
                                ui.label(RichText::new(&x.id).monospace())
                                    .on_hover_text(&x.description);
                                ui.label(&x.title);
                                ui.label(if x.needs_oast {
                                    "out-of-band callback"
                                } else {
                                    "the response"
                                });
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
                self.backend.upload_techniques();
            }
        });

        ui.separator();
        ui.label(RichText::new("Scan a raw request").strong());
        ui.label(
            RichText::new("A multipart/form-data POST carrying a file part.")
                .weak()
                .small(),
        );
        ui.horizontal(|ui| {
            ui.label("URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.upload.raw_url)
                    .desired_width(crate::panes::z(360.0))
                    .hint_text("https://host[:port]/upload"),
            );
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.upload.raw_request)
                .desired_rows(6)
                .code_editor()
                .hint_text(
                    "POST /upload HTTP/1.1\nHost: host\nContent-Type: multipart/form-data; \
                     boundary=…\nContent-Length: …\n\n--…\n",
                ),
        );
        let ready =
            !self.upload.raw_url.trim().is_empty() && !self.upload.raw_request.trim().is_empty();
        if ui
            .add_enabled(ready, egui::Button::new("Upload scan…"))
            .on_hover_text("Open the scan dialog for this raw request")
            .clicked()
        {
            let (url, request) = (
                self.upload.raw_url.trim().to_string(),
                self.upload.raw_request.clone(),
            );
            self.open_upload(Target::Raw { url, request });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tech(id: &str, needs_oast: bool) -> pb::UploadTechniqueInfo {
        pb::UploadTechniqueInfo {
            id: id.into(),
            title: id.to_uppercase(),
            description: String::new(),
            needs_oast,
        }
    }

    #[test]
    fn the_request_names_the_ticked_techniques_and_targets() {
        let mut d = UploadDialog::new(Target::Subtree {
            host: "app.test".into(),
            path: "/files".into(),
        });
        d.set_techniques(&[tech("served-active", false), tech("extension-bypass", true)]);
        d.techniques[1].1 = false;
        d.field = "avatar".into();
        d.strength = 2;
        let r = d.request(true);
        assert!(r.dry_run);
        assert_eq!(r.techniques, vec!["served-active".to_string()]);
        assert_eq!(r.field, "avatar");
        assert_eq!(r.strength, "high");
        match r.targets.unwrap() {
            pb::start_upload_scan_request::Targets::Subtree(s) => {
                assert_eq!((s.host.as_str(), s.path.as_str()), ("app.test", "/files"));
            }
            _ => panic!("not a subtree"),
        }
    }

    #[test]
    fn a_raw_target_carries_the_request_bytes_and_optional_field() {
        let d = UploadDialog::new(Target::Raw {
            url: "http://127.0.0.1/upload".into(),
            request: "POST /upload HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        });
        let r = d.request(false);
        // An empty field means "the request's first file part".
        assert_eq!(r.field, "");
        // An empty session profile is sent as None, not an empty string.
        assert_eq!(r.session_profile, None);
        match r.targets.unwrap() {
            pb::start_upload_scan_request::Targets::Raw(raw) => {
                assert_eq!(raw.url, "http://127.0.0.1/upload");
                assert!(raw.request.starts_with(b"POST /upload"));
            }
            _ => panic!("not raw"),
        }
    }
}
