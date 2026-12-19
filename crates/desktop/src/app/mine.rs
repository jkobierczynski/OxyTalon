//! The "Mine params…" dialog and the Attack surface view.
//!
//! The dialog runs Param Miner over a recorded flow (from History) or a
//! site-map subtree: which locations to mine, the built-in and learned
//! lists, an optional SecLists size, fixed values, cache-key analysis and
//! limits, with a preview of the plan. The started job shows in the
//! Fuzzer's job list (progress and cancel); the inputs it finds appear in
//! the Attack surface view and informational findings in Findings (source
//! "miner").
//!
//! The Attack surface view lists the inventory (`ListMinerInputs`) and the
//! automatic miner's endpoint queue (`ListMinerQueue`), with the auto
//! settings' on/off switch and a Clear for the queue.

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, Reply};

/// The places a miner job can search, in the order the dialog shows them.
const LOCATIONS: [&str; 5] = ["query", "form", "json", "header", "cookie"];
/// SecLists sizes; index 0 is "none".
const SECLISTS: [&str; 4] = ["none", "small", "medium", "large"];
/// The location kinds the inventory filter offers; index 0 is "all".
const INV_LOCATIONS: [&str; 6] = ["all", "query", "form", "json", "header", "cookie"];

/// What a mining job runs over (mirrors the active scanner's targets).
#[derive(Clone)]
enum Target {
    Flow(i64),
    Subtree { host: String, path: String },
}

pub struct MineDialog {
    target: Target,
    locations: [bool; 5],
    builtin: bool,
    learned: bool,
    seclists: usize,
    values: String,
    per_endpoint: u64,
    max_requests: u64,
    rate: f64,
    max_minutes: u64,
    cache: bool,
    /// Index into [`super::active::VERIFICATION`].
    verification: usize,
    session_profile: String,
    pool: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

impl MineDialog {
    fn new(target: Target) -> Self {
        MineDialog {
            target,
            // Default to every location (empty list means "all", but the
            // checkboxes start ticked so the preview shows what will run).
            locations: [true; 5],
            builtin: true,
            learned: true,
            seclists: 0,
            values: String::new(),
            per_endpoint: 300,
            max_requests: 5000,
            rate: 10.0,
            max_minutes: 0,
            cache: false,
            verification: 1,
            session_profile: String::new(),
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
        }
    }

    fn request(&self, dry_run: bool) -> pb::StartMineRequest {
        use pb::start_mine_request::Targets;
        let targets = match &self.target {
            Target::Flow(id) => Targets::Flows(pb::FlowIds { ids: vec![*id] }),
            Target::Subtree { host, path } => Targets::Subtree(pb::SubtreeTarget {
                host: host.clone(),
                path: path.clone(),
            }),
        };
        // All ticked means "all" (an empty list); otherwise name the ones
        // the person kept.
        let locations = if self.locations.iter().all(|on| *on) {
            Vec::new()
        } else {
            LOCATIONS
                .iter()
                .zip(self.locations)
                .filter(|(_, on)| *on)
                .map(|(l, _)| (*l).to_string())
                .collect()
        };
        let values: Vec<String> = self
            .values
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        pb::StartMineRequest {
            targets: Some(targets),
            locations,
            params: Vec::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            builtin: Some(self.builtin),
            learned: Some(self.learned),
            seclists: if self.seclists == 0 {
                String::new()
            } else {
                SECLISTS[self.seclists].to_string()
            },
            values,
            per_endpoint: self.per_endpoint,
            max_requests: self.max_requests,
            rate_per_s: self.rate,
            max_duration_ms: self.max_minutes * 60_000,
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|s| !s.is_empty()),
            dry_run,
            cache: self.cache,
            verification: super::active::VERIFICATION[self.verification].into(),
            pool: self.pool.trim().to_string(),
        }
    }
}

#[derive(Default)]
pub struct MineUi {
    dialog: Option<MineDialog>,
    /// The attack-surface inventory, as last loaded.
    inputs: Vec<pb::MinerInput>,
    /// The automatic miner's endpoint queue.
    queue: Vec<pb::MinerEndpoint>,
    /// The automatic miner's status, once read.
    auto: Option<pb::MinerAutoStatus>,
    /// Inventory filters.
    host_filter: String,
    path_filter: String,
    loc_filter: usize,
    /// Whether the view has asked for data at least once.
    loaded: bool,
}

impl MineUi {
    /// The request for the current inventory filters.
    fn inputs_request(&self) -> pb::ListMinerInputsRequest {
        pb::ListMinerInputsRequest {
            host: self.host_filter.trim().to_string(),
            path: self.path_filter.trim().to_string(),
            location: if self.loc_filter == 0 {
                String::new()
            } else {
                INV_LOCATIONS[self.loc_filter].to_string()
            },
            job_id: 0,
            limit: 0,
        }
    }
}

impl App {
    fn open_mine(&mut self, target: Target) {
        self.mine.dialog = Some(MineDialog::new(target));
    }

    /// "Mine params…" on a History flow.
    pub(super) fn open_mine_flow(&mut self, id: i64) {
        self.open_mine(Target::Flow(id));
    }

    /// "Mine params…" on a site-map node: its host and path subtree.
    pub(super) fn open_mine_subtree(&mut self, host: &str, path: &str) {
        let path = if path.starts_with('/') {
            path.trim_end_matches('/').to_string()
        } else {
            String::new()
        };
        self.open_mine(Target::Subtree {
            host: host.to_string(),
            path,
        });
    }

    fn reload_attack_surface(&mut self) {
        self.mine.loaded = true;
        self.backend.miner_inputs(self.mine.inputs_request());
        self.backend.miner_queue();
    }

    pub(super) fn mine_reply(&mut self, r: Reply) {
        match r {
            Reply::MineScan(j) => {
                let Some(d) = &mut self.mine.dialog else {
                    return;
                };
                d.busy = false;
                if j.state == "preview" {
                    d.plan = Some(Ok(*j));
                } else {
                    self.mine.dialog = None;
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            Reply::MinerInputs(inputs) => self.mine.inputs = inputs,
            Reply::MinerQueue(status, endpoints) => {
                self.mine.auto = Some(*status);
                self.mine.queue = endpoints;
            }
            Reply::MinerAutoSet(status) => {
                self.log.info("the automatic miner's settings were saved");
                self.mine.auto = Some(*status);
                self.backend.miner_queue();
            }
            Reply::MinerQueueCleared(n) => {
                self.log
                    .info(format!("forgot {n} endpoints waiting to be mined"));
                self.backend.miner_queue();
            }
            _ => {}
        }
    }

    /// A failed mine start or preview: shown in the dialog.
    pub(super) fn mine_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartMine" {
            return false;
        }
        match &mut self.mine.dialog {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
        }
    }

    /// The "Mine params" dialog, when open.
    pub(super) fn mine_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.mine.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("mine-params")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(640.0));
            ui.heading(format!("Mine params: {}", d.title()));
            ui.label(
                RichText::new(
                    "Param Miner probes for parameters, headers and cookies the request does \
                     not name. Every probe is sent by the daemon through the scope-checked \
                     connector; a reflected or answer-changing name is recorded in the \
                     attack-surface inventory and as an informational finding.",
                )
                .weak(),
            );
            egui::Grid::new("mine-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Locations");
                    ui.horizontal_wrapped(|ui| {
                        for (i, n) in LOCATIONS.iter().enumerate() {
                            ui.checkbox(&mut d.locations[i], *n);
                        }
                    });
                    ui.end_row();
                    ui.label("Name lists");
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut d.builtin, "built-in");
                        ui.checkbox(&mut d.learned, "learned from traffic");
                        ui.separator();
                        ui.label("SecLists");
                        for (i, s) in SECLISTS.iter().enumerate() {
                            ui.radio_value(&mut d.seclists, i, *s);
                        }
                    });
                    ui.end_row();
                    ui.label("Values")
                        .on_hover_text("Fixed values tried after random ones (comma or newline)");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.values)
                            .desired_width(crate::panes::z(300.0))
                            .hint_text("default: 1"),
                    );
                    ui.end_row();
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("per endpoint");
                        ui.add(egui::DragValue::new(&mut d.per_endpoint).range(1..=20_000));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=100_000));
                    });
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max minutes (0: none)");
                        ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=10_000));
                    });
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: mine authenticated"),
                    );
                    ui.end_row();
                    ui.label("Resource pool");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.pool)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: share a budget (Dashboard)"),
                    )
                    .on_hover_text(
                        "Draw concurrency and rate from this named resource pool, shared with \
                         every other job on it, instead of the rate above. Leave empty to use \
                         the job's own budget.",
                    );
                    ui.end_row();
                    ui.label("Cache keys");
                    ui.checkbox(
                        &mut d.cache,
                        "also test for unkeyed inputs (web cache poisoning)",
                    );
                    ui.end_row();
                    if d.cache {
                        ui.label("Verify findings");
                        ui.horizontal(|ui| {
                            for (i, s) in super::active::VERIFICATION.iter().enumerate() {
                                ui.radio_value(&mut d.verification, i, *s);
                            }
                        })
                        .response
                        .on_hover_text(
                            "Test each unkeyed input again alone, with a fresh cache buster and \
                             canary; the outcome sets its tier. Off skips it.",
                        );
                        ui.end_row();
                    }
                });
            if d.cache {
                ui.label(
                    RichText::new(
                        "Cache-key analysis writes to the cache with a random buster on every \
                         probe, so the bare URL is never poisoned.",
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
                        .button(RichText::new("Start mining").strong())
                        .on_hover_text("Sends probe requests to the targets (in scope only)")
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
            self.backend.start_mine(d.request(dry_run));
        }
        if keep {
            self.mine.dialog = Some(d);
        }
    }

    /// The Attack surface view: the inventory and the auto-mine queue.
    pub(super) fn attack_surface_view(&mut self, ui: &mut egui::Ui) {
        if !self.mine.loaded && self.backend.is_connected() {
            self.reload_attack_surface();
        }
        ui.horizontal(|ui| {
            ui.heading("Attack surface");
            if ui.button("Refresh").clicked() {
                self.reload_attack_surface();
            }
        });
        ui.label(
            RichText::new(
                "The hidden parameters, headers and cookies Param Miner has found, and the \
                 automatic miner's endpoint queue.",
            )
            .weak(),
        );
        self.auto_panel(ui);
        ui.separator();
        self.inventory_table(ui);
        ui.separator();
        self.queue_panel(ui);
    }

    fn auto_panel(&mut self, ui: &mut egui::Ui) {
        let Some(status) = self.mine.auto.clone() else {
            return;
        };
        let settings = status.settings.clone().unwrap_or_default();
        ui.horizontal(|ui| {
            let mut on = settings.enabled;
            if ui
                .checkbox(&mut on, "Automatic mining")
                .on_hover_text(
                    "Mine new in-scope endpoints seen in proxied traffic, as system jobs, \
                     within a daily request cap",
                )
                .changed()
            {
                let mut s = settings.clone();
                s.enabled = on;
                self.backend.set_miner_auto(s);
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "{} queued · {} requests today",
                    status.queued, status.used_today
                ))
                .weak(),
            );
            if let Some(job) = status.job_id {
                ui.label(RichText::new(format!("· mining now (job #{job})")).weak());
            }
            if !status.idle.is_empty() {
                ui.label(RichText::new(format!("· {}", status.idle)).color(AMBER));
            }
        });
    }

    fn inventory_table(&mut self, ui: &mut egui::Ui) {
        let mut refresh = false;
        ui.horizontal(|ui| {
            ui.label("Host");
            refresh |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.mine.host_filter)
                        .desired_width(crate::panes::z(140.0))
                        .hint_text("any"),
                )
                .lost_focus();
            ui.label("Path");
            refresh |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.mine.path_filter)
                        .desired_width(crate::panes::z(160.0))
                        .hint_text("any, and below"),
                )
                .lost_focus();
            ui.label("Location");
            egui::ComboBox::from_id_salt("inv-loc")
                .selected_text(INV_LOCATIONS[self.mine.loc_filter])
                .show_ui(ui, |ui| {
                    for (i, l) in INV_LOCATIONS.iter().enumerate() {
                        if ui
                            .selectable_value(&mut self.mine.loc_filter, i, *l)
                            .changed()
                        {
                            refresh = true;
                        }
                    }
                });
        });
        if refresh {
            self.backend.miner_inputs(self.mine.inputs_request());
        }
        if self.mine.inputs.is_empty() {
            ui.label(RichText::new("No inputs found yet.").weak());
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("inventory")
            .max_height(crate::panes::z(360.0))
            .show(ui, |ui| {
                egui::Grid::new("inv-grid")
                    .num_columns(6)
                    .striped(true)
                    .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["Method", "Host", "Path", "Location", "Name", "Signal"] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for inp in &self.mine.inputs {
                            ui.label(RichText::new(&inp.method).monospace().small());
                            ui.label(RichText::new(&inp.host).small());
                            ui.label(RichText::new(&inp.path).monospace().small());
                            ui.label(RichText::new(&inp.location).small());
                            ui.label(RichText::new(&inp.name).monospace().small())
                                .on_hover_text(&inp.reason);
                            ui.label(RichText::new(&inp.signal).small());
                            ui.end_row();
                        }
                    });
            });
    }

    fn queue_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Auto-mine queue").strong());
            if ui
                .button("Clear waiting")
                .on_hover_text("Forget the endpoints waiting to be mined")
                .clicked()
            {
                self.backend.clear_miner_queue();
            }
        });
        if self.mine.queue.is_empty() {
            ui.label(RichText::new("The queue is empty.").weak());
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("queue")
            .max_height(crate::panes::z(200.0))
            .show(ui, |ui| {
                egui::Grid::new("queue-grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["State", "Method", "Host", "Route"] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for e in &self.mine.queue {
                            ui.label(RichText::new(&e.state).small());
                            ui.label(RichText::new(&e.method).monospace().small());
                            ui.label(RichText::new(&e.host).small());
                            ui.label(RichText::new(&e.route).monospace().small());
                            ui.end_row();
                        }
                    });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_names_the_kept_locations_and_values() {
        let mut d = MineDialog::new(Target::Subtree {
            host: "app.test".into(),
            path: "/api".into(),
        });
        d.locations = [true, false, false, false, false]; // query only
        d.values = "1, admin\ntrue".into();
        d.seclists = 2;
        d.cache = true;
        let r = d.request(true);
        assert!(r.dry_run);
        assert_eq!(r.locations, vec!["query"]);
        assert_eq!(r.values, vec!["1", "admin", "true"]);
        assert_eq!(r.seclists, "medium");
        assert!(r.cache);
        assert_eq!(r.builtin, Some(true));
        match r.targets.unwrap() {
            pb::start_mine_request::Targets::Subtree(s) => {
                assert_eq!((s.host.as_str(), s.path.as_str()), ("app.test", "/api"));
            }
            _ => panic!("not a subtree"),
        }
    }

    #[test]
    fn all_locations_ticked_means_all() {
        let d = MineDialog::new(Target::Flow(7));
        let r = d.request(false);
        assert!(
            r.locations.is_empty(),
            "every location means the empty list"
        );
        assert_eq!(r.seclists, "");
        assert!(!r.cache);
        assert_eq!(r.max_duration_ms, 0);
        match r.targets.unwrap() {
            pb::start_mine_request::Targets::Flows(f) => assert_eq!(f.ids, vec![7]),
            _ => panic!("not flows"),
        }
    }
}
