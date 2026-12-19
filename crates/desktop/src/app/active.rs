//! The "Active scan…" dialog: run the active-scan rules over a recorded flow
//! (from History) or a site-map subtree, with a policy (strength, threshold,
//! which rules, intrusive opt-in), insertion points and limits, and a preview
//! of the plan. The started scan shows in the Fuzzer's job list (progress and
//! cancel); its findings in Findings with source "active".

use egui::RichText;
use oxytalon_api::pb;

use super::{AMBER, App, RED, View};
use crate::client::{ApiError, Reply};

const STRENGTHS: [&str; 4] = ["low", "medium", "high", "insane"];
/// Verification levels, as the daemon names them.
pub(crate) const VERIFICATION: [&str; 3] = ["off", "standard", "thorough"];
const THRESHOLDS: [&str; 3] = ["low", "medium", "high"];
const POINTS: [&str; 10] = [
    "query",
    "form",
    "json",
    "multipart",
    "xml",
    "path",
    "cookies",
    "names",
    "graphql",
    "protobuf",
];

/// The rule categories in the order the dialog groups them, with the label
/// shown; the keys match `oxytalon_active::Category::as_str`. The last entry
/// (`other`) also catches any category not listed above it.
const RULE_CATEGORIES: &[(&str, &str)] = &[
    ("injection", "Injection"),
    ("xss", "Cross-site scripting"),
    ("traversal", "Path traversal"),
    ("disclosure", "Information disclosure"),
    ("misconfiguration", "Misconfiguration"),
    ("dos", "Denial of service"),
    ("other", "Other"),
];

/// Whether a rule's `category` belongs in the group `key`. Unknown categories
/// fall into `other`, so no rule is ever hidden.
fn category_is(category: &str, key: &str) -> bool {
    if category.eq_ignore_ascii_case(key) {
        return true;
    }
    key == "other"
        && !RULE_CATEGORIES
            .iter()
            .any(|(k, _)| *k != "other" && category.eq_ignore_ascii_case(k))
}

/// What the scan runs over.
#[derive(Clone)]
enum Target {
    Flow(i64),
    /// Several flows, such as an import's requests.
    Flows {
        ids: Vec<i64>,
        label: String,
    },
    Subtree {
        host: String,
        path: String,
    },
    /// Operations of a stored API model (their seed flows).
    Api {
        api: i64,
        operations: Vec<String>,
        include_unsafe: bool,
        label: String,
    },
}

pub struct ActiveDialog {
    target: Target,
    strength: usize,
    threshold: usize,
    /// Index into [`VERIFICATION`].
    verification: usize,
    intrusive: bool,
    /// (rule, on) from `ListActiveRules`.
    rules: Vec<(pb::ActiveRuleInfo, bool)>,
    points: [bool; 10],
    default_headers: bool,
    concurrency: u32,
    rate: f64,
    max_requests: u64,
    per_host: u64,
    max_minutes: u64,
    record_all: bool,
    found_inputs: bool,
    scan_forms: bool,
    session_profile: String,
    pool: String,
    busy: bool,
    plan: Option<Result<pb::Job, String>>,
}

impl ActiveDialog {
    fn new(target: Target) -> Self {
        ActiveDialog {
            target,
            strength: 1,
            threshold: 0,
            verification: 1,
            intrusive: false,
            rules: Vec::new(),
            points: [
                true, true, true, true, true, false, false, false, true, true,
            ],
            default_headers: false,
            concurrency: 4,
            rate: 10.0,
            max_requests: 5000,
            per_host: 0,
            max_minutes: 0,
            record_all: false,
            found_inputs: false,
            scan_forms: true,
            session_profile: String::new(),
            pool: String::new(),
            busy: false,
            plan: None,
        }
    }

    fn title(&self) -> String {
        match &self.target {
            Target::Flow(id) => format!("flow #{id}"),
            Target::Flows { label, .. } | Target::Api { label, .. } => label.clone(),
            Target::Subtree { host, path } if path.is_empty() => host.clone(),
            Target::Subtree { host, path } => format!("{host}{path}"),
        }
    }

    fn set_rules(&mut self, rules: &[pb::ActiveRuleInfo], policy: &pb::ActivePolicy) {
        self.rules = rules.iter().map(|r| (r.clone(), r.enabled)).collect();
        self.strength = STRENGTHS
            .iter()
            .position(|s| *s == policy.strength)
            .unwrap_or(1);
        self.threshold = THRESHOLDS
            .iter()
            .position(|s| *s == policy.threshold)
            .unwrap_or(0);
        self.intrusive = policy.include_intrusive;
    }

    fn request(&self, dry_run: bool) -> pb::StartActiveScanRequest {
        use pb::start_active_scan_request::Targets;
        let targets = match &self.target {
            Target::Flow(id) => Targets::Flows(pb::FlowIds { ids: vec![*id] }),
            Target::Flows { ids, .. } => Targets::Flows(pb::FlowIds { ids: ids.clone() }),
            Target::Subtree { host, path } => Targets::Subtree(pb::SubtreeTarget {
                host: host.clone(),
                path: path.clone(),
            }),
            Target::Api {
                api,
                operations,
                include_unsafe,
                ..
            } => Targets::Api(pb::ApiTarget {
                api: *api,
                operations: operations.clone(),
                include_unsafe: *include_unsafe,
                ..Default::default()
            }),
        };
        // Every rule is named: on or off, as ticked.
        let rules = self
            .rules
            .iter()
            .map(|(r, on)| {
                (
                    r.id.clone(),
                    pb::ActiveRuleSetting {
                        enabled: Some(*on),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let p = &self.points;
        pb::StartActiveScanRequest {
            targets: Some(targets),
            policy: Some(pb::ActivePolicy {
                enabled: true,
                strength: STRENGTHS[self.strength].into(),
                threshold: THRESHOLDS[self.threshold].into(),
                include_intrusive: self.intrusive,
                categories: Vec::new(),
                rules,
            }),
            points: Some(pb::ActivePoints {
                query: Some(p[0]),
                form: Some(p[1]),
                json: Some(p[2]),
                multipart: Some(p[3]),
                xml: Some(p[4]),
                path: Some(p[5]),
                cookies: Some(p[6]),
                names: Some(p[7]),
                graphql: Some(p[8]),
                protobuf: Some(p[9]),
                headers: Vec::new(),
                default_headers: self.default_headers,
            }),
            limits: Some(pb::JobLimits {
                concurrency: self.concurrency,
                rate_per_s: self.rate,
                max_requests: self.max_requests,
                ..Default::default()
            }),
            per_host: self.per_host,
            max_duration_ms: self.max_minutes * 60_000,
            record_all: self.record_all,
            found_inputs: self.found_inputs,
            scan_forms: Some(self.scan_forms),
            verification: VERIFICATION[self.verification].into(),
            session_profile: Some(self.session_profile.trim().to_string())
                .filter(|s| !s.is_empty()),
            pool: self.pool.trim().to_string(),
            dry_run,
        }
    }
}

#[derive(Default)]
pub struct ActiveUi {
    dialog: Option<ActiveDialog>,
    rules: Option<(Vec<pb::ActiveRuleInfo>, pb::ActivePolicy)>,
}

impl App {
    fn open_active(&mut self, target: Target) {
        let mut d = ActiveDialog::new(target);
        if let Some((r, p)) = &self.active.rules {
            d.set_rules(r, p);
        }
        // Always refresh: the default policy may have changed.
        self.backend.active_rules();
        self.active.dialog = Some(d);
    }

    /// "Active scan…" on a History flow.
    pub(super) fn open_active_flow(&mut self, id: i64) {
        self.open_active(Target::Flow(id));
    }

    /// "Active scan…" on several flows (an import's requests).
    pub(super) fn open_active_flows(&mut self, ids: Vec<i64>, label: String) {
        self.open_active(Target::Flows { ids, label });
    }

    /// "Scan untested" in the API view: operations of a stored model, by
    /// key (all of them when `operations` is empty).
    pub(super) fn open_active_api(
        &mut self,
        api: i64,
        operations: Vec<String>,
        include_unsafe: bool,
        label: String,
    ) {
        self.open_active(Target::Api {
            api,
            operations,
            include_unsafe,
            label,
        });
    }

    /// "Active scan…" on a site-map node: its host and path subtree.
    pub(super) fn open_active_subtree(&mut self, host: &str, path: &str) {
        let path = if path.starts_with('/') {
            path.trim_end_matches('/').to_string()
        } else {
            String::new()
        };
        self.open_active(Target::Subtree {
            host: host.to_string(),
            path,
        });
    }

    pub(super) fn active_reply(&mut self, r: Reply) {
        match r {
            Reply::ActiveRules(rules, policy) => {
                if let Some(d) = &mut self.active.dialog
                    && d.rules.is_empty()
                {
                    d.set_rules(&rules, &policy);
                }
                self.active.rules = Some((rules, *policy));
            }
            Reply::ActiveScan(j) => {
                let Some(d) = &mut self.active.dialog else {
                    return;
                };
                d.busy = false;
                if j.state == "preview" {
                    d.plan = Some(Ok(*j));
                } else {
                    self.active.dialog = None;
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            _ => {}
        }
    }

    /// A failed active scan start or preview: shown in the dialog.
    pub(super) fn active_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op != "StartActiveScan" && op != "ListActiveRules" {
            return false;
        }
        match &mut self.active.dialog {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(format!("[{}] {}", err.code, err.message)));
                true
            }
            None => false,
        }
    }

    /// The "Active scan" dialog, when open.
    pub(super) fn active_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.active.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("active-scan")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(720.0));
            ui.heading(format!("Active scan: {}", d.title()));
            ui.label(
                RichText::new(
                    "Attack-variant requests against each insertion point, sent by the daemon \
                     through the scope-checked connector (out-of-scope requests are refused and \
                     counted). Redirects are not followed. Only probes that back a finding are \
                     recorded, unless you ask for all.",
                )
                .weak(),
            );
            egui::Grid::new("active-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Strength");
                    ui.horizontal(|ui| {
                        for (i, s) in STRENGTHS.iter().enumerate() {
                            ui.radio_value(&mut d.strength, i, *s);
                        }
                        ui.separator();
                        ui.label("report at confidence");
                        for (i, s) in THRESHOLDS.iter().enumerate() {
                            ui.radio_value(&mut d.threshold, i, *s);
                        }
                    });
                    ui.end_row();
                    ui.label("Verify findings");
                    ui.horizontal(|ui| {
                        for (i, s) in VERIFICATION.iter().enumerate() {
                            ui.radio_value(&mut d.verification, i, *s);
                        }
                    })
                    .response
                    .on_hover_text(
                        "Re-test each finding with fresh payloads against controls before it is                          recorded; the outcome sets its tier (confirmed, likely, tentative,                          refuted). Standard re-tests Medium and above within a fifth of the                          request budget; thorough re-tests everything, with more rounds, within                          half of it.",
                    );
                    ui.end_row();
                    ui.label("Rules");
                    ui.vertical(|ui| {
                        if d.rules.is_empty() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new("loading rules…").weak());
                            });
                        } else {
                            let total = d.rules.len();
                            let on_total = d.rules.iter().filter(|(_, on)| *on).count();
                            ui.horizontal(|ui| {
                                if ui.small_button("Enable all").clicked() {
                                    for (_, on) in &mut d.rules {
                                        *on = true;
                                    }
                                }
                                if ui.small_button("Disable all").clicked() {
                                    for (_, on) in &mut d.rules {
                                        *on = false;
                                    }
                                }
                                ui.label(RichText::new(format!("{on_total} of {total} on")).weak());
                            });
                            // Group by category under collapsible headers so the
                            // list stays short; a category header toggles its rules.
                            egui::ScrollArea::vertical()
                                .max_height(crate::panes::z(280.0))
                                .show(ui, |ui| {
                                    for (key, label) in RULE_CATEGORIES {
                                        let idx: Vec<usize> = d
                                            .rules
                                            .iter()
                                            .enumerate()
                                            .filter(|(_, (r, _))| category_is(&r.category, key))
                                            .map(|(i, _)| i)
                                            .collect();
                                        if idx.is_empty() {
                                            continue;
                                        }
                                        let on_here = idx.iter().filter(|&&i| d.rules[i].1).count();
                                        let mut all = on_here == idx.len();
                                        egui::CollapsingHeader::new(RichText::new(format!(
                                            "{label}  ({on_here}/{})",
                                            idx.len()
                                        )))
                                        .id_salt(*key)
                                        .default_open(false)
                                        .show(ui, |ui| {
                                            if ui
                                                .checkbox(&mut all, "all in this category")
                                                .changed()
                                            {
                                                for &i in &idx {
                                                    d.rules[i].1 = all;
                                                }
                                            }
                                            for &i in &idx {
                                                let (r, on) = &mut d.rules[i];
                                                let text = format!(
                                                    "{}  ({}, ZAP {}, CWE-{}){}",
                                                    r.name,
                                                    r.id,
                                                    r.zap_plugin_id,
                                                    r.cwe,
                                                    if r.intrusive { "  INTRUSIVE" } else { "" }
                                                );
                                                ui.checkbox(on, text);
                                            }
                                        });
                                    }
                                });
                        }
                        ui.checkbox(
                            &mut d.intrusive,
                            "Allow intrusive rules (may change state or load the target)",
                        );
                    });
                    ui.end_row();
                    ui.label("Insertion points");
                    ui.horizontal_wrapped(|ui| {
                        for (i, n) in POINTS.iter().enumerate() {
                            ui.checkbox(&mut d.points[i], *n);
                        }
                        ui.checkbox(&mut d.default_headers, "headers (UA, Referer, XFF)");
                    });
                    ui.end_row();
                    ui.label("Limits");
                    ui.horizontal(|ui| {
                        ui.label("concurrent");
                        ui.add(egui::DragValue::new(&mut d.concurrency).range(1..=64));
                        ui.label("per second");
                        ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=1000.0));
                        ui.label("max requests");
                        ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=1_000_000));
                    });
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.label("per host (0: none)");
                        ui.add(egui::DragValue::new(&mut d.per_host).range(0..=1_000_000));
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
                    ui.label("Resource pool");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.pool)
                            .desired_width(crate::panes::z(260.0))
                            .hint_text("optional: share a budget (Dashboard)"),
                    )
                    .on_hover_text(
                        "Draw concurrency and rate from this named resource pool, shared with \
                         every other job on it, instead of the limits above. Leave empty to use \
                         the scan's own budget.",
                    );
                    ui.end_row();
                    ui.label("Record");
                    ui.checkbox(
                        &mut d.record_all,
                        "every probe (not only those behind a finding)",
                    );
                    ui.end_row();
                    ui.label("Found inputs");
                    ui.checkbox(
                        &mut d.found_inputs,
                        "also attack hidden inputs Param Miner found here",
                    );
                    ui.end_row();
                    ui.label("Page forms");
                    ui.checkbox(
                        &mut d.scan_forms,
                        "also scan the HTML forms found on each page",
                    );
                    ui.end_row();
                });
            let intrusive_on = d.intrusive && d.rules.iter().any(|(r, on)| *on && r.intrusive);
            if intrusive_on {
                ui.label(
                    RichText::new(
                        "Intrusive rules may change state on the target or load it heavily.",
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
                ui.add_enabled_ui(!d.busy && !d.rules.is_empty(), |ui| {
                    if ui.button("Preview").clicked() {
                        send = Some(true);
                    }
                    if ui
                        .button(RichText::new("Start scan").strong())
                        .on_hover_text("Sends attack requests to the targets (in scope only)")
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
            self.backend.start_active_scan(d.request(dry_run));
        }
        if keep {
            self.active.dialog = Some(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, enabled: bool) -> pb::ActiveRuleInfo {
        pb::ActiveRuleInfo {
            id: id.into(),
            enabled,
            ..Default::default()
        }
    }

    #[test]
    fn the_request_names_every_rule_and_the_ticked_points() {
        let mut d = ActiveDialog::new(Target::Subtree {
            host: "app.test".into(),
            path: "/api".into(),
        });
        let policy = pb::ActivePolicy {
            strength: "high".into(),
            threshold: "medium".into(),
            ..Default::default()
        };
        d.set_rules(&[rule("a", true), rule("b", false)], &policy);
        d.points[5] = true;
        let r = d.request(true);
        assert!(r.dry_run);
        let p = r.policy.unwrap();
        assert_eq!(
            (p.strength.as_str(), p.threshold.as_str()),
            ("high", "medium")
        );
        assert_eq!(p.rules["a"].enabled, Some(true));
        assert_eq!(p.rules["b"].enabled, Some(false));
        assert!(!p.include_intrusive);
        let pts = r.points.unwrap();
        assert_eq!(
            (pts.query, pts.path, pts.cookies, pts.graphql),
            (Some(true), Some(true), Some(false), Some(true))
        );
        assert_eq!(POINTS[8], "graphql");
        d.points[8] = false;
        let r2 = d.request(true);
        assert_eq!(r2.points.unwrap().graphql, Some(false));
        assert_eq!(POINTS[9], "protobuf");
        assert_eq!(pts.protobuf, Some(true));
        d.points[9] = false;
        assert_eq!(d.request(true).points.unwrap().protobuf, Some(false));
        match r.targets.unwrap() {
            pb::start_active_scan_request::Targets::Subtree(s) => {
                assert_eq!((s.host.as_str(), s.path.as_str()), ("app.test", "/api"));
            }
            _ => panic!("not a subtree"),
        }
        assert_eq!(r.max_duration_ms, 0);
        assert_eq!(r.session_profile, None);
    }

    #[test]
    fn an_api_target_names_the_model_and_its_operations() {
        let d = ActiveDialog::new(Target::Api {
            api: 3,
            operations: vec!["GET /pets".into()],
            include_unsafe: false,
            label: "Pets: 1 untested".into(),
        });
        assert_eq!(d.title(), "Pets: 1 untested");
        match d.request(false).targets.unwrap() {
            pb::start_active_scan_request::Targets::Api(a) => {
                assert_eq!(a.api, 3);
                assert_eq!(a.operations, ["GET /pets"]);
                assert!(!a.include_unsafe);
            }
            _ => panic!("not an API target"),
        }
    }
}
