//! The Components view (module `vuln`): the libraries, frameworks and server
//! software the daemon named in captured traffic, and the published
//! vulnerabilities of their versions. A version match is never a confirmed
//! vulnerability; only the "Confirm CVEs…" job, which runs each advisory's
//! linked checks against the target, can mark one confirmed. This view only
//! asks and shows; the daemon does the fingerprinting and matching.

use eframe::egui::{self, RichText};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED, View};
use crate::client::{ApiError, VulnKind};

/// Rows asked for per page.
const PAGE: usize = 200;

/// One component, as `ListComponents` / `GetComponent` returns it (the store's
/// `Component`, the fields this view shows).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct Comp {
    pub id: i64,
    pub host: String,
    pub port: u16,
    pub name: String,
    pub package: Option<String>,
    pub cpe: Option<String>,
    pub version: Option<String>,
    pub precision: String,
    pub source: String,
    pub strength: String,
    pub evidence: String,
    pub backportable: bool,
    pub urls: Vec<String>,
    pub first_flow: i64,
    pub last_flow: i64,
    pub data: Option<String>,
    pub advisories: usize,
    pub undecided: usize,
    pub finding_id: Option<i64>,
}

impl Comp {
    fn label(&self) -> String {
        match &self.version {
            Some(v) if !v.is_empty() => format!("{} {v}", self.name),
            _ => self.name.clone(),
        }
    }
}

/// One advisory, as the component detail returns it (the store's
/// `ComponentAdvisory`, the fields this view shows).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct Advisory {
    pub id: String,
    pub ids: Vec<String>,
    pub title: String,
    /// `version_affected`, `conditions_seen`, `confirmed` or `not_reproduced`.
    pub state: String,
    /// `seen`, `not_seen`, `unknown`.
    pub conditions: String,
    pub partial: bool,
    pub disputed: bool,
    pub cvss_vector: Option<String>,
    pub cvss_version: Option<String>,
    pub cvss_score: Option<f64>,
    pub cvss_source: Option<String>,
    pub cwe: Vec<u32>,
    pub exploited: Option<String>,
    pub fixed: Option<String>,
    pub data: String,
    pub finding_id: Option<i64>,
    pub needs: Vec<Need>,
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct Need {
    pub what: String,
    /// `seen`, `not_seen`, `unknown`.
    pub answer: String,
}

/// A component's finding, when it has one.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct FindingRef {
    pub id: i64,
    pub title: String,
    pub severity: String,
    pub tier: String,
    pub status: String,
}

/// `GetComponent`'s reply.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Detail {
    pub component: Comp,
    pub advisories: Vec<Advisory>,
    pub finding: Option<FindingRef>,
}

/// What a confirm run targets.
#[derive(Clone)]
enum ConfirmTarget {
    Component { id: i64, label: String },
    Host { host: String, port: u16 },
}

/// The "Confirm CVEs…" modal: run each advisory's linked checks against the
/// target through the active and template scanners. Intrusive and opt-in.
struct ConfirmDialog {
    target: ConfirmTarget,
    verification: usize,
    rate: f64,
    max_requests: u64,
    max_minutes: u64,
    session_profile: String,
    busy: bool,
    /// The plan (dry run, state "preview") or an error.
    plan: Option<Result<Value, String>>,
}

/// Verification levels, as the daemon names them.
const VERIFY: [&str; 3] = ["standard", "thorough", "off"];

impl ConfirmDialog {
    fn new(target: ConfirmTarget) -> Self {
        ConfirmDialog {
            target,
            verification: 0,
            rate: 5.0,
            max_requests: 2000,
            max_minutes: 0,
            session_profile: String::new(),
            busy: false,
            plan: None,
        }
    }

    fn title(&self) -> String {
        match &self.target {
            ConfirmTarget::Component { label, .. } => label.clone(),
            ConfirmTarget::Host { host, port } => format!("{host}:{port}"),
        }
    }

    fn request(&self, dry_run: bool) -> Value {
        let mut r = json!({
            "verification": VERIFY[self.verification],
            "rate": self.rate,
            "max_requests": self.max_requests,
            "max_duration_ms": self.max_minutes * 60_000,
            "dry_run": dry_run,
        });
        let o = r.as_object_mut().unwrap();
        match &self.target {
            ConfirmTarget::Component { id, .. } => {
                o.insert("component".into(), json!(id));
            }
            ConfirmTarget::Host { host, port } => {
                o.insert("host".into(), json!(host));
                o.insert("port".into(), json!(port));
            }
        }
        let profile = self.session_profile.trim();
        if !profile.is_empty() {
            o.insert("session_profile".into(), json!(profile));
        }
        r
    }
}

#[derive(Default)]
pub struct VulnUi {
    loaded: bool,
    // Component-list filters.
    host: String,
    contains: String,
    vulnerability: String,
    with_advisories: bool,
    components: Vec<Comp>,
    total: i64,
    total_with_advisories: i64,
    next_after: Option<i64>,
    /// The vulnerability data in use, for the header line.
    data: String,
    /// The component shown on the right.
    selected: Option<i64>,
    detail: Option<Detail>,
    // Ad-hoc lookup.
    lookup_product: String,
    lookup_version: String,
    lookup: Option<Value>,
    confirm: Option<ConfirmDialog>,
    error: Option<String>,
}

fn trimmed(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

impl VulnUi {
    /// The `ListComponents` request for the current filters.
    fn query(&self, after: i64) -> Value {
        json!({
            "host": trimmed(&self.host),
            "contains": trimmed(&self.contains),
            "vulnerability": trimmed(&self.vulnerability),
            "with_advisories": self.with_advisories,
            "after": after,
            "limit": PAGE,
        })
    }
}

/// How an advisory's state reads, and its colour.
fn state_label(a: &Advisory) -> (&'static str, Option<egui::Color32>) {
    match a.state.as_str() {
        "confirmed" => ("confirmed", Some(RED)),
        "not_reproduced" => ("not reproduced", None),
        "conditions_seen" => ("conditions seen", Some(AMBER)),
        _ => ("version match", None),
    }
}

impl App {
    /// Open the Components view (from the menu or a jump).
    pub(super) fn vuln_view(&mut self, ui: &mut egui::Ui) {
        if !self.vuln.loaded {
            self.vuln.loaded = true;
            self.reload_components(0);
        }
        self.components_body(ui);
    }

    fn reload_components(&mut self, after: i64) {
        let kind = if after == 0 {
            VulnKind::Components
        } else {
            VulnKind::MoreComponents
        };
        self.backend.vuln_json(kind, self.vuln.query(after));
    }

    fn select_component(&mut self, id: Option<i64>) {
        self.vuln.selected = id;
        self.vuln.detail = None;
        if let Some(id) = id {
            self.backend
                .vuln_json(VulnKind::Component, json!({ "id": id }));
        }
    }

    pub(super) fn vuln_reply(&mut self, kind: VulnKind, v: Value) {
        self.vuln.error = None;
        match kind {
            VulnKind::Components | VulnKind::MoreComponents => {
                let page: Vec<Comp> = v
                    .get("components")
                    .and_then(|c| serde_json::from_value(c.clone()).ok())
                    .unwrap_or_default();
                self.vuln.total = v.get("total").and_then(Value::as_i64).unwrap_or(0);
                self.vuln.total_with_advisories = v
                    .get("total_with_advisories")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                self.vuln.next_after = v.get("next_after").and_then(Value::as_i64);
                if let Some(d) = v.get("data").and_then(Value::as_str) {
                    self.vuln.data = d.to_owned();
                }
                if kind == VulnKind::Components {
                    self.vuln.components = page;
                } else {
                    self.vuln.components.extend(page);
                }
            }
            VulnKind::Component => {
                if let Ok(d) = serde_json::from_value::<Detail>(v)
                    && self.vuln.selected == Some(d.component.id)
                {
                    self.vuln.detail = Some(d);
                }
            }
            VulnKind::Lookup => self.vuln.lookup = Some(v),
            VulnKind::ConfirmPreview => {
                if let Some(d) = &mut self.vuln.confirm {
                    d.busy = false;
                    d.plan = Some(Ok(v));
                }
            }
            VulnKind::Confirm => {
                let id = v.get("id").and_then(Value::as_i64).unwrap_or(0);
                self.vuln.confirm = None;
                self.log
                    .info(format!("confirm started as job #{id}; see the Dashboard"));
                self.view = View::Dashboard;
                self.backend.list_jobs();
            }
        }
    }

    pub(super) fn vuln_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "StartVulnConfirm" => {
                if let Some(d) = &mut self.vuln.confirm {
                    d.busy = false;
                    d.plan = Some(Err(msg));
                } else {
                    self.vuln.error = Some(msg);
                }
                true
            }
            "ListComponents" | "GetComponent" | "LookupVulnerabilities" => {
                self.vuln.error = Some(msg);
                true
            }
            _ => false,
        }
    }

    fn components_body(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.heading("Components");
            ui.label(
                RichText::new(format!(
                    "{} found, {} with known advisories",
                    self.vuln.total, self.vuln.total_with_advisories
                ))
                .weak(),
            );
            if !self.vuln.data.is_empty() {
                ui.label(RichText::new(format!("· data: {}", self.vuln.data)).weak());
            }
        });
        ui.label(
            RichText::new(
                "A vulnerable version is not a confirmed vulnerability. Use \"Confirm CVEs…\" to \
                 run each advisory's linked checks against the target.",
            )
            .weak()
            .italics(),
        );
        if let Some(e) = &self.vuln.error {
            ui.colored_label(RED, e);
        }
        ui.separator();

        // Filters.
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Host:");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.vuln.host)
                        .hint_text("any")
                        .desired_width(crate::panes::z(140.0)),
                )
                .lost_focus();
            ui.label("Contains:");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.vuln.contains)
                        .hint_text("name, package or CPE")
                        .desired_width(crate::panes::z(160.0)),
                )
                .lost_focus();
            ui.label("CVE:");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.vuln.vulnerability)
                        .hint_text("any")
                        .desired_width(crate::panes::z(120.0)),
                )
                .lost_focus();
            reload |= ui
                .checkbox(&mut self.vuln.with_advisories, "With advisories only")
                .changed();
            if ui.button("Refresh").clicked() {
                reload = true;
            }
        });
        if reload {
            self.reload_components(0);
        }

        self.lookup_panel(ui);

        ui.separator();
        self.components_split(ui);
    }

    /// Ad-hoc "is this product and version known vulnerable?" counter.
    fn lookup_panel(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Look up a product and version")
            .id_salt("vuln-lookup")
            .show(ui, |ui| {
                let mut go = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label("Product:");
                    go |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.vuln.lookup_product)
                                .hint_text("jquery, nginx, pkg:npm/lodash …")
                                .desired_width(crate::panes::z(220.0)),
                        )
                        .lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.label("Version:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vuln.lookup_version)
                            .hint_text("1.2.3")
                            .desired_width(crate::panes::z(100.0)),
                    );
                    if ui.button("Look up").clicked() {
                        go = true;
                    }
                });
                if go && !self.vuln.lookup_product.trim().is_empty() {
                    self.backend.vuln_json(
                        VulnKind::Lookup,
                        json!({
                            "product": self.vuln.lookup_product.trim(),
                            "version": self.vuln.lookup_version.trim(),
                        }),
                    );
                }
                if let Some(v) = &self.vuln.lookup {
                    lookup_results(ui, v);
                }
            });
    }

    fn components_split(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("vuln-components")
            .resizable(true)
            .default_size(360.0)
            .min_size(240.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.components_list(ui);
            });
        egui::ScrollArea::vertical()
            .id_salt("vuln-detail-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.component_detail(ui);
            });
    }

    fn components_list(&mut self, ui: &mut egui::Ui) {
        let mut pick: Option<i64> = None;
        let mut load_more = false;
        egui::ScrollArea::vertical()
            .id_salt("vuln-list-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.vuln.components.is_empty() {
                    ui.label(RichText::new("No components yet.").weak());
                    return;
                }
                for c in &self.vuln.components {
                    let selected = self.vuln.selected == Some(c.id);
                    let mut text = RichText::new(c.label());
                    if c.advisories > 0 {
                        text = text.color(if c.finding_id.is_some() { RED } else { AMBER });
                    }
                    if ui.selectable_label(selected, text).clicked() {
                        pick = Some(c.id);
                    }
                    ui.horizontal(|ui| {
                        ui.add_space(crate::panes::z(12.0));
                        let mut line = format!("{}:{}", c.host, c.port);
                        if c.advisories > 0 {
                            line.push_str(&format!(" · {} advisories", c.advisories));
                        }
                        if c.undecided > 0 {
                            line.push_str(&format!(" · {} undecided", c.undecided));
                        }
                        ui.label(RichText::new(line).weak().small());
                    });
                }
                if self.vuln.next_after.is_some() && ui.button("Load more").clicked() {
                    load_more = true;
                }
            });
        if let Some(id) = pick {
            self.select_component(Some(id));
        } else if load_more && let Some(after) = self.vuln.next_after {
            // Append the next page; the selection stays.
            self.reload_components(after);
        }
    }

    fn component_detail(&mut self, ui: &mut egui::Ui) {
        let Some(detail) = self.vuln.detail.clone() else {
            ui.label(RichText::new("Select a component to see its advisories.").weak());
            return;
        };
        let c = &detail.component;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.heading(c.label());
                    if ui.button("Confirm CVEs…").clicked() {
                        self.vuln.confirm = Some(ConfirmDialog::new(ConfirmTarget::Component {
                            id: c.id,
                            label: c.label(),
                        }));
                    }
                    if ui.button("Confirm host…").clicked() {
                        self.vuln.confirm = Some(ConfirmDialog::new(ConfirmTarget::Host {
                            host: c.host.clone(),
                            port: c.port,
                        }));
                    }
                });
                egui::Grid::new("vuln-detail")
                    .num_columns(2)
                    .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Host").weak());
                        ui.label(format!("{}:{}", c.host, c.port));
                        ui.end_row();
                        if let Some(p) = &c.package {
                            ui.label(RichText::new("Package").weak());
                            ui.label(p);
                            ui.end_row();
                        }
                        if let Some(cpe) = &c.cpe {
                            ui.label(RichText::new("CPE").weak());
                            ui.label(cpe);
                            ui.end_row();
                        }
                        ui.label(RichText::new("Version").weak());
                        let mut ver = c.version.clone().unwrap_or_default();
                        if ver.is_empty() {
                            ver = "unknown".into();
                        }
                        if c.precision != "exact" && !c.precision.is_empty() {
                            ver.push_str(&format!(" ({})", c.precision));
                        }
                        if c.backportable {
                            ver.push_str(" · may be distribution-patched");
                        }
                        ui.label(ver);
                        ui.end_row();
                        ui.label(RichText::new("Found by").weak());
                        ui.label(format!("{} ({})", c.source, c.strength));
                        ui.end_row();
                        if let Some(d) = &c.data {
                            ui.label(RichText::new("Compared with").weak());
                            ui.label(d);
                            ui.end_row();
                        }
                    });
                if !c.evidence.is_empty() {
                    ui.label(
                        RichText::new(format!("Evidence: {}", c.evidence))
                            .weak()
                            .small(),
                    );
                }
                for (i, u) in c.urls.iter().take(6).enumerate() {
                    if i == 0 {
                        ui.add_space(crate::panes::z(2.0));
                    }
                    ui.label(RichText::new(u).weak().small());
                }
                if let Some(f) = &detail.finding {
                    ui.add_space(crate::panes::z(4.0));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Finding:").strong());
                        if ui
                            .link(format!("#{} {} ({}/{})", f.id, f.title, f.severity, f.tier))
                            .clicked()
                        {
                            self.findings_select(f.id);
                            self.view = View::Findings;
                        }
                    });
                }

                ui.separator();
                if detail.advisories.is_empty() {
                    ui.label(
                        RichText::new("No known advisories for this version in the loaded data.")
                            .weak(),
                    );
                    return;
                }
                ui.label(RichText::new(format!("{} advisories", detail.advisories.len())).strong());
                for a in &detail.advisories {
                    advisory_row(ui, a);
                }
            });
    }
}

/// Render the lookup counts (the daemon gives totals, not the advisory list).
fn lookup_results(ui: &mut egui::Ui, v: &Value) {
    let results = v.get("results").and_then(Value::as_array);
    match results {
        Some(rs) if !rs.is_empty() => {
            for r in rs {
                let name = r.get("name").and_then(Value::as_str).unwrap_or("?");
                let eco = r.get("ecosystem").and_then(Value::as_str).unwrap_or("");
                let ver = r.get("version").and_then(Value::as_str).unwrap_or("");
                let prec = r.get("precision").and_then(Value::as_str).unwrap_or("");
                let adv = r.get("advisories").and_then(Value::as_u64).unwrap_or(0);
                let und = r.get("undecided").and_then(Value::as_u64).unwrap_or(0);
                let mut line = format!("{name} ({eco}) {ver}");
                if !prec.is_empty() && prec != "exact" {
                    line.push_str(&format!(" [{prec}]"));
                }
                line.push_str(&format!(" — {adv} advisories"));
                if und > 0 {
                    line.push_str(&format!(", {und} undecided"));
                }
                let colour = if adv > 0 { Some(AMBER) } else { None };
                let mut text = RichText::new(line);
                if let Some(c) = colour {
                    text = text.color(c);
                }
                ui.label(text);
            }
            ui.label(
                RichText::new(
                    "A match is a version in an advisory's range, not a confirmed vulnerability.",
                )
                .weak()
                .small()
                .italics(),
            );
        }
        _ => {
            ui.label(RichText::new("No package recognised for that product.").weak());
        }
    }
}

fn advisory_row(ui: &mut egui::Ui, a: &Advisory) {
    ui.add_space(crate::panes::z(4.0));
    let (state, colour) = state_label(a);
    ui.horizontal_wrapped(|ui| {
        let id = if a.id.is_empty() {
            a.ids.first().cloned().unwrap_or_else(|| "advisory".into())
        } else {
            a.id.clone()
        };
        ui.label(RichText::new(id).strong());
        let mut s = RichText::new(format!("[{state}]"));
        if let Some(col) = colour {
            s = s.color(col);
        }
        ui.label(s);
        if a.finding_id.is_some() {
            ui.label(RichText::new("confirmed by a finding").color(RED).small());
        }
        if a.exploited.is_some() {
            ui.label(RichText::new("known exploited").color(AMBER).small());
        }
        if a.partial {
            ui.label(RichText::new("some versions only").weak().small());
        }
        if a.disputed {
            ui.label(RichText::new("disputed").weak().small());
        }
    });
    if !a.title.is_empty() {
        ui.label(a.title.clone());
    }
    ui.horizontal_wrapped(|ui| {
        if let (Some(score), Some(ver)) = (a.cvss_score, &a.cvss_version) {
            let src = a.cvss_source.as_deref().unwrap_or("?");
            ui.label(
                RichText::new(format!("CVSS {ver} {score} ({src})"))
                    .weak()
                    .small(),
            );
        }
        if !a.cwe.is_empty() {
            let cwe = a
                .cwe
                .iter()
                .map(|n| format!("CWE-{n}"))
                .collect::<Vec<_>>()
                .join(", ");
            ui.label(RichText::new(cwe).weak().small());
        }
        if let Some(f) = &a.fixed {
            ui.label(RichText::new(format!("fixed in {f}")).color(GREEN).small());
        }
        ui.label(RichText::new(format!("data: {}", a.data)).weak().small());
    });
    // Conditions: what the advisory needs besides the version.
    if a.conditions != "unknown" || !a.needs.is_empty() {
        let cond = match a.conditions.as_str() {
            "seen" => "conditions seen",
            "not_seen" => "conditions ruled out",
            _ => "conditions unknown",
        };
        ui.label(RichText::new(cond).weak().small());
        for n in &a.needs {
            let mark = match n.answer.as_str() {
                "seen" => "seen",
                "not_seen" => "ruled out",
                _ => "unknown",
            };
            ui.label(
                RichText::new(format!("    {} — {mark}", n.what))
                    .weak()
                    .small(),
            );
        }
    }
    if !a.note.is_empty() {
        ui.label(RichText::new(a.note.clone()).weak().small().italics());
    }
    ui.separator();
}

impl App {
    /// The "Confirm CVEs…" modal, when open.
    pub(super) fn vuln_confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.vuln.confirm.take() else {
            return;
        };
        let mut keep = true;
        let mut send: Option<bool> = None;
        egui::Modal::new(egui::Id::unique("vuln-confirm")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(620.0));
            ui.heading(format!("Confirm CVEs: {}", d.title()));
            ui.label(
                RichText::new(
                    "Runs each advisory's linked checks (active rules the feed maps to the CVE, \
                     and templates in your own folders whose classification names it) against \
                     the target through the scope-checked scanners. A check that fires marks \
                     the advisory confirmed and links its finding; one that stays quiet leaves \
                     the version match as it is. Intrusive.",
                )
                .weak(),
            );
            ui.separator();
            egui::Grid::new("vuln-confirm-form")
                .num_columns(2)
                .spacing([crate::panes::z(12.0), crate::panes::z(4.0)])
                .show(ui, |ui| {
                    ui.label("Verify findings");
                    egui::ComboBox::from_id_salt("vuln-confirm-verify")
                        .selected_text(VERIFY[d.verification])
                        .show_ui(ui, |ui| {
                            for (i, v) in VERIFY.iter().enumerate() {
                                ui.selectable_value(&mut d.verification, i, *v);
                            }
                        });
                    ui.end_row();
                    ui.label("Requests/second");
                    ui.add(egui::DragValue::new(&mut d.rate).range(0.1..=100.0));
                    ui.end_row();
                    ui.label("Max requests");
                    ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=100_000));
                    ui.end_row();
                    ui.label("Max minutes (0 = no limit)");
                    ui.add(egui::DragValue::new(&mut d.max_minutes).range(0..=1440));
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .hint_text("none")
                            .desired_width(crate::panes::z(160.0)),
                    );
                    ui.end_row();
                });

            if let Some(plan) = &d.plan {
                ui.separator();
                match plan {
                    Ok(v) => confirm_plan(ui, v),
                    Err(e) => {
                        ui.colored_label(RED, e);
                    }
                }
            }

            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!d.busy, egui::Button::new("Preview"))
                    .clicked()
                {
                    send = Some(true);
                }
                if ui
                    .add_enabled(!d.busy, egui::Button::new("Confirm"))
                    .clicked()
                {
                    send = Some(false);
                }
                if ui.button("Cancel").clicked() {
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
            let kind = if dry_run {
                VulnKind::ConfirmPreview
            } else {
                VulnKind::Confirm
            };
            self.backend.vuln_json(kind, d.request(dry_run));
        }
        if keep {
            self.vuln.confirm = Some(d);
        }
    }
}

/// Render a confirm preview (a planned job's JSON: id 0, state "preview").
fn confirm_plan(ui: &mut egui::Ui, v: &Value) {
    if let Some(msg) = v.get("message").and_then(Value::as_str) {
        ui.label(RichText::new(msg).strong());
    }
    let cfg = v.get("config");
    let count = |key: &str| {
        cfg.and_then(|c| c.get(key))
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0)
    };
    let advisories = cfg
        .and_then(|c| c.get("advisories"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rules = count("active_rules");
    let templates = count("template_ids");
    ui.label(
        RichText::new(format!(
            "{advisories} advisory(s), {rules} active rule(s), {templates} template(s)"
        ))
        .small(),
    );
    if rules == 0 && templates == 0 {
        ui.label(
            RichText::new("No CVE here has a check to run; nothing would be sent.")
                .weak()
                .small(),
        );
    }
    let no_check: Vec<&str> = cfg
        .and_then(|c| c.get("no_check"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !no_check.is_empty() {
        ui.label(
            RichText::new(format!("No check for: {}", no_check.join(", ")))
                .weak()
                .small(),
        );
    }
    if cfg
        .and_then(|c| c.get("intrusive"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        ui.label(
            RichText::new("Some checks are intrusive.")
                .color(AMBER)
                .small(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_component_filter_carries_the_fields() {
        let mut ui = VulnUi {
            host: " demo.local ".into(),
            contains: "jquery".into(),
            with_advisories: true,
            ..Default::default()
        };
        let q = ui.query(0);
        assert_eq!(q["host"], "demo.local");
        assert_eq!(q["contains"], "jquery");
        assert_eq!(q["with_advisories"], true);
        assert_eq!(q["vulnerability"], Value::Null);
        assert_eq!(q["after"], 0);
        // Blank fields drop to null.
        ui.host.clear();
        assert_eq!(ui.query(7)["host"], Value::Null);
        assert_eq!(ui.query(7)["after"], 7);
    }

    #[test]
    fn a_component_confirm_names_the_component_and_omits_an_empty_profile() {
        let d = ConfirmDialog::new(ConfirmTarget::Component {
            id: 42,
            label: "jquery 1.4.2".into(),
        });
        let r = d.request(true);
        assert_eq!(r["component"], 42);
        assert!(r.get("host").is_none());
        assert_eq!(r["dry_run"], true);
        assert_eq!(r["verification"], "standard");
        assert!(r.get("session_profile").is_none());
    }

    #[test]
    fn a_host_confirm_names_the_host_and_keeps_a_profile() {
        let mut d = ConfirmDialog::new(ConfirmTarget::Host {
            host: "demo.local".into(),
            port: 8443,
        });
        d.session_profile = " admin ".into();
        d.max_minutes = 10;
        let r = d.request(false);
        assert_eq!(r["host"], "demo.local");
        assert_eq!(r["port"], 8443);
        assert!(r.get("component").is_none());
        assert_eq!(r["dry_run"], false);
        assert_eq!(r["session_profile"], "admin");
        assert_eq!(r["max_duration_ms"], 600_000);
    }

    #[test]
    fn a_component_labels_with_its_version() {
        let c = Comp {
            name: "nginx".into(),
            version: Some("1.18.0".into()),
            ..Default::default()
        };
        assert_eq!(c.label(), "nginx 1.18.0");
        let c = Comp {
            name: "nginx".into(),
            version: None,
            ..Default::default()
        };
        assert_eq!(c.label(), "nginx");
    }
}
