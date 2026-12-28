//! The Findings view's verification panel (V9 of the scanner verification
//! engine): a finding's verification history, how to reproduce it by hand
//! (`GetFindingProof`), a retest (`StartRetest`), "suppress similar"
//! (`SuggestSuppressRule`) and the editor of the project's suppression
//! rules (`GetSuppressRules`, `TestSuppressRules`, `SetSuppressRules`).
//!
//! Every call is one RPC; the daemon checks and applies everything. The
//! window-free parts (rule drafts, requests) are unit-tested below.

use std::sync::mpsc::{Receiver, TryRecvError};

use egui::{Color32, RichText};
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{AMBER, App, BLUE, GREEN, RED};
use crate::client::FindingsCall;
use crate::state;

/// Verification tiers, strongest first.
pub const TIERS: [&str; 4] = ["confirmed", "likely", "tentative", "refuted"];

pub fn tier_color(tier: &str) -> Color32 {
    match tier {
        "confirmed" => GREEN,
        "likely" => BLUE,
        "tentative" => AMBER,
        _ => Color32::GRAY,
    }
}

/// A verification or retest outcome's colour.
fn outcome_color(outcome: &str) -> Color32 {
    match outcome {
        "confirmed" | "reproduced" => GREEN,
        "refuted" => Color32::GRAY,
        "not_reproduced" => BLUE,
        _ => AMBER,
    }
}

/// One call in flight, its answer polled each frame.
type Pending<T> = Option<Receiver<Result<T, String>>>;

/// The answer of a pending call, once it has come.
fn poll<T>(rx: &mut Pending<T>) -> Option<Result<T, String>> {
    let r = rx.as_ref()?.try_recv();
    match r {
        Ok(v) => {
            *rx = None;
            Some(v)
        }
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => {
            *rx = None;
            Some(Err("the call was dropped".into()))
        }
    }
}

/// A suppression rule as typed (empty fields are left out).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleDraft {
    pub id: String,
    pub enabled: bool,
    pub check: String,
    pub host: String,
    pub path: String,
    pub param: String,
    pub source: String,
    pub evidence: String,
    /// `hide` (refuted) or `downgrade` (at most tentative).
    pub action: String,
    pub note: String,
}

const PATTERNS: [&str; 6] = ["check", "host", "path", "param", "source", "evidence"];

impl RuleDraft {
    /// A new rule with an id not in `taken`.
    pub fn blank(taken: &[RuleDraft]) -> Self {
        let mut n = taken.len() + 1;
        while taken.iter().any(|r| r.id == format!("rule-{n}")) {
            n += 1;
        }
        Self {
            id: format!("rule-{n}"),
            enabled: true,
            action: "hide".into(),
            ..Default::default()
        }
    }

    pub fn from_json(v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Self {
            id: s("id"),
            enabled: v.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            check: s("check"),
            host: s("host"),
            path: s("path"),
            param: s("param"),
            source: s("source"),
            evidence: s("evidence"),
            action: match s("action").as_str() {
                "" => "hide".into(),
                a => a.into(),
            },
            note: s("note"),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(self.id.trim()));
        m.insert("enabled".into(), json!(self.enabled));
        for (k, v) in PATTERNS.iter().zip(self.patterns()) {
            let v = v.trim();
            if !v.is_empty() {
                m.insert((*k).into(), json!(v));
            }
        }
        m.insert("action".into(), json!(self.action));
        if !self.note.trim().is_empty() {
            m.insert("note".into(), json!(self.note.trim()));
        }
        Value::Object(m)
    }

    fn patterns(&self) -> [&str; 6] {
        [
            &self.check,
            &self.host,
            &self.path,
            &self.param,
            &self.source,
            &self.evidence,
        ]
    }

    /// A short line: what it matches and does.
    pub fn summary(&self) -> String {
        let parts: Vec<String> = PATTERNS
            .iter()
            .zip(self.patterns())
            .filter(|(_, v)| !v.trim().is_empty())
            .map(|(k, v)| format!("{k}={}", v.trim()))
            .collect();
        let what = if parts.is_empty() {
            "(no pattern)".to_string()
        } else {
            parts.join(" ")
        };
        format!("{} → {what}", self.action)
    }

    /// Why the daemon would refuse it, as a hint before saving (the daemon
    /// checks it again).
    pub fn problem(&self) -> Option<String> {
        let id = self.id.trim();
        if id.is_empty() || id.len() > 64 {
            return Some("the id needs 1 to 64 characters".into());
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Some("the id takes a-z, 0-9 and -".into());
        }
        if self.patterns().iter().all(|p| p.trim().is_empty()) {
            return Some("name at least one pattern".into());
        }
        None
    }
}

/// The rules of a `GetSuppressRules` or `SetSuppressRules` answer.
pub fn rules_from(v: &Value) -> Vec<RuleDraft> {
    v.get("rules")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(RuleDraft::from_json).collect())
        .unwrap_or_default()
}

pub fn rules_json(rules: &[RuleDraft]) -> Value {
    json!({ "rules": rules.iter().map(RuleDraft::to_json).collect::<Vec<_>>() })
}

/// The first problem among the rules, with the rule's id.
pub fn rules_problem(rules: &[RuleDraft]) -> Option<String> {
    for (i, r) in rules.iter().enumerate() {
        if let Some(p) = r.problem() {
            return Some(format!("rule {} ({}): {p}", i + 1, r.id));
        }
        if rules[..i].iter().any(|o| o.id.trim() == r.id.trim()) {
            return Some(format!("rule {}: the id {} is used twice", i + 1, r.id));
        }
    }
    None
}

/// The retest form.
pub struct RetestDialog {
    /// One finding, or (None) every finding the view's filter selects.
    pub finding: Option<i64>,
    pub filter: pb::FindingFilter,
    /// Findings the view lists (for the title).
    pub listed: usize,
    pub thorough: bool,
    pub mark_fixed: bool,
    pub allow_unsafe: bool,
    pub rate: String,
    pub max_requests: String,
    pub session_profile: String,
    preview: Option<Result<pb::Job, String>>,
    preview_rx: Pending<pb::Job>,
}

impl RetestDialog {
    pub fn new(finding: Option<i64>, filter: pb::FindingFilter, listed: usize) -> Self {
        Self {
            finding,
            filter,
            listed,
            thorough: false,
            mark_fixed: false,
            allow_unsafe: false,
            rate: "5".into(),
            max_requests: "1000".into(),
            session_profile: String::new(),
            preview: None,
            preview_rx: None,
        }
    }

    pub fn request(&self) -> pb::StartRetestRequest {
        let session = self.session_profile.trim();
        pb::StartRetestRequest {
            finding_ids: self.finding.into_iter().collect(),
            filter: if self.finding.is_some() {
                None
            } else {
                Some(self.filter.clone())
            },
            level: if self.thorough {
                "thorough"
            } else {
                "standard"
            }
            .into(),
            mark_fixed: self.mark_fixed,
            allow_unsafe: self.allow_unsafe,
            rate_per_s: self.rate.trim().parse().unwrap_or(0.0),
            max_requests: self.max_requests.trim().parse().unwrap_or(0),
            session_profile: (!session.is_empty()).then(|| session.to_string()),
            ..Default::default()
        }
    }
}

/// The suppression rule editor (a window).
#[derive(Default)]
pub struct RuleEditor {
    pub open: bool,
    rules: Vec<RuleDraft>,
    /// The rules as the daemon has them.
    saved: Vec<RuleDraft>,
    loaded: bool,
    dirty: bool,
    selected: usize,
    /// A rule to add once the stored ones are loaded ("suppress similar").
    pending_add: Option<RuleDraft>,
    /// Per rule id: (matches, would suppress).
    tests: Vec<(String, u64, u64)>,
    message: Option<(bool, String)>,
    json_text: String,
    get_rx: Pending<Value>,
    set_rx: Pending<Value>,
    test_rx: Pending<Value>,
}

impl RuleEditor {
    pub(super) fn unsaved(&self) -> bool {
        self.dirty
    }

    pub(super) fn drop_edits(&mut self) {
        self.rules = self.saved.clone();
        self.dirty = false;
        self.selected = 0;
        self.tests.clear();
    }

    fn add(&mut self, rule: RuleDraft) {
        let mut rule = rule;
        let base = rule.id.clone();
        let mut n = 2;
        while self.rules.iter().any(|r| r.id == rule.id) {
            rule.id = format!("{base}-{n}");
            n += 1;
        }
        self.rules.push(rule);
        self.selected = self.rules.len() - 1;
        self.dirty = true;
        self.tests.clear();
    }
}

/// The verification panel's state for the selected finding, and the
/// dialogs it opens.
#[derive(Default)]
pub struct VerifyUi {
    finding: Option<i64>,
    credentials: bool,
    proof: Option<Result<Value, String>>,
    proof_rx: Pending<Value>,
    suggest_rx: Pending<Value>,
    suggest_error: Option<String>,
    pub retest: Option<RetestDialog>,
    pub rules: RuleEditor,
    /// An attachment shown in its window: id, caption, and the picture
    /// (or why it cannot be shown) once it came.
    picture: Option<(i64, String, Option<Picture>)>,
    picture_rx: Pending<crate::client::Rendered>,
    /// The picture as it came, made a texture by the window.
    picture_came: Option<Result<crate::client::Rendered, String>>,
}

/// An attachment drawn, or why it could not be.
type Picture = Result<egui::TextureHandle, String>;

/// The manual steps of a reproduction (`GetFindingProof`).
pub fn steps_of(p: &Value) -> Vec<String> {
    p.get("steps")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// An attachment in one line: caption (or kind), type and size.
pub fn attachment_line(a: &Value) -> String {
    let g = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("");
    let size = a.get("size").and_then(Value::as_u64).unwrap_or(0);
    let what = if g("caption").is_empty() {
        g("kind")
    } else {
        g("caption")
    };
    let size = if size >= 1024 * 1024 {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{} KiB", size / 1024)
    } else {
        format!("{size} B")
    };
    format!("{what} ({}, {size})", g("media_type"))
}

fn short_time(ms: i64) -> String {
    state::clock(ms)
}

impl App {
    /// The selected finding changed (or was reloaded): ask for its proof.
    pub(super) fn verify_load(&mut self, id: i64) {
        let v = &mut self.verify;
        if v.finding != Some(id) {
            v.finding = Some(id);
            v.proof = None;
            v.credentials = false;
            v.suggest_error = None;
        }
        v.proof_rx = Some(self.backend.findings_json(
            FindingsCall::Proof,
            json!({ "finding_id": id, "include_credentials": v.credentials }),
        ));
    }

    /// Take the answers that came since the last frame.
    pub(super) fn verify_poll(&mut self) {
        let v = &mut self.verify;
        if let Some(r) = poll(&mut v.proof_rx) {
            v.proof = Some(r);
        }
        if let Some(r) = poll(&mut v.picture_rx) {
            v.picture_came = Some(r);
        }
        if let Some(r) = poll(&mut v.suggest_rx) {
            match r {
                Ok(s) => {
                    v.suggest_error = None;
                    let rule = RuleDraft::from_json(s.get("rule").unwrap_or(&Value::Null));
                    let matches = s
                        .pointer("/test/matches")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let e = &mut v.rules;
                    e.open = true;
                    e.message = Some((
                        true,
                        format!(
                            "Suggested rule {} matches {matches} finding{} now. Edit it, Test, then Save.",
                            rule.id,
                            if matches == 1 { "" } else { "s" }
                        ),
                    ));
                    if e.loaded {
                        e.add(rule);
                    } else {
                        e.pending_add = Some(rule);
                        if e.get_rx.is_none() {
                            e.get_rx = Some(
                                self.backend
                                    .findings_json(FindingsCall::SuppressGet, json!({})),
                            );
                        }
                    }
                }
                Err(e) => v.suggest_error = Some(e),
            }
        }
        let e = &mut v.rules;
        if let Some(r) = poll(&mut e.get_rx) {
            match r {
                Ok(v) => {
                    let rules = rules_from(&v);
                    e.saved = rules.clone();
                    e.loaded = true;
                    if !e.dirty {
                        e.rules = rules;
                        e.selected = e.selected.min(e.rules.len().saturating_sub(1));
                        e.tests.clear();
                    }
                    if let Some(rule) = e.pending_add.take() {
                        e.add(rule);
                    }
                }
                Err(err) => e.message = Some((false, err)),
            }
        }
        if let Some(r) = poll(&mut e.test_rx) {
            match r {
                Ok(v) => {
                    e.tests = v
                        .get("tests")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|t| {
                                    (
                                        t.get("rule")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_string(),
                                        t.get("matches").and_then(Value::as_u64).unwrap_or(0),
                                        t.get("first").and_then(Value::as_u64).unwrap_or(0),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    e.message = Some((true, "Tested against the stored findings.".into()));
                }
                Err(err) => e.message = Some((false, err)),
            }
        }
        let mut saved = false;
        if let Some(r) = poll(&mut e.set_rx) {
            match r {
                Ok(v) => {
                    e.rules = rules_from(&v);
                    e.saved = e.rules.clone();
                    e.dirty = false;
                    e.selected = e.selected.min(e.rules.len().saturating_sub(1));
                    let n = |k: &str| {
                        v.pointer(&format!("/applied/{k}"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    };
                    e.message = Some((
                        true,
                        format!(
                            "Saved {} rule{}: {} finding{} newly suppressed, {} given back their own tier.",
                            e.rules.len(),
                            if e.rules.len() == 1 { "" } else { "s" },
                            n("suppressed"),
                            if n("suppressed") == 1 { "" } else { "s" },
                            n("restored")
                        ),
                    ));
                    saved = true;
                }
                Err(err) => e.message = Some((false, err)),
            }
        }
        if saved {
            self.log.info("suppression rules saved");
            self.findings_reload();
        }
    }

    /// Somebody else changed the rules: read them again, if they were shown.
    pub(super) fn suppress_rules_again(&mut self) {
        let e = &mut self.verify.rules;
        if e.loaded && e.get_rx.is_none() {
            e.get_rx = Some(
                self.backend
                    .findings_json(FindingsCall::SuppressGet, json!({})),
            );
        }
    }

    pub(super) fn open_rule_editor(&mut self) {
        let e = &mut self.verify.rules;
        e.open = true;
        if !e.loaded && e.get_rx.is_none() {
            e.get_rx = Some(
                self.backend
                    .findings_json(FindingsCall::SuppressGet, json!({})),
            );
        }
    }

    pub(super) fn open_retest(&mut self, finding: Option<i64>, filter: pb::FindingFilter) {
        let listed = self.findings_listed();
        self.verify.retest = Some(RetestDialog::new(finding, filter, listed));
    }

    /// The finding's verification: tier, retest, history, how to reproduce,
    /// and the actions.
    pub(super) fn verify_section(
        &mut self,
        ui: &mut egui::Ui,
        f: &pb::Finding,
        history: &[pb::FindingVerification],
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Verification");
            ui.label(
                RichText::new(if f.tier.is_empty() { "—" } else { &f.tier })
                    .strong()
                    .color(tier_color(&f.tier)),
            );
            if let Some(n) = &f.tier_note {
                ui.label(RichText::new(n).weak());
            }
            if let Some(rule) = &f.suppressed_by {
                ui.label(RichText::new(format!("suppressed by rule {rule}")).color(AMBER))
                    .on_hover_text(
                        "A suppression rule caps this finding's tier. Remove or change the rule \
                         to give it back its own tier.",
                    );
            }
            if let Some(r) = &f.last_retest
                && r.ts_ms > 0
            {
                ui.label(
                    RichText::new(format!(
                        "last retest {} ({} UTC, job #{})",
                        r.verdict.replace('_', " "),
                        short_time(r.ts_ms),
                        r.job_id
                    ))
                    .color(outcome_color(&r.outcome)),
                );
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Retest…")
                .on_hover_text(
                    "Send it again: its proof, its passive check or a look for its evidence. \
                     Starts a retest job (shown in the Fuzzer's job list).",
                )
                .clicked()
            {
                self.open_retest(Some(f.id), pb::FindingFilter::default());
            }
            if ui
                .add_enabled(
                    self.verify.suggest_rx.is_none(),
                    egui::Button::new("Suppress similar…"),
                )
                .on_hover_text(
                    "A rule that hides this check on this host for this parameter, opened in \
                     the rule editor to change, test and save",
                )
                .clicked()
            {
                self.verify.suggest_rx =
                    Some(self.backend.findings_json(
                        FindingsCall::SuppressSuggest,
                        json!({ "finding_id": f.id }),
                    ));
            }
            if ui.button("Suppression rules…").clicked() {
                self.open_rule_editor();
            }
        });
        if let Some(e) = &self.verify.suggest_error {
            ui.label(RichText::new(e).color(RED));
        }
        if !history.is_empty() {
            egui::CollapsingHeader::new(format!("History ({})", history.len()))
                .id_salt("finding-verifications")
                .default_open(true)
                .show(ui, |ui| self.verify_history(ui, history));
        }
        egui::CollapsingHeader::new("How to reproduce")
            .id_salt("finding-proof")
            .default_open(true)
            .show(ui, |ui| self.verify_proof(ui, f.id));
    }

    fn verify_history(&mut self, ui: &mut egui::Ui, history: &[pb::FindingVerification]) {
        let mut open = None;
        egui::Grid::new("verification-history")
            .num_columns(6)
            .striped(true)
            .spacing([10.0, 3.0])
            .show(ui, |ui| {
                for h in ["When (UTC)", "By", "Verifier", "Outcome", "Tier", "Flows"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for v in history {
                    ui.label(short_time(v.ts_ms));
                    let by = match v.job_id {
                        Some(j) => format!("{} (job #{j})", v.trigger),
                        None => v.trigger.clone(),
                    };
                    ui.label(by).on_hover_text(&v.actor);
                    ui.label(&v.verifier);
                    let r = ui.label(
                        RichText::new(v.outcome.replace('_', " ")).color(outcome_color(&v.outcome)),
                    );
                    if let Some(n) = &v.note {
                        r.on_hover_text(n);
                    }
                    if v.tier_before == v.tier_after {
                        ui.label(RichText::new(&v.tier_after).color(tier_color(&v.tier_after)));
                    } else {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            ui.label(RichText::new(&v.tier_before).weak());
                            ui.label("→");
                            ui.label(RichText::new(&v.tier_after).color(tier_color(&v.tier_after)));
                        });
                    }
                    ui.horizontal(|ui| {
                        for flow in v.flows.iter().take(8) {
                            if ui.link(format!("#{flow}")).clicked() {
                                open = Some(*flow);
                            }
                        }
                        if v.flows.len() > 8 {
                            ui.label(RichText::new(format!("+{}", v.flows.len() - 8)).weak());
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(flow) = open {
            self.open_in_history(flow);
        }
    }

    fn verify_proof(&mut self, ui: &mut egui::Ui, id: i64) {
        ui.horizontal(|ui| {
            if super::hidden::switch(ui, &mut self.verify.credentials).changed() {
                self.verify_load(id);
            }
            if self.verify.proof_rx.is_some() {
                ui.spinner();
            }
        });
        let p = match &self.verify.proof {
            None => return,
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
                return;
            }
            Some(Ok(p)) => p.clone(),
        };
        let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
        egui::Grid::new("finding-proof-grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                let mut row = |k: &str, v: String| {
                    ui.label(RichText::new(k).strong());
                    ui.label(v);
                    ui.end_row();
                };
                if let Some(k) = s("kind") {
                    row(
                        "Proof",
                        if k == "evidence" {
                            "none stored: the evidence below is what to look for".into()
                        } else {
                            k
                        },
                    );
                }
                if let Some(pt) = s("point") {
                    row("Insertion point", pt);
                }
                if let Some(pl) = s("payload") {
                    row("Payload", format!("{pl:?}"));
                }
                if let Some(l) = s("look_for") {
                    row("Look for", l);
                }
                if let Some(c) = s("control") {
                    row("Control", c);
                }
                if let Some(lv) = p.get("last_verification") {
                    let g = |k: &str| lv.get(k).and_then(Value::as_str).unwrap_or("");
                    row(
                        "Last verified",
                        format!(
                            "{} by {} ({}), {} UTC",
                            g("outcome").replace('_', " "),
                            g("verifier"),
                            g("trigger"),
                            short_time(lv.get("ts_ms").and_then(Value::as_i64).unwrap_or(0))
                        ),
                    );
                }
            });
        self.verify_evidence(ui, &p);
        let Some(req) = p.get("request") else {
            ui.label(RichText::new("No stored request shows this finding.").weak());
            return;
        };
        let rs = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let flow = req.get("flow_id").and_then(Value::as_i64).unwrap_or(0);
        let raw = rs("raw");
        let curl = req.get("curl").and_then(Value::as_str).map(str::to_string);
        ui.add_space(crate::panes::z(4.0));
        ui.horizontal_wrapped(|ui| {
            ui.strong("Request");
            ui.label(format!(
                "{} {} ({})",
                rs("method"),
                rs("url"),
                rs("http_version")
            ));
            if flow > 0 && ui.link(format!("flow #{flow}")).clicked() {
                self.open_in_history(flow);
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Copy request").clicked() {
                ui.ctx().copy_text(raw.clone());
            }
            if ui
                .add_enabled(curl.is_some(), egui::Button::new("Copy as curl"))
                .on_disabled_hover_text("The request is too large for a curl command")
                .clicked()
                && let Some(c) = &curl
            {
                ui.ctx().copy_text(c.clone());
            }
            if flow > 0
                && ui
                    .button("Send to Replay")
                    .on_hover_text("The stored flow, with its credentials as recorded")
                    .clicked()
            {
                self.backend.create_replay(flow);
            }
            let mut notes = Vec::new();
            if req.get("truncated").and_then(Value::as_bool) == Some(true) {
                notes.push("cut for display");
            }
            if req.get("redacted").and_then(Value::as_bool) == Some(true) {
                notes.push("credentials hidden");
            }
            if !notes.is_empty() {
                ui.label(RichText::new(notes.join(", ")).weak());
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("finding-proof-raw")
            .max_height(crate::panes::z(220.0))
            .show(ui, |ui| {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(&raw).monospace());
                });
            });
    }

    /// Manual steps and attachments a workflow (or a person) recorded.
    fn verify_evidence(&mut self, ui: &mut egui::Ui, p: &Value) {
        let steps = steps_of(p);
        if !steps.is_empty() {
            ui.add_space(crate::panes::z(4.0));
            ui.strong("Steps to reproduce");
            for (n, s) in steps.iter().enumerate() {
                ui.label(format!("{}. {s}", n + 1));
            }
        }
        let attachments = p
            .get("attachments")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if attachments.is_empty() {
            return;
        }
        ui.add_space(crate::panes::z(4.0));
        ui.strong("Attachments");
        for a in &attachments {
            let id = a.get("id").and_then(Value::as_i64).unwrap_or(0);
            let caption = attachment_line(a);
            ui.horizontal_wrapped(|ui| {
                ui.label(&caption);
                if let Some(flow) = a.get("flow_id").and_then(Value::as_i64)
                    && ui.link(format!("flow #{flow}")).clicked()
                {
                    self.open_in_history(flow);
                }
                let png = a.get("media_type").and_then(Value::as_str) == Some("image/png");
                if png && ui.small_button("View").clicked() {
                    let max = ui.ctx().input(|i| i.max_texture_side);
                    self.verify.picture = Some((id, caption.clone(), None));
                    self.verify.picture_came = None;
                    self.verify.picture_rx = Some(self.backend.finding_picture(id, max));
                }
            });
        }
    }

    /// The window that shows an attachment.
    fn picture_window(&mut self, ctx: &egui::Context) {
        if let Some(r) = self.verify.picture_came.take()
            && let Some((id, _, slot)) = &mut self.verify.picture
        {
            *slot = Some(r.map(|p| {
                ctx.load_texture(
                    format!("finding-attachment-{id}"),
                    egui::ColorImage::from_rgba_unmultiplied(p.size, &p.rgba),
                    egui::TextureOptions::LINEAR,
                )
            }));
        }
        let Some((_, caption, slot)) = &self.verify.picture else {
            return;
        };
        let mut open = true;
        egui::Window::new(caption.clone())
            .id(egui::Id::unique("finding-attachment-window"))
            .open(&mut open)
            .default_size([720.0, 520.0])
            .show(ctx, |ui| match slot {
                None => {
                    ui.spinner();
                }
                Some(Err(e)) => {
                    ui.colored_label(RED, e);
                }
                Some(Ok(tex)) => {
                    egui::ScrollArea::both().show(ui, |ui| {
                        ui.image((tex.id(), tex.resolution_vec2()));
                    });
                }
            });
        if !open {
            self.verify.picture = None;
            self.verify.picture_rx = None;
        }
    }

    /// The retest modal and the rule editor window.
    pub(super) fn verify_dialogs(&mut self, ctx: &egui::Context) {
        self.picture_window(ctx);
        self.retest_dialog(ctx);
        self.suppress_rules_window(ctx);
    }

    fn retest_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.verify.retest.take() else {
            return;
        };
        if let Some(r) = poll(&mut d.preview_rx) {
            d.preview = Some(r);
        }
        let mut keep = true;
        let mut start = false;
        egui::Modal::new(egui::Id::unique("retest-dialog")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(620.0));
            ui.heading(match d.finding {
                Some(id) => format!("Retest finding #{id}"),
                None => format!("Retest the listed findings ({})", d.listed),
            });
            ui.label(
                RichText::new(
                    "Each finding is sent again by the daemon through the scope-checked \
                     connector: its stored proof, its passive check, or a look for its \
                     evidence. Absence is recorded as not reproduced and never refutes a \
                     finding.",
                )
                .weak(),
            );
            egui::Grid::new("retest-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Level");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut d.thorough, false, "standard");
                        ui.radio_value(&mut d.thorough, true, "thorough (more rounds)");
                    });
                    ui.end_row();
                    ui.label("Status");
                    ui.checkbox(
                        &mut d.mark_fixed,
                        "Mark not reproduced findings fixed (fixed ones still present are always reopened)",
                    );
                    ui.end_row();
                    ui.label("Methods");
                    let unsafe_color = if d.allow_unsafe {
                        AMBER
                    } else {
                        ui.visuals().text_color()
                    };
                    ui.checkbox(
                        &mut d.allow_unsafe,
                        RichText::new("Also resend requests other than GET, HEAD and OPTIONS")
                            .color(unsafe_color),
                    );
                    ui.end_row();
                    ui.label("Rate (requests/s)");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.rate)
                            .desired_width(crate::panes::z(60.0)),
                    );
                    ui.end_row();
                    ui.label("Max requests");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.max_requests)
                            .desired_width(crate::panes::z(80.0)),
                    );
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .hint_text("none")
                            .desired_width(crate::panes::z(200.0)),
                    );
                    ui.end_row();
                });
            match &d.preview {
                Some(Ok(j)) => {
                    ui.label(format!(
                        "{} finding{} will be retested{}",
                        j.total,
                        if j.total == 1 { "" } else { "s" },
                        if j.target.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", j.target)
                        }
                    ));
                    if let Some(m) = &j.message {
                        ui.label(RichText::new(m).weak());
                    }
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(RED));
                }
                None => {}
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(d.preview_rx.is_none(), egui::Button::new("Preview"))
                    .on_hover_text("What would be retested and how; nothing is sent")
                    .clicked()
                {
                    d.preview = None;
                    d.preview_rx = Some(self.backend.retest_preview(d.request()));
                }
                if d.preview_rx.is_some() {
                    ui.spinner();
                }
                if ui
                    .button(RichText::new("Start retest").color(GREEN))
                    .clicked()
                {
                    start = true;
                }
                if ui.button("Cancel").clicked() {
                    keep = false;
                }
            });
        });
        if start {
            self.backend.start_retest(d.request());
            self.log
                .info("retest started: progress in the Fuzzer's job list");
            keep = false;
        }
        if keep {
            self.verify.retest = Some(d);
        }
    }

    fn suppress_rules_window(&mut self, ctx: &egui::Context) {
        if !self.verify.rules.open {
            return;
        }
        let mut open = true;
        let mut load = false;
        let mut test = false;
        let mut save = false;
        egui::Window::new("Suppression rules")
            .id(egui::Id::unique("suppress-rules"))
            .open(&mut open)
            .default_width(crate::panes::z(760.0))
            .resizable(true)
            .show(ctx, |ui| {
                let e = &mut self.verify.rules;
                ui.label(
                    RichText::new(
                        "The first enabled rule that matches a finding wins: hide makes it \
                         refuted (still listed, greyed out), downgrade caps it at tentative. \
                         Patterns are case-insensitive * globs; evidence is a regex. Rules \
                         apply to stored findings when saved and to new ones as they come.",
                    )
                    .weak(),
                );
                if !e.loaded {
                    ui.spinner();
                    return;
                }
                ui.horizontal(|ui| {
                    if ui.button("Add rule").clicked() {
                        let r = RuleDraft::blank(&e.rules);
                        e.add(r);
                    }
                    let can_remove = e.selected < e.rules.len();
                    if ui
                        .add_enabled(can_remove, egui::Button::new("Remove"))
                        .clicked()
                    {
                        e.rules.remove(e.selected);
                        e.selected = e.selected.saturating_sub(1);
                        e.dirty = true;
                        e.tests.clear();
                    }
                    if ui
                        .add_enabled(e.selected > 0, egui::Button::new("Move up"))
                        .on_hover_text("Earlier rules win")
                        .clicked()
                    {
                        e.rules.swap(e.selected, e.selected - 1);
                        e.selected -= 1;
                        e.dirty = true;
                    }
                    if ui
                        .add_enabled(
                            e.selected + 1 < e.rules.len(),
                            egui::Button::new("Move down"),
                        )
                        .clicked()
                    {
                        e.rules.swap(e.selected, e.selected + 1);
                        e.selected += 1;
                        e.dirty = true;
                    }
                    ui.separator();
                    let problem = rules_problem(&e.rules);
                    if ui
                        .add_enabled(
                            problem.is_none() && e.test_rx.is_none(),
                            egui::Button::new("Test"),
                        )
                        .on_hover_text(
                            "What each rule would match among the stored findings; nothing saved",
                        )
                        .clicked()
                    {
                        test = true;
                    }
                    if ui
                        .add_enabled(
                            problem.is_none() && e.dirty && e.set_rx.is_none(),
                            egui::Button::new(RichText::new("Save").color(GREEN)),
                        )
                        .on_hover_text("Replace the project's rules and apply them (audited)")
                        .clicked()
                    {
                        save = true;
                    }
                    if ui
                        .add_enabled(e.dirty, egui::Button::new("Revert"))
                        .clicked()
                    {
                        e.dirty = false;
                        load = true;
                    }
                    if e.dirty {
                        ui.label(RichText::new("unsaved").color(AMBER));
                    }
                    if let Some(p) = problem {
                        ui.label(RichText::new(p).color(RED));
                    }
                });
                if let Some((ok, m)) = &e.message {
                    ui.label(RichText::new(m).color(if *ok { GREEN } else { RED }));
                }
                ui.separator();
                if e.rules.is_empty() {
                    ui.label(
                        RichText::new("No rules. Use Suppress similar… on a finding, or Add rule.")
                            .weak(),
                    );
                }
                egui::ScrollArea::vertical()
                    .id_salt("suppress-rule-list")
                    .max_height(crate::panes::z(180.0))
                    .show(ui, |ui| {
                        let mut toggled = false;
                        for (i, r) in e.rules.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                toggled |= ui.checkbox(&mut r.enabled, "").changed();
                                let mut text = format!("{}  {}", r.id, r.summary());
                                if let Some((_, m, first)) =
                                    e.tests.iter().find(|(id, _, _)| *id == r.id)
                                {
                                    text.push_str(&format!("  [matches {m}, suppresses {first}]"));
                                }
                                let mut rt = RichText::new(text).monospace();
                                if !r.enabled {
                                    rt = rt.weak();
                                }
                                if ui.selectable_label(i == e.selected, rt).clicked() {
                                    e.selected = i;
                                }
                            });
                        }
                        if toggled {
                            e.dirty = true;
                            e.tests.clear();
                        }
                    });
                ui.separator();
                if let Some(r) = e.rules.get_mut(e.selected) {
                    let before = r.clone();
                    egui::Grid::new("suppress-rule-form")
                        .num_columns(2)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            let field = |ui: &mut egui::Ui, k: &str, v: &mut String, hint: &str| {
                                ui.label(k);
                                ui.add(
                                    egui::TextEdit::singleline(v)
                                        .hint_text(hint)
                                        .desired_width(crate::panes::z(420.0)),
                                );
                                ui.end_row();
                            };
                            field(ui, "Id", &mut r.id, "a-z 0-9 -");
                            field(
                                ui,
                                "Check",
                                &mut r.check,
                                "active/sql-injection, zap/10038*",
                            );
                            field(ui, "Host", &mut r.host, "*.example.com");
                            field(ui, "Path", &mut r.path, "/static/*");
                            field(ui, "Parameter", &mut r.param, "query:utm_*");
                            field(ui, "Source", &mut r.source, "active, template, passive…");
                            field(
                                ui,
                                "Evidence regex",
                                &mut r.evidence,
                                "searched in the excerpt",
                            );
                            ui.label("Action");
                            ui.horizontal(|ui| {
                                ui.radio_value(&mut r.action, "hide".to_string(), "hide (refuted)");
                                ui.radio_value(
                                    &mut r.action,
                                    "downgrade".to_string(),
                                    "downgrade (at most tentative)",
                                );
                            });
                            ui.end_row();
                            field(ui, "Note", &mut r.note, "why (shown on the finding)");
                        });
                    if *r != before {
                        e.dirty = true;
                        e.tests.clear();
                    }
                }
                ui.collapsing("Import or export as JSON", |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .button("Copy rules as JSON")
                            .on_hover_text("The same JSON `findings suppress export` writes")
                            .clicked()
                        {
                            let text = serde_json::to_string_pretty(&rules_json(&e.rules))
                                .unwrap_or_default();
                            ui.ctx().copy_text(text);
                        }
                        if ui
                            .button("Replace with the JSON below")
                            .on_hover_text("Unsaved until Save")
                            .clicked()
                        {
                            match serde_json::from_str::<Value>(&e.json_text) {
                                Ok(v) if v.get("rules").is_some() || v.is_array() => {
                                    let v = if v.is_array() {
                                        json!({ "rules": v })
                                    } else {
                                        v
                                    };
                                    e.rules = rules_from(&v);
                                    e.selected = 0;
                                    e.dirty = true;
                                    e.tests.clear();
                                    e.message =
                                        Some((true, format!("{} rules read", e.rules.len())));
                                }
                                Ok(_) => {
                                    e.message = Some((false, "expected {\"rules\": [...]}".into()))
                                }
                                Err(err) => e.message = Some((false, format!("JSON: {err}"))),
                            }
                        }
                    });
                    ui.add(
                        egui::TextEdit::multiline(&mut e.json_text)
                            .code_editor()
                            .desired_rows(6)
                            .desired_width(f32::INFINITY),
                    );
                });
            });
        let e = &mut self.verify.rules;
        if !open {
            e.open = false;
        }
        if load {
            e.loaded = false;
            e.get_rx = Some(
                self.backend
                    .findings_json(FindingsCall::SuppressGet, json!({})),
            );
        }
        if test {
            e.test_rx = Some(
                self.backend
                    .findings_json(FindingsCall::SuppressTest, rules_json(&e.rules)),
            );
        }
        if save {
            e.set_rx = Some(
                self.backend
                    .findings_json(FindingsCall::SuppressSet, rules_json(&e.rules)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_drafts_round_trip_and_leave_empty_fields_out() {
        let v = json!({"id": "cdn", "enabled": false, "host": "*.cdn.example",
                       "evidence": "x-cache", "action": "downgrade", "note": "cache"});
        let r = RuleDraft::from_json(&v);
        assert_eq!(r.host, "*.cdn.example");
        assert!(!r.enabled);
        assert_eq!(r.to_json(), v);
        let bare = RuleDraft::from_json(&json!({"id": "a", "check": "zap/*"}));
        assert!(bare.enabled);
        assert_eq!(bare.action, "hide");
        assert_eq!(
            bare.to_json(),
            json!({"id": "a", "enabled": true, "check": "zap/*", "action": "hide"})
        );
        assert_eq!(bare.summary(), "hide → check=zap/*");
    }

    #[test]
    fn rule_problems_are_named() {
        let mut r = RuleDraft::blank(&[]);
        assert_eq!(r.id, "rule-1");
        assert!(r.problem().unwrap().contains("pattern"));
        r.host = "example.com".into();
        assert_eq!(r.problem(), None);
        r.id = "Bad Id".into();
        assert!(r.problem().unwrap().contains("a-z"));
        r.id = "ok".into();
        let twice = vec![r.clone(), r.clone()];
        assert!(rules_problem(&twice).unwrap().contains("twice"));
        assert_eq!(rules_problem(&twice[..1]), None);
        assert_eq!(RuleDraft::blank(&twice).id, "rule-3");
    }

    #[test]
    fn suggested_rules_get_a_free_id() {
        let mut e = RuleEditor::default();
        let mut r = RuleDraft::blank(&[]);
        r.check = "active/xss".into();
        e.add(r.clone());
        e.add(r.clone());
        assert_eq!(e.rules[1].id, "rule-1-2");
        assert_eq!(e.selected, 1);
        assert!(e.dirty);
        assert_eq!(rules_from(&rules_json(&e.rules)), e.rules);
    }

    #[test]
    fn retest_requests_name_one_finding_or_the_filter() {
        let mut d = RetestDialog::new(Some(7), pb::FindingFilter::default(), 3);
        d.thorough = true;
        d.mark_fixed = true;
        let r = d.request();
        assert_eq!(r.finding_ids, vec![7]);
        assert!(r.filter.is_none());
        assert_eq!(r.level, "thorough");
        assert!(r.mark_fixed && !r.allow_unsafe);
        assert_eq!(r.rate_per_s, 5.0);
        assert_eq!(r.max_requests, 1000);
        assert_eq!(r.session_profile, None);

        let filter = pb::FindingFilter {
            tiers: vec!["confirmed".into()],
            ..Default::default()
        };
        let mut d = RetestDialog::new(None, filter.clone(), 3);
        d.session_profile = " alice ".into();
        d.rate = "x".into();
        let r = d.request();
        assert!(r.finding_ids.is_empty());
        assert_eq!(r.filter, Some(filter));
        assert_eq!(r.level, "standard");
        assert_eq!(r.rate_per_s, 0.0);
        assert_eq!(r.session_profile.as_deref(), Some("alice"));
    }

    #[test]
    fn reproduction_steps_and_attachments_read() {
        let p = json!({
            "steps": ["Log in as bob", "Open /admin"],
            "attachments": [
                {"id": 3, "kind": "screenshot", "media_type": "image/png", "size": 20480,
                 "caption": "admin page", "flow_id": 7},
                {"id": 4, "kind": "file", "media_type": "text/plain", "size": 12, "caption": ""}
            ]
        });
        assert_eq!(steps_of(&p), vec!["Log in as bob", "Open /admin"]);
        assert!(steps_of(&json!({})).is_empty());
        let a = p["attachments"].as_array().unwrap();
        assert_eq!(attachment_line(&a[0]), "admin page (image/png, 20 KiB)");
        assert_eq!(attachment_line(&a[1]), "file (text/plain, 12 B)");
    }

    #[test]
    fn tiers_have_their_colours() {
        assert_eq!(tier_color("confirmed"), GREEN);
        assert_eq!(tier_color("refuted"), Color32::GRAY);
        assert_eq!(outcome_color("not_reproduced"), BLUE);
    }
}
