//! The API view's **Authorization** tab: the authorization matrix editor
//! (D2). Rows are the model's operations, columns the identities (session
//! profiles and the built-in `unauthenticated`); each cell shows what the
//! expected policy says (allow, deny or unknown, and where that came from)
//! next to what the last `api_authz` run actually saw, coloured by whether
//! they agree. Clicking a cell marks it allow, deny or clear in a draft of
//! the policy; **Learn from run** turns a run's actual outcomes into marks;
//! identities, their roles and `all_objects` are edited above the matrix,
//! and the whole policy can be edited as JSON. Nothing changes on the
//! daemon until **Save policy** (`SetApiAuthzPolicy`, audited); the run is
//! the `api_authz` job (`StartApiAuthz`, Preview first).
//!
//! The policy is kept as JSON here (the daemon checks it on save), so the
//! desktop does not link the API model crate. Window-free helpers are
//! unit-tested at the bottom.

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};
use crate::client::ApiKind;
use oxytalon_api::pb;

/// The built-in identity without credentials.
pub(crate) const UNAUTHENTICATED: &str = "unauthenticated";

/// Most operations the matrix draws at once (filter to see others).
const ROWS_SHOWN: usize = 400;

#[derive(Default)]
pub struct AuthzUi {
    /// The API this state belongs to.
    pub(super) api: Option<i64>,
    /// The last `GetApiAuthzPolicy` (or `SetApiAuthzPolicy`) reply.
    policy: Option<Value>,
    /// The policy being edited: `{identities, rules, marks}`.
    draft: Value,
    /// The draft differs from the saved policy.
    dirty: bool,
    /// The JSON editor's text and its parse error.
    json_open: bool,
    json_text: String,
    json_error: Option<String>,
    new_identity: String,
    /// Identities to run (comma separated; empty = the policy's).
    run_identities: String,
    include_unsafe: bool,
    busy: bool,
    plan: Option<Result<String, String>>,
    /// The run whose matrix is shown, its state and progress line.
    job: Option<i64>,
    job_state: String,
    progress: String,
    matrix: Option<Value>,
    filter: String,
    /// Only rows where expected and actual disagree.
    mismatches_only: bool,
    confirm_clear: bool,
    note: Option<String>,
    error: Option<String>,
}

/// An empty policy.
pub(crate) fn empty_policy() -> Value {
    json!({ "identities": [], "rules": [], "marks": [] })
}

/// The draft to edit from a policy reply: the saved policy, or an empty one
/// with the reply's identities.
pub(crate) fn draft_of(reply: &Value) -> Value {
    let mut p = match &reply["policy"] {
        Value::Object(_) => reply["policy"].clone(),
        _ => empty_policy(),
    };
    for k in ["identities", "rules", "marks"] {
        if !p[k].is_array() {
            p[k] = json!([]);
        }
    }
    p
}

/// The identity names of a draft, in order.
pub(crate) fn identity_names(draft: &Value) -> Vec<String> {
    draft["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["name"].as_str().map(str::to_string))
        .collect()
}

/// Add an identity to the draft; false when the name is empty or already
/// there.
pub(crate) fn add_identity(draft: &mut Value, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || identity_names(draft).iter().any(|n| n == name) {
        return false;
    }
    if let Some(a) = draft["identities"].as_array_mut() {
        a.push(json!({ "name": name }));
        return true;
    }
    false
}

/// Remove an identity and its marks from the draft.
pub(crate) fn remove_identity(draft: &mut Value, name: &str) {
    if let Some(a) = draft["identities"].as_array_mut() {
        a.retain(|i| i["name"].as_str() != Some(name));
    }
    if let Some(a) = draft["marks"].as_array_mut() {
        a.retain(|m| m["identity"].as_str() != Some(name));
    }
}

/// The roles of an identity as typed (comma separated) into the draft.
pub(crate) fn set_roles(draft: &mut Value, name: &str, roles: &str) {
    let list: Vec<Value> = roles
        .split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| Value::String(r.to_string()))
        .collect();
    for i in draft["identities"].as_array_mut().into_iter().flatten() {
        if i["name"].as_str() == Some(name) {
            if list.is_empty() {
                if let Some(o) = i.as_object_mut() {
                    o.remove("roles");
                }
            } else {
                i["roles"] = Value::Array(list.clone());
            }
        }
    }
}

/// The roles of an identity, comma separated.
pub(crate) fn roles_text(draft: &Value, name: &str) -> String {
    draft["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["name"].as_str() == Some(name))
        .and_then(|i| i["roles"].as_array())
        .map(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// Whether an identity may read every object (no object-level probe).
pub(crate) fn all_objects(draft: &Value, name: &str) -> bool {
    draft["identities"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["name"].as_str() == Some(name))
        .is_some_and(|i| i["all_objects"] == true)
}

pub(crate) fn set_all_objects(draft: &mut Value, name: &str, on: bool) {
    for i in draft["identities"].as_array_mut().into_iter().flatten() {
        if i["name"].as_str() == Some(name)
            && let Some(o) = i.as_object_mut()
        {
            if on {
                o.insert("all_objects".into(), Value::Bool(true));
            } else {
                o.remove("all_objects");
            }
        }
    }
}

/// The draft's mark for one cell.
pub(crate) fn mark_of(draft: &Value, op: &str, identity: &str) -> Option<bool> {
    draft["marks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|m| m["operation"].as_str() == Some(op) && m["identity"].as_str() == Some(identity))
        .and_then(|m| m["allow"].as_bool())
}

/// Set (or with `None` remove) the draft's mark for one cell.
pub(crate) fn set_mark(draft: &mut Value, op: &str, identity: &str, allow: Option<bool>) {
    if !draft["marks"].is_array() {
        draft["marks"] = json!([]);
    }
    let Some(marks) = draft["marks"].as_array_mut() else {
        return;
    };
    marks.retain(|m| {
        !(m["operation"].as_str() == Some(op) && m["identity"].as_str() == Some(identity))
    });
    if let Some(allow) = allow {
        marks.push(json!({ "operation": op, "identity": identity, "allow": allow }));
    }
}

/// A click's next mark: none, allow, deny, none.
pub(crate) fn cycle(mark: Option<bool>) -> Option<bool> {
    match mark {
        None => Some(true),
        Some(true) => Some(false),
        Some(false) => None,
    }
}

/// Turn a run's actual outcomes into marks on the draft: served cells
/// (`allowed`, `same_resource`) become allow and denied ones deny. An
/// object-level (BOLA) cell only teaches allow (the function was served);
/// a denied other-object probe says nothing about the identity's own
/// access. Errors and skipped cells are left alone. Returns the marks set.
pub(crate) fn learn(draft: &mut Value, matrix: &Value) -> usize {
    let mut n = 0;
    for row in matrix["rows"].as_array().into_iter().flatten() {
        let Some(op) = row["operation"].as_str() else {
            continue;
        };
        for (identity, cell) in row["cells"].as_object().into_iter().flatten() {
            let bola = cell["kind"].as_str() == Some("bola");
            let allow = match cell["actual"].as_str() {
                Some("allowed" | "same_resource") => true,
                Some("denied") if !bola => false,
                _ => continue,
            };
            if !identity_names(draft).iter().any(|i| i == identity) {
                add_identity(draft, identity);
            }
            set_mark(draft, op, identity, Some(allow));
            n += 1;
        }
    }
    n
}

/// What a cell is expected to do and why: an unsaved mark in the draft
/// wins, else the daemon's answer for the saved policy.
pub(crate) fn expected(
    policy: Option<&Value>,
    draft: &Value,
    op: &str,
    identity: &str,
) -> (String, String) {
    if let Some(allow) = mark_of(draft, op, identity) {
        let saved = policy.is_some_and(|p| mark_of(&draft_of(p), op, identity) == Some(allow));
        let e = if allow { "allow" } else { "deny" };
        let src = if saved { "mark" } else { "mark (unsaved)" };
        return (e.into(), src.into());
    }
    let cell = policy
        .and_then(|p| p["operations"].as_array())
        .into_iter()
        .flatten()
        .find(|o| o["key"].as_str() == Some(op))
        .map(|o| &o["expected"][identity]);
    match cell {
        Some(c) if c.is_object() => (
            c["expect"].as_str().unwrap_or("unknown").to_string(),
            c["source"].as_str().unwrap_or("").to_string(),
        ),
        _ => ("unknown".into(), "none".into()),
    }
}

/// How a cell's expected and actual outcome compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Agreement {
    /// No run result for the cell.
    NotRun,
    /// The run agrees with the expectation.
    Agrees,
    /// Served where denial was expected, or a finding was raised.
    Violation,
    /// Denied where access was expected (a broken test or a wrong policy).
    Refused,
    /// Ran, but nothing to compare it to (unknown, error, skipped).
    Open,
}

pub(crate) fn agreement(expect: &str, cell: Option<&Value>) -> Agreement {
    let Some(cell) = cell else {
        return Agreement::NotRun;
    };
    if cell["finding"].as_str().is_some() {
        return Agreement::Violation;
    }
    let actual = cell["actual"].as_str().unwrap_or("");
    let served = matches!(actual, "allowed" | "same_resource");
    match (expect, actual) {
        ("deny", _) if served => Agreement::Violation,
        ("deny", "denied") | ("allow", "allowed" | "same_resource") => Agreement::Agrees,
        ("allow", "denied") => Agreement::Refused,
        _ => Agreement::Open,
    }
}

/// One matrix cell's result from a run.
pub(crate) fn run_cell<'a>(
    matrix: Option<&'a Value>,
    op: &str,
    identity: &str,
) -> Option<&'a Value> {
    matrix?["rows"]
        .as_array()?
        .iter()
        .find(|r| r["operation"].as_str() == Some(op))
        .map(|r| &r["cells"][identity])
        .filter(|c| c.is_object())
}

/// The matrix's columns: the draft's identities, then any identity the
/// run has that the draft does not.
pub(crate) fn columns(draft: &Value, matrix: Option<&Value>) -> Vec<String> {
    let mut cols = identity_names(draft);
    for i in matrix
        .and_then(|m| m["identities"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !cols.iter().any(|c| c == i) {
            cols.push(i.to_string());
        }
    }
    cols
}

/// The `StartApiAuthz` request.
pub(crate) fn start_request(
    api: i64,
    identities: &str,
    include_unsafe: bool,
    dry_run: bool,
) -> Value {
    let ids: Vec<&str> = identities
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    json!({
        "api": api,
        "identities": ids,
        "include_unsafe": include_unsafe,
        "dry_run": dry_run,
    })
}

/// The `api_authz` jobs of one API among listed jobs, newest first.
pub(crate) fn runs_of(jobs: &[pb::Job], api: i64) -> Vec<(i64, String)> {
    let mut v: Vec<(i64, String)> = jobs
        .iter()
        .filter(|j| j.kind == "api_authz")
        .filter(|j| {
            serde_json::from_str::<Value>(&j.config_json)
                .ok()
                .and_then(|c| c["api"].as_i64())
                == Some(api)
        })
        .map(|j| (j.id, j.state.clone()))
        .collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.0));
    v
}

/// A cell's short text: expected, then actual and status.
fn cell_text(expect: &str, cell: Option<&Value>) -> String {
    let e = match expect {
        "allow" => "allow",
        "deny" => "deny",
        _ => "?",
    };
    match cell {
        None => e.to_string(),
        Some(c) => {
            let actual = match c["actual"].as_str().unwrap_or("") {
                "allowed" => "served",
                "same_resource" => "same",
                "denied" => "denied",
                "error" => "error",
                "skipped" => "skipped",
                other => other,
            };
            let status = c["status"]
                .as_u64()
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            let bola = if c["kind"].as_str() == Some("bola") {
                " obj"
            } else {
                ""
            };
            format!("{e} | {actual}{status}{bola}")
        }
    }
}

fn cell_hover(
    op: &str,
    identity: &str,
    expect: &str,
    source: &str,
    cell: Option<&Value>,
) -> String {
    let mut s = format!("{op}\nas {identity}\nexpected: {expect} ({source})");
    match cell {
        None => s.push_str("\nnot run"),
        Some(c) => {
            s.push_str(&format!(
                "\nactual: {}",
                c["actual"].as_str().unwrap_or("?")
            ));
            if let Some(st) = c["status"].as_u64() {
                s.push_str(&format!(", status {st}"));
            }
            if let Some(sim) = c["similarity"].as_f64() {
                s.push_str(&format!(", similarity {sim:.2}"));
            }
            if c["kind"].as_str() == Some("bola") {
                s.push_str(&format!(
                    "\nobject-level probe: {}'s object",
                    c["owner"].as_str().unwrap_or("another identity")
                ));
            }
            if let Some(f) = c["finding"].as_str() {
                s.push_str(&format!("\nfinding: {f}"));
            }
            if let Some(f) = c["flow_id"].as_i64() {
                s.push_str(&format!("\nflow #{f} (right-click to open)"));
            }
        }
    }
    s.push_str("\nclick: mark allow, deny, clear");
    s
}

impl AuthzUi {
    pub(super) fn unsaved(&self) -> bool {
        self.dirty
    }

    pub(super) fn drop_edits(&mut self) {
        self.draft = self.policy.as_ref().map_or_else(empty_policy, draft_of);
        self.dirty = false;
        self.json_open = false;
    }
}

impl App {
    pub(super) fn api_authz_tab(&mut self, ui: &mut egui::Ui, id: i64) {
        if self.apiwb.authz.api != Some(id) {
            self.apiwb.authz = AuthzUi {
                api: Some(id),
                draft: empty_policy(),
                ..AuthzUi::default()
            };
            self.reload_authz(id);
        }
        let a = &mut self.apiwb.authz;
        ui.label(
            RichText::new(
                "Expected access per operation and identity, next to what a run saw. \
                 Click a cell to mark it allow, deny or clear; Save policy to keep it. \
                 Without a saved policy, findings stay Low.",
            )
            .weak(),
        );
        if let Some(e) = &a.error {
            ui.colored_label(RED, e);
        }
        if let Some(n) = &a.note {
            ui.label(RichText::new(n).weak());
        }
        self.authz_policy_row(ui, id);
        ui.separator();
        self.authz_identities(ui);
        ui.separator();
        self.authz_run_row(ui, id);
        ui.separator();
        self.authz_matrix(ui);
    }

    pub(super) fn reload_authz(&mut self, id: i64) {
        self.backend
            .api_json(ApiKind::AuthzPolicy, json!({ "api": id }));
        if self.backend.is_connected() {
            self.backend.list_jobs();
            if self.profiles.list.is_empty() {
                self.backend.list_sessions();
            }
        }
    }

    fn authz_policy_row(&mut self, ui: &mut egui::Ui, id: i64) {
        let mut save = false;
        let mut clear = false;
        let mut revert = false;
        let a = &mut self.apiwb.authz;
        ui.horizontal_wrapped(|ui| {
            let saved = a.policy.as_ref().is_some_and(|p| p["saved"] == true);
            let state = match (saved, a.dirty) {
                (_, true) => RichText::new("policy: unsaved changes").color(AMBER),
                (true, false) => RichText::new("policy: saved").color(GREEN),
                (false, false) => RichText::new("policy: none saved").weak(),
            };
            ui.label(state);
            let marks = a.draft["marks"].as_array().map_or(0, Vec::len);
            let rules = a.draft["rules"].as_array().map_or(0, Vec::len);
            ui.label(RichText::new(format!("{rules} rule(s), {marks} mark(s)")).weak());
            if ui
                .add_enabled(a.dirty, egui::Button::new("Save policy"))
                .on_hover_text("Store this policy for the API (audited)")
                .clicked()
            {
                save = true;
            }
            if ui
                .add_enabled(a.dirty, egui::Button::new("Revert"))
                .clicked()
            {
                revert = true;
            }
            let label = if a.confirm_clear {
                "Click again to clear"
            } else {
                "Clear policy"
            };
            if ui
                .add_enabled(saved, egui::Button::new(label))
                .on_hover_text("Remove the saved policy (findings go back to Low)")
                .clicked()
            {
                if a.confirm_clear {
                    a.confirm_clear = false;
                    clear = true;
                } else {
                    a.confirm_clear = true;
                }
            }
            if ui
                .selectable_label(a.json_open, "Edit as JSON")
                .on_hover_text("Rules (by operation, tag, path glob or method) live here")
                .clicked()
            {
                a.json_open = !a.json_open;
                if a.json_open {
                    a.json_text = serde_json::to_string_pretty(&a.draft).unwrap_or_default();
                    a.json_error = None;
                }
            }
        });
        if a.json_open {
            ui.add(
                egui::TextEdit::multiline(&mut a.json_text)
                    .code_editor()
                    .desired_rows(8)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if ui.button("Apply JSON to draft").clicked() {
                    match serde_json::from_str::<Value>(&a.json_text) {
                        Ok(v) if v.is_object() => {
                            a.draft = draft_of(&json!({ "policy": v }));
                            a.dirty = true;
                            a.json_error = None;
                        }
                        Ok(_) => a.json_error = Some("the policy is a JSON object".into()),
                        Err(e) => a.json_error = Some(e.to_string()),
                    }
                }
                if let Some(e) = &a.json_error {
                    ui.colored_label(RED, e);
                }
            });
        }
        if revert {
            a.draft = a.policy.as_ref().map(draft_of).unwrap_or_else(empty_policy);
            a.dirty = false;
            a.json_open = false;
        }
        if save {
            let policy = a.draft.clone();
            self.backend.api_json(
                ApiKind::AuthzPolicySet,
                json!({ "api": id, "policy": policy }),
            );
        }
        if clear {
            self.backend.api_json(
                ApiKind::AuthzPolicySet,
                json!({ "api": id, "policy": Value::Null }),
            );
        }
    }

    fn authz_identities(&mut self, ui: &mut egui::Ui) {
        let profiles: Vec<String> = self.profiles.list.iter().map(|p| p.name.clone()).collect();
        let a = &mut self.apiwb.authz;
        ui.label(RichText::new("Identities").strong());
        let names = identity_names(&a.draft);
        let mut remove = None;
        let mut changed = false;
        egui::Grid::new("authz-identities")
            .num_columns(4)
            .striped(true)
            .show(ui, |ui| {
                for name in &names {
                    ui.label(RichText::new(name).monospace());
                    let mut roles = roles_text(&a.draft, name);
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut roles)
                                .hint_text("roles, comma separated")
                                .desired_width(crate::panes::z(200.0)),
                        )
                        .changed()
                    {
                        set_roles(&mut a.draft, name, &roles);
                        changed = true;
                    }
                    let mut all = all_objects(&a.draft, name);
                    if ui
                        .checkbox(&mut all, "reads every object")
                        .on_hover_text("An admin-like identity: no object-level (BOLA) probe as it")
                        .changed()
                    {
                        set_all_objects(&mut a.draft, name, all);
                        changed = true;
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(name.clone());
                    }
                    ui.end_row();
                }
            });
        if let Some(n) = remove {
            remove_identity(&mut a.draft, &n);
            changed = true;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut a.new_identity)
                    .hint_text("session profile name")
                    .desired_width(crate::panes::z(160.0)),
            );
            let mut add = None;
            if ui.button("Add").clicked() {
                add = Some(a.new_identity.clone());
            }
            let choices: Vec<String> = std::iter::once(UNAUTHENTICATED.to_string())
                .chain(profiles)
                .filter(|n| !names.contains(n))
                .collect();
            if !choices.is_empty() {
                egui::ComboBox::from_id_salt("authz-add-profile")
                    .selected_text("Add profile ▾")
                    .show_ui(ui, |ui| {
                        for c in &choices {
                            if ui.selectable_label(false, c).clicked() {
                                add = Some(c.clone());
                            }
                        }
                    });
            }
            if let Some(n) = add
                && add_identity(&mut a.draft, &n)
            {
                a.new_identity.clear();
                changed = true;
            }
        });
        if changed {
            a.dirty = true;
        }
    }

    fn authz_run_row(&mut self, ui: &mut egui::Ui, id: i64) {
        let runs = runs_of(&self.fuzzer.jobs, id);
        let mut send: Option<bool> = None;
        let mut load: Option<i64> = None;
        let mut learn_now = false;
        let a = &mut self.apiwb.authz;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Run").strong());
            ui.add(
                egui::TextEdit::singleline(&mut a.run_identities)
                    .hint_text("identities (default: the policy's)")
                    .desired_width(crate::panes::z(220.0)),
            );
            ui.checkbox(&mut a.include_unsafe, "unsafe operations")
                .on_hover_text(
                    "Also POST, PUT, PATCH and DELETE, sent with non-existent ids so no data changes",
                );
            let idle = !a.busy;
            if ui
                .add_enabled(idle, egui::Button::new("Preview"))
                .on_hover_text("Plan the cells; send nothing")
                .clicked()
            {
                send = Some(true);
            }
            if ui
                .add_enabled(idle, egui::Button::new("Run matrix"))
                .on_hover_text("Send each cell's request as its identity (a job)")
                .clicked()
            {
                send = Some(false);
            }
            ui.separator();
            let shown = a
                .job
                .map(|j| format!("run #{j}"))
                .unwrap_or_else(|| "pick a run".into());
            egui::ComboBox::from_id_salt("authz-runs")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    if runs.is_empty() {
                        ui.label(RichText::new("no runs of this API yet").weak());
                    }
                    for (j, state) in &runs {
                        if ui
                            .selectable_label(a.job == Some(*j), format!("#{j} {state}"))
                            .clicked()
                        {
                            load = Some(*j);
                        }
                    }
                });
            if a.job.is_some() && ui.button("Reload").clicked() {
                load = a.job;
            }
            if ui
                .add_enabled(a.matrix.is_some(), egui::Button::new("Learn from run"))
                .on_hover_text(
                    "Mark every served cell allow and every denied cell deny in the draft \
                     (Save policy to keep it)",
                )
                .clicked()
            {
                learn_now = true;
            }
        });
        if !a.progress.is_empty() {
            ui.label(RichText::new(&a.progress).weak());
        }
        match &a.plan {
            Some(Ok(t)) => {
                ui.label(RichText::new(t).weak());
            }
            Some(Err(e)) => {
                ui.colored_label(RED, e);
            }
            None => {}
        }
        if learn_now && let Some(m) = &a.matrix {
            let n = learn(&mut a.draft, m);
            a.dirty |= n > 0;
            a.note = Some(format!(
                "Learned {n} mark(s) from run #{}; Save policy to keep them.",
                a.job.unwrap_or(0)
            ));
        }
        if let Some(dry_run) = send {
            a.busy = true;
            a.plan = None;
            let req = start_request(id, &a.run_identities, a.include_unsafe, dry_run);
            self.backend.api_json(ApiKind::AuthzStart, req);
        }
        if let Some(j) = load {
            self.load_authz_matrix(j);
        }
    }

    fn load_authz_matrix(&mut self, job: i64) {
        self.apiwb.authz.job = Some(job);
        self.backend
            .api_json(ApiKind::AuthzMatrix, json!({ "job": job }));
    }

    fn authz_matrix(&mut self, ui: &mut egui::Ui) {
        let mut open_flow = None;
        let a = &mut self.apiwb.authz;
        let Some(policy) = a.policy.clone() else {
            ui.label(RichText::new("Loading the policy…").weak());
            return;
        };
        let cols = columns(&a.draft, a.matrix.as_ref());
        if cols.is_empty() {
            ui.label(
                RichText::new("Add identities above (session profiles, unauthenticated).").weak(),
            );
            return;
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut a.filter)
                    .hint_text("filter operations")
                    .desired_width(crate::panes::z(200.0)),
            );
            ui.checkbox(&mut a.mismatches_only, "only disagreements");
            if let Some(m) = &a.matrix {
                ui.label(
                    RichText::new(format!(
                        "run #{} {}, {} finding row(s)",
                        m["job"],
                        m["state"].as_str().unwrap_or(""),
                        m["findings"].as_object().map_or(0, |f| f.len())
                    ))
                    .weak(),
                );
            }
        });
        let filter = a.filter.to_lowercase();
        let ops: Vec<&Value> = policy["operations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|o| {
                filter.is_empty()
                    || o["key"]
                        .as_str()
                        .is_some_and(|k| k.to_lowercase().contains(&filter))
            })
            .collect();
        let mut clicks: Vec<(String, String, Option<bool>)> = Vec::new();
        let mut shown = 0;
        egui::Grid::new("authz-matrix")
            .striped(true)
            .min_col_width(crate::panes::z(90.0))
            .show(ui, |ui| {
                ui.label(RichText::new("operation").strong());
                for c in &cols {
                    ui.label(RichText::new(c).strong().monospace());
                }
                ui.end_row();
                for o in ops {
                    let Some(key) = o["key"].as_str() else {
                        continue;
                    };
                    let cells: Vec<(String, String, Option<&Value>, Agreement)> = cols
                        .iter()
                        .map(|c| {
                            let (e, src) = expected(Some(&policy), &a.draft, key, c);
                            let cell = run_cell(a.matrix.as_ref(), key, c);
                            let ag = agreement(&e, cell);
                            (e, src, cell, ag)
                        })
                        .collect();
                    if a.mismatches_only
                        && !cells.iter().any(|(_, _, _, g)| {
                            matches!(g, Agreement::Violation | Agreement::Refused)
                        })
                    {
                        continue;
                    }
                    shown += 1;
                    if shown > ROWS_SHOWN {
                        break;
                    }
                    let mut label = RichText::new(key).monospace();
                    if o["safe"] == false {
                        label = label.color(AMBER);
                    }
                    ui.label(label).on_hover_text(format!(
                        "auth: {}{}",
                        o["auth"].as_str().unwrap_or("?"),
                        if o["safe"] == false {
                            "\nchanges data: runs only with unsafe operations"
                        } else {
                            ""
                        }
                    ));
                    for (c, (e, src, cell, ag)) in cols.iter().zip(cells) {
                        let text = cell_text(&e, cell);
                        let mut rt = RichText::new(text).monospace();
                        rt = match ag {
                            Agreement::Violation => rt.color(RED).strong(),
                            Agreement::Refused => rt.color(AMBER),
                            Agreement::Agrees => rt.color(GREEN),
                            Agreement::NotRun | Agreement::Open => rt,
                        };
                        if src.starts_with("mark") {
                            rt = rt.underline();
                        }
                        let r = ui
                            .add(egui::Button::new(rt).frame(false))
                            .on_hover_text(cell_hover(key, c, &e, &src, cell));
                        if r.clicked() {
                            clicks.push((
                                key.to_string(),
                                c.clone(),
                                cycle(mark_of(&a.draft, key, c)),
                            ));
                        }
                        r.context_menu(|ui| {
                            for (label, v) in [
                                ("Mark allow", Some(true)),
                                ("Mark deny", Some(false)),
                                ("Clear mark", None),
                            ] {
                                if ui.button(label).clicked() {
                                    clicks.push((key.to_string(), c.clone(), v));
                                    ui.close();
                                }
                            }
                            if let Some(f) = cell.and_then(|x| x["flow_id"].as_i64())
                                && ui.button(format!("Open flow #{f}")).clicked()
                            {
                                open_flow = Some(f);
                                ui.close();
                            }
                        });
                    }
                    ui.end_row();
                }
            });
        if shown > ROWS_SHOWN {
            ui.label(
                RichText::new(format!(
                    "First {ROWS_SHOWN} operations; filter to see others."
                ))
                .weak(),
            );
        }
        for (op, identity, v) in clicks {
            set_mark(&mut a.draft, &op, &identity, v);
            a.dirty = true;
        }
        if let Some(f) = open_flow {
            self.open_in_history(f);
        }
    }

    /// Replies of the authorization tab's calls.
    pub(super) fn api_authz_reply(&mut self, kind: ApiKind, v: Value) {
        let a = &mut self.apiwb.authz;
        match kind {
            ApiKind::AuthzPolicy | ApiKind::AuthzPolicySet => {
                if v["api"]["id"].as_i64() != a.api {
                    return;
                }
                if kind == ApiKind::AuthzPolicySet {
                    a.note = Some(if v["saved"] == true {
                        "Policy saved.".into()
                    } else {
                        "Policy cleared.".into()
                    });
                }
                if kind == ApiKind::AuthzPolicySet || !a.dirty {
                    a.draft = draft_of(&v);
                    a.dirty = false;
                    a.json_open = false;
                }
                a.error = None;
                a.policy = Some(v);
            }
            ApiKind::AuthzStart => {
                a.busy = false;
                if v["state"] == "preview" {
                    a.plan = Some(Ok(v["message"].as_str().unwrap_or("").to_string()));
                } else if let Some(j) = v["id"].as_i64() {
                    a.plan = None;
                    a.job = Some(j);
                    a.matrix = None;
                    a.job_state = v["state"].as_str().unwrap_or("").to_string();
                    a.progress = format!("run #{j} started");
                    self.log
                        .info(format!("authorization matrix started as job #{j}"));
                    self.backend.list_jobs();
                }
            }
            ApiKind::AuthzMatrix if v["job"].as_i64() == a.job => {
                a.job_state = v["state"].as_str().unwrap_or("").to_string();
                a.matrix = Some(v);
            }
            _ => {}
        }
    }

    /// A `JobUpdated` event: progress of the run shown, and its matrix
    /// when it ends.
    pub(super) fn api_authz_event(&mut self, u: &pb::JobUpdated) {
        if u.kind != "api_authz" || self.apiwb.authz.job != Some(u.id) {
            return;
        }
        let a = &mut self.apiwb.authz;
        a.progress = format!(
            "run #{} {}: {}/{} sent, {} refused, {} errors",
            u.id, u.state, u.sent, u.total, u.refused, u.errors
        );
        let ended = !super::fuzzer::is_live(&u.state);
        let was_live = a.job_state.is_empty() || super::fuzzer::is_live(&a.job_state);
        let need = ended && (was_live || a.matrix.is_none());
        a.job_state = u.state.clone();
        if need {
            self.load_authz_matrix(u.id);
        }
    }

    /// A failed authorization call, shown in the tab.
    pub(super) fn api_authz_error(&mut self, op: &str, msg: String) {
        let a = &mut self.apiwb.authz;
        if op == "StartApiAuthz" {
            a.busy = false;
            a.plan = Some(Err(msg));
        } else {
            a.error = Some(format!("{op}: {msg}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_reply() -> Value {
        json!({
            "api": {"id": 3},
            "saved": true,
            "policy": {
                "identities": [{"name": "alice", "roles": ["user"]}, {"name": "admin", "all_objects": true}],
                "rules": [],
                "marks": [{"operation": "GET /admin", "identity": "alice", "allow": false}]
            },
            "identities": ["alice", "admin"],
            "operations": [
                {"key": "GET /admin", "safe": true, "expected": {
                    "alice": {"expect": "deny", "source": "mark"},
                    "admin": {"expect": "allow", "source": "rule 1"}}},
                {"key": "GET /orders/{id}", "safe": true, "expected": {
                    "alice": {"expect": "allow", "source": "spec"},
                    "admin": {"expect": "allow", "source": "spec"}}}
            ]
        })
    }

    #[test]
    fn drafts_and_identities() {
        let mut d = draft_of(&json!({ "policy": null }));
        assert_eq!(d, empty_policy());
        assert!(add_identity(&mut d, " bob "));
        assert!(!add_identity(&mut d, "bob"));
        assert!(!add_identity(&mut d, ""));
        set_roles(&mut d, "bob", "user, , editor");
        assert_eq!(roles_text(&d, "bob"), "user, editor");
        set_roles(&mut d, "bob", "");
        assert!(d["identities"][0].get("roles").is_none());
        set_all_objects(&mut d, "bob", true);
        assert!(all_objects(&d, "bob"));
        set_all_objects(&mut d, "bob", false);
        assert!(d["identities"][0].get("all_objects").is_none());
        set_mark(&mut d, "GET /x", "bob", Some(true));
        remove_identity(&mut d, "bob");
        assert_eq!(d, empty_policy());

        let d = draft_of(&policy_reply());
        assert_eq!(identity_names(&d), ["alice", "admin"]);
        assert_eq!(mark_of(&d, "GET /admin", "alice"), Some(false));
    }

    #[test]
    fn marks_cycle_and_replace() {
        assert_eq!(cycle(None), Some(true));
        assert_eq!(cycle(Some(true)), Some(false));
        assert_eq!(cycle(Some(false)), None);
        let mut d = empty_policy();
        set_mark(&mut d, "GET /a", "alice", Some(true));
        set_mark(&mut d, "GET /a", "alice", Some(false));
        assert_eq!(d["marks"].as_array().unwrap().len(), 1);
        assert_eq!(mark_of(&d, "GET /a", "alice"), Some(false));
        set_mark(&mut d, "GET /a", "alice", None);
        assert_eq!(mark_of(&d, "GET /a", "alice"), None);
    }

    #[test]
    fn expected_cells_prefer_draft_marks() {
        let p = policy_reply();
        let mut d = draft_of(&p);
        assert_eq!(
            expected(Some(&p), &d, "GET /admin", "alice"),
            ("deny".into(), "mark".into())
        );
        assert_eq!(
            expected(Some(&p), &d, "GET /admin", "admin"),
            ("allow".into(), "rule 1".into())
        );
        set_mark(&mut d, "GET /admin", "admin", Some(false));
        assert_eq!(
            expected(Some(&p), &d, "GET /admin", "admin"),
            ("deny".into(), "mark (unsaved)".into())
        );
        assert_eq!(
            expected(Some(&p), &d, "GET /admin", "carol"),
            ("unknown".into(), "none".into())
        );
        assert_eq!(expected(None, &empty_policy(), "x", "y").0, "unknown");
    }

    #[test]
    fn agreement_colours_the_cell() {
        let served = json!({"actual": "allowed", "status": 200});
        let same = json!({"actual": "same_resource"});
        let denied = json!({"actual": "denied", "status": 403});
        let finding = json!({"actual": "allowed", "finding": "api/authz/bola"});
        let err = json!({"actual": "error"});
        assert_eq!(agreement("deny", Some(&served)), Agreement::Violation);
        assert_eq!(agreement("deny", Some(&same)), Agreement::Violation);
        assert_eq!(agreement("deny", Some(&denied)), Agreement::Agrees);
        assert_eq!(agreement("allow", Some(&served)), Agreement::Agrees);
        assert_eq!(agreement("allow", Some(&denied)), Agreement::Refused);
        assert_eq!(agreement("unknown", Some(&finding)), Agreement::Violation);
        assert_eq!(agreement("unknown", Some(&served)), Agreement::Open);
        assert_eq!(agreement("allow", Some(&err)), Agreement::Open);
        assert_eq!(agreement("allow", None), Agreement::NotRun);
        assert_eq!(cell_text("deny", Some(&denied)), "deny | denied 403");
        assert_eq!(cell_text("unknown", None), "?");
    }

    #[test]
    fn learning_marks_served_and_denied_cells() {
        let m = json!({
            "job": 7,
            "identities": ["alice", "bob", "unauthenticated"],
            "rows": [
                {"operation": "GET /orders/{id}", "cells": {
                    "alice": {"actual": "allowed", "kind": "bola"},
                    "bob": {"actual": "denied", "kind": "bola"},
                    "unauthenticated": {"actual": "denied"}}},
                {"operation": "GET /admin", "cells": {
                    "alice": {"actual": "denied"},
                    "bob": {"actual": "error"}}}
            ]
        });
        let mut d = draft_of(&json!({ "policy": {"identities": [{"name": "alice"}]} }));
        assert_eq!(learn(&mut d, &m), 3);
        assert_eq!(mark_of(&d, "GET /orders/{id}", "alice"), Some(true));
        assert_eq!(
            mark_of(&d, "GET /orders/{id}", "bob"),
            None,
            "a denied object probe teaches nothing"
        );
        assert_eq!(
            mark_of(&d, "GET /orders/{id}", "unauthenticated"),
            Some(false)
        );
        assert_eq!(mark_of(&d, "GET /admin", "alice"), Some(false));
        assert_eq!(mark_of(&d, "GET /admin", "bob"), None);
        assert_eq!(identity_names(&d), ["alice", "unauthenticated"]);
        assert_eq!(columns(&d, Some(&m)), ["alice", "unauthenticated", "bob"]);
        assert!(run_cell(Some(&m), "GET /admin", "alice").is_some());
        assert!(run_cell(Some(&m), "GET /admin", "carol").is_none());
        assert!(run_cell(None, "GET /admin", "alice").is_none());
    }

    #[test]
    fn requests_and_runs() {
        assert_eq!(
            start_request(4, " alice, ,bob ", true, true),
            json!({"api": 4, "identities": ["alice", "bob"], "include_unsafe": true, "dry_run": true})
        );
        assert_eq!(start_request(4, "", false, false)["identities"], json!([]));
        let job = |id: i64, kind: &str, api: i64| pb::Job {
            id,
            kind: kind.into(),
            state: "done".into(),
            config_json: json!({ "api": api }).to_string(),
            ..Default::default()
        };
        let jobs = [
            job(1, "api_authz", 4),
            job(2, "fuzz", 4),
            job(3, "api_authz", 5),
            job(5, "api_authz", 4),
        ];
        assert_eq!(runs_of(&jobs, 4), [(5, "done".into()), (1, "done".into())]);
    }
}
