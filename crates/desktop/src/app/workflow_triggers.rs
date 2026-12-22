//! Background runs (docs/WORKFLOWS.md "Background runs"): the triggers that
//! start a saved workflow when a flow, a new endpoint, a finding or an
//! ended job matches, and what each did since the daemon started.
//!
//! The daemon checks, stores and runs triggers; setting them pins each
//! workflow as it is saved then. This section edits the list and sends it
//! whole. The window-free parts are tested below.

use egui::RichText;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};

/// The keys a trigger is set with; the rest of a listed trigger (stats,
/// stale, approval...) is the daemon's report.
pub const FIELDS: [&str; 10] = [
    "id",
    "enabled",
    "workflow",
    "on",
    "when",
    "check",
    "severity",
    "kinds",
    "states",
    "max_runs_per_hour",
];

/// The events a trigger can follow.
pub const EVENTS: [(&str, &str); 4] = [
    (
        "endpoint",
        "the first browser or crawler flow of a route (method, host, port, path)",
    ),
    ("flow", "every browser or crawler flow"),
    ("finding", "a finding raised or reopened"),
    ("job", "a job that ended"),
];

/// A trigger as it is set (the listing's extra keys left out).
pub fn settable(t: &Value) -> Value {
    let mut o = serde_json::Map::new();
    for k in FIELDS {
        if let Some(v) = t.get(k).filter(|v| !v.is_null()) {
            o.insert(k.to_string(), v.clone());
        }
    }
    Value::Object(o)
}

/// The list to set: every listed trigger, `t` replacing the one with its
/// id or added at the end.
pub fn with(list: &[Value], t: Value) -> Vec<Value> {
    let id = t["id"].clone();
    let mut out: Vec<Value> = list.iter().map(settable).collect();
    match out.iter_mut().find(|x| x["id"] == id) {
        Some(x) => *x = t,
        None => out.push(t),
    }
    out
}

/// The list to set without the trigger `id`.
pub fn without(list: &[Value], id: &str) -> Vec<Value> {
    list.iter()
        .filter(|t| t["id"] != id)
        .map(settable)
        .collect()
}

/// The list to set with the trigger `id` switched on or off.
pub fn switched(list: &[Value], id: &str, on: bool) -> Vec<Value> {
    list.iter()
        .map(|t| {
            let mut s = settable(t);
            if t["id"] == id {
                s["enabled"] = json!(on);
            }
            s
        })
        .collect()
}

/// What a trigger did, in one line.
pub fn stats_line(t: &Value) -> String {
    let s = &t["stats"];
    let mut parts = vec![
        format!("started {}", s["started"].as_u64().unwrap_or(0)),
        format!("held {}", s["held"].as_u64().unwrap_or(0)),
    ];
    if let Some(sk) = s["skipped"].as_object().filter(|o| !o.is_empty()) {
        let list: Vec<String> = sk
            .iter()
            .map(|(k, v)| format!("{k} {}", v.as_u64().unwrap_or(0)))
            .collect();
        parts.push(format!("skipped: {}", list.join(", ")));
    }
    if t["acts"].as_bool().unwrap_or(false) {
        parts.push(format!(
            "{} of {} requests today",
            t["sent_today"].as_u64().unwrap_or(0),
            t["daily_cap"].as_u64().unwrap_or(0)
        ));
    }
    parts.join(" · ")
}

/// What a trigger follows, in a few words.
pub fn event_line(t: &Value) -> String {
    let on = t["on"].as_str().unwrap_or("?");
    let mut s = on.to_string();
    let list = |k: &str| {
        t[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    };
    if let Some(c) = t["check"].as_str() {
        s.push_str(&format!(" {c}"));
    }
    if let Some(v) = t["severity"].as_str() {
        s.push_str(&format!(" ≥{v}"));
    }
    if !list("kinds").is_empty() {
        s.push_str(&format!(" {}", list("kinds")));
    }
    if !list("states").is_empty() {
        s.push_str(&format!(" {}", list("states")));
    }
    if let Some(w) = t["when"].as_str() {
        s.push_str(&format!(" when {w}"));
    }
    s
}

/// The form that adds or edits a trigger.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub id: String,
    pub on: String,
    pub when: String,
    pub check: String,
    pub severity: String,
    pub kinds: String,
    pub states: String,
    pub per_hour: u32,
}

impl Default for Form {
    fn default() -> Form {
        Form {
            id: String::new(),
            on: "endpoint".into(),
            when: String::new(),
            check: String::new(),
            severity: String::new(),
            kinds: String::new(),
            states: String::new(),
            per_hour: 10,
        }
    }
}

fn words(s: &str) -> Vec<String> {
    s.split([',', ' '])
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

impl Form {
    /// A form filled from a listed trigger.
    pub fn of(t: &Value) -> Form {
        let s = |k: &str| t[k].as_str().unwrap_or_default().to_string();
        let list = |k: &str| {
            t[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        Form {
            id: s("id"),
            on: s("on"),
            when: s("when"),
            check: s("check"),
            severity: s("severity"),
            kinds: list("kinds"),
            states: list("states"),
            per_hour: t["max_runs_per_hour"].as_u64().unwrap_or(10) as u32,
        }
    }

    /// The trigger for `workflow`, or why it cannot be one. Fields the
    /// event does not take are left out (the daemon refuses them).
    pub fn trigger(&self, workflow: &str, enabled: bool) -> Result<Value, String> {
        let id = self.id.trim();
        if id.is_empty() || id.len() > 32 {
            return Err("the id is 1 to 32 characters".into());
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("the id takes a-z, 0-9 and -".into());
        }
        if !EVENTS.iter().any(|(e, _)| *e == self.on) {
            return Err(format!("unknown event {:?}", self.on));
        }
        let mut t = json!({
            "id": id,
            "enabled": enabled,
            "workflow": workflow,
            "on": self.on,
            "max_runs_per_hour": self.per_hour.clamp(1, 1000),
        });
        if self.on != "job" && !self.when.trim().is_empty() {
            t["when"] = json!(self.when.trim());
        }
        if self.on == "finding" {
            if !self.check.trim().is_empty() {
                t["check"] = json!(self.check.trim());
            }
            if !self.severity.is_empty() {
                t["severity"] = json!(self.severity);
            }
        }
        if self.on == "job" {
            let kinds = words(&self.kinds);
            if !kinds.is_empty() {
                t["kinds"] = json!(kinds);
            }
            let states = words(&self.states);
            if !states.is_empty() {
                t["states"] = json!(states);
            }
        }
        Ok(t)
    }
}

/// The section's state.
#[derive(Debug, Default)]
pub struct TriggersUi {
    /// The daemon's listing (`triggers`), with stats.
    pub list: Vec<Value>,
    pub lagged: u64,
    pub form: Form,
    /// The form is open (adding, or editing the trigger with this id).
    pub editing: Option<Option<String>>,
    pub problem: Option<String>,
    /// The second click that confirms removing a trigger.
    pub confirm_remove: Option<String>,
}

impl TriggersUi {
    pub fn take(&mut self, v: &Value) {
        self.list = v["triggers"].as_array().cloned().unwrap_or_default();
        self.lagged = v["lagged_events"].as_u64().unwrap_or(0);
        self.problem = None;
        self.editing = None;
        self.confirm_remove = None;
    }
}

impl App {
    /// The background triggers: listed with what each did, switched,
    /// pinned again, removed, and added for the open workflow.
    pub(super) fn workflows_triggers_section(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Background runs").strong())
                .on_hover_text(
                    "Triggers start a saved workflow by itself, as a job, when an event \
                     matches. Only a person sets them; setting them pins each workflow as it is \
                     saved now. A workflow that sends needs its own policy: approval always \
                     holds each run for you, and nothing is sent past the daily cap.",
                );
            if ui.small_button("⟳").on_hover_text("Refresh").clicked() {
                self.backend.workflow_triggers();
            }
        });
        let mut set: Option<Vec<Value>> = None;
        let mut edit: Option<Value> = None;
        let tr = &mut self.workflows.triggers;
        if tr.list.is_empty() {
            ui.weak("No triggers.");
        }
        for t in &tr.list {
            let id = t["id"].as_str().unwrap_or("?").to_string();
            let on = t["enabled"].as_bool().unwrap_or(true);
            ui.horizontal_wrapped(|ui| {
                let name = RichText::new(&id).strong();
                ui.label(if on { name } else { name.weak() });
                ui.label(format!("→ {}", t["workflow"].as_str().unwrap_or("?")));
                ui.weak(event_line(t));
                if t["missing"].as_bool().unwrap_or(false) {
                    ui.colored_label(RED, "workflow missing");
                } else if t["stale"].as_bool().unwrap_or(false) {
                    ui.colored_label(AMBER, "stale").on_hover_text(
                        "The workflow was saved since it was pinned: Pin runs it again",
                    );
                }
                if let Some(a) = t["approval"].as_str() {
                    let text = format!("approval {a}");
                    if a == "always" {
                        ui.colored_label(GREEN, text);
                    } else {
                        ui.weak(text);
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.weak(stats_line(t));
                if let Some(n) = t["stats"]["last_note"].as_str() {
                    ui.weak(format!("· {n}"));
                }
                let mut b = on;
                if ui.checkbox(&mut b, "on").changed() {
                    set = Some(switched(&tr.list, &id, b));
                }
                if t["stale"].as_bool().unwrap_or(false)
                    && ui
                        .small_button("Pin")
                        .on_hover_text("Run the workflow as it is saved now")
                        .clicked()
                {
                    set = Some(tr.list.iter().map(settable).collect());
                }
                if ui.small_button("Edit").clicked() {
                    edit = Some(t.clone());
                }
                let confirm = tr.confirm_remove.as_deref() == Some(id.as_str());
                if ui
                    .small_button(if confirm {
                        "Click again to remove"
                    } else {
                        "✕"
                    })
                    .on_hover_text("Remove the trigger (the workflow stays saved)")
                    .clicked()
                {
                    if confirm {
                        set = Some(without(&tr.list, &id));
                    } else {
                        tr.confirm_remove = Some(id.clone());
                    }
                }
            });
        }
        if tr.lagged > 0 {
            ui.colored_label(
                AMBER,
                format!("{} events dropped while the worker fell behind", tr.lagged),
            );
        }
        if let Some(t) = edit {
            tr.form = Form::of(&t);
            tr.editing = Some(t["id"].as_str().map(str::to_string));
            tr.problem = None;
        }
        let selected = self.workflows.selected.clone();
        let tr = &mut self.workflows.triggers;
        match (&tr.editing, &selected) {
            (None, Some(name)) => {
                if ui
                    .button("Add trigger…")
                    .on_hover_text(format!(
                        "Run {name} in the background when an event matches"
                    ))
                    .clicked()
                {
                    tr.form = Form {
                        id: name.chars().take(24).collect::<String>().replace('_', "-"),
                        ..Form::default()
                    };
                    tr.editing = Some(None);
                    tr.problem = None;
                }
            }
            (None, None) => {
                ui.weak("Save a workflow to add a trigger for it.");
            }
            (Some(editing), _) => {
                let editing = editing.clone();
                let workflow = editing
                    .as_ref()
                    .and_then(|id| tr.list.iter().find(|t| t["id"] == id.as_str()))
                    .and_then(|t| t["workflow"].as_str().map(str::to_string))
                    .or(selected.clone())
                    .unwrap_or_default();
                if trigger_form(ui, tr, &workflow).is_some() {
                    let enabled = editing
                        .as_ref()
                        .and_then(|id| tr.list.iter().find(|x| x["id"] == id.as_str()))
                        .and_then(|x| x["enabled"].as_bool())
                        .unwrap_or(true);
                    match tr.form.trigger(&workflow, enabled) {
                        Ok(new) => {
                            let mut list = tr.list.clone();
                            if let Some(old) = &editing
                                && old != tr.form.id.trim()
                            {
                                list.retain(|x| x["id"] != old.as_str());
                            }
                            set = Some(with(&list, new));
                        }
                        Err(e) => tr.problem = Some(e),
                    }
                }
            }
        }
        if let Some(p) = &self.workflows.triggers.problem {
            ui.colored_label(RED, p);
        }
        if let Some(list) = set {
            self.backend.workflow_triggers_set(list);
        }
    }
}

/// The add or edit form; `Some(())` when Save was clicked.
fn trigger_form(ui: &mut egui::Ui, tr: &mut TriggersUi, workflow: &str) -> Option<()> {
    let mut save = None;
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.label(format!("Trigger for {workflow}"));
        egui::Grid::new("wf-trigger-form")
            .num_columns(2)
            .show(ui, |ui| {
                let f = &mut tr.form;
                ui.label("Id");
                ui.text_edit_singleline(&mut f.id);
                ui.end_row();
                ui.label("On");
                egui::ComboBox::from_id_salt("wf-trigger-on")
                    .selected_text(&f.on)
                    .show_ui(ui, |ui| {
                        for (e, help) in EVENTS {
                            ui.selectable_value(&mut f.on, e.to_string(), e)
                                .on_hover_text(help);
                        }
                    });
                ui.end_row();
                if f.on != "job" {
                    ui.label("When").on_hover_text(
                        "A flow query on the event's flow (the History language); empty: all",
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut f.when)
                            .hint_text("e.g. host:*.example.com"),
                    );
                    ui.end_row();
                }
                if f.on == "finding" {
                    ui.label("Check")
                        .on_hover_text("A check id; * matches any text");
                    ui.add(egui::TextEdit::singleline(&mut f.check).hint_text("e.g. active/*"));
                    ui.end_row();
                    ui.label("Lowest severity");
                    egui::ComboBox::from_id_salt("wf-trigger-sev")
                        .selected_text(if f.severity.is_empty() {
                            "any"
                        } else {
                            &f.severity
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut f.severity, String::new(), "any");
                            for s in ["info", "low", "medium", "high", "critical"] {
                                ui.selectable_value(&mut f.severity, s.to_string(), s);
                            }
                        });
                    ui.end_row();
                }
                if f.on == "job" {
                    ui.label("Job kinds").on_hover_text(
                        "Comma-separated, e.g. browser_crawl, active_scan; empty: any",
                    );
                    ui.text_edit_singleline(&mut f.kinds);
                    ui.end_row();
                    ui.label("End states")
                        .on_hover_text("done, failed, cancelled, interrupted; empty: done");
                    ui.text_edit_singleline(&mut f.states);
                    ui.end_row();
                }
                ui.label("Runs per hour");
                ui.add(egui::DragValue::new(&mut f.per_hour).range(1..=1000));
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui
                .button("Save trigger")
                .on_hover_text("Sets every trigger and pins their workflows as saved now")
                .clicked()
            {
                save = Some(());
            }
            if ui.button("Cancel").clicked() {
                tr.editing = None;
                tr.problem = None;
            }
        });
    });
    save
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed() -> Vec<Value> {
        vec![
            json!({"id": "a", "enabled": true, "workflow": "w1", "on": "endpoint",
                   "max_runs_per_hour": 10, "sha256": "x", "stale": true,
                   "stats": {"started": 2, "held": 0, "skipped": {"daily_cap": 1}},
                   "acts": true, "sent_today": 3, "daily_cap": 5}),
            json!({"id": "b", "enabled": false, "workflow": "w2", "on": "job",
                   "kinds": ["browser_crawl"], "max_runs_per_hour": 1}),
        ]
    }

    #[test]
    fn listed_triggers_are_set_without_the_report() {
        let s = settable(&listed()[0]);
        assert!(s.get("stats").is_none() && s.get("stale").is_none());
        assert!(s.get("sha256").is_none());
        assert_eq!(s["workflow"], "w1");
        let off = switched(&listed(), "a", false);
        assert_eq!(off[0]["enabled"], false);
        assert_eq!(off[1]["enabled"], false);
        let gone = without(&listed(), "a");
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0]["id"], "b");
        let replaced = with(
            &listed(),
            json!({"id": "b", "workflow": "w3", "on": "flow"}),
        );
        assert_eq!(replaced.len(), 2);
        assert_eq!(replaced[1]["workflow"], "w3");
        let added = with(
            &listed(),
            json!({"id": "c", "workflow": "w3", "on": "flow"}),
        );
        assert_eq!(added.len(), 3);
    }

    #[test]
    fn lines_say_what_a_trigger_follows_and_did() {
        let l = listed();
        assert_eq!(
            stats_line(&l[0]),
            "started 2 · held 0 · skipped: daily_cap 1 · 3 of 5 requests today"
        );
        assert_eq!(event_line(&l[1]), "job browser_crawl");
    }

    #[test]
    fn the_form_keeps_only_what_the_event_takes() {
        let mut f = Form {
            id: "new-ep".into(),
            when: "host:app.test".into(),
            check: "active/*".into(),
            kinds: "browser_crawl".into(),
            ..Form::default()
        };
        let t = f.trigger("probe", true).unwrap();
        assert_eq!(t["on"], "endpoint");
        assert_eq!(t["when"], "host:app.test");
        assert!(t.get("check").is_none() && t.get("kinds").is_none());
        f.on = "job".into();
        f.states = "done, failed".into();
        let t = f.trigger("probe", false).unwrap();
        assert!(t.get("when").is_none());
        assert_eq!(t["kinds"], json!(["browser_crawl"]));
        assert_eq!(t["states"], json!(["done", "failed"]));
        assert_eq!(t["enabled"], false);
        f.on = "finding".into();
        f.severity = "high".into();
        let t = f.trigger("probe", true).unwrap();
        assert_eq!(t["check"], "active/*");
        assert_eq!(t["severity"], "high");
        assert_eq!(Form::of(&t).check, "active/*");
        f.id = "Bad id".into();
        assert!(f.trigger("probe", true).is_err());
    }
}
