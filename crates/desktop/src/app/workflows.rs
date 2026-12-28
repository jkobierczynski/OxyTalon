//! The Workflows view: saved workflows (docs/WORKFLOWS.md), a JSON editor
//! with a step outline and step templates, check and save through the
//! daemon, active runs on a flow or a URL with their report, and the
//! passive workflows.
//!
//! The daemon checks, stores and runs workflows; this view edits text and
//! shows replies. The outline is drawn from the JSON as typed, only to
//! find one's way around: the daemon's check is the authority.

use egui::RichText;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};
use crate::client::{ApiError, WorkflowReply};

/// The step operations, in the order the insert menu shows them.
pub const OPS: [&str; 20] = [
    "set",
    "extract",
    "codec",
    "replace",
    "javascript",
    "branch",
    "each",
    "send",
    "job",
    "findings",
    "endpoints",
    "command",
    "shell",
    "pipe",
    "console",
    "finding",
    "color",
    "log",
    "output",
    "stop",
];

/// A new workflow's text.
pub const NEW_WORKFLOW: &str = r#"{
  "name": "new-workflow",
  "description": "",
  "max_sends": 0,
  "steps": [
    {"op": "log", "message": "{{request.path}}"}
  ]
}"#;

/// A step of `op` with its fields filled in as an example.
pub fn step_template(op: &str) -> Value {
    match op {
        "set" => json!({"op": "set", "var": "name", "value": "text {{other}}"}),
        "extract" => {
            json!({"op": "extract", "from": "response", "regex": "token=([a-z0-9]+)", "into": "token"})
        }
        "codec" => {
            json!({"op": "codec", "input": "{{token}}", "ops": ["base64 decode"], "into": "decoded"})
        }
        "replace" => {
            json!({"op": "replace", "input": "{{request}}", "regex": "id=\\d+", "with": "id=1", "into": "attack"})
        }
        "branch" => {
            json!({"op": "branch", "when": {"var": "token", "exists": false}, "then": "end"})
        }
        "each" => json!({
            "op": "each", "items": ["GET", "POST", "PUT"], "var": "verb",
            "index": "i", "done": "end"
        }),
        "send" => json!({"op": "send", "request": "{{attack}}", "into": "reply"}),
        "job" => json!({
            "op": "job", "tool": "discover",
            "params": "{\"urls\": [\"{{target}}/\"]}", "into": "found", "error": "failure"
        }),
        "findings" => json!({
            "op": "findings",
            "params": "{\"host\": \"{{request.host}}\", \"tiers\": [\"confirmed\", \"likely\"]}",
            "into": "known"
        }),
        "endpoints" => json!({
            "op": "endpoints", "params": "{\"host\": \"{{request.host}}\"}", "into": "ep"
        }),
        "command" => json!({
            "op": "command", "extension": "my-ext", "command": "lookup",
            "params": "{\"host\":\"{{request.host}}\"}", "into": "result", "error": "failure"
        }),
        "finding" => json!({
            "op": "finding", "if": {"var": "reply.status", "equals": "200"},
            "check": "name", "title": "Title at {{request.path}}", "severity": "medium",
            "evidence": "{{reply.status}}"
        }),
        "color" => json!({
            "op": "color", "if": {"var": "response.status", "equals": "500"}, "color": "red"
        }),
        "javascript" => json!({
            "op": "javascript", "input": "{{response.body}}",
            "code": "JSON.parse(input).user.id", "into": "user_id", "error": "failure"
        }),
        "shell" => json!({
            "op": "shell", "command": "jq -r .token", "input": "{{response.body}}",
            "into": "token", "error": "failure"
        }),
        "pipe" => json!({
            "op": "pipe", "tool": "jq", "input": "{{response.body}}",
            "into": "piped", "error": "failure"
        }),
        "console" => json!({
            "op": "console", "args": ["nslookup", "{{host}}"], "into": "console_id"
        }),
        "log" => json!({"op": "log", "message": "{{reply.status}}"}),
        "output" => json!({"op": "output", "value": "{{payload}}"}),
        _ => json!({"id": "end", "op": "stop"}),
    }
}

/// A definition as text for the editor: the header fields first (name,
/// description, then the rest), and each step on one line with `id`, `op`
/// and `if` first.
pub fn pretty_definition(v: &Value) -> String {
    let Some(o) = v.as_object() else {
        return v.to_string();
    };
    let field = |k: &str, v: &Value| format!("{}: {}", Value::from(k), v);
    let mut keys: Vec<&String> = o.keys().filter(|k| *k != "steps").collect();
    keys.sort_by_key(|k| match k.as_str() {
        "name" => 0,
        "description" => 1,
        _ => 2,
    });
    let mut lines: Vec<String> = keys
        .iter()
        .map(|k| format!("  {}", field(k, &o[*k])))
        .collect();
    let steps = o
        .get("steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let step_lines: Vec<String> = steps
        .iter()
        .map(|s| match s.as_object() {
            Some(m) => {
                let mut ks: Vec<&String> = m.keys().collect();
                ks.sort_by_key(|k| match k.as_str() {
                    "id" => 0,
                    "op" => 1,
                    "if" => 2,
                    "pos" => 4,
                    _ => 3,
                });
                let parts: Vec<String> = ks.iter().map(|k| field(k, &m[*k])).collect();
                format!("    {{{}}}", parts.join(", "))
            }
            None => format!("    {s}"),
        })
        .collect();
    lines.push(if step_lines.is_empty() {
        "  \"steps\": []".to_string()
    } else {
        format!("  \"steps\": [\n{}\n  ]", step_lines.join(",\n"))
    });
    format!("{{\n{}\n}}", lines.join(",\n"))
}

fn parse(text: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    if !v.is_object() {
        return Err("a workflow is a JSON object".into());
    }
    Ok(v)
}

/// The definition with a template step of `op` appended, pretty-printed.
/// A `send` also raises `max_sends` to at least 1.
pub fn insert_step(text: &str, op: &str) -> Result<String, String> {
    let mut v = parse(text)?;
    if !v["steps"].is_array() {
        v["steps"] = json!([]);
    }
    if let Some(steps) = v["steps"].as_array_mut() {
        steps.push(step_template(op));
    }
    if op == "send" && v["max_sends"].as_u64().unwrap_or(0) == 0 {
        v["max_sends"] = json!(1);
    }
    if op == "job" {
        // Through the graph's helper: the tool goes into the policy.
        let at = v["steps"]
            .as_array()
            .map_or(0, |a| a.len().saturating_sub(1));
        let field = crate::workflow_graph::fields("job")[0];
        let _ = crate::workflow_graph::set_field(&mut v, at, &field, "discover");
    }
    Ok(pretty_definition(&v))
}

/// One line per step: number, id, operation and what it writes or raises.
pub fn outline(text: &str) -> Result<Vec<String>, String> {
    let v = parse(text)?;
    let steps = v["steps"].as_array().cloned().unwrap_or_default();
    Ok(steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let op = s["op"].as_str().unwrap_or("?");
            let id = s["id"]
                .as_str()
                .map(|id| format!("[{id}] "))
                .unwrap_or_default();
            let cond = if s.get("if").is_some() { " (if)" } else { "" };
            let what = match op {
                "set" => format!("{} =", s["var"].as_str().unwrap_or("?")),
                "branch" => format!(
                    "then {} else {}",
                    s["then"].as_str().unwrap_or("next"),
                    s["else"].as_str().unwrap_or("next")
                ),
                "each" => format!("each → {}", s["var"].as_str().unwrap_or("?")),
                "finding" => s["check"].as_str().unwrap_or("?").to_string(),
                "send" | "extract" | "codec" | "replace" | "javascript" | "shell" | "pipe"
                | "console" | "findings" | "endpoints" => {
                    format!("→ {}", s["into"].as_str().unwrap_or("?"))
                }
                "color" => s["color"].as_str().unwrap_or("?").to_string(),
                "job" => format!(
                    "{} → {}",
                    s["tool"].as_str().unwrap_or("?"),
                    s["into"].as_str().unwrap_or("?")
                ),
                _ => String::new(),
            };
            format!("{}. {id}{op}{cond} {what}", i + 1)
                .trim_end()
                .to_string()
        })
        .collect())
}

/// The definition's name, if the text has one.
pub fn name_of(text: &str) -> Option<String> {
    parse(text).ok()?["name"].as_str().map(str::to_string)
}

/// A WorkflowRunSpec for a saved workflow (`name`) or the editor's text
/// (`definition`), on a flow id or a URL, with `NAME=VALUE` lines.
pub fn run_spec(
    name: Option<&str>,
    definition: Option<&str>,
    flow: &str,
    url: &str,
    vars: &str,
    payload: &str,
) -> Result<Value, String> {
    let mut spec = serde_json::Map::new();
    match (name, definition) {
        (Some(n), _) => {
            spec.insert("workflow".into(), json!(n));
        }
        (None, Some(d)) => {
            spec.insert("definition".into(), parse(d)?);
        }
        (None, None) => return Err("nothing to run".into()),
    }
    let (flow, url) = (flow.trim(), url.trim());
    match (flow.is_empty(), url.is_empty()) {
        (false, false) => return Err("give a flow or a URL, not both".into()),
        (false, true) => {
            let id: i64 = flow
                .trim_start_matches('#')
                .parse()
                .map_err(|_| format!("flow {flow:?} is not a flow id"))?;
            spec.insert("flow".into(), json!(id));
        }
        (true, false) => {
            spec.insert("url".into(), json!(url));
        }
        (true, true) => {}
    }
    let mut params = serde_json::Map::new();
    for line in vars.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("{line:?}: use NAME=VALUE"))?;
        params.insert(k.trim().to_string(), json!(v));
    }
    if !params.is_empty() {
        spec.insert("params".into(), Value::Object(params));
    }
    if !payload.is_empty() {
        spec.insert("payload".into(), json!(payload));
    }
    Ok(Value::Object(spec))
}

/// The hooks with `name` added (or its filter replaced).
pub fn hooks_with(hooks: &[Value], name: &str, filter: &str) -> Vec<Value> {
    let hook = if filter.trim().is_empty() {
        json!({"workflow": name})
    } else {
        json!({"workflow": name, "filter": filter.trim()})
    };
    let mut out: Vec<Value> = hooks.to_vec();
    match out.iter_mut().find(|h| h["workflow"] == name) {
        Some(h) => *h = hook,
        None => out.push(hook),
    }
    out
}

pub fn hooks_without(hooks: &[Value], name: &str) -> Vec<Value> {
    hooks
        .iter()
        .filter(|h| h["workflow"] != name)
        .cloned()
        .collect()
}

#[derive(Default)]
pub struct WorkflowsUi {
    pub(super) loaded: bool,
    /// Saved workflows (StoredWorkflow).
    pub(super) list: Vec<Value>,
    /// The saved workflow the editor was loaded from.
    pub(super) selected: Option<String>,
    pub(super) text: String,
    /// The text changed since it was loaded or saved.
    pub(super) dirty: bool,
    /// The last check: Ok(summary) or Err(problem).
    pub(super) check: Option<Result<String, String>>,
    pub(super) run_flow: String,
    pub(super) run_url: String,
    pub(super) run_vars: String,
    pub(super) run_payload: String,
    pub(super) running: bool,
    pub(super) report: Option<Value>,
    pub(super) hooks: Vec<Value>,
    pub(super) hook_filter: String,
    /// Whether shell steps may run (the daemon's setting).
    pub(super) shell: bool,
    /// The second click that confirms switching shell steps on.
    pub(super) confirm_shell: bool,
    /// The built-in starter workflows (BuiltinWorkflow).
    pub(super) builtins: Vec<Value>,
    /// The starter library section is open.
    pub(super) show_builtins: bool,
    pub(super) confirm_delete: bool,
    pub(super) error: Option<String>,
    /// The graph editor and debugger.
    pub(super) graph: super::workflow_canvas::GraphUi,
    /// A workflow to open when the list arrives.
    pub(super) wanted: Option<String>,
    /// The background triggers.
    pub(super) triggers: super::workflow_triggers::TriggersUi,
}

impl App {
    pub(super) fn workflows_reset(&mut self) {
        self.workflows = WorkflowsUi::default();
    }

    pub(super) fn workflows_tick(&mut self) {
        if self.view != super::View::Workflows || !self.backend.is_connected() {
            return;
        }
        if !self.workflows.loaded {
            self.workflows.loaded = true;
            if self.workflows.text.is_empty() {
                self.workflows.text = NEW_WORKFLOW.into();
            }
            self.backend.workflow_list();
            self.backend.workflow_hooks();
            self.backend.workflow_shell();
            self.backend.workflow_builtins();
            self.backend.workflow_triggers();
        }
    }

    pub(super) fn workflows_reply(&mut self, r: WorkflowReply) {
        if let WorkflowReply::Menu(list) = &r {
            self.workflow_menu = crate::app::workflow_menu::Menu::from_values(list);
            return;
        }
        let mut ran_job = None;
        let w = &mut self.workflows;
        w.error = None;
        match r {
            WorkflowReply::List(list) => {
                w.list = list;
                if let Some(name) = w.wanted.take() {
                    self.workflows_open(&name);
                }
            }
            WorkflowReply::Checked(v) => {
                w.check = Some(Ok(format!(
                    "OK: {}, up to {} request(s)",
                    if v["sends"].as_bool().unwrap_or(false) {
                        "sends"
                    } else {
                        "never sends (can run as a passive workflow or payload processor)"
                    },
                    v["max_sends"].as_u64().unwrap_or(0)
                )));
            }
            WorkflowReply::Saved(v) => {
                let name = v["name"].as_str().unwrap_or_default().to_string();
                self.log.info(format!("saved workflow {name}"));
                w.selected = Some(name);
                w.dirty = false;
                w.check = Some(Ok("saved".into()));
                self.backend.workflow_list();
                // A saved workflow may change the right-click menus.
                self.backend.workflow_menu();
                // A saved workflow may leave its triggers stale.
                self.backend.workflow_triggers();
            }
            WorkflowReply::Deleted(name) => {
                self.log.info(format!("deleted workflow {name}"));
                if w.selected.as_deref() == Some(name.as_str()) {
                    w.selected = None;
                    w.dirty = true;
                }
                self.backend.workflow_list();
                self.backend.workflow_menu();
            }
            WorkflowReply::Ran(v) => {
                w.running = false;
                // A detached run (from a right-click menu) comes back as
                // {"job": …}; its job id goes to the live run panel and the
                // Dashboard, not this view's report pane.
                if let Some(job) = v
                    .get("job")
                    .and_then(|j| j.get("id"))
                    .and_then(Value::as_i64)
                {
                    ran_job = Some(job);
                } else {
                    w.report = Some(*v);
                }
            }
            WorkflowReply::Hooks(h) => w.hooks = h,
            WorkflowReply::Shell(on) => {
                w.shell = on;
                w.confirm_shell = false;
            }
            WorkflowReply::Builtins(b) => w.builtins = b,
            WorkflowReply::Ports(v) => {
                w.graph.ports = crate::workflow_data::Catalogue::parse(&v);
            }
            WorkflowReply::Debug(v) => self.graph_debug_reply(*v),
            WorkflowReply::Triggers(v) => w.triggers.take(&v),
            WorkflowReply::Copied(v) => {
                let name = v["name"].as_str().unwrap_or_default().to_string();
                self.log.info(format!("copied starter into {name}"));
                self.backend.workflow_list();
                self.backend.workflow_menu();
                self.workflows_open_builtin(&name, &v["definition"]);
            }
            // Handled by the early return above.
            WorkflowReply::Menu(_) => {}
        }
        if let Some(job) = ran_job {
            if let Some(p) = &mut self.run_panel
                && p.job.is_none()
            {
                p.job = Some(job);
            }
            self.log.info(format!("workflow run started as job #{job}"));
        }
    }

    /// Draw the "Run workflow ▸" submenu for a right-click target and
    /// carry out the choice. A no-op when the `workflows` module is off.
    pub(super) fn workflow_run_submenu(
        &mut self,
        ui: &mut egui::Ui,
        target: super::workflow_menu::Target,
    ) {
        if !self.modules.enabled("workflows") {
            return;
        }
        if let Some(pick) = self.workflow_menu.submenu(ui, target.clone(), &self.keymap) {
            self.workflow_run_pick(pick, target);
        }
    }

    pub(super) fn workflow_run_pick(
        &mut self,
        pick: super::workflow_menu::Pick,
        target: super::workflow_menu::Target,
    ) {
        use super::workflow_menu::Pick;
        match pick {
            Pick::Open => self.view = super::View::Workflows,
            Pick::Shortcuts => self.open_workflow_shortcuts(),
            Pick::Run { name, label } => {
                // Open the live feedback panel first, so the run is never
                // silent, then start the detached run.
                self.run_panel = Some(super::workflow_run_panel::RunPanel::new(
                    label.clone(),
                    target.describe(),
                ));
                self.backend.workflow_run(target.spec(&name));
                self.log.info(format!("started workflow “{label}”"));
            }
        }
    }

    pub(super) fn workflows_error(&mut self, op: &str, err: &ApiError) -> bool {
        if !op.starts_with("Workflow") {
            return false;
        }
        let w = &mut self.workflows;
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "WorkflowCheck" | "WorkflowSave" => w.check = Some(Err(msg)),
            "WorkflowRun" => {
                w.running = false;
                w.error = Some(msg.clone());
                if let Some(p) = &mut self.run_panel
                    && p.job.is_none()
                {
                    p.error = Some(msg);
                }
            }
            "WorkflowDebugStart" | "WorkflowDebugControl" | "WorkflowDebugState" => {
                self.graph_debug_error(msg);
            }
            "WorkflowTriggersSet" | "WorkflowTriggersGet" => w.triggers.problem = Some(msg),
            _ => w.error = Some(msg),
        }
        true
    }

    /// Show a saved workflow from another view, once the list is loaded.
    /// Unsaved changes in the editor are kept: then only the view opens.
    pub(super) fn open_workflow(&mut self, name: &str) {
        self.view = super::View::Workflows;
        if self.workflows.dirty {
            self.workflows.error = Some(format!(
                "Save or discard your changes, then open {name:?} in the list"
            ));
        } else if self.workflows.list.iter().any(|i| i["name"] == name) {
            self.workflows_open(name);
        } else {
            self.workflows.wanted = Some(name.to_string());
            self.backend.workflow_list();
        }
    }

    fn workflows_open(&mut self, name: &str) {
        let Some(item) = self
            .workflows
            .list
            .iter()
            .find(|i| i["name"] == name)
            .cloned()
        else {
            return;
        };
        let w = &mut self.workflows;
        w.text = pretty_definition(&item["definition"]);
        w.selected = Some(name.to_string());
        w.dirty = false;
        w.check = None;
        w.report = None;
        w.confirm_delete = false;
        w.graph.forget_run();
    }

    /// Load a built-in's definition into the editor as an unsaved draft the
    /// person can read and change (the library is read-only; copying saves it).
    fn workflows_open_builtin(&mut self, name: &str, definition: &Value) {
        let w = &mut self.workflows;
        w.text = pretty_definition(definition);
        w.selected = Some(name.to_string());
        w.dirty = false;
        w.check = None;
        w.report = None;
        w.confirm_delete = false;
        w.graph.forget_run();
    }

    /// The starter library: read-only built-ins, each previewable and
    /// copyable into the project (copying goes through the ordinary save).
    fn workflows_builtins_section(&mut self, ui: &mut egui::Ui) {
        let open = egui::CollapsingHeader::new(RichText::new("Starter library").strong())
            .default_open(self.workflows.show_builtins)
            .show(ui, |ui| {
                ui.weak(
                    "Ready-made workflows. Preview loads one into the editor; Copy saves a \
                     copy into the project you can edit and run.",
                );
                let mut preview: Option<(String, Value)> = None;
                let mut copy: Option<String> = None;
                for b in &self.workflows.builtins {
                    let name = b["name"].as_str().unwrap_or_default().to_string();
                    let kind = b["kind"].as_str().unwrap_or("");
                    let desc = b["description"].as_str().unwrap_or("");
                    // Copy sits at the right edge and the name is cut to
                    // what is left, so a narrow pane never hides the button.
                    ui.horizontal(|ui| {
                        let tag = match kind {
                            "active" | "playbook" => kind,
                            _ => "passive",
                        };
                        ui.weak(format!("[{tag}]"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("Copy")
                                .on_hover_text("Save a copy into this project")
                                .clicked()
                            {
                                copy = Some(name.clone());
                            }
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    let r =
                                        ui.add(egui::Button::selectable(false, &name).truncate());
                                    let r = if desc.is_empty() {
                                        r.on_hover_text(&name)
                                    } else {
                                        r.on_hover_text(format!("{name}\n{desc}"))
                                    };
                                    if r.clicked() {
                                        preview = Some((name.clone(), b["definition"].clone()));
                                    }
                                },
                            );
                        });
                    });
                }
                (preview, copy)
            });
        self.workflows.show_builtins = open.body_returned.is_some() || self.workflows.show_builtins;
        if let Some((preview, copy)) = open.body_returned {
            if let Some((name, def)) = preview {
                self.workflows_open_builtin(&name, &def);
            }
            if let Some(name) = copy {
                self.backend.workflow_copy(name, None);
            }
        }
    }

    pub(super) fn workflows_view(&mut self, ui: &mut egui::Ui) {
        self.graph_tick(ui.ctx());
        crate::panes::Pane::left("workflows-list")
            .resizable(true)
            .default_size(230.0)
            .show(ui, |ui| self.workflows_list(ui));
        crate::panes::Pane::right("workflows-run")
            .resizable(true)
            .default_size(420.0)
            .min_size(260.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("workflows-run-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.workflows_run_panel(ui));
            });
        self.workflows_editor(ui);
    }

    fn workflows_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Workflows");
            if ui
                .button("New")
                .on_hover_text("Start a new workflow from a template")
                .clicked()
            {
                let w = &mut self.workflows;
                w.text = NEW_WORKFLOW.into();
                w.selected = None;
                w.dirty = true;
                w.check = None;
                w.report = None;
            }
            if ui.button("⟳").on_hover_text("Reload").clicked() {
                self.backend.workflow_list();
                self.backend.workflow_hooks();
            }
            if ui
                .button("⌨")
                .on_hover_text("Keyboard shortcuts that run workflows")
                .clicked()
            {
                self.open_workflow_shortcuts();
            }
        });
        ui.separator();
        let mut list = ui.available_rect_before_wrap();
        list.set_height(ui.available_height() * 0.55);
        let names: Vec<String> = self
            .workflows
            .list
            .iter()
            .map(|i| i["name"].as_str().unwrap_or_default().to_string())
            .collect();
        let keys = crate::nav::ListNav::begin_in(
            ui,
            list,
            0..names.len(),
            names
                .iter()
                .position(|n| self.workflows.selected.as_deref() == Some(n.as_str())),
        );
        let mut open = keys.pick.map(|i| names[i].clone());
        egui::ScrollArea::vertical()
            .id_salt("workflows-list-scroll")
            .max_height(ui.available_height() * 0.55)
            .show(ui, |ui| {
                if self.workflows.list.is_empty() {
                    ui.weak("No saved workflows.");
                }
                for (i, item) in self.workflows.list.iter().enumerate() {
                    let name = item["name"].as_str().unwrap_or_default();
                    let hooked = self.workflows.hooks.iter().any(|h| h["workflow"] == name);
                    let label = if hooked {
                        format!("{name}  (hook)")
                    } else {
                        name.to_string()
                    };
                    let selected = self.workflows.selected.as_deref() == Some(name);
                    let r = ui.selectable_label(selected, label);
                    let desc = item["definition"]["description"].as_str().unwrap_or("");
                    let r = if desc.is_empty() {
                        r
                    } else {
                        r.on_hover_text(desc)
                    };
                    keys.row(i, &r);
                    if r.clicked() {
                        open = Some(name.to_string());
                    }
                }
            });
        if let Some(name) = open {
            self.workflows_open(&name);
        }
        ui.separator();
        // Below the list everything scrolls, so a short or narrow window
        // still reaches the library, the passive workflows and the switch.
        egui::ScrollArea::vertical()
            .id_salt("workflows-lower-scroll")
            .auto_shrink(false)
            .show(ui, |ui| self.workflows_lower(ui));
    }

    /// The starter library, the passive workflows and the shell switch.
    fn workflows_lower(&mut self, ui: &mut egui::Ui) {
        self.workflows_builtins_section(ui);
        ui.separator();
        ui.label(RichText::new("Passive workflows").strong())
            .on_hover_text(
                "Workflows that never send, run on every flow the passive scanner scans. Their \
                 findings have source workflow. Only a person can change them.",
            );
        let mut remove = None;
        for h in &self.workflows.hooks {
            let name = h["workflow"].as_str().unwrap_or_default().to_string();
            ui.horizontal_wrapped(|ui| {
                ui.label(&name);
                ui.weak(h["filter"].as_str().unwrap_or("every flow"));
                if ui
                    .small_button("✕")
                    .on_hover_text("Stop running it passively (it stays saved)")
                    .clicked()
                {
                    remove = Some(name.clone());
                }
            });
        }
        if let Some(name) = remove {
            self.backend
                .workflow_hooks_set(hooks_without(&self.workflows.hooks, &name));
        }
        if let Some(name) = self.workflows.selected.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.workflows.hook_filter)
                        .hint_text("filter, e.g. host:api.test")
                        .desired_width(crate::panes::z(140.0)),
                )
                .on_hover_text(
                    "Only flows this query selects (the History language); empty: every flow",
                );
                if ui
                    .button("Run passively")
                    .on_hover_text(format!("Run {name} on every scanned flow"))
                    .clicked()
                {
                    let hooks =
                        hooks_with(&self.workflows.hooks, &name, &self.workflows.hook_filter);
                    self.backend.workflow_hooks_set(hooks);
                }
            });
        }
        ui.separator();
        self.workflows_triggers_section(ui);
        ui.separator();
        self.workflows_shell_switch(ui);
    }

    /// The project's switch for shell steps (person-only; a second click
    /// confirms switching them on).
    fn workflows_shell_switch(&mut self, ui: &mut egui::Ui) {
        let w = &mut self.workflows;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Shell steps").strong())
                .on_hover_text(
                    "Shell steps run a command on the daemon's host with a value on its standard \
                 input. Off by default; agents never run them.",
                );
            if w.shell {
                ui.colored_label(egui::Color32::from_rgb(0xd0, 0x8a, 0x2a), "allowed");
                if ui.small_button("Switch off").clicked() {
                    self.backend.workflow_shell_set(false);
                }
            } else {
                ui.weak("off");
                let label = if w.confirm_shell {
                    "Click again to allow"
                } else {
                    "Allow shell commands…"
                };
                if ui
                    .small_button(label)
                    .on_hover_text(
                        "Workflows saved in this project may then run commands on the daemon's \
                         host (your runs and passive workflows; never agents')",
                    )
                    .clicked()
                {
                    if w.confirm_shell {
                        self.backend.workflow_shell_set(true);
                    } else {
                        w.confirm_shell = true;
                    }
                }
            }
        });
    }

    fn workflows_editor(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let w = &mut self.workflows;
            let title = match (&w.selected, w.dirty) {
                (Some(n), false) => n.clone(),
                (Some(n), true) => format!("{n} (changed)"),
                (None, _) => {
                    name_of(&w.text).map_or("unsaved".into(), |n| format!("{n} (not saved)"))
                }
            };
            ui.heading(title);
            if ui
                .button("Check")
                .on_hover_text(
                    "Ask the daemon to check the definition; every problem names its step",
                )
                .clicked()
            {
                self.backend.workflow_check(w.text.clone());
            }
            if ui
                .button("Save")
                .on_hover_text("Check and save, replacing a saved workflow of the same name")
                .clicked()
            {
                self.backend.workflow_save(w.text.clone());
            }
            ui.menu_button("Insert step", |ui| {
                for op in OPS {
                    if ui.button(op).clicked() {
                        match insert_step(&w.text, op) {
                            Ok(t) => {
                                w.text = t;
                                w.dirty = true;
                            }
                            Err(e) => w.check = Some(Err(e)),
                        }
                        ui.close();
                    }
                }
            });
            if let Some(name) = w.selected.clone() {
                if w.confirm_delete {
                    if ui
                        .button(RichText::new("Delete for good").color(RED))
                        .clicked()
                    {
                        w.confirm_delete = false;
                        self.backend.workflow_delete(name);
                    }
                    if ui.button("Keep").clicked() {
                        w.confirm_delete = false;
                    }
                } else if ui
                    .button("Delete")
                    .on_hover_text("Delete the saved workflow; its flows and findings stay")
                    .clicked()
                {
                    w.confirm_delete = true;
                }
            }
        });
        if let Some(c) = &self.workflows.check {
            match c {
                Ok(s) => ui.colored_label(GREEN, s),
                Err(e) => ui.colored_label(RED, e),
            };
        }
        ui.separator();
        self.graph_toolbar(ui);
        ui.separator();
        if !self.workflows.graph.json {
            self.graph_view(ui);
            return;
        }
        let outline = outline(&self.workflows.text);
        crate::panes::Pane::bottom("workflows-outline")
            .resizable(true)
            .default_size(140.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Steps").strong());
                egui::ScrollArea::vertical()
                    .id_salt("workflows-outline-scroll")
                    .show(ui, |ui| match &outline {
                        Ok(lines) => {
                            for l in lines {
                                ui.monospace(l);
                            }
                        }
                        Err(e) => {
                            ui.colored_label(AMBER, e);
                        }
                    });
            });
        crate::panes::rest(ui, "workflows-outline", true, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("workflows-editor-scroll")
                .auto_shrink(false)
                .show(ui, |ui| {
                    let r = ui.add(
                        egui::TextEdit::multiline(&mut self.workflows.text)
                            .font(crate::fonts::code(13.0))
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(24),
                    );
                    if r.changed() {
                        self.workflows.dirty = true;
                        self.workflows.check = None;
                    }
                });
        });
    }

    /// Run the workflow in the editor on the flow or URL given beside it.
    pub(super) fn workflows_run_now(&mut self) {
        let w = &mut self.workflows;
        if w.running {
            return;
        }
        let saved = (!w.dirty).then(|| w.selected.clone()).flatten();
        match run_spec(
            saved.as_deref(),
            Some(&w.text),
            &w.run_flow,
            &w.run_url,
            &w.run_vars,
            &w.run_payload,
        ) {
            Ok(mut spec) => {
                spec["trace"] = json!(true);
                w.graph.session = None;
                w.running = true;
                w.error = None;
                self.backend.workflow_run(spec);
            }
            Err(e) => w.error = Some(e),
        }
    }

    fn workflows_run_panel(&mut self, ui: &mut egui::Ui) {
        let mut run = false;
        ui.heading("Active workflow")
            .on_hover_text("Run the workflow now, on a flow or against a URL");
        let w = &mut self.workflows;
        egui::Grid::new("workflows-run-grid")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Flow")
                    .on_hover_text("Its request, response and target are the input");
                ui.add(egui::TextEdit::singleline(&mut w.run_flow).hint_text("flow id"));
                ui.end_row();
                ui.label("or URL")
                    .on_hover_text("https://host[:port] when there is no flow");
                ui.add(egui::TextEdit::singleline(&mut w.run_url).hint_text("https://host"));
                ui.end_row();
                ui.label("Payload");
                ui.add(egui::TextEdit::singleline(&mut w.run_payload).hint_text("optional"));
                ui.end_row();
                ui.label("Parameters")
                    .on_hover_text("One NAME=VALUE per line");
                ui.add(
                    egui::TextEdit::multiline(&mut w.run_vars)
                        .hint_text("name=value")
                        .desired_rows(2),
                );
                ui.end_row();
            });
        ui.horizontal(|ui| {
            let label = if w.dirty || w.selected.is_none() {
                "Run the editor's text"
            } else {
                "Run now"
            };
            let busy = w.running;
            if ui
                .add_enabled(!busy, egui::Button::new(label))
                .on_hover_text(self.keymap.tip(
                    "Sends go through scope like replay and are recorded as flows; findings are \
                     stored with source workflow",
                    "workflows.run-now",
                ))
                .clicked()
            {
                run = true;
            }
            if busy {
                ui.spinner();
            }
        });
        if run {
            self.workflows_run_now();
        }
        let w = &self.workflows;
        if let Some(e) = &w.error {
            ui.colored_label(RED, e);
        }
        let Some(r) = &w.report else { return };
        ui.separator();
        let rep = &r["report"];
        let state = rep["status"]["state"].as_str().unwrap_or("?");
        let color = match state {
            "completed" => GREEN,
            "out_of_scope" | "failed" => RED,
            _ => AMBER,
        };
        ui.horizontal(|ui| {
            ui.colored_label(color, state);
            ui.weak(format!(
                "{} step(s) run",
                rep["steps_run"].as_u64().unwrap_or(0)
            ));
        });
        for k in ["step", "error", "reason"] {
            if let Some(v) = rep["status"][k].as_str() {
                ui.label(format!("{k}: {v}"));
            }
        }
        let sends = rep["sends"].as_array().cloned().unwrap_or_default();
        if !sends.is_empty() {
            ui.label(RichText::new("Sends").strong());
            for s in &sends {
                ui.monospace(format!(
                    "{}  flow {}  status {}",
                    s["step"].as_str().unwrap_or("?"),
                    s["flow_id"].as_i64().map_or("-".into(), |i| i.to_string()),
                    s["status"].as_u64().map_or("-".into(), |i| i.to_string()),
                ));
            }
        }
        let findings = r["findings"].as_array().cloned().unwrap_or_default();
        if !findings.is_empty() {
            ui.label(RichText::new("Findings").strong());
            for f in &findings {
                ui.monospace(format!(
                    "#{} {}{}",
                    f["finding_id"].as_i64().unwrap_or(0),
                    f["check_id"].as_str().unwrap_or("?"),
                    if f["new"].as_bool().unwrap_or(false) {
                        " (new)"
                    } else {
                        ""
                    }
                ));
            }
        }
        for s in r["skipped_findings"].as_array().into_iter().flatten() {
            ui.colored_label(AMBER, s.as_str().unwrap_or_default());
        }
        if let Some(o) = rep["output"].as_str() {
            ui.label(RichText::new("Output").strong());
            ui.monospace(o);
        }
        let log = rep["log"].as_array().cloned().unwrap_or_default();
        if !log.is_empty() {
            ui.label(RichText::new("Log").strong());
            for l in &log {
                ui.monospace(l.as_str().unwrap_or_default());
            }
        }
        let trace = rep["trace"].as_array().cloned().unwrap_or_default();
        if !trace.is_empty() {
            ui.label(RichText::new("Path").strong())
                .on_hover_text("Every step the run took; click one to select it on the graph");
            let mut pick = None;
            for t in &trace {
                let skipped = t["skipped"].as_bool().unwrap_or(false);
                let text = format!(
                    "{:>3}  {}  {}{}",
                    t["seq"].as_u64().unwrap_or(0),
                    t["label"].as_str().unwrap_or("?"),
                    t["op"].as_str().unwrap_or("?"),
                    if skipped { "  (skipped)" } else { "" }
                );
                let r = if t["error"].is_string() {
                    ui.add(
                        egui::Label::new(RichText::new(text).monospace().color(RED))
                            .sense(egui::Sense::click()),
                    )
                } else {
                    ui.add(
                        egui::Label::new(RichText::new(text).monospace())
                            .sense(egui::Sense::click()),
                    )
                };
                if r.clicked() {
                    pick = t["step"].as_u64().map(|i| i as usize);
                }
            }
            if let Some(i) = pick {
                self.workflows.graph.selected = Some(i);
                self.workflows.graph.json = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserted_steps_land_at_the_end_and_sends_raise_max_sends() {
        let t = insert_step(NEW_WORKFLOW, "send").unwrap();
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["steps"].as_array().unwrap().len(), 2);
        assert_eq!(v["steps"][1]["op"], "send");
        assert_eq!(v["max_sends"], 1);
        for op in OPS {
            assert_eq!(step_template(op)["op"], op);
        }
        assert!(insert_step("[1]", "log").is_err());
        assert!(insert_step("{", "log").is_err());
    }

    #[test]
    fn the_console_step_is_in_the_menu_and_fully_wired() {
        // Regression: the `console` op was in the engine but missing from the
        // editor's Add menu, so it could not be added from the graph.
        assert!(OPS.contains(&"console"));
        let t = step_template("console");
        assert_eq!(t["op"], "console");
        // The default uses the safe argv form (no shell), so a flow value can
        // never inject a shell command.
        assert!(t["args"].is_array());
        assert!(t.get("command").is_none());
        // The inspector shows editable fields and the graph a real summary.
        assert!(!crate::workflow_graph::fields("console").is_empty());
        assert_ne!(crate::workflow_graph::summary(&t), "console");
    }

    #[test]
    fn definitions_print_one_step_per_line_and_read_back() {
        let v: Value = serde_json::from_str(
            r#"{"steps":[{"value":"a","var":"x","op":"set","id":"s"}],"max_sends":0,"name":"n"}"#,
        )
        .unwrap();
        let t = pretty_definition(&v);
        assert_eq!(
            t,
            "{\n  \"name\": \"n\",\n  \"max_sends\": 0,\n  \"steps\": [\n    {\"id\": \"s\", \"op\": \"set\", \"value\": \"a\", \"var\": \"x\"}\n  ]\n}"
        );
        assert_eq!(serde_json::from_str::<Value>(&t).unwrap(), v);
        let empty = pretty_definition(&json!({"name": "e", "steps": []}));
        assert_eq!(
            serde_json::from_str::<Value>(&empty).unwrap()["steps"],
            json!([])
        );
    }

    #[test]
    fn the_outline_names_each_step() {
        let t = insert_step(NEW_WORKFLOW, "branch").unwrap();
        let t = insert_step(&t, "stop").unwrap();
        let lines = outline(&t).unwrap();
        assert_eq!(
            lines,
            vec![
                "1. log".to_string(),
                "2. branch then end else next".into(),
                "3. [end] stop".into()
            ]
        );
        assert_eq!(name_of(&t).as_deref(), Some("new-workflow"));
    }

    #[test]
    fn run_specs_take_a_flow_or_a_url() {
        let s = run_spec(Some("w"), None, "#12", "", "a=1\n b = x=y \n", "p").unwrap();
        assert_eq!(
            s,
            json!({"workflow": "w", "flow": 12, "params": {"a": "1", "b": " x=y"}, "payload": "p"})
        );
        let s = run_spec(None, Some(NEW_WORKFLOW), "", "https://a.test", "", "").unwrap();
        assert_eq!(s["url"], "https://a.test");
        assert_eq!(s["definition"]["name"], "new-workflow");
        assert!(run_spec(Some("w"), None, "1", "https://a.test", "", "").is_err());
        assert!(run_spec(Some("w"), None, "x", "", "", "").is_err());
        assert!(run_spec(Some("w"), None, "", "", "novalue", "").is_err());
    }

    #[test]
    fn hooks_are_added_replaced_and_removed_by_name() {
        let h = hooks_with(&[], "a", "");
        assert_eq!(h, vec![json!({"workflow": "a"})]);
        let h = hooks_with(&h, "b", " host:x ");
        let h = hooks_with(&h, "a", "path:/y");
        assert_eq!(
            h,
            vec![
                json!({"workflow": "a", "filter": "path:/y"}),
                json!({"workflow": "b", "filter": "host:x"})
            ]
        );
        assert_eq!(
            hooks_without(&h, "a"),
            vec![json!({"workflow": "b", "filter": "host:x"})]
        );
    }
}
