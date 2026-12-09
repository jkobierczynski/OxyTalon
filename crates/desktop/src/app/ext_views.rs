//! Extension views (M5): tool tabs of their own, message tabs on a flow,
//! finding tabs on the Findings detail and settings panels in the Project
//! view, drawn from the widget tree the daemon returns
//! ([`oxytalon_model::ui`]). The app renders each node with the same egui
//! widgets the built-in views use; it never runs extension code. A button
//! runs the extension's command through `RunExtensionCommand` (audited,
//! approval for agents) and the view is rendered again with the command's
//! result in its context.

use std::collections::BTreeMap;

use egui::RichText;
use oxytalon_api::pb;
use oxytalon_model::ui::{Node, TextStyle};
use serde_json::{Map, Value};

use super::{AMBER, App, RED};
use crate::client::ExtViewReply;

/// One view's state in the app.
#[derive(Debug, Default)]
pub struct ExtViewState {
    /// What was asked last (extension, view, flow).
    pub request: pb::RenderExtensionViewRequest,
    pub title: String,
    pub tree: Option<Node>,
    /// The inputs' values as edited.
    pub form: Map<String, Value>,
    pub error: Option<String>,
    pub busy: bool,
    /// What the last button's command did, in one line.
    pub last_run: Option<(bool, String)>,
}

/// What a view is shown on: nothing (tool), a flow (message) or a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewTarget {
    #[default]
    None,
    Flow(i64),
    Finding(i64),
}

/// Extension views across the app.
#[derive(Debug, Default)]
pub struct ExtViews {
    /// By key: `ext/view` (tool), `ext/view@flow` or `ext/view#finding`.
    pub states: BTreeMap<String, ExtViewState>,
    /// The tool view shown while the Extension tab is selected (its
    /// registry id, `ext:<id>/<view>`).
    pub current: Option<String>,
    /// The message views that apply to a flow, once asked.
    pub flow_views: Option<(i64, Vec<pb::FlowExtensionView>)>,
    /// The message view picked on the flow detail (`ext/view`), or none for
    /// the request and response.
    pub flow_tab: Option<String>,
    /// The finding views that apply to a finding, once asked.
    pub finding_views: Option<(i64, Vec<pb::FlowExtensionView>)>,
    /// The finding view picked on the finding detail (`ext/view`), or none
    /// for the built-in detail.
    pub finding_tab: Option<String>,
}

/// The state key of a view on a target.
pub fn key(ext: &str, view: &str, target: ViewTarget) -> String {
    match target {
        ViewTarget::None => format!("{ext}/{view}"),
        ViewTarget::Flow(f) => format!("{ext}/{view}@{f}"),
        ViewTarget::Finding(f) => format!("{ext}/{view}#{f}"),
    }
}

/// A registry view id (`ext:<id>/<view>`) as extension and view.
pub fn parse_view_id(id: &str) -> Option<(String, String)> {
    let (e, v) = id.strip_prefix("ext:")?.split_once('/')?;
    Some((e.to_string(), v.to_string()))
}

impl ExtViews {
    /// Take a rendered view (or its error) into its state.
    pub fn on_reply(&mut self, r: ExtViewReply) {
        let st = self.states.entry(r.key).or_default();
        st.busy = false;
        st.request = r.request;
        if let Some(ran) = r.ran {
            st.last_run = Some(if ran.error.is_empty() {
                (true, format!("{} ran", ran.command))
            } else {
                (false, format!("{}: {}", ran.command, ran.error))
            });
        } else if let Ok(v) = serde_json::from_str::<Value>(&st.request.result_json)
            && v.get("ok") == Some(&Value::Bool(false))
        {
            st.last_run = Some((
                false,
                format!(
                    "{}: {}",
                    v["command"].as_str().unwrap_or("command"),
                    v["error"].as_str().unwrap_or("failed")
                ),
            ));
        }
        match r.rendered {
            Ok(rv) => match serde_json::from_str::<Node>(&rv.tree_json) {
                Ok(tree) => {
                    st.form = serde_json::from_str(&rv.form_json).unwrap_or_default();
                    st.title = rv.title;
                    st.tree = Some(tree);
                    st.error = None;
                }
                Err(e) => {
                    st.error = Some(format!("the daemon sent a tree this app cannot read: {e}"))
                }
            },
            Err(e) => st.error = Some(e.to_string()),
        }
    }

    /// Forget everything (another project).
    pub fn reset(&mut self) {
        *self = ExtViews::default();
    }
}

/// A button press: the command and its params (with the form).
struct Press {
    command: String,
    params: Map<String, Value>,
}

/// Draw `n`, editing `form` and noting a button press.
fn draw(
    ui: &mut egui::Ui,
    n: &Node,
    form: &mut Map<String, Value>,
    press: &mut Option<Press>,
    path: &str,
) {
    let text_of = |form: &Map<String, Value>, id: &str| -> String {
        match form.get(id) {
            Some(Value::String(s)) => s.clone(),
            Some(v) if !v.is_null() => v.to_string(),
            _ => String::new(),
        }
    };
    match n {
        Node::Heading { text } => {
            ui.heading(text);
        }
        Node::Text { text, style } => {
            let t = RichText::new(text);
            ui.label(match style {
                TextStyle::Normal => t,
                TextStyle::Muted => t.weak(),
                TextStyle::Strong => t.strong(),
                TextStyle::Error => t.color(RED),
            });
        }
        Node::Kv { rows } => {
            egui::Grid::new(format!("{path}-kv"))
                .num_columns(2)
                .striped(true)
                .show(ui, |ui| {
                    for (k, v) in rows {
                        ui.label(RichText::new(k).strong());
                        ui.label(RichText::new(v).monospace());
                        ui.end_row();
                    }
                });
        }
        Node::Table { columns, rows } => {
            egui::ScrollArea::both()
                .id_salt(format!("{path}-table"))
                .max_height(crate::panes::z(320.0))
                .show(ui, |ui| {
                    egui::Grid::new(format!("{path}-grid"))
                        .num_columns(columns.len())
                        .striped(true)
                        .show(ui, |ui| {
                            for c in columns {
                                ui.label(RichText::new(c).strong());
                            }
                            ui.end_row();
                            for r in rows {
                                for c in r {
                                    ui.label(RichText::new(c).monospace());
                                }
                                ui.end_row();
                            }
                        });
                });
        }
        Node::Code { text } => {
            let mut t = text.as_str();
            ui.add(
                egui::TextEdit::multiline(&mut t)
                    .id_salt(format!("{path}-code"))
                    .font(crate::fonts::code(13.0))
                    .desired_width(f32::INFINITY)
                    .desired_rows(1),
            );
        }
        Node::Separator => {
            ui.separator();
        }
        Node::Progress { value, label } => {
            let mut bar = egui::ProgressBar::new(*value).show_percentage();
            if let Some(l) = label {
                bar = bar.text(l.as_str());
            }
            ui.add(bar);
        }
        Node::Input {
            id,
            label,
            multiline,
            ..
        } => {
            let mut s = text_of(form, id);
            ui.horizontal(|ui| {
                if !label.is_empty() {
                    ui.label(label);
                }
                let edit = if *multiline {
                    egui::TextEdit::multiline(&mut s).desired_rows(3)
                } else {
                    egui::TextEdit::singleline(&mut s)
                };
                ui.add(
                    edit.id_salt(format!("{path}-{id}"))
                        .desired_width(f32::INFINITY),
                );
            });
            form.insert(id.clone(), Value::String(s));
        }
        Node::Editor { id, label, .. } => {
            let mut s = text_of(form, id);
            if !label.is_empty() {
                ui.label(label);
            }
            ui.add(
                egui::TextEdit::multiline(&mut s)
                    .id_salt(format!("{path}-{id}"))
                    .font(crate::fonts::code(13.0))
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(8),
            );
            form.insert(id.clone(), Value::String(s));
        }
        Node::Number { id, label, .. } => {
            let mut v = form.get(id).and_then(Value::as_f64).unwrap_or(0.0);
            ui.horizontal(|ui| {
                if !label.is_empty() {
                    ui.label(label);
                }
                ui.add(egui::DragValue::new(&mut v));
            });
            form.insert(id.clone(), serde_json::json!(v));
        }
        Node::Choice {
            id, label, options, ..
        } => {
            let mut v = text_of(form, id);
            ui.horizontal(|ui| {
                if !label.is_empty() {
                    ui.label(label);
                }
                egui::ComboBox::from_id_salt(format!("{path}-{id}"))
                    .selected_text(v.clone())
                    .show_ui(ui, |ui| {
                        for o in options {
                            ui.selectable_value(&mut v, o.clone(), o);
                        }
                    });
            });
            form.insert(id.clone(), Value::String(v));
        }
        Node::Checkbox { id, label, .. } => {
            let mut v = form.get(id).and_then(Value::as_bool).unwrap_or(false);
            ui.checkbox(&mut v, label.as_str());
            form.insert(id.clone(), Value::Bool(v));
        }
        Node::Button {
            label,
            command,
            params,
        } => {
            if ui
                .button(label)
                .on_hover_text(format!("Runs the extension's command {command}"))
                .clicked()
            {
                *press = Some(Press {
                    command: command.clone(),
                    params: params.clone().unwrap_or_default(),
                });
            }
        }
        Node::Row { children } => {
            ui.horizontal_wrapped(|ui| {
                for (i, c) in children.iter().enumerate() {
                    draw(ui, c, form, press, &format!("{path}.{i}"));
                }
            });
        }
        Node::Column { children } => {
            ui.vertical(|ui| {
                for (i, c) in children.iter().enumerate() {
                    draw(ui, c, form, press, &format!("{path}.{i}"));
                }
            });
        }
        Node::Group { title, children } => {
            ui.group(|ui| {
                ui.label(RichText::new(title).strong());
                for (i, c) in children.iter().enumerate() {
                    draw(ui, c, form, press, &format!("{path}.{i}"));
                }
            });
        }
        Node::Tabs { tabs } => {
            let id = ui.scope_id().with(format!("{path}-tabs"));
            let mut sel = ui.data_mut(|d| *d.get_temp_mut_or_default::<usize>(id));
            sel = sel.min(tabs.len().saturating_sub(1));
            ui.horizontal(|ui| {
                for (i, t) in tabs.iter().enumerate() {
                    ui.selectable_value(&mut sel, i, &t.title);
                }
            });
            ui.data_mut(|d| d.insert_temp(id, sel));
            ui.separator();
            if let Some(t) = tabs.get(sel) {
                for (i, c) in t.children.iter().enumerate() {
                    draw(ui, c, form, press, &format!("{path}.{sel}.{i}"));
                }
            }
        }
    }
}

impl App {
    /// Ask the daemon to render a view (after a button's command, when
    /// `run` names one).
    fn ext_render(
        &mut self,
        ext: &str,
        view: &str,
        target: ViewTarget,
        run: Option<(String, String)>,
    ) {
        let k = key(ext, view, target);
        let st = self.ext_views.states.entry(k.clone()).or_default();
        st.busy = true;
        let req = pb::RenderExtensionViewRequest {
            id: ext.to_string(),
            view: view.to_string(),
            flow_id: match target {
                ViewTarget::Flow(f) => f,
                _ => 0,
            },
            finding_id: match target {
                ViewTarget::Finding(f) => f,
                _ => 0,
            },
            form_json: Value::Object(st.form.clone()).to_string(),
            result_json: String::new(),
        };
        self.backend.render_ext_view(k, req, run);
    }

    /// Draw one view's state: its tree, or what is in the way.
    pub(super) fn ext_view_body(
        &mut self,
        ui: &mut egui::Ui,
        ext: &str,
        view: &str,
        target: ViewTarget,
    ) {
        let k = key(ext, view, target);
        if !self.ext_views.states.contains_key(&k) {
            self.ext_render(ext, view, target, None);
        }
        let mut refresh = false;
        let mut press = None;
        {
            let st = self.ext_views.states.get_mut(&k).expect("inserted above");
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}  ·  extension {ext}", st.title)).strong());
                if ui
                    .add_enabled(!st.busy, egui::Button::new("Refresh"))
                    .on_hover_text("Render the view again")
                    .clicked()
                {
                    refresh = true;
                }
                if st.busy {
                    ui.spinner();
                }
                if let Some((ok, msg)) = &st.last_run {
                    ui.label(RichText::new(msg).color(if *ok { super::GREEN } else { AMBER }));
                }
            });
            if let Some(e) = &st.error {
                ui.label(RichText::new(e).color(RED));
            }
            ui.separator();
            if let Some(tree) = st.tree.clone() {
                egui::ScrollArea::vertical()
                    .id_salt(format!("ext-view-{k}"))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        draw(ui, &tree, &mut st.form, &mut press, &k);
                    });
            } else if st.error.is_none() {
                ui.label(RichText::new("Rendering…").weak());
            }
        }
        if let Some(p) = press {
            let st = self.ext_views.states.get(&k).expect("present");
            let params = oxytalon_model::ui::button_params(Some(&p.params), &st.form);
            self.ext_render(
                ext,
                view,
                target,
                Some((p.command, Value::Object(params).to_string())),
            );
        } else if refresh {
            self.ext_render(ext, view, target, None);
        }
    }

    /// Add the enabled extensions' context actions for `target` ("flows",
    /// "finding" or "site_node") to a menu. Each runs its command with
    /// `params` (the target: `{"flows": [...]}`, `{"finding": id}` or
    /// `{"node": {...}}`); the result shows in a modal. Closes the menu on
    /// a click.
    pub(super) fn ext_action_items(&mut self, ui: &mut egui::Ui, target: &str, params: &Value) {
        let actions = self.modules.ext_actions(target);
        if actions.is_empty() {
            return;
        }
        let params = params.to_string();
        for a in actions {
            let Some((ext, _)) = parse_view_id(&a.id) else {
                continue;
            };
            if ui.button(&a.title).clicked() {
                self.backend
                    .run_ext_action(ext, a.command.clone(), params.clone());
                ui.close();
            }
        }
    }

    /// The modal showing an extension context action's result, if one ran.
    pub(super) fn ext_action_modal(&mut self, ctx: &egui::Context) {
        let Some(r) = self.ext_action.clone() else {
            return;
        };
        let mut open = true;
        egui::Modal::new(egui::Id::unique("ext-action-result")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(480.0));
            ui.heading(format!("{}  ·  {}", r.command, r.extension));
            ui.separator();
            if r.error.is_empty() {
                let mut out = r.output.as_str();
                egui::ScrollArea::vertical()
                    .max_height(crate::panes::z(360.0))
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut out)
                                .font(crate::fonts::code(13.0))
                                .desired_width(f32::INFINITY)
                                .desired_rows(6),
                        );
                    });
                if !r.flow_ids.is_empty() {
                    ui.label(
                        RichText::new(format!("{} send(s); flows {:?}", r.sends, r.flow_ids))
                            .weak(),
                    );
                }
            } else {
                ui.label(RichText::new(format!("error: {}", r.error)).color(RED));
            }
            ui.separator();
            if ui.button("Close").clicked() {
                open = false;
            }
        });
        if !open {
            self.ext_action = None;
        }
    }

    /// Show an extension's tool view (`ext:<id>/<view>`).
    pub fn show_extension_view(&mut self, id: String) {
        self.view = super::View::Extension;
        self.ext_views.current = Some(id);
    }

    /// The Extension tab: the tool view picked in the tab bar.
    pub(super) fn ext_tool_view(&mut self, ui: &mut egui::Ui) {
        let Some((ext, view)) = self.ext_views.current.as_deref().and_then(parse_view_id) else {
            ui.label(RichText::new("Pick an extension tab.").weak());
            return;
        };
        self.ext_view_body(ui, &ext, &view, ViewTarget::None);
    }

    /// Whether any loaded extension could have message or finding views (so
    /// asking for a flow's or finding's is worth a call).
    pub(super) fn ext_may_have_flow_views(&self) -> bool {
        self.modules
            .list()
            .iter()
            .any(|m| m.id.starts_with("ext:") && m.enabled)
    }

    /// The tab row on the flow detail: Request and response, then each
    /// message view that applies. Returns true when a message view was
    /// drawn (in place of the request and response).
    pub(super) fn ext_flow_tabs(&mut self, ui: &mut egui::Ui, flow: i64) -> bool {
        let views = match &self.ext_views.flow_views {
            Some((id, v)) if *id == flow => v.clone(),
            _ => return false,
        };
        if views.is_empty() {
            return false;
        }
        let mut pick = self.ext_views.flow_tab.clone();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut pick, None, "Request and response");
            for v in &views {
                let k = format!("{}/{}", v.extension, v.view);
                ui.selectable_value(&mut pick, Some(k), &v.title)
                    .on_hover_text(format!("{} (extension {})", v.description, v.extension));
            }
        });
        self.ext_views.flow_tab = pick.clone();
        let Some(k) = pick else {
            return false;
        };
        let Some(v) = views
            .iter()
            .find(|v| format!("{}/{}", v.extension, v.view) == k)
        else {
            return false;
        };
        let (e, n) = (v.extension.clone(), v.view.clone());
        ui.separator();
        self.ext_view_body(ui, &e, &n, ViewTarget::Flow(flow));
        true
    }

    /// The tab row on the finding detail: the built-in detail, then each
    /// finding view that applies. Returns true when a finding view was drawn
    /// (in place of the built-in detail).
    pub(super) fn ext_finding_tabs(&mut self, ui: &mut egui::Ui, finding: i64) -> bool {
        let views = match &self.ext_views.finding_views {
            Some((id, v)) if *id == finding => v.clone(),
            _ => return false,
        };
        if views.is_empty() {
            return false;
        }
        let mut pick = self.ext_views.finding_tab.clone();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut pick, None, "Detail");
            for v in &views {
                let k = format!("{}/{}", v.extension, v.view);
                ui.selectable_value(&mut pick, Some(k), &v.title)
                    .on_hover_text(format!("{} (extension {})", v.description, v.extension));
            }
        });
        self.ext_views.finding_tab = pick.clone();
        let Some(k) = pick else {
            return false;
        };
        let Some(v) = views
            .iter()
            .find(|v| format!("{}/{}", v.extension, v.view) == k)
        else {
            return false;
        };
        let (e, n) = (v.extension.clone(), v.view.clone());
        ui.separator();
        self.ext_view_body(ui, &e, &n, ViewTarget::Finding(finding));
        true
    }
}
