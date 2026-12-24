//! The API view (module `api`): the API models imports stored, with four
//! tabs. **Operations** is the coverage from traffic (per operation hits,
//! statuses, what sent them, parameters seen and attacked, conformance),
//! with untested operations in red and "scan untested" starting an active
//! scan on their seed requests. **Undocumented** lists requests to the
//! model's hosts that match no operation, by route and source.
//! **Authorization** is the authz matrix editor (`api_authz.rs`). **Schema**
//! shows the model itself: operations and named schemas; models with a
//! GraphQL schema get a **GraphQL** tab (`api_graphql.rs`), gRPC models a
//! **gRPC** tab, and the top bar has the gRPC reflection form
//! (`api_grpc.rs`). The daemon does
//! the matching; this view only asks and shows.

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED, View};
use crate::client::{ApiError, ApiKind, Reply};
use oxytalon_api::pb;

/// Most operations or schemas the Schema tab lists at once.
const SCHEMA_SHOWN: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Tab {
    #[default]
    Operations,
    Undocumented,
    Authorization,
    Schema,
    /// The GraphQL schema tree (models with a GraphQL schema only).
    Graphql,
    /// Services, methods and message types (gRPC models only).
    Grpc,
}

/// One stored model, as `ListApis` returns it.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct ApiEntry {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub version: String,
    pub operations: u64,
    pub seeded: u64,
    /// `https://host:port/base` per server with a host.
    pub servers: Vec<String>,
}

#[derive(Default)]
pub struct ApiUi {
    loaded: bool,
    apis: Vec<ApiEntry>,
    selected: Option<i64>,
    tab: Tab,
    // Operations.
    untested_only: bool,
    tag: String,
    path: String,
    coverage: Option<Value>,
    /// The operation shown below the table (its key).
    op: Option<String>,
    /// Include operations that change data when scanning untested ones.
    include_unsafe: bool,
    // Undocumented.
    all_sources: bool,
    unmatched: Option<Value>,
    /// The probe: unsafe methods included, a call in flight, its plan or
    /// error.
    probe_unsafe: bool,
    probe_busy: bool,
    probe_plan: Option<Result<String, String>>,
    // Schema (and the GraphQL tab).
    pub(super) model: Option<Value>,
    schema_filter: String,
    /// What "Show operation" found for a flow, shown as a banner.
    flow_note: Option<String>,
    note: Option<String>,
    error: Option<String>,
    /// Delete was clicked once (the second click deletes).
    confirm_delete: bool,
    /// The Authorization tab (the authz matrix editor).
    pub(super) authz: super::api_authz::AuthzUi,
    /// The GraphQL tab and the GraphQL scan dialog.
    pub(super) gql: super::api_graphql::GraphqlUi,
    /// The gRPC tab and the reflection form.
    pub(super) grpc: super::api_grpc::GrpcUi,
    /// The reflection job last handed to the Fuzzer's job list.
    pub(super) grpc_started: Option<i64>,
}

fn opt(s: &str) -> Option<&str> {
    let s = s.trim();
    (!s.is_empty()).then_some(s)
}

/// `StartApiUndocumented`'s request.
pub(crate) fn probe_request(api: i64, include_unsafe: bool, dry_run: bool) -> Value {
    json!({ "api": api, "include_unsafe": include_unsafe, "dry_run": dry_run })
}

/// A probe preview in one or two lines.
pub(crate) fn probe_plan_text(j: &pb::Job) -> String {
    let c: Value = serde_json::from_str(&j.config_json).unwrap_or_default();
    let kinds = c["by_kind"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    format!(
        "{}\n{} candidates ({kinds}), at most {} requests.",
        j.message.clone().unwrap_or_default(),
        c["candidates"],
        j.total
    )
}

/// Parse `ListApis`'s reply.
pub(crate) fn parse_apis(v: &Value) -> Vec<ApiEntry> {
    v["apis"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let a = &e["api"];
            let n = |k: &str| a[k].as_u64().unwrap_or(0);
            let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
            ApiEntry {
                id: a["id"].as_i64().unwrap_or(0),
                kind: s("kind"),
                title: s("title"),
                version: s("version"),
                operations: n("operations"),
                seeded: n("seeded"),
                servers: e["servers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(server_text)
                    .collect(),
            }
        })
        .collect()
}

/// A model server as a URL (`None` for a path-only server).
fn server_text(s: &Value) -> Option<String> {
    let host = s["host"].as_str().filter(|h| !h.is_empty())?;
    let scheme = s["scheme"]
        .as_str()
        .filter(|x| !x.is_empty())
        .unwrap_or("https");
    let port = s["port"].as_u64().unwrap_or(0);
    let default = matches!((scheme, port), ("https", 443) | ("http", 80) | (_, 0));
    let port = if default {
        String::new()
    } else {
        format!(":{port}")
    };
    Some(format!(
        "{scheme}://{host}{port}{}",
        s["base_path"].as_str().unwrap_or("")
    ))
}

impl ApiUi {
    /// The `ApiCoverage` request for the selected model and filters.
    pub(crate) fn coverage_request(&self, id: i64) -> Value {
        let mut r = json!({ "id": id, "untested_only": self.untested_only });
        let tag = opt(&self.tag);
        let path = opt(&self.path);
        if tag.is_some() || path.is_some() {
            r["filter"] = json!({
                "tags": tag.into_iter().collect::<Vec<_>>(),
                "path": path.unwrap_or(""),
            });
        }
        r
    }

    /// The keys of the untested operations in the coverage shown (as
    /// filtered), leaving out unsafe ones unless they are included.
    pub(crate) fn untested_keys(&self) -> Vec<String> {
        let Some(c) = &self.coverage else {
            return Vec::new();
        };
        c["operations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|o| o["tested"] != true)
            .filter(|o| self.include_unsafe || o["safe"] == true)
            .filter(|o| o["seed_flow_id"].is_i64())
            .filter_map(|o| o["key"].as_str().map(str::to_string))
            .collect()
    }

    pub(super) fn entry(&self, id: i64) -> Option<&ApiEntry> {
        self.apis.iter().find(|a| a.id == id)
    }
}

/// `a:1 b:2` from a JSON object of counts, or the items of an array.
fn pairs(v: &Value) -> String {
    match v {
        Value::Object(m) => m
            .iter()
            .map(|(k, n)| format!("{k}:{n}"))
            .collect::<Vec<_>>()
            .join(" "),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

/// What an operation's conformance says, in a few words ("" when clean).
pub(crate) fn conformance_text(c: &Value) -> String {
    let mut parts = Vec::new();
    let undoc = pairs(&c["undocumented_statuses"]);
    if !undoc.is_empty() {
        parts.push(format!("undocumented status {undoc}"));
    }
    let n = c["schema_violations"].as_u64().unwrap_or(0);
    if n > 0 {
        parts.push(format!("{n} schema violation(s)"));
    }
    let fields = c["undeclared_fields"].as_array().map_or(0, Vec::len);
    if fields > 0 {
        parts.push(format!("{fields} undeclared field(s)"));
    }
    parts.join(", ")
}

/// The banner for an `ApiFlow` reply, and where to go: the model, the
/// tab and the operation key.
pub(crate) fn flow_target(v: &Value) -> (String, Option<(i64, Tab, Option<String>)>) {
    let flow = v["flow"].as_i64().unwrap_or(0);
    let Some(m) = v["matches"].as_array().and_then(|a| a.first()) else {
        return (
            format!(
                "Flow #{flow} matches no stored API model. Import the API's description, or \
                 Rematch a model that should cover it."
            ),
            None,
        );
    };
    let api = m["api"]["id"].as_i64().unwrap_or(0);
    let title = m["api"]["title"].as_str().unwrap_or("");
    let route = m["route"].as_str().unwrap_or("");
    let more = v["matches"].as_array().map_or(0, Vec::len) - 1;
    let more = if more > 0 {
        format!(" (and {more} other model(s))")
    } else {
        String::new()
    };
    match m["kind"].as_str() {
        Some("operation") => {
            let key = m["operation"]["key"].as_str().unwrap_or(route).to_string();
            let mut text = format!("Flow #{flow} called {key} of {title}{more}");
            let params = pairs(&m["params"]);
            if !params.is_empty() {
                text.push_str(&format!(", with {params}"));
            }
            (text, Some((api, Tab::Operations, Some(key))))
        }
        Some("method") => (
            format!(
                "Flow #{flow} called {route} of {title}: the path is documented, this method \
                 is not{more}"
            ),
            Some((api, Tab::Undocumented, None)),
        ),
        _ => (
            format!(
                "Flow #{flow} reached {route} on {title}'s hosts, which it does not document{more}"
            ),
            Some((api, Tab::Undocumented, None)),
        ),
    }
}

/// The operations of a model whose key, id or summary contains `filter`,
/// at most [`SCHEMA_SHOWN`].
pub(crate) fn schema_operations<'a>(model: &'a Value, filter: &str) -> Vec<&'a Value> {
    let f = filter.trim().to_ascii_lowercase();
    model["operations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|o| {
            f.is_empty()
                || ["key", "operation_id", "summary"].iter().any(|k| {
                    o[*k]
                        .as_str()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&f))
                })
        })
        .take(SCHEMA_SHOWN)
        .collect()
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

impl App {
    pub(super) fn api_view(&mut self, ui: &mut egui::Ui) {
        if !self.apiwb.loaded && self.backend.is_connected() {
            self.reload_apis();
        }
        ui.horizontal_wrapped(|ui| {
            ui.heading("API workbench");
            if ui.button("Refresh").clicked() {
                self.reload_apis();
            }
            if ui
                .button("GraphQL scan…")
                .on_hover_text(
                    "Scan a GraphQL endpoint by URL: fetch or recover its schema (stored as a \
                     model), limit checks, error leaks",
                )
                .clicked()
            {
                self.apiwb.gql.dialog = Some(super::api_graphql::GqlScanDialog::new(
                    0,
                    "endpoint".into(),
                    String::new(),
                ));
            }
            if ui
                .button("gRPC reflection…")
                .on_hover_text(
                    "Fetch a gRPC server's schemas by server reflection and store them as a model",
                )
                .clicked()
            {
                self.apiwb.grpc.reflect_open = !self.apiwb.grpc.reflect_open;
            }
            ui.label(RichText::new(format!("{} stored model(s)", self.apiwb.apis.len())).weak());
        });
        self.grpc_reflect_form(ui);
        ui.label(
            RichText::new(
                "Models come from imports (Imports view: OpenAPI, Swagger, GraphQL, .proto files) \
                 and from GraphQL scans and gRPC reflection. Traffic to their \
                 hosts is matched to operations as it is captured; Rematch counts traffic from \
                 before the import.",
            )
            .weak(),
        );
        if let Some(n) = &self.apiwb.flow_note {
            ui.colored_label(AMBER, n);
        }
        if let Some(e) = &self.apiwb.error {
            ui.colored_label(RED, e);
        }
        if let Some(n) = &self.apiwb.note {
            ui.label(RichText::new(n).weak());
        }
        ui.separator();
        crate::panes::Pane::left("api-models")
            .resizable(true)
            .default_size(260.0)
            .min_size(180.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.api_models_list(ui);
            });
        let Some(id) = self.apiwb.selected else {
            ui.label(RichText::new("Pick a model on the left.").weak());
            return;
        };
        let graphql = self.apiwb.entry(id).is_some_and(|a| a.kind == "graphql");
        let grpc = self.apiwb.entry(id).is_some_and(|a| a.kind == "grpc");
        if (!graphql && self.apiwb.tab == Tab::Graphql) || (!grpc && self.apiwb.tab == Tab::Grpc) {
            self.set_api_tab(Tab::Operations);
        }
        ui.horizontal(|ui| {
            let mut tabs = vec![
                (Tab::Operations, "Operations"),
                (Tab::Undocumented, "Undocumented"),
                (Tab::Authorization, "Authorization"),
                (Tab::Schema, "Schema"),
            ];
            if graphql {
                tabs.push((Tab::Graphql, "GraphQL"));
            }
            if grpc {
                tabs.push((Tab::Grpc, "gRPC"));
            }
            for (t, name) in tabs {
                if ui.selectable_label(self.apiwb.tab == t, name).clicked() {
                    self.set_api_tab(t);
                }
            }
            ui.separator();
            if ui
                .button("Rematch")
                .on_hover_text("Match the newest stored flows to this model's hosts again")
                .clicked()
            {
                self.backend.api_json(ApiKind::Rematch, json!({ "id": id }));
            }
            let label = if self.apiwb.confirm_delete {
                "Click again to delete"
            } else {
                "Delete model"
            };
            if ui
                .button(label)
                .on_hover_text("Delete the stored model; its import and seed flows stay")
                .clicked()
            {
                if self.apiwb.confirm_delete {
                    self.apiwb.confirm_delete = false;
                    self.backend.api_json(ApiKind::Delete, json!({ "id": id }));
                } else {
                    self.apiwb.confirm_delete = true;
                }
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("api-right")
            .auto_shrink([false, false])
            .show(ui, |ui| match self.apiwb.tab {
                Tab::Operations => self.api_operations_tab(ui, id),
                Tab::Undocumented => self.api_undocumented_tab(ui, id),
                Tab::Authorization => self.api_authz_tab(ui, id),
                Tab::Schema => self.api_schema_tab(ui),
                Tab::Graphql => self.api_graphql_tab(ui, id),
                Tab::Grpc => self.api_grpc_tab(ui, id),
            });
    }

    fn reload_apis(&mut self) {
        self.apiwb.loaded = true;
        self.apiwb.error = None;
        self.backend.api_json(ApiKind::List, json!({}));
        if self.apiwb.selected.is_some() {
            self.reload_api_tab();
        }
    }

    fn reload_api_tab(&mut self) {
        let Some(id) = self.apiwb.selected else {
            return;
        };
        match self.apiwb.tab {
            Tab::Operations => self
                .backend
                .api_json(ApiKind::Coverage, self.apiwb.coverage_request(id)),
            Tab::Undocumented => self.backend.api_json(
                ApiKind::Unmatched,
                json!({ "id": id, "all_sources": self.apiwb.all_sources }),
            ),
            Tab::Authorization => {
                // A new API resets the tab (and loads it) when drawn.
                if self.apiwb.authz.api == Some(id) {
                    self.reload_authz(id);
                }
            }
            Tab::Schema => self
                .backend
                .api_json(ApiKind::Get, json!({ "id": id, "model": true })),
            Tab::Graphql => self.reload_graphql(id),
            Tab::Grpc => self.reload_grpc(id),
        }
    }

    fn set_api_tab(&mut self, t: Tab) {
        self.apiwb.tab = t;
        self.reload_api_tab();
    }

    /// Show an operation of a stored model from another view.
    pub(super) fn open_api_operation(&mut self, api: i64, op: String) {
        self.view = View::Api;
        self.apiwb.tab = Tab::Operations;
        self.select_api(api);
        self.apiwb.untested_only = false;
        self.apiwb.tag.clear();
        self.apiwb.path.clear();
        self.apiwb.op = Some(op);
        self.reload_api_tab();
        if !self.apiwb.loaded {
            self.reload_apis();
        }
    }

    fn select_api(&mut self, id: i64) {
        if self.apiwb.selected != Some(id) {
            self.apiwb.coverage = None;
            self.apiwb.unmatched = None;
            self.apiwb.model = None;
            self.apiwb.gql.coverage = None;
            self.apiwb.op = None;
            self.apiwb.confirm_delete = false;
        }
        self.apiwb.selected = Some(id);
        self.reload_api_tab();
    }

    fn api_models_list(&mut self, ui: &mut egui::Ui) {
        if self.apiwb.apis.is_empty() {
            ui.label(RichText::new("No API models yet. Import an OpenAPI or Swagger file.").weak());
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            0..self.apiwb.apis.len(),
            self.apiwb
                .apis
                .iter()
                .position(|a| Some(a.id) == self.apiwb.selected),
        );
        let mut pick = keys.pick.map(|i| self.apiwb.apis[i].id);
        egui::ScrollArea::vertical()
            .id_salt("api-models")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, a) in self.apiwb.apis.iter().enumerate() {
                    let on = Some(a.id) == self.apiwb.selected;
                    let version = if a.version.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", a.version)
                    };
                    let r = ui
                        .selectable_label(
                            on,
                            format!(
                                "#{} {}{version}\n{} operation(s), {}",
                                a.id, a.title, a.operations, a.kind
                            ),
                        )
                        .on_hover_text(if a.servers.is_empty() {
                            "no server with a host".to_string()
                        } else {
                            a.servers.join("\n")
                        });
                    keys.row(i, &r);
                    if r.clicked() {
                        pick = Some(a.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_api(id);
        }
    }

    fn api_operations_tab(&mut self, ui: &mut egui::Ui, id: i64) {
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            reload |= ui
                .checkbox(&mut self.apiwb.untested_only, "Untested only")
                .changed();
            ui.label("Tag");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.apiwb.tag)
                        .desired_width(crate::panes::z(100.0)),
                )
                .lost_focus();
            ui.label("Path");
            reload |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.apiwb.path)
                        .hint_text("/pets/*")
                        .desired_width(crate::panes::z(140.0)),
                )
                .lost_focus();
            ui.separator();
            ui.checkbox(&mut self.apiwb.include_unsafe, "include unsafe")
                .on_hover_text("Also operations that change data (POST, PUT, PATCH, DELETE)");
            let keys = self.apiwb.untested_keys();
            if ui
                .add_enabled(!keys.is_empty(), egui::Button::new("Scan untested…"))
                .on_hover_text(
                    "Active-scan the requests the import built for the untested operations \
                     shown",
                )
                .clicked()
            {
                let title = self
                    .apiwb
                    .entry(id)
                    .map_or(String::new(), |a| a.title.clone());
                let label = format!("{title}: {} untested operation(s)", keys.len());
                let unsafe_ok = self.apiwb.include_unsafe;
                self.open_active_api(id, keys, unsafe_ok, label);
            }
            if ui
                .button("Copy CSV")
                .on_hover_text("The coverage shown, one row per operation")
                .clicked()
                && let Some(c) = &self.apiwb.coverage
            {
                ui.ctx().copy_text(coverage_csv(c));
            }
        });
        if reload {
            self.reload_api_tab();
        }
        let Some(cov) = self.apiwb.coverage.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        let t = &cov["totals"];
        ui.label(format!(
            "{} of {} operation(s) tested ({}%), {} by tools; parameters seen {} of {}, \
             attacked {}; {} with conformance issues",
            t["tested"],
            t["operations"],
            t["coverage_percent"],
            t["tested_by_tools"],
            t["parameters_seen"],
            t["parameters"],
            t["parameters_attacked"],
            t["nonconforming"]
        ));
        let ops = cov["operations"].as_array().cloned().unwrap_or_default();
        if ops.is_empty() {
            ui.label(RichText::new("No operations.").weak());
            return;
        }
        let mut pick = None;
        egui::Grid::new("api-ops-grid")
            .num_columns(6)
            .striped(true)
            .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                for h in ["Operation", "Hits", "Statuses", "Sent by", "Auth", "Issues"] {
                    ui.label(RichText::new(h).strong().small());
                }
                ui.end_row();
                for o in &ops {
                    let key = o["key"].as_str().unwrap_or("");
                    let tested = o["tested"] == true;
                    let on = self.apiwb.op.as_deref() == Some(key);
                    let mut text = RichText::new(key).monospace();
                    if !tested {
                        text = text.color(RED);
                    }
                    if o["deprecated"] == true {
                        text = text.strikethrough();
                    }
                    let r = ui.selectable_label(on, text).on_hover_text(format!(
                        "{}{}",
                        o["operation_id"].as_str().unwrap_or(""),
                        if tested { "" } else { "\nnot tested yet" }
                    ));
                    if r.clicked() {
                        pick = Some(key.to_string());
                    }
                    ui.label(RichText::new(o["hits"].to_string()).small());
                    ui.label(RichText::new(pairs(&o["statuses"])).small());
                    ui.label(RichText::new(pairs(&o["components"])).small());
                    ui.label(RichText::new(o["auth"].as_str().unwrap_or("")).small());
                    let issues = conformance_text(&o["conformance"]);
                    ui.label(RichText::new(issues).small().color(AMBER));
                    ui.end_row();
                }
            });
        if let Some(k) = pick {
            self.apiwb.op = if self.apiwb.op.as_deref() == Some(k.as_str()) {
                None
            } else {
                Some(k)
            };
        }
        let shown = self
            .apiwb
            .op
            .as_deref()
            .and_then(|k| ops.iter().find(|o| o["key"] == k))
            .cloned();
        if let Some(o) = shown {
            ui.separator();
            self.api_operation_detail(ui, id, &o);
        }
    }

    /// The flow of the operation selected in the Operations tab.
    pub(super) fn api_selected_flow(&self) -> Option<i64> {
        let key = (self.apiwb.tab == Tab::Operations).then_some(self.apiwb.op.as_deref())??;
        let ops = self.apiwb.coverage.as_ref()?["operations"].as_array()?;
        let o = ops.iter().find(|o| o["key"] == key)?;
        o["seed_flow_id"].as_i64().or(o["last_flow"].as_i64())
    }

    fn api_operation_detail(&mut self, ui: &mut egui::Ui, id: i64, o: &Value) {
        let key = o["key"].as_str().unwrap_or("").to_string();
        let seed = o["seed_flow_id"].as_i64();
        let last = o["last_flow"].as_i64();
        let mut open_flow = None;
        let mut fuzz = None;
        let mut scan = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&key).strong().monospace());
            if let Some(s) = seed {
                if ui
                    .link(format!("seed #{s}"))
                    .on_hover_text("The request the import built; show in History")
                    .clicked()
                {
                    open_flow = Some(s);
                }
                if ui
                    .button("Fuzz…")
                    .on_hover_text("Load the seed request into Intruder")
                    .clicked()
                {
                    fuzz = Some(s);
                }
                if self.modules.has_action("active.scan_flows")
                    && ui
                        .button("Active scan…")
                        .on_hover_text("Active-scan this operation's seed request")
                        .clicked()
                {
                    scan = true;
                }
            }
            if let Some(l) = last
                && ui
                    .link(format!("last #{l}"))
                    .on_hover_text("The newest flow that called it")
                    .clicked()
            {
                open_flow = Some(l);
            }
            if let Some(flow) = seed.or(last) {
                self.workflow_run_submenu(ui, super::workflow_menu::Target::Flow(flow));
            }
        });
        let tags = pairs(&o["tags"]);
        let ids = pairs(&o["identities"]);
        egui::Grid::new("api-op-detail")
            .num_columns(2)
            .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                ui.label("Auth");
                ui.label(o["auth"].as_str().unwrap_or(""));
                ui.end_row();
                if !tags.is_empty() {
                    ui.label("Tags");
                    ui.label(tags);
                    ui.end_row();
                }
                if !ids.is_empty() {
                    ui.label("Identities");
                    ui.label(ids);
                    ui.end_row();
                }
                let c = &o["conformance"];
                let fields = pairs(&c["undeclared_fields"]);
                if !fields.is_empty() {
                    ui.label("Undeclared");
                    ui.label(RichText::new(fields).monospace().color(AMBER))
                        .on_hover_text(
                            "Response properties the schema does not declare: possible \
                             excessive data exposure",
                        );
                    ui.end_row();
                }
                let issues = conformance_text(c);
                if !issues.is_empty() {
                    ui.label("Conformance");
                    ui.label(RichText::new(issues).color(AMBER));
                    ui.end_row();
                }
            });
        let params = o["parameters"].as_array().cloned().unwrap_or_default();
        if !params.is_empty() {
            ui.label(RichText::new("Parameters").strong());
            egui::Grid::new("api-op-params")
                .num_columns(5)
                .striped(true)
                .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
                .show(ui, |ui| {
                    for h in ["Where", "Name", "Required", "Seen by", "Attacked"] {
                        ui.label(RichText::new(h).strong().small());
                    }
                    ui.end_row();
                    for p in &params {
                        ui.label(RichText::new(p["location"].as_str().unwrap_or("")).small());
                        ui.label(RichText::new(p["name"].as_str().unwrap_or("")).monospace());
                        ui.label(
                            RichText::new(if p["required"] == true { "yes" } else { "" }).small(),
                        );
                        let by = pairs(&p["seen_by"]);
                        if by.is_empty() {
                            ui.label(RichText::new("never").small().color(RED));
                        } else {
                            ui.label(RichText::new(by).small());
                        }
                        if p["attacked"] == true {
                            ui.label(RichText::new("yes").small().color(GREEN));
                        } else {
                            ui.label(RichText::new("no").small());
                        }
                        ui.end_row();
                    }
                });
        }
        if let Some(f) = open_flow {
            self.open_in_history(f);
        }
        if let Some(f) = fuzz {
            self.fuzz_flow(f);
        }
        if scan {
            let safe = o["safe"] == true;
            self.open_active_api(id, vec![key.clone()], !safe, key);
        }
    }

    fn api_undocumented_tab(&mut self, ui: &mut egui::Ui, id: i64) {
        self.api_probe_row(ui, id);
        ui.separator();
        let mut reload = false;
        ui.horizontal(|ui| {
            reload |= ui
                .checkbox(&mut self.apiwb.all_sources, "Include tools' probes")
                .on_hover_text("Also routes only fuzzing, active scans and other tools reached")
                .changed();
        });
        if reload {
            self.reload_api_tab();
        }
        let Some(v) = self.apiwb.unmatched.clone() else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        let list = v["unmatched"].as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            ui.label(RichText::new("No requests to undocumented routes.").weak());
            return;
        }
        ui.label(
            RichText::new(format!(
                "{} route(s); {} from JS Miner. \"method\" = a documented path called with \
                 another method.",
                list.len(),
                v["from_js"]
            ))
            .weak(),
        );
        let mut open_flow = None;
        egui::Grid::new("api-unmatched-grid")
            .num_columns(6)
            .striped(true)
            .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
            .show(ui, |ui| {
                for h in ["Method", "Route", "Kind", "Source", "Count", "Last"] {
                    ui.label(RichText::new(h).strong().small());
                }
                ui.end_row();
                for u in &list {
                    ui.label(RichText::new(u["method"].as_str().unwrap_or("")).monospace());
                    let r = ui.label(RichText::new(u["route"].as_str().unwrap_or("")).monospace());
                    if let Some(val) = u["value"].as_str() {
                        r.on_hover_text(format!("seen in a script as {val}"));
                    }
                    ui.label(RichText::new(u["kind"].as_str().unwrap_or("")).small());
                    ui.label(RichText::new(u["source"].as_str().unwrap_or("")).small());
                    ui.label(
                        RichText::new(u["count"].as_u64().map_or(String::new(), |n| n.to_string()))
                            .small(),
                    );
                    match u["last_flow"].as_i64() {
                        Some(f) => {
                            let status = u["last_status"]
                                .as_u64()
                                .map_or(String::new(), |s| format!(" ({s})"));
                            if ui
                                .link(format!("#{f}{status}"))
                                .on_hover_text("Show in History")
                                .clicked()
                            {
                                open_flow = Some(f);
                            }
                        }
                        None => {
                            ui.label("");
                        }
                    }
                    ui.end_row();
                }
            });
        if let Some(f) = open_flow {
            self.open_in_history(f);
        }
    }

    fn api_schema_tab(&mut self, ui: &mut egui::Ui) {
        let Some(v) = &self.apiwb.model else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        let model = &v["model"];
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.apiwb.schema_filter)
                    .hint_text("key, operation id or summary")
                    .desired_width(crate::panes::z(220.0)),
            );
        });
        let schemes = pairs(&v["security_schemes"]);
        if !schemes.is_empty() {
            ui.label(format!("Security schemes: {schemes}"));
        }
        let ops = schema_operations(model, &self.apiwb.schema_filter);
        let total = model["operations"].as_array().map_or(0, Vec::len);
        ui.label(RichText::new(format!("Operations ({} of {total})", ops.len())).strong());
        for o in ops {
            let key = o["key"].as_str().unwrap_or("");
            let summary = o["summary"].as_str().unwrap_or("");
            egui::CollapsingHeader::new(RichText::new(format!("{key}  {summary}")).monospace())
                .id_salt(("api-schema-op", key))
                .show(ui, |ui| {
                    ui.label(RichText::new(pretty(o)).monospace().small());
                });
        }
        let f = self.apiwb.schema_filter.trim().to_ascii_lowercase();
        if let Some(schemas) = model["schemas"].as_object() {
            let shown: Vec<(&String, &Value)> = schemas
                .iter()
                .filter(|(k, _)| f.is_empty() || k.to_ascii_lowercase().contains(&f))
                .take(SCHEMA_SHOWN)
                .collect();
            ui.separator();
            ui.label(
                RichText::new(format!("Schemas ({} of {})", shown.len(), schemas.len())).strong(),
            );
            for (name, s) in shown {
                egui::CollapsingHeader::new(RichText::new(name).monospace())
                    .id_salt(("api-schema", name.as_str()))
                    .show(ui, |ui| {
                        ui.label(RichText::new(pretty(s)).monospace().small());
                    });
            }
        }
    }

    pub(super) fn api_reply(&mut self, r: Reply) {
        if let Reply::ApiUndocumented(j) = r {
            self.apiwb.probe_busy = false;
            if j.state == "preview" {
                self.apiwb.probe_plan = Some(Ok(probe_plan_text(&j)));
            } else {
                self.apiwb.probe_plan = None;
                self.log.info(format!(
                    "undocumented-endpoint probe started as job #{}",
                    j.id
                ));
                self.fuzzer_reply(Reply::JobStarted(j));
                self.view = View::Fuzzer;
            }
            return;
        }
        let Reply::Api(kind, v) = r else { return };
        self.apiwb.error = None;
        match kind {
            ApiKind::List => {
                self.apiwb.apis = parse_apis(&v);
                if self.apiwb.selected.is_none()
                    && let Some(first) = self.apiwb.apis.first().map(|a| a.id)
                {
                    self.select_api(first);
                } else if let Some(sel) = self.apiwb.selected
                    && self.apiwb.entry(sel).is_none()
                {
                    self.apiwb.selected = None;
                }
            }
            ApiKind::Coverage => {
                if v["api"]["id"].as_i64() == self.apiwb.selected {
                    self.apiwb.coverage = Some(*v);
                }
            }
            ApiKind::GraphqlCoverage => {
                if v["api"]["id"].as_i64() == self.apiwb.selected {
                    self.apiwb.gql.coverage = Some(*v);
                }
            }
            ApiKind::Unmatched => {
                if v["api"]["id"].as_i64() == self.apiwb.selected {
                    self.apiwb.unmatched = Some(*v);
                }
            }
            ApiKind::Get => {
                if v["api"]["id"].as_i64() == self.apiwb.selected {
                    self.apiwb.model = Some(*v);
                }
            }
            ApiKind::Rematch => {
                self.apiwb.note = Some(format!(
                    "Matched {} of {} stored flow(s); {} new finding(s).",
                    v["matched"], v["flows"], v["new_findings"]
                ));
                self.reload_api_tab();
            }
            ApiKind::Delete => {
                self.apiwb.note = Some(format!(
                    "Deleted API model {} ({}); its import and seed flows stay.",
                    v["id"],
                    v["title"].as_str().unwrap_or("")
                ));
                self.apiwb.selected = None;
                self.apiwb.coverage = None;
                self.apiwb.unmatched = None;
                self.apiwb.model = None;
                self.backend.api_json(ApiKind::List, json!({}));
            }
            ApiKind::AuthzPolicy
            | ApiKind::AuthzPolicySet
            | ApiKind::AuthzStart
            | ApiKind::AuthzMatrix => self.api_authz_reply(kind, *v),
            ApiKind::Flow => {
                let (note, target) = flow_target(&v);
                self.apiwb.flow_note = Some(note);
                self.view = View::Api;
                if let Some((api, tab, op)) = target {
                    self.apiwb.tab = tab;
                    self.select_api(api);
                    if op.is_some() {
                        self.apiwb.untested_only = false;
                        self.apiwb.tag.clear();
                        self.apiwb.path.clear();
                        self.apiwb.op = op;
                        self.reload_api_tab();
                    }
                }
                if !self.apiwb.loaded {
                    self.reload_apis();
                }
            }
        }
    }

    /// The undocumented-endpoint probe: preview, then start (a job).
    fn api_probe_row(&mut self, ui: &mut egui::Ui, id: i64) {
        let mut send: Option<bool> = None;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Probe the server").strong());
            ui.checkbox(&mut self.apiwb.probe_unsafe, "unsafe methods")
                .on_hover_text("Also POST, PUT, PATCH and DELETE on documented paths");
            let idle = !self.apiwb.probe_busy;
            if ui
                .add_enabled(idle, egui::Button::new("Preview"))
                .on_hover_text("List the candidates; send nothing")
                .clicked()
            {
                send = Some(true);
            }
            if ui
                .add_enabled(idle, egui::Button::new("Start probe"))
                .on_hover_text(
                    "Send other methods, version siblings, nouns with actions, suffixes \
                     and old description documents to the model's server",
                )
                .clicked()
            {
                send = Some(false);
            }
        });
        if let Some(dry_run) = send {
            self.apiwb.probe_busy = true;
            self.backend
                .api_undocumented(probe_request(id, self.apiwb.probe_unsafe, dry_run));
        }
        match &self.apiwb.probe_plan {
            Some(Ok(text)) => {
                ui.label(RichText::new(text).weak());
            }
            Some(Err(e)) => {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            None => {}
        }
    }

    /// A failed API workbench call: shown in the view. Returns whether it
    /// handled `op`.
    pub(super) fn api_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        if op == "StartGraphqlScan" {
            self.graphql_scan_error(err);
            return true;
        }
        if op == "StartApiUndocumented" {
            self.apiwb.probe_busy = false;
            self.apiwb.probe_plan = Some(Err(format!("[{}] {}", err.code, err.message)));
            return true;
        }
        if matches!(
            op,
            "GetApiAuthzPolicy" | "SetApiAuthzPolicy" | "StartApiAuthz" | "ApiAuthzMatrix"
        ) {
            self.api_authz_error(op, format!("[{}] {}", err.code, err.message));
            return true;
        }
        if !matches!(
            op,
            "ListApis"
                | "GetApi"
                | "ApiCoverage"
                | "ApiUnmatched"
                | "ApiRematch"
                | "ApiFlow"
                | "DeleteApi"
        ) {
            return false;
        }
        if op == "ApiFlow" {
            self.view = View::Api;
        }
        self.apiwb.error = Some(format!("{op}: [{}] {}", err.code, err.message));
        true
    }

    /// Context action `api.show_flow`: which operation a flow called.
    pub(super) fn open_api_flow(&mut self, id: i64) {
        self.backend.api_json(ApiKind::Flow, json!({ "flow": id }));
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The coverage shown as CSV, one row per operation (the CLI's
/// `api export-coverage` has more columns).
pub(crate) fn coverage_csv(c: &Value) -> String {
    let mut out = String::from("key,tested,hits,statuses,components,auth,issues\n");
    for o in c["operations"].as_array().into_iter().flatten() {
        let row = [
            o["key"].as_str().unwrap_or("").to_string(),
            o["tested"].to_string(),
            o["hits"].to_string(),
            pairs(&o["statuses"]),
            pairs(&o["components"]),
            o["auth"].as_str().unwrap_or("").to_string(),
            conformance_text(&o["conformance"]),
        ];
        out.push_str(
            &row.iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_requests_and_plans() {
        assert_eq!(
            probe_request(3, true, true),
            json!({"api": 3, "include_unsafe": true, "dry_run": true})
        );
        let j = pb::Job {
            total: 40,
            message: Some("probe https://api.test/v1 for endpoints".into()),
            config_json: json!({"candidates": 38, "by_kind": {"action": 30, "method": 8}})
                .to_string(),
            ..Default::default()
        };
        let t = probe_plan_text(&j);
        assert!(
            t.contains("38 candidates (30 action, 8 method), at most 40 requests"),
            "{t}"
        );
    }

    #[test]
    fn models_and_servers_parse() {
        let v = json!({"apis": [{
            "api": {"id": 2, "kind": "openapi", "title": "Pets", "version": "1.0",
                    "operations": 4, "seeded": 3, "extra": true},
            "servers": [
                {"scheme": "https", "host": "api.test", "port": 443, "base_path": "/v1"},
                {"scheme": "http", "host": "api.test", "port": 8080, "base_path": ""},
                {"scheme": "", "host": "", "port": 0, "base_path": "/v1"}
            ]
        }]});
        let a = parse_apis(&v);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].id, a[0].operations, a[0].seeded), (2, 4, 3));
        assert_eq!(
            a[0].servers,
            ["https://api.test/v1", "http://api.test:8080"]
        );
    }

    #[test]
    fn coverage_requests_and_untested_keys() {
        let mut ui = ApiUi {
            untested_only: true,
            path: " /pets/* ".into(),
            ..Default::default()
        };
        let r = ui.coverage_request(5);
        assert_eq!(r["id"], 5);
        assert_eq!(r["untested_only"], true);
        assert_eq!(r["filter"]["path"], "/pets/*");
        assert_eq!(r["filter"]["tags"], json!([]));
        ui.path.clear();
        assert!(ui.coverage_request(5).get("filter").is_none());
        ui.coverage = Some(json!({"operations": [
            {"key": "GET /a", "tested": true, "safe": true, "seed_flow_id": 1},
            {"key": "GET /b", "tested": false, "safe": true, "seed_flow_id": 2},
            {"key": "POST /c", "tested": false, "safe": false, "seed_flow_id": 3},
            {"key": "GET /d", "tested": false, "safe": true, "seed_flow_id": null}
        ]}));
        assert_eq!(ui.untested_keys(), ["GET /b"]);
        ui.include_unsafe = true;
        assert_eq!(ui.untested_keys(), ["GET /b", "POST /c"]);
    }

    #[test]
    fn flow_matches_say_where_to_go() {
        let none = json!({"flow": 9, "matches": []});
        let (text, to) = flow_target(&none);
        assert!(text.contains("#9") && to.is_none());
        let op = json!({"flow": 9, "matches": [{
            "api": {"id": 2, "title": "Pets"}, "kind": "operation",
            "route": "GET /pets/{id}", "operation": {"key": "GET /pets/{id}"},
            "params": ["path:id"]
        }]});
        let (text, to) = flow_target(&op);
        assert!(text.contains("GET /pets/{id}") && text.contains("path:id"));
        assert_eq!(
            to,
            Some((2, Tab::Operations, Some("GET /pets/{id}".into())))
        );
        let route = json!({"flow": 9, "matches": [{
            "api": {"id": 2, "title": "Pets"}, "kind": "unmatched",
            "route": "GET /admin/{id}", "operation": null
        }]});
        assert_eq!(flow_target(&route).1, Some((2, Tab::Undocumented, None)));
    }

    #[test]
    fn conformance_and_csv() {
        let c = json!({"undocumented_statuses": [418], "schema_violations": 2,
                       "undeclared_fields": ["$.ssn"]});
        assert_eq!(
            conformance_text(&c),
            "undocumented status 418, 2 schema violation(s), 1 undeclared field(s)"
        );
        assert_eq!(conformance_text(&json!({})), "");
        let csv = coverage_csv(&json!({"operations": [
            {"key": "GET /a,b", "tested": true, "hits": 3, "statuses": {"200": 3},
             "components": {"proxy": 3}, "auth": "required", "conformance": {}}
        ]}));
        assert_eq!(
            csv,
            "key,tested,hits,statuses,components,auth,issues\n\"GET /a,b\",true,3,200:3,proxy:3,required,\n"
        );
        let model = json!({"operations": [
            {"key": "GET /pets", "summary": "List pets"},
            {"key": "GET /users", "operation_id": "listUsers"}
        ]});
        assert_eq!(schema_operations(&model, "").len(), 2);
        assert_eq!(schema_operations(&model, "PETS")[0]["key"], "GET /pets");
        assert_eq!(
            schema_operations(&model, "listusers")[0]["key"],
            "GET /users"
        );
    }
}
