//! GraphQL in the API view (module `api`): the **GraphQL** tab of a model
//! with a GraphQL schema, and the GraphQL scan dialog.
//!
//! The tab draws the stored schema as a tree: the root types first (every
//! query and mutation field with its arguments and its coverage from
//! traffic: hits, whether it was tested, and per argument whether it was
//! seen and attacked), then the other types by kind. The dialog starts the
//! `graphql_scan` job (fetch or recover the schema, the bounded limit
//! checks, error leaks and the opt-in mutation authorization probe), for a
//! stored model or for an endpoint URL, also from a History flow. The
//! daemon does the work; this file only asks and shows.

use std::collections::HashMap;

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED, View};
use crate::client::{ApiError, ApiKind, FlowPurpose, Reply};
use oxytalon_api::pb;

/// Most fields of one type drawn at once.
const FIELDS_SHOWN: usize = 300;
/// Most non-root types listed at once.
const TYPES_SHOWN: usize = 400;

/// The scan's checks: name sent to the daemon, label, hover text.
pub(crate) const CHECKS: &[(&str, &str, &str)] = &[
    (
        "depth",
        "Depth limit",
        "One query nested 12 levels along a recursive path",
    ),
    ("aliases", "Alias limit", "One field under 100 aliases"),
    (
        "duplication",
        "Field duplication",
        "__typename selected 500 times",
    ),
    (
        "directives",
        "Directive overloading",
        "50 unknown directives on one field",
    ),
    (
        "introspection_get",
        "Introspection over GET",
        "The introspection query as a GET request (CSRF-able)",
    ),
    (
        "error_leak",
        "Error details",
        "Malformed documents, looking for stack traces in the errors",
    ),
];

/// The GraphQL scan dialog's form.
#[derive(Debug, Clone)]
pub(crate) struct GqlScanDialog {
    /// A stored model (0: none, the endpoint alone).
    pub api: i64,
    /// What the dialog was opened for (shown in its title).
    pub title: String,
    /// The endpoint URL; with a model, replaces the model's when given.
    pub endpoint: String,
    pub checks: Vec<bool>,
    pub recover: bool,
    pub recover_requests: u32,
    /// Extra recovery words, separated by spaces, commas or lines.
    pub words: String,
    pub store_schema: bool,
    pub mutation_authz: bool,
    /// Identities of the mutation probe, comma-separated.
    pub identities: String,
    pub max_mutations: u32,
    pub rate: f64,
    pub max_requests: u64,
    pub max_minutes: u64,
    pub session_profile: String,
    pub busy: bool,
    pub plan: Option<Result<pb::Job, String>>,
}

impl GqlScanDialog {
    pub(crate) fn new(api: i64, title: String, endpoint: String) -> Self {
        Self {
            api,
            title,
            endpoint,
            checks: vec![true; CHECKS.len()],
            recover: false,
            recover_requests: 300,
            words: String::new(),
            store_schema: true,
            mutation_authz: false,
            identities: "unauthenticated".into(),
            max_mutations: 20,
            rate: 5.0,
            max_requests: 1000,
            max_minutes: 0,
            session_profile: String::new(),
            busy: false,
            plan: None,
        }
    }

    /// `StartGraphqlScan`'s request.
    pub(crate) fn request(&self, dry_run: bool) -> Value {
        let checks: Vec<&str> = CHECKS
            .iter()
            .zip(&self.checks)
            .filter(|(_, on)| **on)
            .map(|((name, ..), _)| *name)
            .collect();
        // Every check ticked is the default (an empty list means all).
        let checks = if checks.len() == CHECKS.len() {
            Vec::new()
        } else {
            checks
        };
        let profile = self.session_profile.trim();
        json!({
            "api": self.api,
            "endpoint": self.endpoint.trim(),
            "checks": checks,
            "recover": self.recover,
            "recover_requests": self.recover_requests,
            "words": split_list(&self.words),
            "store_schema": self.store_schema,
            "mutation_authz": self.mutation_authz,
            "identities": if self.mutation_authz { split_list(&self.identities) } else { Vec::new() },
            "max_mutations": self.max_mutations,
            "rate": self.rate,
            "max_requests": self.max_requests,
            "max_duration_ms": self.max_minutes.saturating_mul(60_000),
            "session_profile": (!profile.is_empty()).then_some(profile),
            "dry_run": dry_run,
        })
    }

    /// Whether the form can be sent: a check, recovery or the mutation
    /// probe, and a model or an endpoint.
    pub(crate) fn ready(&self) -> Result<(), &'static str> {
        if self.api == 0 && self.endpoint.trim().is_empty() {
            return Err("Give the endpoint URL.");
        }
        if !self.checks.iter().any(|c| *c) && !self.mutation_authz && !self.recover {
            return Err("Tick at least one check.");
        }
        Ok(())
    }
}

/// Names separated by commas, spaces or lines.
pub(crate) fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// An endpoint URL from a request URL: the query and fragment dropped.
pub(crate) fn endpoint_of(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or(url).to_string()
}

/// A GraphQL type's arguments and fields as one line:
/// `user(id: ID!, active: Boolean = true): User`.
pub(crate) fn field_signature(f: &Value) -> String {
    let args: Vec<String> = f["args"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            let mut s = format!(
                "{}: {}",
                a["name"].as_str().unwrap_or(""),
                a["type"].as_str().unwrap_or("")
            );
            if let Some(d) = a["default"].as_str() {
                s.push_str(&format!(" = {d}"));
            }
            s
        })
        .collect();
    let args = if args.is_empty() {
        String::new()
    } else {
        format!("({})", args.join(", "))
    };
    format!(
        "{}{args}: {}",
        f["name"].as_str().unwrap_or(""),
        f["type"].as_str().unwrap_or("")
    )
}

/// The root types of a schema: (`query`, `Query`) and so on, those set.
pub(crate) fn roots(schema: &Value) -> Vec<(&'static str, String)> {
    [
        ("query", "query_type"),
        ("mutation", "mutation_type"),
        ("subscription", "subscription_type"),
    ]
    .into_iter()
    .filter_map(|(op, k)| schema[k].as_str().map(|n| (op, n.to_string())))
    .collect()
}

/// The non-root types of a schema whose name contains `filter` (case
/// folded), leaving out the built-in scalars and introspection types,
/// grouped by kind in a fixed order.
pub(crate) fn other_types<'a>(schema: &'a Value, filter: &str) -> Vec<(&'a str, &'a Value)> {
    let roots: Vec<String> = roots(schema).into_iter().map(|(_, n)| n).collect();
    let f = filter.trim().to_ascii_lowercase();
    let builtin = ["String", "Int", "Float", "Boolean", "ID"];
    let mut out: Vec<(&str, &Value)> = schema["types"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(n, _)| !roots.iter().any(|r| r == *n))
        .filter(|(n, _)| !n.starts_with("__") && !builtin.contains(&n.as_str()))
        .filter(|(n, _)| f.is_empty() || n.to_ascii_lowercase().contains(&f))
        .map(|(n, t)| (n.as_str(), t))
        .collect();
    let rank = |k: &str| match k {
        "object" => 0,
        "interface" => 1,
        "union" => 2,
        "input_object" => 3,
        "enum" => 4,
        _ => 5,
    };
    out.sort_by_key(|(n, t)| (rank(t["kind"].as_str().unwrap_or("")), *n));
    out.truncate(TYPES_SHOWN);
    out
}

/// The coverage's operations by key (`query user`).
pub(crate) fn coverage_index(cov: &Value) -> HashMap<String, &Value> {
    cov["operations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["key"].as_str().map(|k| (k.to_string(), o)))
        .collect()
}

/// What traffic says about one argument of an operation: never seen, seen
/// (by whom) or attacked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ArgState {
    Unknown,
    Never,
    Seen(String),
    Attacked(String),
}

pub(crate) fn arg_state(op: Option<&Value>, name: &str) -> ArgState {
    let Some(op) = op else {
        return ArgState::Unknown;
    };
    let p =
        op["parameters"].as_array().into_iter().flatten().find(|p| {
            p["location"].as_str() == Some("argument") && p["name"].as_str() == Some(name)
        });
    let Some(p) = p else {
        return ArgState::Unknown;
    };
    let by: Vec<&str> = p["seen_by"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if by.is_empty() {
        ArgState::Never
    } else if p["attacked"] == true {
        ArgState::Attacked(by.join(" "))
    } else {
        ArgState::Seen(by.join(" "))
    }
}

/// A one-line summary of a coverage reply restricted to GraphQL
/// operations: `queries 3/5 tested, mutations 0/2; arguments seen 4/9,
/// attacked 1`.
pub(crate) fn coverage_line(cov: &Value) -> String {
    let mut q = (0, 0);
    let mut m = (0, 0);
    let mut args = (0, 0, 0);
    for o in cov["operations"].as_array().into_iter().flatten() {
        let key = o["key"].as_str().unwrap_or("");
        let tested = o["tested"] == true;
        let slot = if key.starts_with("mutation ") {
            &mut m
        } else if key.starts_with("query ") {
            &mut q
        } else {
            continue;
        };
        slot.1 += 1;
        if tested {
            slot.0 += 1;
        }
        for p in o["parameters"].as_array().into_iter().flatten() {
            if p["location"].as_str() != Some("argument") {
                continue;
            }
            args.1 += 1;
            if p["seen_by"].as_array().is_some_and(|a| !a.is_empty()) {
                args.0 += 1;
            }
            if p["attacked"] == true {
                args.2 += 1;
            }
        }
    }
    format!(
        "queries {}/{} tested, mutations {}/{}; arguments seen {}/{}, attacked {}",
        q.0, q.1, m.0, m.1, args.0, args.1, args.2
    )
}

/// A scan preview in a few lines: the daemon's description and the budget.
pub(crate) fn plan_text(j: &pb::Job) -> String {
    format!(
        "{}\nTarget {}, at most {} requests.",
        j.message.clone().unwrap_or_default(),
        j.target,
        j.total
    )
}

/// The GraphQL tab's state.
#[derive(Default)]
pub(crate) struct GraphqlUi {
    /// The model's coverage (all operations, unfiltered).
    pub coverage: Option<Value>,
    pub filter: String,
    /// Show only root fields no traffic tested.
    pub untested_only: bool,
    pub dialog: Option<GqlScanDialog>,
}

impl App {
    pub(super) fn reload_graphql(&mut self, id: i64) {
        self.backend
            .api_json(ApiKind::Get, json!({ "id": id, "model": true }));
        self.backend
            .api_json(ApiKind::GraphqlCoverage, json!({ "id": id }));
    }

    pub(super) fn api_graphql_tab(&mut self, ui: &mut egui::Ui, id: i64) {
        let mut scan = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("GraphQL scan…")
                .on_hover_text(
                    "Limit checks, error leaks and the opt-in mutation authorization probe \
                     against this API's endpoint",
                )
                .clicked()
            {
                scan = true;
            }
            ui.separator();
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.apiwb.gql.filter)
                    .hint_text("field or type name")
                    .desired_width(crate::panes::z(180.0)),
            );
            ui.checkbox(
                &mut self.apiwb.gql.untested_only,
                "Untested root fields only",
            );
        });
        if scan {
            // The endpoint field stays empty: the daemon uses the model's.
            let title = self
                .apiwb
                .entry(id)
                .map(|a| format!("#{} {}", a.id, a.title))
                .unwrap_or_default();
            self.apiwb.gql.dialog = Some(GqlScanDialog::new(id, title, String::new()));
        }
        let Some(model) = self.apiwb.model.as_ref().map(|v| v["model"].clone()) else {
            ui.label(RichText::new("loading…").weak());
            return;
        };
        let schema = &model["graphql"];
        if !schema.is_object() {
            ui.label(
                RichText::new(
                    "This model has no GraphQL schema. Import an introspection result or an \
                     SDL file, or run a GraphQL scan on the endpoint to fetch or recover one.",
                )
                .weak(),
            );
            return;
        }
        let cov = self.apiwb.gql.coverage.clone();
        if let Some(c) = &cov {
            ui.label(coverage_line(c));
        }
        let index = cov.as_ref().map(coverage_index).unwrap_or_default();
        let f = self.apiwb.gql.filter.trim().to_ascii_lowercase();
        let mut open_flow = None;
        let mut scan_seed = None;
        for (op, name) in roots(schema) {
            let t = &schema["types"][&name];
            let fields: Vec<&Value> = t["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| {
                    f.is_empty()
                        || x["name"]
                            .as_str()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(&f))
                })
                .filter(|x| {
                    !self.apiwb.gql.untested_only || {
                        let key = format!("{op} {}", x["name"].as_str().unwrap_or(""));
                        index.get(&key).is_some_and(|o| o["tested"] != true)
                    }
                })
                .take(FIELDS_SHOWN)
                .collect();
            let total = t["fields"].as_array().map_or(0, Vec::len);
            egui::CollapsingHeader::new(
                RichText::new(format!("{name} ({op}, {} of {total} fields)", fields.len()))
                    .strong(),
            )
            .id_salt(("gql-root", op))
            .default_open(op != "subscription")
            .show(ui, |ui| {
                egui::Grid::new(("gql-root-grid", op))
                    .num_columns(4)
                    .striped(true)
                    .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["Field", "Hits", "Arguments", ""] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for x in fields {
                            let fname = x["name"].as_str().unwrap_or("");
                            let key = format!("{op} {fname}");
                            let o = index.get(&key).copied();
                            let tested = o.is_some_and(|o| o["tested"] == true);
                            let mut text = RichText::new(field_signature(x)).monospace();
                            if op != "subscription" && o.is_some() && !tested {
                                text = text.color(RED);
                            }
                            if x["deprecated"] == true {
                                text = text.strikethrough();
                            }
                            let mut hover = x["description"].as_str().unwrap_or("").to_string();
                            if o.is_some() && !tested {
                                hover.push_str("\nnot tested yet");
                            }
                            if op == "subscription" {
                                hover.push_str("\nsubscriptions are not in the model");
                            }
                            ui.label(text).on_hover_text(hover.trim());
                            ui.label(
                                RichText::new(o.map_or(String::new(), |o| o["hits"].to_string()))
                                    .small(),
                            );
                            ui.horizontal_wrapped(|ui| {
                                for a in x["args"].as_array().into_iter().flatten() {
                                    let an = a["name"].as_str().unwrap_or("");
                                    match arg_state(o, an) {
                                        ArgState::Unknown => {
                                            ui.label(RichText::new(an).small());
                                        }
                                        ArgState::Never => {
                                            ui.label(RichText::new(an).small().color(RED))
                                                .on_hover_text("never seen in traffic");
                                        }
                                        ArgState::Seen(by) => {
                                            ui.label(RichText::new(an).small())
                                                .on_hover_text(format!("seen by {by}"));
                                        }
                                        ArgState::Attacked(by) => {
                                            ui.label(RichText::new(an).small().color(GREEN))
                                                .on_hover_text(format!("seen by {by}; attacked"));
                                        }
                                    }
                                }
                            });
                            ui.horizontal(|ui| {
                                if let Some(o) = o {
                                    if let Some(s) = o["seed_flow_id"].as_i64()
                                        && ui
                                            .small_button("seed")
                                            .on_hover_text(
                                                "The request the import built (arguments as \
                                                 variables); show in History",
                                            )
                                            .clicked()
                                    {
                                        open_flow = Some(s);
                                    }
                                    if let Some(l) = o["last_flow"].as_i64()
                                        && ui
                                            .small_button(format!("#{l}"))
                                            .on_hover_text("The newest flow that called it")
                                            .clicked()
                                    {
                                        open_flow = Some(l);
                                    }
                                    if o["seed_flow_id"].is_i64()
                                        && self.modules.has_action("active.scan_flows")
                                        && ui
                                            .small_button("scan…")
                                            .on_hover_text(
                                                "Active-scan this operation's seed request",
                                            )
                                            .clicked()
                                    {
                                        scan_seed = Some((key.clone(), o["safe"] == true));
                                    }
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
        }
        let types = other_types(schema, &self.apiwb.gql.filter);
        ui.separator();
        ui.label(RichText::new(format!("Types ({})", types.len())).strong());
        for (name, t) in types {
            let kind = t["kind"].as_str().unwrap_or("");
            egui::CollapsingHeader::new(RichText::new(format!("{name}  {kind}")).monospace())
                .id_salt(("gql-type", name))
                .show(ui, |ui| {
                    if let Some(d) = t["description"].as_str() {
                        ui.label(RichText::new(d).weak());
                    }
                    for k in ["interfaces", "possible_types", "enum_values"] {
                        let list: Vec<&str> = t[k]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect();
                        if !list.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "{}: {}",
                                    k.replace('_', " "),
                                    list.join(" | ")
                                ))
                                .small(),
                            );
                        }
                    }
                    for x in t["fields"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .chain(t["input_fields"].as_array().into_iter().flatten())
                        .take(FIELDS_SHOWN)
                    {
                        let mut text = RichText::new(field_signature(x)).monospace().small();
                        if x["deprecated"] == true {
                            text = text.strikethrough();
                        }
                        ui.label(text);
                    }
                });
        }
        if let Some(fl) = open_flow {
            self.open_in_history(fl);
        }
        if let Some((key, safe)) = scan_seed {
            self.open_active_api(id, vec![key.clone()], !safe, key);
        }
    }

    /// The GraphQL scan dialog, while open.
    pub(super) fn graphql_scan_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.apiwb.gql.dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut send = None;
        egui::Modal::new(egui::Id::unique("graphql-scan")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(680.0));
            ui.heading(format!("GraphQL scan: {}", d.title));
            ui.label(
                RichText::new(
                    "Sent by the daemon through the scope-checked connector. Each check uses \
                     one fixed-size request to show a missing limit, never to load the server. \
                     Without a stored schema the scan fetches one with introspection (and \
                     with recovery, from field suggestions with a probe field that cannot \
                     exist, so nothing executes); a schema it finds is stored as a model.",
                )
                .weak(),
            );
            egui::Grid::new("gql-scan-form")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Endpoint");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.endpoint)
                            .hint_text(if d.api != 0 {
                                "the model's endpoint"
                            } else {
                                "https://host/graphql"
                            })
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                    ui.label("Checks");
                    ui.vertical(|ui| {
                        for ((_, label, hover), on) in CHECKS.iter().zip(d.checks.iter_mut()) {
                            ui.checkbox(on, *label).on_hover_text(*hover);
                        }
                    });
                    ui.end_row();
                    ui.label("Schema");
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut d.recover, "Recover when introspection is off")
                                .on_hover_text(
                                    "Field suggestions (\"Did you mean ...\"), clairvoyance-style",
                                );
                            ui.add_enabled(
                                d.recover,
                                egui::DragValue::new(&mut d.recover_requests).range(1..=20_000),
                            )
                            .on_hover_text("Requests the recovery may use");
                        });
                        if d.recover {
                            ui.add(
                                egui::TextEdit::singleline(&mut d.words)
                                    .hint_text("extra candidate names")
                                    .desired_width(f32::INFINITY),
                            );
                        }
                        ui.checkbox(
                            &mut d.store_schema,
                            "Store a schema it finds as an API model",
                        );
                    });
                    ui.end_row();
                    ui.label("Mutations");
                    ui.vertical(|ui| {
                        ui.checkbox(&mut d.mutation_authz, "Mutation authorization probe")
                            .on_hover_text(
                                "Send each mutation with a required ID with a non-existent id, \
                                 as each identity: denied is right, not found or success \
                                 means the call was allowed",
                            );
                        if d.mutation_authz {
                            ui.horizontal(|ui| {
                                ui.label("as");
                                ui.add(
                                    egui::TextEdit::singleline(&mut d.identities)
                                        .hint_text("unauthenticated, session profile names")
                                        .desired_width(crate::panes::z(300.0)),
                                );
                                ui.label("at most");
                                ui.add(egui::DragValue::new(&mut d.max_mutations).range(1..=200));
                            });
                        }
                    });
                    ui.end_row();
                    ui.label("Session profile");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.session_profile)
                            .hint_text("none")
                            .desired_width(crate::panes::z(200.0)),
                    );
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
                });
            if d.mutation_authz {
                ui.label(
                    RichText::new(
                        "Opt-in: mutations are sent (with ids that should not exist). Run only \
                         against targets you are authorised to test.",
                    )
                    .color(AMBER),
                );
            }
            ui.separator();
            match &d.plan {
                None => {}
                Some(Ok(j)) => {
                    ui.label(RichText::new(plan_text(j)).strong());
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(RED));
                }
            }
            let ready = d.ready();
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!d.busy && ready.is_ok(), |ui| {
                    if ui.button("Preview").clicked() {
                        send = Some(true);
                    }
                    if ui
                        .button(RichText::new("Start scan").strong())
                        .on_hover_text("Starts the graphql_scan job (in scope only)")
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
                if let Err(why) = ready {
                    ui.label(RichText::new(why).weak());
                }
            });
        });
        if let Some(dry_run) = send {
            d.busy = true;
            d.plan = None;
            self.backend.graphql_scan(d.request(dry_run));
        }
        if keep {
            self.apiwb.gql.dialog = Some(d);
        }
    }

    pub(super) fn graphql_scan_reply(&mut self, j: pb::Job) {
        let Some(d) = self.apiwb.gql.dialog.as_mut() else {
            if j.state != "preview" {
                self.fuzzer_reply(Reply::JobStarted(Box::new(j)));
            }
            return;
        };
        d.busy = false;
        if j.state == "preview" {
            d.plan = Some(Ok(j));
            return;
        }
        self.apiwb.gql.dialog = None;
        self.log
            .info(format!("GraphQL scan started as job #{}", j.id));
        self.fuzzer_reply(Reply::JobStarted(Box::new(j)));
        self.view = View::Fuzzer;
    }

    /// A failed `StartGraphqlScan`: shown in the dialog.
    pub(super) fn graphql_scan_error(&mut self, err: &ApiError) {
        let text = format!("[{}] {}", err.code, err.message);
        match self.apiwb.gql.dialog.as_mut() {
            Some(d) => {
                d.busy = false;
                d.plan = Some(Err(text));
            }
            None => self.log.error("StartGraphqlScan", err.clone()),
        }
    }

    /// Context action `api.graphql_scan`: fetch the flow, then open the
    /// dialog on its URL.
    pub(super) fn open_graphql_scan_flow(&mut self, id: i64) {
        self.backend
            .get_flow(id, 0, super::VIEW_BYTES, FlowPurpose::GraphqlScan);
    }

    pub(super) fn graphql_scan_from_flow(&mut self, f: pb::Flow) {
        let url = super::auth::request_url(&f).map(|u| endpoint_of(&u));
        if url.is_none() {
            self.log
                .info(format!("flow #{} has no request line to prefill", f.id));
        }
        let url = url.unwrap_or_default();
        self.apiwb.gql.dialog = Some(GqlScanDialog::new(0, format!("flow #{}", f.id), url));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_carry_the_form() {
        let mut d = GqlScanDialog::new(4, "x".into(), String::new());
        let r = d.request(true);
        assert_eq!(r["api"], 4);
        assert_eq!(r["checks"], json!([]), "all ticked is the default");
        assert_eq!(r["identities"], json!([]), "no probe, no identities");
        assert_eq!(r["session_profile"], Value::Null);
        assert_eq!(r["dry_run"], true);
        assert!(d.ready().is_ok());
        d.checks = vec![false; CHECKS.len()];
        d.checks[1] = true;
        d.mutation_authz = true;
        d.identities = "unauthenticated, alice\nbob".into();
        d.words = "users,  orders".into();
        d.session_profile = " alice ".into();
        d.max_minutes = 2;
        let r = d.request(false);
        assert_eq!(r["checks"], json!(["aliases"]));
        assert_eq!(r["identities"], json!(["unauthenticated", "alice", "bob"]));
        assert_eq!(r["words"], json!(["users", "orders"]));
        assert_eq!(r["session_profile"], "alice");
        assert_eq!(r["max_duration_ms"], 120_000);
        assert_eq!(r["dry_run"], false);
        d.checks = vec![false; CHECKS.len()];
        d.mutation_authz = false;
        assert!(d.ready().is_err());
        let e = GqlScanDialog::new(0, "x".into(), "  ".into());
        assert!(e.ready().is_err(), "no model and no endpoint");
        assert_eq!(
            endpoint_of("https://a.test/graphql?query=x#f"),
            "https://a.test/graphql"
        );
    }

    fn schema() -> Value {
        json!({
            "query_type": "Query",
            "mutation_type": "Mutation",
            "types": {
                "Query": {"name": "Query", "kind": "object", "fields": [
                    {"name": "user", "type": "User",
                     "args": [{"name": "id", "type": "ID!"},
                              {"name": "active", "type": "Boolean", "default": "true"}]},
                    {"name": "ping", "type": "String!"}
                ]},
                "Mutation": {"name": "Mutation", "kind": "object", "fields": [
                    {"name": "deleteUser", "type": "Boolean", "args": [{"name": "id", "type": "ID!"}]}
                ]},
                "User": {"name": "User", "kind": "object", "fields": [{"name": "id", "type": "ID!"}]},
                "Role": {"name": "Role", "kind": "enum", "enum_values": ["ADMIN"]},
                "UserInput": {"name": "UserInput", "kind": "input_object",
                              "input_fields": [{"name": "name", "type": "String"}]},
                "String": {"name": "String", "kind": "scalar"},
                "__Schema": {"name": "__Schema", "kind": "object"}
            }
        })
    }

    #[test]
    fn the_schema_tree() {
        let s = schema();
        assert_eq!(
            roots(&s),
            [
                ("query", "Query".to_string()),
                ("mutation", "Mutation".to_string())
            ]
        );
        let f = &s["types"]["Query"]["fields"][0];
        assert_eq!(
            field_signature(f),
            "user(id: ID!, active: Boolean = true): User"
        );
        assert_eq!(
            field_signature(&s["types"]["Query"]["fields"][1]),
            "ping: String!"
        );
        let names: Vec<&str> = other_types(&s, "").iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            ["User", "UserInput", "Role"],
            "roots, built-ins, __ left out"
        );
        let names: Vec<&str> = other_types(&s, "role").iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["Role"]);
    }

    #[test]
    fn field_and_argument_coverage() {
        let cov = json!({"operations": [
            {"key": "query user", "tested": true, "hits": 3, "parameters": [
                {"location": "argument", "name": "id", "seen_by": ["proxy", "active"], "attacked": true},
                {"location": "argument", "name": "active", "seen_by": [], "attacked": false}
            ]},
            {"key": "query ping", "tested": false, "hits": 0, "parameters": []},
            {"key": "mutation deleteUser", "tested": false, "hits": 0, "parameters": [
                {"location": "argument", "name": "id", "seen_by": ["proxy"], "attacked": false}
            ]},
            {"key": "GET /x", "tested": true, "parameters": []}
        ]});
        let ix = coverage_index(&cov);
        let user = ix.get("query user").copied();
        assert_eq!(
            arg_state(user, "id"),
            ArgState::Attacked("proxy active".into())
        );
        assert_eq!(arg_state(user, "active"), ArgState::Never);
        assert_eq!(arg_state(user, "nope"), ArgState::Unknown);
        assert_eq!(arg_state(None, "id"), ArgState::Unknown);
        assert_eq!(
            arg_state(ix.get("mutation deleteUser").copied(), "id"),
            ArgState::Seen("proxy".into())
        );
        assert_eq!(
            coverage_line(&cov),
            "queries 1/2 tested, mutations 0/1; arguments seen 2/3, attacked 1"
        );
    }
}
