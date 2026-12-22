//! The "Run workflow ▸" right-click submenu, shared by every surface that
//! offers it (a request in History, a finding, an endpoint in the Site map
//! or the API view, a Fuzzer result). The daemon's menu catalogue
//! ([`crate::client::WorkflowReply::Menu`]) is parsed once into [`Menu`];
//! each surface calls [`Menu::submenu`] with the [`Target`] it represents
//! and dispatches the returned [`Pick`].
//!
//! Window-free: the drawing takes only an `egui::Ui` and returns a pick,
//! so it is unit-tested without a daemon.

use serde_json::Value;

/// One workflow the menu may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub label: String,
    /// The menus it appears in: `request`, `finding`, `endpoint`, `result`.
    pub on: Vec<String>,
    /// `saved` or `builtin`.
    pub source: String,
    /// `passive`, `active`, `playbook` or `saved`.
    pub kind: String,
    /// It declared a `menu` block (a named entry), else it lives under
    /// "Custom workflows".
    pub pinned: bool,
    pub description: String,
    /// A run sends or starts a job (vs a passive, read-only workflow).
    pub acts: bool,
    /// The most requests a run may send.
    pub request_budget: u64,
    /// Parameters the run would still ask for (the target does not supply
    /// them and they have no default).
    pub asks: Vec<String>,
}

impl Entry {
    fn from_json(v: &Value) -> Option<Entry> {
        let name = v.get("name")?.as_str()?.to_string();
        let on = v
            .get("on")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let asks = v
            .get("asks")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Some(Entry {
            label: v
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&name)
                .to_string(),
            name,
            on,
            source: v
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("saved")
                .to_string(),
            kind: v
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("saved")
                .to_string(),
            pinned: v.get("pinned").and_then(Value::as_bool).unwrap_or(false),
            description: v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            acts: v.get("acts").and_then(Value::as_bool).unwrap_or(false),
            request_budget: v.get("request_budget").and_then(Value::as_u64).unwrap_or(0),
            asks,
        })
    }

    fn applies(&self, target: Kind) -> bool {
        self.on.iter().any(|o| o == target.as_str())
    }

    /// A one-line tooltip: what it does and its request budget.
    fn hover(&self) -> String {
        let mut t = if self.description.is_empty() {
            self.label.clone()
        } else {
            self.description.clone()
        };
        if self.acts {
            t.push_str(&format!(
                "\n\nSends up to {} request(s).",
                self.request_budget
            ));
        } else {
            t.push_str("\n\nPassive: reads only, sends nothing.");
        }
        if !self.asks.is_empty() {
            t.push_str(&format!(
                "\n\nRuns with defaults for: {}.",
                self.asks.join(", ")
            ));
        }
        t
    }
}

/// The menu catalogue, parsed from the daemon's reply.
#[derive(Debug, Clone, Default)]
pub struct Menu {
    pub entries: Vec<Entry>,
    pub loaded: bool,
}

/// Which right-click surface is asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Request,
    Finding,
    Endpoint,
    Result,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Request => "request",
            Kind::Finding => "finding",
            Kind::Endpoint => "endpoint",
            Kind::Result => "result",
        }
    }
}

/// What the surface the menu sits on will run the workflow against.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// A recorded flow (a request).
    Flow(i64),
    /// A finding.
    Finding(i64),
    /// An endpoint, by its URL.
    Endpoint(String),
    /// A Fuzzer (or other job) result.
    Result { job: i64, seq: u64 },
}

impl Target {
    fn kind(&self) -> Kind {
        match self {
            Target::Flow(_) => Kind::Request,
            Target::Finding(_) => Kind::Finding,
            Target::Endpoint(_) => Kind::Endpoint,
            Target::Result { .. } => Kind::Result,
        }
    }

    /// A short human description of the target, for the run panel.
    pub fn describe(&self) -> String {
        match self {
            Target::Flow(id) => format!("request #{id}"),
            Target::Finding(id) => format!("finding #{id}"),
            Target::Endpoint(url) => url.clone(),
            Target::Result { job, seq } => format!("result #{job}:{seq}"),
        }
    }

    /// The run spec (a `WorkflowRunSpec` as JSON) for this target and
    /// workflow, always detached so the run becomes a job.
    pub fn spec(&self, workflow: &str) -> Value {
        let mut spec = serde_json::json!({ "workflow": workflow, "detach": true });
        let obj = spec.as_object_mut().expect("object");
        match self {
            Target::Flow(id) => {
                obj.insert("flow".into(), (*id).into());
            }
            Target::Finding(id) => {
                obj.insert("finding".into(), (*id).into());
            }
            Target::Endpoint(url) => {
                obj.insert("url".into(), url.clone().into());
            }
            Target::Result { job, seq } => {
                obj.insert(
                    "result".into(),
                    serde_json::json!({ "job": job, "seq": seq }),
                );
            }
        }
        spec
    }
}

/// What the person chose in the submenu.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    /// Run this workflow against the target.
    Run { name: String, label: String },
    /// Open the Workflows view.
    Open,
}

impl Menu {
    /// Parse the daemon's `MenuEntry` list.
    pub fn from_values(values: &[Value]) -> Menu {
        Menu {
            entries: values.iter().filter_map(Entry::from_json).collect(),
            loaded: true,
        }
    }

    /// The pinned (named) entries for a target, in catalogue order.
    pub fn pinned_for(&self, target: Kind) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| e.pinned && e.applies(target))
            .collect()
    }

    /// The custom (un-pinned) entries for a target.
    pub fn custom_for(&self, target: Kind) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| !e.pinned && e.applies(target))
            .collect()
    }

    /// Draw the "Run workflow ▸" submenu for `target`. Returns a pick when
    /// the person clicks an entry. The caller has already checked the
    /// `workflows` module is on.
    pub fn submenu(&self, ui: &mut egui::Ui, target: Target) -> Option<Pick> {
        let kind = target.kind();
        let mut pick = None;
        ui.menu_button("Run workflow", |ui| {
            if !self.loaded {
                ui.add_enabled(false, egui::Button::new("loading…"));
                return;
            }
            let pinned = self.pinned_for(kind);
            let custom = self.custom_for(kind);
            if pinned.is_empty() && custom.is_empty() {
                ui.add_enabled(false, egui::Button::new("no workflows"));
            }
            for e in &pinned {
                if ui.button(&e.label).on_hover_text(e.hover()).clicked() {
                    pick = Some(Pick::Run {
                        name: e.name.clone(),
                        label: e.label.clone(),
                    });
                    ui.close();
                }
            }
            if !custom.is_empty() {
                ui.separator();
                ui.menu_button("Custom workflows", |ui| {
                    for e in &custom {
                        if ui.button(&e.label).on_hover_text(e.hover()).clicked() {
                            pick = Some(Pick::Run {
                                name: e.name.clone(),
                                label: e.label.clone(),
                            });
                            ui.close();
                        }
                    }
                });
            }
            ui.separator();
            if ui.button("Open Workflows…").clicked() {
                pick = Some(Pick::Open);
                ui.close();
            }
        });
        pick
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu() -> Menu {
        let v: Vec<Value> = serde_json::from_value(serde_json::json!([
            {
                "name": "test-authorization",
                "label": "Test authorization",
                "on": ["request", "finding", "endpoint", "result"],
                "source": "builtin",
                "kind": "active",
                "pinned": true,
                "description": "Resend without credentials.",
                "acts": true,
                "request_budget": 2,
                "asks": []
            },
            {
                "name": "inspect-jwt",
                "label": "Inspect JWT",
                "on": ["request", "finding", "endpoint", "result"],
                "source": "builtin",
                "kind": "passive",
                "pinned": true,
                "description": "Decode a JWT.",
                "acts": false,
                "request_budget": 0,
                "asks": []
            },
            {
                "name": "my-flow",
                "label": "my-flow",
                "on": ["request", "finding", "endpoint", "result"],
                "source": "saved",
                "kind": "saved",
                "pinned": false,
                "description": "",
                "acts": true,
                "request_budget": 10,
                "asks": [{"name": "token", "default": null}]
            }
        ]))
        .unwrap();
        Menu::from_values(&v)
    }

    #[test]
    fn pinned_and_custom_split_by_the_menu_block() {
        let m = menu();
        assert_eq!(m.pinned_for(Kind::Request).len(), 2);
        assert_eq!(m.custom_for(Kind::Request).len(), 1);
        assert_eq!(m.custom_for(Kind::Request)[0].name, "my-flow");
    }

    #[test]
    fn a_target_builds_a_detached_run_spec() {
        let flow = Target::Flow(7).spec("inspect-jwt");
        assert_eq!(flow["flow"], 7);
        assert_eq!(flow["workflow"], "inspect-jwt");
        assert_eq!(flow["detach"], true);

        let finding = Target::Finding(3).spec("test-authorization");
        assert_eq!(finding["finding"], 3);

        let endpoint = Target::Endpoint("https://h/x".into()).spec("inspect-jwt");
        assert_eq!(endpoint["url"], "https://h/x");

        let result = Target::Result { job: 5, seq: 2 }.spec("my-flow");
        assert_eq!(result["result"]["job"], 5);
        assert_eq!(result["result"]["seq"], 2);
    }

    #[test]
    fn an_entry_tooltip_names_its_budget() {
        let m = menu();
        let active = m
            .entries
            .iter()
            .find(|e| e.name == "test-authorization")
            .unwrap();
        assert!(active.hover().contains("up to 2"));
        let passive = m.entries.iter().find(|e| e.name == "inspect-jwt").unwrap();
        assert!(passive.hover().contains("Passive"));
        let custom = m.entries.iter().find(|e| e.name == "my-flow").unwrap();
        assert!(custom.hover().contains("token"));
    }
}
