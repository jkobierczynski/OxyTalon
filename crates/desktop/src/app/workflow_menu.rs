//! The "Run workflow ▸" right-click submenu, shared by every surface that
//! offers it (a request in History, a finding, an endpoint in the Site map
//! or the API view, a Fuzzer result). The daemon's menu catalogue
//! ([`crate::client::WorkflowReply::Menu`]) is parsed once into [`Menu`];
//! each surface calls [`Menu::submenu`] with the [`Target`] it represents
//! and dispatches the returned [`Pick`].
//!
//! Window-free: the drawing takes only an `egui::Ui` and returns a pick,
//! so it is unit-tested without a daemon.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::keymap::{Keymap, WORKFLOW};

/// The folder all un-pinned (custom) workflows nest under, so they never
/// clutter the top level or collide with a pinned folder of the same name.
const CUSTOM_FOLDER: &str = "Custom workflows";

/// Split a menu label into its `/`-separated path segments (folders then the
/// leaf text), trimming each and dropping empties. A bare label is one leaf.
pub fn path_segments(label: &str) -> Vec<String> {
    let segs: Vec<String> = label
        .split('/')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        vec![label.trim().to_string()]
    } else {
        segs
    }
}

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

    pub fn applies(&self, target: Kind) -> bool {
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
    pub fn kind(&self) -> Kind {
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
    /// Open the keyboard shortcuts, at the workflows.
    Shortcuts,
}

/// A clickable entry at a node of the menu tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Leaf {
    /// The workflow name (what a pick runs).
    pub name: String,
    /// The leaf text (the last path segment).
    pub text: String,
    /// The full label to report on a pick (so the run panel shows the path).
    pub label: String,
    /// Tooltip.
    pub hover: String,
}

/// A node of the nested "Run workflow" menu: named subfolders (sorted) and the
/// leaves directly under it (in insertion order). Entries sharing a path
/// prefix land in one folder, so a pinned built-in and a saved workflow with
/// the same `menu` path never make two folders of the same name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MenuNode {
    pub folders: BTreeMap<String, MenuNode>,
    pub leaves: Vec<Leaf>,
}

impl MenuNode {
    fn insert(&mut self, segs: &[String], leaf: &Leaf) {
        match segs {
            [] => {}
            [text] => self.leaves.push(Leaf {
                text: text.clone(),
                ..leaf.clone()
            }),
            [folder, rest @ ..] => self
                .folders
                .entry(folder.clone())
                .or_default()
                .insert(rest, leaf),
        }
    }

    /// Whether this node (and its subtree) has nothing to draw.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty() && self.folders.is_empty()
    }
}

impl Menu {
    /// Parse the daemon's `MenuEntry` list.
    pub fn from_values(values: &[Value]) -> Menu {
        Menu {
            entries: values.iter().filter_map(Entry::from_json).collect(),
            loaded: true,
        }
    }

    /// Every entry for `target`, the pinned ones first.
    pub fn for_target(&self, target: &Target) -> impl Iterator<Item = &Entry> {
        let kind = target.kind();
        let mut all = self.pinned_for(kind);
        all.extend(self.custom_for(kind));
        all.into_iter()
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

    /// Build the nested menu tree for a target: every pinned entry nests by
    /// its `menu` label path (so entries sharing a prefix merge into one
    /// folder), and all un-pinned (custom) entries nest under a single
    /// "Custom workflows" folder, drawn last.
    pub fn tree_for(&self, target: Kind) -> MenuNode {
        let mut root = MenuNode::default();
        for e in self.pinned_for(target) {
            let leaf = Leaf {
                name: e.name.clone(),
                text: String::new(),
                label: e.label.clone(),
                hover: e.hover(),
            };
            root.insert(&path_segments(&e.label), &leaf);
        }
        let custom = self.custom_for(target);
        if !custom.is_empty() {
            let bucket = root.folders.entry(CUSTOM_FOLDER.to_string()).or_default();
            for e in custom {
                let leaf = Leaf {
                    name: e.name.clone(),
                    text: String::new(),
                    label: e.label.clone(),
                    hover: e.hover(),
                };
                bucket.insert(&path_segments(&e.label), &leaf);
            }
        }
        root
    }

    /// Draw the "Run workflow ▸" submenu for `target`. Returns a pick when
    /// the person clicks an entry. The caller has already checked the
    /// `workflows` module is on. Entries show their shortcut from `keys`.
    pub fn submenu(&self, ui: &mut egui::Ui, target: Target, keys: &Keymap) -> Option<Pick> {
        let kind = target.kind();
        let mut pick = None;
        ui.menu_button("Run workflow", |ui| {
            if !self.loaded {
                ui.add_enabled(false, egui::Button::new("loading…"));
                return;
            }
            let tree = self.tree_for(kind);
            if tree.is_empty() {
                ui.add_enabled(false, egui::Button::new("no workflows"));
            } else {
                draw_node(ui, &tree, keys, &mut pick);
            }
            ui.separator();
            if ui.button("Open Workflows…").clicked() {
                pick = Some(Pick::Open);
                ui.close();
            }
            if ui
                .button("Set shortcuts…")
                .on_hover_text("Give workflows a key that runs them on what is selected")
                .clicked()
            {
                pick = Some(Pick::Shortcuts);
                ui.close();
            }
        });
        pick
    }
}

/// Draw a node's leaves (in order), then its subfolders sorted by name with
/// the "Custom workflows" folder last. Recurses into each folder as a nested
/// `menu_button`.
fn draw_node(ui: &mut egui::Ui, node: &MenuNode, keys: &Keymap, pick: &mut Option<Pick>) {
    for leaf in &node.leaves {
        let key = keys.label(&format!("{WORKFLOW}{}", leaf.name));
        let button = egui::Button::new(&leaf.text).shortcut_text(key);
        if ui.add(button).on_hover_text(&leaf.hover).clicked() {
            *pick = Some(Pick::Run {
                name: leaf.name.clone(),
                label: leaf.label.clone(),
            });
            ui.close();
        }
    }
    let mut names: Vec<&String> = node.folders.keys().collect();
    // Keep "Custom workflows" last; the rest stay in BTreeMap (sorted) order.
    names.sort_by_key(|n| (n.as_str() == CUSTOM_FOLDER, n.as_str()));
    let mut first_folder = true;
    for name in names {
        if first_folder && !node.leaves.is_empty() {
            ui.separator();
        }
        first_folder = false;
        let child = &node.folders[name];
        ui.menu_button(name, |ui| draw_node(ui, child, keys, pick));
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
    fn a_label_splits_into_path_segments() {
        assert_eq!(path_segments("Inspect JWT"), vec!["Inspect JWT"]);
        assert_eq!(
            path_segments("Recon / DNS lookup"),
            vec!["Recon", "DNS lookup"]
        );
        // Leading, trailing and doubled slashes are dropped.
        assert_eq!(path_segments("/A//B/"), vec!["A", "B"]);
        // A label with no real segment falls back to the trimmed whole (the
        // engine rejects such a label; this is only defensive).
        assert_eq!(path_segments("  "), vec![""]);
    }

    fn pathed_menu() -> Menu {
        let v: Vec<Value> = serde_json::from_value(serde_json::json!([
            // Two pinned entries sharing the "Recon" prefix: one folder.
            {"name": "dns", "label": "Recon/DNS lookup", "on": ["request"],
             "source": "builtin", "kind": "console", "pinned": true,
             "description": "", "acts": true, "request_budget": 1, "asks": []},
            {"name": "mx", "label": "Recon/MX records", "on": ["request"],
             "source": "builtin", "kind": "console", "pinned": true,
             "description": "", "acts": true, "request_budget": 1, "asks": []},
            // A deeper path.
            {"name": "smug", "label": "Infra/HTTP/Smuggling", "on": ["request"],
             "source": "builtin", "kind": "active", "pinned": true,
             "description": "", "acts": true, "request_budget": 9, "asks": []},
            // A pinned bare leaf stays at the top level.
            {"name": "inspect-jwt", "label": "Inspect JWT", "on": ["request"],
             "source": "builtin", "kind": "passive", "pinned": true,
             "description": "", "acts": false, "request_budget": 0, "asks": []},
            // A saved (custom) workflow: bare name, buckets under "Custom workflows".
            {"name": "my-flow", "label": "my-flow", "on": ["request"],
             "source": "saved", "kind": "saved", "pinned": false,
             "description": "", "acts": true, "request_budget": 10, "asks": []}
        ]))
        .unwrap();
        Menu::from_values(&v)
    }

    #[test]
    fn pinned_entries_sharing_a_prefix_merge_into_one_folder() {
        let tree = pathed_menu().tree_for(Kind::Request);
        // Top level: one bare leaf, folders Recon / Infra / Custom workflows.
        assert_eq!(tree.leaves.len(), 1);
        assert_eq!(tree.leaves[0].text, "Inspect JWT");
        assert_eq!(tree.leaves[0].name, "inspect-jwt");
        let recon = tree.folders.get("Recon").expect("one Recon folder");
        let mut leaves: Vec<&str> = recon.leaves.iter().map(|l| l.text.as_str()).collect();
        leaves.sort();
        assert_eq!(leaves, vec!["DNS lookup", "MX records"]);
        // Deep path nests.
        let http = tree
            .folders
            .get("Infra")
            .and_then(|f| f.folders.get("HTTP"))
            .expect("Infra/HTTP");
        assert_eq!(http.leaves[0].text, "Smuggling");
        assert_eq!(http.leaves[0].label, "Infra/HTTP/Smuggling");
    }

    #[test]
    fn custom_entries_nest_under_one_folder_and_never_collide() {
        let tree = pathed_menu().tree_for(Kind::Request);
        let custom = tree
            .folders
            .get(CUSTOM_FOLDER)
            .expect("a Custom workflows folder");
        assert_eq!(custom.leaves.len(), 1);
        assert_eq!(custom.leaves[0].text, "my-flow");
        // There is exactly one top-level folder per name (no duplicate "Recon").
        let recon_count = tree.folders.keys().filter(|k| *k == "Recon").count();
        assert_eq!(recon_count, 1);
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
