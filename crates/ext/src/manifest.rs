//! The extension manifest: who the extension is, which interface version
//! it targets, which capabilities it asks for and what it provides. The
//! component is checked against it at install: it may import only what
//! the manifest asks for and must export what it says it provides.

use oxytalon_market::Requires;
use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::setting::{MAX_SETTINGS, SettingDef};
use crate::{Capability, Export};

/// The file name of a manifest in a bundle directory.
pub const MANIFEST_FILE: &str = "oxytalon-extension.toml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Stable id: lowercase letters, digits and `-`, 2 to 40 characters,
    /// starting with a letter.
    pub id: String,
    pub name: String,
    /// The extension's own version (any string; semver suggested).
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// The interface version: `0.1`.
    pub api: String,
    /// The component file in the bundle directory.
    pub component: String,
    /// Capabilities it asks for (`log`, `storage`).
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// What it implements (`passive-check`, `payload-generator`,
    /// `command`).
    pub provides: Vec<String>,
    /// What a marketplace lists it under, such as `auth` or `api`: at most
    /// 5, lowercase letters, digits and `-`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// What must be there for it to run (`[requires]`): `oxytalon` (the
    /// oldest version), `modules` and `[requires.extensions]`.
    #[serde(default, skip_serializing_if = "Requires::is_empty")]
    pub requires: Requires,
    /// Its commands (`[[command]]` tables), when it provides `command`.
    #[serde(default, rename = "command", skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandDef>,
    /// Which proxied messages its traffic hook sees (`[hook]`), when it
    /// provides `traffic-hook`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookDef>,
    /// Its active-scanner rules (`[[rule]]` tables), when it provides
    /// `active-rule`.
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleDef>,
    /// Its views (`[[view]]` tables), when it provides `ui`.
    #[serde(default, rename = "view", skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<ViewDef>,
    /// Its context actions (`[[action]]` tables): menu entries on a flow, a
    /// finding or a site-map node that run one of its commands. Needs
    /// `command` in `provides`.
    #[serde(default, rename = "action", skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionDef>,
    /// Its Decoder transforms (`[[transform]]` tables): a byte-to-byte step
    /// the Decoder can offer, backed by one of its commands. Needs
    /// `command` in `provides`.
    #[serde(default, rename = "transform", skip_serializing_if = "Vec::is_empty")]
    pub transforms: Vec<TransformDef>,
    /// Its History columns (`[[column]]` tables): an extra column in the
    /// flow table, filled per row by one of its (read) commands. Needs
    /// `command` in `provides`.
    #[serde(default, rename = "column", skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<ColumnDef>,
    /// Its status-bar items (`[[status]]` tables): a small readout in the
    /// status bar, filled by one of its (read) commands. Needs `command`
    /// in `provides`.
    #[serde(default, rename = "status", skip_serializing_if = "Vec::is_empty")]
    pub statuses: Vec<StatusDef>,
    /// Its settings (`[[setting]]` tables): clients draw the form, and the
    /// extension reads the values through the `settings` import.
    #[serde(default, rename = "setting", skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<SettingDef>,
    /// Its payload groups (`[[payloads]]` tables): named payload lists that
    /// show up in the Fuzzer's payload sources and the "Insert payload"
    /// menu, each backed by the extension's `payload-generator` export run
    /// with the group's `params`. Needs `payload-generator` in `provides`.
    #[serde(default, rename = "payloads", skip_serializing_if = "Vec::is_empty")]
    pub payloads: Vec<PayloadDef>,
}

/// Most payload groups one extension may declare.
pub const MAX_PAYLOAD_GROUPS: usize = 32;

/// One payload group (`[[payloads]]`). Its id is `ext:<extension>/<name>`.
/// Clients fill it by running the extension's `payload-generator` with
/// `params` (JSON text). A generator that takes no options still lists as
/// one group named for the extension with `params = "{}"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// A short human title.
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// The JSON passed to the generator for this group (`{}` by default).
    #[serde(default)]
    pub params: String,
    /// Most payloads to take from the generator for this group (0 means the
    /// host default).
    #[serde(default)]
    pub max: u32,
}

/// Most views one extension may declare.
pub const MAX_VIEWS: usize = 16;

/// Where a view is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewKind {
    /// A tab of its own in the main tab bar.
    Tool,
    /// A tab next to Raw and Hex on a flow (History, Replay), shown when
    /// the view's `when` matches the flow.
    Message,
    /// A tab on the Findings detail, shown when the view's `when` (a glob
    /// over the finding's check id) matches the finding; without one, on
    /// every finding.
    Finding,
    /// A configuration page for the extension itself, shown in the
    /// extension's row of the Project view (not the main tab bar). Takes no
    /// flow or finding and no `when`; the extension persists its settings
    /// through its own `storage` and a command run from a button.
    Settings,
}

impl ViewKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ViewKind::Tool => "tool",
            ViewKind::Message => "message",
            ViewKind::Finding => "finding",
            ViewKind::Settings => "settings",
        }
    }
}

/// One view (`[[view]]`). Its registry id is `ext:<extension>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The tab's title.
    pub title: String,
    pub kind: ViewKind,
    #[serde(default)]
    pub description: String,
    /// For a message view: a flow query the flow must match (the engine
    /// checks it). For a finding view: a glob over the finding's check id
    /// (e.g. `ext:jwt`, `active/*`). Without one the tab shows on every
    /// flow or finding. Not allowed on a tool or settings view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

/// Most context actions one extension may declare.
pub const MAX_ACTIONS: usize = 16;

/// What a context action applies to. The target decides the shape of the
/// params the command is run with: `flows` → `{"flows": [id, …]}`,
/// `finding` → `{"finding": id}`, `site-node` → `{"node": {host, path,
/// query}}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionTarget {
    /// One or more flows (History and the other flow lists).
    Flows,
    /// A finding (the Findings detail).
    Finding,
    /// A site-map node (a host or path prefix).
    SiteNode,
}

impl ActionTarget {
    /// The registry's target string (matches `oxytalon_core`'s
    /// `ActionTarget::as_str`), so clients key menus on it.
    pub fn as_str(self) -> &'static str {
        match self {
            ActionTarget::Flows => "flows",
            ActionTarget::Finding => "finding",
            ActionTarget::SiteNode => "site_node",
        }
    }
}

/// One context action (`[[action]]`). Its id is `ext:<extension>/<name>`;
/// triggering it runs the named command with the target in its params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The menu entry's label.
    pub title: String,
    /// The command (a `[[command]]` name) this action runs.
    pub command: String,
    pub target: ActionTarget,
    #[serde(default)]
    pub description: String,
}

/// Most Decoder transforms one extension may declare.
pub const MAX_TRANSFORMS: usize = 16;

/// One Decoder transform (`[[transform]]`). Its id is
/// `ext:<extension>/<name>`. The Decoder runs it by calling the named
/// command with `{"input": "<base64 of the step's input bytes>"}`; the
/// command returns `{"output": "<base64>"}` (bytes) or `{"text": "<utf-8>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The step's label in the Decoder menu.
    pub title: String,
    /// The command (a `[[command]]` name) this transform runs.
    pub command: String,
    #[serde(default)]
    pub description: String,
}

/// Most History columns one extension may declare.
pub const MAX_COLUMNS: usize = 8;

/// One History column (`[[column]]`). Its id is `ext:<extension>/<name>`.
/// Clients fill each visible flow by running the named command with the
/// flow in its params (`{"flow": {id, method, url, status, request,
/// response}}`, bodies decoded and cut); the command returns
/// `{"text": "<cell text>"}`. The command must be risk `read`: a column
/// is filled without approval as the table scrolls, so it never sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The column header.
    pub title: String,
    /// The command (a `[[command]]` name, risk `read`) that fills a cell.
    pub command: String,
    #[serde(default)]
    pub description: String,
}

/// Most status-bar items one extension may declare.
pub const MAX_STATUS: usize = 8;

/// One status-bar item (`[[status]]`). Its id is `ext:<extension>/<name>`.
/// Clients fill it by running the named command with no arguments (`{}`);
/// the command returns `{"text": "<readout>"}`. The command must be risk
/// `read`: a status item is refreshed without approval, so it never sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// A short label shown with the readout.
    pub title: String,
    /// The command (a `[[command]]` name, risk `read`) that fills it.
    pub command: String,
    #[serde(default)]
    pub description: String,
}

/// Most active rules one extension may declare.
pub const MAX_RULES: usize = 32;
/// Most probes one scan call of a rule may send.
pub const MAX_RULE_REQUESTS: u32 = 1000;

/// The active-scanner categories a rule may name.
pub const RULE_CATEGORIES: [&str; 6] = [
    "xss",
    "injection",
    "traversal",
    "disclosure",
    "misconfiguration",
    "other",
];

/// One active-scanner rule (`[[rule]]`). Its findings carry the check id
/// `ext:<extension>/<name>` and this table's title, severity and texts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    /// Lowercase letters, digits and `-`, 1 to 40 characters.
    pub name: String,
    /// The finding's title.
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub solution: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// One of [`RULE_CATEGORIES`] (policies switch rules by category).
    #[serde(default = "other_category")]
    pub category: String,
    /// `param` (once per insertion point, the default), `page` or `host`.
    #[serde(default = "param_scope")]
    pub scope: String,
    /// Whether it may change state or load the target (off unless a scan
    /// opts in to intrusive rules).
    #[serde(default)]
    pub intrusive: bool,
    #[serde(default)]
    pub cwe: u32,
    #[serde(default)]
    pub wasc: u32,
    /// The most probes one scan call sends (1 to 1000); the estimate uses it.
    pub max_requests: u32,
}

fn other_category() -> String {
    "other".into()
}

fn param_scope() -> String {
    "param".into()
}

/// The `[hook]` table: which messages a traffic hook is called for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDef {
    /// `request`, `response` or both (the default).
    #[serde(default = "both_directions")]
    pub directions: Vec<String>,
    /// Whether it needs bodies (they are then buffered, up to 10 MiB).
    #[serde(default)]
    pub body: bool,
    /// A flow query the message must match (the engine checks it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

fn both_directions() -> Vec<String> {
    vec!["request".into(), "response".into()]
}

impl HookDef {
    pub fn requests(&self) -> bool {
        self.directions.iter().any(|d| d == "request")
    }
    pub fn responses(&self) -> bool {
        self.directions.iter().any(|d| d == "response")
    }
}

/// What a command may do, which decides how an agent's call is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Reads only: runs for agents without approval.
    Read,
    /// Changes state (its own storage, the project): approval under `ask`.
    Change,
    /// Sends requests to targets: approval under `ask`, counted against the
    /// budget with `max_sends`.
    Send,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Read => "read",
            Risk::Change => "change",
            Risk::Send => "send",
        }
    }
}

/// Most sends one command run may make.
pub const MAX_SENDS: u32 = 1000;
/// Most commands one extension may declare.
pub const MAX_COMMANDS: usize = 32;

/// One command of an extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandDef {
    /// Lowercase letters, digits, `-` and `_`, 1 to 40 characters.
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub risk: Risk,
    /// For risk `send`: the most requests one run sends (1 to 1000).
    #[serde(default)]
    pub max_sends: u32,
    /// A JSON schema of the parameters, shown to callers (MCP takes it as
    /// the tool's input schema). The extension checks its parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let m: Manifest =
            toml::from_str(text).map_err(|e| Error::invalid(format!("{MANIFEST_FILE}: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    /// A manifest stored as JSON (the store keeps it that way).
    pub fn parse_value(v: &serde_json::Value) -> Result<Self, Error> {
        let m: Manifest = serde_json::from_value(v.clone())
            .map_err(|e| Error::internal(format!("stored manifest: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), Error> {
        let id_ok = (2..=40).contains(&self.id.len())
            && self.id.starts_with(|c: char| c.is_ascii_lowercase())
            && self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !id_ok {
            return Err(Error::invalid(format!(
                "extension id {:?}: use 2 to 40 lowercase letters, digits and '-', starting with a letter",
                self.id
            )));
        }
        for (what, v, max) in [
            ("name", &self.name, 80),
            ("version", &self.version, 40),
            ("description", &self.description, 1000),
        ] {
            if v.chars().count() > max || v.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "{what}: at most {max} characters, no control characters"
                )));
            }
        }
        if self.name.trim().is_empty() || self.version.trim().is_empty() {
            return Err(Error::invalid("name and version are required"));
        }
        if self.api != "0.1" {
            return Err(Error::invalid(format!(
                "api {:?}: this host implements 0.1",
                self.api
            )));
        }
        for c in &self.capabilities {
            if Capability::parse(c).is_none() {
                return Err(Error::invalid(format!(
                    "unknown capability {c:?}; this host offers log, storage, http-send and traffic"
                )));
            }
        }
        if self.provides.is_empty() {
            return Err(Error::invalid(
                "provides: name at least one of passive-check, payload-generator, command, traffic-hook, active-rule, ui",
            ));
        }
        for p in &self.provides {
            if Export::parse(p).is_none() {
                return Err(Error::invalid(format!(
                    "provides {p:?}: use passive-check, payload-generator, command, traffic-hook, active-rule or ui"
                )));
            }
        }
        self.validate_categories()?;
        if let Some(k) = self.requires.unknown.keys().next() {
            return Err(Error::invalid(format!(
                "requires {k:?}: use oxytalon, modules or [requires.extensions]"
            )));
        }
        self.requires.check(&self.id)?;
        self.validate_hook()?;
        self.validate_rules()?;
        self.validate_views()?;
        self.validate_commands()?;
        self.validate_actions()?;
        self.validate_transforms()?;
        self.validate_columns()?;
        self.validate_statuses()?;
        self.validate_payloads()?;
        self.validate_settings()
    }

    fn validate_payloads(&self) -> Result<(), Error> {
        if self.payloads.is_empty() {
            return Ok(());
        }
        if !self.provides().contains(&Export::PayloadGenerator) {
            return Err(Error::invalid(
                "payload groups ([[payloads]]) run the generator, so the manifest must provide payload-generator",
            ));
        }
        if self.payloads.len() > MAX_PAYLOAD_GROUPS {
            return Err(Error::invalid(format!(
                "at most {MAX_PAYLOAD_GROUPS} payload groups"
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for p in &self.payloads {
            Self::check_ui_name("payloads", &p.name)?;
            if !seen.insert(p.name.as_str()) {
                return Err(Error::invalid(format!(
                    "payload group {:?} is named twice",
                    p.name
                )));
            }
            Self::check_ui_text("payloads", &p.name, &p.title, &p.description)?;
            if !p.params.is_empty() && serde_json::from_str::<serde_json::Value>(&p.params).is_err()
            {
                return Err(Error::invalid(format!(
                    "payload group {:?}: params is not valid JSON",
                    p.name
                )));
            }
        }
        Ok(())
    }

    /// The payload group named `name`.
    pub fn payload_group(&self, name: &str) -> Option<&PayloadDef> {
        self.payloads.iter().find(|p| p.name == name)
    }

    fn validate_settings(&self) -> Result<(), Error> {
        if self.settings.len() > MAX_SETTINGS {
            return Err(Error::invalid(format!("at most {MAX_SETTINGS} settings")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.settings {
            Self::check_ui_name("setting", &s.name)?;
            if !seen.insert(s.name.as_str()) {
                return Err(Error::invalid(format!(
                    "setting {:?} is named twice",
                    s.name
                )));
            }
            Self::check_ui_text("setting", &s.name, &s.title, &s.description)?;
            s.validate()?;
        }
        Ok(())
    }

    /// The setting named `name`.
    pub fn setting(&self, name: &str) -> Option<&SettingDef> {
        self.settings.iter().find(|s| s.name == name)
    }

    fn validate_categories(&self) -> Result<(), Error> {
        let ok = |c: &String| {
            c.len() <= 30
                && c.starts_with(|c: char| c.is_ascii_lowercase())
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && self.categories.iter().filter(|o| *o == c).count() == 1
        };
        if self.categories.len() > 5 || !self.categories.iter().all(ok) {
            return Err(Error::invalid(
                "categories: at most 5, each once, of lowercase letters, digits and '-'",
            ));
        }
        Ok(())
    }

    fn validate_columns(&self) -> Result<(), Error> {
        if self.columns.is_empty() {
            return Ok(());
        }
        if !self.provides().contains(&Export::Command) {
            return Err(Error::invalid(
                "History columns ([[column]]) run commands, so the manifest must provide command",
            ));
        }
        if self.columns.len() > MAX_COLUMNS {
            return Err(Error::invalid(format!("at most {MAX_COLUMNS} columns")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &self.columns {
            Self::check_ui_name("column", &c.name)?;
            if !seen.insert(c.name.as_str()) {
                return Err(Error::invalid(format!(
                    "column {:?} is named twice",
                    c.name
                )));
            }
            Self::check_ui_text("column", &c.name, &c.title, &c.description)?;
            self.check_read_command("column", &c.name, &c.command)?;
        }
        Ok(())
    }

    /// The History column named `name`.
    pub fn column(&self, name: &str) -> Option<&ColumnDef> {
        self.columns.iter().find(|c| c.name == name)
    }

    fn validate_statuses(&self) -> Result<(), Error> {
        if self.statuses.is_empty() {
            return Ok(());
        }
        if !self.provides().contains(&Export::Command) {
            return Err(Error::invalid(
                "status items ([[status]]) run commands, so the manifest must provide command",
            ));
        }
        if self.statuses.len() > MAX_STATUS {
            return Err(Error::invalid(format!("at most {MAX_STATUS} status items")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.statuses {
            Self::check_ui_name("status", &s.name)?;
            if !seen.insert(s.name.as_str()) {
                return Err(Error::invalid(format!(
                    "status {:?} is named twice",
                    s.name
                )));
            }
            Self::check_ui_text("status", &s.name, &s.title, &s.description)?;
            self.check_read_command("status", &s.name, &s.command)?;
        }
        Ok(())
    }

    /// The status item named `name`.
    pub fn status_item(&self, name: &str) -> Option<&StatusDef> {
        self.statuses.iter().find(|s| s.name == name)
    }

    /// A UI element name: 1 to 40 lowercase letters, digits and `-`,
    /// starting with a letter.
    fn check_ui_name(what: &str, name: &str) -> Result<(), Error> {
        let ok = (1..=40).contains(&name.len())
            && name.starts_with(|ch: char| ch.is_ascii_lowercase())
            && name
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
        if ok {
            Ok(())
        } else {
            Err(Error::invalid(format!(
                "{what} name {name:?}: 1 to 40 lowercase letters, digits and '-', starting with a letter"
            )))
        }
    }

    /// A required title and an optional description for a UI element.
    fn check_ui_text(what: &str, name: &str, title: &str, description: &str) -> Result<(), Error> {
        for (field, text, max) in [("title", title, 60), ("description", description, 1000)] {
            if text.chars().count() > max || text.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "{what} {name}: {field} at most {max} characters, no control characters"
                )));
            }
        }
        if title.trim().is_empty() {
            return Err(Error::invalid(format!("{what} {name}: title is required")));
        }
        Ok(())
    }

    /// A UI element that fills itself from a command must name a declared
    /// command of risk `read` (it runs without approval).
    fn check_read_command(&self, what: &str, name: &str, command: &str) -> Result<(), Error> {
        match self.command(command) {
            None => Err(Error::invalid(format!(
                "{what} {name}: names command {command:?}, which the manifest does not declare"
            ))),
            Some(c) if c.risk != Risk::Read => Err(Error::invalid(format!(
                "{what} {name}: command {command:?} is risk {}; a {what} is filled automatically, so it must name a read command",
                c.risk.as_str()
            ))),
            Some(_) => Ok(()),
        }
    }

    fn validate_transforms(&self) -> Result<(), Error> {
        if self.transforms.is_empty() {
            return Ok(());
        }
        if !self.provides().contains(&Export::Command) {
            return Err(Error::invalid(
                "Decoder transforms ([[transform]]) run commands, so the manifest must provide command",
            ));
        }
        if self.transforms.len() > MAX_TRANSFORMS {
            return Err(Error::invalid(format!(
                "at most {MAX_TRANSFORMS} transforms"
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for t in &self.transforms {
            let ok = (1..=40).contains(&t.name.len())
                && t.name.starts_with(|ch: char| ch.is_ascii_lowercase())
                && t.name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
            if !ok {
                return Err(Error::invalid(format!(
                    "transform name {:?}: 1 to 40 lowercase letters, digits and '-', starting with a letter",
                    t.name
                )));
            }
            if !seen.insert(t.name.as_str()) {
                return Err(Error::invalid(format!(
                    "transform {:?} is named twice",
                    t.name
                )));
            }
            for (what, text, max) in [
                ("title", &t.title, 60),
                ("description", &t.description, 1000),
            ] {
                if text.chars().count() > max || text.chars().any(char::is_control) {
                    return Err(Error::invalid(format!(
                        "transform {}: {what} at most {max} characters, no control characters",
                        t.name
                    )));
                }
            }
            if t.title.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "transform {}: title is required",
                    t.name
                )));
            }
            if self.command(&t.command).is_none() {
                return Err(Error::invalid(format!(
                    "transform {}: names command {:?}, which the manifest does not declare",
                    t.name, t.command
                )));
            }
        }
        Ok(())
    }

    /// The Decoder transform named `name`.
    pub fn transform(&self, name: &str) -> Option<&TransformDef> {
        self.transforms.iter().find(|t| t.name == name)
    }

    fn validate_actions(&self) -> Result<(), Error> {
        if self.actions.is_empty() {
            return Ok(());
        }
        if !self.provides().contains(&Export::Command) {
            return Err(Error::invalid(
                "context actions ([[action]]) run commands, so the manifest must provide command",
            ));
        }
        if self.actions.len() > MAX_ACTIONS {
            return Err(Error::invalid(format!("at most {MAX_ACTIONS} actions")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for a in &self.actions {
            let ok = (1..=40).contains(&a.name.len())
                && a.name.starts_with(|ch: char| ch.is_ascii_lowercase())
                && a.name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
            if !ok {
                return Err(Error::invalid(format!(
                    "action name {:?}: 1 to 40 lowercase letters, digits and '-', starting with a letter",
                    a.name
                )));
            }
            if !seen.insert(a.name.as_str()) {
                return Err(Error::invalid(format!(
                    "action {:?} is named twice",
                    a.name
                )));
            }
            for (what, text, max) in [
                ("title", &a.title, 60),
                ("description", &a.description, 1000),
            ] {
                if text.chars().count() > max || text.chars().any(char::is_control) {
                    return Err(Error::invalid(format!(
                        "action {}: {what} at most {max} characters, no control characters",
                        a.name
                    )));
                }
            }
            if a.title.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "action {}: title is required",
                    a.name
                )));
            }
            if self.command(&a.command).is_none() {
                return Err(Error::invalid(format!(
                    "action {}: names command {:?}, which the manifest does not declare",
                    a.name, a.command
                )));
            }
        }
        Ok(())
    }

    /// The context action named `name`.
    pub fn action(&self, name: &str) -> Option<&ActionDef> {
        self.actions.iter().find(|a| a.name == name)
    }

    fn validate_rules(&self) -> Result<(), Error> {
        let provides = self.provides().contains(&Export::ActiveRule);
        if provides != !self.rules.is_empty() {
            return Err(Error::invalid(
                "a manifest that provides active-rule names its rules in [[rule]] tables, and only then",
            ));
        }
        let probe = self.capabilities().contains(&Capability::Probe);
        if provides != probe {
            return Err(Error::invalid(
                "active rules need the probe capability, and only they may ask for it",
            ));
        }
        if self.rules.len() > MAX_RULES {
            return Err(Error::invalid(format!("at most {MAX_RULES} rules")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.rules {
            let ok = (1..=40).contains(&r.name.len())
                && r.name.starts_with(|c: char| c.is_ascii_lowercase())
                && r.name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !ok {
                return Err(Error::invalid(format!(
                    "rule name {:?}: 1 to 40 lowercase letters, digits and '-', starting with a letter",
                    r.name
                )));
            }
            if !seen.insert(&r.name) {
                return Err(Error::invalid(format!("rule {:?} is named twice", r.name)));
            }
            for (what, v, max) in [
                ("title", &r.title, 200),
                ("description", &r.description, 4000),
                ("solution", &r.solution, 4000),
            ] {
                if v.chars().count() > max || v.chars().any(|c| c.is_control() && c != '\n') {
                    return Err(Error::invalid(format!(
                        "rule {}: {what} at most {max} characters, no control characters",
                        r.name
                    )));
                }
            }
            if r.title.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "rule {}: a title is required",
                    r.name
                )));
            }
            if !["info", "low", "medium", "high", "critical"].contains(&r.severity.as_str()) {
                return Err(Error::invalid(format!(
                    "rule {}: severity is info, low, medium, high or critical",
                    r.name
                )));
            }
            if !RULE_CATEGORIES.contains(&r.category.as_str()) {
                return Err(Error::invalid(format!(
                    "rule {}: category is one of {}",
                    r.name,
                    RULE_CATEGORIES.join(", ")
                )));
            }
            if !["param", "page", "host"].contains(&r.scope.as_str()) {
                return Err(Error::invalid(format!(
                    "rule {}: scope is param, page or host",
                    r.name
                )));
            }
            if !(1..=MAX_RULE_REQUESTS).contains(&r.max_requests) {
                return Err(Error::invalid(format!(
                    "rule {}: max_requests from 1 to {MAX_RULE_REQUESTS}",
                    r.name
                )));
            }
        }
        Ok(())
    }

    /// The rule named `name`.
    pub fn rule(&self, name: &str) -> Option<&RuleDef> {
        self.rules.iter().find(|r| r.name == name)
    }

    fn validate_hook(&self) -> Result<(), Error> {
        let provides = self.provides().contains(&Export::TrafficHook);
        if provides != self.hook.is_some() {
            return Err(Error::invalid(
                "a manifest that provides traffic-hook has a [hook] table, and only then",
            ));
        }
        if provides && !self.capabilities().contains(&Capability::Traffic) {
            return Err(Error::invalid(
                "a traffic hook needs the traffic capability",
            ));
        }
        if self.capabilities().contains(&Capability::Traffic) && !provides {
            return Err(Error::invalid(
                "the traffic capability is only for an extension that provides traffic-hook",
            ));
        }
        let Some(h) = &self.hook else {
            return Ok(());
        };
        if h.directions.is_empty()
            || h.directions
                .iter()
                .any(|d| d != "request" && d != "response")
        {
            return Err(Error::invalid(
                "[hook] directions: \"request\", \"response\" or both",
            ));
        }
        if let Some(w) = &h.when
            && (w.trim().is_empty() || w.len() > 4096 || w.chars().any(char::is_control))
        {
            return Err(Error::invalid(
                "[hook] when: a flow query of at most 4096 characters",
            ));
        }
        Ok(())
    }

    fn validate_views(&self) -> Result<(), Error> {
        let provides = self.provides().contains(&Export::Ui);
        if provides != !self.views.is_empty() {
            return Err(Error::invalid(
                "a manifest that provides ui names its views in [[view]] tables, and only then",
            ));
        }
        if self.views.len() > MAX_VIEWS {
            return Err(Error::invalid(format!("at most {MAX_VIEWS} views")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for v in &self.views {
            let ok = (1..=40).contains(&v.name.len())
                && v.name.starts_with(|ch: char| ch.is_ascii_lowercase())
                && v.name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
            if !ok {
                return Err(Error::invalid(format!(
                    "view name {:?}: 1 to 40 lowercase letters, digits and '-', starting with a letter",
                    v.name
                )));
            }
            if !seen.insert(v.name.as_str()) {
                return Err(Error::invalid(format!("view {:?} is named twice", v.name)));
            }
            for (what, text, max) in [
                ("title", &v.title, 60),
                ("description", &v.description, 1000),
            ] {
                if text.chars().count() > max || text.chars().any(char::is_control) {
                    return Err(Error::invalid(format!(
                        "view {}: {what} at most {max} characters, no control characters",
                        v.name
                    )));
                }
            }
            if v.title.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "view {}: title is required",
                    v.name
                )));
            }
            if v.when.is_some() && matches!(v.kind, ViewKind::Tool | ViewKind::Settings) {
                return Err(Error::invalid(format!(
                    "view {}: when is only for views of kind message or finding",
                    v.name
                )));
            }
        }
        Ok(())
    }

    /// The view named `name`.
    pub fn view(&self, name: &str) -> Option<&ViewDef> {
        self.views.iter().find(|v| v.name == name)
    }

    fn validate_commands(&self) -> Result<(), Error> {
        let provides = self.provides().contains(&Export::Command);
        if provides != !self.commands.is_empty() {
            return Err(Error::invalid(
                "a manifest that provides command names its commands in [[command]] tables, and only then",
            ));
        }
        if self.commands.len() > MAX_COMMANDS {
            return Err(Error::invalid(format!("at most {MAX_COMMANDS} commands")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &self.commands {
            let ok = (1..=40).contains(&c.name.len())
                && c.name.starts_with(|ch: char| ch.is_ascii_lowercase())
                && c.name.chars().all(|ch| {
                    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_'
                });
            if !ok {
                return Err(Error::invalid(format!(
                    "command name {:?}: 1 to 40 lowercase letters, digits, '-' and '_', starting with a letter",
                    c.name
                )));
            }
            if !seen.insert(c.name.replace('-', "_")) {
                return Err(Error::invalid(format!(
                    "command {:?} is named twice",
                    c.name
                )));
            }
            if c.description.chars().count() > 1000 || c.description.chars().any(char::is_control) {
                return Err(Error::invalid(format!(
                    "command {}: description at most 1000 characters, no control characters",
                    c.name
                )));
            }
            match c.risk {
                Risk::Send => {
                    if !(1..=MAX_SENDS).contains(&c.max_sends) {
                        return Err(Error::invalid(format!(
                            "command {}: risk send needs max_sends from 1 to {MAX_SENDS}",
                            c.name
                        )));
                    }
                    if !self.capabilities().contains(&Capability::HttpSend) {
                        return Err(Error::invalid(format!(
                            "command {}: risk send needs the http-send capability",
                            c.name
                        )));
                    }
                }
                Risk::Read | Risk::Change if c.max_sends != 0 => {
                    return Err(Error::invalid(format!(
                        "command {}: max_sends is only for risk send",
                        c.name
                    )));
                }
                _ => {}
            }
            if let Some(p) = &c.params
                && (!p.is_object() || p.to_string().len() > 16 << 10)
            {
                return Err(Error::invalid(format!(
                    "command {}: params is a JSON schema object of at most 16 KiB",
                    c.name
                )));
            }
        }
        Ok(())
    }

    /// The command named `name`.
    pub fn command(&self, name: &str) -> Option<&CommandDef> {
        self.commands.iter().find(|c| c.name == name)
    }

    pub fn capabilities(&self) -> crate::Grants {
        self.capabilities
            .iter()
            .filter_map(|c| Capability::parse(c))
            .collect()
    }

    pub fn provides(&self) -> std::collections::BTreeSet<Export> {
        self.provides
            .iter()
            .filter_map(|p| Export::parse(p))
            .collect()
    }

    /// The component must import only what the manifest asks for and
    /// export what it says it provides.
    pub fn check_shape(&self, shape: &crate::Shape) -> Result<(), Error> {
        let asked = self.capabilities();
        if let Some(c) = shape.imports.difference(&asked).next() {
            return Err(Error::invalid(format!(
                "the component imports {} but the manifest does not ask for {:?}",
                c.import_name(),
                c.as_str()
            )));
        }
        for p in self.provides() {
            if !shape.exports.contains(&p) {
                return Err(Error::invalid(format!(
                    "the manifest says it provides {} but the component does not export {}",
                    p.as_str(),
                    p.export_name()
                )));
            }
        }
        match (shape.settings, self.settings.is_empty()) {
            (true, true) => Err(Error::invalid(
                "the component reads settings but the manifest declares none ([[setting]])",
            )),
            (false, false) => Err(Error::invalid(format!(
                "the manifest declares settings but the component does not import {}, so filling \
                 them in would do nothing",
                crate::settings_import()
            ))),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
id = "jwt-tools"
name = "JWT tools"
version = "1.0.0"
api = "0.1"
component = "jwt.wasm"
capabilities = ["log"]
provides = ["passive-check"]
"#;

    /// `BASE` with one key's line replaced (or added).
    fn with(key: &str, value: &str) -> String {
        let mut lines: Vec<String> = BASE
            .lines()
            .filter(|l| !l.starts_with(&format!("{key} =")))
            .map(str::to_string)
            .collect();
        lines.push(format!("{key} = {value}"));
        lines.join("\n")
    }

    #[test]
    fn manifests_are_checked() {
        let m = Manifest::parse(BASE).unwrap();
        assert_eq!(m.capabilities(), [Capability::Log].into_iter().collect());
        assert_eq!(m.id, "jwt-tools");
        for (k, v) in [
            ("id", r#""Bad_Id""#),
            ("api", r#""0.2""#),
            ("capabilities", r#"["net"]"#),
            ("provides", "[]"),
            ("provides", r#"["traffic-hook"]"#),
            ("capabilities", r#"["traffic"]"#),
            ("name", r#""a\u0007b""#),
        ] {
            assert!(Manifest::parse(&with(k, v)).is_err(), "{k} = {v}");
        }
        assert!(
            Manifest::parse(&with("extra", "1")).is_err(),
            "unknown keys"
        );
        assert!(Manifest::parse("id = ").is_err(), "not TOML");
    }

    #[test]
    fn setting_tables_are_checked() {
        let one = |t: &str| Manifest::parse(&format!("{BASE}\n{t}"));
        let m = one("[[setting]]\nname = \"api-key\"\ntitle = \"API key\"\ntype = \"secret\"");
        assert!(m.unwrap().setting("api-key").unwrap().secret());
        for bad in [
            "[[setting]]\nname = \"API\"\ntitle = \"x\"\ntype = \"text\"",
            "[[setting]]\nname = \"a\"\ntitle = \"\"\ntype = \"text\"",
            "[[setting]]\nname = \"a\"\ntitle = \"x\"\ntype = \"text\"\n\
             [[setting]]\nname = \"a\"\ntitle = \"y\"\ntype = \"text\"",
            "[[setting]]\nname = \"a\"\ntitle = \"x\"\ntype = \"secret\"\ndefault = \"k\"",
        ] {
            assert!(one(bad).is_err(), "{bad}");
        }
        let many: String = (0..=MAX_SETTINGS)
            .map(|i| format!("[[setting]]\nname = \"s{i}\"\ntitle = \"x\"\ntype = \"text\"\n"))
            .collect();
        assert!(one(&many).is_err());
    }

    #[test]
    fn hook_tables_are_checked() {
        let hook = |caps: &str, table: &str| {
            format!(
                "{}\n{table}",
                with("provides", r#"["traffic-hook"]"#).replace(
                    "capabilities = [\"log\"]",
                    &format!("capabilities = {caps}")
                )
            )
        };
        let m = Manifest::parse(&hook(r#"["traffic"]"#, "[hook]\nbody = true")).unwrap();
        let h = m.hook.unwrap();
        assert!(h.requests() && h.responses() && h.body && h.when.is_none());
        let m = Manifest::parse(&hook(
            r#"["traffic"]"#,
            "[hook]\ndirections = [\"response\"]\nwhen = \"host = example.test\"",
        ))
        .unwrap();
        assert!(!m.hook.as_ref().unwrap().requests());
        for (caps, table) in [
            (r#"["log"]"#, "[hook]"),
            (r#"["traffic"]"#, ""),
            (r#"["traffic"]"#, "[hook]\ndirections = []"),
            (r#"["traffic"]"#, "[hook]\ndirections = [\"sideways\"]"),
            (r#"["traffic"]"#, "[hook]\nwhen = \"\""),
            (r#"["traffic"]"#, "[hook]\nextra = 1"),
        ] {
            assert!(
                Manifest::parse(&hook(caps, table)).is_err(),
                "{caps} {table}"
            );
        }
        // A hook table without the export.
        assert!(Manifest::parse(&format!("{BASE}\n[hook]")).is_err());
    }

    #[test]
    fn rule_tables_are_checked() {
        let rules = |caps: &str, table: &str| {
            format!(
                "{}\n{table}",
                with("provides", r#"["active-rule"]"#).replace(
                    "capabilities = [\"log\"]",
                    &format!("capabilities = {caps}")
                )
            )
        };
        let good = "[[rule]]\nname = \"probe-500\"\ntitle = \"Server error on input\"\nseverity = \"medium\"\nmax_requests = 3";
        let m = Manifest::parse(&rules(r#"["probe"]"#, good)).unwrap();
        let r = m.rule("probe-500").unwrap();
        assert_eq!(
            (r.scope.as_str(), r.category.as_str(), r.intrusive),
            ("param", "other", false)
        );
        for (caps, table) in [
            (r#"["log"]"#, good.to_string()),
            (r#"["probe"]"#, String::new()),
            (r#"["probe"]"#, good.replace("medium", "severe")),
            (
                r#"["probe"]"#,
                good.replace("max_requests = 3", "max_requests = 0"),
            ),
            (r#"["probe"]"#, good.replace("probe-500", "Probe_500")),
            (r#"["probe"]"#, format!("{good}\nscope = \"site\"")),
            (r#"["probe"]"#, format!("{good}\ncategory = \"dos\"")),
            (r#"["probe"]"#, format!("{good}\n{good}")),
        ] {
            assert!(
                Manifest::parse(&rules(caps, &table)).is_err(),
                "{caps} {table}"
            );
        }
        // The probe capability without active rules.
        assert!(Manifest::parse(&with("capabilities", r#"["probe"]"#)).is_err());
    }

    #[test]
    fn categories_are_a_few_slugs() {
        let make = |list: &str| with("categories", list);
        let m = Manifest::parse(&make(r#"["auth", "json-web-token"]"#)).unwrap();
        assert_eq!(m.categories, ["auth", "json-web-token"]);
        for bad in [
            r#"["Auth"]"#,
            r#"["a b"]"#,
            r#"[""]"#,
            r#"["a", "a"]"#,
            r#"["a", "b", "c", "d", "e", "f"]"#,
        ] {
            assert!(Manifest::parse(&make(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn column_and_status_tables_are_checked() {
        // A command-providing base with a read and a send command.
        let base = with("provides", r#"["command", "ui"]"#).replace(
            "capabilities = [\"log\"]",
            "capabilities = [\"log\", \"http-send\"]",
        );
        let cmds = "\n[[command]]\nname = \"peek\"\nrisk = \"read\"\n\
                    [[command]]\nname = \"fetch\"\nrisk = \"send\"\nmax_sends = 1";
        // ui provides needs a view too.
        let view = "\n[[view]]\nname = \"v\"\ntitle = \"V\"\nkind = \"tool\"";
        let make = |table: &str| format!("{base}{cmds}{view}{table}");

        let m = Manifest::parse(&make(
            "\n[[column]]\nname = \"alg\"\ntitle = \"Alg\"\ncommand = \"peek\"\n\
             [[status]]\nname = \"count\"\ntitle = \"Tokens\"\ncommand = \"peek\"",
        ))
        .unwrap();
        assert_eq!(m.column("alg").unwrap().title, "Alg");
        assert_eq!(m.status_item("count").unwrap().command, "peek");

        for table in [
            // Unknown command.
            "\n[[column]]\nname = \"alg\"\ntitle = \"Alg\"\ncommand = \"nope\"",
            // A send command: a column must be read.
            "\n[[column]]\nname = \"alg\"\ntitle = \"Alg\"\ncommand = \"fetch\"",
            "\n[[status]]\nname = \"c\"\ntitle = \"C\"\ncommand = \"fetch\"",
            // Bad name.
            "\n[[column]]\nname = \"Alg\"\ntitle = \"Alg\"\ncommand = \"peek\"",
            // Missing title.
            "\n[[column]]\nname = \"alg\"\ntitle = \"\"\ncommand = \"peek\"",
            // Named twice.
            "\n[[column]]\nname = \"alg\"\ntitle = \"A\"\ncommand = \"peek\"\n\
             [[column]]\nname = \"alg\"\ntitle = \"B\"\ncommand = \"peek\"",
            // Unknown key.
            "\n[[column]]\nname = \"alg\"\ntitle = \"A\"\ncommand = \"peek\"\nextra = 1",
        ] {
            assert!(Manifest::parse(&make(table)).is_err(), "{table}");
        }

        // A column without a command provider.
        assert!(
            Manifest::parse(&format!(
                "{BASE}\n[[column]]\nname = \"alg\"\ntitle = \"A\"\ncommand = \"peek\""
            ))
            .is_err()
        );
    }
}
