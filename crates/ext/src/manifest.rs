//! The extension manifest: who the extension is, which interface version
//! it targets, which capabilities it asks for and what it provides. The
//! component is checked against it at install: it may import only what
//! the manifest asks for and must export what it says it provides.

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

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
    /// Its commands (`[[command]]` tables), when it provides `command`.
    #[serde(default, rename = "command", skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandDef>,
    /// Which proxied messages its traffic hook sees (`[hook]`), when it
    /// provides `traffic-hook`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookDef>,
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
                "provides: name at least one of passive-check, payload-generator, command, traffic-hook",
            ));
        }
        for p in &self.provides {
            if Export::parse(p).is_none() {
                return Err(Error::invalid(format!(
                    "provides {p:?}: use passive-check, payload-generator, command or traffic-hook"
                )));
            }
        }
        self.validate_hook()?;
        self.validate_commands()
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
        Ok(())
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
}
