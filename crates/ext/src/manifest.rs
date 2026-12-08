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
    /// What it implements (`passive-check`, `payload-generator`).
    pub provides: Vec<String>,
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
                    "unknown capability {c:?}; this host offers log and storage"
                )));
            }
        }
        if self.provides.is_empty() {
            return Err(Error::invalid(
                "provides: name at least one of passive-check, payload-generator",
            ));
        }
        for p in &self.provides {
            if Export::parse(p).is_none() {
                return Err(Error::invalid(format!(
                    "provides {p:?}: use passive-check or payload-generator"
                )));
            }
        }
        Ok(())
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
}
