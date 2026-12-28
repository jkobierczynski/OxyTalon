//! The settings of installed extensions (marketplace X6): what an
//! extension's `[[setting]]` tables ask for, and what a person filled in.
//!
//! Filling them in is person-only and audited. The extension reads its own
//! values, and only those its manifest declares, at the moment it asks, so
//! a change counts from its next call on. A secret goes one way: from the
//! person to the extension. No reply, audit entry or log line holds one,
//! clients only learn whether it is set, and the store deletes it when the
//! extension's publisher changes or the extension is removed.

use std::collections::BTreeMap;

use oxytalon_ext::Manifest;
use oxytalon_ext::setting::SettingDef;
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::extensions::{SettingValue, StoredExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::human_only;
use crate::{Engine, EventKind};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsReq {
    pub id: String,
}

/// Not `Debug`: the values may hold secrets.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSettingsReq {
    pub id: String,
    /// By name; `null` clears one, so that its default counts again.
    pub values: BTreeMap<String, Value>,
    /// The component the person filled the form in for: refused when
    /// another is installed by now. Optional.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// An extension's settings, for a form.
#[derive(Debug, Clone, Serialize)]
pub struct SettingsView {
    pub id: String,
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub settings: Vec<SettingView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SettingView {
    #[serde(flatten)]
    pub def: SettingDef,
    /// A person set it, and what they set still fits the manifest.
    pub set: bool,
    /// What the extension gets: what was set, else the default. Left out
    /// for a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// It asks to be filled in and is not.
    pub needed: bool,
    /// Why a value set earlier does not count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

fn view(def: SettingDef, stored: Option<&SettingValue>) -> SettingView {
    let pair = stored.map(|s| (&s.value, s.secret));
    // A secret was checked when it was filled in and is not read back here.
    let set =
        pair.is_some_and(|(v, secret)| secret == def.secret() && (secret || def.check(v).is_ok()));
    let value = if def.secret() { None } else { def.value(pair) };
    let empty = match &value {
        None if def.secret() => !set,
        None => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(_) => false,
    };
    SettingView {
        set,
        needed: def.required && empty,
        note: (stored.is_some() && !set)
            .then_some("what was set for an earlier version does not fit this one; set it again"),
        value,
        def,
    }
}

impl Engine {
    /// The settings extension `id` declares, with what was filled in.
    /// Secrets are only said to be set.
    pub fn extension_settings(&self, id: &str) -> Result<SettingsView, Error> {
        let x = self.store().extension(id)?;
        self.settings_of(&x)
    }

    pub(crate) fn settings_of(&self, x: &StoredExtension) -> Result<SettingsView, Error> {
        let m = Manifest::parse_value(&x.manifest)?;
        let stored = if m.settings.is_empty() {
            BTreeMap::new()
        } else {
            self.store().extension_settings(&x.id)?
        };
        Ok(SettingsView {
            id: x.id.clone(),
            name: x.name.clone(),
            version: x.version.clone(),
            sha256: x.sha256.clone(),
            settings: m
                .settings
                .into_iter()
                .map(|d| {
                    let s = stored.get(&d.name);
                    view(d, s)
                })
                .collect(),
        })
    }

    /// Fill in settings of an extension (person only): all of them or, when
    /// one is refused, none.
    pub fn set_extension_settings(
        &self,
        actor: &Origin,
        req: SetSettingsReq,
    ) -> Result<SettingsView, Error> {
        human_only(actor, "fill in the settings of extensions")?;
        let x = self.store().extension(&req.id)?;
        let m = Manifest::parse_value(&x.manifest)?;
        if req.values.is_empty() {
            return Err(Error::invalid("name at least one setting"));
        }
        let mut changes = Vec::new();
        for (name, value) in req.values {
            let def = m.setting(&name).ok_or_else(|| {
                let names: Vec<&str> = m.settings.iter().map(|s| s.name.as_str()).collect();
                Error::invalid(if names.is_empty() {
                    format!("{} has no settings", x.id)
                } else {
                    format!(
                        "{} has no setting {name:?}; it has {}",
                        x.id,
                        names.join(", ")
                    )
                })
            })?;
            let value = match value {
                Value::Null => None,
                v => {
                    def.check(&v)?;
                    Some(SettingValue {
                        value: v,
                        secret: def.secret(),
                    })
                }
            };
            changes.push((name, value));
        }
        {
            // Look again under the lock that writes: a secret must not
            // reach a bundle that took this one's place meanwhile.
            let mut store = self.store();
            let now = store.extension(&req.id)?;
            let same = now.sha256 == x.sha256 && now.signer == x.signer;
            if !same || req.sha256.is_some_and(|h| h != now.sha256) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "{} was replaced by version {} meanwhile; look at its settings again",
                        now.id, now.version
                    ),
                ));
            }
            store.set_extension_settings(actor, &x.id, &changes)?;
        }
        self.publish(actor, EventKind::ModulesChanged);
        self.extension_settings(&x.id)
    }
}
