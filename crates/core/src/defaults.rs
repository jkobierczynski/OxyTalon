//! User-level defaults for new projects (Burp's user settings).
//!
//! One JSON file per user, outside every project, holds proxy settings saved
//! from a project: interception rules, HTTP and WebSocket match-and-replace
//! rules, the listener table, history logging and response modification.
//! `oxytalon init` copies the sections it finds into the new project, which
//! then holds its own copy; changing the file later changes no project.
//!
//! The file is `$OXYTALON_DEFAULTS` when set, else `project-defaults.json`
//! in the same configuration directory the desktop app uses
//! (`%APPDATA%\oxytalon`, `~/Library/Application Support/oxytalon`,
//! `$XDG_CONFIG_HOME/oxytalon` or `~/.config/oxytalon`). It lives where the
//! daemon runs (with a remote project, on the remote host).

use std::path::{Path, PathBuf};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::{RuleSpec, Store, WsRuleSpec};
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::intercept_rules::InterceptRules;
use crate::listeners::ListenerSpec;
use crate::logging::HistoryLogging;
use crate::response_mods::{CATALOGUE, ResponseMods};

/// Overrides the defaults file's path (used by tests and by people who keep
/// several sets).
pub const ENV: &str = "OXYTALON_DEFAULTS";
pub const FILE_NAME: &str = "project-defaults.json";
/// The file is refused when larger.
pub const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Match-and-replace rules (each kind) one defaults file may carry.
pub const MAX_RULES: usize = 1000;
const VERSION: u32 = 1;

/// A part of the proxy settings the file can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Interception,
    MatchReplace,
    WsMatchReplace,
    Listeners,
    Logging,
    ResponseMods,
    Connection,
    /// The findings' suppression rules (`findings.suppress`).
    Suppress,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Interception,
        Section::MatchReplace,
        Section::WsMatchReplace,
        Section::Listeners,
        Section::Logging,
        Section::ResponseMods,
        Section::Connection,
        Section::Suppress,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Section::Interception => "interception",
            Section::MatchReplace => "match_replace",
            Section::WsMatchReplace => "ws_match_replace",
            Section::Listeners => "listeners",
            Section::Logging => "logging",
            Section::ResponseMods => "response_mods",
            Section::Connection => "connection",
            Section::Suppress => "suppress",
        }
    }

    pub fn parse(s: &str) -> Result<Section, Error> {
        Section::ALL
            .into_iter()
            .find(|x| x.as_str() == s.trim())
            .ok_or_else(|| {
                let names: Vec<&str> = Section::ALL.iter().map(|s| s.as_str()).collect();
                Error::invalid(format!(
                    "unknown defaults section {s:?}; use one of {}",
                    names.join(", ")
                ))
            })
    }
}

/// The file. Sections are kept as JSON so that one bad section is skipped
/// on its own; keys this version does not know are kept and not used.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefaultsFile {
    #[serde(default)]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interception: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_replace: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_match_replace: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listeners: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logging: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mods: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress: Option<serde_json::Value>,
    /// What a newer version saved.
    #[serde(flatten)]
    pub newer: std::collections::BTreeMap<String, serde_json::Value>,
}

impl DefaultsFile {
    fn slot(&mut self, s: Section) -> &mut Option<serde_json::Value> {
        match s {
            Section::Interception => &mut self.interception,
            Section::MatchReplace => &mut self.match_replace,
            Section::WsMatchReplace => &mut self.ws_match_replace,
            Section::Listeners => &mut self.listeners,
            Section::Logging => &mut self.logging,
            Section::ResponseMods => &mut self.response_mods,
            Section::Connection => &mut self.connection,
            Section::Suppress => &mut self.suppress,
        }
    }

    fn get(&self, s: Section) -> Option<&serde_json::Value> {
        match s {
            Section::Interception => self.interception.as_ref(),
            Section::MatchReplace => self.match_replace.as_ref(),
            Section::WsMatchReplace => self.ws_match_replace.as_ref(),
            Section::Listeners => self.listeners.as_ref(),
            Section::Logging => self.logging.as_ref(),
            Section::ResponseMods => self.response_mods.as_ref(),
            Section::Connection => self.connection.as_ref(),
            Section::Suppress => self.suppress.as_ref(),
        }
    }

    /// The sections present, in [`Section::ALL`] order.
    pub fn sections(&self) -> Vec<Section> {
        Section::ALL
            .into_iter()
            .filter(|s| self.get(*s).is_some())
            .collect()
    }
}

/// The defaults file's path: `$OXYTALON_DEFAULTS`, else the per-user
/// configuration directory. `None` when neither can be found.
pub fn path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    Some(user_dir()?.join(FILE_NAME))
}

/// OxyTalon's per-user configuration directory; `None` without a home.
pub fn user_dir() -> Option<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let base = if cfg!(windows) {
        var("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("oxytalon"))
}

fn no_path() -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no place for the defaults file: set {ENV} or HOME"),
    )
}

/// Read the file; `None` when it does not exist.
pub fn read(file: &Path) -> Result<Option<DefaultsFile>, Error> {
    let meta = match std::fs::metadata(file) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::internal(format!(
                "cannot read {}: {e}",
                file.display()
            )));
        }
    };
    if meta.len() > MAX_FILE {
        return Err(Error::invalid(format!(
            "{} is larger than {MAX_FILE} bytes",
            file.display()
        )));
    }
    let bytes = std::fs::read(file)
        .map_err(|e| Error::internal(format!("cannot read {}: {e}", file.display())))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| Error::invalid(format!("{} is not a defaults file: {e}", file.display())))
}

/// Write the file whole: a temporary file next to it (owner-only on Unix),
/// then a rename, so a reader never sees half of it.
fn write(file: &Path, d: &DefaultsFile) -> Result<(), Error> {
    let mut bytes = serde_json::to_vec_pretty(d).map_err(|e| Error::internal(e.to_string()))?;
    bytes.push(b'\n');
    write_whole(file, &bytes)
}

/// Write `bytes` to `file` through a temporary file, owner-only on Unix.
pub fn write_whole(file: &Path, bytes: &[u8]) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::internal(format!("cannot write {}: {e}", file.display()));
    if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let tmp = file.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, file).map_err(io)
}

/// The defaults file as a client sees it.
#[derive(Debug, Clone, Serialize)]
pub struct DefaultsView {
    /// Where the file is (or would be).
    pub path: Option<String>,
    pub exists: bool,
    pub sections: Vec<Section>,
    pub saved_ms: Option<i64>,
    /// The file's content (`null` when there is none).
    pub content: serde_json::Value,
    /// What a save or clear changed on the way (risky toggles left off, a
    /// paused recording not carried over).
    pub notes: Vec<String>,
}

fn view(file: Option<&Path>, notes: Vec<String>) -> Result<DefaultsView, Error> {
    let d = match file {
        Some(f) => read(f)?,
        None => None,
    };
    Ok(DefaultsView {
        path: file.map(|f| f.display().to_string()),
        exists: d.is_some(),
        sections: d.as_ref().map(DefaultsFile::sections).unwrap_or_default(),
        saved_ms: d.as_ref().and_then(|d| d.saved_ms),
        content: match &d {
            Some(d) => serde_json::to_value(d).map_err(|e| Error::internal(e.to_string()))?,
            None => serde_json::Value::Null,
        },
        notes,
    })
}

fn sections_or_all(sections: &[Section]) -> Vec<Section> {
    if sections.is_empty() {
        Section::ALL.to_vec()
    } else {
        Section::ALL
            .into_iter()
            .filter(|s| sections.contains(s))
            .collect()
    }
}

fn names(sections: &[Section]) -> Vec<&'static str> {
    sections.iter().map(|s| s.as_str()).collect()
}

impl Engine {
    /// The user's defaults file. A read.
    pub fn project_defaults(&self) -> Result<DefaultsView, Error> {
        view(path().as_deref(), Vec::new())
    }

    /// [`save_project_defaults_at`](Self::save_project_defaults_at) the
    /// user's defaults file ([`path`]).
    pub fn save_project_defaults(
        &self,
        actor: &Origin,
        sections: &[Section],
    ) -> Result<DefaultsView, Error> {
        let file = path().ok_or_else(no_path)?;
        self.save_project_defaults_at(actor, &file, sections)
    }

    /// [`clear_project_defaults_at`](Self::clear_project_defaults_at) the
    /// user's defaults file ([`path`]).
    pub fn clear_project_defaults(
        &self,
        actor: &Origin,
        sections: &[Section],
    ) -> Result<DefaultsView, Error> {
        let file = path().ok_or_else(no_path)?;
        self.clear_project_defaults_at(actor, &file, sections)
    }

    /// Save this project's settings of `sections` (empty: all) as the
    /// defaults for new projects; other sections in the file stay.
    /// Person-only, audited `defaults.save`. A paused recording and risky
    /// response modifications are saved off.
    pub fn save_project_defaults_at(
        &self,
        actor: &Origin,
        file: &Path,
        sections: &[Section],
    ) -> Result<DefaultsView, Error> {
        crate::agent::human_only(actor, "save the defaults for new projects")?;
        let sections = sections_or_all(sections);
        let mut d = read(file)?.unwrap_or_default();
        let mut notes = Vec::new();
        for s in &sections {
            let value = match s {
                Section::Interception => to_json(&self.intercept_rules()?.rules)?,
                Section::MatchReplace => {
                    let rules: Vec<RuleSpec> = self
                        .match_replace_rules()?
                        .into_iter()
                        .map(|r| r.spec)
                        .collect();
                    to_json(&rules)?
                }
                Section::WsMatchReplace => {
                    let rules: Vec<WsRuleSpec> = self
                        .ws_match_replace_rules()?
                        .into_iter()
                        .map(|r| r.spec)
                        .collect();
                    to_json(&rules)?
                }
                Section::Listeners => {
                    let mut l = self.saved_listeners()?;
                    let all = l.len();
                    l.retain(|l| l.person.is_none());
                    if l.len() < all {
                        notes.push("listeners of people of this project are left out".into());
                    }
                    to_json(&l)?
                }
                Section::Logging => {
                    let mut l = self.proxy_logging()?.settings;
                    if l.paused {
                        l.paused = false;
                        notes.push("recording is paused here; new projects start recording".into());
                    }
                    to_json(&l)?
                }
                Section::ResponseMods => {
                    let (m, off) = without_risky(ResponseMods {
                        mods: self.response_mods()?.mods,
                    });
                    if !off.is_empty() {
                        notes.push(format!(
                            "{} saved off: a risky modification is switched on per project",
                            off.join(" and ")
                        ));
                    }
                    to_json(&m)?
                }
                Section::Connection => to_json(&self.proxy_connection()?.settings)?,
                Section::Suppress => to_json(&self.store().suppress_rules()?)?,
            };
            *d.slot(*s) = Some(value);
        }
        d.version = VERSION;
        d.saved_ms = Some(oxytalon_store::now_ms());
        write(file, &d)?;
        self.store().append_audit(
            actor,
            "defaults.save",
            &serde_json::json!({
                "file": file.display().to_string(),
                "sections": names(&sections),
            }),
            "ok",
        )?;
        view(Some(file), notes)
    }

    /// Remove `sections` (empty: the whole file) from the defaults.
    /// Person-only, audited `defaults.clear`.
    pub fn clear_project_defaults_at(
        &self,
        actor: &Origin,
        file: &Path,
        sections: &[Section],
    ) -> Result<DefaultsView, Error> {
        crate::agent::human_only(actor, "clear the defaults for new projects")?;
        if sections.is_empty() {
            match std::fs::remove_file(file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::internal(format!(
                        "cannot remove {}: {e}",
                        file.display()
                    )));
                }
            }
        } else if let Some(mut d) = read(file)? {
            for s in sections {
                *d.slot(*s) = None;
            }
            write(file, &d)?;
        }
        self.store().append_audit(
            actor,
            "defaults.clear",
            &serde_json::json!({
                "file": file.display().to_string(),
                "sections": names(&sections_or_all(sections)),
            }),
            "ok",
        )?;
        view(Some(file), Vec::new())
    }

    /// The defaults file at `file`. A read.
    pub fn project_defaults_at(&self, file: &Path) -> Result<DefaultsView, Error> {
        view(Some(file), Vec::new())
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<serde_json::Value, Error> {
    serde_json::to_value(v).map_err(|e| Error::internal(e.to_string()))
}

/// Risky toggles switched off, and their ids.
fn without_risky(mut m: ResponseMods) -> (ResponseMods, Vec<String>) {
    let mut off = Vec::new();
    for t in &mut m.mods {
        if t.enabled && CATALOGUE.iter().any(|c| c.id == t.id && c.risky) {
            t.enabled = false;
            off.push(t.id.clone());
        }
    }
    (m, off)
}

/// What `init` did with the defaults file.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Applied {
    pub file: Option<String>,
    /// The file was there.
    pub found: bool,
    pub applied: Vec<Section>,
    /// Sections not applied, with why.
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub section: String,
    pub reason: String,
}

/// Copy the defaults file's sections into a new project's store, each
/// checked as its own settings call would check it; a section that fails is
/// skipped and reported, never fatal. Written as `system`, audited
/// `defaults.apply` per section.
pub fn apply(store: &mut Store, file: &Path) -> Applied {
    let mut out = Applied {
        file: Some(file.display().to_string()),
        ..Applied::default()
    };
    let d = match read(file) {
        Ok(Some(d)) => d,
        Ok(None) => return out,
        Err(e) => {
            out.found = true;
            out.skipped.push(Skipped {
                section: "file".into(),
                reason: e.message,
            });
            return out;
        }
    };
    out.found = true;
    for s in d.sections() {
        let v = d.get(s).cloned().unwrap_or_default();
        match apply_one(store, file, s, v) {
            Ok(()) => out.applied.push(s),
            Err(e) => out.skipped.push(Skipped {
                section: s.as_str().into(),
                reason: e.message,
            }),
        }
    }
    out
}

fn parse<T: serde::de::DeserializeOwned>(s: Section, v: serde_json::Value) -> Result<T, Error> {
    serde_json::from_value(v).map_err(|e| Error::invalid(format!("{}: {e}", s.as_str())))
}

fn apply_one(
    store: &mut Store,
    file: &Path,
    s: Section,
    v: serde_json::Value,
) -> Result<(), Error> {
    let actor = Origin::System;
    let args = serde_json::json!({ "section": s.as_str(), "file": file.display().to_string() });
    let set = |store: &mut Store, key: &str, value: serde_json::Value| {
        store.set_setting(&actor, key, &value, "defaults.apply", &args)
    };
    match s {
        Section::Interception => {
            let r: InterceptRules = parse(s, v)?;
            r.compile()?;
            set(store, crate::intercept_rules::SETTING, to_json(&r)?)
        }
        Section::Listeners => {
            let l: Vec<ListenerSpec> = parse(s, v)?;
            crate::listeners::check(&l)?;
            set(store, crate::listeners::SETTING, to_json(&l)?)
        }
        Section::Logging => {
            let mut l: HistoryLogging = parse(s, v)?;
            l.paused = false;
            let l = l.checked()?;
            set(store, crate::logging::SETTING, to_json(&l)?)
        }
        Section::Connection => {
            let c: crate::connection::ConnectionSettings = parse(s, v)?;
            set(store, crate::connection::SETTING, to_json(&c)?)
        }
        Section::Suppress => {
            let rules: Vec<oxytalon_store::SuppressRule> = parse(s, v)?;
            store.set_suppress_rules(&actor, rules)?;
            store.append_audit(&actor, "defaults.apply", &args, "ok")
        }
        Section::ResponseMods => {
            let m: ResponseMods = parse(s, v)?;
            let (m, _) = without_risky(m.checked()?);
            set(store, crate::response_mods::SETTING, to_json(&m)?)
        }
        Section::MatchReplace => {
            let mut rules: Vec<RuleSpec> = parse(s, v)?;
            if rules.len() > MAX_RULES {
                return Err(Error::invalid(format!("more than {MAX_RULES} rules")));
            }
            // All checked before any is added.
            for r in &mut rules {
                r.validate()?;
                crate::hooks::check_rule(r)?;
            }
            for r in rules {
                store.add_match_replace_rule(&actor, r)?;
            }
            store.append_audit(&actor, "defaults.apply", &args, "ok")
        }
        Section::WsMatchReplace => {
            let mut rules: Vec<WsRuleSpec> = parse(s, v)?;
            if rules.len() > MAX_RULES {
                return Err(Error::invalid(format!("more than {MAX_RULES} rules")));
            }
            for r in &mut rules {
                r.validate()?;
                crate::hooks::check_ws_rule(r)?;
            }
            for r in rules {
                store.add_ws_match_replace_rule(&actor, r)?;
            }
            store.append_audit(&actor, "defaults.apply", &args, "ok")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_parse_by_name() {
        for s in Section::ALL {
            assert_eq!(Section::parse(s.as_str()).unwrap(), s);
        }
        assert!(Section::parse("scope").is_err());
    }

    #[test]
    fn the_file_round_trips_and_keeps_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sub").join(FILE_NAME);
        assert!(read(&f).unwrap().is_none());
        let d = DefaultsFile {
            version: 1,
            logging: Some(serde_json::json!({ "record_refused": false })),
            ..DefaultsFile::default()
        };
        write(&f, &d).unwrap();
        let back = read(&f).unwrap().unwrap();
        assert_eq!(back.sections(), vec![Section::Logging]);
        std::fs::write(&f, r#"{"version":9,"later":{"x":1},"listeners":[]}"#).unwrap();
        assert_eq!(
            read(&f).unwrap().unwrap().sections(),
            vec![Section::Listeners]
        );
        // A newer version's section is not lost by a save of this one.
        let newer = read(&f).unwrap().unwrap();
        write(&f, &newer).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("later"), "{text}");
        std::fs::write(&f, "not json").unwrap();
        assert!(read(&f).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write(&f, &d).unwrap();
            let mode = std::fs::metadata(&f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn risky_toggles_never_travel() {
        let mut m = ResponseMods::default();
        for t in &mut m.mods {
            t.enabled = true;
        }
        let (m, off) = without_risky(m);
        assert_eq!(
            off,
            vec!["remove-js".to_string(), "remove-secure".to_string()]
        );
        assert!(m.mods.iter().filter(|t| t.enabled).count() >= 6);
    }
}
