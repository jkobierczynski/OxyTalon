//! WebAssembly extensions in a project (phase 7, M3b).
//!
//! Installing, granting and uninstalling are person-only (the admin role
//! once tokens have roles), audited by the store. Loading and unloading
//! (enable, disable) is a normal action: agents go through
//! [`Engine::perform`]. Every bundle is unsigned until signed bundles
//! exist, so the project's loadable list must allow unsigned bundles
//! (`oxytalon modules loadable --allow-unsigned`) before anything installs
//! or loads; turning that off unloads every extension.
//!
//! A loaded extension runs inside the daemon with the limits of
//! [`oxytalon_ext::Limits`]: its passive check sees each scanned flow's
//! decoded exchange (untrusted bytes) and raises findings with source
//! `extension`; its payload generator feeds the fuzzer. It cannot reach a
//! target, files or the network. A fault (trap, fuel, memory) unloads
//! nothing else: that extension is marked faulted until it is loaded again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use oxytalon_ext::{Capability, Export, Grants, Host, Level, Limits, Manifest, Services};
use oxytalon_model::{Dedup, Error, Evidence, Issue, Location, Origin};
use oxytalon_store::extensions::{ExtensionLogLine, NewExtension, StoredExtension};
use oxytalon_store::{FindingFlow, Store};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::agent::human_only;
use crate::{Engine, EventKind};

/// Largest component a project accepts.
pub const MAX_COMPONENT: usize = 32 << 20;
/// The module-id prefix extensions appear under in the registry.
pub const MODULE_PREFIX: &str = "ext:";

/// The engine's extension state.
#[derive(Default)]
pub struct ExtRuntime {
    host: Option<Host>,
    /// A store connection of the extensions' own (their key-value data
    /// and log), so a slow extension never holds the engine's store.
    data: Option<Arc<Mutex<Store>>>,
    loaded: BTreeMap<String, Arc<Mutex<Live>>>,
    /// Why an enabled extension is not loaded (failed at load).
    failed: BTreeMap<String, String>,
    /// Loaded extensions with a passive check.
    passive: std::collections::BTreeSet<String>,
}

pub struct Live {
    pub ext: oxytalon_ext::Loaded,
    pub provides: std::collections::BTreeSet<Export>,
}

/// An installed extension as clients see it.
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionView {
    #[serde(flatten)]
    pub stored: StoredExtension,
    /// Running now.
    pub loaded: bool,
    /// Why it is enabled but not running, or why it stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault: Option<String>,
    pub missing_grants: Vec<String>,
    pub provides: Vec<String>,
}

/// Services backed by the extensions' store connection.
struct StoreServices {
    ext: String,
    data: Arc<Mutex<Store>>,
}

impl StoreServices {
    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.data.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn level_str(l: Level) -> &'static str {
    match l {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warn",
        Level::Error => "error",
    }
}

impl Services for StoreServices {
    fn log(&mut self, level: Level, message: &str) {
        let ext = self.ext.clone();
        if let Err(e) = self
            .store()
            .extension_log_append(&ext, level_str(level), message)
        {
            tracing::warn!(extension = %ext, error = %e, "extension log write failed");
        }
    }
    fn storage_get(&mut self, key: &str) -> Option<Vec<u8>> {
        let ext = self.ext.clone();
        self.store().extension_kv_get(&ext, key).ok().flatten()
    }
    fn storage_set(&mut self, key: &str, value: &[u8]) -> Result<(), String> {
        let ext = self.ext.clone();
        self.store().extension_kv_set(&ext, key, value)
    }
    fn storage_delete(&mut self, key: &str) {
        let ext = self.ext.clone();
        let _ = self.store().extension_kv_delete(&ext, key);
    }
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn unsigned_refused() -> Error {
    Error::permission_denied(
        "extension bundles are unsigned, and this project does not allow unsigned bundles; \
         the project administrator can allow them (oxytalon modules loadable --allow-unsigned)",
    )
}

impl Engine {
    fn ext_rt(&self) -> std::sync::MutexGuard<'_, ExtRuntime> {
        self.extensions.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn ext_host(&self) -> Result<Host, Error> {
        let mut rt = self.ext_rt();
        if let Some(h) = &rt.host {
            return Ok(h.clone());
        }
        let h = Host::new()?;
        rt.host = Some(h.clone());
        Ok(h)
    }

    fn ext_data(&self) -> Result<Arc<Mutex<Store>>, Error> {
        let mut rt = self.ext_rt();
        if let Some(d) = &rt.data {
            return Ok(d.clone());
        }
        let d = Arc::new(Mutex::new(Store::open(&self.project)?));
        rt.data = Some(d.clone());
        Ok(d)
    }

    fn unsigned_allowed(&self) -> bool {
        self.module_loadable().allow_unsigned
    }

    /// Installed extensions, with whether each runs.
    pub fn extensions(&self) -> Result<Vec<ExtensionView>, Error> {
        let stored = self.store().extensions()?;
        Ok(stored.into_iter().map(|s| self.ext_view(s)).collect())
    }

    pub fn extension(&self, id: &str) -> Result<ExtensionView, Error> {
        let s = self.store().extension(id)?;
        Ok(self.ext_view(s))
    }

    fn ext_view(&self, stored: StoredExtension) -> ExtensionView {
        let rt = self.ext_rt();
        let live = rt.loaded.get(&stored.id).cloned();
        let failed = rt.failed.get(&stored.id).cloned();
        drop(rt);
        let (loaded, fault) = match live {
            Some(l) => {
                let l = l.lock().unwrap_or_else(|p| p.into_inner());
                match l.ext.faulted() {
                    Some(f) => (false, Some(f.to_string())),
                    None => (true, None),
                }
            }
            None => (false, failed),
        };
        let provides = Manifest::parse_value(&stored.manifest)
            .map(|m| m.provides)
            .unwrap_or_default();
        ExtensionView {
            missing_grants: stored.missing_grants(),
            stored,
            loaded,
            fault,
            provides,
        }
    }

    /// Install (or update) an extension from its manifest text and
    /// component bytes. Person only; needs unsigned bundles allowed.
    /// `grant` grants every capability the manifest asks for.
    pub fn install_extension(
        &self,
        actor: &Origin,
        manifest: &str,
        component: Vec<u8>,
        grant: bool,
    ) -> Result<ExtensionView, Error> {
        human_only(actor, "install extensions")?;
        if !self.unsigned_allowed() {
            return Err(unsigned_refused());
        }
        if component.len() > MAX_COMPONENT {
            return Err(Error::invalid(format!(
                "the component is {} bytes; at most {MAX_COMPONENT}",
                component.len()
            )));
        }
        let m = Manifest::parse(manifest)?;
        let host = self.ext_host()?;
        let compiled = host.compile(&component)?;
        let shape = host.shape(&compiled)?;
        m.check_shape(&shape)?;
        let requested: Vec<String> = m.capabilities().iter().map(|c| c.as_str().into()).collect();
        let x = NewExtension {
            id: m.id.clone(),
            name: m.name.clone(),
            version: m.version.clone(),
            description: m.description.clone(),
            manifest: serde_json::to_value(&m).map_err(|e| Error::internal(e.to_string()))?,
            sha256: sha256_hex(&component),
            component,
            granted: if grant { requested.clone() } else { Vec::new() },
            requested,
        };
        let stored = self.store().install_extension(actor, &x)?;
        // An update replaces the running instance (or stops it when it now
        // asks for more than is granted).
        self.unload_extension(&stored.id);
        if stored.enabled {
            self.load_extension(&stored);
        }
        self.publish(actor, EventKind::ModulesChanged);
        self.extension(&stored.id)
    }

    /// Replace an extension's grants. Person only.
    pub fn grant_extension(
        &self,
        actor: &Origin,
        id: &str,
        granted: Vec<String>,
    ) -> Result<ExtensionView, Error> {
        human_only(actor, "grant extension capabilities")?;
        for g in &granted {
            if Capability::parse(g).is_none() {
                return Err(Error::invalid(format!(
                    "unknown capability {g:?}; this host offers log and storage"
                )));
            }
        }
        let stored = self.store().set_extension_grants(actor, id, &granted)?;
        self.unload_extension(id);
        if stored.enabled {
            self.load_extension(&stored);
        }
        self.publish(actor, EventKind::ModulesChanged);
        self.extension(id)
    }

    /// Load (enable) or unload (disable) an extension. Its data is kept.
    /// Agents come through [`Engine::perform`].
    pub fn set_extension_enabled(
        &self,
        actor: &Origin,
        id: &str,
        enabled: bool,
    ) -> Result<ExtensionView, Error> {
        if enabled {
            if !self.unsigned_allowed() {
                return Err(unsigned_refused());
            }
            let stored = self.store().extension(id)?;
            if !stored.missing_grants().is_empty() {
                // The store refuses with the details.
                self.store().set_extension_enabled(actor, id, true)?;
            }
            self.unload_extension(id);
            self.try_load(&stored)?;
            if let Err(e) = self.store().set_extension_enabled(actor, id, true) {
                self.unload_extension(id);
                return Err(e);
            }
        } else {
            self.store().set_extension_enabled(actor, id, false)?;
            self.unload_extension(id);
        }
        self.publish(actor, EventKind::ModulesChanged);
        self.extension(id)
    }

    /// Remove an extension (person only). Its data stays unless `purge`.
    pub fn uninstall_extension(
        &self,
        actor: &Origin,
        id: &str,
        purge: bool,
    ) -> Result<StoredExtension, Error> {
        human_only(actor, "uninstall extensions")?;
        let x = self.store().uninstall_extension(actor, id, purge)?;
        self.unload_extension(id);
        self.ext_rt().failed.remove(id);
        self.publish(actor, EventKind::ModulesChanged);
        Ok(x)
    }

    pub fn extension_log(&self, id: &str, limit: u32) -> Result<Vec<ExtensionLogLine>, Error> {
        self.store().extension(id)?;
        self.store().extension_log(id, limit)
    }

    /// Run a loaded extension's payload generator.
    pub fn extension_generate(&self, id: &str, params: &str) -> Result<Vec<Vec<u8>>, Error> {
        let live = self.ext_rt().loaded.get(id).cloned().ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::Conflict,
                format!("extension {id:?} is not loaded (oxytalon ext enable {id})"),
            )
        })?;
        let mut l = live.lock().unwrap_or_else(|p| p.into_inner());
        if !l.provides.contains(&Export::PayloadGenerator) {
            return Err(Error::invalid(format!("{id} has no payload generator")));
        }
        if params.len() > 64 << 10 {
            return Err(Error::invalid("params are at most 64 KiB"));
        }
        let r = l.ext.generate(params);
        if let Err(e) = &r {
            self.ext_log_line(id, "error", &format!("generate failed: {}", e.message));
        }
        r
    }

    fn ext_log_line(&self, id: &str, level: &str, msg: &str) {
        if let Ok(d) = self.ext_data() {
            let _ = d
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extension_log_append(id, level, msg);
        }
    }

    fn unload_extension(&self, id: &str) {
        let mut rt = self.ext_rt();
        rt.loaded.remove(id);
        rt.failed.remove(id);
        rt.passive.remove(id);
    }

    /// Compile and instantiate `stored` with its grants.
    fn try_load(&self, stored: &StoredExtension) -> Result<(), Error> {
        let m = Manifest::parse_value(&stored.manifest)?;
        let host = self.ext_host()?;
        let bytes = self.store().extension_component(&stored.id)?;
        if sha256_hex(&bytes) != stored.sha256 {
            return Err(Error::internal(format!(
                "{}: the stored component does not match its pinned hash",
                stored.id
            )));
        }
        let compiled = host.compile(&bytes)?;
        let grants: Grants = stored
            .granted
            .iter()
            .filter_map(|g| Capability::parse(g))
            .collect();
        let services = StoreServices {
            ext: stored.id.clone(),
            data: self.ext_data()?,
        };
        let ext = host.load(&compiled, &grants, Limits::default(), Box::new(services))?;
        let live = Live {
            ext,
            provides: m.provides(),
        };
        let mut rt = self.ext_rt();
        rt.failed.remove(&stored.id);
        if live.provides.contains(&Export::PassiveCheck) {
            rt.passive.insert(stored.id.clone());
        }
        rt.loaded
            .insert(stored.id.clone(), Arc::new(Mutex::new(live)));
        Ok(())
    }

    /// Load `stored`, recording why when it fails.
    fn load_extension(&self, stored: &StoredExtension) {
        if let Err(e) = self.try_load(stored) {
            tracing::warn!(extension = %stored.id, error = %e, "extension failed to load");
            self.ext_log_line(
                &stored.id,
                "error",
                &format!("failed to load: {}", e.message),
            );
            self.ext_rt()
                .failed
                .insert(stored.id.clone(), format!("failed to load: {}", e.message));
        }
    }

    /// Load every enabled extension (engine start), or unload them all when
    /// unsigned bundles are not allowed (any more).
    pub(crate) fn sync_extensions(&self) {
        if !self.unsigned_allowed() {
            let mut rt = self.ext_rt();
            rt.loaded.clear();
            rt.failed.clear();
            rt.passive.clear();
            return;
        }
        let stored = match self.store().extensions() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cannot list extensions");
                return;
            }
        };
        for s in stored.iter().filter(|s| s.enabled) {
            let running = self.ext_rt().loaded.contains_key(&s.id);
            if !running {
                self.load_extension(s);
            }
        }
    }

    pub(crate) fn has_extension_checks(&self) -> bool {
        !self.ext_rt().passive.is_empty()
    }

    /// Run the loaded extensions' passive checks on a scanned flow.
    /// Returns (issues raised, new findings).
    pub(crate) fn run_extension_checks(
        &self,
        flow: &FindingFlow<'_>,
        exchange: &oxytalon_ext::Exchange,
    ) -> (u64, u64) {
        let live: Vec<(String, Arc<Mutex<Live>>)> = self
            .ext_rt()
            .loaded
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let (mut raised, mut new) = (0, 0);
        for (id, l) in live {
            let checked = {
                let mut l = l.lock().unwrap_or_else(|p| p.into_inner());
                if !l.provides.contains(&Export::PassiveCheck) || l.ext.faulted().is_some() {
                    continue;
                }
                l.ext.check(exchange)
            };
            let checked = match checked {
                Ok(c) => c,
                Err(e) => {
                    self.ext_log_line(
                        &id,
                        "error",
                        &format!("check on flow {}: {}", flow.id, e.message),
                    );
                    continue;
                }
            };
            if checked.dropped > 0 {
                self.ext_log_line(
                    &id,
                    "warn",
                    &format!(
                        "flow {}: {} issues over the limit dropped",
                        flow.id, checked.dropped
                    ),
                );
            }
            let issues: Vec<Issue> = checked
                .issues
                .iter()
                .map(|i| to_issue(&id, flow.id, i))
                .collect();
            if issues.is_empty() {
                continue;
            }
            raised += issues.len() as u64;
            match self
                .store()
                .record_extension_issues(flow, &issues, &Origin::System)
            {
                Ok(recs) => {
                    for (rec, issue) in recs.iter().zip(&issues) {
                        if rec.new {
                            new += 1;
                        }
                        if rec.new || rec.reopened {
                            self.publish(
                                &Origin::System,
                                EventKind::FindingRaised {
                                    id: rec.finding_id,
                                    check_id: issue.check_id.clone(),
                                    title: crate::cut(issue.title.clone()),
                                    severity: issue.severity.as_str().to_string(),
                                    host: crate::cut(flow.host.to_string()),
                                    flow_id: flow.id,
                                    reopened: rec.reopened,
                                },
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(extension = %id, error = %e, "recording extension findings failed")
                }
            }
        }
        (raised, new)
    }

    /// The registry entries of installed extensions.
    pub(crate) fn extension_modules(&self) -> Vec<crate::modules::ModuleInfo> {
        let Ok(list) = self.extensions() else {
            return Vec::new();
        };
        list.into_iter()
            .map(|x| crate::modules::ModuleInfo {
                id: format!("{MODULE_PREFIX}{}", x.stored.id),
                name: x.stored.name.clone(),
                version: x.stored.version.clone(),
                kind: crate::modules::ModuleKind::Extension,
                description: x.stored.description.clone(),
                enabled: x.loaded,
                loadable: self.unsigned_allowed(),
                views: Vec::new(),
                actions: Vec::new(),
            })
            .collect()
    }
}

fn to_issue(ext: &str, flow_id: i64, i: &oxytalon_ext::Issue) -> Issue {
    use oxytalon_ext::Severity as S;
    use oxytalon_model::{Confidence, Severity};
    let cut = |s: &str, max: usize| -> String {
        let mut end = s.len().min(max);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    };
    let mut excerpt = oxytalon_scan::redact::redact_secrets(&i.evidence).into_owned();
    excerpt = cut(&excerpt, oxytalon_model::EVIDENCE_MAX);
    Issue {
        check_id: format!("{MODULE_PREFIX}{ext}"),
        title: cut(&i.title, 200),
        severity: match i.severity {
            S::Info => Severity::Info,
            S::Low => Severity::Low,
            S::Medium => Severity::Medium,
            S::High => Severity::High,
            S::Critical => Severity::Critical,
        },
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: i
            .param
            .as_deref()
            .map(|p| cut(p, 200))
            .filter(|p| !p.is_empty()),
        description: cut(&i.detail, 8192),
        remediation: String::new(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: Location::ResponseBody,
            start: None,
            end: None,
            excerpt,
        },
        taxonomy: Default::default(),
    }
}
