//! WebAssembly extensions in a project (phase 7, M3b).
//!
//! Installing, granting and uninstalling are person-only (the admin role
//! once tokens have roles), audited by the store. Loading and unloading
//! (enable, disable) is a normal action: agents go through
//! [`Engine::perform`]. Who made a bundle decides whether it may install
//! and load at all ([`crate::ext_trust`]): one signed by a publisher this
//! project trusts may, anything else needs the loadable list to allow
//! unsigned bundles (`oxytalon modules loadable --allow-unsigned`).
//!
//! A loaded extension runs inside the daemon with the limits of
//! [`oxytalon_ext::Limits`]: its passive check sees each scanned flow's
//! decoded exchange (untrusted bytes) and raises findings with source
//! `extension`; its payload generator feeds the fuzzer. It cannot reach a
//! target, files or the network outside a command. A fault (trap, fuel,
//! memory) unloads nothing else: that extension is marked faulted until it
//! is loaded again.
//!
//! Commands (M4a) are the extension's own tools, named in its manifest
//! with a risk class. Every run is audited (`extension.command`) and, for
//! agents, goes through [`Engine::perform`]: `read` runs directly, `change`
//! and `send` follow the approval policy, and `send` counts `max_sends`
//! against the agent's budget. Only a `send` command can reach a target:
//! each send goes through the connector (scope on the resolved address, as
//! for replay) and is recorded as a flow of component `ext:<id>` with the
//! caller as origin.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use oxytalon_ext::manifest::Risk;
use oxytalon_ext::setting::SettingDef;
use oxytalon_ext::{
    Capability, Export, Grants, Host, HttpResponse, Level, Limits, Manifest, Sender, Services,
};
use oxytalon_model::{Dedup, Error, Evidence, Issue, Location, Origin};
use oxytalon_store::extensions::{ExtensionLogLine, NewExtension, SignedBundle, StoredExtension};
use oxytalon_store::{FindingFlow, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::agent::human_only;
use crate::agent_tokens::may_move;
use crate::ext_hooks::{HookCfg, HookSlot, ServicesFn};
use crate::ext_install::requires_of;
use crate::ext_rules::{ExtActiveRule, RuleSlot};
use crate::ext_settings::SettingView;
use crate::ext_trust::{Bundle, InstallOptions, SignatureView, Trust};
use crate::replay::{ReplaySource, target_of};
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
    /// Loaded traffic hooks, in the order they run.
    hooks: BTreeMap<String, Arc<HookSlot>>,
    /// Loaded active rules: the instance, the component's SHA-256 and the
    /// rule tables.
    rules: BTreeMap<String, (Arc<RuleSlot>, String, Vec<oxytalon_ext::manifest::RuleDef>)>,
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
    pub commands: Vec<oxytalon_ext::manifest::CommandDef>,
    /// Its `[hook]` table, when it provides a traffic hook.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook: Option<oxytalon_ext::manifest::HookDef>,
    /// Its active rules (`[[rule]]` tables).
    pub rules: Vec<oxytalon_ext::manifest::RuleDef>,
    /// Why its traffic hook is suspended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_suspended: Option<String>,
    /// Its views (`[[view]]` tables).
    pub views: Vec<oxytalon_ext::manifest::ViewDef>,
    /// Its context actions (`[[action]]` tables).
    pub actions: Vec<oxytalon_ext::manifest::ActionDef>,
    /// Its Decoder transforms (`[[transform]]` tables).
    pub transforms: Vec<oxytalon_ext::manifest::TransformDef>,
    /// Its History columns (`[[column]]` tables).
    pub columns: Vec<oxytalon_ext::manifest::ColumnDef>,
    /// Its status-bar items (`[[status]]` tables).
    pub statuses: Vec<oxytalon_ext::manifest::StatusDef>,
    /// Its payload groups (`[[payloads]]` tables).
    pub payloads: Vec<oxytalon_ext::manifest::PayloadDef>,
    /// Who signed it; `None` for an unsigned bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureView>,
    /// Why this project does not let it run, whatever its switch says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// What it needs to be there.
    pub requires: oxytalon_market::Requires,
    /// The names of its settings (`[[setting]]` tables);
    /// [`Engine::extension_settings`] has the rest.
    pub settings: Vec<String>,
    /// Those it asks to be filled in and that are not.
    pub settings_needed: Vec<String>,
}

impl ExtensionView {
    /// An extension that was just removed.
    pub fn removed(stored: StoredExtension) -> Self {
        Self {
            missing_grants: stored.missing_grants(),
            requires: requires_of(&stored),
            stored,
            loaded: false,
            fault: None,
            provides: Vec::new(),
            commands: Vec::new(),
            hook: None,
            rules: Vec::new(),
            hook_suspended: None,
            views: Vec::new(),
            actions: Vec::new(),
            transforms: Vec::new(),
            columns: Vec::new(),
            statuses: Vec::new(),
            payloads: Vec::new(),
            signature: None,
            blocked: None,
            settings: Vec::new(),
            settings_needed: Vec::new(),
        }
    }
}

/// Services backed by the extensions' store connection.
struct StoreServices {
    ext: String,
    data: Arc<Mutex<Store>>,
    /// Those the loaded component's own manifest declares.
    settings: Arc<Vec<SettingDef>>,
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
    fn setting(&mut self, name: &str) -> Option<String> {
        let def = self.settings.iter().find(|s| s.name == name)?;
        let stored = self
            .store()
            .extension_setting(&self.ext, name)
            .unwrap_or_else(|e| {
                tracing::warn!(extension = %self.ext, error = %e, "extension setting not read");
                None
            });
        def.value(stored.as_ref().map(|s| (&s.value, s.secret)))
            .map(|v| v.to_string())
    }
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Compile a component and check it against its manifest, without running any
/// of it. What a registry's keeper checks is what an install checks.
pub fn check_component(host: &Host, m: &Manifest, component: &[u8]) -> Result<(), Error> {
    if component.len() > MAX_COMPONENT {
        return Err(Error::invalid(format!(
            "the component is {} bytes; at most {MAX_COMPONENT}",
            component.len()
        )));
    }
    let compiled = host.compile(component)?;
    m.check_shape(&host.shape(&compiled)?)?;
    if let Some(h) = &m.hook {
        HookCfg::new(h)?;
    }
    for v in &m.views {
        // A message view's `when` is a flow query (checked here); a
        // finding view's is a check-id glob (any string is valid).
        if v.kind == oxytalon_ext::manifest::ViewKind::Message
            && let Some(w) = &v.when
        {
            oxytalon_store::Query::parse(w)
                .map_err(|e| Error::invalid(format!("view {}: when: {}", v.name, e.message)))?;
        }
    }
    Ok(())
}

impl Engine {
    fn ext_rt(&self) -> std::sync::MutexGuard<'_, ExtRuntime> {
        self.extensions.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn ext_host(&self) -> Result<Host, Error> {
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
        let mut store = Store::open(&self.project)?;
        store.set_vault(self.keys.clone());
        let d = Arc::new(Mutex::new(store));
        rt.data = Some(d.clone());
        Ok(d)
    }

    /// Installed extensions, with whether each runs.
    pub fn extensions(&self) -> Result<Vec<ExtensionView>, Error> {
        let stored = self.store().extensions()?;
        let trust = self.ext_trust();
        let mut blocked = self.ext_blocked(&stored, &trust);
        Ok(stored
            .into_iter()
            .map(|s| {
                let why = blocked.remove(&s.id);
                self.ext_view(s, &trust, why)
            })
            .collect())
    }

    pub fn extension(&self, id: &str) -> Result<ExtensionView, Error> {
        let s = self.store().extension(id)?;
        let why = self.why_blocked(id)?;
        Ok(self.ext_view(s, &self.ext_trust(), why))
    }

    /// Why extension `id` may not run here.
    fn why_blocked(&self, id: &str) -> Result<Option<String>, Error> {
        let all = self.store().extensions()?;
        Ok(self.ext_blocked(&all, &self.ext_trust()).remove(id))
    }

    fn ext_view(
        &self,
        stored: StoredExtension,
        trust: &Trust,
        blocked: Option<String>,
    ) -> ExtensionView {
        let rt = self.ext_rt();
        let live = rt.loaded.get(&stored.id).cloned();
        let failed = rt.failed.get(&stored.id).cloned();
        let hook_suspended = rt.hooks.get(&stored.id).and_then(|h| h.suspended());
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
        let (settings, settings_needed) = self
            .settings_of(&stored)
            .map(|v| {
                let name = |s: &SettingView| s.def.name.clone();
                (
                    v.settings.iter().map(name).collect(),
                    v.settings.iter().filter(|s| s.needed).map(name).collect(),
                )
            })
            .unwrap_or_default();
        let (
            provides,
            commands,
            hook,
            rules,
            views,
            actions,
            transforms,
            columns,
            statuses,
            payloads,
        ) = Manifest::parse_value(&stored.manifest)
            .map(|m| {
                (
                    m.provides,
                    m.commands,
                    m.hook,
                    m.rules,
                    m.views,
                    m.actions,
                    m.transforms,
                    m.columns,
                    m.statuses,
                    m.payloads,
                )
            })
            .unwrap_or_default();
        ExtensionView {
            requires: requires_of(&stored),
            missing_grants: stored.missing_grants(),
            signature: trust.view_stored(&stored),
            blocked,
            stored,
            loaded,
            fault,
            provides,
            commands,
            hook,
            rules,
            hook_suspended,
            views,
            actions,
            transforms,
            columns,
            statuses,
            payloads,
            settings,
            settings_needed,
        }
    }

    /// Install (or update) an unsigned extension from its manifest text and
    /// component bytes; see [`Engine::install_bundle`].
    pub fn install_extension(
        &self,
        actor: &Origin,
        manifest: &str,
        component: Vec<u8>,
        grant: bool,
    ) -> Result<ExtensionView, Error> {
        let opts = InstallOptions {
            grant,
            ..Default::default()
        };
        self.install_bundle(actor, manifest, component, &opts)
    }

    /// Install (or update) an extension from its manifest text, component
    /// bytes and signature. Person only. The signature, when there is one,
    /// is checked before anything else looks at the component, and
    /// [`crate::ext_trust`] decides whether the bundle may be installed.
    pub fn install_bundle(
        &self,
        actor: &Origin,
        manifest: &str,
        component: Vec<u8>,
        opts: &InstallOptions,
    ) -> Result<ExtensionView, Error> {
        human_only(actor, "install extensions")?;
        let b = self.check_bundle(manifest, &component, opts.signature.as_deref())?;
        self.may_install(&b, opts)?;
        self.check_component(&b.manifest, &component)?;
        let m = b.manifest;
        let source = opts.source.clone();
        let requested: Vec<String> = m.capabilities().iter().map(|c| c.as_str().into()).collect();
        let x = NewExtension {
            id: m.id.clone(),
            name: m.name.clone(),
            version: m.version.clone(),
            description: m.description.clone(),
            manifest: serde_json::to_value(&m).map_err(|e| Error::internal(e.to_string()))?,
            sha256: sha256_hex(&component),
            component,
            granted: if opts.grant {
                requested.clone()
            } else {
                Vec::new()
            },
            requested,
            signed: b.signature.map(|s| SignedBundle {
                manifest_text: manifest.into(),
                signature: s.to_text(),
                signer: s.key.to_string(),
            }),
            source,
            rollback: false,
        };
        self.store_install(actor, &x)
    }

    /// Install a bundle the project kept, by the same rules: its signature
    /// is checked over what is stored now.
    pub(crate) fn install_kept(
        &self,
        actor: &Origin,
        x: NewExtension,
        opts: &InstallOptions,
    ) -> Result<ExtensionView, Error> {
        let b = match &x.signed {
            Some(s) => {
                self.check_bundle(&s.manifest_text, &x.component, Some(s.signature.as_str()))?
            }
            None => Bundle {
                manifest: Manifest::parse_value(&x.manifest)?,
                signature: None,
            },
        };
        // The columns must say what the bundle says: they are what runs.
        let m = serde_json::to_value(&b.manifest).map_err(|e| Error::internal(e.to_string()))?;
        let same = m == x.manifest
            && sha256_hex(&x.component) == x.sha256
            && b.manifest.id == x.id
            && b.manifest.version == x.version
            && b.signature.as_ref().map(|s| s.key.to_string())
                == x.signed.as_ref().map(|s| s.signer.clone());
        if !same {
            return Err(Error::permission_denied(format!(
                "{} {}: the version kept was changed in the project; install it again from its \
                 source",
                x.id, x.version
            )));
        }
        self.may_install(&b, opts)?;
        self.check_component(&b.manifest, &x.component)?;
        self.store_install(actor, &x)
    }

    fn store_install(&self, actor: &Origin, x: &NewExtension) -> Result<ExtensionView, Error> {
        let stored = self.store().install_extension(actor, x)?;
        // An update replaces the running instance (or stops it when it now
        // asks for more than is granted).
        self.unload_extension(&stored.id);
        self.sync_extensions();
        self.publish(actor, EventKind::ModulesChanged);
        self.extension(&stored.id)
    }

    /// Compile the component and check it against its manifest.
    pub(crate) fn check_component(&self, m: &Manifest, component: &[u8]) -> Result<(), Error> {
        check_component(&self.ext_host()?, m, component)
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
                    "unknown capability {g:?}; this host offers log, storage, http-send and traffic"
                )));
            }
        }
        self.store().set_extension_grants(actor, id, &granted)?;
        self.unload_extension(id);
        self.sync_extensions();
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
            let stored = self.store().extension(id)?;
            self.ext_trust().gate(&stored)?;
            if let Some(why) = self.why_blocked(id)? {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::Conflict,
                    format!("{id} cannot run: it {why}"),
                ));
            }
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
        self.sync_extensions();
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
        self.sync_extensions();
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

    /// The running instance of `id`.
    pub(crate) fn ext_live(&self, id: &str) -> Result<Arc<Mutex<Live>>, Error> {
        self.ext_rt().loaded.get(id).cloned().ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::Conflict,
                format!("extension {id:?} is not loaded (oxytalon ext enable {id})"),
            )
        })
    }

    pub(crate) fn ext_log_line(&self, id: &str, level: &str, msg: &str) {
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
        rt.hooks.remove(id);
        rt.rules.remove(id);
    }

    /// The built-in active rules, then those of loaded extensions.
    pub(crate) fn all_active_rules(&self) -> Vec<Box<dyn oxytalon_active::ActiveRule>> {
        let mut all = oxytalon_active::all_rules();
        let rt = self.ext_rt();
        for (slot, sha, defs) in rt.rules.values() {
            for d in defs {
                all.push(Box::new(ExtActiveRule::new(slot.clone(), sha, d)));
            }
        }
        all
    }

    /// The loaded traffic hooks, in the order they run.
    pub(crate) fn hook_slots(&self) -> Vec<Arc<HookSlot>> {
        self.ext_rt().hooks.values().cloned().collect()
    }

    /// Compile and instantiate `stored` with its grants.
    fn try_load(&self, stored: &StoredExtension) -> Result<(), Error> {
        self.ext_trust().gate(stored)?;
        let m = Manifest::parse_value(&stored.manifest)?;
        let host = self.ext_host()?;
        let bytes = self.store().extension_component(&stored.id)?;
        if sha256_hex(&bytes) != stored.sha256 {
            return Err(Error::internal(format!(
                "{}: the stored component does not match its pinned hash",
                stored.id
            )));
        }
        self.verify_stored(stored, &m, &bytes)?;
        let compiled = host.compile(&bytes)?;
        let grants: Grants = stored
            .granted
            .iter()
            .filter_map(|g| Capability::parse(g))
            .collect();
        let data = self.ext_data()?;
        let settings = Arc::new(m.settings.clone());
        let services = StoreServices {
            ext: stored.id.clone(),
            data: data.clone(),
            settings: settings.clone(),
        };
        let ext = host.load(&compiled, &grants, Limits::default(), Box::new(services))?;
        let live = Live {
            ext,
            provides: m.provides(),
        };
        // The traffic hook gets an instance of its own, so a slow check or
        // command never holds proxied traffic.
        let hook = match (&m.hook, live.provides.contains(&Export::TrafficHook)) {
            (Some(def), true) => {
                let ext_id = stored.id.clone();
                let settings = settings.clone();
                let services: ServicesFn = Box::new(move || {
                    Box::new(StoreServices {
                        ext: ext_id.clone(),
                        data: data.clone(),
                        settings: settings.clone(),
                    })
                });
                Some(HookSlot::load(
                    &stored.id,
                    HookCfg::new(def)?,
                    host.clone(),
                    compiled.clone(),
                    grants.clone(),
                    services,
                )?)
            }
            _ => None,
        };
        // Active rules get an instance of their own too: a scan's units take
        // turns on it, and checks and commands do not wait for them.
        let rules = if live.provides.contains(&Export::ActiveRule) && !m.rules.is_empty() {
            let ext_id = stored.id.clone();
            let data = self.ext_data()?;
            let services: ServicesFn = Box::new(move || {
                Box::new(StoreServices {
                    ext: ext_id.clone(),
                    data: data.clone(),
                    settings: settings.clone(),
                })
            });
            Some((
                Arc::new(RuleSlot::load(
                    &stored.id,
                    host.clone(),
                    compiled.clone(),
                    grants.clone(),
                    services,
                )?),
                stored.sha256.clone(),
                m.rules.clone(),
            ))
        } else {
            None
        };
        let mut rt = self.ext_rt();
        rt.failed.remove(&stored.id);
        if let Some(r) = rules {
            rt.rules.insert(stored.id.clone(), r);
        }
        if let Some(h) = hook {
            rt.hooks.insert(stored.id.clone(), Arc::new(h));
        }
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

    /// Make the running extensions match the switches and what this project
    /// trusts: at engine start, and whenever an extension, a module, the
    /// loadable list or the trusted publishers change. One that is on and
    /// may not run ([`Engine::ext_blocked`]) stops; its view says why.
    pub(crate) fn sync_extensions(&self) {
        let stored = match self.store().extensions() {
            Ok(s) => s,
            Err(e) => {
                // Without the list nothing says what may run.
                tracing::warn!(error = %e, "cannot list extensions; unloading them");
                self.running_extensions()
                    .iter()
                    .for_each(|id| self.unload_extension(id));
                return;
            }
        };
        let blocked = self.ext_blocked(&stored, &self.ext_trust());
        for s in stored {
            if !s.enabled || blocked.contains_key(&s.id) {
                self.unload_extension(&s.id);
            } else if !self.ext_is_tried(&s.id) {
                self.load_extension(&s);
            }
        }
    }

    /// Whether it runs, or failed to load and would again.
    fn ext_is_tried(&self, id: &str) -> bool {
        let rt = self.ext_rt();
        rt.loaded.contains_key(id) || rt.failed.contains_key(id)
    }

    pub(crate) fn running_extensions(&self) -> Vec<String> {
        self.ext_rt().loaded.keys().cloned().collect()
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
                requires: Vec::new(),
                enabled: x.loaded,
                loadable: x.blocked.is_none(),
                views: x
                    .views
                    .iter()
                    .filter(|v| v.kind == oxytalon_ext::manifest::ViewKind::Tool)
                    .enumerate()
                    .map(|(i, v)| crate::modules::ViewInfo {
                        id: crate::ext_views::view_id(&x.stored.id, &v.name),
                        title: v.title.clone(),
                        hint: v.description.clone(),
                        order: crate::ext_views::VIEW_ORDER + i as u32,
                    })
                    .collect(),
                actions: x
                    .actions
                    .iter()
                    .map(|a| crate::modules::ActionInfo {
                        id: crate::ext_views::view_id(&x.stored.id, &a.name),
                        title: a.title.clone(),
                        target: action_target(a.target),
                        view: None,
                        command: Some(a.command.clone()),
                    })
                    .collect(),
            })
            .collect()
    }
}

/// Map a manifest action target onto the module registry's.
fn action_target(t: oxytalon_ext::manifest::ActionTarget) -> crate::modules::ActionTarget {
    use oxytalon_ext::manifest::ActionTarget as A;
    match t {
        A::Flows => crate::modules::ActionTarget::Flows,
        A::Finding => crate::modules::ActionTarget::Finding,
        A::SiteNode => crate::modules::ActionTarget::SiteNode,
    }
}

/// Largest params text a command takes.
pub const MAX_PARAMS: usize = 64 << 10;

/// A command run asked for: which extension and command, with what. When
/// an agent's run is held for approval, `resolved` fixes the risk and the
/// component it was approved for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtCommandSpec {
    pub id: String,
    pub command: String,
    /// JSON text.
    pub params: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<ResolvedCommand>,
    /// A person decided on this run (see
    /// [`crate::workflows::WorkflowRunSpec::tokens_approved`]).
    #[serde(skip)]
    pub tokens_approved: bool,
    /// The hosts whose answers the parameters were made from, when a
    /// workflow step gives them.
    #[serde(skip)]
    pub origins: std::collections::BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedCommand {
    pub risk: Risk,
    pub max_sends: u32,
    /// The component's SHA-256 at the time: an update in between refuses
    /// the approved run.
    pub sha256: String,
}

impl ExtCommandSpec {
    pub fn risk(&self) -> Option<Risk> {
        self.resolved.as_ref().map(|r| r.risk)
    }
}

/// What a command run did.
#[derive(Debug, Clone, Serialize)]
pub struct CommandRun {
    pub extension: String,
    pub command: String,
    pub risk: String,
    /// Its output (JSON text) when it succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// The error it reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Sends it tried, refused ones included.
    pub sends: u32,
    /// The flows its sends recorded.
    pub flow_ids: Vec<i64>,
}

/// A command's sends: replay's path through the connector, recorded as
/// flows of component `ext:<id>` with the caller as origin.
struct EngineSender {
    engine: Arc<Engine>,
    handle: tokio::runtime::Handle,
    actor: Origin,
    ext: String,
    command: String,
    tokens_approved: bool,
    /// Of the parameters, and of every answer it got: it keeps them.
    origins: std::collections::BTreeSet<String>,
    /// The workflow run (a job) this command is a step of.
    job: Option<i64>,
    flows: Arc<Mutex<Vec<i64>>>,
}

/// Largest decoded body handed back to an extension.
const MAX_BODY: usize = 1 << 20;

impl Sender for EngineSender {
    fn send(&mut self, url: &str, raw: &[u8]) -> Result<HttpResponse, String> {
        if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
            return Err("agents are stopped (kill switch)".into());
        }
        if raw.is_empty() {
            return Err("the request is empty".into());
        }
        let (target, _, _, _) = self
            .engine
            .replay_source(ReplaySource::Raw {
                url: url.to_string(),
                request: raw.to_vec(),
                sni: None,
                http_version: None,
            })
            .map_err(|e| e.message)?;
        if !self.tokens_approved {
            self.engine
                .may_carry(&self.actor, &target.host, raw)
                .and_then(|()| may_move(&self.actor, &self.origins, &[&target.host]))
                .map_err(|why| format!("{why} (a person can run this command)"))?;
        }
        self.origins.insert(target.host.to_ascii_lowercase());
        let opts = oxytalon_replay::SendOptions::new(self.actor.clone());
        let engine = self.engine.clone();
        let raw = raw.to_vec();
        let sent = self
            .handle
            .block_on(async move {
                oxytalon_replay::send(engine.connector(), &target_of(&target), &raw, &opts).await
            })
            .map_err(|e| e.message)?;
        if let Some(r) = &sent.refusal {
            return Err(r.message.clone());
        }
        let source = oxytalon_store::FlowSource {
            job_id: self.job,
            ..oxytalon_store::FlowSource::new(&format!("{MODULE_PREFIX}{}", self.ext))
                .test(Some(&self.command))
        };
        let flow_id = self
            .engine
            .store_flow_as(&sent.flow, source)
            .map_err(|e| e.message)?;
        self.flows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(flow_id);
        if let Some(e) = &sent.flow.error {
            return Err(format!("flow {flow_id}: {e}"));
        }
        let Some(r) = &sent.flow.response else {
            return Err(format!("flow {flow_id}: no response"));
        };
        let mut body = oxytalon_http::decode_message(
            &r.head,
            &r.body,
            r.body_truncated,
            &self.engine.decode_limits(),
        )
        .body;
        body.truncate(MAX_BODY);
        Ok(HttpResponse {
            status: sent.flow.status.unwrap_or(0),
            head: r.head.clone(),
            body,
            flow_id,
        })
    }
}

impl Engine {
    /// Find the command and fix its risk and component (for approval and
    /// for the budget). Checks the params.
    pub(crate) fn resolve_ext_command(&self, spec: &mut ExtCommandSpec) -> Result<(), Error> {
        if spec.params.len() > MAX_PARAMS {
            return Err(Error::invalid(format!(
                "params are at most {MAX_PARAMS} bytes"
            )));
        }
        if spec.params.trim().is_empty() {
            spec.params = "{}".into();
        }
        serde_json::from_str::<serde_json::Value>(&spec.params)
            .map_err(|e| Error::invalid(format!("params are JSON text: {e}")))?;
        let stored = self.store().extension(&spec.id)?;
        let m = Manifest::parse_value(&stored.manifest)?;
        let def = m.command(&spec.command).ok_or_else(|| {
            let names: Vec<&str> = m.commands.iter().map(|c| c.name.as_str()).collect();
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!(
                    "extension {:?} has no command {:?} (it has: {})",
                    spec.id,
                    spec.command,
                    if names.is_empty() {
                        "none".to_string()
                    } else {
                        names.join(", ")
                    }
                ),
            )
        })?;
        let now = ResolvedCommand {
            risk: def.risk,
            max_sends: def.max_sends,
            sha256: stored.sha256.clone(),
        };
        match &spec.resolved {
            Some(r) if r.sha256 != now.sha256 => Err(Error::new(
                oxytalon_model::ErrorCode::Conflict,
                format!(
                    "extension {:?} was updated since this run was planned; ask again",
                    spec.id
                ),
            )),
            Some(_) => Ok(()),
            None => {
                spec.resolved = Some(now);
                Ok(())
            }
        }
    }

    /// Run an extension command as `actor`. Agents come through
    /// [`Engine::perform`] (the API always does). Blocks while it runs.
    pub fn run_extension_command(
        self: &Arc<Self>,
        actor: &Origin,
        spec: ExtCommandSpec,
    ) -> Result<CommandRun, Error> {
        self.run_extension_command_in(actor, spec, None)
    }

    /// [`run_extension_command`](Self::run_extension_command) as a step of a
    /// job: its requests name that job.
    pub(crate) fn run_extension_command_in(
        self: &Arc<Self>,
        actor: &Origin,
        mut spec: ExtCommandSpec,
        job: Option<i64>,
    ) -> Result<CommandRun, Error> {
        self.resolve_ext_command(&mut spec)?;
        let resolved = spec.resolved.clone().expect("resolved above");
        let live = self.ext_rt().loaded.get(&spec.id).cloned().ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::Conflict,
                format!(
                    "extension {:?} is not loaded (oxytalon ext enable {})",
                    spec.id, spec.id
                ),
            )
        })?;
        let flows = Arc::new(Mutex::new(Vec::new()));
        let sender: Option<(Box<dyn Sender>, u32)> = if resolved.risk == Risk::Send {
            let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                Error::internal("extension commands that send need the daemon's runtime")
            })?;
            Some((
                Box::new(EngineSender {
                    engine: self.clone(),
                    handle,
                    actor: actor.clone(),
                    ext: spec.id.clone(),
                    command: spec.command.clone(),
                    tokens_approved: spec.tokens_approved,
                    origins: spec.origins.clone(),
                    job,
                    flows: flows.clone(),
                }),
                resolved.max_sends,
            ))
        } else {
            None
        };
        let out = {
            let mut l = live.lock().unwrap_or_else(|p| p.into_inner());
            if !l.provides.contains(&Export::Command) {
                return Err(Error::invalid(format!("{} has no commands", spec.id)));
            }
            l.ext.run_command(&spec.command, &spec.params, sender)
        };
        let flow_ids = std::mem::take(&mut *flows.lock().unwrap_or_else(|p| p.into_inner()));
        let (output, error, sends, outcome) = match out {
            Ok(o) => match o.result {
                Ok(text) => (Some(text), None, o.sends, "ok"),
                Err(e) => (None, Some(e), o.sends, "error"),
            },
            Err(e) => (
                None,
                Some(e.message.clone()),
                flow_ids.len() as u32,
                "fault",
            ),
        };
        if let Some(e) = &error {
            self.ext_log_line(
                &spec.id,
                if outcome == "fault" { "error" } else { "warn" },
                &format!("command {}: {e}", spec.command),
            );
        }
        self.store().append_audit(
            actor,
            "extension.command",
            &serde_json::json!({
                "extension": spec.id,
                "command": spec.command,
                "risk": resolved.risk.as_str(),
                "sha256": resolved.sha256,
                "params_sha256": sha256_hex(spec.params.as_bytes()),
                "sends": sends,
                "flows": flow_ids,
            }),
            outcome,
        )?;
        Ok(CommandRun {
            extension: spec.id,
            command: spec.command,
            risk: resolved.risk.as_str().into(),
            output,
            error,
            sends,
            flow_ids,
        })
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
