//! News from the extension registries: withdrawn versions, which stop, and
//! updates, which are only ever shown.
//!
//! **Withdrawn.** When an index this project has read says that an
//! installed version was withdrawn, that version stops, with the
//! registry's reason, and does not load again ([`crate::ext_trust`] asks
//! here at every load). It counts only for the publisher whose key signed
//! the installed bundle, and from every registry a person added, also once
//! its index has expired: a withdrawal does not wear off. A person may let
//! one exact bundle run anyway (setting `extensions.withdrawn_allowed`,
//! audited `extension.withdrawn.allow`); another bundle with the same
//! version number stays stopped. Removing a registry takes its word away,
//! withdrawals included.
//!
//! **The daily check** (setting `extensions.update_check`) is off until a
//! person switches it on. It reads each registry's index again once a day,
//! by the same rules as a person's refresh, and nothing else: a registry
//! learns that someone read its index, not what is installed, and an update
//! is installed only by the two steps of [`crate::ext_install`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use oxytalon_market::Version;
use oxytalon_market::index::{Extension, Release};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::extensions::StoredExtension;
use oxytalon_store::now_ms;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::agent::human_only;
use crate::ext_registry::RefreshReq;
use crate::{Engine, EventKind};

const CHECK: &str = "extensions.update_check";
const ALLOWED: &str = "extensions.withdrawn_allowed";
/// An index older than this is read again.
const EVERY_MS: i64 = 24 * 3_600_000;
/// After a check that failed.
const RETRY_MS: i64 = 3_600_000;
/// Before the first check of a daemon, so one that runs for a single
/// command contacts nobody.
const FIRST: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_secs(600);

/// What a registry says about a withdrawn version.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Withdrawal {
    pub registry: String,
    pub reason: String,
}

/// By extension id, publisher key and version.
pub(crate) type Withdrawn = BTreeMap<(String, String, String), Withdrawal>;

/// A withdrawn bundle a person lets run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Allowed {
    pub id: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Default)]
pub(crate) struct State {
    /// From the stored indexes; `None` until read, and after a change of
    /// the registries.
    withdrawn: Mutex<Option<Arc<Withdrawn>>>,
    /// The last time each registry was asked, and what went wrong.
    tried: Mutex<BTreeMap<String, (i64, Option<String>)>>,
    wake: Arc<Notify>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CheckSetting {
    daily: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCheckReq {
    pub daily: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowWithdrawnReq {
    pub id: String,
    /// The installed version, as the person saw it.
    pub version: String,
    /// `false` takes the permission back.
    pub allow: bool,
}

/// What the registries say about the installed extensions.
#[derive(Debug, Clone, Serialize)]
pub struct UpdatesView {
    /// The daemon reads the indexes again every day.
    pub daily: bool,
    pub registries: usize,
    /// When the registry read longest ago was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_ms: Option<i64>,
    /// Extensions that wait for a person: withdrawn and not allowed, or
    /// with an update and not pinned.
    pub attention: usize,
    pub updates: Vec<UpdateView>,
    pub withdrawn: Vec<WithdrawnView>,
    /// Registries that did not answer, or not acceptably, the last time.
    pub failed: Vec<FailedCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateView {
    pub id: String,
    pub name: String,
    pub installed: String,
    /// The newest version that works with this OxyTalon.
    pub version: String,
    pub registry: String,
    pub pinned: bool,
    /// Permissions it asks for that the installed version does not.
    pub new_permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WithdrawnView {
    pub id: String,
    pub name: String,
    pub version: String,
    pub registry: String,
    pub reason: String,
    /// A person lets it run anyway.
    pub allowed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailedCheck {
    pub registry: String,
    pub error: String,
}

/// The version a registry offers here: the newest that works with this
/// OxyTalon.
pub(crate) fn offered(x: &Extension) -> Option<&Release> {
    let running = crate::ext_install::running();
    x.newest(|r| r.requires.too_new_for(&running).is_none())
}

impl Engine {
    fn updates_state<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every withdrawn version the stored indexes name. An index that does
    /// not open says nothing; its registry shows why.
    pub(crate) fn withdrawn_versions(&self) -> Arc<Withdrawn> {
        // Held while reading, so that a change meanwhile clears what is
        // read here.
        let mut kept = Self::updates_state(&self.ext_updates.withdrawn);
        if let Some(w) = kept.as_ref() {
            return Arc::clone(w);
        }
        let all = match self.open_registries() {
            Ok(all) => all,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the extension registries");
                return Arc::default();
            }
        };
        let mut out = Withdrawn::new();
        for (r, index) in &all {
            let Ok(index) = index else { continue };
            for x in &index.extensions {
                for v in &x.versions {
                    let Some(reason) = &v.withdrawn else { continue };
                    let key = (x.id.clone(), x.publisher.to_string(), v.version.clone());
                    out.entry(key).or_insert_with(|| Withdrawal {
                        registry: r.name.clone(),
                        reason: reason.clone(),
                    });
                }
            }
        }
        Arc::clone(kept.insert(Arc::new(out)))
    }

    pub(crate) fn withdrawn_allowed(&self) -> Vec<Allowed> {
        // What cannot be read allows nothing.
        self.store()
            .setting(ALLOWED)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
    }

    /// The stored indexes changed: stop what is withdrawn now, and let
    /// clients look again.
    pub(crate) fn registries_changed(&self, actor: &Origin) {
        *Self::updates_state(&self.ext_updates.withdrawn) = None;
        let ran = self.running_extensions();
        self.sync_extensions();
        let trust = self.ext_trust();
        // Not in the `for`: that would hold the store through the loop.
        let installed = self.store().extensions().unwrap_or_default();
        for x in installed {
            let Some(w) = trust.stopped(&x).filter(|_| ran.contains(&x.id)) else {
                continue;
            };
            tracing::warn!(extension = %x.id, version = %x.version, registry = %w.registry,
                "withdrawn extension stopped");
            self.ext_log_line(
                &x.id,
                "error",
                &format!(
                    "stopped: {} was withdrawn by registry {}: {}",
                    x.version, w.registry, w.reason
                ),
            );
            let args = serde_json::json!({
                "id": x.id, "version": x.version, "sha256": x.sha256,
                "registry": w.registry, "reason": w.reason,
            });
            if let Err(e) = self
                .store()
                .append_audit(actor, "extension.withdrawn", &args, "ok")
            {
                tracing::warn!(error = %e, "cannot audit a withdrawn extension");
            }
        }
        self.publish(actor, EventKind::ModulesChanged);
    }

    /// Remember how asking a registry went.
    pub(crate) fn registry_tried(&self, name: &str, error: Option<String>) {
        Self::updates_state(&self.ext_updates.tried).insert(name.into(), (now_ms(), error));
    }

    fn update_check(&self) -> Result<CheckSetting, Error> {
        Ok(self
            .store()
            .setting(CHECK)?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default())
    }

    /// Updates and withdrawals of what is installed, from the stored
    /// indexes. Contacts no registry.
    pub fn extension_updates(&self) -> Result<UpdatesView, Error> {
        let registries = self.open_registries()?;
        let installed = self.store().extensions()?;
        let trust = self.ext_trust();
        let now = now_ms();
        let mut updates = Vec::new();
        let mut withdrawn = Vec::new();
        for i in &installed {
            if let Some(w) = trust.withdrawal(i) {
                withdrawn.push(WithdrawnView {
                    id: i.id.clone(),
                    name: i.name.clone(),
                    version: i.version.clone(),
                    registry: w.registry.clone(),
                    reason: w.reason.clone(),
                    allowed: trust.stopped(i).is_none(),
                });
            }
            updates.extend(
                registries
                    .iter()
                    // Nothing can be installed from an expired one.
                    .filter_map(|(r, x)| Some((r, x.as_ref().ok()?)))
                    .filter(|(_, x)| !x.expired(now))
                    .filter_map(|(r, x)| newer(i, &r.name, &x.extensions))
                    // The first of equals: by registry name.
                    .reduce(|a, b| if b.0 > a.0 { b } else { a })
                    .map(|(_, u)| u),
            );
        }
        let mut waiting: Vec<&str> = updates
            .iter()
            .filter(|u| !u.pinned)
            .map(|u| u.id.as_str())
            .chain(
                withdrawn
                    .iter()
                    .filter(|w| !w.allowed)
                    .map(|w| w.id.as_str()),
            )
            .collect();
        waiting.sort_unstable();
        waiting.dedup();
        let tried = Self::updates_state(&self.ext_updates.tried);
        Ok(UpdatesView {
            daily: self.update_check()?.daily,
            registries: registries.len(),
            checked_ms: registries.iter().map(|(r, _)| r.fetched_ms).min(),
            attention: waiting.len(),
            failed: registries
                .iter()
                .filter_map(|(r, _)| {
                    let error = tried.get(&r.name)?.1.clone()?;
                    Some(FailedCheck {
                        registry: r.name.clone(),
                        error,
                    })
                })
                .collect(),
            updates,
            withdrawn,
        })
    }

    /// Switch the daily check on or off (person only). On, it looks at once
    /// when the last look was over a day ago.
    pub fn set_extension_update_check(
        &self,
        actor: &Origin,
        req: &UpdateCheckReq,
    ) -> Result<UpdatesView, Error> {
        human_only(actor, "change the extension update check")?;
        let v = serde_json::json!({ "daily": req.daily });
        self.store()
            .set_setting(actor, CHECK, &v, "extension.updates.set", &v)?;
        self.ext_updates.wake.notify_one();
        self.publish(actor, EventKind::ModulesChanged);
        self.extension_updates()
    }

    /// Let a withdrawn version that is installed run anyway, or stop it
    /// again (person only). It is still loaded only when it is switched on
    /// and everything else allows it.
    pub fn allow_withdrawn_extension(
        &self,
        actor: &Origin,
        req: &AllowWithdrawnReq,
    ) -> Result<UpdatesView, Error> {
        human_only(actor, "let withdrawn extensions run")?;
        let x = self.store().extension(&req.id)?;
        if x.version != req.version {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{} {} is installed, not {}", x.id, x.version, req.version),
            ));
        }
        let trust = self.ext_trust();
        let w = trust.withdrawal(&x).ok_or_else(|| {
            Error::new(
                ErrorCode::Conflict,
                format!(
                    "no registry of this project withdrew {} {}",
                    x.id, x.version
                ),
            )
        })?;
        let mut list = self.withdrawn_allowed();
        // One bundle per extension: an older permission has served.
        list.retain(|a| a.id != x.id);
        if req.allow {
            list.push(Allowed {
                id: x.id.clone(),
                version: x.version.clone(),
                sha256: x.sha256.clone(),
            });
        }
        let v = serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            ALLOWED,
            &v,
            "extension.withdrawn.allow",
            &serde_json::json!({
                "id": x.id, "version": x.version, "sha256": x.sha256, "allow": req.allow,
                "registry": w.registry, "reason": w.reason,
            }),
        )?;
        self.sync_extensions();
        self.publish(actor, EventKind::ModulesChanged);
        self.extension_updates()
    }

    /// The daily check, at `now`: reads the index of each registry not read
    /// for a day, while a person has it switched on. Gives the registries
    /// asked. One that fails keeps its index and is asked again in an hour.
    pub async fn check_extension_updates(self: &Arc<Self>, now: i64) -> Result<Vec<String>, Error> {
        if !self.update_check()?.daily {
            return Ok(Vec::new());
        }
        let list = self.store().extension_registries()?;
        let due = |r: &oxytalon_store::registries::StoredRegistry| {
            let tried = Self::updates_state(&self.ext_updates.tried)
                .get(&r.name)
                .map_or(0, |t| t.0);
            // `abs`: a clock set back must not put the check off.
            (now - r.fetched_ms).abs() >= EVERY_MS && (now - tried).abs() >= RETRY_MS
        };
        let names: Vec<String> = list
            .iter()
            .filter(|r| due(r))
            .map(|r| r.name.clone())
            .collect();
        for name in &names {
            let req = RefreshReq {
                name: Some(name.clone()),
            };
            if let Err(e) = self
                .refresh_extension_registries(&Origin::System, req)
                .await
            {
                tracing::warn!(registry = %name, error = %e.message, "extension update check failed");
            }
        }
        if !names.is_empty() {
            // Clients show when it was, and what failed.
            self.publish(&Origin::System, EventKind::ModulesChanged);
        }
        Ok(names)
    }
}

/// The update `list` offers for `i`, with its version.
fn newer(i: &StoredExtension, registry: &str, list: &[Extension]) -> Option<(Version, UpdateView)> {
    let x = list
        .iter()
        .find(|x| x.id == i.id && i.signer.as_deref() == Some(&x.publisher.to_string()))?;
    let r = offered(x)?;
    let version: Version = r.version.parse().ok()?;
    if version <= i.version.parse().ok()? {
        return None;
    }
    let u = UpdateView {
        id: i.id.clone(),
        name: i.name.clone(),
        installed: i.version.clone(),
        version: r.version.clone(),
        registry: registry.into(),
        pinned: i.pinned,
        new_permissions: r
            .permissions
            .iter()
            .filter(|p| !i.requested.contains(p))
            .cloned()
            .collect(),
    };
    Some((version, u))
}

/// Start the daily check's worker (needs a tokio runtime).
pub(crate) fn start(engine: &Arc<Engine>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(worker(
            Arc::downgrade(engine),
            Arc::clone(&engine.ext_updates.wake),
        ));
    }
}

async fn worker(weak: Weak<Engine>, wake: Arc<Notify>) {
    let mut wait = FIRST;
    loop {
        tokio::select! {
            _ = wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
        wait = TICK;
        let Some(engine) = weak.upgrade() else {
            return;
        };
        if let Err(e) = engine.check_extension_updates(now_ms()).await {
            tracing::warn!(error = %e.message, "extension update check failed");
        }
    }
}
