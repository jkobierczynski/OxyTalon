//! Which extension bundles a project lets in: signatures and trusted
//! publishers.
//!
//! The rules, judged for each extension by itself, at install and again at
//! every load:
//!
//! - signed by a publisher this project trusts: allowed;
//! - signed by anyone else, or not signed: only while the loadable list
//!   allows unsigned bundles;
//! - carrying a signature that does not match: never;
//! - a version its registry withdrew: not until a person allows that exact
//!   bundle ([`crate::ext_updates`]).
//!
//! Trust says where code came from, not what it may do. A trusted
//! publisher's extension still asks for its capabilities, a person still
//! grants them, and it runs in the same sandbox with the same limits.
//!
//! The trusted publishers are a person's choice (setting
//! `extensions.publishers`, audited `extension.publisher.trust` and
//! `extension.publisher.remove`); an agent can read the list only. The name
//! in a bundle's signature is what the signer calls themselves, so clients
//! show the name the project gave the key and mark any other as a claim.
//!
//! An installed signed extension stays with its publisher: an update signed
//! by another key, or not signed, is refused unless the person accepts the
//! change, and then the old grants do not carry over. Going back to an
//! older version is refused unless asked for, so an old release with a
//! known flaw cannot be passed off as an update.

use std::sync::Arc;

use oxytalon_ext::manifest::Risk;
use oxytalon_ext::setting::SettingDef;
use oxytalon_ext::{Capability, Manifest};
use oxytalon_market::{PublicKey, Signature, Version};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::extensions::StoredExtension;
use serde::{Deserialize, Serialize};

use crate::agent::human_only;
use crate::ext_updates::{Allowed, Withdrawal, Withdrawn};
use crate::extensions::{MAX_COMPONENT, sha256_hex};
use crate::{Engine, EventKind};

const SETTING: &str = "extensions.publishers";
/// Publishers one project may trust.
pub const MAX_PUBLISHERS: usize = 200;

/// A publisher this project trusts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Publisher {
    /// The name this project knows the key by.
    pub name: String,
    pub key: PublicKey,
    pub added_ms: i64,
}

/// A trusted publisher as clients see it.
#[derive(Debug, Clone, Serialize)]
pub struct PublisherView {
    pub name: String,
    pub key: String,
    pub fingerprint: String,
    pub added_ms: i64,
    /// Installed extensions signed with the key.
    pub extensions: Vec<String>,
}

/// Who signed an extension.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SignatureView {
    /// The project's name for a trusted key; what the signer calls
    /// themselves otherwise.
    pub publisher: String,
    pub trusted: bool,
    pub key: String,
    pub fingerprint: String,
}

/// How to install a bundle.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Grant every capability the manifest asks for.
    pub grant: bool,
    /// The text of `oxytalon-extension.sig`.
    pub signature: Option<String>,
    /// Accept an update that the installed version's publisher did not
    /// sign.
    pub accept_publisher_change: bool,
    pub allow_downgrade: bool,
    /// The registry it comes from.
    pub source: Option<String>,
}

/// What this project lets in, read once for a decision.
pub(crate) struct Trust {
    unsigned: bool,
    publishers: Vec<Publisher>,
    withdrawn: Arc<Withdrawn>,
    allowed: Vec<Allowed>,
}

impl Trust {
    fn publisher(&self, key: &str) -> Option<&Publisher> {
        self.publishers.iter().find(|p| p.key.to_string() == key)
    }

    /// The project's name for a trusted key.
    pub(crate) fn name_of(&self, key: &str) -> Option<&str> {
        self.publisher(key).map(|p| p.name.as_str())
    }

    fn view(&self, s: &Signature) -> SignatureView {
        let key = s.key.to_string();
        let known = self.publisher(&key);
        SignatureView {
            publisher: known.map_or_else(|| s.publisher.clone(), |p| p.name.clone()),
            trusted: known.is_some(),
            fingerprint: s.key.fingerprint(),
            key,
        }
    }

    pub(crate) fn view_stored(&self, x: &StoredExtension) -> Option<SignatureView> {
        let s = Signature::parse(x.signature.as_deref()?).ok()?;
        Some(self.view(&s))
    }

    /// Whether an installed extension may run here.
    pub(crate) fn gate(&self, x: &StoredExtension) -> Result<(), Error> {
        self.allows(x.signer.as_deref())?;
        match self.stopped(x) {
            None => Ok(()),
            Some(w) => Err(Error::permission_denied(format!(
                "{}; a person can let it run anyway (oxytalon ext allow-withdrawn {} {})",
                withdrawn_text(&x.version, w),
                x.id,
                x.version
            ))),
        }
    }

    /// What a registry said when it withdrew the installed version.
    pub(crate) fn withdrawal(&self, x: &StoredExtension) -> Option<&Withdrawal> {
        self.withdrawn_version(&x.id, x.signer.as_deref()?, &x.version)
    }

    fn withdrawn_version(&self, id: &str, key: &str, version: &str) -> Option<&Withdrawal> {
        self.withdrawn.get(&(id.into(), key.into(), version.into()))
    }

    /// The same, unless a person lets this bundle run.
    pub(crate) fn stopped(&self, x: &StoredExtension) -> Option<&Withdrawal> {
        self.withdrawal(x).filter(|_| {
            !self
                .allowed
                .iter()
                .any(|a| (&a.id, &a.version, &a.sha256) == (&x.id, &x.version, &x.sha256))
        })
    }

    fn allows(&self, signer: Option<&str>) -> Result<(), Error> {
        if self.unsigned || signer.is_some_and(|k| self.publisher(k).is_some()) {
            return Ok(());
        }
        Err(Error::permission_denied(match signer {
            None => "this bundle is unsigned, and this project does not allow unsigned bundles; \
                 the project administrator can allow them \
                 (oxytalon modules loadable --allow-unsigned)"
                .to_string(),
            Some(key) => format!(
                "this bundle is signed by a publisher this project does not trust ({key}); once \
                 you have checked that the key is theirs, trust it \
                 (oxytalon ext publishers trust NAME {key})"
            ),
        }))
    }
}

/// A bundle whose signature, if it has one, holds.
pub(crate) struct Bundle {
    pub manifest: Manifest,
    pub signature: Option<Signature>,
}

/// What an install would do, for the person deciding. Nothing is stored.
#[derive(Debug, Clone, Serialize)]
pub struct BundleReview {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    /// SHA-256 of the component.
    pub sha256: String,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureView>,
    /// Every capability it asks for.
    pub permissions: Vec<Permission>,
    /// What it does or is shown without a capability.
    pub provides: Vec<Provided>,
    /// Its commands that change data or send requests.
    pub commands: Vec<CommandReview>,
    /// The settings it has: what it will ask a person for.
    pub settings: Vec<SettingDef>,
    /// The version installed now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed: Option<InstalledReview>,
    /// `install`, `update`, `downgrade`, `reinstall`, or `replace` when the
    /// versions cannot be ordered.
    pub change: &'static str,
    /// The installed version's publisher did not make this one: its grants
    /// do not carry over.
    pub publisher_changed: bool,
    /// Why installing it as things stand would be refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The confirmation that would lift the refusal: `publisher_change` or
    /// `downgrade`. A refusal without one cannot be confirmed away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Permission {
    pub capability: String,
    pub description: &'static str,
    /// Already granted to the installed version, and kept.
    pub granted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Provided {
    pub name: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandReview {
    pub name: String,
    pub risk: &'static str,
    pub max_sends: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstalledReview {
    pub version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureView>,
}

fn withdrawn_text(version: &str, w: &Withdrawal) -> String {
    format!(
        "version {version} was withdrawn by registry {}: {}",
        w.registry, w.reason
    )
}

/// Why an install is refused.
struct Refusal {
    confirm: Option<&'static str>,
    error: Error,
}

fn publisher_changed(b: &Bundle, old: &StoredExtension) -> bool {
    b.signature.as_ref().map(|s| s.key.to_string()) != old.signer
}

/// How `new` compares with the installed version.
fn change(new: &str, old: &str) -> &'static str {
    match (new.parse::<Version>(), old.parse::<Version>()) {
        (Ok(n), Ok(o)) if n > o => "update",
        (Ok(n), Ok(o)) if n < o => "downgrade",
        (Ok(_), Ok(_)) => "reinstall",
        _ if new == old => "reinstall",
        _ => "replace",
    }
}

fn refusal(
    b: &Bundle,
    old: Option<&StoredExtension>,
    trust: &Trust,
    accept_publisher_change: bool,
    allow_downgrade: bool,
) -> Option<Refusal> {
    let key = b.signature.as_ref().map(|s| s.key.to_string());
    if let Err(error) = trust.allows(key.as_deref()) {
        return Some(Refusal {
            confirm: None,
            error,
        });
    }
    let (id, version) = (&b.manifest.id, &b.manifest.version);
    if let Some(w) = key
        .as_deref()
        .and_then(|k| trust.withdrawn_version(id, k, version))
    {
        return Some(Refusal {
            confirm: None,
            error: Error::permission_denied(format!("{id}: {}", withdrawn_text(version, w))),
        });
    }
    if let Some(o) = old.filter(|o| o.pinned) {
        return Some(Refusal {
            confirm: None,
            error: Error::new(
                ErrorCode::Conflict,
                format!(
                    "{} is pinned at {}; unpin it to install another version (oxytalon ext unpin {})",
                    o.id, o.version, o.id
                ),
            ),
        });
    }
    // An unsigned install has no publisher to stay with.
    let old = old.filter(|o| o.signer.is_some())?;
    let name = |s: Option<SignatureView>| {
        s.map_or_else(
            || "nobody (it is unsigned)".into(),
            |s| {
                format!(
                    "{}{}",
                    s.publisher,
                    if s.trusted { "" } else { " (not trusted)" }
                )
            },
        )
    };
    if publisher_changed(b, old) {
        return (!accept_publisher_change).then(|| Refusal {
            confirm: Some("publisher_change"),
            error: Error::new(
                ErrorCode::Conflict,
                format!(
                    "{id} is installed from {}, and this bundle is signed by {}; accept the change \
                     of publisher to install it (its grants do not carry over)",
                    name(trust.view_stored(old)),
                    name(b.signature.as_ref().map(|s| trust.view(s))),
                ),
            ),
        });
    }
    (change(version, &old.version) == "downgrade" && !allow_downgrade).then(|| Refusal {
        confirm: Some("downgrade"),
        error: Error::new(
            ErrorCode::Conflict,
            format!(
                "{id} {} is installed and {version} is older; allow the downgrade to install it",
                old.version
            ),
        ),
    })
}

impl Engine {
    pub(crate) fn ext_trust(&self) -> Trust {
        let publishers = self.publishers().unwrap_or_else(|e| {
            // Nobody is trusted when the list cannot be read.
            tracing::warn!(error = %e, "cannot read the trusted publishers");
            Vec::new()
        });
        Trust {
            unsigned: self.module_loadable().allow_unsigned,
            publishers,
            withdrawn: self.withdrawn_versions(),
            allowed: self.withdrawn_allowed(),
        }
    }

    fn publishers(&self) -> Result<Vec<Publisher>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(Vec::new()),
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("setting {SETTING} is corrupt: {e}"))),
        }
    }

    /// The publishers this project trusts, by name.
    pub fn extension_publishers(&self) -> Result<Vec<PublisherView>, Error> {
        let installed = self.store().extensions()?;
        let mut v: Vec<PublisherView> = self
            .publishers()?
            .into_iter()
            .map(|p| {
                let key = p.key.to_string();
                PublisherView {
                    name: p.name,
                    fingerprint: p.key.fingerprint(),
                    added_ms: p.added_ms,
                    extensions: installed
                        .iter()
                        .filter(|x| x.signer.as_deref() == Some(&key))
                        .map(|x| x.id.clone())
                        .collect(),
                    key,
                }
            })
            .collect();
        v.sort_by_key(|p| p.name.to_lowercase());
        Ok(v)
    }

    /// Trust a publisher's key under `name`, or rename one already trusted.
    /// Person only. Its extensions that are switched on start.
    pub fn trust_extension_publisher(
        &self,
        actor: &Origin,
        name: &str,
        key: &str,
    ) -> Result<Vec<PublisherView>, Error> {
        human_only(actor, "trust extension publishers")?;
        let name = name.trim();
        oxytalon_market::check_publisher(name)?;
        let key: PublicKey = key.parse()?;
        let mut list = self.publishers()?;
        if let Some(p) = list
            .iter()
            .find(|p| p.key != key && p.name.to_lowercase() == name.to_lowercase())
        {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "{:?} is already the name of another trusted key ({}); pick another name, or \
                     remove that one first",
                    p.name, p.key
                ),
            ));
        }
        match list.iter().position(|p| p.key == key) {
            Some(i) => list[i].name = name.into(),
            None if list.len() >= MAX_PUBLISHERS => {
                return Err(Error::invalid(format!(
                    "at most {MAX_PUBLISHERS} trusted publishers"
                )));
            }
            None => list.push(Publisher {
                name: name.into(),
                key,
                added_ms: oxytalon_store::now_ms(),
            }),
        }
        self.save_publishers(actor, &list, "extension.publisher.trust", name, &key)
    }

    /// Stop trusting a publisher, named or by key. Person only. Its
    /// extensions stop now and stay installed, with their data.
    pub fn remove_extension_publisher(
        &self,
        actor: &Origin,
        which: &str,
    ) -> Result<Vec<PublisherView>, Error> {
        human_only(actor, "remove trusted extension publishers")?;
        let mut list = self.publishers()?;
        let which = which.trim();
        let Some(i) = list.iter().position(|p| {
            p.key.to_string() == which || p.name.to_lowercase() == which.to_lowercase()
        }) else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("no trusted publisher {which:?} (oxytalon ext publishers list)"),
            ));
        };
        let p = list.remove(i);
        self.save_publishers(actor, &list, "extension.publisher.remove", &p.name, &p.key)
    }

    fn save_publishers(
        &self,
        actor: &Origin,
        list: &[Publisher],
        action: &str,
        name: &str,
        key: &PublicKey,
    ) -> Result<Vec<PublisherView>, Error> {
        let v = serde_json::to_value(list).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING,
            &v,
            action,
            &serde_json::json!({
                "name": name, "key": key.to_string(), "fingerprint": key.fingerprint(),
            }),
        )?;
        self.sync_extensions();
        self.publish(actor, EventKind::ModulesChanged);
        self.extension_publishers()
    }

    /// Read a bundle and check its signature. The component is not
    /// compiled: nothing but the signature check looks at it yet.
    pub(crate) fn check_bundle(
        &self,
        manifest: &str,
        component: &[u8],
        signature: Option<&str>,
    ) -> Result<Bundle, Error> {
        if component.len() > MAX_COMPONENT {
            return Err(Error::invalid(format!(
                "the component is {} bytes; at most {MAX_COMPONENT}",
                component.len()
            )));
        }
        let m = Manifest::parse(manifest)?;
        let signature = signature.map(Signature::parse).transpose()?;
        if let Some(s) = &signature {
            oxytalon_market::verify(s, &m.id, &m.version, manifest, component)?;
        }
        Ok(Bundle {
            manifest: m,
            signature,
        })
    }

    /// The installed extension a bundle would replace.
    fn installed(&self, id: &str) -> Result<Option<StoredExtension>, Error> {
        match self.store().extension(id) {
            Ok(x) => Ok(Some(x)),
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn may_install(&self, b: &Bundle, opts: &InstallOptions) -> Result<(), Error> {
        let old = self.installed(&b.manifest.id)?;
        match refusal(
            b,
            old.as_ref(),
            &self.ext_trust(),
            opts.accept_publisher_change,
            opts.allow_downgrade,
        ) {
            Some(r) => Err(r.error),
            None => Ok(()),
        }
    }

    /// What installing a bundle would do: who made it, what it asks for,
    /// what changes against the installed version, and whether it would be
    /// refused. Person only, like the install it prepares; stores nothing.
    /// A bundle whose signature does not match is an error, not a review.
    pub fn review_bundle(
        &self,
        actor: &Origin,
        manifest: &str,
        component: &[u8],
        signature: Option<&str>,
    ) -> Result<BundleReview, Error> {
        human_only(actor, "review extension bundles")?;
        let b = self.check_bundle(manifest, component, signature)?;
        self.review(&b, component)
    }

    /// Review a bundle whose signature was checked.
    pub(crate) fn review(&self, b: &Bundle, component: &[u8]) -> Result<BundleReview, Error> {
        let trust = self.ext_trust();
        let old = self.installed(&b.manifest.id)?;
        let refused = refusal(b, old.as_ref(), &trust, false, false);
        // A bundle nobody here vouches for is not compiled just to look.
        if refused.as_ref().is_none_or(|r| r.confirm.is_some()) {
            self.check_component(&b.manifest, component)?;
        }
        let m = &b.manifest;
        let changed = old.as_ref().is_some_and(|o| publisher_changed(b, o));
        let kept = |c: Capability| {
            !changed
                && old
                    .as_ref()
                    .is_some_and(|o| o.granted.iter().any(|g| g == c.as_str()))
        };
        Ok(BundleReview {
            id: m.id.clone(),
            name: m.name.clone(),
            version: m.version.clone(),
            description: m.description.clone(),
            sha256: sha256_hex(component),
            size: component.len(),
            signature: b.signature.as_ref().map(|s| trust.view(s)),
            permissions: m
                .capabilities()
                .into_iter()
                .map(|c| Permission {
                    capability: c.as_str().into(),
                    description: c.describe(),
                    granted: kept(c),
                })
                .collect(),
            provides: m
                .provides()
                .into_iter()
                .map(|p| Provided {
                    name: p.as_str(),
                    description: p.describe(),
                })
                .collect(),
            commands: m
                .commands
                .iter()
                .filter(|c| c.risk != Risk::Read)
                .map(|c| CommandReview {
                    name: c.name.clone(),
                    risk: c.risk.as_str(),
                    max_sends: c.max_sends,
                    description: c.description.clone(),
                })
                .collect(),
            settings: m.settings.clone(),
            change: old
                .as_ref()
                .map_or("install", |o| change(&m.version, &o.version)),
            publisher_changed: changed,
            installed: old.as_ref().map(|o| InstalledReview {
                version: o.version.clone(),
                sha256: o.sha256.clone(),
                signature: trust.view_stored(o),
            }),
            confirm: refused.as_ref().and_then(|r| r.confirm),
            refused: refused.map(|r| r.error.message),
        })
    }

    /// Check a signed extension's stored bundle against its signature
    /// again, before it runs: `m` is the stored manifest, parsed.
    pub(crate) fn verify_stored(
        &self,
        x: &StoredExtension,
        m: &Manifest,
        component: &[u8],
    ) -> Result<(), Error> {
        let Some(signer) = &x.signer else {
            return Ok(());
        };
        let broken = || {
            Error::permission_denied(format!(
                "{}: what is stored does not match its signature; install it again",
                x.id
            ))
        };
        let text = self
            .store()
            .extension_manifest_text(&x.id)?
            .ok_or_else(broken)?;
        let b = self
            .check_bundle(&text, component, x.signature.as_deref())
            .map_err(|_| broken())?;
        // What runs is the parsed manifest and the signer column: both must
        // be what was signed.
        let same = b.signature.is_some_and(|s| s.key.to_string() == *signer)
            && b.manifest.id == x.id
            && serde_json::to_value(&b.manifest).ok() == serde_json::to_value(m).ok();
        if same { Ok(()) } else { Err(broken()) }
    }
}
