//! Installing extensions from a registry, and what an installed one needs
//! to run.
//!
//! A person installs in two steps. The **review** reads the bundles from
//! the registry, checks them, and shows for each one who made it, what it
//! asks for and what changes. The answer carries `confirm`, a hash over
//! exactly that: every bundle's files, permissions and publisher, and what
//! becomes of the extensions already there. The **install** names that hash.
//! It reads and checks everything again, and refuses when anything differs
//! from what the person was shown. Nothing is stored before every bundle
//! has passed.
//!
//! A dependency is an extension like any other: it is reviewed, granted and
//! signed on its own, and shares nothing with the one that needs it. It is
//! looked up in the same registry only, so a second registry cannot slip in
//! its own extension under a name the first one uses.
//!
//! What a bundle must match, on top of the rules for every install
//! ([`crate::ext_trust`]): the hashes, publisher, permissions and
//! requirements the registry's signed index lists.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use oxytalon_ext::MANIFEST_FILE;
use oxytalon_market::index::{Extension, Index, Release};
use oxytalon_market::{PublicKey, Requires, SIGNATURE_FILE, Version, sha256_hex};
use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::extensions::StoredExtension;
use oxytalon_store::now_ms;
use serde::{Deserialize, Serialize};

use crate::agent::human_only;
use crate::ext_registry::{Location, Opened, named_registry};
use crate::ext_trust::{BundleReview, InstallOptions, Trust};
use crate::extensions::{ExtensionView, MAX_COMPONENT};
use crate::{Engine, EventKind};

/// Extensions one install may bring, dependencies included.
const MAX_ITEMS: usize = 20;
/// Bytes one install may download.
const MAX_DOWNLOAD: u64 = 128 << 20;
const MAX_MANIFEST: usize = 1 << 20;
const MAX_SIGNATURE: usize = 16 << 10;

/// The version of OxyTalon this is.
pub(crate) fn running() -> Version {
    env!("CARGO_PKG_VERSION")
        .parse()
        .expect("the workspace version is a version")
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketInstallReq {
    pub id: String,
    /// Which registry; may be left out when only one lists it.
    #[serde(default)]
    pub registry: Option<String>,
    /// Without one, the newest that works with this OxyTalon.
    #[serde(default)]
    pub version: Option<String>,
    /// `confirm` of the review this installs. A review ignores it and
    /// everything below.
    #[serde(default)]
    pub confirm: String,
    /// Grant each extension the permissions the review showed for it.
    #[serde(default)]
    pub grant: bool,
    /// Switch them on afterwards.
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub accept_publisher_change: bool,
    #[serde(default)]
    pub allow_downgrade: bool,
}

/// What an install from a registry would do.
#[derive(Debug, Clone, Serialize)]
pub struct InstallPlan {
    pub registry: String,
    pub id: String,
    pub version: String,
    /// In the order they are installed: what is needed comes first, the
    /// extension asked for last.
    pub items: Vec<PlanItem>,
    /// Installed extensions it needs that are off.
    pub off: Vec<String>,
    /// Modules it needs that are off.
    pub modules_off: Vec<String>,
    /// Extensions that stop, because what they need is no longer there.
    pub stops: Vec<Stops>,
    /// Why it would be refused as things stand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Names all of the above, for the install.
    pub confirm: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    #[serde(flatten)]
    pub review: BundleReview,
    pub manifest_sha256: String,
    pub requires: Requires,
    /// The extensions in this plan that need it.
    pub needed_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Stops {
    pub id: String,
    pub why: String,
}

/// What an install from a registry did.
#[derive(Debug, Clone, Serialize)]
pub struct MarketInstalledReply {
    pub installed: Vec<ExtensionView>,
    /// What is left to do before they run.
    pub notes: Vec<String>,
}

/// A bundle's files as downloaded.
struct Files {
    manifest: String,
    component: Vec<u8>,
    signature: String,
}

struct Picked<'a> {
    x: &'a Extension,
    r: &'a Release,
    needed_by: Vec<String>,
}

/// Chooses what one install brings.
struct Resolver<'a> {
    index: &'a Index,
    /// Installed: id to version.
    have: BTreeMap<&'a str, &'a str>,
    running: Version,
    /// Being resolved now, to see a circle.
    open: Vec<&'a str>,
    picked: Vec<Picked<'a>>,
}

impl<'a> Resolver<'a> {
    fn listed(&self, id: &str) -> Option<&'a Extension> {
        self.index.extensions.iter().find(|x| x.id == id)
    }

    fn add(&mut self, x: &'a Extension, r: &'a Release, by: Option<&str>) -> Result<(), Error> {
        let conflict = |m: String| Err(Error::new(ErrorCode::Conflict, m));
        self.open.push(&x.id);
        for (id, min) in &r.requires.extensions {
            let who = format!("{} {}", x.id, r.version);
            if self.open.contains(&id.as_str()) {
                return conflict(format!(
                    "{who} needs {id}, which needs it in turn; neither could ever run"
                ));
            }
            if let Some(p) = self.picked.iter_mut().find(|p| p.x.id == *id) {
                if !oxytalon_market::requires::serves(&p.r.version, min) {
                    return conflict(format!(
                        "{who} needs {id} {min}, and {} needs a version that is not compatible \
                         with that",
                        p.needed_by.join(", ")
                    ));
                }
                p.needed_by.push(x.id.clone());
                continue;
            }
            if self
                .have
                .get(id.as_str())
                .is_some_and(|v| oxytalon_market::requires::serves(v, min))
            {
                continue;
            }
            let found = self.listed(id).and_then(|d| {
                let r = d.newest(|r| {
                    oxytalon_market::requires::serves(&r.version, min)
                        && r.requires.too_new_for(&self.running).is_none()
                })?;
                Some((d, r))
            });
            let Some((d, dr)) = found else {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!(
                        "{who} needs {id} {min} or a later compatible version, and this registry \
                         has none that works here; other registries are not searched for it"
                    ),
                ));
            };
            self.add(d, dr, Some(&x.id))?;
        }
        self.open.pop();
        self.picked.push(Picked {
            x,
            r,
            needed_by: by.map(str::to_owned).into_iter().collect(),
        });
        if self.picked.len() > MAX_ITEMS {
            return conflict(format!(
                "it would bring more than {MAX_ITEMS} extensions with it"
            ));
        }
        Ok(())
    }
}

/// Download a listed bundle and check it is what the index lists.
async fn download(at: &Location, x: &Extension, r: &Release) -> Result<Files, Error> {
    let file = |name: &str| format!("{}/{name}", r.path);
    let text = |name: &str, b: Vec<u8>| {
        String::from_utf8(b)
            .map_err(|_| Error::invalid(format!("{} {}: {name} is not text", x.id, r.version)))
    };
    let manifest = at.read(&file(MANIFEST_FILE), MAX_MANIFEST).await?;
    let signature = at.read(&file(SIGNATURE_FILE), MAX_SIGNATURE).await?;
    let component = at.read(&file(&r.component), r.size as usize).await?;
    if sha256_hex(&manifest) != r.manifest_sha256 || sha256_hex(&component) != r.sha256 {
        return Err(Error::permission_denied(format!(
            "{} {}: the files in the registry are not the ones its index lists; nothing was \
             installed",
            x.id, r.version
        )));
    }
    Ok(Files {
        manifest: text(MANIFEST_FILE, manifest)?,
        signature: text(SIGNATURE_FILE, signature)?,
        component,
    })
}

/// The hash a person's confirmation names.
fn confirm_hash(plan: &InstallPlan, registry_key: &str) -> String {
    let items: Vec<serde_json::Value> = plan
        .items
        .iter()
        .map(|i| {
            let r = &i.review;
            let permissions: Vec<_> = r
                .permissions
                .iter()
                .map(|p| (&p.capability, p.granted))
                .collect();
            serde_json::json!([
                r.id,
                r.version,
                i.manifest_sha256,
                r.sha256,
                r.signature.as_ref().map(|s| &s.key),
                permissions,
                r.change,
                r.publisher_changed,
                r.installed.as_ref().map(|o| (&o.version, &o.sha256)),
            ])
        })
        .collect();
    let stops: Vec<&str> = plan.stops.iter().map(|s| s.id.as_str()).collect();
    let all = serde_json::json!([
        "install",
        plan.registry,
        registry_key,
        items,
        plan.off,
        stops
    ]);
    sha256_hex(all.to_string().as_bytes())
}

/// An installed extension's `[requires]`. One that cannot be read is never
/// met: the caller cannot run it anyway.
pub(crate) fn requires_of(x: &StoredExtension) -> Requires {
    match x.manifest.get("requires") {
        None => Requires::default(),
        Some(v) => serde_json::from_value(v.clone()).unwrap_or_else(|_| Requires {
            unknown: [("unreadable".to_owned(), v.clone())].into(),
            ..Default::default()
        }),
    }
}

impl Engine {
    /// Why each installed extension may not run here, whatever its switch
    /// says; one that may is left out. Trust is judged for each by itself.
    /// A requirement counts as met when that extension is on and may run.
    pub(crate) fn ext_blocked(
        &self,
        list: &[StoredExtension],
        trust: &Trust,
    ) -> BTreeMap<String, String> {
        let running = running();
        let mut blocked = BTreeMap::new();
        let mut needs = Vec::new();
        for x in list {
            let requires = requires_of(x);
            let module = |m: &&String| !self.module_enabled(m);
            let why = match trust.gate(x) {
                Err(e) => Some(e.message),
                Ok(()) => requires.too_new_for(&running).or_else(|| {
                    requires.modules.iter().find(module).map(|m| {
                        format!("needs the module {m}, which is off (oxytalon modules enable {m})")
                    })
                }),
            };
            match why {
                Some(w) => {
                    blocked.insert(x.id.clone(), w);
                }
                None if !requires.extensions.is_empty() => needs.push((x, requires)),
                None => {}
            }
        }
        // One that stops may stop others in turn.
        loop {
            let on: BTreeMap<&str, &str> = list
                .iter()
                .filter(|x| x.enabled && !blocked.contains_key(&x.id))
                .map(|x| (x.id.as_str(), x.version.as_str()))
                .collect();
            let more: Vec<(String, String)> = needs
                .iter()
                .filter(|(x, _)| !blocked.contains_key(&x.id))
                .filter_map(|(x, r)| {
                    let why = r.lacks(|id| on.get(id).copied())?;
                    let off = r
                        .extensions
                        .keys()
                        .find(|d| !on.contains_key(d.as_str()))
                        .filter(|d| list.iter().any(|x| x.id == **d))
                        .map(|d| format!("needs the extension {d}, which is not running"));
                    Some((x.id.clone(), off.unwrap_or(why)))
                })
                .collect();
            if more.is_empty() {
                return blocked;
            }
            blocked.extend(more);
        }
    }

    /// The one registry a request means, with its index: usable, and not
    /// expired.
    fn install_registry(&self, req: &MarketInstallReq) -> Result<Opened, Error> {
        let mut all = self.open_registries()?;
        named_registry(&all, req.registry.as_deref())?;
        all.retain(|(r, i)| match &req.registry {
            Some(n) => *n == r.name,
            None => i
                .as_ref()
                .is_ok_and(|i| i.extensions.iter().any(|x| x.id == req.id)),
        });
        if all.len() > 1 {
            let names: Vec<&str> = all.iter().map(|(r, _)| r.name.as_str()).collect();
            return Err(Error::invalid(format!(
                "{} is listed by {}; say which registry to install it from",
                req.id,
                names.join(" and ")
            )));
        }
        let (r, index) = all.pop().ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("no registry of this project lists {:?}", req.id),
            )
        })?;
        let index = index?;
        if index.expired(now_ms()) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "the index of registry {} has expired, so it no longer says what was \
                     withdrawn; read it again first (oxytalon ext registry refresh {})",
                    r.name, r.name
                ),
            ));
        }
        Ok((r, Ok(index)))
    }

    /// Read what an install would bring and review it. The bundles are the
    /// ones the review is about.
    async fn plan_install(
        self: &Arc<Self>,
        req: &MarketInstallReq,
    ) -> Result<(InstallPlan, Vec<Files>), Error> {
        let (r, index) = self.install_registry(req)?;
        let index = index?;
        let location = Location::parse(&r.location)?;
        let installed = self.store().extensions()?;
        let running = running();
        let x = index
            .extensions
            .iter()
            .find(|x| x.id == req.id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("registry {} does not list {:?}", r.name, req.id),
                )
            })?;
        let release = match &req.version {
            Some(v) => x.versions.iter().find(|r| r.version == *v),
            None => x
                .newest(|r| r.requires.too_new_for(&running).is_none())
                .or_else(|| x.latest()),
        }
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                match &req.version {
                    Some(v) => format!("registry {} does not list {} {v}", r.name, x.id),
                    None => format!("every version of {} was withdrawn", x.id),
                },
            )
        })?;
        if let Some(why) = &release.withdrawn {
            return Err(Error::permission_denied(format!(
                "{} {} was withdrawn: {why}",
                x.id, release.version
            )));
        }
        if let Some(why) = release.requires.too_new_for(&running) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{} {} {why}; this is {running}", x.id, release.version),
            ));
        }
        let mut res = Resolver {
            index: &index,
            have: installed
                .iter()
                .map(|x| (x.id.as_str(), x.version.as_str()))
                .collect(),
            running,
            open: Vec::new(),
            picked: Vec::new(),
        };
        res.add(x, release, None)?;
        let picked = res.picked;
        let again = |x: &&StoredExtension| {
            x.id == req.id && x.version == release.version && x.sha256 == release.sha256
        };
        if let Some(x) = installed.iter().find(again) {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{} {} is already installed", x.id, x.version),
            ));
        }
        // What there will be afterwards. One picked late can replace an
        // installed one that would have done for an earlier one.
        let before = versions(&installed);
        let mut then = before.clone();
        then.extend(picked.iter().map(|p| (&*p.x.id, &*p.r.version)));
        for p in &picked {
            if let Some(why) = p.r.requires.lacks(|id| then.get(id).copied()) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("{} {} {why}", p.x.id, p.r.version),
                ));
            }
        }
        let total: u64 = picked.iter().map(|p| p.r.size).sum();
        if total > MAX_DOWNLOAD || picked.iter().any(|p| p.r.size > MAX_COMPONENT as u64) {
            return Err(Error::invalid(format!(
                "too large to install: at most {MAX_COMPONENT} bytes each and {MAX_DOWNLOAD} \
                 together"
            )));
        }

        let mut files = Vec::new();
        for p in &picked {
            files.push(download(&location, p.x, p.r).await?);
        }
        // Signatures and compiling take processor time.
        let engine = self.clone();
        let expected: Vec<(Release, PublicKey)> = picked
            .iter()
            .map(|p| (p.r.clone(), p.x.publisher))
            .collect();
        let (files, reviews) = tokio::task::spawn_blocking(move || {
            let reviews = files
                .iter()
                .zip(&expected)
                .map(|(f, (r, key))| engine.review_listed(f, r, key))
                .collect::<Result<Vec<_>, _>>()?;
            Ok::<_, Error>((files, reviews))
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))??;

        let coming: BTreeSet<&str> = picked.iter().map(|p| &*p.x.id).collect();
        let stops = installed
            .iter()
            .filter(|x| x.enabled && !coming.contains(&*x.id))
            .filter_map(|x| {
                let r = requires_of(x);
                r.lacks(|id| before.get(id).copied())
                    .is_none()
                    .then(|| r.lacks(|id| then.get(id).copied()))
                    .flatten()
                    .map(|why| Stops {
                        id: x.id.clone(),
                        why,
                    })
            })
            .collect();
        let off = needed_and_off(&installed, &picked);
        let modules_off: BTreeSet<&String> = picked
            .iter()
            .flat_map(|p| &p.r.requires.modules)
            .filter(|m| !self.module_enabled(m))
            .collect();
        let mut plan = InstallPlan {
            registry: r.name.clone(),
            id: x.id.clone(),
            version: release.version.clone(),
            off,
            modules_off: modules_off.into_iter().cloned().collect(),
            stops,
            refused: reviews.iter().find_map(|v: &BundleReview| {
                let why = v.refused.as_ref()?;
                Some(format!("{}: {why}", v.id))
            }),
            items: reviews
                .into_iter()
                .zip(&picked)
                .map(|(review, p)| PlanItem {
                    review,
                    manifest_sha256: p.r.manifest_sha256.clone(),
                    requires: p.r.requires.clone(),
                    needed_by: p.needed_by.clone(),
                })
                .collect(),
            confirm: String::new(),
        };
        plan.confirm = confirm_hash(&plan, &r.key);
        Ok((plan, files))
    }

    /// Review a downloaded bundle, which must be what the index says of it.
    fn review_listed(
        &self,
        f: &Files,
        r: &Release,
        publisher: &PublicKey,
    ) -> Result<BundleReview, Error> {
        let b = self.check_bundle(&f.manifest, &f.component, Some(&f.signature))?;
        let m = &b.manifest;
        let sorted = |l: &[String]| l.iter().cloned().collect::<BTreeSet<_>>();
        let same = b.signature.as_ref().is_some_and(|s| s.key == *publisher)
            && m.version == r.version
            && m.requires == r.requires
            && sorted(&m.capabilities) == sorted(&r.permissions);
        if !same {
            return Err(Error::permission_denied(format!(
                "{} {}: the bundle's publisher, version, permissions or requirements are not the \
                 ones the registry lists",
                m.id, r.version
            )));
        }
        self.review(&b, &f.component)
    }

    /// Review what installing an extension from a registry would do
    /// (person only). Reads the bundles from the registry; stores nothing.
    pub async fn review_market_install(
        self: &Arc<Self>,
        actor: &Origin,
        req: &MarketInstallReq,
    ) -> Result<InstallPlan, Error> {
        human_only(actor, "review extensions to install")?;
        Ok(self.plan_install(req).await?.0)
    }

    /// Install what a review showed (person only).
    pub async fn market_install(
        self: &Arc<Self>,
        actor: &Origin,
        req: MarketInstallReq,
    ) -> Result<MarketInstalledReply, Error> {
        human_only(actor, "install extensions")?;
        if req.confirm.is_empty() {
            return Err(Error::invalid(
                "review the install first, and confirm it with the hash the review gives",
            ));
        }
        let (plan, files) = self.plan_install(&req).await?;
        if plan.confirm != req.confirm {
            return Err(Error::new(
                ErrorCode::Conflict,
                "this is not what the review showed: the registry or the installed extensions \
                 changed since; nothing was installed, review it again",
            ));
        }
        let (engine, actor) = (self.clone(), actor.clone());
        tokio::task::spawn_blocking(move || engine.install_plan(&actor, &req, plan, files))
            .await
            .map_err(|e| Error::internal(e.to_string()))?
    }

    fn install_plan(
        &self,
        actor: &Origin,
        req: &MarketInstallReq,
        plan: InstallPlan,
        files: Vec<Files>,
    ) -> Result<MarketInstalledReply, Error> {
        let opts = |f: &Files| InstallOptions {
            grant: req.grant,
            signature: Some(f.signature.clone()),
            accept_publisher_change: req.accept_publisher_change,
            allow_downgrade: req.allow_downgrade,
            source: Some(plan.registry.clone()),
        };
        // All or none: a refusal of the last one must not leave the first.
        for f in &files {
            let o = opts(f);
            let b = self.check_bundle(&f.manifest, &f.component, o.signature.as_deref())?;
            self.may_install(&b, &o)?;
        }
        let mut notes = Vec::new();
        for f in files {
            let o = opts(&f);
            self.install_bundle(actor, &f.manifest, f.component, &o)?;
        }
        let ids: Vec<&String> = plan.items.iter().map(|i| &i.review.id).collect();
        if req.enable {
            for id in plan.off.iter().chain(ids.iter().copied()) {
                if self.store().extension(id)?.enabled {
                    continue;
                }
                if let Err(e) = self.set_extension_enabled(actor, id, true) {
                    notes.push(format!("{id} is installed and off: {}", e.message));
                }
            }
        }
        Ok(MarketInstalledReply {
            installed: ids
                .into_iter()
                .map(|id| self.extension(id))
                .collect::<Result<_, _>>()?,
            notes,
        })
    }

    /// Keep an extension at its version, or let it change again (person
    /// only).
    pub fn pin_extension(
        &self,
        actor: &Origin,
        id: &str,
        pinned: bool,
    ) -> Result<ExtensionView, Error> {
        human_only(actor, "pin extensions")?;
        self.store().set_extension_pinned(actor, id, pinned)?;
        self.publish(actor, EventKind::ModulesChanged);
        self.extension(id)
    }

    /// Go back to `version`, the one an extension had before (person only);
    /// the one it has now is then the one kept. It gets the permissions granted now, not those
    /// it once had, and its data stays as the newer version left it.
    pub fn roll_back_extension(
        &self,
        actor: &Origin,
        id: &str,
        version: &str,
        accept_publisher_change: bool,
    ) -> Result<ExtensionView, Error> {
        human_only(actor, "roll extensions back")?;
        let old = self.store().extension_previous(id)?;
        if old.version != version {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("the version kept of {id} is {}, not {version}", old.version),
            ));
        }
        let opts = InstallOptions {
            signature: old.signed.as_ref().map(|s| s.signature.clone()),
            accept_publisher_change,
            // That is what going back is.
            allow_downgrade: true,
            source: old.source.clone(),
            grant: false,
        };
        self.install_kept(actor, old, &opts)
    }
}

fn versions(list: &[StoredExtension]) -> BTreeMap<&str, &str> {
    list.iter().map(|x| (&*x.id, &*x.version)).collect()
}

/// Installed extensions the picked ones need, directly or through another
/// installed one, that are off: those furthest down come first.
fn needed_and_off(installed: &[StoredExtension], picked: &[Picked]) -> Vec<String> {
    fn visit<'a>(
        id: &str,
        installed: &'a [StoredExtension],
        seen: &mut BTreeSet<&'a str>,
        out: &mut Vec<String>,
    ) {
        let Some(x) = installed.iter().find(|x| x.id == id) else {
            return;
        };
        if !seen.insert(&x.id) {
            return;
        }
        for d in requires_of(x).extensions.keys() {
            visit(d, installed, seen, out);
        }
        if !x.enabled {
            out.push(x.id.clone());
        }
    }
    let (mut seen, mut out) = (BTreeSet::new(), Vec::new());
    for p in picked {
        for d in p.r.requires.extensions.keys() {
            visit(d, installed, &mut seen, &mut out);
        }
    }
    // Those the install brings are switched on in their own turn.
    out.retain(|id| picked.iter().all(|p| p.x.id != *id));
    out
}
