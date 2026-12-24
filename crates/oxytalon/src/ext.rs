//! `oxytalon ext`: WebAssembly extensions in the project (phase 7, M3).
//! The bundle directory is read here, on the client: the manifest
//! (`oxytalon-extension.toml`), the component it names and its signature
//! (`oxytalon-extension.sig`). Making a key, signing a bundle and checking
//! one need no project.

use std::path::{Component as PathPart, Path, PathBuf};

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_ext::{MANIFEST_FILE, Manifest};
use oxytalon_market::{PublicKey, SIGNATURE_FILE, SecretKey, Signature};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{Output, st};

#[path = "ext_registry.rs"]
pub(crate) mod registry;
#[path = "ext_settings.rs"]
mod settings;

#[derive(Subcommand)]
pub(crate) enum ExtCmd {
    /// Installed extensions: version, pinned hash, grants, whether loaded.
    List,
    /// One extension.
    Show { id: String },
    /// Install or update from a bundle directory (people only). The bundle
    /// must be signed by a publisher the project trusts (`ext publishers`),
    /// or the project must allow unsigned bundles
    /// (`oxytalon modules loadable --allow-unsigned`).
    Install {
        /// Directory holding oxytalon-extension.toml and the component.
        dir: PathBuf,
        /// Grant every capability the manifest asks for (`ext review` lists
        /// them).
        #[arg(long)]
        grant: bool,
        /// Install it although the installed version came from another
        /// publisher. Its grants do not carry over.
        #[arg(long)]
        accept_publisher_change: bool,
        /// Install it although a newer version is installed.
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Show what installing a bundle directory would do: who signed it, the
    /// permissions it asks for and whether the project allows it. Installs
    /// nothing.
    Review { dir: PathBuf },
    /// The publishers whose signed extensions this project runs.
    #[command(subcommand)]
    Publishers(PublishersCmd),
    /// Where this project looks extensions up.
    #[command(subcommand)]
    Registry(RegistryCmd),
    /// Search the extensions its registries list. Contacts no registry: it
    /// answers from the indexes last read (`ext registry refresh`).
    Search {
        /// Words to find in the name, description, categories or publisher;
        /// without any, everything.
        query: Vec<String>,
        #[arg(long)]
        category: Option<String>,
        /// Only this registry.
        #[arg(long)]
        registry: Option<String>,
        /// Only what is installed here: shows which updates are offered.
        #[arg(long)]
        installed: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// One extension as the registries list it, with every version.
    Info {
        id: String,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Install or update an extension from a registry (people only), with
    /// the extensions it needs. Without --confirm it installs nothing: it
    /// shows who made them and what they ask for, and the command that
    /// installs exactly that.
    #[command(visible_alias = "update")]
    Get {
        /// The extension, or ID@VERSION for one version.
        id: String,
        /// Which registry, when more than one lists it.
        #[arg(long)]
        registry: Option<String>,
        /// The hash the review printed.
        #[arg(long)]
        confirm: Option<String>,
        /// Grant the permissions the review showed.
        #[arg(long, requires = "confirm")]
        grant: bool,
        /// Load them once installed.
        #[arg(long, requires = "confirm")]
        enable: bool,
        /// Install although the installed version came from another
        /// publisher. Its grants do not carry over.
        #[arg(long, requires = "confirm")]
        accept_publisher_change: bool,
        /// Install although a newer version is installed.
        #[arg(long, requires = "confirm")]
        allow_downgrade: bool,
    },
    /// Keep an extension at its version (people only).
    Pin { id: String },
    /// Let it change again (people only).
    Unpin { id: String },
    /// Go back to the version it had before (people only). It keeps the
    /// permissions granted now, and its data stays as it is.
    Rollback {
        id: String,
        /// The version gone back to; `ext show ID` says which is kept.
        version: String,
        /// Its publisher is another than the installed version's.
        #[arg(long)]
        accept_publisher_change: bool,
    },
    /// Updates and withdrawn versions of what is installed, as the stored
    /// indexes say. `on` has the daemon read the registries' indexes again
    /// once a day (off by default; people only). It never installs anything.
    Updates {
        #[arg(value_parser = ["on", "off"])]
        daily: Option<String>,
    },
    /// Let an installed version run although its registry withdrew it
    /// (people only).
    AllowWithdrawn {
        id: String,
        /// The installed version.
        version: String,
        /// Stop it again.
        #[arg(long)]
        undo: bool,
    },
    /// Show an extension's settings, or fill them in (people only). The
    /// extension reads new values from its next call on.
    Settings {
        id: String,
        /// Set a value; repeat it for more settings, and for each line of a
        /// list.
        #[arg(long, value_name = "NAME=VALUE")]
        set: Vec<String>,
        /// Clear one, so that its default counts again.
        #[arg(long, value_name = "NAME")]
        unset: Vec<String>,
        /// Set a secret, from --from-env or --stdin. It is never shown.
        #[arg(long, value_name = "NAME", requires = "source")]
        secret: Option<String>,
        /// The environment variable that holds the secret.
        #[arg(long, value_name = "VAR", group = "source", requires = "secret")]
        from_env: Option<String>,
        /// Read the secret from standard input.
        #[arg(long, group = "source", requires = "secret")]
        stdin: bool,
    },
    /// Make a signing key (no project needed).
    Keygen {
        /// File for the private key; must not exist yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a bundle directory: writes oxytalon-extension.sig (no project
    /// needed). Sign again after any change.
    Sign {
        dir: PathBuf,
        /// The private key file from `ext keygen`.
        #[arg(long)]
        key: PathBuf,
        /// Your name as people should see it.
        #[arg(long)]
        publisher: String,
    },
    /// Check a bundle directory's signature and show who made it (no
    /// project needed, so it says nothing about trust).
    Verify { dir: PathBuf },
    /// Set the granted capabilities (people only), e.g. `grant ID log storage`.
    Grant {
        id: String,
        capabilities: Vec<String>,
    },
    /// Load the extension (needs its capabilities granted).
    Enable { id: String },
    /// Unload it; its data is kept.
    Disable { id: String },
    /// Remove it (people only); its data stays unless --purge.
    Rm {
        id: String,
        #[arg(long)]
        purge: bool,
    },
    /// Its newest log lines.
    Log {
        id: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Run its payload generator and print the payloads (one per line,
    /// or as JSON).
    Generate {
        id: String,
        /// Parameters as JSON text.
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Run one of its commands (`ext show ID` lists them with their risk).
    Run {
        id: String,
        command: String,
        /// Parameters as JSON text.
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Render one of its views as text (`ext show ID` lists them). A
    /// message view needs --flow, a finding view --finding. Buttons show the
    /// command they run: run it with `ext run`, then render again with its
    /// result.
    View {
        id: String,
        view: String,
        /// The flow a message view is shown on.
        #[arg(long)]
        flow: Option<i64>,
        /// The finding a finding view is shown on.
        #[arg(long)]
        finding: Option<i64>,
        /// Form values as a JSON object.
        #[arg(long, default_value = "{}")]
        form: String,
        /// A command result as JSON (`{"command", "ok", "output"}`).
        #[arg(long)]
        result: Option<String>,
    },
    /// The message views of loaded extensions that apply to a flow.
    FlowViews { flow: i64 },
    /// The finding views of loaded extensions that apply to a finding.
    FindingViews { finding: i64 },
    /// Fill a History column (with `--flow`) or a status item (without one).
    Cell {
        id: String,
        /// The column or status item's name.
        name: String,
        /// The flow a History column is filled for.
        #[arg(long)]
        flow: Option<i64>,
    },
}

#[derive(Subcommand)]
pub(crate) enum PublishersCmd {
    /// Trusted publishers and their installed extensions.
    List,
    /// Trust a publisher's key (people only). Compare it with the one the
    /// publisher gives somewhere you already trust.
    Trust {
        /// What to call them in this project.
        name: String,
        /// Their public key, `ed25519:...`.
        key: String,
    },
    /// Stop trusting one (people only): its extensions stop, and stay
    /// installed.
    Rm {
        /// Name or key.
        publisher: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum RegistryCmd {
    /// The registries, their keys and how old their indexes are.
    List,
    /// Add a registry (people only) and read its index. Without --key it is
    /// not added: the key it shows is printed, to compare with the one its
    /// keeper gives somewhere you already trust.
    Add {
        /// What to call it in this project.
        name: String,
        /// An https:// address, or the full path of a directory on the
        /// daemon's host.
        location: String,
        /// The registry's public key, `ed25519:...`.
        #[arg(long)]
        key: Option<String>,
    },
    /// Forget a registry (people only). What came from it stays installed.
    Rm { name: String },
    /// Read the indexes again (people only): one registry, or all.
    Refresh { name: Option<String> },
    /// Make or renew the signed index of a registry you keep (no project
    /// needed). Lists every signed bundle directory below DIR.
    Build {
        dir: PathBuf,
        /// The registry's private key file, from `ext keygen`.
        #[arg(long)]
        key: PathBuf,
        /// The registry's name; kept from the last index when left out.
        #[arg(long)]
        name: Option<String>,
        /// Days until the index must be renewed.
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u32).range(1..=400))]
        valid_days: u32,
        /// Withdraw a version, as ID@VERSION=REASON. It stays withdrawn.
        #[arg(long)]
        withdraw: Vec<String>,
        /// Ratings to list, a JSON file (docs/EXTENSION_SDK.md). Without
        /// it the last ones are kept.
        #[arg(long)]
        ratings: Option<PathBuf>,
    },
    /// Check the bundles of a registry without its key, and show what the
    /// next index would change (no project needed). Writes nothing and runs
    /// no extension.
    Check {
        dir: PathBuf,
        /// The index as it was before a proposed change. One in DIR that
        /// differs must be signed with the same key and be newer.
        #[arg(long)]
        previous: Option<PathBuf>,
    },
}

impl ExtCmd {
    /// Whether it works on files alone, without a project.
    pub(crate) fn is_local(&self) -> bool {
        matches!(
            self,
            ExtCmd::Keygen { .. }
                | ExtCmd::Sign { .. }
                | ExtCmd::Verify { .. }
                | ExtCmd::Registry(RegistryCmd::Build { .. } | RegistryCmd::Check { .. })
        )
    }
}

pub(crate) fn command_json(c: &pb::ExtensionCommandInfo) -> Value {
    json!({
        "name": c.name, "description": c.description, "risk": c.risk,
        "max_sends": c.max_sends,
        "params": serde_json::from_str::<Value>(&c.params_schema).unwrap_or(Value::Null),
    })
}

pub(crate) fn ext_json(x: &pb::ExtensionInfo) -> Value {
    json!({
        "id": x.id, "name": x.name, "version": x.version, "description": x.description,
        "sha256": x.sha256, "size": x.size, "requested": x.requested, "granted": x.granted,
        "missing_grants": x.missing_grants, "provides": x.provides, "enabled": x.enabled,
        "loaded": x.loaded,
        "fault": if x.fault.is_empty() { Value::Null } else { json!(x.fault) },
        "signature": x.signature.as_ref().map(|s| json!({
            "publisher": s.publisher, "trusted": s.trusted, "key": s.key,
            "fingerprint": s.fingerprint,
        })),
        "blocked": if x.blocked.is_empty() { Value::Null } else { json!(x.blocked) },
        "pinned": x.pinned,
        "previous_version": or_null(&x.previous_version),
        "source": or_null(&x.source),
        "requires": requires_json(x),
        "settings": x.settings,
        "settings_needed": x.settings_needed,
        "installed_ms": x.installed_ms, "updated_ms": x.updated_ms,
        "commands": x.commands.iter().map(command_json).collect::<Vec<_>>(),
        "hook": hook_json(x),
        "rules": x.rules.iter().map(|r| json!({
            "name": r.name, "rule_id": r.rule_id, "title": r.title, "severity": r.severity,
            "category": r.category, "scope": r.scope, "intrusive": r.intrusive,
            "max_requests": r.max_requests, "cwe": r.cwe,
        })).collect::<Vec<_>>(),
        "views": x.views.iter().map(|v| json!({
            "name": v.name, "view_id": v.view_id, "title": v.title, "kind": v.kind,
            "description": v.description,
            "when": if v.when.is_empty() { Value::Null } else { json!(v.when) },
        })).collect::<Vec<_>>(),
        "actions": x.actions.iter().map(|a| json!({
            "name": a.name, "action_id": a.action_id, "title": a.title,
            "description": a.description, "command": a.command, "target": a.target,
        })).collect::<Vec<_>>(),
        "transforms": x.transforms.iter().map(|t| json!({
            "name": t.name, "transform_id": t.transform_id, "title": t.title,
            "description": t.description, "command": t.command,
        })).collect::<Vec<_>>(),
        "columns": x.columns.iter().map(|c| json!({
            "name": c.name, "column_id": c.column_id, "title": c.title,
            "description": c.description, "command": c.command,
        })).collect::<Vec<_>>(),
        "statuses": x.statuses.iter().map(|s| json!({
            "name": s.name, "status_id": s.status_id, "title": s.title,
            "description": s.description, "command": s.command,
        })).collect::<Vec<_>>(),
        "payloads": x.payloads.iter().map(|p| json!({
            "name": p.name, "group_id": p.group_id, "title": p.title,
            "description": p.description, "params": p.params,
        })).collect::<Vec<_>>(),
    })
}

async fn pin(id: String, pinned: bool, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = pb::PinExtensionRequest { id, pinned };
    let x = c.pin_extension(r).await.map_err(st)?.into_inner();
    out.ok(&ext_json(&x), || line(&x));
    Ok(())
}

/// A secret from the environment variable `var`, else all of standard input
/// without the line break that ends it.
fn read_secret(var: Option<String>) -> Result<String, Error> {
    if let Some(var) = var {
        return std::env::var(&var)
            .map_err(|_| Error::invalid(format!("the environment variable {var} is not set")));
    }
    let text = std::io::read_to_string(std::io::stdin())
        .map_err(|e| Error::invalid(format!("cannot read standard input: {e}")))?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    Ok(text.strip_suffix('\r').unwrap_or(text).to_string())
}

fn or_null(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { json!(s) }
}

fn requires_json(x: &pb::ExtensionInfo) -> Value {
    x.requires.as_ref().map_or(Value::Null, |r| {
        json!({
            "oxytalon": or_null(&r.oxytalon), "modules": r.modules, "extensions": r.extensions,
        })
    })
}

pub(crate) fn hook_json(x: &pb::ExtensionInfo) -> Value {
    match &x.hook {
        None => Value::Null,
        Some(h) => json!({
            "directions": h.directions, "body": h.body,
            "when": if h.when.is_empty() { Value::Null } else { json!(h.when) },
            "suspended": if h.suspended.is_empty() { Value::Null } else { json!(h.suspended) },
        }),
    }
}

fn line(x: &pb::ExtensionInfo) -> String {
    let state = if x.loaded {
        "loaded".to_string()
    } else if !x.blocked.is_empty() {
        format!("not allowed: {}", x.blocked)
    } else if !x.fault.is_empty() {
        format!("faulted: {}", x.fault)
    } else if !x.missing_grants.is_empty() {
        format!("needs grant: {}", x.missing_grants.join(", "))
    } else if x.enabled {
        "enabled, not loaded".into()
    } else {
        "off".into()
    };
    format!(
        "{:<20} {:<10}{} {} {} [{}] {}",
        x.id,
        x.version,
        if x.pinned { " (pinned)" } else { "" },
        &x.sha256[..x.sha256.len().min(12)],
        match &x.signature {
            None => "unsigned".to_string(),
            Some(s) if s.trusted => format!("by {}", s.publisher),
            Some(s) => format!("by {} (not trusted)", s.publisher),
        },
        x.provides.join(", "),
        state
    ) + &commands_line(x)
        + &hook_line(x)
        + &rules_line(x)
        + &views_line(x)
        + &actions_line(x)
        + &transforms_line(x)
        + &columns_line(x)
        + &statuses_line(x)
        + &settings_line(x)
}

fn settings_line(x: &pb::ExtensionInfo) -> String {
    if x.settings.is_empty() {
        return String::new();
    }
    let needed = if x.settings_needed.is_empty() {
        String::new()
    } else {
        format!(" (fill in {})", x.settings_needed.join(", "))
    };
    format!("; settings: {}{needed}", x.settings.join(", "))
}

fn columns_line(x: &pb::ExtensionInfo) -> String {
    if x.columns.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .columns
        .iter()
        .map(|c| format!("{} (-> {})", c.name, c.command))
        .collect();
    format!("; columns: {}", list.join(", "))
}

fn statuses_line(x: &pb::ExtensionInfo) -> String {
    if x.statuses.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .statuses
        .iter()
        .map(|s| format!("{} (-> {})", s.name, s.command))
        .collect();
    format!("; status: {}", list.join(", "))
}

fn transforms_line(x: &pb::ExtensionInfo) -> String {
    if x.transforms.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .transforms
        .iter()
        .map(|t| format!("{} (-> {})", t.name, t.command))
        .collect();
    format!("; transforms: {}", list.join(", "))
}

fn views_line(x: &pb::ExtensionInfo) -> String {
    if x.views.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .views
        .iter()
        .map(|v| format!("{} ({})", v.name, v.kind))
        .collect();
    format!("; views: {}", list.join(", "))
}

fn actions_line(x: &pb::ExtensionInfo) -> String {
    if x.actions.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .actions
        .iter()
        .map(|a| format!("{} ({} -> {})", a.name, a.target, a.command))
        .collect();
    format!("; actions: {}", list.join(", "))
}

fn rules_line(x: &pb::ExtensionInfo) -> String {
    if x.rules.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .rules
        .iter()
        .map(|r| format!("{} ({}, {})", r.rule_id, r.severity, r.scope))
        .collect();
    format!("; active rules: {}", list.join(", "))
}

fn hook_line(x: &pb::ExtensionInfo) -> String {
    let Some(h) = &x.hook else {
        return String::new();
    };
    let mut s = format!("; hook: {}", h.directions.join(", "));
    if h.body {
        s.push_str(" with bodies");
    }
    if !h.when.is_empty() {
        s.push_str(&format!(" when {}", h.when));
    }
    if !h.suspended.is_empty() {
        s.push_str(&format!(" (SUSPENDED: {})", h.suspended));
    }
    s
}

fn commands_line(x: &pb::ExtensionInfo) -> String {
    if x.commands.is_empty() {
        return String::new();
    }
    let list: Vec<String> = x
        .commands
        .iter()
        .map(|c| format!("{} ({})", c.name, c.risk))
        .collect();
    format!("; commands: {}", list.join(", "))
}

/// A bundle directory's files.
pub(crate) struct Bundle {
    manifest: String,
    component: Vec<u8>,
    /// The text of `oxytalon-extension.sig`; empty when there is none.
    signature: String,
}

impl Bundle {
    /// Its id and version, from the manifest.
    fn named(&self) -> Result<(String, String), Error> {
        let m = Manifest::parse(&self.manifest)?;
        Ok((m.id, m.version))
    }
}

/// Read a bundle directory: the manifest, the component it names and, when
/// there is one, the signature.
pub(crate) fn read_bundle(dir: &Path) -> Result<Bundle, Error> {
    let unreadable = |path: &Path, e: std::io::Error| {
        Error::new(
            ErrorCode::NotFound,
            format!("cannot read {}: {e}", path.display()),
        )
    };
    let mpath = dir.join(MANIFEST_FILE);
    let manifest = std::fs::read_to_string(&mpath).map_err(|e| unreadable(&mpath, e))?;
    let m = Manifest::parse(&manifest)?;
    let rel = Path::new(&m.component);
    if rel.components().any(|c| !matches!(c, PathPart::Normal(_))) {
        return Err(Error::invalid(format!(
            "component {:?}: give a file inside the bundle directory",
            m.component
        )));
    }
    let cpath = dir.join(rel);
    let component = std::fs::read(&cpath).map_err(|e| unreadable(&cpath, e))?;
    let spath = dir.join(SIGNATURE_FILE);
    let signature = match std::fs::read_to_string(&spath) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        // Never install as unsigned what came with a signature.
        Err(e) => return Err(unreadable(&spath, e)),
    };
    Ok(Bundle {
        manifest,
        component,
        signature,
    })
}

pub(crate) fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| {
        Error::new(
            ErrorCode::NotFound,
            format!("cannot read {}: {e}", path.display()),
        )
    })
}

fn key_json(key: &PublicKey) -> Value {
    json!({ "key": key.to_string(), "fingerprint": key.fingerprint() })
}

/// The commands that need no project and no daemon: keys and signatures.
pub(crate) fn ext_local(cmd: ExtCmd, out: &Output) -> Result<(), Error> {
    match cmd {
        ExtCmd::Keygen { out: path } => {
            let key = SecretKey::generate()?;
            super::write_new_private(&path, key.to_pem().as_bytes())?;
            let public = key.public();
            let mut v = key_json(&public);
            v["file"] = json!(path.display().to_string());
            out.ok(&v, || {
                format!(
                    "wrote the private key to {} (keep it secret and backed up)\n\
                     public key:  {public}\nfingerprint: {}",
                    path.display(),
                    public.fingerprint()
                )
            });
        }
        ExtCmd::Sign {
            dir,
            key,
            publisher,
        } => {
            let b = read_bundle(&dir)?;
            let (id, version) = b.named()?;
            let key = SecretKey::from_pem(&read_text(&key)?)?;
            let s =
                oxytalon_market::sign(&key, &publisher, &id, &version, &b.manifest, &b.component)?;
            let path = dir.join(SIGNATURE_FILE);
            std::fs::write(&path, s.to_text())
                .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
            let mut v = key_json(&s.key);
            v["id"] = json!(id);
            v["version"] = json!(version);
            v["publisher"] = json!(s.publisher);
            v["file"] = json!(path.display().to_string());
            out.ok(&v, || {
                format!(
                    "signed {id} {version} as {}: {}\nfingerprint: {}",
                    s.publisher,
                    path.display(),
                    s.key.fingerprint()
                )
            });
        }
        ExtCmd::Verify { dir } => {
            let b = read_bundle(&dir)?;
            let (id, version) = b.named()?;
            if b.signature.is_empty() {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("{id} {version} is not signed (no {SIGNATURE_FILE})"),
                ));
            }
            let s = Signature::parse(&b.signature)?;
            oxytalon_market::verify(&s, &id, &version, &b.manifest, &b.component)?;
            let mut v = key_json(&s.key);
            v["id"] = json!(id);
            v["version"] = json!(version);
            v["publisher"] = json!(s.publisher);
            out.ok(&v, || {
                format!(
                    "{id} {version} is unchanged since it was signed\n\
                     signer (its own name, not proof of who it is): {}\n\
                     key:         {}\nfingerprint: {}",
                    s.publisher,
                    s.key,
                    s.key.fingerprint()
                )
            });
        }
        ExtCmd::Registry(RegistryCmd::Build {
            dir,
            key,
            name,
            valid_days,
            withdraw,
            ratings,
        }) => {
            let ratings = ratings.as_deref();
            registry::build(&dir, &key, name, valid_days, &withdraw, ratings, out)?;
        }
        ExtCmd::Registry(RegistryCmd::Check { dir, previous }) => {
            registry::check(&dir, previous.as_deref(), out)?;
        }
        _ => return Err(Error::invalid("this command needs a project")),
    }
    Ok(())
}

fn signature_text(s: &Value) -> String {
    match s["publisher"].as_str() {
        None => "unsigned".into(),
        Some(p) if s["trusted"] == true => format!("signed by {p} (trusted)"),
        Some(p) => format!(
            "signed by a key this project does not trust; it calls itself {p}\n  key {}\n  \
             fingerprint {}",
            s["key"].as_str().unwrap_or_default(),
            s["fingerprint"].as_str().unwrap_or_default()
        ),
    }
}

/// What an install would do, for a person to read before it.
fn review_text(r: &Value) -> String {
    let s = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    let rows = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut l = vec![
        format!("{} {} ({})", s(&r["name"]), s(&r["version"]), s(&r["id"])),
        s(&r["description"]),
        format!("sha256 {}", s(&r["sha256"])),
        signature_text(&r["signature"]),
    ];
    if let Some(v) = r["installed"]["version"].as_str() {
        l.push(format!("{} of the installed {v}", s(&r["change"])));
    }
    let permissions = rows(&r["permissions"]);
    if permissions.is_empty() {
        l.push("asks for no permissions".into());
    } else {
        l.push("permissions it asks for:".into());
    }
    for p in permissions {
        l.push(format!(
            "  {:<12} {}{}",
            s(&p["capability"]),
            s(&p["description"]),
            if p["granted"] == true {
                " (granted)"
            } else {
                ""
            }
        ));
    }
    l.push("what it does:".into());
    for p in rows(&r["provides"]) {
        l.push(format!("  {:<18} {}", s(&p["name"]), s(&p["description"])));
    }
    for c in rows(&r["commands"]) {
        let sends = match c["max_sends"].as_u64() {
            Some(n) if n > 0 => format!(", up to {n} request(s) a run"),
            _ => String::new(),
        };
        l.push(format!(
            "  command {}: {}{sends}",
            s(&c["name"]),
            s(&c["risk"])
        ));
    }
    l.extend(settings::review_lines(&r["settings"]));
    match r["refused"].as_str() {
        None => l.push("this project allows installing it".into()),
        Some(why) => l.push(format!("would be refused: {why}")),
    }
    l.retain(|x| !x.is_empty());
    plain(&l.join("\n"))
}

/// Text a bundle or a registry wrote: nothing in it may drive the terminal.
pub(crate) fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

fn publisher_json(p: &pb::ExtensionPublisher) -> Value {
    json!({
        "name": p.name, "key": p.key, "fingerprint": p.fingerprint,
        "added_ms": p.added_ms, "extensions": p.extensions,
    })
}

async fn publishers(cmd: PublishersCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let r = match cmd {
        PublishersCmd::List => {
            c.list_extension_publishers(pb::ListExtensionPublishersRequest {})
                .await
        }
        PublishersCmd::Trust { name, key } => {
            c.trust_extension_publisher(pb::TrustExtensionPublisherRequest { name, key })
                .await
        }
        PublishersCmd::Rm { publisher } => {
            c.remove_extension_publisher(pb::RemoveExtensionPublisherRequest { publisher })
                .await
        }
    };
    let l = r.map_err(st)?.into_inner().publishers;
    out.ok(&l.iter().map(publisher_json).collect::<Vec<_>>(), || {
        if l.is_empty() {
            return "no publisher is trusted".into();
        }
        l.iter()
            .map(|p| {
                format!(
                    "{}\n  key {}\n  fingerprint {}\n  extensions: {}",
                    p.name,
                    p.key,
                    p.fingerprint,
                    if p.extensions.is_empty() {
                        "none".into()
                    } else {
                        p.extensions.join(", ")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}

pub(crate) async fn ext(cmd: ExtCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let one = |x: pb::ExtensionInfo, out: &Output| out.ok(&ext_json(&x), || line(&x));
    match cmd {
        ExtCmd::List => {
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r.extensions.iter().map(ext_json).collect();
            out.ok(&v, || {
                if r.extensions.is_empty() {
                    "no extensions installed".into()
                } else {
                    r.extensions.iter().map(line).collect::<Vec<_>>().join("\n")
                }
            });
        }
        ExtCmd::Show { id } => {
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let x = r
                .extensions
                .into_iter()
                .find(|x| x.id == id)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::NotFound,
                        format!("no extension {id:?} (oxytalon ext list)"),
                    )
                })?;
            one(x, out);
        }
        cmd if cmd.is_local() => ext_local(cmd, out)?,
        ExtCmd::Keygen { .. } | ExtCmd::Sign { .. } | ExtCmd::Verify { .. } => {}
        ExtCmd::Registry(cmd) => registry::run(cmd, c, out).await?,
        ExtCmd::Search {
            query,
            category,
            registry,
            installed,
            limit,
            offset,
        } => {
            let req = json!({
                "query": query.join(" "), "category": category, "registry": registry,
                "installed": installed, "limit": limit, "offset": offset,
            });
            registry::search(&req, c, out).await?;
        }
        ExtCmd::Info { id, registry } => registry::info(&id, registry, c, out).await?,
        ExtCmd::Get {
            id,
            registry,
            confirm,
            grant,
            enable,
            accept_publisher_change,
            allow_downgrade,
        } => {
            let (id, version) = match id.split_once('@') {
                Some((id, v)) => (id, Some(v)),
                None => (id.as_str(), None),
            };
            let r = json!({
                "id": id, "version": version, "registry": registry, "confirm": confirm,
                "grant": grant, "enable": enable,
                "accept_publisher_change": accept_publisher_change,
                "allow_downgrade": allow_downgrade,
            });
            registry::get(&r, c, out).await?
        }
        ExtCmd::Updates { daily } => {
            registry::updates(daily.map(|d| d == "on"), c, out).await?;
        }
        ExtCmd::AllowWithdrawn { id, version, undo } => {
            let r = json!({ "id": id, "version": version, "allow": !undo });
            registry::allow_withdrawn(&r, c, out).await?;
        }
        ExtCmd::Settings {
            id,
            set,
            unset,
            secret,
            from_env,
            stdin: _,
        } => {
            let secret = match secret {
                Some(name) => Some((name, read_secret(from_env)?)),
                None => None,
            };
            let change = settings::Change { set, unset, secret };
            settings::run(&id, change, c, out).await?;
        }
        ExtCmd::Pin { id } => pin(id, true, c, out).await?,
        ExtCmd::Unpin { id } => pin(id, false, c, out).await?,
        ExtCmd::Rollback {
            id,
            version,
            accept_publisher_change,
        } => {
            let x = c
                .roll_back_extension(pb::RollBackExtensionRequest {
                    id,
                    version,
                    accept_publisher_change,
                })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Publishers(cmd) => publishers(cmd, c, out).await?,
        ExtCmd::Review { dir } => {
            let b = read_bundle(&dir)?;
            let r = c
                .review_extension(pb::InstallExtensionRequest {
                    manifest: b.manifest,
                    component: b.component,
                    signature: b.signature,
                    ..Default::default()
                })
                .await
                .map_err(st)?
                .into_inner();
            let v: Value = serde_json::from_str(&r.json)
                .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))?;
            out.ok(&v, || review_text(&v));
        }
        ExtCmd::Install {
            dir,
            grant,
            accept_publisher_change,
            allow_downgrade,
        } => {
            let b = read_bundle(&dir)?;
            let x = c
                .install_extension(pb::InstallExtensionRequest {
                    manifest: b.manifest,
                    component: b.component,
                    grant,
                    signature: b.signature,
                    accept_publisher_change,
                    allow_downgrade,
                })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Grant { id, capabilities } => {
            let x = c
                .grant_extension(pb::GrantExtensionRequest {
                    id,
                    granted: capabilities,
                })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Enable { id } => {
            let x = c
                .set_extension_enabled(pb::SetExtensionEnabledRequest { id, enabled: true })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Disable { id } => {
            let x = c
                .set_extension_enabled(pb::SetExtensionEnabledRequest { id, enabled: false })
                .await
                .map_err(st)?
                .into_inner();
            one(x, out);
        }
        ExtCmd::Rm { id, purge } => {
            let x = c
                .uninstall_extension(pb::UninstallExtensionRequest { id, purge })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&json!({ "removed": x.id, "purged": purge }), || {
                format!(
                    "removed {}{}",
                    x.id,
                    if purge {
                        " and its data"
                    } else {
                        " (its data is kept)"
                    }
                )
            });
        }
        ExtCmd::Log { id, limit } => {
            let r = c
                .extension_log(pb::ExtensionLogRequest { id, limit })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .lines
                .iter()
                .map(|l| json!({ "id": l.id, "ts_ms": l.ts_ms, "level": l.level, "message": l.message }))
                .collect();
            out.ok(&v, || {
                r.lines
                    .iter()
                    .map(|l| format!("{} {:<5} {}", l.ts_ms, l.level, l.message))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Generate { id, params } => {
            let r = c
                .extension_generate(pb::ExtensionGenerateRequest { id, params })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .payloads
                .iter()
                .map(|p| match std::str::from_utf8(p) {
                    Ok(s) => json!(s),
                    Err(_) => {
                        json!({ "hex": p.iter().map(|b| format!("{b:02x}")).collect::<String>() })
                    }
                })
                .collect();
            out.ok(&json!({ "count": r.payloads.len(), "payloads": v }), || {
                r.payloads
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Run {
            id,
            command,
            params,
        } => {
            let r = c
                .run_extension_command(pb::RunExtensionCommandRequest {
                    id,
                    command,
                    params,
                })
                .await
                .map_err(st)?
                .into_inner();
            let output = serde_json::from_str::<Value>(&r.output).unwrap_or(json!(r.output));
            let v = json!({
                "extension": r.extension, "command": r.command, "risk": r.risk,
                "ok": r.error.is_empty(),
                "output": if r.error.is_empty() { output } else { Value::Null },
                "error": if r.error.is_empty() { Value::Null } else { json!(r.error) },
                "sends": r.sends, "flow_ids": r.flow_ids,
            });
            // The run happened (and is audited) even when the command
            // reports an error: the envelope says ok=false with it.
            out.ok(&v, || {
                let mut s = if r.error.is_empty() {
                    r.output.clone()
                } else {
                    format!("error: {}", r.error)
                };
                if !r.flow_ids.is_empty() {
                    s.push_str(&format!("\n(flows {:?})", r.flow_ids));
                }
                s
            });
        }
        ExtCmd::View {
            id,
            view,
            flow,
            finding,
            form,
            result,
        } => {
            let r = c
                .render_extension_view(pb::RenderExtensionViewRequest {
                    id,
                    view,
                    flow_id: flow.unwrap_or(0),
                    finding_id: finding.unwrap_or(0),
                    form_json: form,
                    result_json: result.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            let v = json!({
                "extension": r.extension, "view": r.view, "title": r.title, "kind": r.kind,
                "tree": serde_json::from_str::<Value>(&r.tree_json).unwrap_or(Value::Null),
                "form": serde_json::from_str::<Value>(&r.form_json).unwrap_or(Value::Null),
                "text": r.text,
            });
            out.ok(&v, || {
                format!("# {} ({})\n{}", r.title, r.extension, r.text.trim_end())
            });
        }
        ExtCmd::FlowViews { flow } => {
            let r = c
                .extension_views_for_flow(pb::ExtensionViewsForFlowRequest { flow_id: flow })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .views
                .iter()
                .map(|v| {
                    json!({"extension": v.extension, "view": v.view, "title": v.title,
                           "description": v.description})
                })
                .collect();
            out.ok(&json!(v), || {
                r.views
                    .iter()
                    .map(|v| format!("{} {}  {}", v.extension, v.view, v.title))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::FindingViews { finding } => {
            let r = c
                .extension_views_for_finding(pb::ExtensionViewsForFindingRequest {
                    finding_id: finding,
                })
                .await
                .map_err(st)?
                .into_inner();
            let v: Vec<Value> = r
                .views
                .iter()
                .map(|v| {
                    json!({"extension": v.extension, "view": v.view, "title": v.title,
                           "description": v.description})
                })
                .collect();
            out.ok(&json!(v), || {
                r.views
                    .iter()
                    .map(|v| format!("{} {}  {}", v.extension, v.view, v.title))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ExtCmd::Cell { id, name, flow } => {
            let r = c
                .fill_extension_cell(pb::FillExtensionCellRequest {
                    id,
                    name,
                    flow_id: flow.unwrap_or(0),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&json!({ "text": r.text }), || r.text.clone());
        }
    }
    Ok(())
}
