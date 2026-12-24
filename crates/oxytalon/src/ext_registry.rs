//! `oxytalon ext registry|search|info|get|updates`: the registries a project looks
//! extensions up in, and making the index of one.

use std::path::{Path, PathBuf};

use oxytalon_api::{Client, pb};
use oxytalon_ext::{MANIFEST_FILE, Manifest};
use oxytalon_market::index::{
    Candidate, Change, INDEX_FILE, Index, Publisher, Release, Withdraw, build as build_index,
    changes, claimed_key, parse_ratings,
};
use oxytalon_market::{SIGNATURE_FILE, SecretKey, Signature, sha256_hex};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{RegistryCmd, plain, read_bundle, read_text};
use crate::{Output, st};

/// How deep below the registry's root bundles are looked for.
const MAX_DEPTH: usize = 5;

pub(super) fn req(v: &Value) -> pb::MarketJsonRequest {
    pb::MarketJsonRequest {
        json: v.to_string(),
    }
}

pub(super) fn reply(r: tonic::Response<pb::OrganizerJsonReply>) -> Result<Value, Error> {
    serde_json::from_str(&r.into_inner().json)
        .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))
}

pub(super) fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

pub(super) fn rows(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

pub(crate) fn days_left(expires_ms: i64) -> String {
    let left = expires_ms - now_ms();
    match left / 86_400_000 {
        _ if left <= 0 => "EXPIRED".into(),
        0 => "expires today".into(),
        d => format!("valid for {d} more day(s)"),
    }
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn registry_text(r: &Value) -> String {
    let state = match r["error"].as_str() {
        Some(e) => format!("unusable: {e}"),
        None => format!(
            "{}: {} extension(s), index {}, {}",
            s(&r["title"]),
            r["extensions"],
            r["serial"],
            days_left(r["expires_ms"].as_i64().unwrap_or_default())
        ),
    };
    format!(
        "{}  {}\n  {state}\n  key {}\n  fingerprint {}",
        s(&r["name"]),
        s(&r["location"]),
        s(&r["key"]),
        s(&r["fingerprint"])
    )
}

fn registries_text(v: &Value) -> String {
    if rows(v).is_empty() {
        return "no registries (oxytalon ext registry add)".into();
    }
    let l: Vec<String> = rows(v).iter().map(registry_text).collect();
    plain(&l.join("\n"))
}

pub(super) async fn run(cmd: RegistryCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        RegistryCmd::List => {
            let v = reply(
                c.list_extension_registries(req(&json!({})))
                    .await
                    .map_err(st)?,
            )?;
            out.ok(&v, || registries_text(&v));
        }
        RegistryCmd::Add {
            name,
            location,
            key,
        } => {
            let r = json!({ "name": name, "location": location, "key": key });
            let v = reply(c.add_extension_registry(req(&r)).await.map_err(st)?)?;
            out.ok(&v, || {
                let text = plain(&registry_text(&v["registry"]));
                if v["added"] == true {
                    return format!("added {text}");
                }
                format!(
                    "NOT added. This is what the registry shows:\n{text}\n\
                     Compare the key with the one its keeper gives somewhere you already trust, \
                     then run the same command with --key {}",
                    s(&v["registry"]["key"])
                )
            });
        }
        RegistryCmd::Rm { name } => {
            let r = json!({ "name": name });
            let v = reply(c.remove_extension_registry(req(&r)).await.map_err(st)?)?;
            out.ok(&v, || registries_text(&v));
        }
        RegistryCmd::Refresh { name } => {
            let r = json!({ "name": name });
            let v = reply(c.refresh_extension_registries(req(&r)).await.map_err(st)?)?;
            out.ok(&v, || {
                let mut l: Vec<String> = rows(&v["results"])
                    .iter()
                    .map(|r| {
                        let why = r["error"].as_str().map(|e| format!(": {e}"));
                        format!(
                            "{} {}{}",
                            s(&r["name"]),
                            s(&r["state"]),
                            why.unwrap_or_default()
                        )
                    })
                    .collect();
                if l.is_empty() {
                    l.push("no registries (oxytalon ext registry add)".into());
                }
                plain(&l.join("\n"))
            });
        }
        RegistryCmd::Build { .. } | RegistryCmd::Check { .. } => {}
    }
    Ok(())
}

fn updates_text(v: &Value) -> String {
    let mut l = Vec::new();
    for w in rows(&v["withdrawn"]) {
        let (id, version) = (s(&w["id"]), s(&w["version"]));
        l.push(format!(
            "WITHDRAWN {id} {version} by registry {}: {}",
            s(&w["registry"]),
            s(&w["reason"])
        ));
        l.push(if w["allowed"] == true {
            format!("  runs anyway (undo: oxytalon ext allow-withdrawn {id} {version} --undo)")
        } else {
            format!("  stopped (run it anyway: oxytalon ext allow-withdrawn {id} {version})")
        });
    }
    for u in rows(&v["updates"]) {
        let pinned = if u["pinned"] == true { ", pinned" } else { "" };
        l.push(format!(
            "{} {} -> {} in registry {}{pinned} (oxytalon ext update {})",
            s(&u["id"]),
            s(&u["installed"]),
            s(&u["version"]),
            s(&u["registry"]),
            s(&u["id"])
        ));
        let new: Vec<&str> = rows(&u["new_permissions"]).iter().map(s).collect();
        if !new.is_empty() {
            l.push(format!("  asks for more: {}", new.join(", ")));
        }
    }
    if l.is_empty() {
        l.push("no updates in the stored indexes".into());
    }
    for f in rows(&v["failed"]) {
        l.push(format!(
            "registry {} could not be checked: {}",
            s(&f["registry"]),
            s(&f["error"])
        ));
    }
    l.push(if v["daily"] == true {
        "the registries are checked once a day (oxytalon ext updates off)".into()
    } else {
        "the registries are checked only when you ask (oxytalon ext registry refresh; daily: \
         oxytalon ext updates on)"
            .into()
    });
    plain(&l.join("\n"))
}

/// Show the news, after switching the daily check when `daily` is given.
pub(super) async fn updates(
    daily: Option<bool>,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = match daily {
        Some(on) => {
            c.set_extension_update_check(req(&json!({ "daily": on })))
                .await
        }
        None => c.get_extension_updates(req(&json!({}))).await,
    };
    let v = reply(r.map_err(st)?)?;
    out.ok(&v, || updates_text(&v));
    Ok(())
}

pub(super) async fn allow_withdrawn(r: &Value, c: &mut Client, out: &Output) -> Result<(), Error> {
    let v = reply(c.allow_withdrawn_extension(req(r)).await.map_err(st)?)?;
    out.ok(&v, || updates_text(&v));
    Ok(())
}

fn publisher_text(p: &Value) -> String {
    format!(
        "{} ({})",
        s(&p["name"]),
        if p["trusted"] == true {
            "trusted"
        } else {
            "not trusted here"
        }
    )
}

fn names(v: &Value) -> String {
    let l: Vec<&str> = rows(v).iter().map(|x| s(&x["name"])).collect();
    if l.is_empty() {
        "none".into()
    } else {
        l.join(", ")
    }
}

fn row_text(x: &Value) -> String {
    let version = x["latest"]["version"].as_str().unwrap_or("withdrawn");
    let installed = match &x["installed"] {
        Value::Null => String::new(),
        i if i["same_publisher"] != true => {
            "  [another extension with this id is installed]".into()
        }
        i if i["pinned"] == true => format!("  [{} installed, pinned]", s(&i["version"])),
        i if i["update"] == true => format!("  [{} installed, update]", s(&i["version"])),
        i => format!("  [{} installed]", s(&i["version"])),
    };
    let categories: Vec<&str> = rows(&x["categories"]).iter().map(s).collect();
    format!(
        "{} {version}  {}{installed}\n  {}\n  by {}; registry {}{}{}\n  permissions: {}",
        s(&x["id"]),
        s(&x["name"]),
        s(&x["description"]),
        publisher_text(&x["publisher"]),
        s(&x["registry"]),
        if x["expired"] == true {
            " (index expired)"
        } else {
            ""
        },
        if categories.is_empty() {
            String::new()
        } else {
            format!("; {}", categories.join(", "))
        },
        names(&x["latest"]["permissions"]),
    ) + &rating_text(&x["rating"])
}

fn rating_text(r: &Value) -> String {
    if r.is_null() {
        return String::new();
    }
    format!(
        "\n  rating: {} up, {} down, {} review(s): {}",
        r["up"],
        r["down"],
        r["reviews"],
        s(&r["url"])
    )
}

pub(super) async fn search(r: &Value, c: &mut Client, out: &Output) -> Result<(), Error> {
    let v = reply(c.search_marketplace(req(r)).await.map_err(st)?)?;
    out.ok(&v, || {
        if rows(&v["registries"]).is_empty() {
            return "no registries to search (oxytalon ext registry add)".into();
        }
        let shown = rows(&v["extensions"]);
        let mut l: Vec<String> = shown.iter().map(row_text).collect();
        l.push(format!("{} of {} shown", shown.len(), v["total"]));
        let categories: Vec<String> = rows(&v["categories"])
            .iter()
            .map(|c| format!("{} ({})", s(&c["name"]), c["count"]))
            .collect();
        if !categories.is_empty() {
            l.push(format!("categories: {}", categories.join(", ")));
        }
        for r in rows(&v["registries"]) {
            if let Some(e) = r["error"].as_str() {
                l.push(format!("registry {} is unusable: {e}", s(&r["name"])));
            }
        }
        plain(&l.join("\n"))
    });
    Ok(())
}

pub(super) async fn info(
    id: &str,
    registry: Option<String>,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = json!({ "id": id, "registry": registry });
    let v = reply(c.get_marketplace_extension(req(&r)).await.map_err(st)?)?;
    out.ok(&v, || {
        let mut l = Vec::new();
        for x in rows(&v["extensions"]) {
            l.push(row_text(x));
            l.push(format!("  key {}", s(&x["publisher"]["key"])));
            for p in rows(&x["latest"]["permissions"]) {
                l.push(format!(
                    "    {:<12} {}",
                    s(&p["name"]),
                    s(&p["description"])
                ));
            }
            l.push(format!("  provides: {}", names(&x["latest"]["provides"])));
            if let Some(needs) = x["latest"].get("requires") {
                l.push(format!("  requires: {needs}"));
            }
            for r in rows(&x["versions"]) {
                let gone = r["withdrawn"].as_str().map(|w| format!("  WITHDRAWN: {w}"));
                l.push(format!(
                    "  {:<14} {} bytes, sha256 {}{}",
                    s(&r["version"]),
                    r["size"],
                    s(&r["sha256"]),
                    gone.unwrap_or_default()
                ));
            }
        }
        plain(&l.join("\n"))
    });
    Ok(())
}

/// What a review from a registry shows of one extension.
fn item_text(i: &Value) -> String {
    let sig = &i["signature"];
    let mut l = vec![format!(
        "{} {} ({}){}",
        s(&i["id"]),
        s(&i["version"]),
        match i["installed"]["version"].as_str() {
            Some(v) => format!("{} from {v}", s(&i["change"])),
            None => s(&i["change"]).to_owned(),
        },
        match rows(&i["needed_by"]) {
            [] => String::new(),
            by => format!(
                ", needed by {}",
                by.iter().map(s).collect::<Vec<_>>().join(", ")
            ),
        }
    )];
    l.push(format!(
        "  by {} ({}), key fingerprint {}",
        s(&sig["publisher"]),
        if sig["trusted"] == true {
            "trusted"
        } else {
            "NOT trusted here"
        },
        s(&sig["fingerprint"])
    ));
    if i["publisher_changed"] == true {
        l.push("  ANOTHER PUBLISHER made the installed version; its grants are dropped".into());
    }
    if rows(&i["permissions"]).is_empty() {
        l.push("  permissions: none".into());
    }
    for p in rows(&i["permissions"]) {
        l.push(format!(
            "  permission {}: {}{}",
            s(&p["capability"]),
            s(&p["description"]),
            if p["granted"] == true {
                " (granted already)"
            } else {
                ""
            }
        ));
    }
    for c in rows(&i["commands"]) {
        l.push(format!("  command {} ({})", s(&c["name"]), s(&c["risk"])));
    }
    l.extend(super::settings::review_lines(&i["settings"]));
    if let Some(why) = i["refused"].as_str() {
        l.push(format!("  REFUSED: {why}"));
    }
    l.join("\n")
}

fn plan_text(v: &Value) -> String {
    let mut l: Vec<String> = rows(&v["items"]).iter().map(item_text).collect();
    let list = |v: &Value| rows(v).iter().map(s).collect::<Vec<_>>().join(", ");
    if !rows(&v["off"]).is_empty() {
        l.push(format!(
            "needs, installed and off: {} (--enable switches them on)",
            list(&v["off"])
        ));
    }
    if !rows(&v["modules_off"]).is_empty() {
        l.push(format!(
            "needs modules that are off: {}",
            list(&v["modules_off"])
        ));
    }
    for x in rows(&v["stops"]) {
        l.push(format!("{} will STOP: it {}", s(&x["id"]), s(&x["why"])));
    }
    // A refusal no flag lifts leaves nothing to run.
    let refused = |i: &&Value| i["refused"].is_string();
    let mut flags = String::new();
    for i in rows(&v["items"]).iter().filter(refused) {
        let flag = match i["confirm"].as_str() {
            Some("publisher_change") => " --accept-publisher-change",
            Some("downgrade") => " --allow-downgrade",
            _ => return plain(&(l.join("\n") + "\nnothing was installed, and it cannot be")),
        };
        if !flags.contains(flag) {
            flags.push_str(flag);
        }
    }
    l.push(format!(
        "nothing was installed; to install exactly this, grant the permissions above and switch \
         it on:\n  oxytalon ext get {}@{} --registry {} --grant --enable{flags} --confirm {}",
        s(&v["id"]),
        s(&v["version"]),
        s(&v["registry"]),
        s(&v["confirm"])
    ));
    plain(&l.join("\n"))
}

/// `ext get`: the review, or with a `confirm` the install.
pub(super) async fn get(r: &Value, c: &mut Client, out: &Output) -> Result<(), Error> {
    if r["confirm"].is_null() {
        let r = json!({ "id": r["id"], "version": r["version"], "registry": r["registry"] });
        let v = reply(c.review_market_install(req(&r)).await.map_err(st)?)?;
        out.ok(&v, || plan_text(&v));
        return Ok(());
    }
    let v = reply(c.market_install(req(r)).await.map_err(st)?)?;
    out.ok(&v, || {
        let mut l: Vec<String> = rows(&v["installed"])
            .iter()
            .map(|x| {
                let missing: Vec<&str> = rows(&x["missing_grants"]).iter().map(s).collect();
                let state = match x["blocked"].as_str() {
                    Some(why) => format!("not running: {why}"),
                    None if x["loaded"] == true => "loaded".into(),
                    None if !missing.is_empty() => format!("needs grant: {}", missing.join(", ")),
                    None => "off".into(),
                };
                format!("installed {} {}: {state}", s(&x["id"]), s(&x["version"]))
            })
            .collect();
        l.extend(rows(&v["notes"]).iter().map(|n| s(n).to_owned()));
        plain(&l.join("\n"))
    });
    Ok(())
}

/// Every directory below `dir` that holds a manifest, as paths with `/`.
/// Links are not followed and hidden directories are skipped.
fn bundle_dirs(dir: &Path) -> Result<Vec<String>, Error> {
    let mut found = Vec::new();
    let mut todo: Vec<(PathBuf, String, usize)> = vec![(dir.into(), String::new(), 0)];
    while let Some((at, rel, depth)) = todo.pop() {
        let fail = |e: std::io::Error| {
            Error::new(
                ErrorCode::NotFound,
                format!("cannot read {}: {e}", at.display()),
            )
        };
        if !rel.is_empty() && at.join(MANIFEST_FILE).is_file() {
            found.push(rel);
            continue;
        }
        for e in std::fs::read_dir(&at).map_err(fail)? {
            let e = e.map_err(fail)?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !e.file_type().map_err(fail)?.is_dir() || name.starts_with('.') || depth >= MAX_DEPTH
            {
                continue;
            }
            let below = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            todo.push((e.path(), below, depth + 1));
        }
    }
    found.sort();
    Ok(found)
}

/// Refuse a link: whoever hands in a bundle must not choose which other file
/// of the keeper's computer is read as part of it.
fn no_links(at: &Path, below: &Path) -> Result<(), Error> {
    let mut p = at.to_path_buf();
    for part in below.components() {
        p.push(part);
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_symlink()) {
            return Err(Error::invalid(format!("{} is a link", p.display())));
        }
    }
    Ok(())
}

/// A bundle to list, checked, with its component.
fn candidate(dir: &Path, rel: String) -> Result<(Candidate, Manifest, Vec<u8>), Error> {
    let at = dir.join(&rel);
    for f in [MANIFEST_FILE, SIGNATURE_FILE] {
        no_links(&at, Path::new(f))?;
    }
    let m = Manifest::parse(&read_text(&at.join(MANIFEST_FILE))?)
        .map_err(|e| Error::new(e.code, format!("{rel}: {}", e.message)))?;
    no_links(&at, Path::new(&m.component))?;
    let b = read_bundle(&at)?;
    if b.signature.is_empty() {
        return Err(Error::invalid(format!(
            "{rel} is not signed (no {SIGNATURE_FILE}); a registry lists signed bundles only"
        )));
    }
    let sig = Signature::parse(&b.signature)?;
    oxytalon_market::verify(&sig, &m.id, &m.version, &b.manifest, &b.component)
        .map_err(|e| Error::new(e.code, format!("{rel}: {}", e.message)))?;
    let c = Candidate {
        publisher: Publisher {
            name: sig.publisher,
            key: sig.key,
        },
        release: Release {
            path: rel,
            component: m.component.replace('\\', "/"),
            manifest_sha256: sha256_hex(b.manifest.as_bytes()),
            sha256: sha256_hex(&b.component),
            size: b.component.len() as u64,
            permissions: m.capabilities.clone(),
            provides: m.provides.clone(),
            requires: m.requires.clone(),
            version: m.version.clone(),
            released_ms: 0,
            withdrawn: None,
        },
        id: m.id.clone(),
        name: m.name.clone(),
        description: m.description.clone(),
        categories: m.categories.clone(),
    };
    Ok((c, m, b.component))
}

/// Every bundle below `dir`. One `prev` does not list is also compiled and
/// held to its manifest, as an install does.
fn candidates(dir: &Path, prev: Option<&Index>) -> Result<Vec<Candidate>, Error> {
    let host = oxytalon_ext::Host::new()?;
    let known = |c: &Candidate| {
        prev.iter()
            .flat_map(|p| &p.extensions)
            .filter(|x| x.id == c.id)
            .flat_map(|x| &x.versions)
            .any(|r| r.version == c.release.version)
    };
    bundle_dirs(dir)?
        .into_iter()
        .map(|rel| {
            let (c, m, component) = candidate(dir, rel)?;
            if !known(&c) {
                oxytalon_core::extensions::check_component(&host, &m, &component).map_err(|e| {
                    Error::new(e.code, format!("{}: {}", c.release.path, e.message))
                })?;
            }
            Ok(c)
        })
        .collect()
}

fn change_text(c: &Change) -> String {
    let list = |l: &[String]| {
        if l.is_empty() {
            "none".to_owned()
        } else {
            l.join(", ")
        }
    };
    match c {
        Change::NewPublisher { name, key } => format!(
            "NEW PUBLISHER {name} (its own claim)\n    {key}\n    fingerprint {}",
            key.fingerprint()
        ),
        Change::RenamedPublisher { name, was, key } => {
            format!("PUBLISHER {was} now calls itself {name}\n    {key}")
        }
        Change::NewExtension {
            id,
            version,
            publisher,
            permissions,
        } => format!(
            "new extension {id} {version} by {publisher}\n    permissions: {}",
            list(permissions)
        ),
        Change::NewVersion {
            id,
            version,
            new_permissions,
            older,
        } => format!(
            "new version {id} {version}{}{}",
            if *older {
                " (older than one listed)"
            } else {
                ""
            },
            if new_permissions.is_empty() {
                String::new()
            } else {
                format!("\n    NEW PERMISSIONS: {}", list(new_permissions))
            }
        ),
        Change::Withdrawn {
            id,
            version,
            reason,
        } => format!("withdrawn {id} {version}: {reason}"),
        Change::Removed { id, version } => format!(
            "REMOVED {id} {version}: its files are gone, and those who have it are not told"
        ),
    }
}

fn changes_text(l: &[Change]) -> String {
    if l.is_empty() {
        return "no extension changes".into();
    }
    let l: Vec<String> = l.iter().map(change_text).collect();
    plain(&l.join("\n"))
}

pub(super) fn check(dir: &Path, previous: Option<&Path>, out: &Output) -> Result<(), Error> {
    let path = dir.join(INDEX_FILE);
    no_links(dir, Path::new(INDEX_FILE))?;
    let now = if path.exists() {
        Some(read_text(&path)?)
    } else {
        None
    };
    let before = previous.map(read_text).transpose()?;
    // Without an earlier index there is only the file's own word for its
    // key, which is enough to compare the bundles with.
    let index = match (&before, &now) {
        (None, None) => None,
        (None, Some(text)) => Some(Index::open(text, &claimed_key(text)?)?),
        (Some(_), None) => {
            return Err(Error::invalid(format!("{INDEX_FILE} is gone")));
        }
        (Some(before), Some(text)) => {
            let key = claimed_key(before)?;
            let old = Index::open(before, &key)?;
            let new = Index::open(text, &key)?;
            if text != before && new.serial <= old.serial {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "{INDEX_FILE} was changed and its serial ({}) is not above the last one \
                         ({})",
                        new.serial, old.serial
                    ),
                ));
            }
            Some(new)
        }
    };
    let name = index.as_ref().map_or("registry", |i| i.name.as_str());
    let bundles = candidates(dir, index.as_ref())?;
    let next = build_index(index.as_ref(), name, bundles, &[], now_ms(), 90)?;
    let l = changes(index.as_ref(), &next);
    let text = format!(
        "every bundle is signed and matches its manifest\n{}",
        changes_text(&l)
    );
    // The text goes along for a check that runs without a terminal.
    let v = json!({
        "extensions": next.extensions.len(), "changes": l, "text": text,
        "serial": index.as_ref().map(|i| i.serial),
    });
    out.ok(&v, || text);
    Ok(())
}

pub(super) fn build(
    dir: &Path,
    key: &Path,
    name: Option<String>,
    valid_days: u32,
    withdraw: &[String],
    ratings: Option<&Path>,
    out: &Output,
) -> Result<(), Error> {
    let key = SecretKey::from_pem(&read_text(key)?)?;
    let path = dir.join(INDEX_FILE);
    // The last index says what was published: one that cannot be read is an
    // error, never a fresh start.
    let prev = if path.exists() {
        Some(Index::open(&read_text(&path)?, &key.public())?)
    } else {
        None
    };
    let name = name
        .or_else(|| prev.as_ref().map(|p| p.name.clone()))
        .ok_or_else(|| Error::invalid("a new registry needs --name"))?;
    let withdraw = withdraw
        .iter()
        .map(|w| {
            let (what, reason) = w.split_once('=')?;
            let (id, version) = what.split_once('@')?;
            Some(Withdraw {
                id: id.into(),
                version: version.into(),
                reason: reason.into(),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::invalid("--withdraw: write ID@VERSION=REASON"))?;
    let ratings = match ratings {
        Some(f) => Some(parse_ratings(&read_text(f)?)?),
        None => None,
    };
    let bundles = candidates(dir, prev.as_ref())?;
    let mut index = build_index(
        prev.as_ref(),
        &name,
        bundles,
        &withdraw,
        now_ms(),
        valid_days,
    )?;
    if let Some(r) = ratings {
        index.rate(r);
    }
    let changed = changes(prev.as_ref(), &index);
    let text = index.sign(&key)?;
    // Never half an index: written beside it, then renamed over it.
    let tmp = dir.join(format!("{INDEX_FILE}.new"));
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
    let public = key.public();
    let versions: usize = index.extensions.iter().map(|x| x.versions.len()).sum();
    let v = json!({
        "file": path.display().to_string(), "name": index.name, "serial": index.serial,
        "expires_ms": index.expires_ms, "extensions": index.extensions.len(),
        "changes": changed, "versions": versions, "key": public.to_string(), "fingerprint": public.fingerprint(),
    });
    out.ok(&v, || {
        format!(
            "{}\nwrote {} (serial {}): {} extension(s), {versions} version(s); renew it within \
             {valid_days} day(s)\nregistry key: {public}\nfingerprint:  {}",
            changes_text(&changed),
            path.display(),
            index.serial,
            index.extensions.len(),
            public.fingerprint()
        )
    });
    Ok(())
}
