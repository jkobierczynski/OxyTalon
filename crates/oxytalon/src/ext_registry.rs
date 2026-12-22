//! `oxytalon ext registry|search|info`: the registries a project looks
//! extensions up in, and making the index of one.

use std::path::{Path, PathBuf};

use oxytalon_api::{Client, pb};
use oxytalon_ext::{MANIFEST_FILE, Manifest};
use oxytalon_market::index::{
    Candidate, INDEX_FILE, Index, Publisher, Release, Withdraw, build as build_index,
};
use oxytalon_market::{SIGNATURE_FILE, SecretKey, Signature, sha256_hex};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Value, json};

use super::{RegistryCmd, plain, read_bundle, read_text};
use crate::{Output, st};

/// How deep below the registry's root bundles are looked for.
const MAX_DEPTH: usize = 5;

fn req(v: &Value) -> pb::MarketJsonRequest {
    pb::MarketJsonRequest {
        json: v.to_string(),
    }
}

fn reply(r: tonic::Response<pb::OrganizerJsonReply>) -> Result<Value, Error> {
    serde_json::from_str(&r.into_inner().json)
        .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn rows(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn days_left(expires_ms: i64) -> String {
    let left = expires_ms - now_ms();
    match left / 86_400_000 {
        _ if left <= 0 => "EXPIRED".into(),
        0 => "expires today".into(),
        d => format!("valid for {d} more day(s)"),
    }
}

fn now_ms() -> i64 {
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
        RegistryCmd::Build { .. } => {}
    }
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

fn candidate(dir: &Path, rel: String) -> Result<Candidate, Error> {
    let b = read_bundle(&dir.join(&rel))?;
    let m = Manifest::parse(&b.manifest)?;
    if b.signature.is_empty() {
        return Err(Error::invalid(format!(
            "{rel} is not signed (no {SIGNATURE_FILE}); a registry lists signed bundles only"
        )));
    }
    let sig = Signature::parse(&b.signature)?;
    oxytalon_market::verify(&sig, &m.id, &m.version, &b.manifest, &b.component)
        .map_err(|e| Error::new(e.code, format!("{rel}: {}", e.message)))?;
    Ok(Candidate {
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
            permissions: m.capabilities,
            provides: m.provides,
            version: m.version,
            released_ms: 0,
            withdrawn: None,
        },
        id: m.id,
        name: m.name,
        description: m.description,
        categories: m.categories,
    })
}

pub(super) fn build(
    dir: &Path,
    key: &Path,
    name: Option<String>,
    valid_days: u32,
    withdraw: &[String],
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
    let bundles = bundle_dirs(dir)?
        .into_iter()
        .map(|rel| candidate(dir, rel))
        .collect::<Result<Vec<_>, _>>()?;
    let index = build_index(
        prev.as_ref(),
        &name,
        bundles,
        &withdraw,
        now_ms(),
        valid_days,
    )?;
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
        "versions": versions, "key": public.to_string(), "fingerprint": public.fingerprint(),
    });
    out.ok(&v, || {
        format!(
            "wrote {} (serial {}): {} extension(s), {versions} version(s); renew it within \
             {valid_days} day(s)\nregistry key: {public}\nfingerprint:  {}",
            path.display(),
            index.serial,
            index.extensions.len(),
            public.fingerprint()
        )
    });
    Ok(())
}
