//! `UnpackJs`: a stored or given script taken apart for reading, with
//! `oxytalon_jsminer::unpack`: its obfuscated strings decoded, code kept in
//! strings written out and a bundle split into its modules. Nothing runs,
//! and nothing is stored, sent or audited. Like the beautifier it is a way
//! to look at a message, so it does not need the JS Miner module.

use std::sync::Arc;

use oxytalon_codec::beautify::beautify;
use oxytalon_jsminer::AssetKind;
use oxytalon_jsminer::unpack::{Module, Unpacked, file_names, unpack};
use oxytalon_model::{Error, ErrorCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::jobs::sha256_hex;
use crate::jsminer::{asset_url, code_of, page_lines};

/// Longest script taken apart.
const MAX_SCRIPT: usize = oxytalon_jsminer::MAX_ASSET;
/// Code in one answer that lists modules with their code. The first module
/// of an answer is always whole, so paging gets on.
const MAX_CODE: usize = 8 << 20;
/// Decoded strings listed when the caller names no number.
const DEFAULT_STRINGS: usize = 200;

/// The script last taken apart: listing its modules and then reading them
/// one by one are requests of their own.
pub(crate) struct Kept {
    hash: String,
    script: Arc<Unpacked>,
}

/// `UnpackJs`: which script, and either its modules or the code of one.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsUnpackReq {
    pub flow: Option<i64>,
    /// The flow's response as received, before a hook changed it.
    pub original: bool,
    pub script: Option<String>,
    /// The code of this module (its id, else its name), laid out.
    pub module: Option<String>,
    /// Only modules with this text in their id, name or code (any case).
    pub contains: Option<String>,
    /// Modules to pass over, and how many to list (0: all).
    pub skip: usize,
    pub limit: usize,
    /// List the modules with their code, laid out, and a `file` for each: a
    /// relative path of plain characters, no two the same.
    pub code: bool,
    /// Most names in a listed module's `requires` and `exports` (0: all).
    pub names: usize,
    /// Most decoded strings (0: 200).
    pub strings: usize,
    /// Of one module's code: the first line, from 1 (0: the first), how many
    /// (0: all), and the bytes to stop before (0: no limit).
    pub from_line: usize,
    pub lines: usize,
    pub max_bytes: usize,
}

impl Engine {
    pub fn js_unpack_json(&self, r: JsUnpackReq) -> Result<Value, Error> {
        let mut notes = Vec::new();
        let (url, text) = match (r.flow, &r.script) {
            (Some(_), Some(_)) => {
                return Err(Error::invalid("give a flow or a script, not both"));
            }
            (None, None) => return Err(Error::invalid("give a flow or a script")),
            (None, Some(text)) => (None, text.clone()),
            (Some(id), None) => {
                let d = self.shown_response(id, r.original, &mut notes)?;
                let f = &d.flow;
                let kind = oxytalon_jsminer::classify(&d.content_type, &f.path, &d.body);
                if kind == Some(AssetKind::Map) {
                    return Err(Error::invalid(format!(
                        "flow {id} is a source map: JS Miner lists the source files it has"
                    )));
                }
                if kind == Some(AssetKind::Inline) {
                    notes.push("these are the inline scripts of an HTML page".into());
                }
                let url = asset_url(f.scheme, &f.host, f.port, &f.target);
                (
                    Some(url),
                    code_of(kind.unwrap_or(AssetKind::Script), &d.body),
                )
            }
        };
        if text.len() > MAX_SCRIPT {
            return Err(Error::invalid(format!(
                "the script is {} bytes; at most {MAX_SCRIPT}",
                text.len()
            )));
        }
        let u = self.taken_apart(&text);
        notes.extend(u.notes.iter().cloned());
        let mut out = json!({
            "url": url,
            "size": text.len(),
            "format": u.format,
            "total_modules": u.modules.len(),
            "decoded": u.decoded,
            "layers": u.evaluated,
        });
        let more = match r.module.as_deref().filter(|m| !m.is_empty()) {
            Some(name) => one(&u, name, &r, &mut notes)?,
            None => list(&u, &r),
        };
        if let (Value::Object(out), Value::Object(more)) = (&mut out, more) {
            out.extend(more);
            out.insert("notes".into(), json!(notes));
        }
        Ok(out)
    }

    fn taken_apart(&self, text: &str) -> Arc<Unpacked> {
        let hash = sha256_hex(text.as_bytes());
        let lock = || self.unpacked.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(kept) = lock().as_ref().filter(|k| k.hash == hash) {
            return kept.script.clone();
        }
        let script = Arc::new(unpack(text));
        *lock() = Some(Kept {
            hash,
            script: script.clone(),
        });
        script
    }
}

fn laid_out(m: &Module) -> String {
    String::from_utf8_lossy(&beautify(m.code.trim().as_bytes()).bytes).into_owned()
}

/// One module with a page of its code.
fn one(u: &Unpacked, name: &str, r: &JsUnpackReq, notes: &mut Vec<String>) -> Result<Value, Error> {
    let m = u
        .modules
        .iter()
        .find(|m| m.id == name)
        .or_else(|| u.modules.iter().find(|m| m.name.as_deref() == Some(name)))
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("the script has no module {name:?}; list its modules first"),
            )
        })?;
    let text = laid_out(m);
    let page = page_lines(&text, r.from_line, r.lines, r.max_bytes);
    if page.line_cut {
        notes.push(format!(
            "line {} is longer than {} bytes and was cut",
            page.from, r.max_bytes
        ));
    }
    Ok(json!({
        "module": row(m, 0),
        "text": page.text,
        "from_line": page.from,
        "lines": page.lines,
        "total_lines": page.total,
        "next_line": page.next,
    }))
}

/// The modules a request asks for.
fn list(u: &Unpacked, r: &JsUnpackReq) -> Value {
    let want = r.contains.as_deref().unwrap_or("").to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&want);
    let found: Vec<(usize, &Module)> = u
        .modules
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            want.is_empty() || has(&m.id) || m.name.as_deref().is_some_and(has) || has(&m.code)
        })
        .collect();
    let limit = if r.limit == 0 { usize::MAX } else { r.limit };
    let files = if r.code {
        file_names(&u.modules)
    } else {
        Vec::new()
    };
    let mut rows = Vec::new();
    let mut bytes = 0;
    for (i, m) in found.iter().skip(r.skip).take(limit) {
        let mut v = row(m, r.names);
        if r.code {
            let code = laid_out(m);
            bytes += code.len();
            if bytes > MAX_CODE && !rows.is_empty() {
                break;
            }
            v["code"] = json!(code);
            v["file"] = json!(files[*i]);
        }
        rows.push(v);
    }
    let next = r.skip.saturating_add(rows.len());
    let strings = match r.strings {
        0 => DEFAULT_STRINGS,
        n => n,
    };
    json!({
        "matched_modules": found.len(),
        "next_skip": (next < found.len()).then_some(next),
        "modules": rows,
        "total_strings": u.strings.len(),
        "strings": u.strings.iter().take(strings).collect::<Vec<_>>(),
    })
}

fn row(m: &Module, names: usize) -> Value {
    let mut v = json!(m);
    v["size"] = json!(m.code.len());
    if names > 0 {
        for (key, all) in [("requires", &m.requires), ("exports", &m.exports)] {
            if all.len() > names {
                v[key] = json!(all[..names]);
                v[format!("total_{key}")] = json!(all.len());
            }
        }
    }
    v
}
