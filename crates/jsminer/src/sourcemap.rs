//! Source maps: the `sourceMappingURL` a script names (or carries inline),
//! parsing a map (version 3, index maps with `sections` flattened), the
//! original files in its `sourcesContent`, and the base64 VLQ `mappings`
//! that turn a position in the generated script back into one in an
//! original file.

use base64::Engine as _;
use oxytalon_model::{Confidence, Severity};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Collector, Cx, ItemKind, Limits, Report, SourceFile, extra};

/// Most sources listed from one map.
pub const MAX_SOURCES: usize = 5000;

/// A parsed source map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceMap {
    pub file: Option<String>,
    pub source_root: Option<String>,
    pub sources: Vec<String>,
    pub sources_content: Vec<Option<String>>,
    pub names: Vec<String>,
    /// The `mappings` string (of the first section for an index map).
    pub mappings: String,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    version: Option<Value>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default, rename = "sourceRoot")]
    source_root: Option<String>,
    #[serde(default)]
    sources: Vec<Option<String>>,
    #[serde(default, rename = "sourcesContent")]
    sources_content: Vec<Option<String>>,
    #[serde(default)]
    names: Vec<Value>,
    #[serde(default)]
    mappings: Option<String>,
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    #[serde(default)]
    map: Option<Box<Raw>>,
}

/// Does this body look like a source map (without parsing it whole)?
pub fn looks_like_map(body: &[u8]) -> bool {
    let head = &body[..body.len().min(4096)];
    let s = String::from_utf8_lossy(head);
    let s = s
        .trim_start_matches(")]}'")
        .trim_start_matches('\u{feff}')
        .trim_start();
    s.starts_with('{')
        && (s.contains("\"mappings\"") || s.contains("\"sections\""))
        && (s.contains("\"sources\"") || s.contains("\"sections\"") || s.contains("\"version\""))
}

/// Parse a source map. The XSSI prefix `)]}'` is allowed.
pub fn parse_map(text: &str) -> Result<SourceMap, String> {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let t = t.strip_prefix(")]}'").unwrap_or(t);
    let raw: Raw = serde_json::from_str(t).map_err(|e| format!("not a source map: {e}"))?;
    let mut out = SourceMap::default();
    flatten(raw, &mut out, 0)?;
    if out.sources.is_empty() && out.mappings.is_empty() {
        return Err("not a source map: no sources and no mappings".into());
    }
    Ok(out)
}

fn flatten(raw: Raw, out: &mut SourceMap, depth: u8) -> Result<(), String> {
    if let Some(v) = &raw.version
        && v.as_i64().is_some_and(|v| v != 3)
    {
        return Err(format!("source map version {v} is not supported"));
    }
    if out.file.is_none() {
        out.file = raw.file;
    }
    if out.source_root.is_none() {
        out.source_root = raw.source_root.filter(|r| !r.is_empty());
    }
    for (i, s) in raw.sources.into_iter().enumerate() {
        if out.sources.len() >= MAX_SOURCES {
            break;
        }
        out.sources.push(s.unwrap_or_default());
        out.sources_content
            .push(raw.sources_content.get(i).cloned().flatten());
    }
    out.names.extend(
        raw.names
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string)),
    );
    if out.mappings.is_empty() {
        out.mappings = raw.mappings.unwrap_or_default();
    }
    if depth < 2 {
        for s in raw.sections {
            if let Some(m) = s.map {
                flatten(*m, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// One mapping segment: generated column, then (source, line, column) in
/// the original file, all 0-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub gen_col: u32,
    pub source: Option<(u32, u32, u32)>,
}

/// Decode `mappings` into segments per generated line. Bad input ends the
/// decoding with an error naming the line.
pub fn decode_mappings(m: &str) -> Result<Vec<Vec<Segment>>, String> {
    let mut lines = Vec::new();
    let (mut src, mut sline, mut scol, mut _name) = (0i64, 0i64, 0i64, 0i64);
    for (n, line) in m.split(';').enumerate() {
        let mut segs = Vec::new();
        let mut gcol = 0i64;
        for seg in line.split(',').filter(|s| !s.is_empty()) {
            let v = vlq(seg).ok_or_else(|| format!("bad mapping on generated line {}", n + 1))?;
            gcol += v[0];
            let source = if v.len() >= 4 {
                src += v[1];
                sline += v[2];
                scol += v[3];
                if v.len() >= 5 {
                    _name += v[4];
                }
                if src < 0 || sline < 0 || scol < 0 {
                    return Err(format!("negative position on generated line {}", n + 1));
                }
                Some((src as u32, sline as u32, scol as u32))
            } else {
                None
            };
            if gcol < 0 {
                return Err(format!("negative column on generated line {}", n + 1));
            }
            segs.push(Segment {
                gen_col: gcol as u32,
                source,
            });
        }
        lines.push(segs);
    }
    Ok(lines)
}

/// Decode one segment's base64 VLQ values.
pub fn vlq(seg: &str) -> Option<Vec<i64>> {
    let mut out = Vec::new();
    let mut value = 0i64;
    let mut shift = 0u32;
    for c in seg.bytes() {
        let d = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as i64;
        if shift > 60 {
            return None;
        }
        value += (d & 31) << shift;
        if d & 32 != 0 {
            shift += 5;
        } else {
            let neg = value & 1 == 1;
            let v = value >> 1;
            out.push(if neg { -v } else { v });
            value = 0;
            shift = 0;
        }
    }
    (shift == 0 && !out.is_empty() && out.len() <= 5).then_some(out)
}

impl SourceMap {
    /// The original position of a generated one (0-based line and column):
    /// the source path and its 0-based line and column.
    pub fn lookup(&self, line: u32, col: u32) -> Option<(String, u32, u32)> {
        let lines = decode_mappings(&self.mappings).ok()?;
        let segs = lines.get(line as usize)?;
        let seg = segs.iter().rev().find(|s| s.gen_col <= col)?;
        let (s, l, c) = seg.source?;
        Some((self.sources.get(s as usize)?.clone(), l, c))
    }

    /// The path of source `i` with the source root applied.
    pub fn source_path(&self, i: usize) -> String {
        let s = self.sources.get(i).cloned().unwrap_or_default();
        match &self.source_root {
            Some(r) if !s.contains("://") && !s.starts_with('/') => {
                format!("{}/{}", r.trim_end_matches('/'), s)
            }
            _ => s,
        }
    }
}

/// Is a source a library's (bundled dependency or bundler runtime)?
pub fn is_library(path: &str) -> bool {
    path.contains("node_modules/")
        || path.contains("webpack/bootstrap")
        || path.contains("webpack/runtime")
        || path.starts_with("(webpack)")
        || path.contains("/~/")
        || path.contains("vite/")
        || path.contains("bower_components/")
}

/// Analyse a map asset: list its sources, hand back the original files
/// for analysis, raise the exposure hint.
pub(crate) fn analyze_map(url: &str, text: &str, limits: &Limits, r: &mut Report) {
    let map = match parse_map(text) {
        Ok(m) => m,
        Err(e) => {
            r.notes.push(e);
            return;
        }
    };
    let mut c = Collector::new(text, limits.max_items);
    let mut app = 0usize;
    let mut library = 0usize;
    let mut with_content = 0usize;
    let mut budget = limits.max_bytes;
    for i in 0..map.sources.len() {
        let path = map.source_path(i);
        let content = map.sources_content.get(i).cloned().flatten();
        if is_library(&path) {
            library += 1;
            continue;
        }
        app += 1;
        let has = content.is_some();
        c.add(
            ItemKind::Sourcemap,
            &path,
            0,
            extra([("source", json!(true)), ("has_content", json!(has))]),
        );
        if let Some(content) = content {
            with_content += 1;
            if content.len() <= budget {
                budget -= content.len();
                r.sources.push(SourceFile { path, content });
            } else if budget > 0 {
                r.truncated = true;
                r.notes.push(format!(
                    "the original files are larger than {} bytes; the rest were not analysed",
                    limits.max_bytes
                ));
                budget = 0;
            }
        }
    }
    if library > 0 {
        r.notes.push(format!(
            "{library} library sources (node_modules, bundler runtime) not listed"
        ));
    }
    let (severity, detail) = if with_content > 0 {
        (
            Severity::Medium,
            format!(
                "The source map {url} is reachable and carries the original source of {with_content} application files ({app} listed)."
            ),
        )
    } else {
        (
            Severity::Low,
            format!("The source map {url} is reachable and names {app} application source files."),
        )
    };
    c.hint(
        "jsminer/source-map-exposed",
        "Source map exposed",
        severity,
        Confidence::High,
        url,
        detail,
        0,
    );
    c.finish(r);
}

/// The source map a script names: `//# sourceMappingURL=...` (also the old
/// `//@` and the `/*# ... */` form). The last one counts.
pub(crate) fn references(url: &str, cx: &Cx<'_>, c: &mut Collector<'_>, r: &mut Report) {
    let mut found = None;
    for com in &cx.lx.comments {
        let t = cx.lx.comment(com);
        let body = t
            .trim_start_matches("//")
            .trim_start_matches("/*")
            .trim_end_matches("*/")
            .trim();
        let body = body
            .strip_prefix('#')
            .or_else(|| body.strip_prefix('@'))
            .map(str::trim_start);
        if let Some(v) = body.and_then(|b| b.strip_prefix("sourceMappingURL="))
            && let Some(v) = v.split_whitespace().next()
        {
            found = Some((v.to_string(), com.start));
        }
    }
    let Some((v, at)) = found else {
        return;
    };
    if let Some(data) = v.strip_prefix("data:") {
        match data_uri(data) {
            Some(bytes) => {
                c.add(
                    ItemKind::Sourcemap,
                    "inline source map",
                    at,
                    extra([("inline", json!(true)), ("bytes", json!(bytes.len()))]),
                );
                r.inline_map = Some(bytes);
            }
            None => r
                .notes
                .push("an inline source map could not be decoded".into()),
        }
        return;
    }
    let resolved = resolve_url(url, &v);
    c.add(
        ItemKind::Sourcemap,
        &resolved,
        at,
        extra([("referenced", json!(true))]),
    );
    r.map_url = Some(resolved);
}

/// The source map URL a `SourceMap` or `X-SourceMap` response header names,
/// resolved against the script's URL.
pub fn map_from_header(script_url: &str, value: &str) -> Option<String> {
    let v = value.trim();
    (!v.is_empty() && !v.starts_with("data:")).then(|| resolve_url(script_url, v))
}

/// The `<script>.map` guess for a script without a reference.
pub fn guess_map_url(script_url: &str) -> Option<String> {
    let base = script_url.split(['?', '#']).next()?;
    let file = base.rsplit('/').next()?;
    (file.ends_with(".js") || file.ends_with(".mjs") || file.ends_with(".cjs"))
        .then(|| format!("{base}.map"))
}

/// The bytes of a `data:` URI body (after `data:`): base64 or
/// percent-encoded.
fn data_uri(data: &str) -> Option<Vec<u8>> {
    let (meta, payload) = data.split_once(',')?;
    if meta.split(';').any(|p| p.eq_ignore_ascii_case("base64")) {
        base64::engine::general_purpose::STANDARD
            .decode(payload.trim())
            .ok()
            .or_else(|| {
                base64::engine::general_purpose::URL_SAFE
                    .decode(payload.trim())
                    .ok()
            })
    } else {
        Some(percent_decode(payload))
    }
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Resolve `rel` against `base` (RFC 3986 in the common cases: absolute,
/// scheme-relative, root-relative and relative references, dot segments
/// removed). With no usable base, `rel` comes back as it is.
pub fn resolve_url(base: &str, rel: &str) -> String {
    let rel = rel.trim();
    if rel.contains("://")
        && rel.split("://").next().is_some_and(|s| {
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        })
    {
        return rel.to_string();
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return rel.to_string();
    };
    if let Some(r) = rel.strip_prefix("//") {
        return format!("{scheme}://{r}");
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = format!("{scheme}://{}", &rest[..auth_end]);
    let base_path = rest[auth_end..].split(['?', '#']).next().unwrap_or("");
    let (path, tail) = match rel.find(['?', '#']) {
        Some(p) => (&rel[..p], &rel[p..]),
        None => (rel, ""),
    };
    let joined = if path.starts_with('/') {
        path.to_string()
    } else if path.is_empty() {
        base_path.to_string()
    } else {
        let dir = base_path.rsplit_once('/').map_or("", |(d, _)| d);
        format!("{dir}/{path}")
    };
    let mut segs: Vec<&str> = Vec::new();
    let parts: Vec<&str> = joined.split('/').collect();
    for (i, s) in parts.iter().enumerate() {
        match *s {
            "." => {
                if i == parts.len() - 1 {
                    segs.push("");
                }
            }
            ".." => {
                if segs.len() > 1 {
                    segs.pop();
                }
                if i == parts.len() - 1 {
                    segs.push("");
                }
            }
            _ => segs.push(s),
        }
    }
    let mut p = segs.join("/");
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    format!("{origin}{p}{tail}")
}
