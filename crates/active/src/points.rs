//! Insertion points: the places in a request where a rule can put a value
//! (ZAP "variants"). Adapted from brainproxy's `scan/active/points.rs`
//! (Apache-2.0), itself modelled on OWASP ZAP's variant classes.
//!
//! Query and form parameters, JSON and XML values and multipart fields are
//! used by default; URL path segments, cookies and selected headers are
//! opt-in, as are the names of parameters, keys, cookies and headers
//! (`PointOptions::names`). Each point can be rebuilt into a full request with
//! [`inject`], which re-encodes the value for its location and fixes
//! `Content-Length`.

mod graphql;
mod protobuf;

use std::ops::Range;

use serde::Serialize;
use serde_json::Value;

use crate::encode::{
    cookie_encode, filename_encode, form_encode, header_name_encode, path_segment_encode,
    percent_decode, url_decode, xml_encode,
};
use crate::raw::{find, request_line, split_head_body, update_content_length};

/// File extensions of static assets: one file per directory is enough to attack.
const ASSET_EXT: &[&str] = &[
    "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
    "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm", "wasm",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PointKind {
    Query,
    Form,
    Json,
    Cookie,
    Header,
    Multipart,
    Xml,
    Path,
    /// A GraphQL variable or inline argument literal.
    Graphql,
    /// A string or number field of a gRPC or protobuf message body.
    Protobuf,
    /// The name of a query or form parameter, a JSON key, a cookie or a header; its value stays.
    Name,
}

impl PointKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PointKind::Query => "query",
            PointKind::Form => "form",
            PointKind::Json => "json",
            PointKind::Cookie => "cookie",
            PointKind::Header => "header",
            PointKind::Multipart => "multipart",
            PointKind::Xml => "xml",
            PointKind::Path => "path",
            PointKind::Graphql => "graphql",
            PointKind::Protobuf => "protobuf",
            PointKind::Name => "name",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Loc {
    /// Index of the name=value pair in the query or form body.
    Pair(usize),
    Json(Vec<JsonKey>),
    /// A path under `variables` in a GraphQL JSON body.
    GraphqlVar {
        batch: Option<usize>,
        path: Vec<JsonKey>,
    },
    /// Byte range of an inline literal in the decoded `query` string.
    GraphqlArg {
        batch: Option<usize>,
        range: Range<usize>,
        kind: graphql::LitKind,
    },
    /// A field of a protobuf message in the body: its message among the
    /// body's frames (when there are several), its frame prefix's offset and
    /// the fields leading to it.
    Protobuf {
        message: Option<usize>,
        frame: Option<usize>,
        path: Vec<protobuf::Step>,
    },
    Cookie(usize),
    Header(String),
    /// Byte range of the value in the body.
    Body(Range<usize>),
    /// Byte range of a multipart file name in the body.
    FileName(Range<usize>),
    /// Index of the segment in the path split on `/`.
    Segment(usize),
    Name(NameLoc),
    /// An input the request does not carry: added so a rule can attack it.
    Added {
        kind: AddedKind,
        name: String,
    },
}

/// Where an [`InsertionPoint::added`] input is put when a rule injects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedKind {
    Query,
    Form,
    Header,
    Cookie,
}

/// Where a name is: the pair, key, cookie or header whose name it is.
#[derive(Debug, Clone, PartialEq)]
enum NameLoc {
    Query(usize),
    Form(usize),
    Json(Vec<JsonKey>),
    Cookie(usize),
    Header(String),
}

#[derive(Debug, Clone, PartialEq)]
enum JsonKey {
    Field(String),
    Index(usize),
}

/// One place in a request a rule can inject into.
#[derive(Debug, Clone, PartialEq)]
pub struct InsertionPoint {
    pub kind: PointKind,
    /// Parameter name (decoded); for JSON, a path like `user.tags[0]`; for XML,
    /// one like `order.item[1].@id`; for a multipart file, `field.filename`;
    /// for a URL path, `path[1]`. A name point is `name:` and the name.
    pub name: String,
    /// Original value (decoded); for a name point, the name.
    pub value: String,
    loc: Loc,
}

impl InsertionPoint {
    /// Its name with its kind (`query:id`, `name:cookie:sid`): tells points of
    /// one name apart. A finding's parameter is this label, so de-duplication
    /// keeps points distinct.
    pub fn label(&self) -> String {
        match self.kind {
            PointKind::Name => {
                let of = match &self.loc {
                    Loc::Name(NameLoc::Query(_)) => "query",
                    Loc::Name(NameLoc::Form(_)) => "form",
                    Loc::Name(NameLoc::Json(_)) => "json",
                    Loc::Name(NameLoc::Cookie(_)) => "cookie",
                    _ => "header",
                };
                format!(
                    "name:{of}:{}",
                    self.name.strip_prefix("name:").unwrap_or(&self.name)
                )
            }
            PointKind::Graphql => self
                .graphql_label()
                .unwrap_or_else(|| format!("graphql:{}", self.name)),
            PointKind::Protobuf => match &self.loc {
                Loc::Protobuf {
                    message: Some(i), ..
                } => format!("protobuf[{i}]:{}", self.name),
                _ => format!("protobuf:{}", self.name),
            },
            kind => format!("{}:{}", kind.as_str(), self.name),
        }
    }
}

impl InsertionPoint {
    fn graphql_label(&self) -> Option<String> {
        let batch = match &self.loc {
            Loc::GraphqlVar { batch, .. } | Loc::GraphqlArg { batch, .. } => *batch,
            _ => return None,
        };
        let prefix = batch.map(|i| format!("[{i}]")).unwrap_or_default();
        Some(format!("graphql{prefix}:{}", self.name))
    }

    /// An insertion point for an input the request does not carry (a hidden
    /// parameter, header or cookie that mining found), so a rule can add it
    /// with its payload. `seed` is the value it starts with (the baseline
    /// carries it too). Returns `None` for a kind that cannot be added this
    /// way (JSON, XML, multipart, path, a name point).
    pub fn added(kind: PointKind, name: &str, seed: &str) -> Option<InsertionPoint> {
        let added = match kind {
            PointKind::Query => AddedKind::Query,
            PointKind::Form => AddedKind::Form,
            PointKind::Header => AddedKind::Header,
            PointKind::Cookie => AddedKind::Cookie,
            _ => return None,
        };
        if name.is_empty() {
            return None;
        }
        Some(InsertionPoint {
            kind,
            name: name.to_string(),
            value: seed.to_string(),
            loc: Loc::Added {
                kind: added,
                name: name.to_string(),
            },
        })
    }
}

/// Which places to pull points from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointOptions {
    pub query: bool,
    pub form: bool,
    pub json: bool,
    pub multipart: bool,
    pub xml: bool,
    pub path: bool,
    pub cookies: bool,
    /// GraphQL variables and inline argument literals (when the body is GraphQL).
    pub graphql: bool,
    /// String and number fields of gRPC and protobuf bodies (read without a
    /// schema; when the body is protobuf).
    pub protobuf: bool,
    /// Header names to inject into (e.g. User-Agent, Referer, X-Forwarded-For).
    pub headers: Vec<String>,
    /// Also attack the names of query and form parameters, JSON keys, cookies
    /// (with `cookies`) and headers (of `headers`) that the other options select.
    pub names: bool,
}

/// The default headers attacked when headers are enabled.
pub const DEFAULT_HEADERS: &[&str] = &["User-Agent", "Referer", "X-Forwarded-For"];

impl Default for PointOptions {
    fn default() -> Self {
        Self {
            query: true,
            form: true,
            json: true,
            multipart: true,
            xml: true,
            path: false,
            cookies: false,
            graphql: true,
            protobuf: true,
            headers: Vec::new(),
            names: false,
        }
    }
}

/// Headers whose name isn't attacked, even when named: the request would no
/// longer reach its target or be read whole.
const FIXED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "content-type",
    "connection",
    "cookie",
];

fn split_target(head: &str) -> (&str, &str, &str) {
    request_line(head)
}

fn pairs(s: &str) -> Vec<(&str, &str)> {
    s.split('&')
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect()
}

fn content_type(raw: &[u8]) -> String {
    crate::raw::header(raw, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The path of a request target, as a byte range: after any scheme and
/// authority, up to the query.
fn path_range(target: &str) -> Range<usize> {
    let end = target.find('?').unwrap_or(target.len());
    let start = match target[..end]
        .find("://")
        .filter(|_| !target.starts_with('/'))
    {
        Some(i) => target[i + 3..end].find('/').map_or(end, |p| i + 3 + p),
        None => 0,
    };
    start..end
}

/// Whether a path segment looks like a generated value: a number, a UUID or a
/// long hex id.
fn is_id_segment(seg: &str) -> bool {
    let hex_run = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    let uuid = seg.len() == 36 && {
        let groups: Vec<&str> = seg.split('-').collect();
        groups.len() == 5
            && groups
                .iter()
                .zip([8, 4, 4, 4, 12])
                .all(|(g, len)| hex_run(g, len))
    };
    let number = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
    number || uuid || (seg.len() >= 16 && hex_run(seg, seg.len()))
}

fn is_asset(target: &str) -> bool {
    let path = &target[path_range(target)];
    let file = path.rsplit('/').next().unwrap_or("");
    file.rsplit_once('.')
        .is_some_and(|(_, ext)| ASSET_EXT.iter().any(|a| ext.eq_ignore_ascii_case(a)))
}

/// The route of a request target's path: ids and an asset's file name are
/// replaced, so `/users/1` and `/users/2` are one route. Used for per-host and
/// per-route de-duplication of targets.
pub fn route(target: &str) -> String {
    let path = &target[path_range(target)];
    let mut segments: Vec<&str> = path
        .split('/')
        .map(|seg| if is_id_segment(seg) { "{id}" } else { seg })
        .collect();
    if let Some(file) = segments.last_mut().filter(|_| is_asset(target)) {
        *file = "{asset}";
    }
    segments.join("/")
}

/// A route key that also keeps query "pages" apart: the [`route`] plus the
/// query's parameters with ID-like values collapsed to `{id}`, sorted by
/// name. So `index.php?page=login` and `index.php?page=dns-lookup` are
/// distinct (a router query picks the page), while `/users?id=1` and
/// `/users?id=2` are one (an ID value). Used to pick subtree scan targets so
/// router-style apps are not folded into a single target.
pub fn route_with_query(target: &str) -> String {
    let base = route(target);
    let Some((_, query)) = target.split_once('?') else {
        return base;
    };
    let query = query.split('#').next().unwrap_or(query);
    if query.is_empty() {
        return base;
    }
    let mut params: Vec<String> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (name, value) = p.split_once('=').unwrap_or((p, ""));
            let value = if is_id_segment(value) { "{id}" } else { value };
            format!("{name}={value}")
        })
        .collect();
    params.sort();
    format!("{base}?{}", params.join("&"))
}

/// All insertion points of a raw request.
pub fn points(raw: &[u8], opts: &PointOptions) -> Vec<InsertionPoint> {
    let mut out = Vec::new();
    let (head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(head);
    let (_, target, _) = split_target(&head);
    if opts.query
        && let Some((_, q)) = target.split_once('?')
    {
        for (i, (k, v)) in pairs(q).into_iter().enumerate() {
            if !k.is_empty() {
                out.push(InsertionPoint {
                    kind: PointKind::Query,
                    name: url_decode(k),
                    value: url_decode(v),
                    loc: Loc::Pair(i),
                });
            }
        }
    }
    if opts.path {
        let path = &target[path_range(target)];
        if path.starts_with('/') {
            for (i, seg) in path
                .split('/')
                .enumerate()
                .filter(|(_, seg)| !seg.is_empty())
            {
                out.push(InsertionPoint {
                    kind: PointKind::Path,
                    name: format!("path[{}]", i - 1),
                    value: percent_decode(seg),
                    loc: Loc::Segment(i),
                });
            }
        }
    }
    let ct = content_type(raw);
    if opts.form && ct.contains("application/x-www-form-urlencoded") {
        let b = String::from_utf8_lossy(body);
        for (i, (k, v)) in pairs(&b).into_iter().enumerate() {
            if !k.is_empty() {
                out.push(InsertionPoint {
                    kind: PointKind::Form,
                    name: url_decode(k),
                    value: url_decode(v),
                    loc: Loc::Pair(i),
                });
            }
        }
    }
    if opts.graphql && ct.contains("application/graphql") {
        let body = String::from_utf8_lossy(body);
        let max = graphql::MAX_POINTS.saturating_sub(out.len());
        graphql_arg_points(None, &body, &mut out, max);
    } else if opts.graphql
        && ct.contains("json")
        && let Ok(v) = serde_json::from_slice::<Value>(body)
        && is_graphql_body(&v)
    {
        graphql_points(&v, &mut out);
    } else if opts.json
        && ct.contains("json")
        && let Ok(v) = serde_json::from_slice::<Value>(body)
    {
        json_leaves(&v, &mut Vec::new(), &mut out);
    }
    if opts.protobuf
        && let Some(how) = protobuf::carried(&ct)
    {
        let max = protobuf::MAX_POINTS;
        for f in protobuf::points(body, how, max) {
            out.push(InsertionPoint {
                kind: PointKind::Protobuf,
                name: f.name,
                value: f.value,
                loc: Loc::Protobuf {
                    message: f.message,
                    frame: f.frame,
                    path: f.path,
                },
            });
        }
    }
    if opts.multipart {
        let body_start = raw.len() - body.len();
        let range = |r: &Range<usize>| r.start - body_start..r.end - body_start;
        for part in multipart_parts(raw) {
            let text = |r: &Range<usize>| String::from_utf8_lossy(&raw[r.clone()]).into_owned();
            match &part.filename {
                Some(file) => out.push(InsertionPoint {
                    kind: PointKind::Multipart,
                    name: format!("{}.filename", part.name),
                    value: if raw[..file.start].ends_with(b"\"") {
                        unquote(&text(file))
                    } else {
                        text(file)
                    },
                    loc: Loc::FileName(range(file)),
                }),
                None => out.push(InsertionPoint {
                    kind: PointKind::Multipart,
                    value: text(&part.value),
                    loc: Loc::Body(range(&part.value)),
                    name: part.name,
                }),
            }
        }
    }
    if opts.xml && ct.contains("xml") {
        for (name, value, range) in xml_values(body).unwrap_or_default() {
            out.push(InsertionPoint {
                kind: PointKind::Xml,
                name,
                value,
                loc: Loc::Body(range),
            });
        }
    }
    if opts.cookies {
        let mut idx = 0;
        for v in crate::raw::header_values(raw, "cookie") {
            for c in v.split(';') {
                let (k, val) = c.split_once('=').unwrap_or((c, ""));
                if !k.trim().is_empty() {
                    out.push(InsertionPoint {
                        kind: PointKind::Cookie,
                        name: k.trim().to_string(),
                        value: val.trim().to_string(),
                        loc: Loc::Cookie(idx),
                    });
                }
                idx += 1;
            }
        }
    }
    for name in &opts.headers {
        let value = crate::raw::header(raw, name).unwrap_or_default();
        out.push(InsertionPoint {
            kind: PointKind::Header,
            name: name.clone(),
            value,
            loc: Loc::Header(name.clone()),
        });
    }
    if opts.names {
        name_points(raw, opts, &mut out);
    }
    out
}

fn name_point(shown: &str, name: &str, loc: NameLoc) -> InsertionPoint {
    InsertionPoint {
        kind: PointKind::Name,
        name: format!("name:{shown}"),
        value: name.to_string(),
        loc: Loc::Name(loc),
    }
}

fn name_points(raw: &[u8], opts: &PointOptions, out: &mut Vec<InsertionPoint>) {
    let (head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(head);
    let (_, target, _) = split_target(&head);
    if let Some((_, q)) = target.split_once('?').filter(|_| opts.query) {
        for (i, (k, _)) in pairs(q).into_iter().enumerate() {
            if !k.is_empty() {
                let k = url_decode(k);
                out.push(name_point(&k, &k, NameLoc::Query(i)));
            }
        }
    }
    let ct = content_type(raw);
    if opts.form && ct.contains("application/x-www-form-urlencoded") {
        for (i, (k, _)) in pairs(&String::from_utf8_lossy(body))
            .into_iter()
            .enumerate()
        {
            if !k.is_empty() {
                let k = url_decode(k);
                out.push(name_point(&k, &k, NameLoc::Form(i)));
            }
        }
    }
    if opts.json
        && ct.contains("json")
        && let Ok(v) = serde_json::from_slice::<Value>(body)
        && !(opts.graphql && is_graphql_body(&v))
    {
        json_keys(&v, &mut Vec::new(), out);
    }
    if opts.cookies {
        let mut i = 0;
        for v in crate::raw::header_values(raw, "cookie") {
            for c in v.split(';') {
                let name = c.split_once('=').map_or(c, |(k, _)| k).trim();
                if !name.is_empty() {
                    out.push(name_point(name, name, NameLoc::Cookie(i)));
                }
                i += 1;
            }
        }
    }
    for name in &opts.headers {
        if FIXED_HEADERS.iter().any(|f| f.eq_ignore_ascii_case(name)) {
            continue;
        }
        if crate::raw::header(raw, name).is_some() {
            out.push(name_point(name, name, NameLoc::Header(name.clone())));
        }
    }
}

fn json_keys(v: &Value, path: &mut Vec<JsonKey>, out: &mut Vec<InsertionPoint>) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                path.push(JsonKey::Field(k.clone()));
                out.push(name_point(&json_path(path), k, NameLoc::Json(path.clone())));
                json_keys(child, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                path.push(JsonKey::Index(i));
                json_keys(child, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn is_graphql_item(v: &Value) -> bool {
    v.get("query").and_then(Value::as_str).is_some()
        || v.get("extensions")
            .and_then(|e| e.get("persistedQuery"))
            .is_some_and(|p| !p.is_null())
}

fn is_graphql_body(v: &Value) -> bool {
    match v {
        Value::Object(_) => is_graphql_item(v),
        Value::Array(a) => a.iter().take(32).any(is_graphql_item),
        _ => false,
    }
}

fn graphql_arg_points(batch: Option<usize>, doc: &str, out: &mut Vec<InsertionPoint>, max: usize) {
    for p in graphql::arg_points(doc, max) {
        out.push(InsertionPoint {
            kind: PointKind::Graphql,
            name: format!("arg:{}", p.path),
            value: p.value,
            loc: Loc::GraphqlArg {
                batch,
                range: p.range,
                kind: p.kind,
            },
        });
    }
}

fn graphql_var_leaves(
    v: &Value,
    path: &mut Vec<JsonKey>,
    batch: Option<usize>,
    out: &mut Vec<InsertionPoint>,
) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                path.push(JsonKey::Field(k.clone()));
                graphql_var_leaves(child, path, batch, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                path.push(JsonKey::Index(i));
                graphql_var_leaves(child, path, batch, out);
                path.pop();
            }
        }
        leaf => {
            if out.len() >= graphql::MAX_POINTS {
                return;
            }
            let value = match leaf {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            out.push(InsertionPoint {
                kind: PointKind::Graphql,
                name: format!("var:{}", json_path(path)),
                value,
                loc: Loc::GraphqlVar {
                    batch,
                    path: path.clone(),
                },
            });
        }
    }
}

fn graphql_points(v: &Value, out: &mut Vec<InsertionPoint>) {
    let one = |item: &Value, batch: Option<usize>, out: &mut Vec<InsertionPoint>| {
        if let Some(vars) = item.get("variables") {
            graphql_var_leaves(vars, &mut Vec::new(), batch, out);
        }
        if let Some(q) = item.get("query").and_then(Value::as_str) {
            let max = graphql::MAX_POINTS.saturating_sub(out.len());
            graphql_arg_points(batch, q, out, max);
        }
    };
    match v {
        Value::Object(_) => one(v, None, out),
        Value::Array(a) => {
            for (i, item) in a.iter().take(32).enumerate() {
                if is_graphql_item(item) {
                    one(item, Some(i), out);
                }
            }
        }
        _ => {}
    }
}

fn json_leaves(v: &Value, path: &mut Vec<JsonKey>, out: &mut Vec<InsertionPoint>) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                path.push(JsonKey::Field(k.clone()));
                json_leaves(child, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                path.push(JsonKey::Index(i));
                json_leaves(child, path, out);
                path.pop();
            }
        }
        leaf => {
            let value = match leaf {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            out.push(InsertionPoint {
                kind: PointKind::Json,
                name: json_path(path),
                value,
                loc: Loc::Json(path.clone()),
            });
        }
    }
}

fn json_path(path: &[JsonKey]) -> String {
    let mut s = String::new();
    for k in path {
        match k {
            JsonKey::Field(f) => {
                if !s.is_empty() {
                    s.push('.');
                }
                s.push_str(f);
            }
            JsonKey::Index(i) => s.push_str(&format!("[{i}]")),
        }
    }
    s
}

/// A part of a multipart/form-data body, with byte ranges in the whole request.
#[derive(Clone)]
pub struct MultipartPart {
    pub name: String,
    pub filename: Option<Range<usize>>,
    pub value: Range<usize>,
    /// The whole part, from just after its leading delimiter to just before the next.
    pub span: Range<usize>,
}

pub fn multipart_parts(raw: &[u8]) -> Vec<MultipartPart> {
    let boundary = crate::raw::header(raw, "content-type").and_then(|ct| {
        if !ct.to_ascii_lowercase().starts_with("multipart/form-data") {
            return None;
        }
        ct.split(';').find_map(|p| {
            p.trim()
                .strip_prefix("boundary=")
                .map(|b| b.trim_matches('"').to_string())
        })
    });
    let Some(boundary) = boundary.filter(|b| !b.is_empty()) else {
        return vec![];
    };
    let body_start = split_head_body(raw).0.len();
    let delim = format!("--{boundary}").into_bytes();
    let mut marks = Vec::new();
    let mut at = body_start;
    while let Some(i) = find(&raw[at..], &delim) {
        let mark = at + i;
        at = mark + delim.len();
        let closing = raw[at..].starts_with(b"--");
        let rest = &raw[at + if closing { 2 } else { 0 }..];
        let padding = rest
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let line_end = rest[padding..].starts_with(b"\r\n") || (closing && rest.len() == padding);
        if line_end && (mark == body_start || raw[..mark].ends_with(b"\r\n")) {
            marks.push(mark);
            if closing {
                break;
            }
        }
    }
    let mut out = Vec::new();
    for pair in marks.windows(2) {
        let (start, end) = (pair[0] + delim.len(), pair[1]);
        let part = &raw[start..end];
        let Some(h) = find(part, b"\r\n\r\n") else {
            continue;
        };
        let mut line_start = start;
        let disposition = part[..h].split(|&b| b == b'\n').find_map(|line| {
            let at = line_start;
            line_start += line.len() + 1;
            let lower = line.to_ascii_lowercase();
            lower
                .starts_with(b"content-disposition")
                .then_some((at, line))
        });
        let Some((at, line)) = disposition else {
            continue;
        };
        let params = disposition_params(line);
        let param = |name: &str| {
            params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, r)| r.start + at..r.end + at)
        };
        let Some(name) = param("name") else { continue };
        let value_end = if part.ends_with(b"\r\n") {
            end - 2
        } else {
            end
        };
        out.push(MultipartPart {
            name: String::from_utf8_lossy(&raw[name]).into_owned(),
            filename: param("filename"),
            value: start + h + 4..value_end.max(start + h + 4),
            span: start..end,
        });
    }
    out
}

/// `raw` with the file part `part` replaced by a `filename` of `content_type`
/// holding `body`; the other parts and the boundary are kept. Content-Length is
/// fixed. Used by the file-upload rule and the Upload Scanner.
pub fn replace_file_part(
    raw: &[u8],
    part: &MultipartPart,
    filename: &str,
    content_type: &str,
    body: &[u8],
) -> Vec<u8> {
    let span = &raw[part.span.clone()];
    let header_end = find(span, b"\r\n\r\n").map(|i| i + 4).unwrap_or(span.len());
    // The part header lines before Content-Disposition stay; rebuild from there.
    let field = part.name.replace(['"', '\r', '\n'], "");
    let mut headers = format!(
        "Content-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n\
         Content-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    let _ = header_end;
    let mut out = raw[..part.span.start].to_vec();
    out.append(&mut headers);
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&raw[part.span.end..]);
    update_content_length(&out)
}

/// `raw` with the plain (non-file) field `part`'s value replaced by `value`,
/// keeping its part headers and every other part. Content-Length is fixed.
/// Used by the Upload Scanner's SSRF-via-URL-field technique.
pub fn replace_field_value(raw: &[u8], part: &MultipartPart, value: &[u8]) -> Vec<u8> {
    let mut out = raw[..part.value.start].to_vec();
    out.extend_from_slice(value);
    out.extend_from_slice(&raw[part.value.end..]);
    update_content_length(&out)
}

fn disposition_params(line: &[u8]) -> Vec<(String, Range<usize>)> {
    let mut out = Vec::new();
    let mut i = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    while i < line.len() {
        i += 1;
        let key_start = i;
        while i < line.len() && line[i] != b'=' && line[i] != b';' {
            i += 1;
        }
        if line.get(i) != Some(&b'=') {
            continue;
        }
        let key = String::from_utf8_lossy(&line[key_start..i])
            .trim()
            .to_ascii_lowercase();
        i += 1;
        while matches!(line.get(i), Some(b' ' | b'\t')) {
            i += 1;
        }
        let range = if line.get(i) == Some(&b'"') {
            let start = i + 1;
            i = start;
            while i < line.len() && line[i] != b'"' {
                i += if line[i] == b'\\' { 2 } else { 1 };
            }
            i = i.min(line.len());
            start..i
        } else {
            let start = i;
            while i < line.len() && line[i] != b';' && line[i] != b'\r' {
                i += 1;
            }
            let len = line[start..i]
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t'))
                .map_or(0, |p| p + 1);
            start..start + len
        };
        out.push((key, range));
        while i < line.len() && line[i] != b';' {
            i += 1;
        }
    }
    out
}

/// The values of an XML document: leaf element text and attributes, each with
/// its dotted name, decoded value and byte range. `None` for anything
/// malformed, so other text sent as XML yields no points.
fn xml_values(body: &[u8]) -> Option<Vec<(String, String, Range<usize>)>> {
    let s = std::str::from_utf8(body).ok()?;
    if !s
        .strip_prefix('\u{feff}')
        .unwrap_or(s)
        .trim_start()
        .starts_with('<')
    {
        return None;
    }
    let mut out: Vec<(String, String, Range<usize>)> = Vec::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut seen_root = false;
    let mut i = 0;
    while let Some(off) = s[i..].find('<') {
        let at = i + off;
        let rest = &s[at..];
        let skip_to = [("<?", "?>"), ("<!--", "-->"), ("<![CDATA[", "]]>")]
            .into_iter()
            .find_map(|(open, close)| rest.starts_with(open).then_some(close));
        if let Some(close) = skip_to {
            i = at + rest.find(close)? + close.len();
        } else if rest.starts_with("<!") {
            i = at + doctype_len(rest)?;
        } else if let Some(end_tag) = rest.strip_prefix("</") {
            let gt = end_tag.find('>')?;
            if stack.pop() != Some(end_tag[..gt].trim_end()) {
                return None;
            }
            i = at + 2 + gt + 1;
        } else {
            if stack.is_empty() && seen_root {
                return None;
            }
            seen_root = true;
            let name_end = rest[1..].find(|c: char| c.is_whitespace() || c == '/' || c == '>')? + 1;
            if name_end == 1 {
                return None;
            }
            stack.push(&rest[1..name_end]);
            let mut j = at + name_end;
            let self_closing = loop {
                j += s[j..].find(|c: char| !c.is_whitespace())?;
                if s[j..].starts_with("/>") {
                    j += 2;
                    break true;
                }
                if s[j..].starts_with('>') {
                    j += 1;
                    break false;
                }
                let eq = j + s[j..].find('=')?;
                let attr = s[j..eq].trim_end();
                let quote_at = eq + 1 + s[eq + 1..].find(|c: char| !c.is_whitespace())?;
                let quote = s[quote_at..]
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\''))?;
                let value_at = quote_at + 1;
                let value_end = value_at + s[value_at..].find(quote)?;
                if attr != "xmlns" && !attr.starts_with("xmlns:") {
                    let name = format!("{}.@{attr}", stack.join("."));
                    out.push((
                        name,
                        crate::encode::unescape_html4(&s[value_at..value_end]),
                        value_at..value_end,
                    ));
                }
                j = value_end + 1;
            };
            if self_closing {
                stack.pop();
            } else if let Some((value, range)) = xml_leaf_text(s, j) {
                out.push((stack.join("."), value, range));
            }
            i = j;
        }
    }
    if !seen_root || !stack.is_empty() {
        return None;
    }
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (name, _, _) in &mut out {
        let n = seen.entry(name.clone()).or_default();
        if *n > 0 {
            name.push_str(&format!("[{n}]"));
        }
        *n += 1;
    }
    Some(out)
}

fn doctype_len(s: &str) -> Option<usize> {
    let mut in_subset = false;
    for (i, c) in s.char_indices() {
        match c {
            '[' => in_subset = true,
            ']' => in_subset = false,
            '>' if !in_subset => return Some(i + 1),
            _ => {}
        }
    }
    None
}

fn xml_leaf_text(s: &str, start: usize) -> Option<(String, Range<usize>)> {
    let lt = start + s[start..].find('<')?;
    if s[lt..].starts_with("</") {
        return Some((crate::encode::unescape_html4(&s[start..lt]), start..lt));
    }
    let inner = s[lt..]
        .strip_prefix("<![CDATA[")
        .filter(|_| s[start..lt].trim().is_empty())?;
    let close = inner.find("]]>")?;
    let end = lt + "<![CDATA[".len() + close + "]]>".len();
    s[end..]
        .starts_with("</")
        .then(|| (inner[..close].to_string(), lt..end))
}

fn unquote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

/// The request with `point` set to `value`. With `encode`, the value is escaped
/// for its context; without it, inserted as-is. `Content-Length` is updated.
pub fn inject(raw: &[u8], point: &InsertionPoint, value: &str, encode: bool) -> Vec<u8> {
    let (raw_head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(raw_head).into_owned();
    let out = match (&point.kind, &point.loc) {
        (PointKind::Query, Loc::Pair(i)) => {
            let (method, target, version) = split_target(&head);
            let Some((path, q)) = target.split_once('?') else {
                return raw.to_vec();
            };
            let new_q = replace_pair(
                q,
                *i,
                &if encode {
                    form_encode(value)
                } else {
                    value.to_string()
                },
            );
            let line_end = find(raw, b"\r\n").unwrap_or(raw.len());
            let mut out = format!("{method} {path}?{new_q} {version}").into_bytes();
            out.extend_from_slice(&raw[line_end..]);
            out
        }
        (PointKind::Form, Loc::Pair(i)) => {
            let b = String::from_utf8_lossy(body);
            let new_b = replace_pair(
                &b,
                *i,
                &if encode {
                    form_encode(value)
                } else {
                    value.to_string()
                },
            );
            [head.as_bytes(), new_b.as_bytes()].concat()
        }
        (PointKind::Json, Loc::Json(path)) => {
            let Ok(mut v) = serde_json::from_slice::<Value>(body) else {
                return raw.to_vec();
            };
            if let Some(slot) = json_slot(&mut v, path) {
                *slot = Value::String(value.to_string());
            }
            [
                head.as_bytes(),
                serde_json::to_string(&v).unwrap_or_default().as_bytes(),
            ]
            .concat()
        }
        (PointKind::Graphql, Loc::GraphqlVar { batch, path }) => {
            let Some(out) = graphql::inject_var(raw, *batch, path, value) else {
                return raw.to_vec();
            };
            out
        }
        (PointKind::Graphql, Loc::GraphqlArg { batch, range, kind }) => {
            let _ = kind;
            let Some(out) = graphql::inject_arg(raw, *batch, range.clone(), value, encode) else {
                return raw.to_vec();
            };
            out
        }
        (PointKind::Protobuf, Loc::Protobuf { frame, path, .. }) => {
            let Some(new_body) = protobuf::inject(body, *frame, path, value) else {
                return raw.to_vec();
            };
            [raw_head, new_body.as_slice()].concat()
        }
        (PointKind::Cookie, Loc::Cookie(idx)) => {
            let encoded = if encode {
                cookie_encode(value)
            } else {
                value.to_string()
            };
            rebuild_cookie(&head, body, *idx, |name, _| format!("{name}={encoded}"))
        }
        (PointKind::Header, Loc::Header(name)) => {
            return crate::raw::set_header(raw, name, value);
        }
        (PointKind::Path, Loc::Segment(i)) => {
            let (method, target, version) = split_target(&head);
            let range = path_range(target);
            let encoded = if encode {
                path_segment_encode(value)
            } else {
                value.to_string()
            };
            let path = target[range.clone()]
                .split('/')
                .enumerate()
                .map(|(n, seg)| if n == *i { encoded.as_str() } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            let line_end = find(raw, b"\r\n").unwrap_or(raw.len());
            let mut out = format!(
                "{method} {}{path}{} {version}",
                &target[..range.start],
                &target[range.end..]
            )
            .into_bytes();
            out.extend_from_slice(&raw[line_end..]);
            out
        }
        (_, Loc::Added { kind, name }) => {
            return inject_added(raw, *kind, name, value, encode);
        }
        (PointKind::Name, Loc::Name(at)) => return inject_name(raw, at, value, encode),
        (kind, Loc::Body(range) | Loc::FileName(range)) if body.get(range.clone()).is_some() => {
            let escaped = match (&point.loc, kind) {
                _ if !encode => value.to_string(),
                (Loc::FileName(_), _) => {
                    filename_encode(value, body[..range.start].ends_with(b"\""))
                }
                (_, PointKind::Xml) => xml_encode(value),
                _ => value.to_string(),
            };
            [
                raw_head,
                &body[..range.start],
                escaped.as_bytes(),
                &body[range.end..],
            ]
            .concat()
        }
        _ => raw.to_vec(),
    };
    update_content_length(&out)
}

/// Rebuild the `Cookie` header's `idx`th cookie with `f(name, value)`.
fn rebuild_cookie(
    head: &str,
    body: &[u8],
    idx: usize,
    f: impl Fn(&str, &str) -> String,
) -> Vec<u8> {
    let mut n = 0;
    let lines: Vec<String> = head
        .trim_end_matches("\r\n")
        .split("\r\n")
        .map(|line| {
            let Some((k, v)) = line.split_once(':') else {
                return line.to_string();
            };
            if !k.trim().eq_ignore_ascii_case("cookie") {
                return line.to_string();
            }
            let parts: Vec<String> = v
                .split(';')
                .map(|c| {
                    let this = n;
                    n += 1;
                    let (name, value) = c.split_once('=').unwrap_or((c, ""));
                    if this == idx {
                        f(name.trim(), value)
                    } else {
                        c.trim().to_string()
                    }
                })
                .collect();
            format!("{k}: {}", parts.join("; "))
        })
        .collect();
    [lines.join("\r\n").as_bytes(), b"\r\n\r\n", body].concat()
}

/// Add an input the request did not carry, with `value`, so a rule can attack
/// a hidden parameter, header or cookie. Query and form parameters are
/// appended (form bodies get their `Content-Length` fixed); a header is added;
/// a cookie is appended to the `Cookie` header, or one is started.
fn inject_added(raw: &[u8], kind: AddedKind, name: &str, value: &str, encode: bool) -> Vec<u8> {
    match kind {
        AddedKind::Query => {
            let (raw_head, _) = split_head_body(raw);
            let head = String::from_utf8_lossy(raw_head).into_owned();
            let (method, target, version) = split_target(&head);
            let v = if encode {
                form_encode(value)
            } else {
                value.to_string()
            };
            let n = if encode {
                form_encode(name)
            } else {
                name.to_string()
            };
            let sep = if target.contains('?') { '&' } else { '?' };
            let line_end = find(raw, b"\r\n").unwrap_or(raw.len());
            let mut out = format!("{method} {target}{sep}{n}={v} {version}").into_bytes();
            out.extend_from_slice(&raw[line_end..]);
            out
        }
        AddedKind::Form => {
            let (raw_head, body) = split_head_body(raw);
            let head = String::from_utf8_lossy(raw_head);
            let v = if encode {
                form_encode(value)
            } else {
                value.to_string()
            };
            let n = if encode {
                form_encode(name)
            } else {
                name.to_string()
            };
            let b = String::from_utf8_lossy(body);
            let sep = if b.is_empty() { "" } else { "&" };
            let new_body = format!("{b}{sep}{n}={v}");
            let out = [head.as_bytes(), new_body.as_bytes()].concat();
            crate::raw::update_content_length(&out)
        }
        AddedKind::Header => {
            // set_header adds the header when it is absent; a name already
            // present would be replaced, which is fine for a hidden one.
            crate::raw::set_header(raw, name, value)
        }
        AddedKind::Cookie => {
            let (raw_head, body) = split_head_body(raw);
            let head = String::from_utf8_lossy(raw_head).into_owned();
            let v = if encode {
                cookie_encode(value)
            } else {
                value.to_string()
            };
            let pair = format!("{name}={v}");
            if let Some(existing) = crate::raw::header(raw, "cookie") {
                let merged = format!("{}; {pair}", existing.trim());
                crate::raw::set_header(raw, "Cookie", &merged)
            } else {
                // No Cookie header yet: add one. set_header appends it.
                let _ = (head, body);
                crate::raw::set_header(raw, "Cookie", &pair)
            }
        }
    }
}

fn inject_name(raw: &[u8], at: &NameLoc, value: &str, encode: bool) -> Vec<u8> {
    let (raw_head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(raw_head).into_owned();
    let form = |v: &str| {
        if encode {
            form_encode(v)
        } else {
            v.to_string()
        }
    };
    let rename = |pair: &str| match pair.split_once('=') {
        Some((_, v)) => format!("{}={v}", form(value)),
        None => form(value),
    };
    let out = match at {
        NameLoc::Query(i) => {
            let (method, target, version) = split_target(&head);
            let Some((path, q)) = target.split_once('?') else {
                return raw.to_vec();
            };
            let new_q = map_pair(q, *i, rename);
            let line_end = find(raw, b"\r\n").unwrap_or(raw.len());
            [
                format!("{method} {path}?{new_q} {version}").as_bytes(),
                &raw[line_end..],
            ]
            .concat()
        }
        NameLoc::Form(i) => {
            let new_b = map_pair(&String::from_utf8_lossy(body), *i, rename);
            [head.as_bytes(), new_b.as_bytes()].concat()
        }
        NameLoc::Json(path) => {
            let Ok(mut v) = serde_json::from_slice::<Value>(body) else {
                return raw.to_vec();
            };
            let Some((JsonKey::Field(key), parent)) = path.split_last() else {
                return raw.to_vec();
            };
            if let Some(Value::Object(m)) = json_slot(&mut v, parent) {
                *m = std::mem::take(m)
                    .into_iter()
                    .map(|(k, child)| {
                        if k == *key {
                            (value.to_string(), child)
                        } else {
                            (k, child)
                        }
                    })
                    .collect();
            }
            [
                head.as_bytes(),
                serde_json::to_string(&v).unwrap_or_default().as_bytes(),
            ]
            .concat()
        }
        NameLoc::Cookie(idx) => {
            let name = if encode {
                cookie_encode(value).replace('=', "%3D")
            } else {
                value.to_string()
            };
            rebuild_cookie(&head, body, *idx, |_, v| {
                if v.is_empty() {
                    name.clone()
                } else {
                    format!("{name}={v}")
                }
            })
        }
        NameLoc::Header(header) => {
            let name = header_name_encode(value);
            let mut done = false;
            let lines: Vec<String> = head
                .trim_end_matches("\r\n")
                .split("\r\n")
                .enumerate()
                .filter_map(|(n, line)| match line.split_once(':') {
                    Some((k, v)) if n > 0 && !done && k.trim().eq_ignore_ascii_case(header) => {
                        done = true;
                        (!name.is_empty()).then(|| format!("{name}:{v}"))
                    }
                    _ => Some(line.to_string()),
                })
                .collect();
            [lines.join("\r\n").as_bytes(), b"\r\n\r\n", body].concat()
        }
    };
    update_content_length(&out)
}

fn map_pair(s: &str, index: usize, f: impl Fn(&str) -> String) -> String {
    s.split('&')
        .enumerate()
        .map(|(i, p)| if i == index { f(p) } else { p.to_string() })
        .collect::<Vec<_>>()
        .join("&")
}

/// The request with the query or form pair of `point` renamed to `name` and set
/// to `value`, both URL-encoded; None for other points.
pub fn inject_named(
    raw: &[u8],
    point: &InsertionPoint,
    name: &str,
    value: &str,
) -> Option<Vec<u8>> {
    let Loc::Pair(i) = point.loc else { return None };
    let pair = format!("{}={}", form_encode(name), form_encode(value));
    let (raw_head, body) = split_head_body(raw);
    let head = String::from_utf8_lossy(raw_head).into_owned();
    let out = match point.kind {
        PointKind::Query => {
            let (method, target, version) = split_target(&head);
            let (path, q) = target.split_once('?')?;
            let line_end = find(raw, b"\r\n").unwrap_or(raw.len());
            let new_q = replace_whole_pair(q, i, &pair);
            [
                format!("{method} {path}?{new_q} {version}").as_bytes(),
                &raw[line_end..],
            ]
            .concat()
        }
        PointKind::Form => {
            let new_b = replace_whole_pair(&String::from_utf8_lossy(body), i, &pair);
            [head.as_bytes(), new_b.as_bytes()].concat()
        }
        _ => return None,
    };
    Some(update_content_length(&out))
}

/// The request with the JSON value of `point` replaced by what `value` makes of
/// the original, so it can be any JSON type; None for other points.
pub fn inject_json(
    raw: &[u8],
    point: &InsertionPoint,
    value: impl FnOnce(Value) -> Value,
) -> Option<Vec<u8>> {
    if let Loc::GraphqlVar { batch, path } = &point.loc {
        let out = graphql::inject_var_json(raw, *batch, path, value)?;
        return Some(update_content_length(&out));
    }
    let Loc::Json(path) = &point.loc else {
        return None;
    };
    let (raw_head, body) = split_head_body(raw);
    let mut v = serde_json::from_slice::<Value>(body).ok()?;
    let slot = json_slot(&mut v, path)?;
    *slot = value(slot.take());
    let out = [raw_head, serde_json::to_string(&v).ok()?.as_bytes()].concat();
    Some(update_content_length(&out))
}

fn replace_whole_pair(s: &str, index: usize, pair: &str) -> String {
    s.split('&')
        .enumerate()
        .map(|(i, p)| if i == index { pair } else { p })
        .collect::<Vec<_>>()
        .join("&")
}

fn replace_pair(s: &str, index: usize, raw_value: &str) -> String {
    s.split('&')
        .enumerate()
        .map(|(i, p)| {
            if i == index {
                let name = p.split_once('=').map(|(k, _)| k).unwrap_or(p);
                format!("{name}={raw_value}")
            } else {
                p.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn json_slot<'a>(v: &'a mut Value, path: &[JsonKey]) -> Option<&'a mut Value> {
    let mut cur = v;
    for k in path {
        cur = match k {
            JsonKey::Field(f) => cur.get_mut(f.as_str())?,
            JsonKey::Index(i) => cur.get_mut(*i)?,
        };
    }
    Some(cur)
}

#[cfg(test)]
mod tests;
