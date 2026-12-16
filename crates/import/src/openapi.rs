//! OpenAPI 3.x and Swagger 2.0: each operation becomes one request with
//! example values.

use std::collections::HashSet;

use oxytalon_model::{Error, Scheme};
use serde_json::{Map, Value};

use crate::example::{Doc, scalar};
use crate::url::{Url, default_port, host_header};
use crate::{
    Kind, Operation, Options, Parsed, Skipped, UNSAFE_METHODS, clean_target, is_token, pct,
    request_head,
};

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
/// Multipart boundary for generated form bodies.
const BOUNDARY: &str = "----OxyTalonImportBoundary7MA4YWxk";

/// Where an operation's requests go.
#[derive(Debug, Clone)]
struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
    /// Base path without a trailing `/`.
    path: String,
}

/// One parameter with its example value.
struct Param {
    name: String,
    /// `path`, `query`, `header` or `cookie`.
    loc: String,
    value: Value,
    /// Arrays and objects in a query become several parameters.
    explode: bool,
}

/// A request body: its media type, value and the fields that are files.
struct Body {
    media: String,
    value: Value,
    files: HashSet<String>,
    /// For XML: the root element name.
    xml_name: Option<String>,
}

pub(crate) fn parse(root: &Value, opts: &Options, kind: Kind) -> Result<Parsed, Error> {
    let doc = Doc { root };
    let title = root.get("info").map(|i| {
        let t = i.get("title").and_then(Value::as_str).unwrap_or("API");
        match i.get("version").and_then(Value::as_str) {
            Some(v) => format!("{t} {v}"),
            None => t.to_string(),
        }
    });
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::invalid("the description has no \"paths\""))?;
    let mut operations = Vec::new();
    let mut skipped = Vec::new();
    for (path, item) in paths {
        let item = doc.resolve(item);
        for &m in METHODS {
            let Some(op) = item.get(m).filter(|o| o.is_object()) else {
                continue;
            };
            let method = m.to_ascii_uppercase();
            let label = match op.get("operationId").and_then(Value::as_str) {
                Some(id) => format!("{id}: {method} {path}"),
                None => format!("{method} {path}"),
            };
            if !opts.include_unsafe && UNSAFE_METHODS.contains(&method.as_str()) {
                skipped.push(Skipped {
                    label,
                    reason: "PUT, PATCH and DELETE are skipped unless unsafe methods are included"
                        .into(),
                });
                continue;
            }
            let built = origin(&doc, kind, item, op, opts)
                .map(|o| build(&doc, kind, &o, path, &method, item, op));
            match built {
                Ok(mut operation) => {
                    operation.key = Some(format!("{method} {path}"));
                    operation.label = label;
                    operations.push(operation);
                }
                Err(reason) => skipped.push(Skipped { label, reason }),
            }
        }
    }
    if operations.is_empty() && skipped.is_empty() {
        return Err(Error::invalid("the description has no operations"));
    }
    Ok(Parsed {
        model: None,
        kind,
        title,
        operations,
        skipped,
    })
}

/// The origin and base path for an operation, with the base URL applied.
fn origin(
    doc: &Doc<'_>,
    kind: Kind,
    item: &Value,
    op: &Value,
    opts: &Options,
) -> Result<Origin, String> {
    let declared: Option<Result<Origin, String>> = match kind {
        Kind::Swagger => swagger_origin(doc.root),
        _ => [op, item, doc.root]
            .into_iter()
            .find_map(|v| {
                v.get("servers")
                    .and_then(Value::as_array)
                    .and_then(|s| s.first())
            })
            .map(server_origin),
    };
    let declared = declared.transpose()?;
    let no_server = "the description names no server; give a base URL".to_string();
    match (&opts.base_url, declared) {
        (Some(b), declared) => {
            let path = if b.path.is_empty() {
                declared.map(|d| d.path).unwrap_or_default()
            } else {
                b.path.clone()
            };
            Ok(Origin {
                scheme: b.scheme,
                host: b.host.clone(),
                port: b.port,
                path,
            })
        }
        (None, Some(d)) if !d.host.is_empty() => Ok(d),
        (None, Some(d)) => Err(format!(
            "the server URL is relative ({:?}); give a base URL",
            if d.path.is_empty() { "/" } else { &d.path }
        )),
        (None, None) => Err(no_server),
    }
}

/// An OpenAPI 3 server object. A relative URL gives an empty host.
fn server_origin(server: &Value) -> Result<Origin, String> {
    let mut url = server
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("/")
        .to_string();
    if let Some(vars) = server.get("variables").and_then(Value::as_object) {
        for (name, var) in vars {
            let default = var.get("default").map(scalar).unwrap_or_default();
            url = url.replace(&format!("{{{name}}}"), &default);
        }
    }
    if url.contains("://") {
        let u = Url::parse(&url).map_err(|e| e.message)?;
        let path = u
            .target
            .split('?')
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        Ok(Origin {
            scheme: u.scheme,
            host: u.host,
            port: u.port,
            path: path.to_string(),
        })
    } else if url.starts_with("//") {
        // Scheme-relative: assume HTTPS.
        server_origin(&serde_json::json!({ "url": format!("https:{url}") }))
    } else {
        let path = format!("/{}", url.trim_matches('/'));
        Ok(Origin {
            scheme: Scheme::Https,
            host: String::new(),
            port: 443,
            path: path.trim_end_matches('/').to_string(),
        })
    }
}

/// Swagger 2: `schemes`, `host` and `basePath`.
fn swagger_origin(root: &Value) -> Option<Result<Origin, String>> {
    let base = root
        .get("basePath")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let schemes: Vec<&str> = root
        .get("schemes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let scheme = if schemes.is_empty() || schemes.contains(&"https") {
        "https"
    } else {
        schemes[0]
    };
    match root.get("host").and_then(Value::as_str) {
        Some(h) => Some(server_origin(&serde_json::json!({
            "url": format!("{scheme}://{h}{base}")
        }))),
        None => Some(Ok(Origin {
            scheme: Scheme::Https,
            host: String::new(),
            port: 443,
            path: base,
        })),
    }
}

fn build(
    doc: &Doc<'_>,
    kind: Kind,
    o: &Origin,
    path: &str,
    method: &str,
    item: &Value,
    op: &Value,
) -> Operation {
    let params = params(doc, kind, item, op);
    let body = match kind {
        Kind::Swagger => swagger_body(doc, op, &params.1),
        _ => op
            .get("requestBody")
            .and_then(|b| openapi_body(doc, doc.resolve(b))),
    };
    let params = params.0;

    // Path: base path, then the template with path parameters filled in.
    let mut p = path.to_string();
    for prm in params.iter().filter(|p| p.loc == "path") {
        p = p.replace(&format!("{{{}}}", prm.name), &pct(&scalar(&prm.value), b""));
    }
    let p = fill_unknown(&p);
    let mut target = clean_target(&format!(
        "{}{}",
        o.path,
        if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        }
    ));

    let mut query = Vec::new();
    for prm in params.iter().filter(|p| p.loc == "query") {
        match (&prm.value, prm.explode) {
            (Value::Array(items), true) => {
                for v in items {
                    query.push(format!("{}={}", pct(&prm.name, b""), pct(&scalar(v), b",")));
                }
            }
            (Value::Object(m), true) => {
                for (k, v) in m {
                    query.push(format!("{}={}", pct(k, b""), pct(&scalar(v), b",")));
                }
            }
            (v, _) => query.push(format!("{}={}", pct(&prm.name, b""), pct(&scalar(v), b","))),
        }
    }
    if !query.is_empty() {
        target.push(if target.contains('?') { '&' } else { '?' });
        target.push_str(&query.join("&"));
    }

    let mut headers = Vec::new();
    headers.push(("Accept".to_string(), accept(kind, doc, op)));
    for prm in params.iter().filter(|p| p.loc == "header") {
        let skip = [
            "accept",
            "content-type",
            "authorization",
            "host",
            "content-length",
        ];
        if is_token(&prm.name) && !skip.contains(&prm.name.to_ascii_lowercase().as_str()) {
            headers.push((prm.name.clone(), scalar(&prm.value)));
        }
    }
    let cookies: Vec<String> = params
        .iter()
        .filter(|p| p.loc == "cookie" && is_token(&p.name))
        .map(|p| format!("{}={}", p.name, pct(&scalar(&p.value), b"")))
        .collect();
    if !cookies.is_empty() {
        headers.push(("Cookie".to_string(), cookies.join("; ")));
    }
    let mut body_bytes = Vec::new();
    if let Some(b) = body {
        let (ct, bytes) = render_body(&b);
        headers.push(("Content-Type".to_string(), ct));
        body_bytes = bytes;
    }
    let head = request_head(
        method,
        &target,
        &host_header(o.scheme, &o.host, o.port),
        &headers,
        body_bytes.len(),
    );
    Operation {
        key: None,
        label: String::new(),
        method: method.to_string(),
        scheme: o.scheme,
        host: o.host.clone(),
        port: if o.port == 0 {
            default_port(o.scheme)
        } else {
            o.port
        },
        target,
        head,
        body: body_bytes,
        http2: false,
        response: None,
    }
}

/// `{name}` left in a path (an undeclared parameter) becomes `1`.
fn fill_unknown(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    let mut rest = p;
    while let Some(start) = rest.find('{') {
        match rest[start..].find('}') {
            Some(end) => {
                out.push_str(&rest[..start]);
                out.push('1');
                rest = &rest[start + end + 1..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// The operation's parameters (path-item ones overridden by the
/// operation's), and for Swagger the raw `body`/`formData` parameters.
fn params<'a>(
    doc: &Doc<'a>,
    kind: Kind,
    item: &'a Value,
    op: &'a Value,
) -> (Vec<Param>, Vec<&'a Value>) {
    let mut raw: Vec<&Value> = Vec::new();
    for list in [item.get("parameters"), op.get("parameters")] {
        for p in list.and_then(Value::as_array).into_iter().flatten() {
            let p = doc.resolve(p);
            let key = |v: &Value| {
                (
                    v.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    v.get("in")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                )
            };
            let k = key(p);
            raw.retain(|q| key(q) != k);
            raw.push(p);
        }
    }
    let mut out = Vec::new();
    let mut swagger_body = Vec::new();
    for p in raw {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let loc = p.get("in").and_then(Value::as_str).unwrap_or("query");
        if matches!(loc, "body" | "formData") {
            swagger_body.push(p);
            continue;
        }
        let (value, explode) = match kind {
            Kind::Swagger => (
                p.get("x-example")
                    .cloned()
                    .unwrap_or_else(|| doc.example(p)),
                p.get("collectionFormat").and_then(Value::as_str) == Some("multi"),
            ),
            _ => {
                let default_explode =
                    matches!(p.get("style").and_then(Value::as_str), None | Some("form"))
                        && matches!(loc, "query" | "cookie");
                (
                    param_example(doc, p),
                    p.get("explode")
                        .and_then(Value::as_bool)
                        .unwrap_or(default_explode),
                )
            }
        };
        out.push(Param {
            name: name.to_string(),
            loc: loc.to_string(),
            value,
            explode,
        });
    }
    (out, swagger_body)
}

/// An OpenAPI 3 parameter's example: `example`, `examples`, its schema, or
/// its `content` media type.
fn param_example(doc: &Doc<'_>, p: &Value) -> Value {
    if let Some(v) = p.get("example") {
        return v.clone();
    }
    if let Some(v) = first_example(doc, p.get("examples")) {
        return v;
    }
    if let Some(s) = p.get("schema") {
        return doc.example(s);
    }
    if let Some((_, media)) = p
        .get("content")
        .and_then(Value::as_object)
        .and_then(|c| c.iter().next())
    {
        if let Some(v) = media.get("example") {
            return v.clone();
        }
        if let Some(s) = media.get("schema") {
            return doc.example(s);
        }
    }
    Value::String("test".into())
}

/// The value of the first entry of an OpenAPI `examples` map.
fn first_example(doc: &Doc<'_>, examples: Option<&Value>) -> Option<Value> {
    let (_, e) = examples?.as_object()?.iter().next()?;
    doc.resolve(e).get("value").cloned()
}

/// The preferred of several media types: JSON, then forms, then XML and
/// text, then the first.
fn pick_media<'a>(types: impl IntoIterator<Item = &'a str> + Clone) -> Option<&'a str> {
    let rank = |t: &str| {
        let t = t.to_ascii_lowercase();
        if t == "application/json" {
            0
        } else if t.contains("json") {
            1
        } else if t.starts_with("application/x-www-form-urlencoded") {
            2
        } else if t.starts_with("multipart/form-data") {
            3
        } else if t.contains("xml") {
            4
        } else if t.starts_with("text/") {
            5
        } else if t == "*/*" {
            6
        } else {
            7
        }
    };
    types.into_iter().min_by_key(|t| rank(t))
}

fn openapi_body(doc: &Doc<'_>, body: &Value) -> Option<Body> {
    let content = body.get("content")?.as_object()?;
    let media = pick_media(content.keys().map(String::as_str))?;
    let m = &content[media];
    let schema = m.get("schema").map(|s| doc.resolve(s));
    let value = m
        .get("example")
        .cloned()
        .or_else(|| first_example(doc, m.get("examples")))
        .or_else(|| schema.map(|s| doc.request_example(s)))
        .unwrap_or(Value::Object(Map::new()));
    let files = schema
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .map(|props| {
            props
                .iter()
                .filter(|(_, p)| {
                    let p = doc.resolve(p);
                    matches!(
                        p.get("format").and_then(Value::as_str),
                        Some("binary" | "base64")
                    )
                })
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    let xml_name = schema
        .and_then(|s| s.get("xml"))
        .and_then(|x| x.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            m.get("schema")
                .and_then(|s| s.get("$ref"))
                .and_then(Value::as_str)
                .and_then(|r| r.rsplit('/').next())
                .map(str::to_string)
        });
    Some(Body {
        media: media.to_string(),
        value,
        files,
        xml_name,
    })
}

/// Swagger 2: a `body` parameter, or `formData` parameters.
fn swagger_body(doc: &Doc<'_>, op: &Value, raw: &[&Value]) -> Option<Body> {
    let consumes: Vec<&str> = op
        .get("consumes")
        .or_else(|| doc.root.get("consumes"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if let Some(b) = raw
        .iter()
        .find(|p| p.get("in").and_then(Value::as_str) == Some("body"))
    {
        let media = pick_media(consumes.iter().copied()).unwrap_or("application/json");
        let value = b
            .get("x-example")
            .cloned()
            .or_else(|| {
                b.get("x-examples")
                    .and_then(Value::as_object)
                    .and_then(|m| m.values().next().cloned())
            })
            .or_else(|| b.get("schema").map(|s| doc.request_example(s)))
            .unwrap_or(Value::Object(Map::new()));
        let xml_name = b
            .get("schema")
            .and_then(|s| s.get("$ref"))
            .and_then(Value::as_str)
            .and_then(|r| r.rsplit('/').next())
            .map(str::to_string);
        return Some(Body {
            media: media.to_string(),
            value,
            files: HashSet::new(),
            xml_name,
        });
    }
    let form: Vec<&&Value> = raw
        .iter()
        .filter(|p| p.get("in").and_then(Value::as_str) == Some("formData"))
        .collect();
    if form.is_empty() {
        return None;
    }
    let mut files = HashSet::new();
    let mut value = Map::new();
    for p in form {
        let name = p
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if p.get("type").and_then(Value::as_str) == Some("file") {
            files.insert(name.clone());
            value.insert(name, Value::String("test".into()));
        } else {
            let v = p
                .get("x-example")
                .cloned()
                .unwrap_or_else(|| doc.example(p));
            value.insert(name, v);
        }
    }
    let multipart = !files.is_empty()
        || consumes
            .iter()
            .any(|c| c.starts_with("multipart/form-data"));
    Some(Body {
        media: if multipart {
            "multipart/form-data".into()
        } else {
            "application/x-www-form-urlencoded".into()
        },
        value: Value::Object(value),
        files,
        xml_name: None,
    })
}

/// The `Accept` header: the preferred type of the first success response.
fn accept(kind: Kind, doc: &Doc<'_>, op: &Value) -> String {
    let chosen = match kind {
        Kind::Swagger => {
            let produces: Vec<&str> = op
                .get("produces")
                .or_else(|| doc.root.get("produces"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            pick_media(produces.iter().copied()).map(str::to_string)
        }
        _ => op
            .get("responses")
            .and_then(Value::as_object)
            .and_then(|r| {
                let mut codes: Vec<&String> = r.keys().collect();
                codes
                    .sort_by_key(|c| (!c.starts_with('2'), c.as_str() == "default", c.to_string()));
                codes.into_iter().find_map(|c| {
                    let content = doc.resolve(&r[c.as_str()]).get("content")?.as_object()?;
                    pick_media(content.keys().map(String::as_str)).map(str::to_string)
                })
            }),
    };
    chosen.unwrap_or_else(|| "*/*".into())
}

/// The `Content-Type` and bytes of a body.
fn render_body(b: &Body) -> (String, Vec<u8>) {
    let media = b.media.to_ascii_lowercase();
    if media.starts_with("application/x-www-form-urlencoded") {
        let text = match &b.value {
            Value::Object(m) => m
                .iter()
                .map(|(k, v)| format!("{}={}", pct(k, b""), pct(&scalar(v), b"")))
                .collect::<Vec<_>>()
                .join("&"),
            v => scalar(v),
        };
        return (b.media.clone(), text.into_bytes());
    }
    if media.starts_with("multipart/form-data") {
        let mut out = String::new();
        if let Value::Object(m) = &b.value {
            for (k, v) in m {
                out.push_str(&format!("--{BOUNDARY}\r\n"));
                if b.files.contains(k) {
                    out.push_str(&format!(
                        "Content-Disposition: form-data; name=\"{k}\"; filename=\"test.txt\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "Content-Disposition: form-data; name=\"{k}\"\r\n\r\n"
                    ));
                }
                let v = match v {
                    Value::Object(_) => v.to_string(),
                    v => scalar(v),
                };
                out.push_str(&v);
                out.push_str("\r\n");
            }
        }
        out.push_str(&format!("--{BOUNDARY}--\r\n"));
        return (
            format!("multipart/form-data; boundary={BOUNDARY}"),
            out.into_bytes(),
        );
    }
    if media.contains("xml") {
        let text = match &b.value {
            Value::String(s) => s.clone(),
            v => {
                let root = b.xml_name.as_deref().unwrap_or("root");
                format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}", xml(root, v))
            }
        };
        return (b.media.clone(), text.into_bytes());
    }
    if media.contains("json") || media == "*/*" {
        let ct = if media == "*/*" {
            "application/json".to_string()
        } else {
            b.media.clone()
        };
        return (ct, b.value.to_string().into_bytes());
    }
    let text = match &b.value {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    };
    (b.media.clone(), text.into_bytes())
}

/// A value as an XML element.
fn xml(name: &str, v: &Value) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    match v {
        Value::Object(m) => {
            let inner: String = m.iter().map(|(k, v)| xml(k, v)).collect();
            format!("<{name}>{inner}</{name}>")
        }
        Value::Array(a) => a.iter().map(|v| xml(name, v)).collect(),
        v => format!("<{name}>{}</{name}>", esc(&scalar(v))),
    }
}
