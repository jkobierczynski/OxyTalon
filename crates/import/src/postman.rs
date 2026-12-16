//! Postman collection import (v2.0 and v2.1 JSON).
//!
//! Postman's collection schema, turned into requests the way an OpenAPI
//! description is: every request in the collection (folders nest) becomes
//! one HTTP/1.1 request with example values. `{{variable}}` references are
//! filled from the collection's own `variable` entries, folder variables
//! (inner overrides outer), and a Postman environment file's enabled values
//! ([`parse_env`], highest). Unknown variables are left as written.
//!
//! As with OpenAPI and Swagger, PUT, PATCH and DELETE requests are skipped
//! unless [`Options::include_unsafe`](crate::Options::include_unsafe): a
//! collection is a description, and a scan over it must not change data by
//! accident. A request whose URL names no host needs a base URL.

use std::collections::BTreeMap;

use base64::Engine as _;
use oxytalon_model::Error;
use serde_json::Value;

use crate::url::{self, BaseUrl, Url};
use crate::{Kind, Operation, Options, Parsed, Skipped, clean_target, is_token, pct, request_head};

const BOUNDARY: &str = "----OxyTalonImportBoundary7MA4YWxk";

pub(crate) fn parse(root: &Value, opts: &Options, kind: Kind) -> Result<Parsed, Error> {
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for v in root
        .get("variable")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(k), Some(v)) = (entry_key(v), entry_value(v)) {
            vars.insert(k, v);
        }
    }
    // An environment file's enabled values override the collection's.
    for (k, v) in &opts.env {
        vars.insert(k.clone(), v.clone());
    }
    let mut p = Parsed {
        model: None,
        kind,
        title: root
            .get("info")
            .and_then(|i| i.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string),
        operations: Vec::new(),
        skipped: Vec::new(),
    };
    let auth = root.get("auth").cloned();
    if let Some(items) = root.get("item").and_then(Value::as_array) {
        walk(items, &vars, auth.as_ref(), opts, &mut p);
    }
    Ok(p)
}

/// A Postman environment file: its enabled values, the highest-precedence
/// variables. Accepts the exported shape (`{"values": [{"key": …, "value":
/// …, "enabled": …}]}`, with or without the wrapping `"environment"`) and a
/// plain object of strings.
pub fn parse_env(data: &[u8]) -> Result<Vec<(String, String)>, Error> {
    let doc = crate::read_document(data)?;
    let mut out = Vec::new();
    match doc
        .get("values")
        .or_else(|| doc.get("environment").and_then(|e| e.get("values")))
        .and_then(Value::as_array)
    {
        Some(values) => {
            for v in values {
                if v.get("enabled").and_then(Value::as_bool) == Some(false) {
                    continue;
                }
                if let (Some(k), Some(v)) = (entry_key(v), entry_value(v)) {
                    out.push((k, v));
                }
            }
        }
        None => {
            if let Some(map) = doc.as_object() {
                for (k, v) in map {
                    if let Some(v) = v.as_str() {
                        out.push((k.clone(), v.to_string()));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn entry_key(v: &Value) -> Option<String> {
    v.get("key").and_then(Value::as_str).map(str::to_string)
}

fn entry_value(v: &Value) -> Option<String> {
    match v.get("value")? {
        Value::String(s) => Some(s.clone()),
        v => Some(v.to_string()),
    }
}

/// Walk a list of items; a folder contributes its variables and (when it has
/// its own `auth`) its auth to its scope.
fn walk(
    items: &[Value],
    vars: &BTreeMap<String, String>,
    auth: Option<&Value>,
    opts: &Options,
    p: &mut Parsed,
) {
    let mut scope = Scope {
        vars: vars.clone(),
        auth: auth.cloned(),
    };
    for v in items {
        if let Some(folder_vars) = v.get("variable").and_then(Value::as_array) {
            for var in folder_vars {
                if let (Some(k), Some(val)) = (entry_key(var), entry_value(var)) {
                    scope.vars.insert(k, val);
                }
            }
        }
        if let Some(nested) = v.get("item").and_then(Value::as_array) {
            let auth = v.get("auth").cloned().or_else(|| scope.auth.clone());
            walk(nested, &scope.vars, auth.as_ref(), opts, p);
            continue;
        }
        let name = v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed")
            .to_string();
        let Some(req) = v.get("request") else {
            p.skipped.push(Skipped {
                label: name,
                reason: "the item holds no request".into(),
            });
            continue;
        };
        request(req, &name, &scope.vars, scope.auth.as_ref(), opts, p);
    }
}

/// The variables and fallback auth a request inherits from its position in
/// the collection.
struct Scope {
    vars: BTreeMap<String, String>,
    auth: Option<Value>,
}

fn request(
    req: &Value,
    name: &str,
    vars: &BTreeMap<String, String>,
    collection_auth: Option<&Value>,
    opts: &Options,
    p: &mut Parsed,
) {
    let method = match req {
        Value::String(_) => "GET".to_string(),
        r => r
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase(),
    };
    if crate::UNSAFE_METHODS.contains(&method.as_str()) && !opts.include_unsafe {
        p.skipped.push(Skipped {
            label: name.to_string(),
            reason: format!("{method} changes or deletes data; give --include-unsafe to keep it"),
        });
        return;
    }
    let url_text = match req.get("url") {
        Some(Value::String(s)) => Some(subst(s, vars)),
        Some(url @ Value::Object(_)) => match url.get("raw").and_then(Value::as_str) {
            Some(raw) => Some(subst(raw, vars)),
            None => url_from_parts(url, vars),
        },
        _ => None,
    };
    let Some(url_text) = url_text else {
        p.skipped.push(Skipped {
            label: name.to_string(),
            reason: "the request has no URL".into(),
        });
        return;
    };
    let absolute = url_text.contains("://");
    let (o, target) = if absolute {
        match Url::parse(&url_text) {
            Ok(u) => (
                BaseUrl {
                    scheme: u.scheme,
                    host: u.host,
                    port: u.port,
                    path: String::new(),
                },
                u.target,
            ),
            Err(e) => {
                p.skipped.push(Skipped {
                    label: name.to_string(),
                    reason: e.message,
                });
                return;
            }
        }
    } else {
        let Some(base) = &opts.base_url else {
            p.skipped.push(Skipped {
                label: name.to_string(),
                reason: format!(
                    "the URL {url_text:?} names no host; give --base-url with the target server"
                ),
            });
            return;
        };
        let path = if url_text.starts_with('/') {
            url_text
        } else {
            format!("/{url_text}")
        };
        (
            base.clone(),
            clean_target(&format!("{}{}", base.path, path)),
        )
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_type: Option<String> = None;
    for h in req
        .get("header")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if h.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let (Some(k), Some(v)) = (
            h.get("key").and_then(Value::as_str),
            h.get("value").and_then(Value::as_str),
        ) else {
            continue;
        };
        let k = k.trim();
        if !is_token(k) {
            continue;
        }
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if k.eq_ignore_ascii_case("content-type") {
            content_type = Some(subst(v, vars));
            continue;
        }
        headers.push((k.to_string(), subst(v, vars)));
    }
    // Auth: the request's block, else the collection's or folder's.
    let auth = req.get("auth").or(collection_auth);
    if let Some(a) = auth_header(auth, vars) {
        headers.push(("Authorization".into(), a));
    } else if let Some((k, v)) = apikey_header(auth, vars) {
        headers.push((k, v));
    }

    let body = body_of(req.get("body"), vars, &mut headers, content_type.as_deref());
    let head = request_head(
        &method,
        &target,
        &url::host_header(o.scheme, &o.host, o.port),
        &headers,
        body.len(),
    );
    p.operations.push(Operation {
        key: None,
        label: format!("{name}: {method} {}", display_url(&o, &target)),
        method,
        scheme: o.scheme,
        host: o.host,
        port: if o.port == 0 {
            url::default_port(o.scheme)
        } else {
            o.port
        },
        target,
        head,
        body,
        http2: false,
        response: None,
    });
}

/// A structured URL object without `raw`: protocol, host, path and query
/// entries rebuilt into one URL string. Absolute when the object names a
/// host, a relative path otherwise.
fn url_from_parts(url: &Value, vars: &BTreeMap<String, String>) -> Option<String> {
    let host = url
        .get("host")
        .and_then(|h| match h {
            Value::Array(parts) => Some(
                parts
                    .iter()
                    .filter_map(|p| p.as_str())
                    .map(|p| subst(p, vars))
                    .collect::<Vec<_>>()
                    .join("."),
            ),
            Value::String(s) => Some(subst(s, vars)),
            _ => None,
        })
        .unwrap_or_default();
    let protocol = url
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("http")
        .trim_end_matches(':');
    let mut text = if host.is_empty() {
        String::new()
    } else {
        format!("{protocol}://{host}")
    };
    if let Some(path) = url.get("path").and_then(Value::as_array) {
        let path = path
            .iter()
            .filter_map(|p| p.as_str())
            .map(|p| subst(p, vars))
            .collect::<Vec<_>>()
            .join("/");
        if !path.is_empty() {
            text.push('/');
            text.push_str(&path);
        }
    }
    let query: Vec<String> = url
        .get("query")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|q| q.get("disabled").and_then(Value::as_bool) != Some(true))
        .filter_map(|q| {
            let k = q.get("key").and_then(Value::as_str)?;
            match q.get("value").and_then(Value::as_str) {
                Some(v) => Some(format!("{}={}", subst(k, vars), subst(v, vars))),
                None => Some(subst(k, vars)),
            }
        })
        .collect();
    if !query.is_empty() {
        text.push('?');
        text.push_str(&query.join("&"));
    }
    if text.is_empty() { None } else { Some(text) }
}

/// The `Authorization` header value from an `auth` block; `None` for no auth,
/// `noauth`, or an unhandled kind (api key auth is a plain header instead,
/// see [`apikey_header`]).
fn auth_header(auth: Option<&Value>, vars: &BTreeMap<String, String>) -> Option<String> {
    let auth = auth?;
    let kind = auth.get("type").and_then(Value::as_str)?;
    if kind == "noauth" {
        return None;
    }
    let var = |k: &str| -> Option<String> {
        auth.get(kind)?
            .as_array()?
            .iter()
            .find(|p| p.get("key").and_then(Value::as_str) == Some(k))
            .and_then(|p| p.get("value"))
            .and_then(Value::as_str)
            .map(|v| subst(v, vars))
            .filter(|v| !v.is_empty())
    };
    match kind {
        "bearer" => Some(format!("Bearer {}", var("token")?)),
        "basic" => {
            let user = var("username")?;
            let pass = var("password").unwrap_or_default();
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
            ))
        }
        _ => None,
    }
}

/// An apikey auth with `in: header` is a normal header (`key: value`).
fn apikey_header(
    auth: Option<&Value>,
    vars: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let auth = auth?;
    if auth.get("type").and_then(Value::as_str) != Some("apikey") {
        return None;
    }
    let entries = auth.get("apikey")?.as_array()?;
    let get = |k: &str| {
        entries
            .iter()
            .find(|p| p.get("key").and_then(Value::as_str) == Some(k))
            .and_then(|p| p.get("value"))
            .and_then(Value::as_str)
            .map(|v| subst(v, vars))
            .filter(|v| !v.is_empty())
    };
    if get("in").as_deref() != Some("header") {
        return None;
    }
    Some((get("key")?, get("value")?))
}

/// The body bytes for a request's `body` block; sets `Content-Type` when the
/// request has none of its own.
fn body_of(
    body: Option<&Value>,
    vars: &BTreeMap<String, String>,
    headers: &mut Vec<(String, String)>,
    content_type: Option<&str>,
) -> Vec<u8> {
    let Some(body) = body else {
        return Vec::new();
    };
    let mut ct = |value: &str| {
        if content_type.is_none() {
            headers.push(("Content-Type".into(), value.into()));
        }
    };
    match body.get("mode").and_then(Value::as_str) {
        Some("raw") => {
            let text = body
                .get("raw")
                .and_then(Value::as_str)
                .map(|r| subst(r, vars))
                .unwrap_or_default();
            ct(
                match body
                    .get("options")
                    .and_then(|o| o.get("raw"))
                    .and_then(|r| r.get("language"))
                    .and_then(Value::as_str)
                {
                    Some("json") => "application/json",
                    Some("xml") => "application/xml",
                    _ => "text/plain",
                },
            );
            text.into_bytes()
        }
        Some("urlencoded") => {
            let pairs: Vec<String> = entries(body.get("urlencoded"), vars)
                .map(|(k, v)| format!("{}={}", pct(&k, b""), pct(&v, b"")))
                .collect();
            if pairs.is_empty() {
                return Vec::new();
            }
            ct("application/x-www-form-urlencoded");
            pairs.join("&").into_bytes()
        }
        Some("formdata") => {
            let mut out = String::new();
            let mut any = false;
            for (k, v) in entries(body.get("formdata"), vars) {
                any = true;
                out.push_str(&format!("--{BOUNDARY}\r\n"));
                out.push_str(&format!(
                    "Content-Disposition: form-data; name=\"{k}\"\r\n\r\n"
                ));
                out.push_str(&v);
                out.push_str("\r\n");
            }
            if !any {
                return Vec::new();
            }
            out.push_str(&format!("--{BOUNDARY}--\r\n"));
            ct(&format!("multipart/form-data; boundary={BOUNDARY}"));
            out.into_bytes()
        }
        Some("graphql") => {
            let query = body
                .get("graphql")
                .and_then(|g| g.get("query"))
                .and_then(Value::as_str)
                .map(|q| subst(q, vars))
                .unwrap_or_default();
            let variables = body
                .get("graphql")
                .and_then(|g| g.get("variables"))
                .cloned()
                .unwrap_or_else(|| Value::Object(Default::default()));
            let json = serde_json::json!({ "query": query, "variables": variables });
            ct("application/json");
            json.to_string().into_bytes()
        }
        // `file` mode names a file on the collector's disk; an import is
        // data-only, so the body is left empty and the request still
        // exercises the endpoint.
        _ => Vec::new(),
    }
}

/// Non-disabled `key`/`value` entries of a body parameter list.
fn entries<'a>(
    list: Option<&'a Value>,
    vars: &'a BTreeMap<String, String>,
) -> impl Iterator<Item = (String, String)> + 'a {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| e.get("disabled").and_then(Value::as_bool) != Some(true))
        .filter_map(|e| {
            let k = e.get("key").and_then(Value::as_str)?;
            let v = e.get("value").and_then(Value::as_str).unwrap_or("");
            Some((k.to_string(), subst(v, vars)))
        })
}

fn display_url(o: &BaseUrl, target: &str) -> String {
    format!(
        "{}://{}{}",
        o.scheme.as_str(),
        url::host_header(o.scheme, &o.host, o.port),
        target
    )
}

/// Fill `{{key}}` references from `vars`; unknown variables stay as written.
/// One pass: a variable's value is used literally, never re-expanded.
fn subst(s: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                let key = after[..end].trim();
                match vars.get(key) {
                    Some(v) => out.push_str(v),
                    None => {
                        out.push_str("{{");
                        out.push_str(key);
                        out.push_str("}}");
                    }
                }
                rest = &after[end + 2..];
            }
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}
