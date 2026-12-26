//! Endpoints, parameter names and hosts.
//!
//! Endpoints come from request calls (`fetch`, `axios`, `$.ajax`,
//! `XMLHttpRequest.open`, `WebSocket`, `EventSource`, `sendBeacon`), which
//! also give the method and the names of the parameters sent, and from every
//! string, template or `+` concatenation that looks like a URL or a path.
//! Non-literal parts become `{name}` placeholders.

use std::sync::OnceLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;
use serde_json::{Value, json};

use crate::lex::Kind;
use crate::{Collector, Cx, ItemKind, extra};

/// HTTP method names a call may give.
const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Keys of a request's options whose object values hold parameters.
const PARAM_KEYS: &[&str] = &[
    "params",
    "data",
    "body",
    "json",
    "form",
    "query",
    "qs",
    "variables",
    "searchParams",
    "formData",
];

/// Extensions of static files: not endpoints worth listing.
const STATIC: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif", "css", "scss", "less",
    "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm", "ogg", "wav",
];

/// Extensions of source files.
const SOURCES: &[&str] = &[
    "js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "vue", "svelte",
];

/// Extensions that make a relative path (`api.php`, `data/list.json`) worth
/// listing even without a leading `/`.
const DYNAMIC: &[&str] = &[
    "php", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi", "pl", "json", "xml", "graphql",
    "gql", "ashx", "asmx", "svc", "cfm",
];

/// Hosts of XML namespace and schema URIs, which are names, not places.
const NAMESPACE_HOSTS: &[&str] = &[
    "www.w3.org",
    "w3.org",
    "schemas.xmlsoap.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
    "ns.adobe.com",
    "xmlns.com",
    "json-schema.org",
];

/// Media type families: `text/html` is not a path.
const MEDIA: &[&str] = &[
    "application",
    "text",
    "image",
    "audio",
    "video",
    "multipart",
    "font",
    "model",
    "message",
];

pub(crate) fn run(cx: &Cx<'_>, c: &mut Collector<'_>) {
    calls(cx, c);
    literals(cx, c);
    readers(cx, c);
}

/// Request calls: endpoint, method and the parameters sent.
fn calls(cx: &Cx<'_>, c: &mut Collector<'_>) {
    let holders = holders(cx);
    for open in 0..cx.len() {
        if !cx.is(open, "(") || open == 0 {
            continue;
        }
        let Some((start, chain)) = cx.chain_before(open - 1) else {
            continue;
        };
        let args = cx.args(open);
        let last = chain.rsplit('.').next().unwrap_or("");
        let newed = start > 0 && cx.ident(start - 1, "new");
        match last {
            "fetch" => {
                let Some(&a0) = args.first() else { continue };
                let opts = args.get(1).copied();
                let method = opts
                    .and_then(|o| object_at(cx, o))
                    .and_then(|o| key_str(cx, o, "method"))
                    .map(|m| m.to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".into());
                endpoint_from(cx, c, a0, Some(&method), &chain);
                if let Some(o) = opts.and_then(|o| object_at(cx, o)) {
                    for (k, _, v) in cx.object_keys(o) {
                        if k == "body" || k == "json" {
                            params_in(cx, c, v, "body", 0);
                        }
                    }
                }
            }
            "open" if args.len() >= 2 => {
                let Some(m) = single_literal(cx, args[0]) else {
                    continue;
                };
                let m = m.to_ascii_uppercase();
                if METHODS.contains(&m.as_str()) {
                    endpoint_from(cx, c, args[1], Some(&m), &chain);
                }
            }
            "WebSocket" | "EventSource" if newed => {
                if let Some(&a0) = args.first() {
                    endpoint_from(cx, c, a0, None, last);
                }
            }
            "sendBeacon" => {
                if let Some(&a0) = args.first() {
                    endpoint_from(cx, c, a0, Some("POST"), &chain);
                }
            }
            "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "del"
                if chain.contains('.') =>
            {
                let Some(&a0) = args.first() else { continue };
                let method = if last == "del" {
                    "DELETE".to_string()
                } else {
                    last.to_ascii_uppercase()
                };
                // `map.get("x")` is not a request: only a URL-like first
                // argument counts, which `endpoint_from` checks.
                if !endpoint_from(cx, c, a0, Some(&method), &chain) {
                    continue;
                }
                if let Some(&a1) = args.get(1) {
                    let from = if matches!(last, "get" | "delete" | "del" | "head") {
                        "query"
                    } else {
                        "body"
                    };
                    if let Some(o) = object_at(cx, a1) {
                        if matches!(last, "get" | "delete" | "del" | "head") {
                            config_params(cx, c, o);
                        } else {
                            params_in(cx, c, a1, from, 0);
                        }
                    }
                }
                if let Some(o) = args.get(2).and_then(|&a| object_at(cx, a)) {
                    config_params(cx, c, o);
                }
            }
            "ajax" | "axios" | "request" | "$http" => {
                let Some(o) = args.first().and_then(|&a| object_at(cx, a)) else {
                    continue;
                };
                let keys = cx.object_keys(o);
                let method = keys
                    .iter()
                    .find(|(k, _, _)| k == "method" || k == "type")
                    .and_then(|(_, _, v)| single_literal(cx, *v))
                    .map(|m| m.to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".into());
                if let Some((_, _, v)) = keys.iter().find(|(k, _, _)| k == "url") {
                    endpoint_from(cx, c, *v, Some(&method), &chain);
                }
                config_params(cx, c, o);
            }
            "append" | "set"
                if args.len() >= 2 && holders.contains(chain.split('.').next().unwrap_or("")) =>
            {
                if let Some(name) = single_literal(cx, args[0])
                    && plausible_param(name)
                {
                    c.add(
                        ItemKind::Param,
                        name,
                        cx.offset(args[0].0),
                        extra([("from", json!("form"))]),
                    );
                }
            }
            "URLSearchParams" if newed => {
                if let Some(o) = args.first().and_then(|&a| object_at(cx, a)) {
                    params_in(cx, c, (o, o + 1), "query", 0);
                }
            }
            "stringify" if chain.ends_with("JSON.stringify") => {
                if let Some(&a0) = args.first()
                    && object_at(cx, a0).is_some()
                {
                    params_in(cx, c, a0, "body", 0);
                }
            }
            _ => {}
        }
    }
}

/// Parameters the page reads from its own URL: `params.get("next")`,
/// `searchParams.get("id")`, `getParameterByName("q")`.
/// Variables holding form or URL parameters: `p = new URLSearchParams(...)`,
/// `fd = new FormData()`, `q = url.searchParams`.
fn holders(cx: &Cx<'_>) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for i in 0..cx.len() {
        if cx.kind(i) == Some(Kind::Ident)
            && cx.is(i + 1, "=")
            && ((cx.ident(i + 2, "new")
                && (cx.ident(i + 3, "URLSearchParams") || cx.ident(i + 3, "FormData")))
                || cx
                    .chain_before(i + 2 + 2 * chain_ahead(cx, i + 2))
                    .is_some_and(|(_, ch)| ch.ends_with("searchParams")))
        {
            out.insert(cx.text(i).to_string());
        }
    }
    out
}

fn readers(cx: &Cx<'_>, c: &mut Collector<'_>) {
    let holders = holders(cx);
    for open in 1..cx.len() {
        if !cx.is(open, "(") {
            continue;
        }
        let Some((start, mut chain)) = cx.chain_before(open - 1) else {
            continue;
        };
        // `new URLSearchParams(location.search).get("id")`: the receiver is
        // a call; name it by the callee.
        if start >= 2
            && cx.is(start - 1, ".")
            && let Some(o) = cx.open(start - 2)
            && o > 0
            && let Some((_, callee)) = cx.chain_before(o - 1)
        {
            chain = format!("{callee}().{chain}");
        }
        let lower = chain.to_ascii_lowercase();
        let last = lower.rsplit('.').next().unwrap_or("");
        let head = chain.split('.').next().unwrap_or("");
        let reads = (matches!(last, "get" | "getall" | "has")
            && (lower.contains("param")
                || lower.contains("search")
                || lower.contains("query")
                || (chain.contains('.') && holders.contains(head))))
            || last.contains("getparameter")
            || last.contains("getqueryparam")
            || last == "getquerystring";
        if !reads {
            continue;
        }
        if let Some(&a0) = cx.args(open).first()
            && let Some(name) = single_literal(cx, a0)
            && plausible_param(name)
        {
            c.add(
                ItemKind::Param,
                name,
                cx.offset(a0.0),
                extra([("from", json!("url-read"))]),
            );
        }
    }
}

/// Every literal or concatenation that looks like a URL or path; URLs
/// inside longer strings and comments too.
fn literals(cx: &Cx<'_>, c: &mut Collector<'_>) {
    let mut consumed = vec![false; cx.len()];
    for i in 0..cx.len() {
        if consumed[i] || cx.literal(i).is_none() {
            continue;
        }
        let (from, to) = concat_span(cx, i);
        for (j, slot) in consumed.iter_mut().enumerate().take(to).skip(from) {
            if cx.literal(j).is_some() {
                *slot = true;
            }
        }
        if let Some(v) = join(cx, from, to) {
            if is_module_name(&v) {
                continue;
            }
            if let Some(e) = normalize(&v) {
                add_endpoint(c, &e, cx.offset(from), None, None);
            } else {
                urls_in(c, &v, cx.offset(from), false);
            }
            hosts_in_string(c, &v, cx.offset(from));
        }
    }
    for com in &cx.lx.comments {
        let text = cx.lx.comment(com);
        urls_in(c, text, com.start, true);
    }
}

/// `./src/api/client.js`: how a bundle names its modules. A script file that
/// is really loaded is a chunk (`crate::chunks`).
fn is_module_name(v: &str) -> bool {
    (v.starts_with("./") || v.starts_with("../"))
        && v.rsplit_once('.')
            .is_some_and(|(_, ext)| SOURCES.contains(&ext))
}

/// The token range of the `+` chain around literal `i`.
fn concat_span(cx: &Cx<'_>, i: usize) -> (usize, usize) {
    let mut from = i;
    while from >= 2
        && cx.is(from - 1, "+")
        && let Some(s) = operand_start(cx, from - 2)
    {
        from = s;
    }
    let mut to = i + 1;
    while cx.is(to, "+") {
        match operand_end(cx, to + 1) {
            Some(e) => to = e,
            None => break,
        }
    }
    (from, to)
}

/// Start of the operand that ends at `end`: a literal or a member chain.
fn operand_start(cx: &Cx<'_>, end: usize) -> Option<usize> {
    if cx.literal(end).is_some() {
        return Some(end);
    }
    cx.chain_before(end).map(|(s, _)| s)
}

/// End (exclusive) of the operand starting at `start`.
fn operand_end(cx: &Cx<'_>, start: usize) -> Option<usize> {
    if cx.literal(start).is_some() {
        // Skip a template's expression tokens, which follow it.
        let mut e = start + 1;
        if cx.kind(start) == Some(Kind::Template) {
            let end = cx.tok(start).end;
            while e < cx.len() && cx.tok(e).start < end {
                e += 1;
            }
        }
        return Some(e);
    }
    if cx.kind(start) != Some(Kind::Ident) {
        return None;
    }
    let mut e = start + 1;
    while (cx.is(e, ".") || cx.is(e, "?.")) && cx.kind(e + 1) == Some(Kind::Ident) {
        e += 2;
    }
    if cx.is(e, "(")
        && let Some(close) = cx.close(e)
    {
        e = close + 1;
    }
    Some(e)
}

/// The text of a `+` chain: literals as they are, anything else `{name}`.
fn join(cx: &Cx<'_>, from: usize, to: usize) -> Option<String> {
    let mut out = String::new();
    let mut any = false;
    let mut i = from;
    while i < to {
        if cx.is(i, "+") {
            i += 1;
            continue;
        }
        if let Some(v) = cx.literal(i) {
            out.push_str(v);
            any = true;
            i = operand_end(cx, i).unwrap_or(i + 1);
            continue;
        }
        let e = operand_end(cx, i).unwrap_or(i + 1).min(to);
        let name = if cx.kind(i) == Some(Kind::Ident) {
            let mut last = i;
            let mut k = i;
            while k < e && !cx.is(k, "(") {
                if cx.kind(k) == Some(Kind::Ident) {
                    last = k;
                }
                k += 1;
            }
            if cx.is(k, "(") {
                String::new()
            } else {
                cx.text(last).to_string()
            }
        } else {
            String::new()
        };
        out.push('{');
        out.push_str(&name);
        out.push('}');
        i = e.max(i + 1);
    }
    any.then_some(out)
}

/// Endpoint from an argument range; true when one was found.
fn endpoint_from(
    cx: &Cx<'_>,
    c: &mut Collector<'_>,
    (from, to): (usize, usize),
    method: Option<&str>,
    call: &str,
) -> bool {
    let Some(v) = join(cx, from, to) else {
        return false;
    };
    let Some(e) = normalize(&v).or_else(|| loose_path(&v)) else {
        return false;
    };
    add_endpoint(c, &e, cx.offset(from), method, Some(call));
    true
}

fn add_endpoint(
    c: &mut Collector<'_>,
    e: &str,
    offset: usize,
    method: Option<&str>,
    call: Option<&str>,
) {
    let mut x = serde_json::Map::new();
    if let Some(m) = method {
        x.insert("method".into(), json!(m));
    }
    if let Some(call) = call {
        x.insert("call".into(), json!(call));
    }
    if e.starts_with("ws://") || e.starts_with("wss://") {
        x.insert("websocket".into(), json!(true));
    }
    // Query parameter names.
    if let Some((_, q)) = e.split_once('?') {
        for pair in q.split('#').next().unwrap_or("").split('&') {
            let name = pair.split('=').next().unwrap_or("");
            if plausible_param(name) {
                c.add(
                    ItemKind::Param,
                    name,
                    offset,
                    extra([("from", json!("query")), ("endpoint", json!(e))]),
                );
            }
        }
    }
    if let Some(h) = url_host(e) {
        add_host(c, &h, offset);
    }
    c.add(ItemKind::Endpoint, e, offset, x);
}

/// A URL or path worth listing, normalised; `None` otherwise.
pub(crate) fn normalize(v: &str) -> Option<String> {
    let v = v.trim();
    if v.len() < 2 || v.len() > crate::MAX_VALUE || v.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    // A leading placeholder is the base URL: keep the path.
    let v = if v.starts_with('{') {
        let close = v.find('}')?;
        let rest = &v[close + 1..];
        if !rest.starts_with('/') || rest.starts_with("//") {
            return None;
        }
        rest
    } else {
        v
    };
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
    {
        let host = url_host(v)?;
        if NAMESPACE_HOSTS.contains(&host.as_str()) {
            return None;
        }
        if host.is_empty() || host.starts_with('{') && host.len() <= 2 {
            return None;
        }
        return url_chars(v).then(|| v.to_string());
    }
    if let Some(rest) = v.strip_prefix("//") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !host.contains('.') || !url_chars(v) {
            return None;
        }
        return Some(v.to_string());
    }
    if v.starts_with('/') {
        return path_ok(v).then(|| v.to_string());
    }
    if let Some(rest) = v.strip_prefix("./").or_else(|| v.strip_prefix("../")) {
        return (path_ok(&format!("/{rest}")) && rest.contains(['/', '.'])).then(|| v.to_string());
    }
    loose_path(v)
}

/// A relative path without a leading `/`: `api/users`, `v2/items`,
/// `search.php?q=`.
fn loose_path(v: &str) -> Option<String> {
    let first = v.split('/').next().unwrap_or("");
    if MEDIA.contains(&first.to_ascii_lowercase().as_str()) && v.matches('/').count() == 1 {
        return None;
    }
    let p = format!("/{v}");
    if !path_ok(&p) || v.starts_with('{') {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    let file = lower.split(['?', '#']).next().unwrap_or("");
    let ext = file.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let apiish = lower.starts_with("api/")
        || lower.starts_with("rest/")
        || lower.starts_with("graphql")
        || lower.starts_with("v1/")
        || lower.starts_with("v2/")
        || lower.starts_with("v3/")
        || lower.contains("/api/");
    let dynamic = DYNAMIC.contains(&ext) && !file.contains(' ');
    ((apiish && v.contains('/')) || dynamic).then(|| v.to_string())
}

/// Checks a path that starts with `/`.
fn path_ok(v: &str) -> bool {
    if v.len() < 2 || v.starts_with("//") || !url_chars(v) {
        return false;
    }
    let path = v.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').skip(1).collect();
    // A media type with a leading slash is still not a path; nor is a date.
    if segs.len() == 2 && MEDIA.contains(&segs[0].to_ascii_lowercase().as_str()) {
        return false;
    }
    if dates().is_match(v) {
        return false;
    }
    let mut bare = String::new();
    let mut depth = 0u32;
    for ch in path.chars() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => bare.push(ch),
            _ => {}
        }
    }
    if !bare.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let file = segs.last().copied().unwrap_or("").to_ascii_lowercase();
    if let Some((_, ext)) = file.rsplit_once('.')
        && STATIC.contains(&ext)
    {
        return false;
    }
    // Regex-like or markup-like strings.
    !v.contains("\\")
        && !v.contains('<')
        && !v.contains('>')
        && !v.contains("|")
        && !v.contains('^')
}

fn url_chars(v: &str) -> bool {
    v.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%{}".contains(c))
        && !v.contains("'")
}

fn dates() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/?\d{1,4}/\d{1,2}(/\d{1,4})?$").expect("date regex"))
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:https?|wss?)://[a-z0-9\-._~%]+(?::\d{1,5})?(?:/[^\s"'`<>\\)]*)?"#)
            .expect("url regex")
    })
}

/// URLs inside a longer text.
fn urls_in(c: &mut Collector<'_>, text: &str, offset: usize, comment: bool) {
    for m in url_re().find_iter(text) {
        let u = m.as_str().trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if let Some(e) = normalize(u) {
            if comment {
                let mut x = serde_json::Map::new();
                x.insert("in_comment".into(), json!(true));
                if let Some(h) = url_host(&e) {
                    add_host(c, &h, offset + m.start());
                }
                c.add(ItemKind::Endpoint, &e, offset + m.start(), x);
            } else {
                add_endpoint(c, &e, offset + m.start(), None, None);
            }
        }
    }
}

/// The host of an absolute or scheme-relative URL, lower-cased, without
/// user info or port.
pub(crate) fn url_host(v: &str) -> Option<String> {
    let rest = if let Some((scheme, rest)) = v.split_once("://") {
        if !scheme.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        rest
    } else {
        v.strip_prefix("//")?
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = auth.rsplit('@').next().unwrap_or(auth);
    let host = if host.starts_with('[') {
        host.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    let host = host.to_ascii_lowercase();
    (!host.is_empty() && !host.contains('{')).then_some(host)
}

/// Bare host names and IP addresses written as strings.
fn hosts_in_string(c: &mut Collector<'_>, v: &str, offset: usize) {
    let v = v.trim();
    if bare_host(v) {
        add_host(c, &v.to_ascii_lowercase(), offset);
    }
}

fn bare_host(v: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})$")
            .expect("host regex")
    });
    if ipv4(v).is_some() {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    let Some(caps) = re.captures(&lower) else {
        return false;
    };
    let tld = &caps[1];
    tld.len() == 2 && !matches!(tld, "js" | "ts" | "md" | "py" | "rb" | "sh" | "go" | "rs")
        || TLDS.contains(&tld)
}

/// Common top-level and internal suffixes for bare host names; two-letter
/// country codes are accepted on their own.
const TLDS: &[&str] = &[
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "dev",
    "app",
    "cloud",
    "tech",
    "online",
    "site",
    "xyz",
    "local",
    "internal",
    "corp",
    "lan",
    "intra",
    "intranet",
    "test",
    "example",
    "localhost",
    "aws",
    "azure",
    "google",
    "amazon",
];

/// Suffixes of private or internal names.
const INTERNAL: &[&str] = &[
    ".local",
    ".internal",
    ".corp",
    ".lan",
    ".intra",
    ".intranet",
    ".localdomain",
    ".home.arpa",
];

/// Hosts of cloud object storage.
const STORAGE: &[&str] = &[
    ".s3.amazonaws.com",
    "s3.amazonaws.com",
    ".storage.googleapis.com",
    "storage.googleapis.com",
    ".blob.core.windows.net",
    ".digitaloceanspaces.com",
    ".r2.cloudflarestorage.com",
    "firebasestorage.googleapis.com",
];

fn add_host(c: &mut Collector<'_>, host: &str, offset: usize) {
    let mut x = serde_json::Map::new();
    let internal = host == "localhost"
        || INTERNAL.iter().any(|s| host.ends_with(s))
        || ipv4(host).is_some_and(private_v4);
    let dev = !internal
        && host.split('.').next().is_some_and(|l| {
            matches!(
                l,
                "dev" | "staging" | "stage" | "test" | "qa" | "uat" | "preprod" | "sandbox"
            )
        });
    let storage = STORAGE.iter().any(|s| {
        host.ends_with(s) || (s.starts_with('.') && host.contains(&s[1..]) && host.contains(".s3."))
    });
    if internal {
        x.insert("internal".into(), Value::Bool(true));
        c.hint(
            "jsminer/internal-host",
            "Internal host name in JavaScript",
            Severity::Info,
            Confidence::Medium,
            host,
            format!("The script names the internal host {host}."),
            offset,
        );
    }
    if dev {
        x.insert("dev".into(), Value::Bool(true));
    }
    if storage {
        x.insert("storage".into(), Value::Bool(true));
        c.hint(
            "jsminer/cloud-storage",
            "Cloud storage location in JavaScript",
            Severity::Info,
            Confidence::Medium,
            host,
            format!("The script names the cloud storage host {host}; check that it does not allow listing or writing."),
            offset,
        );
    }
    c.add(ItemKind::Host, host, offset, x);
}

fn ipv4(v: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in v.split('.') {
        if n == 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then_some(out)
}

fn private_v4(a: [u8; 4]) -> bool {
    a[0] == 10
        || a[0] == 127
        || (a[0] == 172 && (16..=31).contains(&a[1]))
        || (a[0] == 192 && a[1] == 168)
        || (a[0] == 169 && a[1] == 254)
}

/// The object literal an argument range is, if it is one.
fn object_at(cx: &Cx<'_>, (from, to): (usize, usize)) -> Option<usize> {
    (cx.is(from, "{") && cx.close(from).is_some_and(|c| c + 1 == to)).then_some(from)
}

/// The literal value of a range holding exactly one string.
pub(crate) fn single_literal<'a>(cx: &Cx<'a>, (from, to): (usize, usize)) -> Option<&'a str> {
    (to == from + 1).then(|| cx.literal(from)).flatten()
}

/// The string value of key `name` in the object at `open`.
fn key_str(cx: &Cx<'_>, open: usize, name: &str) -> Option<String> {
    cx.object_keys(open)
        .into_iter()
        .find(|(k, _, _)| k == name)
        .and_then(|(_, _, v)| single_literal(cx, v).map(str::to_string))
}

/// Parameters in a request's config object: the keys of its `params`,
/// `data`, `body`, ... values.
fn config_params(cx: &Cx<'_>, c: &mut Collector<'_>, open: usize) {
    for (k, _, v) in cx.object_keys(open) {
        if PARAM_KEYS.contains(&k.as_str()) {
            let from = if matches!(k.as_str(), "params" | "query" | "qs" | "searchParams") {
                "query"
            } else if k == "variables" {
                "graphql"
            } else {
                "body"
            };
            params_in(cx, c, v, from, 0);
        }
    }
}

/// The keys of the object literal in `range` (also inside a
/// `JSON.stringify(...)`), nested objects included, as parameters.
fn params_in(
    cx: &Cx<'_>,
    c: &mut Collector<'_>,
    (from, to): (usize, usize),
    kind: &str,
    depth: u8,
) {
    if depth > 3 {
        return;
    }
    let mut open = None;
    let mut i = from;
    while i < to.max(from + 1) && i < cx.len() {
        if cx.is(i, "{") {
            open = Some(i);
            break;
        }
        // `JSON.stringify({...})`, `new URLSearchParams({...})`, `qs.stringify({...})`.
        if cx.kind(i) == Some(Kind::Ident) || cx.is(i, ".") || cx.is(i, "(") || cx.ident(i, "new") {
            i += 1;
            continue;
        }
        break;
    }
    let Some(open) = open else {
        return;
    };
    for (k, at, v) in cx.object_keys(open) {
        if plausible_param(&k) {
            c.add(
                ItemKind::Param,
                &k,
                cx.offset(at),
                extra([("from", json!(kind))]),
            );
        }
        if v.0 < v.1 && cx.is(v.0, "{") {
            params_in(cx, c, v, kind, depth + 1);
        }
    }
}

/// A name that could be a parameter.
pub(crate) fn plausible_param(n: &str) -> bool {
    let n = n.trim();
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']' | '$'))
}

/// How many `.ident` steps follow the identifier at `i`.
fn chain_ahead(cx: &Cx<'_>, i: usize) -> usize {
    let mut n = 0;
    let mut k = i;
    while cx.kind(k) == Some(Kind::Ident)
        && cx.is(k + 1, ".")
        && cx.kind(k + 2) == Some(Kind::Ident)
    {
        n += 1;
        k += 2;
    }
    n
}
