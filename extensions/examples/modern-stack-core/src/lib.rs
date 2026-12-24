//! Detection and probe logic for the "Modern stack checks" OxyTalon
//! extension. All pure, `no_std`, no dependencies — so the component
//! imports nothing but the host's `storage` and `http-send`. Kept in its
//! own crate so the logic is unit-tested on the host, away from the
//! WebAssembly glue.
//!
//! It recognises three things in captured traffic, and sends nothing to do
//! so:
//!
//! * **Supabase (PostgREST)** — a `*.supabase.co` host, or any host with a
//!   `/rest/v1/<table>` path. The anon/service `apikey` the client sends is
//!   a JWT; a `service_role` key reaching the browser is a serious leak
//!   (it bypasses row-level security), so that is called out.
//! * **Firebase** — a Realtime Database URL (`*.firebaseio.com`,
//!   `*.firebasedatabase.app`), a Firestore REST path, or a Firebase config
//!   (`databaseURL`, `apiKey`, `projectId`) embedded in a page or bundle.
//! * **Next.js Server Actions** — a `Next-Action` request header (an action
//!   being invoked) and `createServerReference(...)` ids embedded in the
//!   `/_next/` client bundles (so the actions can be listed without
//!   triggering them).
//!
//! The *probe* half builds scope-checked requests the component sends
//! through the host's connector to see whether a Supabase table or a
//! Firebase path is publicly readable; it never fabricates a target, and
//! the engine refuses anything out of scope before it leaves.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ---- the input -------------------------------------------------------------

/// The parts of a recorded exchange the checks read. Heads are the bytes as
/// on the wire, decoded to text lossily by the caller; bodies are decoded
/// (gzip, chunked undone) and cut at the host's 1 MiB.
pub struct Exchange<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub status: u16,
    pub req_head: &'a str,
    pub req_body: &'a str,
    pub resp_head: &'a str,
    pub resp_body: &'a str,
}

// ---- what a check reports --------------------------------------------------

/// A plain issue; the component maps it onto the host's `issue` record.
/// `severity` is one of the host's names: `info`, `low`, `medium`, `high`,
/// `critical`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub title: String,
    pub severity: &'static str,
    pub detail: String,
    pub evidence: String,
    pub param: Option<String>,
}

/// A Supabase endpoint seen in one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupabaseSeen {
    /// `scheme://host[:port]`.
    pub base: String,
    /// The anon/service key the client sent, if any.
    pub apikey: Option<String>,
    /// `anon`, `service_role`, or `None` when the key is not a readable JWT.
    pub role: Option<String>,
    /// The table the path touched, if the path was `/rest/v1/<table>`.
    pub table: Option<String>,
}

/// A Firebase database or config seen in one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirebaseSeen {
    /// The database base URL (`https://<db>.firebaseio.com`,
    /// `https://<db>.<region>.firebasedatabase.app`), or a Firestore host.
    pub db: String,
    /// The Realtime Database path the request touched, if any.
    pub path: Option<String>,
    /// Firestore, rather than the Realtime Database.
    pub firestore: bool,
}

/// A Next.js Server Action seen in one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextActionSeen {
    /// The action id (a hex hash).
    pub id: String,
    /// `call` (a `Next-Action` request header) or `reference` (found in a
    /// client bundle).
    pub source: &'static str,
    /// The path the action was posted to, for a `call`.
    pub path: Option<String>,
}

/// Everything one exchange turned up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Analysis {
    pub supabase: Option<SupabaseSeen>,
    pub firebase: Option<FirebaseSeen>,
    pub next_actions: Vec<NextActionSeen>,
    pub issues: Vec<Issue>,
}

// ---- the passive analysis --------------------------------------------------

/// Look at one exchange and report any modern-stack endpoints in it.
pub fn analyze(ex: &Exchange) -> Analysis {
    let mut a = Analysis::default();
    let (scheme, host, port, path) = split_url(ex.url);
    let base = authority(scheme, host, port);

    analyze_supabase(ex, host, &base, path, &mut a);
    analyze_firebase(ex, host, &base, path, &mut a);
    analyze_next(ex, &mut a);
    a
}

fn analyze_supabase(ex: &Exchange, host: &str, base: &str, path: &str, a: &mut Analysis) {
    let is_supabase_host = host.ends_with(".supabase.co") || host.ends_with(".supabase.in");
    let is_postgrest = path.starts_with("/rest/v1/") || path == "/rest/v1";
    // A self-hosted PostgREST announces itself in the Server header.
    let server_postgrest = header(ex.resp_head, "server")
        .map(|s| s.to_ascii_lowercase().contains("postgrest"))
        .unwrap_or(false);
    if !(is_supabase_host || is_postgrest || server_postgrest) {
        return;
    }

    let apikey = supabase_apikey(ex);
    let role = apikey.as_deref().and_then(jwt_role);
    let table = path
        .strip_prefix("/rest/v1/")
        .map(|rest| rest.split(['/', '?']).next().unwrap_or("").to_string())
        .filter(|t| !t.is_empty());

    let mut detail = format!("Supabase / PostgREST data API at {base}.");
    if let Some(t) = &table {
        detail.push_str(&format!(" This request read the `{t}` table."));
    }
    match role.as_deref() {
        Some("service_role") => {
            a.issues.push(Issue {
                title: "Supabase service_role key exposed to the client".to_string(),
                severity: "critical",
                detail: format!(
                    "{detail} The request carried a `service_role` key. That key \
                     bypasses row-level security and grants full read and write \
                     over the whole database; it must never be shipped to a \
                     browser. Treat the database as fully compromised and rotate \
                     the key."
                ),
                evidence: key_evidence(apikey.as_deref()),
                param: Some("apikey".to_string()),
            });
        }
        _ => {
            let mut detail = detail.clone();
            if role.as_deref() == Some("anon") {
                detail.push_str(
                    " The anon key is public by design; whether any table is \
                     readable depends on its row-level-security policies. Use \
                     \"Probe tables\" to check which tables the anon key can read.",
                );
            }
            a.issues.push(Issue {
                title: "Supabase (PostgREST) data API in use".to_string(),
                severity: "info",
                detail,
                evidence: key_evidence(apikey.as_deref()),
                param: table.clone().map(|t| format!("table {t}")),
            });
        }
    }

    a.supabase = Some(SupabaseSeen {
        base: base.to_string(),
        apikey,
        role,
        table,
    });
}

fn analyze_firebase(ex: &Exchange, host: &str, base: &str, path: &str, a: &mut Analysis) {
    let rtdb = host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app");
    let firestore = host == "firestore.googleapis.com" && path.contains("/databases/");
    if rtdb || firestore {
        let db_path = (rtdb && !path.is_empty() && path != "/").then(|| path.to_string());
        a.issues.push(Issue {
            title: if firestore {
                "Google Firestore REST API in use".to_string()
            } else {
                "Firebase Realtime Database endpoint".to_string()
            },
            severity: "info",
            detail: if firestore {
                format!(
                    "Firestore REST API at {base}. Readability depends on the \
                     database's security rules."
                )
            } else {
                format!(
                    "Firebase Realtime Database at {base}. Any path is a public \
                     URL; readability depends on the database's security rules. \
                     Use \"Probe paths\" to check which paths are world-readable."
                )
            },
            evidence: trim(path, 200),
            param: None,
        });
        a.firebase = Some(FirebaseSeen {
            db: base.to_string(),
            path: db_path,
            firestore,
        });
        return;
    }

    // A Firebase config embedded in a page or bundle: the databaseURL points
    // at a Realtime Database even when the app talks to it over the SDK's
    // WebSocket rather than plain REST we would capture.
    if let Some(db_url) = find_value(ex.resp_body, "databaseurl") {
        let (s, h, p, _) = split_url(&db_url);
        let db = authority(s, h, p);
        if h.ends_with(".firebaseio.com") || h.ends_with(".firebasedatabase.app") {
            a.issues.push(Issue {
                title: "Firebase configuration exposed in client code".to_string(),
                severity: "info",
                detail: format!(
                    "A Firebase config is embedded in the response, naming the \
                     Realtime Database {db}. The config is meant to be public, \
                     but it reveals the database to probe for open security \
                     rules."
                ),
                evidence: trim(&db_url, 200),
                param: Some("databaseURL".to_string()),
            });
            a.firebase = Some(FirebaseSeen {
                db,
                path: None,
                firestore: false,
            });
        }
    }
}

fn analyze_next(ex: &Exchange, a: &mut Analysis) {
    // A server action being invoked carries the Next-Action request header.
    if let Some(id) = header(ex.req_head, "next-action") {
        let id = id.trim().to_string();
        if is_action_id(&id) {
            let path = request_path(ex.req_head).map(|p| p.to_string());
            a.issues.push(Issue {
                title: "Next.js Server Action invoked".to_string(),
                severity: "info",
                detail: format!(
                    "The request invoked a Next.js Server Action (id {id}). Server \
                     Actions are POST endpoints reachable by anyone who learns the \
                     id and the argument shape; check each one enforces its own \
                     authorization and input validation, and is not vulnerable to \
                     SSRF or injection through its arguments."
                ),
                evidence: id.clone(),
                param: path.clone(),
            });
            a.next_actions.push(NextActionSeen {
                id,
                source: "call",
                path,
            });
        }
    }

    // Action ids embedded in a client bundle, so they can be listed without
    // being triggered. Only worth scanning JavaScript responses.
    if is_javascript(ex) {
        let ids = server_reference_ids(ex.resp_body);
        if !ids.is_empty() {
            let shown: Vec<&str> = ids.iter().take(20).map(String::as_str).collect();
            a.issues.push(Issue {
                title: "Next.js Server Actions found in client bundle".to_string(),
                severity: "info",
                detail: format!(
                    "The bundle references {} Server Action(s) by id. Each is a \
                     POST endpoint an attacker can call directly; review their \
                     authorization.",
                    ids.len()
                ),
                evidence: trim(&shown.join(", "), 400),
                param: None,
            });
            for id in ids {
                a.next_actions.push(NextActionSeen {
                    id,
                    source: "reference",
                    path: None,
                });
            }
        }
    }
}

// ---- the probe half --------------------------------------------------------

/// Common Supabase table names to try when probing which the anon key can
/// read. The tester can override the list.
pub const DEFAULT_SUPABASE_TABLES: &[&str] = &[
    "profiles",
    "users",
    "user",
    "accounts",
    "customers",
    "posts",
    "messages",
    "comments",
    "todos",
    "items",
    "products",
    "orders",
    "documents",
    "files",
    "notes",
    "logs",
    "settings",
    "subscriptions",
    "payments",
    "secrets",
];

/// Common Realtime Database paths to try. `""` is the database root.
pub const DEFAULT_FIREBASE_PATHS: &[&str] = &[
    "", "users", "user", "accounts", "profiles", "data", "public", "messages", "chats", "posts",
    "config", "settings", "admin", "secrets",
];

/// Build the request that reads one Supabase table. `base` is
/// `scheme://host[:port]`; the anon/service `apikey` goes in both the
/// `apikey` header and `Authorization`, as the Supabase client does.
/// Returns `(url, raw_request)` for `http-send`.
pub fn supabase_probe_request(base: &str, apikey: &str, table: &str) -> (String, Vec<u8>) {
    let (_, host, _, _) = split_url(base);
    let encoded = encode_segment(table);
    let target = format!("/rest/v1/{encoded}?select=*&limit=1");
    let url = format!("{}{target}", base.trim_end_matches('/'));
    let raw = format!(
        "GET {target} HTTP/1.1\r\n\
         Host: {host}\r\n\
         apikey: {apikey}\r\n\
         Authorization: Bearer {apikey}\r\n\
         Accept: application/json\r\n\
         Accept-Profile: public\r\n\
         Connection: close\r\n\r\n"
    );
    (url, raw.into_bytes())
}

/// Build the request that reads one Realtime Database path. `path` may be
/// `""` (the root) or a `/a/b` path; the `.json` suffix is added.
pub fn firebase_probe_request(db: &str, path: &str) -> (String, Vec<u8>) {
    let (_, host, _, _) = split_url(db);
    let p = path.trim_matches('/');
    let target = if p.is_empty() {
        "/.json?shallow=true".to_string()
    } else {
        let encoded = p
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{encoded}.json?shallow=true")
    };
    let url = format!("{}{target}", db.trim_end_matches('/'));
    let raw = format!(
        "GET {target} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    (url, raw.into_bytes())
}

/// How a probed resource answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Readable, and it returned data.
    OpenWithData,
    /// Readable, but empty.
    OpenEmpty,
    /// Access is denied (row-level security / rules).
    Protected,
    /// The resource does not exist.
    Absent,
    /// Something else (the status and body decide nothing on their own).
    Unknown,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::OpenWithData => "open (data)",
            Access::OpenEmpty => "open (empty)",
            Access::Protected => "protected",
            Access::Absent => "absent",
            Access::Unknown => "unknown",
        }
    }

    /// Whether this is a world-readable resource worth flagging.
    pub fn is_open(self) -> bool {
        matches!(self, Access::OpenWithData | Access::OpenEmpty)
    }
}

/// Judge a Supabase table probe's answer. PostgREST returns a JSON array for
/// a readable table, 401/403 when row-level security denies the anon role,
/// and 404 for an unknown table.
pub fn supabase_access(status: u16, body: &str) -> Access {
    let body = body.trim_start();
    match status {
        200 if body.starts_with('[') => {
            if body.starts_with("[]") {
                Access::OpenEmpty
            } else {
                Access::OpenWithData
            }
        }
        401 | 403 => Access::Protected,
        404 => Access::Absent,
        _ => Access::Unknown,
    }
}

/// Judge a Realtime Database path probe's answer. The REST API returns the
/// JSON value (`null` for an empty path) when the rules allow a read, and
/// 401 with `Permission denied` when they do not.
pub fn firebase_access(status: u16, body: &str) -> Access {
    let body = body.trim();
    match status {
        200 => {
            if body == "null" || body.is_empty() {
                Access::OpenEmpty
            } else {
                Access::OpenWithData
            }
        }
        401 | 403 => Access::Protected,
        404 => Access::Absent,
        _ => Access::Unknown,
    }
}

// ---- small helpers (pure, in-crate) ----------------------------------------

/// Whether a host looks like a Supabase project host.
pub fn looks_like_supabase_host(host: &str) -> bool {
    host.ends_with(".supabase.co") || host.ends_with(".supabase.in")
}

/// Whether a URL names a Firebase Realtime Database.
pub fn looks_like_firebase_db(url: &str) -> bool {
    let (_, host, _, _) = split_url(url);
    host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app")
}

/// Split a URL into `(scheme, host, port, path)`. The path includes the
/// query. Missing parts come back empty / `None`. Tolerant: never panics.
fn split_url(url: &str) -> (&str, &str, Option<&str>, &str) {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (&url[..i], &url[i + 3..]),
        None => ("", url),
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // Drop any userinfo.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match authority.rfind(':') {
        Some(i) if authority[i + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            (&authority[..i], Some(&authority[i + 1..]))
        }
        _ => (authority, None),
    };
    (scheme, host, port, path)
}

fn authority(scheme: &str, host: &str, port: Option<&str>) -> String {
    let scheme = if scheme.is_empty() { "https" } else { scheme };
    match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}

/// The value of the first header named `name` (case-insensitive) in a head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}

/// The request-line path (and query) of a request head.
fn request_path(head: &str) -> Option<&str> {
    head.split("\r\n").next()?.split(' ').nth(1)
}

/// The Supabase apikey the client sent: the `apikey` header, the `apikey`
/// query parameter, or an `Authorization: Bearer <jwt>`.
fn supabase_apikey(ex: &Exchange) -> Option<String> {
    if let Some(k) = header(ex.req_head, "apikey") {
        return Some(k.to_string());
    }
    if let Some(path) = request_path(ex.req_head)
        && let Some(k) = query_param(path, "apikey")
    {
        return Some(k);
    }
    if let Some(auth) = header(ex.req_head, "authorization")
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or(auth.strip_prefix("bearer "))
        && tok.starts_with("eyJ")
    {
        return Some(tok.to_string());
    }
    None
}

/// A query parameter value from a request target (percent-decoding is not
/// needed for a JWT-shaped apikey).
fn query_param(target: &str, name: &str) -> Option<String> {
    let q = target.split_once('?')?.1;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v.to_string());
        }
    }
    None
}

/// The `role` claim of a JWT (`anon` / `service_role` for Supabase keys),
/// without verifying the signature.
fn jwt_role(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let json = b64url_decode(payload)?;
    let json = String::from_utf8_lossy(&json);
    find_value(&json, "role")
}

/// The string value of a `"key": "value"` or `key: "value"` pair, matching
/// the key case-insensitively. A tiny reader, enough for a config object or
/// a JWT claim; it does not parse JSON fully.
fn find_value(text: &str, key: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = format!("\"{}\"", key.to_ascii_lowercase());
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let mut i = from + rel + needle.len();
        let bytes = text.as_bytes();
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b':') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                // No escape handling needed for our targets (ids, URLs, roles).
                i += 1;
            }
            return Some(text[start..i].to_owned());
        }
        from = from + rel + needle.len();
    }
    None
}

/// Whether the response is JavaScript (by Content-Type or a `/_next/` path).
fn is_javascript(ex: &Exchange) -> bool {
    if let Some(ct) = header(ex.resp_head, "content-type") {
        let ct = ct.to_ascii_lowercase();
        if ct.contains("javascript") || ct.contains("ecmascript") {
            return true;
        }
    }
    let (_, _, _, path) = split_url(ex.url);
    let path = path.split(['?', '#']).next().unwrap_or(path);
    path.ends_with(".js") || path.ends_with(".mjs")
}

/// Every action id passed as the first argument to `createServerReference(`
/// in a bundle (deduplicated, in order). Next.js builds reference these to
/// wire a client call to a Server Action.
fn server_reference_ids(js: &str) -> Vec<String> {
    // Both `createServerReference("id"` and the minified
    // `(0,r.createServerReference)("id"` form: after the name, step over an
    // optional `)` and whitespace, require the call's `(`, then read the
    // first quoted argument.
    const MARK: &str = "createServerReference";
    let ws = |b: u8| matches!(b, b' ' | b'\n' | b'\r' | b'\t');
    let mut ids: Vec<String> = Vec::new();
    let mut from = 0;
    while let Some(rel) = js[from..].find(MARK) {
        let advance = from + rel + MARK.len();
        from = advance;
        let mut i = advance;
        let bytes = js.as_bytes();
        while i < bytes.len() && (ws(bytes[i]) || bytes[i] == b')') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'(' {
            continue;
        }
        i += 1;
        while i < bytes.len() && ws(bytes[i]) {
            i += 1;
        }
        if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let id = &js[start..i];
            if is_action_id(id) && !ids.iter().any(|e| e == id) {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

/// A Next.js Server Action id is a hex hash (40 characters in practice,
/// older builds used other lengths); accept a plausible hex string.
fn is_action_id(id: &str) -> bool {
    (8..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Percent-encode a single path segment so a table or path name cannot break
/// the request line (keeps unreserved characters as they are).
fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A short, safe preview of a captured key: the kind and the length, never
/// the whole secret (the host redacts evidence too, but be careful here).
fn key_evidence(apikey: Option<&str>) -> String {
    match apikey {
        Some(k) if k.len() > 12 => format!("{}… ({} chars)", &k[..12], k.len()),
        Some(k) => k.to_string(),
        None => "no apikey sent".to_string(),
    }
}

fn trim(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

/// Base64url decode (no padding), tolerant of standard base64 too. Returns
/// `None` on an invalid character.
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
