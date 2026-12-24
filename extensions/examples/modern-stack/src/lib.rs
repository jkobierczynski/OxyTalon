//! Modern stack checks for OxyTalon.
//!
//! It recognises three things common in modern web apps and, for two of
//! them, checks how much is exposed — always through the host's
//! scope-checked connector, never by reaching out on its own:
//!
//! * **Supabase (PostgREST)** — a passive check flags `*.supabase.co` and
//!   `/rest/v1/` endpoints and, critically, a `service_role` key reaching
//!   the browser; the `probe-supabase` command reads a list of common tables
//!   with the captured anon key to see which row-level-security leaves open.
//! * **Firebase** — the passive check flags Realtime Database and Firestore
//!   endpoints and configs embedded in bundles; `probe-firebase` reads common
//!   database paths to see which are world-readable.
//! * **Next.js Server Actions** — the passive check lists the action ids a
//!   bundle references (`createServerReference`) and the ones a request
//!   invokes (`Next-Action`), an RPC attack surface worth reviewing.
//!
//! The passive check sends nothing and remembers what it saw in the
//! project's per-extension `storage`, so the **Modern stack** workbench tab
//! and the probe commands can use it. The probe commands have risk `send`
//! and reach a target only through `http-send`; the engine refuses anything
//! out of scope before it leaves. It is the SDK's worked example of a
//! passive check paired with scope-checked sending.

#![no_std]
extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

oxytalon_extension_sdk::runtime!();
oxytalon_extension_sdk::wit_bindgen::generate!({
    runtime_path: "oxytalon_extension_sdk::wit_bindgen::rt",
    path: "../../wit",
    inline: "
        package local:modern-stack;
        world modern-stack {
            import oxytalon:extension/storage@0.1.0;
            import oxytalon:extension/http-send@0.1.0;
            export oxytalon:extension/passive-check@0.1.0;
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/types@0.1.0": generate,
        "oxytalon:extension/storage@0.1.0": generate,
        "oxytalon:extension/http-send@0.1.0": generate,
        "oxytalon:extension/passive-check@0.1.0": generate,
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use modern_stack_core as core;
use oxytalon::extension::types::{Exchange, Issue, Severity};
use oxytalon::extension::{http_send, storage};
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

struct Ext;

const K_SUPABASE: &str = "supabase";
const K_FIREBASE: &str = "firebase";
const K_ACTIONS: &str = "actions";
const MAX_ENTRIES: usize = 60;

// ---- passive check ---------------------------------------------------------

impl exports::oxytalon::extension::passive_check::Guest for Ext {
    fn check(ex: Exchange) -> Vec<Issue> {
        let req_head = String::from_utf8_lossy(&ex.request_head);
        let req_body = String::from_utf8_lossy(&ex.request_body);
        let resp_head = String::from_utf8_lossy(&ex.response_head);
        let resp_body = String::from_utf8_lossy(&ex.response_body);
        let cx = core::Exchange {
            method: &ex.method,
            url: &ex.url,
            status: ex.status,
            req_head: &req_head,
            req_body: &req_body,
            resp_head: &resp_head,
            resp_body: &resp_body,
        };
        let a = core::analyze(&cx);
        remember(&a);
        a.issues.into_iter().map(to_host_issue).collect()
    }
}

fn to_host_issue(i: core::Issue) -> Issue {
    Issue {
        title: i.title,
        severity: severity(i.severity),
        detail: i.detail,
        evidence: i.evidence,
        param: i.param,
    }
}

fn severity(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Merge this exchange's detections into the remembered sets in storage, so
/// the workbench and the probe commands can use them. Bounded in size.
fn remember(a: &core::Analysis) {
    if let Some(s) = &a.supabase {
        let mut arr = load_array(K_SUPABASE);
        let entry = arr.iter_mut().find(|e| e.get_str("base") == Some(&s.base));
        match entry {
            Some(e) => {
                if let Some(t) = &s.table {
                    add_to_list(e, "tables", t);
                }
                if s.apikey.is_some() {
                    set(e, "apikey", Json::str(s.apikey.clone().unwrap()));
                    if let Some(r) = &s.role {
                        set(e, "role", Json::str(r.clone()));
                    }
                }
            }
            None => {
                let tables = s.table.iter().map(|t| Json::str(t.clone())).collect();
                arr.push(Json::obj(vec![
                    ("base", Json::str(s.base.clone())),
                    ("apikey", opt_str(&s.apikey)),
                    ("role", opt_str(&s.role)),
                    ("tables", Json::Arr(tables)),
                ]));
            }
        }
        save_array(K_SUPABASE, arr);
    }
    if let Some(f) = &a.firebase {
        let mut arr = load_array(K_FIREBASE);
        if let Some(e) = arr.iter_mut().find(|e| e.get_str("db") == Some(&f.db)) {
            if let Some(p) = &f.path {
                add_to_list(e, "paths", p);
            }
        } else if arr.len() < MAX_ENTRIES {
            let paths = f.path.iter().map(|p| Json::str(p.clone())).collect();
            arr.push(Json::obj(vec![
                ("db", Json::str(f.db.clone())),
                ("firestore", Json::Bool(f.firestore)),
                ("paths", Json::Arr(paths)),
            ]));
        }
        save_array(K_FIREBASE, arr);
    }
    if !a.next_actions.is_empty() {
        let mut arr = load_array(K_ACTIONS);
        for act in &a.next_actions {
            if arr.iter().any(|e| e.get_str("id") == Some(&act.id)) {
                continue;
            }
            if arr.len() >= MAX_ENTRIES {
                break;
            }
            arr.push(Json::obj(vec![
                ("id", Json::str(act.id.clone())),
                ("source", Json::str(act.source)),
                ("path", opt_str(&act.path)),
            ]));
        }
        save_array(K_ACTIONS, arr);
    }
}

// ---- commands --------------------------------------------------------------

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "probe-supabase" => probe_supabase(&p),
            "probe-firebase" => probe_firebase(&p),
            "clear" => {
                storage::delete(K_SUPABASE);
                storage::delete(K_FIREBASE);
                storage::delete(K_ACTIONS);
                reply(vec![
                    ("source", Json::str("clear")),
                    ("ok", Json::Bool(true)),
                ])
            }
            other => Err(format!("unknown command: {other}")),
        }
    }
}

fn probe_supabase(p: &Json) -> Result<String, String> {
    let base = field(p, "base");
    let apikey = field(p, "apikey");
    if base.is_empty() || apikey.is_empty() {
        return err_reply(
            "probe-supabase",
            "give the Supabase base URL and its anon key".to_string(),
        );
    }
    let tables = string_list(p, "tables");
    let tables: Vec<&str> = if tables.is_empty() {
        core::DEFAULT_SUPABASE_TABLES.to_vec()
    } else {
        tables.iter().map(String::as_str).collect()
    };

    let mut results = Vec::new();
    let mut open = Vec::new();
    for table in tables {
        let (url, raw) = core::supabase_probe_request(base, apikey, table);
        let (verdict, note) = match http_send::send(&url, &raw) {
            Ok(r) => {
                let body = String::from_utf8_lossy(&r.body);
                let access = core::supabase_access(r.status, &body);
                if access.is_open() {
                    open.push(table.to_string());
                }
                (access.as_str().to_string(), format!("HTTP {}", r.status))
            }
            Err(e) => ("refused".to_string(), e),
        };
        results.push(Json::obj(vec![
            ("table", Json::str(table.to_string())),
            ("access", Json::str(verdict)),
            ("note", Json::str(note)),
        ]));
    }
    reply(vec![
        ("source", Json::str("probe-supabase")),
        ("ok", Json::Bool(true)),
        ("base", Json::str(base.to_string())),
        ("open", Json::Arr(open.into_iter().map(Json::Str).collect())),
        ("results", Json::Arr(results)),
    ])
}

fn probe_firebase(p: &Json) -> Result<String, String> {
    let db = field(p, "db");
    if db.is_empty() {
        return err_reply(
            "probe-firebase",
            "give the Firebase database URL".to_string(),
        );
    }
    let paths = string_list(p, "paths");
    let paths: Vec<&str> = if paths.is_empty() {
        core::DEFAULT_FIREBASE_PATHS.to_vec()
    } else {
        paths.iter().map(String::as_str).collect()
    };

    let mut results = Vec::new();
    let mut open = Vec::new();
    for path in paths {
        let (url, raw) = core::firebase_probe_request(db, path);
        let shown = if path.is_empty() { "/" } else { path };
        let (verdict, note) = match http_send::send(&url, &raw) {
            Ok(r) => {
                let body = String::from_utf8_lossy(&r.body);
                let access = core::firebase_access(r.status, &body);
                if access.is_open() {
                    open.push(shown.to_string());
                }
                (access.as_str().to_string(), format!("HTTP {}", r.status))
            }
            Err(e) => ("refused".to_string(), e),
        };
        results.push(Json::obj(vec![
            ("path", Json::str(shown.to_string())),
            ("access", Json::str(verdict)),
            ("note", Json::str(note)),
        ]));
    }
    reply(vec![
        ("source", Json::str("probe-firebase")),
        ("ok", Json::Bool(true)),
        ("db", Json::str(db.to_string())),
        ("open", Json::Arr(open.into_iter().map(Json::Str).collect())),
        ("results", Json::Arr(results)),
    ])
}

// ---- views -----------------------------------------------------------------

impl exports::oxytalon::extension::ui::Guest for Ext {
    fn render(view: String, context: String) -> Result<String, String> {
        let ctx = json::parse(&context).unwrap_or(Json::Null);
        match view.as_str() {
            "workbench" => Ok(render_workbench(&ctx).to_string()),
            "flow" => Ok(render_flow(&ctx).to_string()),
            other => Err(format!("unknown view: {other}")),
        }
    }
}

/// The workbench tab: what the passive check has seen, with probe buttons.
fn render_workbench(ctx: &Json) -> Json {
    let mut nodes = vec![
        ui::heading("Modern stack checks"),
        ui::text_styled(
            "Supabase, Firebase and Next.js endpoints seen while you browsed. \
             Probing reads common tables and paths through the proxy, so only \
             in-scope hosts are reached.",
            "muted",
        ),
    ];

    if let Some(e) = result_error(ctx) {
        nodes.push(ui::text_styled(format!("Error: {e}"), "error"));
    }
    if let Some(o) = command_output(ctx) {
        nodes.push(ui::separator());
        nodes.extend(probe_result_nodes(&o));
    }

    // Supabase projects.
    nodes.push(ui::separator());
    nodes.push(ui::heading("Supabase projects"));
    let supabase = load_array(K_SUPABASE);
    if supabase.is_empty() {
        nodes.push(ui::text_styled("None seen yet.", "muted"));
    }
    for e in &supabase {
        let base = e.get_str("base").unwrap_or("");
        let role = e.get_str("role").unwrap_or("");
        let apikey = e.get_str("apikey").unwrap_or("");
        let mut line = base.to_string();
        if !role.is_empty() {
            line.push_str(&format!("  ·  {role} key"));
        }
        let mut group = vec![ui::text_styled(line, "muted")];
        if role == "service_role" {
            group.push(ui::text_styled(
                "service_role key in client traffic — full database access!",
                "error",
            ));
        }
        if !apikey.is_empty() {
            let params = Json::obj(vec![
                ("base", Json::str(base.to_string())),
                ("apikey", Json::str(apikey.to_string())),
            ]);
            group.push(ui::button("Probe tables", "probe-supabase", Some(params)));
        } else {
            group.push(ui::text_styled(
                "no anon key captured — browse the app first",
                "muted",
            ));
        }
        nodes.push(ui::group(base, group));
    }

    // Firebase databases.
    nodes.push(ui::separator());
    nodes.push(ui::heading("Firebase databases"));
    let firebase = load_array(K_FIREBASE);
    if firebase.is_empty() {
        nodes.push(ui::text_styled("None seen yet.", "muted"));
    }
    for e in &firebase {
        let db = e.get_str("db").unwrap_or("");
        let firestore = e.get("firestore") == Some(&Json::Bool(true));
        let mut group = vec![];
        if firestore {
            group.push(ui::text_styled(
                "Firestore (probe its security rules manually)",
                "muted",
            ));
        } else {
            let params = Json::obj(vec![("db", Json::str(db.to_string()))]);
            group.push(ui::button("Probe paths", "probe-firebase", Some(params)));
        }
        nodes.push(ui::group(db, group));
    }

    // Next.js Server Actions.
    nodes.push(ui::separator());
    nodes.push(ui::heading("Next.js Server Actions"));
    let actions = load_array(K_ACTIONS);
    if actions.is_empty() {
        nodes.push(ui::text_styled("None seen yet.", "muted"));
    } else {
        let rows: Vec<(String, String)> = actions
            .iter()
            .map(|a| {
                let id = a.get_str("id").unwrap_or("").to_string();
                let src = a.get_str("source").unwrap_or("");
                let path = a.get_str("path").unwrap_or("");
                let label = if path.is_empty() {
                    src.to_string()
                } else {
                    format!("{src} · {path}")
                };
                (id, label)
            })
            .collect();
        let refs: Vec<(&str, &str)> = rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        nodes.push(ui::kv(&refs));
        nodes.push(ui::text_styled(
            "Each id is a POST endpoint reachable with the Next-Action header; \
             review each action's authorization and input handling.",
            "muted",
        ));
    }

    nodes.push(ui::separator());
    nodes.push(ui::button("Forget everything", "clear", None));
    ui::column(nodes)
}

fn probe_result_nodes(o: &Json) -> Vec<Json> {
    let mut nodes = vec![];
    let title = match o.get_str("source") {
        Some("probe-supabase") => "Supabase probe",
        Some("probe-firebase") => "Firebase probe",
        Some("clear") => return vec![ui::text_styled("Forgotten.", "muted")],
        _ => "Result",
    };
    nodes.push(ui::heading(title));
    if let Some(open) = o.get("open").and_then(Json::as_array) {
        if open.is_empty() {
            nodes.push(ui::text_styled("Nothing publicly readable.", "muted"));
        } else {
            let names: Vec<&str> = open.iter().filter_map(Json::as_str).collect();
            nodes.push(ui::text_styled(
                format!("OPEN: {}", names.join(", ")),
                "error",
            ));
        }
    }
    if let Some(results) = o.get("results").and_then(Json::as_array) {
        let rows: Vec<(String, String)> = results
            .iter()
            .map(|r| {
                let name = r
                    .get_str("table")
                    .or_else(|| r.get_str("path"))
                    .unwrap_or("")
                    .to_string();
                let access = r.get_str("access").unwrap_or("").to_string();
                (name, access)
            })
            .collect();
        let refs: Vec<(&str, &str)> = rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        nodes.push(ui::kv(&refs));
    }
    nodes
}

/// The message tab: what this one flow turned up.
fn render_flow(ctx: &Json) -> Json {
    let flow = ctx.get("flow");
    let get = |side: &str, field: &str| -> String {
        flow.and_then(|f| f.get(side))
            .and_then(|m| m.get_str(field))
            .unwrap_or("")
            .to_string()
    };
    let method = flow
        .and_then(|f| f.get_str("method"))
        .unwrap_or("")
        .to_string();
    let url = flow
        .and_then(|f| f.get_str("url"))
        .unwrap_or("")
        .to_string();
    let status = flow
        .and_then(|f| f.get("response"))
        .and_then(|r| r.get("status"))
        .and_then(Json::as_f64)
        .unwrap_or(0.0) as u16;
    let (rqh, rqb) = (get("request", "head"), get("request", "body"));
    let (rsh, rsb) = (get("response", "head"), get("response", "body"));
    let cx = core::Exchange {
        method: &method,
        url: &url,
        status,
        req_head: &rqh,
        req_body: &rqb,
        resp_head: &rsh,
        resp_body: &rsb,
    };
    let a = core::analyze(&cx);

    let mut nodes = vec![ui::heading("Modern stack")];
    if a.issues.is_empty() {
        nodes.push(ui::text_styled(
            "No Supabase, Firebase or Next.js signal in this flow.",
            "muted",
        ));
        return ui::column(nodes);
    }
    for i in &a.issues {
        let style = if i.severity == "info" {
            "muted"
        } else {
            "error"
        };
        nodes.push(ui::group(
            &i.title,
            vec![
                ui::text_styled(i.detail.clone(), style),
                ui::code(i.evidence.clone()),
            ],
        ));
    }
    nodes.push(ui::text_styled(
        "Open the Modern stack tab to probe which tables and paths are open.",
        "muted",
    ));
    ui::column(nodes)
}

// ---- helpers ---------------------------------------------------------------

fn field<'a>(p: &'a Json, name: &str) -> &'a str {
    p.get("form")
        .and_then(|f| f.get_str(name))
        .or_else(|| p.get_str(name))
        .unwrap_or("")
        .trim()
}

fn string_list(p: &Json, name: &str) -> Vec<String> {
    let v = p
        .get("form")
        .and_then(|f| f.get(name))
        .or_else(|| p.get(name));
    v.and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn reply(pairs: Vec<(&str, Json)>) -> Result<String, String> {
    Ok(Json::obj(pairs).to_string())
}

fn err_reply(source: &str, message: String) -> Result<String, String> {
    reply(vec![
        ("source", Json::str(source)),
        ("ok", Json::Bool(false)),
        ("error", Json::Str(message)),
    ])
}

fn opt_str(v: &Option<String>) -> Json {
    match v {
        Some(s) => Json::str(s.clone()),
        None => Json::Null,
    }
}

fn command_output(ctx: &Json) -> Option<Json> {
    let result = ctx.get("result")?;
    if result.get("ok") == Some(&Json::Bool(true)) {
        result.get("output").cloned()
    } else {
        None
    }
}

fn result_error(ctx: &Json) -> Option<String> {
    let result = ctx.get("result")?;
    if result.get("ok") == Some(&Json::Bool(false)) {
        result.get_str("error").map(ToString::to_string)
    } else {
        None
    }
}

// ---- storage-backed sets ---------------------------------------------------

fn load_array(key: &str) -> Vec<Json> {
    storage::get(key)
        .and_then(|b| json::parse(&String::from_utf8_lossy(&b)).ok())
        .and_then(|j| j.as_array().map(<[Json]>::to_vec))
        .unwrap_or_default()
}

fn save_array(key: &str, mut arr: Vec<Json>) {
    arr.truncate(MAX_ENTRIES);
    let _ = storage::set(key, Json::Arr(arr).to_string().as_bytes());
}

/// Set (or replace) a member on an object `Json`.
fn set(obj: &mut Json, key: &str, value: Json) {
    if let Json::Obj(m) = obj {
        if let Some(slot) = m.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            m.push((key.to_string(), value));
        }
    }
}

/// Append a string to an array member of an object, if not already present.
fn add_to_list(obj: &mut Json, key: &str, value: &str) {
    if let Json::Obj(m) = obj {
        let slot = m.iter_mut().find(|(k, _)| k == key);
        match slot {
            Some((_, Json::Arr(a))) => {
                if !a.iter().any(|e| e.as_str() == Some(value)) && a.len() < MAX_ENTRIES {
                    a.push(Json::str(value.to_string()));
                }
            }
            _ => m.push((
                key.to_string(),
                Json::Arr(vec![Json::str(value.to_string())]),
            )),
        }
    }
}

export!(Ext);
