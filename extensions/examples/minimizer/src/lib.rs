//! A request minimizer for OxyTalon.
//!
//! It sends a request again without some of its headers, cookies and
//! parameters, compares the answers, and gives back the shortest request that
//! still gets the same one: what a report should show, and a better start for
//! fuzzing. It adds a **Minimizer tab** to paste a request into and a
//! **Minimize tab** on every captured flow.
//!
//! It is the example of an extension that sends. Its one command has risk
//! `send`, so the host lets it send at most `max_sends` requests per run,
//! each checked against the project's scope and recorded as a flow, and an
//! agent needs approval for the whole run. The logic is in
//! [`minimizer_core`].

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
        package local:minimizer;
        world minimizer {
            import oxytalon:extension/http-send@0.1.0;
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/http-send@0.1.0": generate,
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use minimizer_core as core_;
use oxytalon::extension::http_send;
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

/// The manifest's `max_sends`.
const MAX_SENDS: u32 = 150;
/// The host takes 64 KiB of parameters; this leaves room for escaping.
const MAX_REQUEST: usize = 48 << 10;

struct Ext;

// ---- helpers ---------------------------------------------------------------

/// A parameter: from the view's `form` object, else given directly.
fn param<'a>(params: &'a Json, name: &str) -> Option<&'a Json> {
    params
        .get("form")
        .and_then(|f| f.get(name))
        .or_else(|| params.get(name))
}

fn text<'a>(params: &'a Json, name: &str) -> &'a str {
    param(params, name).and_then(Json::as_str).unwrap_or("")
}

fn flag(params: &Json, name: &str) -> bool {
    param(params, name).and_then(Json::as_bool).unwrap_or(false)
}

fn strings(items: &[String]) -> Json {
    Json::Arr(items.iter().map(|s| Json::str(s.as_str())).collect())
}

// ---- command ---------------------------------------------------------------

fn minimize(p: &Json) -> Result<Json, String> {
    let req = core_::Request::parse(text(p, "raw"))?;
    let url = match text(p, "url").trim() {
        "" => req
            .url()
            .ok_or("the request has no Host header; give the target URL")?,
        given => given.to_string(),
    };
    if !req.is_safe() && !flag(p, "allow_unsafe") {
        return Err(format!(
            "a {} request may change data on the target every time it is sent, and this sends it \
             up to {MAX_SENDS} times; allow that first (allow_unsafe)",
            req.method()
        ));
    }
    let matching = match text(p, "match") {
        "" | "auto" => core_::Match::Auto,
        "status" => core_::Match::Status,
        "text" => match text(p, "text") {
            "" => return Err("give the text the response must contain".to_string()),
            t => core_::Match::Text(t.to_string()),
        },
        other => return Err(format!("match is auto, status or text, not {other:?}")),
    };
    let max_sends = param(p, "max_requests")
        .and_then(Json::as_f64)
        .map_or(MAX_SENDS, |n| (n as u32).min(MAX_SENDS));

    let out = core_::minimize(
        &req,
        &core_::Options {
            matching,
            max_sends,
        },
        &mut |raw| {
            let r = http_send::send(&url, raw)?;
            Ok(core_::Response {
                status: r.status,
                head: r.head,
                body: r.body,
            })
        },
    )?;

    let parts = |list: &[core_::Part]| {
        Json::Arr(
            list.iter()
                .map(|p| {
                    let mut o = vec![
                        ("kind", Json::str(p.kind.label())),
                        ("name", Json::str(p.name.as_str())),
                    ];
                    if !p.why.is_empty() {
                        o.push(("why", Json::str(p.why.as_str())));
                    }
                    Json::obj(o)
                })
                .collect(),
        )
    };
    let num = |n: usize| Json::Num(n as f64);
    let mut o = vec![
        ("ok", Json::Bool(true)),
        ("url", Json::str(url.as_str())),
        ("request", Json::str(out.request.as_str())),
        ("status", num(usize::from(out.status))),
        ("bytes_before", num(out.original_len)),
        ("bytes_after", num(out.request.len())),
        ("requests_sent", num(out.sends as usize)),
        ("confirmed", Json::Bool(out.confirmed)),
        ("kept", parts(&out.kept)),
        ("removed", parts(&out.removed)),
        ("notes", strings(&out.notes)),
    ];
    if let Some(s) = &out.stopped {
        o.push(("stopped", Json::str(s.as_str())));
    }
    Ok(Json::obj(o))
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "minimize" => minimize(&p).map(|o| o.to_string()),
            other => Err(format!("unknown command: {other}")),
        }
    }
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

/// How answers are compared, and the switch for methods that change data.
fn option_nodes(ctx: &Json) -> Vec<Json> {
    let chosen = match text(ctx, "match") {
        "" => "auto",
        m => m,
    };
    vec![
        ui::choice(
            "match",
            "Same response means",
            &["auto", "status", "text"],
            chosen,
        ),
        ui::text_styled(
            "auto: same status and content, apart from what changes by itself. status: same \
             status only. text: the response contains the text below.",
            "muted",
        ),
        ui::input("text", "Text (for text)", text(ctx, "text")),
        ui::checkbox(
            "allow_unsafe",
            "Also send POST, PUT, PATCH and DELETE (each send may change data)",
            flag(ctx, "allow_unsafe"),
        ),
    ]
}

fn part_rows(output: &Json, key: &str) -> Vec<(String, String)> {
    let list = output.get(key).and_then(Json::as_array).unwrap_or(&[]);
    list.iter()
        .take(500)
        .map(|p| {
            let s = |k: &str| p.get_str(k).unwrap_or("");
            (format!("{} {}", s("kind"), s("name")), s("why").to_string())
        })
        .collect()
}

fn part_group(title: &str, rows: &[(String, String)]) -> Json {
    let title = format!("{title} ({})", rows.len());
    if rows.is_empty() {
        return ui::group(&title, vec![ui::text_styled("none", "muted")]);
    }
    let rows: Vec<(&str, &str)> = rows.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    ui::group(&title, vec![ui::kv(&rows)])
}

/// What the last run found, or why it failed.
fn result_nodes(ctx: &Json) -> Vec<Json> {
    let Some(result) = ctx.get("result").filter(|r| **r != Json::Null) else {
        return Vec::new();
    };
    let mut nodes = vec![ui::separator()];
    let Some(o) = result
        .get("output")
        .filter(|_| result.get("ok") == Some(&Json::Bool(true)))
    else {
        let e = result.get_str("error").unwrap_or("the command failed");
        nodes.push(ui::text_styled(format!("Error: {e}"), "error"));
        return nodes;
    };
    let n = |k: &str| o.get(k).and_then(Json::as_f64).unwrap_or(0.0) as u64;
    nodes.push(ui::text_styled(
        format!(
            "{} bytes became {} with {} requests (status {}).",
            n("bytes_before"),
            n("bytes_after"),
            n("requests_sent"),
            n("status")
        ),
        "strong",
    ));
    if let Some(s) = o.get_str("stopped") {
        nodes.push(ui::text_styled(
            format!("Stopped early: {s}. What is left out below was tested."),
            "error",
        ));
    }
    for note in o.get("notes").and_then(Json::as_array).unwrap_or(&[]) {
        nodes.push(ui::text_styled(note.as_str().unwrap_or(""), "muted"));
    }
    nodes.push(ui::code(o.get_str("request").unwrap_or("")));
    nodes.push(part_group("Needed", &part_rows(o, "kept")));
    nodes.push(part_group("Left out", &part_rows(o, "removed")));
    nodes
}

fn render_workbench(ctx: &Json) -> Json {
    let mut nodes = vec![
        ui::heading("Request minimizer"),
        ui::text_styled(
            format!(
                "Sends the request up to {MAX_SENDS} times without some of its headers, cookies \
                 and parameters, and shows the shortest one that still gets the same response."
            ),
            "muted",
        ),
        ui::editor("raw", "Request", text(ctx, "raw")),
        ui::input(
            "url",
            "Target URL (optional; https and the Host header if blank)",
            text(ctx, "url"),
        ),
    ];
    nodes.extend(option_nodes(ctx));
    nodes.push(ui::button("Minimize", "minimize", None));
    nodes.extend(result_nodes(ctx));
    ui::column(nodes)
}

/// The captured request as the command takes it, or why it cannot.
fn captured(ctx: &Json) -> Result<(String, String), String> {
    let flow = ctx.get("flow").ok_or("no flow")?;
    let request = flow.get("request").ok_or("this flow has no request")?;
    if request.get("body_cut") == Some(&Json::Bool(true)) {
        return Err("the request body is too large".to_string());
    }
    let raw = core_::from_capture(
        request.get_str("head").unwrap_or(""),
        request.get_str("body").unwrap_or(""),
    );
    if raw.len() > MAX_REQUEST {
        return Err(format!(
            "the request is {} KB; at most {} KB can be minimized",
            raw.len() >> 10,
            MAX_REQUEST >> 10
        ));
    }
    core_::Request::parse(&raw)?;
    Ok((raw, flow.get_str("url").unwrap_or("").to_string()))
}

fn render_flow(ctx: &Json) -> Json {
    let (raw, url) = match captured(ctx) {
        Ok(c) => c,
        Err(e) => {
            return ui::column(vec![ui::text_styled(
                format!("Cannot minimize this request: {e}."),
                "muted",
            )]);
        }
    };
    let mut nodes = vec![ui::text_styled(
        format!(
            "Finds the headers, cookies and parameters the response needs, by sending this \
             request up to {MAX_SENDS} times without the others."
        ),
        "muted",
    )];
    nodes.extend(option_nodes(ctx));
    nodes.push(ui::button(
        "Minimize",
        "minimize",
        Some(Json::obj(vec![
            ("raw", Json::Str(raw)),
            ("url", Json::Str(url)),
        ])),
    ));
    nodes.extend(result_nodes(ctx));
    ui::column(nodes)
}

export!(Ext);
