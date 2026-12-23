//! A CSRF proof-of-concept generator for OxyTalon.
//!
//! It adds a **builder tab** where you paste a request and get the HTML a
//! malicious third-party page would use to make a logged-in victim's browser
//! replay it — the proof a cross-site request forgery finding needs. It also
//! adds a **message tab** on any state-changing flow (`POST`, `PUT`, …) that
//! builds the PoC for that request straight away.
//!
//! The extension sends nothing: its one command is risk `read`, and it only
//! builds markup from a request you already captured. It imports nothing from
//! the host — the logic is in [`csrf_core`]. It is a worked example for the
//! Rust extension SDK; see `README.md`.

#![no_std]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

oxytalon_extension_sdk::runtime!();
oxytalon_extension_sdk::wit_bindgen::generate!({
    runtime_path: "oxytalon_extension_sdk::wit_bindgen::rt",
    path: "../../wit",
    inline: "
        package local:csrf;
        world csrf {
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use csrf_core as csrf;
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

struct Ext;

// ---- helpers ---------------------------------------------------------------

/// Read a field by name, looking first in the view's `form` object and then
/// at the top level of the params.
fn field<'a>(params: &'a Json, name: &str) -> &'a str {
    params
        .get("form")
        .and_then(|f| f.get_str(name))
        .or_else(|| params.get_str(name))
        .unwrap_or("")
        .trim()
}

/// Read a boolean field (a checkbox), defaulting when it is absent.
fn field_bool(params: &Json, name: &str, default: bool) -> bool {
    params
        .get("form")
        .and_then(|f| f.get(name))
        .or_else(|| params.get(name))
        .and_then(Json::as_bool)
        .unwrap_or(default)
}

fn reply(pairs: Vec<(&str, Json)>) -> Result<String, String> {
    Ok(Json::obj(pairs).to_string())
}

fn err_reply(message: String) -> Result<String, String> {
    reply(vec![
        ("ok", Json::Bool(false)),
        ("error", Json::Str(message)),
    ])
}

/// The absolute URL for a request: the `url` field if given, otherwise
/// rebuilt from the request's host and target (assuming https, which the
/// warning text and the builder's URL field let the tester correct).
fn url_for(req: &csrf::Request, given: &str) -> String {
    if !given.is_empty() {
        return given.to_string();
    }
    if req.host.is_empty() {
        return String::new();
    }
    let mut url = String::from("https://");
    url.push_str(&req.host);
    url.push_str(&req.target);
    url
}

fn build(raw: &str, url: &str, style: &str, auto_submit: bool) -> Result<csrf::Poc, String> {
    let req = csrf::parse_request(raw)?;
    let url = url_for(&req, url);
    if url.is_empty() {
        return Err(
            "could not work out the target URL — paste the full request (with its Host header) \
             or set the URL field"
                .to_string(),
        );
    }
    let opts = csrf::Options {
        style: csrf::Style::parse(style),
        auto_submit,
    };
    csrf::build_poc(&req, &url, &opts)
}

fn poc_to_json(poc: &csrf::Poc) -> Vec<(&'static str, Json)> {
    let warnings: Vec<Json> = poc.warnings.iter().map(|w| Json::str(w.as_str())).collect();
    vec![
        ("ok", Json::Bool(true)),
        ("technique", Json::str(poc.technique.as_str())),
        ("html", Json::str(poc.html.as_str())),
        ("warnings", Json::Arr(warnings)),
    ]
}

// ---- command ---------------------------------------------------------------

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "generate" => {
                let raw = field(&p, "raw");
                if raw.is_empty() {
                    return err_reply("paste a request first".to_string());
                }
                let url = field(&p, "url");
                let style = field(&p, "style");
                let auto_submit = field_bool(&p, "auto_submit", true);
                match build(raw, url, style, auto_submit) {
                    Ok(poc) => reply(poc_to_json(&poc)),
                    Err(e) => err_reply(e),
                }
            }
            other => Err(alloc::format!("unknown command: {other}")),
        }
    }
}

// ---- views -----------------------------------------------------------------

impl exports::oxytalon::extension::ui::Guest for Ext {
    fn render(view: String, context: String) -> Result<String, String> {
        let ctx = json::parse(&context).unwrap_or(Json::Null);
        match view.as_str() {
            "builder" => Ok(render_builder(&ctx).to_string()),
            "poc" => Ok(render_message(&ctx).to_string()),
            other => Err(alloc::format!("unknown view: {other}")),
        }
    }
}

/// The result nodes: the built PoC's warnings, technique and HTML, or an error.
fn result_nodes(output: &Json) -> Vec<Json> {
    let mut nodes = Vec::new();
    if output.get("ok") != Some(&Json::Bool(true)) {
        if let Some(e) = output.get_str("error") {
            nodes.push(ui::text_styled(alloc::format!("Error: {e}"), "error"));
        }
        return nodes;
    }
    let technique = output.get_str("technique").unwrap_or("");
    let label = match technique {
        "form" => "Auto-submitting HTML form — a top-level cross-site request.",
        "fetch" => "fetch() with the victim's cookies — works only with a permissive CORS policy.",
        _ => "",
    };
    if !label.is_empty() {
        nodes.push(ui::text_styled(label, "muted"));
    }
    if let Some(ws) = output.get("warnings").and_then(Json::as_array) {
        let items: Vec<Json> = ws
            .iter()
            .filter_map(|w| w.as_str())
            .map(|w| ui::text_styled(w, "muted"))
            .collect();
        if !items.is_empty() {
            nodes.push(ui::group("Before you rely on it", items));
        }
    }
    if let Some(html) = output.get_str("html") {
        nodes.push(ui::group("PoC page", vec![ui::code(html.to_string())]));
    }
    nodes
}

/// Unwrap the button result's `output`, or report a host-level error.
fn output_of(ctx: &Json) -> Option<Json> {
    let result = ctx.get("result")?;
    if result == &Json::Null {
        return None;
    }
    if result.get("ok") == Some(&Json::Bool(true)) {
        result.get("output").cloned()
    } else {
        // A host-level failure (not the command's own {ok:false}); surface it
        // as an error-shaped output so result_nodes shows it.
        let e = result.get_str("error").unwrap_or("the command failed");
        Some(Json::obj(vec![
            ("ok", Json::Bool(false)),
            ("error", Json::str(e)),
        ]))
    }
}

/// The builder tab: paste a request, choose options, generate.
fn render_builder(ctx: &Json) -> Json {
    let form = ctx.get("form").cloned().unwrap_or(Json::Null);
    let fv = |name: &str| form.get_str(name).unwrap_or("").to_string();
    let style = {
        let s = fv("style");
        if s.is_empty() { "auto".to_string() } else { s }
    };
    let auto_submit = field_bool(ctx, "auto_submit", true);

    let mut nodes = vec![
        ui::heading("CSRF PoC generator"),
        ui::text_styled(
            "Paste a request a logged-in user makes. The PoC is the page a third-party site would \
             serve to make that user's browser replay it. Use it only against systems you are \
             authorised to test.",
            "muted",
        ),
        ui::editor("raw", "Request", fv("raw")),
        ui::input(
            "url",
            "Target URL (optional; filled from the Host header if blank)",
            fv("url"),
        ),
        ui::choice("style", "Technique", &["auto", "form", "fetch"], style),
        ui::checkbox("auto_submit", "Fire on load", auto_submit),
        ui::button("Generate", "generate", None),
    ];

    if let Some(output) = output_of(ctx) {
        nodes.push(ui::separator());
        nodes.extend(result_nodes(&output));
    }

    ui::column(nodes)
}

/// The message tab on a flow: build the PoC for this request straight away.
fn render_message(ctx: &Json) -> Json {
    let flow = ctx.get("flow");
    let head = flow
        .and_then(|f| f.get("request"))
        .and_then(|r| r.get_str("head"))
        .unwrap_or("");
    if head.is_empty() {
        return ui::column(vec![ui::text_styled(
            "No request to build a PoC from.",
            "muted",
        )]);
    }
    let body = flow
        .and_then(|f| f.get("request"))
        .and_then(|r| r.get_str("body"))
        .unwrap_or("");
    let url = flow.and_then(|f| f.get_str("url")).unwrap_or("");

    // Reassemble the raw request from the stored head and body.
    let mut raw = String::from(head);
    if !body.is_empty() {
        if !raw.ends_with("\r\n\r\n") && !raw.ends_with("\n\n") {
            raw.push_str("\r\n\r\n");
        }
        raw.push_str(body);
    }

    let mut nodes = vec![ui::heading("CSRF proof-of-concept")];
    match build(&raw, url, "auto", true) {
        Ok(poc) => {
            nodes.extend(result_nodes(&Json::obj(poc_to_json(&poc))));
            nodes.push(ui::text_styled(
                "Open the CSRF PoC tab to change the technique or turn off auto-submit.",
                "muted",
            ));
        }
        Err(e) => nodes.push(ui::text_styled(
            alloc::format!("Could not build a PoC: {e}"),
            "error",
        )),
    }
    ui::column(nodes)
}

export!(Ext);
