//! A content-type converter for OxyTalon.
//!
//! It writes a request's body in another format: JSON, XML, a URL-encoded
//! form, multipart or plain text, with the `Content-Type` and
//! `Content-Length` to match. Sent from Replay, the result shows whether an
//! endpoint also reads a format it was not meant to: XML where JSON was
//! expected may bring external entities, a form or plain text makes
//! cross-site requests possible, and a filter may read only one of them.
//!
//! There is a **Content types tab** to paste a request into, a **Convert body
//! tab** on captured requests with a body, and three **Decoder steps**, so a
//! request in Replay can be converted and written back. The extension sends
//! nothing and imports nothing; the logic is in [`content_type_core`].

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
        package local:content-type;
        world content-type {
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use content_type_core::{self as core_, Format, Options};
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

/// The host takes 64 KiB of parameters; this leaves room for the options.
const MAX_PARAMS: usize = 60 << 10;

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

// ---- commands --------------------------------------------------------------

fn options(p: &Json, to: &str) -> Result<Options, String> {
    let to = Format::parse(to)
        .ok_or_else(|| format!("to is one of {}, not {to:?}", Format::NAMES.join(", ")))?;
    Ok(Options {
        to,
        root: text(p, "root").to_string(),
        drop_root: flag(p, "drop_root"),
        typed: flag(p, "typed"),
        header_only: flag(p, "header_only"),
        captured: flag(p, "captured"),
    })
}

fn convert(raw: &str, opts: &Options) -> Result<Json, String> {
    let c = core_::convert(raw, opts)?;
    let notes = c.notes.iter().map(|n| Json::str(n.as_str())).collect();
    Ok(Json::obj(vec![
        ("from", c.from.map_or(Json::Null, |f| Json::str(f.name()))),
        ("to", Json::str(opts.to.name())),
        ("content_type", Json::Str(c.content_type)),
        ("is_request", Json::Bool(c.is_request)),
        ("text", Json::Str(c.text)),
        ("notes", Json::Arr(notes)),
    ]))
}

/// A Decoder step: `{"input": "<base64>"}` to `{"text": ...}`.
fn decoder_step(p: &Json, to: &str) -> Result<Json, String> {
    let input = core_::base64_decode(text(p, "input")).ok_or("the input is not base64")?;
    let input = String::from_utf8(input).map_err(|_| "the input is not text")?;
    let c = core_::convert(&input, &options(p, to)?)?;
    Ok(Json::obj(vec![("text", Json::Str(c.text))]))
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        let out = match name.as_str() {
            "convert" => convert(text(&p, "raw"), &options(&p, text(&p, "to"))?),
            "to-json" | "to-xml" | "to-form" => decoder_step(&p, &name[3..]),
            other => Err(format!("unknown command: {other}")),
        };
        out.map(|o| o.to_string())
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

fn option_nodes(ctx: &Json, to: &str) -> Vec<Json> {
    vec![
        ui::choice("to", "Convert to", &Format::NAMES, to),
        ui::checkbox(
            "header_only",
            "Change only the Content-Type header, keep the body",
            flag(ctx, "header_only"),
        ),
        ui::checkbox(
            "typed",
            "To JSON: write numbers and true/false without quotes",
            flag(ctx, "typed"),
        ),
        ui::checkbox(
            "drop_root",
            "From XML: leave out the root element",
            flag(ctx, "drop_root"),
        ),
        ui::input("root", "To XML: root element (optional)", text(ctx, "root")),
    ]
}

fn error(e: &str) -> Vec<Json> {
    vec![ui::text_styled(format!("Error: {e}"), "error")]
}

fn output_nodes(o: &Json) -> Vec<Json> {
    let s = |k: &str| o.get_str(k).unwrap_or("");
    let from = match s("from") {
        "" => "an unknown format",
        f => f,
    };
    let mut nodes = vec![ui::text_styled(
        format!("From {from}, now sent as {}", s("content_type")),
        "strong",
    )];
    for note in o.get("notes").and_then(Json::as_array).unwrap_or(&[]) {
        nodes.push(ui::text_styled(note.as_str().unwrap_or(""), "muted"));
    }
    nodes.push(ui::code(s("text")));
    nodes
}

/// What the button's last run gave, if it was pressed.
fn result_nodes(ctx: &Json) -> Option<Vec<Json>> {
    let result = ctx.get("result").filter(|r| **r != Json::Null)?;
    Some(match result.get("output") {
        Some(o) if result.get("ok") == Some(&Json::Bool(true)) => output_nodes(o),
        _ => error(result.get_str("error").unwrap_or("the command failed")),
    })
}

fn render_workbench(ctx: &Json) -> Json {
    let to = match text(ctx, "to") {
        "" => "xml",
        t => t,
    };
    let mut nodes = vec![
        ui::heading("Content-type converter"),
        ui::text_styled(
            "Paste a request, or a body alone, to get it in another format. Send the result from \
             Replay to see whether the target reads that format too.",
            "muted",
        ),
        ui::editor("raw", "Request or body", text(ctx, "raw")),
    ];
    nodes.extend(option_nodes(ctx, to));
    nodes.push(ui::button("Convert", "convert", None));
    if let Some(result) = result_nodes(ctx) {
        nodes.push(ui::separator());
        nodes.extend(result);
    }
    ui::column(nodes)
}

/// The captured request, and the format its body is in.
fn captured(ctx: &Json) -> Result<(String, Option<Format>), String> {
    let request = ctx
        .get("flow")
        .and_then(|f| f.get("request"))
        .ok_or("this flow has no request")?;
    let body = request.get_str("body").unwrap_or("");
    if body.trim().is_empty() {
        return Err("it has no body".to_string());
    }
    let mut raw = request.get_str("head").unwrap_or("").trim_end().to_string();
    raw.push_str("\r\n\r\n");
    raw.push_str(body);
    if request.get("body_cut") == Some(&Json::Bool(true))
        || Json::str(raw.as_str()).to_string().len() > MAX_PARAMS
    {
        return Err("it is too large".to_string());
    }
    let format = core_::format_of(&raw, true)?;
    Ok((raw, format))
}

fn render_flow(ctx: &Json) -> Json {
    let (raw, from) = match captured(ctx) {
        Ok(c) => c,
        Err(e) => {
            return ui::column(vec![ui::text_styled(
                format!("Cannot convert this request: {e}."),
                "muted",
            )]);
        }
    };
    let to = match text(ctx, "to") {
        "" if from == Some(Format::Json) => "xml",
        "" => "json",
        t => t,
    };
    // Show the likeliest conversion before anything is pressed.
    let result = result_nodes(ctx).unwrap_or_else(|| {
        let opts = Options {
            captured: true,
            ..Options::to(Format::parse(to).unwrap_or(Format::Json))
        };
        convert(&raw, &opts).map_or_else(|e| error(&e), |o| output_nodes(&o))
    });
    let mut nodes = option_nodes(ctx, to);
    nodes.push(ui::button(
        "Convert",
        "convert",
        Some(Json::obj(vec![
            ("raw", Json::Str(raw)),
            ("captured", Json::Bool(true)),
        ])),
    ));
    nodes.push(ui::separator());
    nodes.extend(result);
    ui::column(nodes)
}

export!(Ext);
