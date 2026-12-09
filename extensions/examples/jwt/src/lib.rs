//! A JSON Web Token workbench for OxyTalon.
//!
//! It adds an **editor tab** to decode a token, edit its header and claims,
//! and re-issue it — either re-signed with HS256 and a key you hold, or
//! forged with `alg: none`. It also adds a **message tab** on any proxied
//! flow whose `Authorization: Bearer` header carries a JWT, showing the
//! decoded header and claims inline.
//!
//! The extension sends nothing: every command is risk `read`. It imports
//! nothing from the host — the crypto is in [`jwt`]. It is the first
//! worked example for the Rust extension SDK; see `README.md`.

#![no_std]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;

oxytalon_extension_sdk::runtime!();
oxytalon_extension_sdk::wit_bindgen::generate!({
    // Generated code resolves the runtime through the SDK's re-export, so
    // the extension needs no direct wit-bindgen dependency.
    runtime_path: "oxytalon_extension_sdk::wit_bindgen::rt",
    path: "../../wit",
    inline: "
        package local:jwt;
        world jwt {
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use jwt_core as jwt;
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

struct Ext;

// ---- commands --------------------------------------------------------------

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

fn reply(pairs: alloc::vec::Vec<(&str, Json)>) -> Result<String, String> {
    Ok(Json::obj(pairs).to_string())
}

fn err_reply(source: &str, message: String) -> Result<String, String> {
    reply(vec![
        ("source", Json::str(source)),
        ("ok", Json::Bool(false)),
        ("error", Json::Str(message)),
    ])
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "decode" => {
                let token = field(&p, "token");
                if token.is_empty() {
                    return err_reply("decode", "paste a token first".to_string());
                }
                match jwt::decode(token) {
                    Ok(d) => {
                        // Pretty-print the parts if they are JSON objects.
                        let header = json::parse(&d.header)
                            .map(|j| j.to_pretty())
                            .unwrap_or(d.header);
                        let payload = json::parse(&d.payload)
                            .map(|j| j.to_pretty())
                            .unwrap_or(d.payload);
                        reply(vec![
                            ("source", Json::str("decode")),
                            ("ok", Json::Bool(true)),
                            ("alg", Json::Str(d.alg)),
                            ("signature_len", Json::Num(d.signature_len as f64)),
                            ("header", Json::Str(header)),
                            ("payload", Json::Str(payload)),
                        ])
                    }
                    Err(e) => err_reply("decode", e),
                }
            }
            "sign-hs256" => {
                let header = non_empty(field(&p, "header"), r#"{"alg":"HS256","typ":"JWT"}"#);
                let payload = field(&p, "payload");
                let key = field(&p, "key");
                if payload.is_empty() {
                    return err_reply("sign", "the claims (payload) are empty".to_string());
                }
                if key.is_empty() {
                    return err_reply("sign", "enter an HS256 key".to_string());
                }
                match jwt::sign_hs256(header, payload, key) {
                    Ok(token) => reply(vec![
                        ("source", Json::str("sign")),
                        ("ok", Json::Bool(true)),
                        ("token", Json::Str(token)),
                    ]),
                    Err(e) => err_reply("sign", e),
                }
            }
            "forge-none" => {
                let header = non_empty(field(&p, "header"), r#"{"typ":"JWT"}"#);
                let payload = field(&p, "payload");
                if payload.is_empty() {
                    return err_reply("forge", "the claims (payload) are empty".to_string());
                }
                match jwt::forge_none(header, payload) {
                    Ok(token) => reply(vec![
                        ("source", Json::str("forge")),
                        ("ok", Json::Bool(true)),
                        ("token", Json::Str(token)),
                    ]),
                    Err(e) => err_reply("forge", e),
                }
            }
            other => Err(alloc::format!("unknown command: {other}")),
        }
    }
}

fn non_empty<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() { default } else { value }
}

// ---- views -----------------------------------------------------------------

impl exports::oxytalon::extension::ui::Guest for Ext {
    fn render(view: String, context: String) -> Result<String, String> {
        let ctx = json::parse(&context).unwrap_or(Json::Null);
        match view.as_str() {
            "editor" => Ok(render_editor(&ctx).to_string()),
            "token" => Ok(render_token_tab(&ctx).to_string()),
            other => Err(alloc::format!("unknown view: {other}")),
        }
    }
}

/// The editor tab: decode, edit, re-issue.
fn render_editor(ctx: &Json) -> Json {
    let form = ctx.get("form").cloned().unwrap_or(Json::Null);
    // After a button, the clients wrap the command's JSON result as
    // `{"command", "ok", "output": {..}}` on success, or
    // `{"command", "ok": false, "error": ".."}` on failure. Unwrap `output`
    // so the command's own fields (source, header, payload, ..) are reachable.
    let result = match ctx.get("result") {
        Some(Json::Null) | None => None,
        Some(v) => Some(v.clone()),
    };
    let result_ok = result
        .as_ref()
        .map(|r| r.get("ok") == Some(&Json::Bool(true)))
        .unwrap_or(false);
    let output = result
        .as_ref()
        .filter(|_| result_ok)
        .and_then(|r| r.get("output"))
        .cloned();
    let error = result
        .as_ref()
        .filter(|_| !result_ok)
        .and_then(|r| r.get_str("error"))
        .map(|e| e.to_string());

    let fv = |name: &str| form.get_str(name).unwrap_or("").to_string();

    // Seed the header/claims editors from the last decode, unless the user
    // has already typed something into them.
    let decoded = output
        .as_ref()
        .filter(|o| o.get_str("source") == Some("decode"));
    let header_seed = pick(&fv("header"), decoded.and_then(|d| d.get_str("header")));
    let claims_seed = pick(&fv("payload"), decoded.and_then(|d| d.get_str("payload")));

    let mut nodes = vec![
        ui::heading("JWT workbench"),
        ui::textarea("token", "Token", fv("token")),
        ui::button("Decode", "decode", None),
    ];

    if let Some(o) = output.as_ref() {
        // The command ran, but it may still report its own failure (e.g. a
        // malformed token) with `ok: false` and an `error` in the output.
        let output_ok = o.get("ok") == Some(&Json::Bool(true));
        if !output_ok {
            if let Some(e) = o.get_str("error") {
                nodes.push(ui::text_styled(alloc::format!("Error: {e}"), "error"));
            }
        } else {
            match o.get_str("source") {
                Some("decode") => {
                    let alg = o.get_str("alg").unwrap_or("?");
                    let siglen =
                        o.get("signature_len").and_then(Json::as_f64).unwrap_or(0.0) as i64;
                    nodes.push(ui::text_styled(
                        alloc::format!("Decoded — alg: {alg}, signature: {siglen} chars"),
                        "muted",
                    ));
                    if let Some(h) = o.get_str("header") {
                        nodes.push(ui::group("Header", vec![ui::code(h.to_string())]));
                    }
                    if let Some(p) = o.get_str("payload") {
                        nodes.push(ui::group("Claims", vec![ui::code(p.to_string())]));
                    }
                }
                Some("sign") | Some("forge") => {
                    if let Some(token) = o.get_str("token") {
                        let title = if o.get_str("source") == Some("forge") {
                            "Forged token (alg: none)"
                        } else {
                            "Re-signed token (HS256)"
                        };
                        nodes.push(ui::group(title, vec![ui::code(token.to_string())]));
                    }
                }
                _ => {}
            }
        }
    } else if let Some(e) = error.as_ref() {
        // The command call itself failed (host-level error).
        nodes.push(ui::text_styled(alloc::format!("Error: {e}"), "error"));
    }

    nodes.push(ui::separator());
    nodes.push(ui::heading("Re-issue"));
    nodes.push(ui::textarea("header", "Header JSON", header_seed));
    nodes.push(ui::textarea("payload", "Claims JSON", claims_seed));
    nodes.push(ui::input("key", "HS256 key", fv("key")));
    nodes.push(ui::row(vec![
        ui::button("Sign HS256", "sign-hs256", None),
        ui::button("Forge alg:none", "forge-none", None),
    ]));

    ui::column(nodes)
}

/// The message tab on a flow: decode the bearer token in its request.
fn render_token_tab(ctx: &Json) -> Json {
    let head = ctx
        .get("flow")
        .and_then(|f| f.get("request"))
        .and_then(|r| r.get_str("head"))
        .unwrap_or("");
    match jwt::token_from_head(head) {
        Some(token) => match jwt::decode(&token) {
            Ok(d) => {
                let header = json::parse(&d.header)
                    .map(|j| j.to_pretty())
                    .unwrap_or(d.header);
                let payload = json::parse(&d.payload)
                    .map(|j| j.to_pretty())
                    .unwrap_or(d.payload);
                ui::column(vec![
                    ui::heading("Bearer JWT"),
                    ui::kv(&[("alg", &d.alg)]),
                    ui::group("Header", vec![ui::code(header)]),
                    ui::group("Claims", vec![ui::code(payload)]),
                    ui::text_styled(
                        "Open the JWT workbench tab to edit and re-issue this token.",
                        "muted",
                    ),
                ])
            }
            Err(e) => ui::column(vec![
                ui::heading("Bearer JWT"),
                ui::text_styled(alloc::format!("Could not decode: {e}"), "error"),
            ]),
        },
        None => ui::column(vec![ui::text_styled(
            "No JWT bearer token in this request.",
            "muted",
        )]),
    }
}

/// The form value if the user typed one, otherwise the seed from a decode.
fn pick(form_value: &str, seed: Option<&str>) -> String {
    if !form_value.is_empty() {
        form_value.to_string()
    } else {
        seed.unwrap_or("").to_string()
    }
}

export!(Ext);
