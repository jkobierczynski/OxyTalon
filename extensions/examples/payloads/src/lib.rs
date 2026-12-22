//! A payload library for OxyTalon's fuzzer.
//!
//! It is a **payload generator**: mark an insertion point in the Fuzzer and
//! pick this generator with a `group` (`xss`, `sqli`, `traversal`, or
//! `custom`) and it emits the matching payload set. It also adds a **tool
//! tab** to browse the built-in sets and build up a `custom` list, which it
//! keeps in the project's per-extension `storage` (so it survives reloads),
//! and a **status item** showing how many custom payloads are stored.
//!
//! It sends nothing: the generator and the `list` command only read, and
//! `add`/`clear` only write storage. It is the SDK's second worked example,
//! showing a granted capability (`storage`), settings a person fills in
//! (`default-group`, `max-payloads`) and the generator and status surfaces
//! the JWT example does not use.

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
        package local:payloads;
        world payloads {
            import oxytalon:extension/storage@0.1.0;
            import oxytalon:extension/settings@0.1.0;
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/payload-generator@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/storage@0.1.0": generate,
        "oxytalon:extension/settings@0.1.0": generate,
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/payload-generator@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use oxytalon::extension::{settings, storage};
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;
use payloads_core::{CUSTOM_KEY, GROUPS, add_custom, builtin, split_custom};

struct Ext;

// ---- payload generator -----------------------------------------------------

impl exports::oxytalon::extension::payload_generator::Guest for Ext {
    fn generate(params: String) -> Result<Vec<Vec<u8>>, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        let preset = setting("default-group");
        let preset = preset.as_ref().and_then(Json::as_str).unwrap_or("xss");
        let group = p.get_str("group").unwrap_or(preset).trim();
        let mut out: Vec<Vec<u8>> = if group == "custom" {
            custom_list().into_iter().map(|v| v.to_vec()).collect()
        } else {
            let list = builtin(group).ok_or_else(|| {
                format!(
                    "unknown group {group:?}; use custom or one of: {}",
                    GROUPS.join(", ")
                )
            })?;
            list.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let limit = p.get("limit").and_then(Json::as_f64);
        let limit = limit.or_else(|| setting("max-payloads").and_then(|v| v.as_f64()));
        if let Some(n) = limit
            && n >= 0.0
        {
            out.truncate(n as usize);
        }
        Ok(out)
    }
}

/// The value of a setting: what a person set, else the manifest's default.
fn setting(name: &str) -> Option<Json> {
    json::parse(&settings::get(name)?).ok()
}

/// The stored custom list, as owned byte vectors.
fn custom_list() -> Vec<Vec<u8>> {
    let stored = storage::get(CUSTOM_KEY).unwrap_or_default();
    split_custom(&stored)
        .into_iter()
        .map(|s| s.to_vec())
        .collect()
}

// ---- commands --------------------------------------------------------------

fn field<'a>(params: &'a Json, name: &str) -> &'a str {
    params
        .get("form")
        .and_then(|f| f.get_str(name))
        .or_else(|| params.get_str(name))
        .unwrap_or("")
}

fn reply(pairs: Vec<(&str, Json)>) -> Result<String, String> {
    Ok(Json::obj(pairs).to_string())
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "add" => {
                let value = field(&p, "value");
                let stored = storage::get(CUSTOM_KEY).unwrap_or_default();
                match add_custom(&stored, value) {
                    Some(next) => {
                        if let Err(e) = storage::set(CUSTOM_KEY, &next) {
                            return reply(vec![("ok", Json::Bool(false)), ("error", Json::Str(e))]);
                        }
                        reply(vec![
                            ("ok", Json::Bool(true)),
                            ("count", Json::Num(split_custom(&next).len() as f64)),
                        ])
                    }
                    None => reply(vec![
                        ("ok", Json::Bool(true)),
                        ("count", Json::Num(split_custom(&stored).len() as f64)),
                        ("note", Json::str("empty or already present")),
                    ]),
                }
            }
            "clear" => {
                storage::delete(CUSTOM_KEY);
                reply(vec![("ok", Json::Bool(true)), ("count", Json::Num(0.0))])
            }
            "list" => {
                let items = custom_list();
                let n = items.len();
                reply(vec![
                    ("text", Json::str(format!("{n} custom"))),
                    ("count", Json::Num(n as f64)),
                    (
                        "items",
                        Json::Arr(
                            items
                                .iter()
                                .map(|v| Json::str(String::from_utf8_lossy(v).into_owned()))
                                .collect(),
                        ),
                    ),
                ])
            }
            other => Err(format!("unknown command: {other}")),
        }
    }
}

// ---- view ------------------------------------------------------------------

impl exports::oxytalon::extension::ui::Guest for Ext {
    fn render(view: String, context: String) -> Result<String, String> {
        let ctx = json::parse(&context).unwrap_or(Json::Null);
        match view.as_str() {
            "library" => Ok(render_library(&ctx).to_string()),
            other => Err(format!("unknown view: {other}")),
        }
    }
}

fn render_library(ctx: &Json) -> Json {
    let form = ctx.get("form").cloned().unwrap_or(Json::Null);
    let mut nodes = vec![
        ui::heading("Payload library"),
        ui::text_styled(
            "Pick this generator in the Fuzzer with a group to send a set. \
             Groups: xss, sqli, traversal, custom.",
            "muted",
        ),
    ];

    for g in GROUPS {
        if let Some(list) = builtin(g) {
            nodes.push(ui::group(g, vec![ui::code(list.join("\n"))]));
        }
    }

    nodes.push(ui::separator());
    let custom = custom_list();
    nodes.push(ui::heading("Custom list"));
    if custom.is_empty() {
        nodes.push(ui::text_styled("No custom payloads yet.", "muted"));
    } else {
        let text = custom
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        nodes.push(ui::code(text));
    }
    nodes.push(ui::input(
        "value",
        "New payload",
        form.get_str("value").unwrap_or("").to_string(),
    ));
    nodes.push(ui::row(vec![
        ui::button("Add", "add", None),
        ui::button("Clear all", "clear", None),
    ]));

    ui::column(nodes)
}

export!(Ext);
