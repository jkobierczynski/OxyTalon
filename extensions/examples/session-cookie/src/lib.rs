//! A session-cookie workbench for OxyTalon.
//!
//! It adds a **workbench tab** to decode a Flask, Django or Rails *signed*
//! session cookie, crack a weak signing secret from a wordlist, and re-sign a
//! modified session — the same loop as the JWT workbench, for framework
//! session cookies. It also adds a **message tab** on any proxied flow whose
//! `Cookie:` (or `Set-Cookie:`) header carries one, showing the decoded
//! session inline.
//!
//! The extension sends nothing: every command is risk `read`. It imports
//! nothing from the host — the crypto is in [`session_cookie_core`]. It is a
//! worked example for the Rust extension SDK; see `README.md`.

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
        package local:session-cookie;
        world session-cookie {
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;
use session_cookie_core as sc;

struct Ext;

const DEFAULT_DJANGO_SALT: &str = "django.core.signing";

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

fn field_bool(params: &Json, name: &str) -> bool {
    params
        .get("form")
        .and_then(|f| f.get(name))
        .or_else(|| params.get(name))
        .and_then(Json::as_bool)
        .unwrap_or(false)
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

fn parse_framework(s: &str) -> Option<sc::Framework> {
    let s = s.to_ascii_lowercase();
    if s.contains("flask") {
        Some(sc::Framework::Flask)
    } else if s.contains("django") {
        Some(sc::Framework::Django)
    } else if s.contains("rails") {
        Some(sc::Framework::RailsSigned)
    } else {
        None
    }
}

fn parse_digest(s: &str) -> sc::Digest {
    if s.trim().eq_ignore_ascii_case("sha256") {
        sc::Digest::Sha256
    } else {
        sc::Digest::Sha1
    }
}

/// The payload decoded into fields a reply or view can show.
fn decode_reply(cookie: &str) -> Result<String, String> {
    let d = sc::decode(cookie)?;
    let mut pairs = vec![
        ("source", Json::str("decode")),
        ("ok", Json::Bool(true)),
        ("framework", Json::str(d.framework.label())),
        ("payload", Json::Str(d.payload)),
        ("compressed", Json::Bool(d.compressed)),
        ("binary", Json::Bool(d.binary)),
        ("signature", Json::Str(d.signature)),
    ];
    if let Some(ts) = d.timestamp {
        pairs.push(("timestamp", Json::Num(ts as f64)));
    }
    if let Some(note) = d.note {
        pairs.push(("note", Json::Str(note)));
    }
    if !d.parts.is_empty() {
        let parts = d
            .parts
            .into_iter()
            .map(|(k, v)| Json::obj(vec![("label", Json::Str(k)), ("value", Json::Str(v))]))
            .collect();
        pairs.push(("parts", Json::Arr(parts)));
    }
    reply(pairs)
}

// ---- commands --------------------------------------------------------------

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "decode" => {
                let cookie = field(&p, "cookie");
                if cookie.is_empty() {
                    return err_reply("decode", "paste a session cookie first".to_string());
                }
                match decode_reply(cookie) {
                    Ok(r) => Ok(r),
                    Err(e) => err_reply("decode", e),
                }
            }
            "crack" => {
                let cookie = field(&p, "cookie");
                if cookie.is_empty() {
                    return err_reply("crack", "paste a session cookie first".to_string());
                }
                let salt = non_empty(field(&p, "salt"), DEFAULT_DJANGO_SALT);
                let list = field(&p, "wordlist");
                let user_words: Vec<&str> = list
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                let words: Vec<&str> = if user_words.is_empty() {
                    sc::DEFAULT_WORDLIST.to_vec()
                } else {
                    user_words
                };
                match sc::crack(cookie, &words, salt) {
                    Ok(hit) => {
                        let recipe = hit.recipe_text();
                        reply(vec![
                            ("source", Json::str("crack")),
                            ("ok", Json::Bool(true)),
                            ("secret", Json::Str(hit.secret)),
                            ("recipe", Json::Str(recipe)),
                            ("digest", Json::str(hit.recipe.digest.name())),
                            ("rails_pbkdf2", Json::Bool(hit.recipe.rails_pbkdf2)),
                            ("salt", Json::str(salt)),
                            ("tried", Json::Num(hit.tried as f64)),
                        ])
                    }
                    Err(e) => err_reply("crack", e),
                }
            }
            "sign" => {
                let Some(framework) = parse_framework(field(&p, "framework")) else {
                    return err_reply("sign", "choose Flask, Django or Rails".to_string());
                };
                let payload = field(&p, "payload");
                if payload.is_empty() {
                    return err_reply("sign", "the session payload (JSON) is empty".to_string());
                }
                let secret = field(&p, "secret");
                if secret.is_empty() {
                    return err_reply("sign", "enter the signing secret".to_string());
                }
                let salt = non_empty(field(&p, "salt"), DEFAULT_DJANGO_SALT);
                let digest = match framework {
                    // Each framework's default digest, overridable.
                    sc::Framework::Django => parse_digest(non_empty(field(&p, "digest"), "sha256")),
                    _ => parse_digest(non_empty(field(&p, "digest"), "sha1")),
                };
                let timestamp: u64 = field(&p, "timestamp").parse().unwrap_or(0);
                let recipe = sc::Recipe {
                    framework,
                    digest,
                    django_salt: salt.to_string(),
                    rails_pbkdf2: field_bool(&p, "rails_pbkdf2"),
                };
                match sc::sign(framework, payload, secret, timestamp, &recipe) {
                    Ok(cookie) => reply(vec![
                        ("source", Json::str("sign")),
                        ("ok", Json::Bool(true)),
                        ("cookie", Json::Str(cookie)),
                    ]),
                    Err(e) => err_reply("sign", e),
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
            "workbench" => Ok(render_workbench(&ctx).to_string()),
            "cookie" => Ok(render_cookie_tab(&ctx).to_string()),
            other => Err(alloc::format!("unknown view: {other}")),
        }
    }
}

/// Pull the command's own JSON out of the render context's `result`, when the
/// last command succeeded.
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

/// The form value if the user typed one, otherwise a seed from a command.
fn pick(form_value: &str, seed: Option<&str>) -> String {
    if !form_value.is_empty() {
        form_value.to_string()
    } else {
        seed.unwrap_or("").to_string()
    }
}

/// Render the fields of a decoded cookie as display widgets.
fn decoded_nodes(o: &Json) -> Vec<Json> {
    let mut nodes = vec![];
    let framework = o.get_str("framework").unwrap_or("?");
    let mut line = alloc::format!("Framework: {framework}");
    if o.get("compressed") == Some(&Json::Bool(true)) {
        line.push_str("  ·  payload was zlib-compressed");
    }
    nodes.push(ui::text_styled(line, "muted"));
    if let Some(ts) = o.get("timestamp").and_then(Json::as_f64) {
        nodes.push(ui::kv(&[(
            "timestamp (unix)",
            &alloc::format!("{}", ts as u64),
        )]));
    }
    if let Some(note) = o.get_str("note") {
        nodes.push(ui::text_styled(note.to_string(), "muted"));
    }
    if let Some(parts) = o.get("parts").and_then(Json::as_array) {
        let rows: Vec<(String, String)> = parts
            .iter()
            .map(|p| {
                (
                    p.get_str("label").unwrap_or("").to_string(),
                    p.get_str("value").unwrap_or("").to_string(),
                )
            })
            .collect();
        let refs: Vec<(&str, &str)> = rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        nodes.push(ui::kv(&refs));
    }
    let payload = o.get_str("payload").unwrap_or("");
    if !payload.is_empty() {
        let title = if o.get("binary") == Some(&Json::Bool(true)) {
            "Payload (binary, hex)"
        } else {
            "Session payload"
        };
        nodes.push(ui::group(title, vec![ui::code(payload.to_string())]));
    }
    if let Some(sig) = o.get_str("signature")
        && !sig.is_empty()
    {
        nodes.push(ui::group("Signature", vec![ui::code(sig.to_string())]));
    }
    nodes
}

/// The workbench tab: decode, crack, re-sign.
fn render_workbench(ctx: &Json) -> Json {
    let form = ctx.get("form").cloned().unwrap_or(Json::Null);
    let output = command_output(ctx);
    let fv = |name: &str| form.get_str(name).unwrap_or("").to_string();

    let decoded = output
        .as_ref()
        .filter(|o| o.get_str("source") == Some("decode"));
    let cracked = output
        .as_ref()
        .filter(|o| o.get_str("source") == Some("crack"));

    // Seed the re-sign form from a decode / crack, unless the user typed over it.
    let payload_seed = pick(&fv("payload"), decoded.and_then(|d| d.get_str("payload")));
    let framework_seed = pick(
        &fv("framework"),
        decoded.and_then(|d| d.get_str("framework")),
    );
    let secret_seed = pick(&fv("secret"), cracked.and_then(|c| c.get_str("secret")));
    let ts_seed = {
        let typed = fv("timestamp");
        if !typed.is_empty() {
            typed
        } else {
            decoded
                .and_then(|d| d.get("timestamp").and_then(Json::as_f64))
                .map(|t| alloc::format!("{}", t as u64))
                .unwrap_or_default()
        }
    };

    let mut nodes = vec![
        ui::heading("Session cookie workbench"),
        ui::text_styled(
            "Flask, Django and Rails protect the session with an HMAC. A weak \
             signing secret lets you forge any session.",
            "muted",
        ),
        ui::textarea("cookie", "Session cookie", fv("cookie")),
        ui::row(vec![
            ui::button("Decode", "decode", None),
            ui::button("Crack secret", "crack", None),
        ]),
    ];

    // A command-level failure (host error) or the decode/crack result.
    if let Some(e) = result_error(ctx) {
        nodes.push(ui::text_styled(alloc::format!("Error: {e}"), "error"));
    }
    if let Some(o) = output.as_ref() {
        if o.get("ok") != Some(&Json::Bool(true)) {
            if let Some(e) = o.get_str("error") {
                nodes.push(ui::text_styled(alloc::format!("Error: {e}"), "error"));
            }
        } else {
            match o.get_str("source") {
                Some("decode") => {
                    nodes.push(ui::separator());
                    nodes.push(ui::heading("Decoded"));
                    nodes.extend(decoded_nodes(o));
                }
                Some("crack") => {
                    let secret = o.get_str("secret").unwrap_or("");
                    let recipe = o.get_str("recipe").unwrap_or("");
                    let tried = o.get("tried").and_then(Json::as_f64).unwrap_or(0.0) as u64;
                    nodes.push(ui::separator());
                    nodes.push(ui::text_styled(
                        alloc::format!("Secret found after {tried} tries"),
                        "muted",
                    ));
                    nodes.push(ui::group(
                        "Signing secret",
                        vec![
                            ui::code(secret.to_string()),
                            ui::text_styled(recipe.to_string(), "muted"),
                        ],
                    ));
                }
                Some("sign") => {
                    if let Some(cookie) = o.get_str("cookie") {
                        nodes.push(ui::separator());
                        nodes.push(ui::group(
                            "Re-signed cookie",
                            vec![ui::code(cookie.to_string())],
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    nodes.push(ui::separator());
    nodes.push(ui::text_styled(
        "Crack: paste one secret per line, or leave it empty to try a built-in \
         list of common weak keys. For Django, set the signer salt if it is not \
         the default.",
        "muted",
    ));
    nodes.push(ui::textarea(
        "wordlist",
        "Wordlist (one secret per line)",
        fv("wordlist"),
    ));
    nodes.push(ui::input(
        "salt",
        "Django salt",
        pick(&fv("salt"), Some(DEFAULT_DJANGO_SALT)),
    ));

    nodes.push(ui::separator());
    nodes.push(ui::heading("Re-sign (forge)"));
    nodes.push(ui::choice(
        "framework",
        "Framework",
        &["Flask", "Django", "Rails (signed)"],
        framework_seed,
    ));
    nodes.push(ui::textarea(
        "payload",
        "Session payload JSON",
        payload_seed,
    ));
    nodes.push(ui::input("secret", "Signing secret", secret_seed));
    nodes.push(ui::input(
        "timestamp",
        "Timestamp (unix seconds; Flask/Django)",
        ts_seed,
    ));
    nodes.push(ui::checkbox(
        "rails_pbkdf2",
        "Rails: derive the key from secret_key_base (PBKDF2)",
        field_bool(ctx, "rails_pbkdf2"),
    ));
    nodes.push(ui::button("Sign", "sign", None));

    ui::column(nodes)
}

/// The message tab on a flow: decode the session cookie in its request.
fn render_cookie_tab(ctx: &Json) -> Json {
    let flow = ctx.get("flow");
    let req_head = flow
        .and_then(|f| f.get("request"))
        .and_then(|r| r.get_str("head"))
        .unwrap_or("");
    let resp_head = flow
        .and_then(|f| f.get("response"))
        .and_then(|r| r.get_str("head"))
        .unwrap_or("");

    let found = sc::cookie_from_head(req_head).or_else(|| sc::cookie_from_head(resp_head));
    match found {
        Some((name, value)) => match sc::decode(&value) {
            Ok(_) => {
                // Reuse the decode reply shape so the display matches the tab.
                let out = decode_reply(&value).unwrap_or_default();
                let o = json::parse(&out).unwrap_or(Json::Null);
                let mut nodes = vec![
                    ui::heading("Session cookie"),
                    ui::kv(&[("cookie name", &name)]),
                ];
                nodes.extend(decoded_nodes(&o));
                nodes.push(ui::text_styled(
                    "Open the Session cookies tab to crack the secret and re-sign this cookie.",
                    "muted",
                ));
                ui::column(nodes)
            }
            Err(e) => ui::column(vec![
                ui::heading("Session cookie"),
                ui::text_styled(
                    alloc::format!("Found {name}, but could not decode: {e}"),
                    "error",
                ),
            ]),
        },
        None => ui::column(vec![ui::text_styled(
            "No Flask, Django or Rails session cookie in this flow.",
            "muted",
        )]),
    }
}

export!(Ext);
