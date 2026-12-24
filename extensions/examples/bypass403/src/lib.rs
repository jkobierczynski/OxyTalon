//! A 403 bypasser for OxyTalon.
//!
//! When a server answers a request with 401 or 403, this re-sends it with a
//! handful of small, published variations — a different spelling of the path,
//! a header a reverse proxy might trust, a different method — and reports
//! which one made the server answer differently. It is a quick check of
//! whether a path is really protected or only hidden behind a front-end rule
//! that matches the exact request a browser sends (broken access control,
//! CWE-285). It adds a **403 bypasser tab** to paste a request into and a
//! **Try bypass tab** on captured 4xx flows.
//!
//! Like the request minimizer, it is an extension that sends. Its one command
//! has risk `send`, so the host lets it send at most `max_sends` requests per
//! run, each checked against the project's scope and recorded as a flow, and
//! an agent needs approval for the whole run. The logic is in
//! [`bypass403_core`].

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
        package local:bypass403;
        world bypass403 {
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

use bypass403_core as core_;
use oxytalon::extension::http_send;
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

/// The manifest's `max_sends`.
const MAX_SENDS: u32 = 100;
/// The host takes 64 KiB of parameters; this leaves room for escaping.
const MAX_REQUEST: usize = 48 << 10;
/// The default address for the spoofed forwarding headers.
const DEFAULT_IP: &str = "127.0.0.1";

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

fn bypass(p: &Json) -> Result<Json, String> {
    let req = core_::Request::parse(text(p, "raw"))?;
    let url = match text(p, "url").trim() {
        "" => req
            .base_url()
            .ok_or("the request has no Host header; give the target URL")?,
        given => given.to_string(),
    };
    let ip = match text(p, "ip").trim() {
        "" => DEFAULT_IP.to_string(),
        given => given.to_string(),
    };
    let max_requests = param(p, "max_requests")
        .and_then(Json::as_f64)
        .map_or(MAX_SENDS, |n| (n as u32).min(MAX_SENDS));

    let report = core_::run(
        &req,
        &core_::Options {
            include_unsafe: flag(p, "allow_unsafe"),
            ip,
            max_requests,
        },
        &mut |raw| {
            let r = http_send::send(&url, raw)?;
            Ok(core_::Response {
                status: r.status,
                body_len: r.body.len(),
                flow_id: r.flow_id,
            })
        },
    )?;

    let trials = Json::Arr(
        report
            .trials
            .iter()
            .map(|t| {
                let mut o = vec![
                    ("id", Json::str(t.id.as_str())),
                    ("category", Json::str(t.category.label())),
                    ("label", Json::str(t.label.as_str())),
                    ("detail", Json::str(t.detail.as_str())),
                    ("method", Json::str(t.method.as_str())),
                    ("target", Json::str(t.target.as_str())),
                    ("verdict", Json::str(t.verdict.label())),
                ];
                if !t.header.is_empty() {
                    o.push(("header", Json::str(t.header.as_str())));
                }
                match t.status {
                    Some(s) => {
                        o.push(("status", Json::Num(f64::from(s))));
                        o.push(("body_len", Json::Num(t.body_len as f64)));
                        o.push(("flow_id", Json::Num(t.flow_id as f64)));
                    }
                    None => o.push(("error", Json::str(t.error.as_str()))),
                }
                Json::obj(o)
            })
            .collect(),
    );
    let num = |n: u64| Json::Num(n as f64);
    let mut o = vec![
        ("ok", Json::Bool(true)),
        ("url", Json::str(url.as_str())),
        ("baseline_status", num(u64::from(report.baseline_status))),
        ("baseline_len", num(report.baseline_len as u64)),
        ("opened", num(report.opened as u64)),
        ("interesting", num(report.interesting as u64)),
        ("requests_sent", num(u64::from(report.requests_sent))),
        ("notes", strings(&report.notes)),
        ("trials", trials),
    ];
    if let Some(s) = &report.stopped {
        o.push(("stopped", Json::str(s.as_str())));
    }
    Ok(Json::obj(o))
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "bypass" => bypass(&p).map(|o| o.to_string()),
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

/// The options shared by both views.
fn option_nodes(ctx: &Json) -> Vec<Json> {
    let ip = match text(ctx, "ip") {
        "" => DEFAULT_IP,
        v => v,
    };
    vec![
        ui::input("ip", "Address for forwarding headers", ip),
        ui::checkbox(
            "allow_unsafe",
            "Also try POST, PUT, PATCH, DELETE and TRACE (each may change data on the target)",
            flag(ctx, "allow_unsafe"),
        ),
    ]
}

/// The rows of one verdict group.
fn group_rows<'a>(trials: &'a [Json], verdict: &str) -> Vec<&'a Json> {
    trials
        .iter()
        .filter(|t| t.get_str("verdict") == Some(verdict) && t.get("status").is_some())
        .collect()
}

fn trial_line(t: &Json) -> (String, String) {
    let s = |k: &str| t.get_str(k).unwrap_or("");
    let what = if s("header").is_empty() {
        format!("{} {}", s("method"), s("target"))
    } else {
        format!("{} {}  [{}]", s("method"), s("target"), s("header"))
    };
    let status = t.get("status").and_then(Json::as_f64).unwrap_or(0.0) as u64;
    let len = t.get("body_len").and_then(Json::as_f64).unwrap_or(0.0) as u64;
    let flow = t.get("flow_id").and_then(Json::as_f64).unwrap_or(0.0) as u64;
    (what, format!("status {status}, {len} bytes (flow #{flow})"))
}

fn verdict_group(title: &str, style: &str, trials: &[Json], verdict: &str) -> Option<Json> {
    let rows: Vec<(String, String)> = group_rows(trials, verdict)
        .iter()
        .map(|t| trial_line(t))
        .collect();
    if rows.is_empty() {
        return None;
    }
    let kv: Vec<(&str, &str)> = rows.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    Some(ui::group(
        &format!("{title} ({})", rows.len()),
        vec![ui::text_styled(describe(verdict), style), ui::kv(&kv)],
    ))
}

fn describe(verdict: &str) -> &'static str {
    match verdict {
        "opened" => {
            "The original request was 4xx and these reached a 2xx: the control was \
                     sidestepped. Confirm each by hand before reporting it."
        }
        "redirect" => "These reached a 3xx redirect where the original was 4xx; worth a look.",
        "status changed" => "The status changed, but not into a success or a redirect.",
        _ => "",
    }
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
            "Original request: status {}, {} bytes. Sent {} requests; {} variations changed the \
             response, {} reached a 2xx.",
            n("baseline_status"),
            n("baseline_len"),
            n("requests_sent"),
            n("interesting"),
            n("opened"),
        ),
        "strong",
    ));
    if let Some(s) = o.get_str("stopped") {
        nodes.push(ui::text_styled(format!("Stopped early: {s}."), "error"));
    }
    for note in o.get("notes").and_then(Json::as_array).unwrap_or(&[]) {
        nodes.push(ui::text_styled(note.as_str().unwrap_or(""), "muted"));
    }
    let trials = o.get("trials").and_then(Json::as_array).unwrap_or(&[]);
    let mut any = false;
    for (title, style, verdict) in [
        ("Opened", "strong", "opened"),
        ("Redirect", "normal", "redirect"),
        ("Status changed", "normal", "status changed"),
    ] {
        if let Some(group) = verdict_group(title, style, trials, verdict) {
            nodes.push(group);
            any = true;
        }
    }
    let unchanged = group_rows(trials, "no change").len();
    let errored = trials.iter().filter(|t| t.get("error").is_some()).count();
    if !any {
        nodes.push(ui::text_styled(
            "No variation changed the response. The path looks protected everywhere it was tried.",
            "muted",
        ));
    }
    nodes.push(ui::text_styled(
        format!("{unchanged} variations left the response unchanged; {errored} got no answer."),
        "muted",
    ));
    nodes
}

fn render_workbench(ctx: &Json) -> Json {
    let mut nodes = vec![
        ui::heading("403 bypasser"),
        ui::text_styled(
            "Paste a request that was answered with 401 or 403. It is sent again with small \
             variations of the path, a few request headers and the method, and the variations \
             that change the response are shown. Every request goes through the project's scope \
             check and is recorded in History.",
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
    nodes.push(ui::button("Try variations", "bypass", None));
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
            "the request is {} KB; at most {} KB can be tested",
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
                format!("Cannot test this request: {e}."),
                "muted",
            )]);
        }
    };
    let status = ctx
        .get("flow")
        .and_then(|f| f.get("response"))
        .and_then(|r| r.get("status"))
        .and_then(Json::as_f64);
    let intro = match status {
        Some(s) => format!(
            "This flow was answered with {}. Re-sends it with path, header and method variations \
             and shows which change the response.",
            s as u64
        ),
        None => "Re-sends this request with path, header and method variations and shows which \
                 change the response."
            .to_string(),
    };
    let mut nodes = vec![ui::text_styled(intro, "muted")];
    nodes.extend(option_nodes(ctx));
    nodes.push(ui::button(
        "Try variations",
        "bypass",
        Some(Json::obj(vec![
            ("raw", Json::Str(raw)),
            ("url", Json::Str(url)),
        ])),
    ));
    nodes.extend(result_nodes(ctx));
    ui::column(nodes)
}

export!(Ext);
