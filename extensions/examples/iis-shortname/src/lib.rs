//! IIS 8.3 short-name enumerator for OxyTalon.
//!
//! It adds a **workbench tab**: enter a target URL and a directory, **Check**
//! whether the server leaks short-name existence through tilde/wildcard paths
//! (the classic IIS 8.3 disclosure), then **Enumerate** the short aliases of
//! unlinked files and directories under that one directory. It reads no file
//! contents and changes nothing on the target.
//!
//! It is an extension that sends: its commands have risk `send`, every
//! request goes through the host's scope-checked `http-send` connector and is
//! recorded as a flow of component `ext:iis-shortname`, and the host caps a
//! run at the manifest's `max_sends`. Enrollment logic is in
//! [`iis_shortname_core`], tested on the host without sockets.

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
        package local:iis-shortname;
        world iis-shortname {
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

use iis_shortname_core as core_;
use oxytalon::extension::http_send;
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

struct Ext;

/// The manifest's `max_sends`; leave the calibration requests inside it.
const MAX_SENDS: usize = 1000;
const DEFAULT_MAX_REQUESTS: usize = 900;

struct Target {
    origin: String,
    authority: String,
    dir: String,
}

/// Split a URL into origin, Host header and a default directory (the URL's
/// path when the caller did not give one).
fn parse_target(url: &str, dir: &str) -> Result<Target, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("give the target URL, for example https://host/app/".into());
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err("the URL must start with http:// or https://".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.trim();
    if authority.is_empty() {
        return Err("the URL has no host".into());
    }
    let dir = if dir.trim().is_empty() {
        path.to_string()
    } else {
        dir.trim().to_string()
    };
    Ok(Target {
        origin: format!("{scheme}://{authority}"),
        authority: authority.to_string(),
        dir,
    })
}

/// Map one `http-send` response to the core's observation.
fn observe(status: u16, head: &[u8], body: &[u8]) -> core_::Observed {
    let head_s = String::from_utf8_lossy(head);
    let body_s = String::from_utf8_lossy(body);
    let sub_status = find_sub_status(&body_s).or_else(|| find_sub_status(&head_s));
    let content_length = find_content_length(&head_s).or(Some(body.len() as u64));
    let body_marker = marker_of(&head_s, &body_s);
    core_::Observed {
        status,
        sub_status,
        content_length,
        body_marker,
    }
}

fn find_sub_status(text: &str) -> Option<u16> {
    let needle = b"HTTP Error ";
    let b = text.as_bytes();
    let mut i = 0usize;
    while i + needle.len() <= b.len() {
        if &b[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j < b.len() && b[j] == b'.' {
                j += 1;
                let start = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j > start
                    && let Ok(n) = text[start..j].parse::<u16>()
                {
                    return Some(n);
                }
            }
        }
        i += 1;
    }
    None
}

fn find_content_length(head: &str) -> Option<u64> {
    for line in head.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            return value.trim().parse::<u64>().ok();
        }
    }
    None
}

fn marker_of(head: &str, body: &str) -> Option<core_::BodyMarker> {
    let h = head.to_ascii_lowercase();
    let b = body.to_ascii_lowercase();
    let text = if b.contains("http error ") || b.contains("server error") {
        &b
    } else {
        &h
    };
    if text.contains("http error 404") {
        Some(core_::BodyMarker::IisNotFound)
    } else if text.contains("http error 400") {
        Some(core_::BodyMarker::IisBadRequest)
    } else if text.contains("http error 403") {
        Some(core_::BodyMarker::IisForbidden)
    } else if text.contains("http error 500")
        || text.contains("http error 503")
        || text.contains("server error")
    {
        Some(core_::BodyMarker::IisServerError)
    } else if h.contains("microsoft-iis") || b.contains("iis") {
        Some(core_::BodyMarker::Other)
    } else {
        None
    }
}

/// Send one probe through the host's scope-checked connector.
fn send_probe(target: &Target, probe: &core_::Probe) -> Result<(core_::Observed, i64), String> {
    let url = format!("{}{}", target.origin, probe.path);
    let raw = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        probe.method.as_str(),
        probe.path,
        target.authority
    );
    let r = http_send::send(&url, raw.as_bytes())?;
    Ok((observe(r.status, &r.head, &r.body), r.flow_id))
}

fn param<'a>(p: &'a Json, name: &str) -> Option<&'a Json> {
    p.get("form")
        .and_then(|f| f.get(name))
        .or_else(|| p.get(name))
}

fn text<'a>(p: &'a Json, name: &str) -> &'a str {
    param(p, name).and_then(Json::as_str).unwrap_or("").trim()
}

fn number(p: &Json, name: &str) -> Option<usize> {
    match param(p, name)? {
        Json::Num(n) if n.is_finite() && *n >= 0.0 => Some(*n as usize),
        Json::Str(s) => s.trim().parse::<usize>().ok(),
        _ => None,
    }
}

fn chosen_method(p: &Json) -> Option<core_::Method> {
    match text(p, "method").to_ascii_uppercase().as_str() {
        "GET" => Some(core_::Method::Get),
        "OPTIONS" => Some(core_::Method::Options),
        _ => None,
    }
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

fn signature_json(sig: Option<&core_::Signature>) -> Json {
    let Some(s) = sig else {
        return Json::Null;
    };
    let marker = match s.body_marker {
        Some(core_::BodyMarker::IisNotFound) => Some("iis-not-found"),
        Some(core_::BodyMarker::IisBadRequest) => Some("iis-bad-request"),
        Some(core_::BodyMarker::IisForbidden) => Some("iis-forbidden"),
        Some(core_::BodyMarker::IisServerError) => Some("iis-server-error"),
        Some(core_::BodyMarker::Other) => Some("other"),
        None => None,
    };
    Json::obj(vec![
        ("status", Json::Num(f64::from(s.status))),
        (
            "sub_status",
            match s.sub_status {
                Some(v) => Json::Num(f64::from(v)),
                None => Json::Null,
            },
        ),
        (
            "content_length",
            match s.content_length {
                Some(v) => Json::Num(v as f64),
                None => Json::Null,
            },
        ),
        (
            "body_marker",
            match marker {
                Some(m) => Json::str(m),
                None => Json::Null,
            },
        ),
    ])
}

fn run_calibration(
    target: &Target,
    method: Option<core_::Method>,
) -> Result<(core_::CalibrationReport, Vec<i64>), String> {
    let mut cal = match method {
        Some(m) => core_::Calibrator::with_method(&target.origin, &target.dir, m),
        None => core_::Calibrator::new(&target.origin, &target.dir),
    };
    let mut flows = Vec::new();
    while let core_::Step::Send(probe) = cal.step() {
        let (obs, flow) = send_probe(target, &probe)?;
        flows.push(flow);
        cal.record(&obs);
    }
    let report = cal
        .report()
        .ok_or_else(|| "calibration ended without a result".to_string())?;
    Ok((report, flows))
}

fn run_enumerator(
    target: &Target,
    cal: &core_::CalibrationReport,
    opts: &core_::Options,
) -> Result<(core_::Report, Vec<i64>), String> {
    let mut en = core_::Enumerator::new(&target.origin, &target.dir, cal, opts);
    let mut flows = Vec::new();
    while let core_::Step::Send(probe) = en.step() {
        let (obs, flow) = send_probe(target, &probe)?;
        flows.push(flow);
        en.record(&obs);
    }
    Ok((en.report(), flows))
}

fn check_command(p: &Json) -> Result<String, String> {
    let url = text(p, "url");
    let target = match parse_target(url, text(p, "dir")) {
        Ok(t) => t,
        Err(e) => return err_reply("check", e),
    };
    let (cal, flows) = match run_calibration(&target, chosen_method(p)) {
        Ok(v) => v,
        Err(e) => return err_reply("check", format!("request refused or failed: {e}")),
    };
    reply(vec![
        ("source", Json::str("check")),
        ("ok", Json::Bool(true)),
        ("url", Json::str(target.origin)),
        ("dir", Json::str(cal.dir.clone())),
        ("enumerable", Json::Bool(cal.enumerable)),
        ("method", Json::str(cal.method.as_str())),
        ("exists", signature_json(cal.exists.as_ref())),
        ("missing", signature_json(cal.missing.as_ref())),
        ("requests", Json::Num(cal.requests as f64)),
        (
            "flows",
            Json::Arr(flows.into_iter().map(|id| Json::Num(id as f64)).collect()),
        ),
    ])
}

fn enumerate_command(p: &Json) -> Result<String, String> {
    let url = text(p, "url");
    let target = match parse_target(url, text(p, "dir")) {
        Ok(t) => t,
        Err(e) => return err_reply("enumerate", e),
    };
    let charset = match text(p, "charset") {
        "" => core_::Charset::default(),
        s => match core_::Charset::parse(s) {
            Ok(c) => c,
            Err(e) => return err_reply("enumerate", e),
        },
    };
    let requested = number(p, "max_requests")
        .unwrap_or(DEFAULT_MAX_REQUESTS)
        .clamp(1, MAX_SENDS - 8);
    let (cal, cal_flows) = match run_calibration(&target, chosen_method(p)) {
        Ok(v) => v,
        Err(e) => return err_reply("enumerate", format!("request refused or failed: {e}")),
    };
    let opts = core_::Options {
        charset,
        max_probes: requested.saturating_sub(cal.requests),
        ..core_::Options::default()
    };
    let (report, enum_flows) = if cal.enumerable {
        match run_enumerator(&target, &cal, &opts) {
            Ok(v) => v,
            Err(e) => {
                return err_reply(
                    "enumerate",
                    format!("request refused or failed during enumeration: {e}"),
                );
            }
        }
    } else {
        let en = core_::Enumerator::new(&target.origin, &target.dir, &cal, &opts);
        (en.report(), Vec::new())
    };
    let names: Vec<Json> = report
        .names
        .iter()
        .map(|n| {
            let path = report.probes.get(n.evidence_probe).map(|p| p.path.clone());
            let flow = enum_flows.get(n.evidence_probe).copied();
            let mut fields = vec![
                ("base", Json::str(n.base.clone())),
                ("discriminator", Json::Num(f64::from(n.discriminator))),
                ("extension", Json::str(n.extension.clone())),
                ("alias", Json::str(n.alias())),
                ("is_dir", Json::Bool(n.is_dir)),
                ("evidence_probe", Json::Num(n.evidence_probe as f64)),
            ];
            if let Some(path) = path {
                fields.push(("evidence_path", Json::Str(path)));
            }
            if let Some(flow) = flow {
                fields.push(("evidence_flow", Json::Num(flow as f64)));
            }
            Json::obj(fields)
        })
        .collect();
    let total_requests = cal.requests + report.probes_sent;
    let mut out = vec![
        ("source", Json::str("enumerate")),
        ("ok", Json::Bool(true)),
        ("url", Json::str(target.origin)),
        ("dir", Json::str(cal.dir.clone())),
        ("enumerable", Json::Bool(cal.enumerable)),
        ("method", Json::str(cal.method.as_str())),
        ("exists", signature_json(cal.exists.as_ref())),
        ("missing", signature_json(cal.missing.as_ref())),
        ("calibration_requests", Json::Num(cal.requests as f64)),
        ("probes_sent", Json::Num(report.probes_sent as f64)),
        ("requests", Json::Num(total_requests as f64)),
        ("capped", Json::Bool(report.capped)),
        ("names", Json::Arr(names)),
        (
            "calibration_flows",
            Json::Arr(
                cal_flows
                    .into_iter()
                    .map(|id| Json::Num(id as f64))
                    .collect(),
            ),
        ),
    ];
    out.push((
        "enumeration_flows",
        Json::Arr(
            enum_flows
                .into_iter()
                .map(|id| Json::Num(id as f64))
                .collect(),
        ),
    ));
    reply(out)
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "check" => check_command(&p),
            "enumerate" => enumerate_command(&p),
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
            other => Err(format!("unknown view: {other}")),
        }
    }
}

fn output_of(ctx: &Json) -> Option<Json> {
    let result = ctx.get("result")?;
    if result == &Json::Null {
        return None;
    }
    if result.get("ok") == Some(&Json::Bool(true)) {
        return result.get("output").cloned();
    }
    let e = result.get_str("error").unwrap_or("the command failed");
    Some(Json::obj(vec![
        ("ok", Json::Bool(false)),
        ("error", Json::str(e)),
    ]))
}

fn render_workbench(ctx: &Json) -> Json {
    let form = ctx.get("form").cloned().unwrap_or(Json::Null);
    let fv = |name: &str| form.get_str(name).unwrap_or("").to_string();
    let method = {
        let s = fv("method");
        if s.is_empty() { "auto".to_string() } else { s }
    };
    let max_requests = {
        let s = fv("max_requests");
        if s.is_empty() {
            DEFAULT_MAX_REQUESTS.to_string()
        } else {
            s
        }
    };
    let mut nodes = vec![
        ui::heading("IIS short-name enumerator"),
        ui::text_styled(
            "Probes an IIS directory with tilde/wildcard paths to recover the 8.3 short \
             aliases of unlinked files and directories. Recon only: no file contents are read. \
             Every request goes through OxyTalon's scope-checked connector and is recorded.",
            "muted",
        ),
        ui::input("url", "Target URL (https://host/dir)", fv("url")),
        ui::input("dir", "Directory (default: the URL path)", fv("dir")),
        ui::input(
            "charset",
            "Charset (blank: A-Z 0-9 and DOS-safe punctuation)",
            fv("charset"),
        ),
        ui::choice("method", "Method", &["auto", "GET", "OPTIONS"], method),
        ui::input("max_requests", "Max requests", max_requests),
        ui::row(vec![
            ui::button("Check", "check", None),
            ui::button("Enumerate", "enumerate", None),
        ]),
    ];
    if let Some(output) = output_of(ctx) {
        nodes.push(ui::separator());
        nodes.extend(result_nodes(&output));
    }
    ui::column(nodes)
}

fn signature_line(label: &str, sig: &Json) -> Option<(String, String)> {
    if sig == &Json::Null {
        return None;
    }
    let status = sig.get("status").and_then(Json::as_f64).unwrap_or(0.0) as u64;
    let sub = sig
        .get("sub_status")
        .and_then(Json::as_f64)
        .map(|n| format!(".{}", n as u64))
        .unwrap_or_default();
    let len = sig
        .get("content_length")
        .and_then(Json::as_f64)
        .map(|n| format!("{n} bytes"))
        .unwrap_or_else(|| "length hidden".to_string());
    let marker = sig.get_str("body_marker").unwrap_or("none");
    Some((
        label.to_string(),
        format!("status {status}{sub}, {len}, marker {marker}"),
    ))
}

fn result_nodes(output: &Json) -> Vec<Json> {
    let mut nodes = Vec::new();
    if output.get("ok") != Some(&Json::Bool(true)) {
        if let Some(e) = output.get_str("error") {
            nodes.push(ui::text_styled(format!("Error: {e}"), "error"));
        }
        return nodes;
    }
    let source = output.get_str("source").unwrap_or("");
    let enumerable = output.get("enumerable") == Some(&Json::Bool(true));
    let method = output.get_str("method").unwrap_or("?");
    let requests = output.get("requests").and_then(Json::as_f64).unwrap_or(0.0) as u64;
    nodes.push(ui::heading(if source == "enumerate" {
        "Enumeration result"
    } else {
        "Calibration result"
    }));
    if enumerable {
        nodes.push(ui::text_styled(
            format!("Short-name enumeration looks possible on this target (method {method})."),
            "strong",
        ));
    } else {
        nodes.push(ui::text_styled(
            "No short-name leak detected with the probes tried. The target may be patched, \
             or it may not be IIS / may not use 8.3 names.",
            "muted",
        ));
    }
    let mut rows: Vec<(String, String)> = Vec::new();
    if let Some(url) = output.get_str("url") {
        let dir = output.get_str("dir").unwrap_or("/");
        rows.push(("target".to_string(), format!("{url}{dir}")));
    }
    rows.push(("method".to_string(), method.to_string()));
    rows.push(("requests".to_string(), requests.to_string()));
    if let Some(sig) = output.get("exists")
        && let Some(row) = signature_line("exists signature", sig)
    {
        rows.push(row);
    }
    if let Some(sig) = output.get("missing")
        && let Some(row) = signature_line("missing signature", sig)
    {
        rows.push(row);
    }
    if source == "enumerate" {
        let sent = output
            .get("probes_sent")
            .and_then(Json::as_f64)
            .unwrap_or(0.0) as u64;
        rows.push(("enumeration probes".to_string(), sent.to_string()));
        if output.get("capped") == Some(&Json::Bool(true)) {
            nodes.push(ui::text_styled(
                format!(
                    "Stopped at the request cap ({sent} enumeration probes); the list is partial. \
                     Raise Max requests or run again on a narrower directory."
                ),
                "error",
            ));
        }
    }
    let refs: Vec<(&str, &str)> = rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    nodes.push(ui::kv(&refs));

    if let Some(names) = output.get("names").and_then(Json::as_array) {
        nodes.push(ui::separator());
        if names.is_empty() {
            nodes.push(ui::text_styled("No 8.3 names recovered.", "muted"));
        } else {
            nodes.push(ui::heading(format!("Recovered names ({})", names.len())));
            let table_rows: Vec<Vec<String>> = names
                .iter()
                .map(|n| {
                    let alias = n.get_str("alias").unwrap_or("").to_string();
                    let kind = if n.get("is_dir") == Some(&Json::Bool(true)) {
                        "directory".to_string()
                    } else {
                        "file".to_string()
                    };
                    let evidence = n
                        .get("evidence_probe")
                        .and_then(Json::as_f64)
                        .unwrap_or(0.0) as u64;
                    let flow = n
                        .get("evidence_flow")
                        .and_then(Json::as_f64)
                        .map(|id| format!(" (flow #{})", id as u64))
                        .unwrap_or_default();
                    vec![
                        alias,
                        kind,
                        n.get_str("base").unwrap_or("").to_string(),
                        n.get_str("extension").unwrap_or("").to_string(),
                        format!("probe {evidence}{flow}"),
                    ]
                })
                .collect();
            nodes.push(ui::table(
                &["8.3 alias", "Type", "Base", "Ext", "Evidence"],
                table_rows,
            ));
            nodes.push(ui::text_styled(
                "The 8.3 aliases are leads: feed their prefixes to content discovery or the \
                 Fuzzer to look for the full file/directory names.",
                "muted",
            ));
        }
    }
    nodes
}

export!(Ext);
