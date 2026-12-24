//! A security-header auditor for OxyTalon.
//!
//! It judges the headers a response carries the way a browser reads them:
//! the Content-Security-Policy with its known ways around, HSTS, framing,
//! CORS, cookies and the rest. It adds a **Headers tab** on captured
//! responses with a grade, what each header leaves open and stricter ones to
//! start from; a **Header grade** column for History; and a **CSP auditor
//! tab** to paste headers into, with the hosts seen so far.
//!
//! OxyTalon's own passive checks already report missing and weak headers, so
//! the passive check here raises only what they do not see: allowed hosts
//! that get around the policy, nonces used twice or easy to guess, mistakes
//! that make browsers ignore a part, development hosts and refused cookie
//! prefixes. A policy is usually the same on every page, so a problem is
//! raised once per host.
//!
//! It sends nothing. Its one capability is `storage`, for the hosts and
//! nonces it has seen. The logic is in [`csp_auditor_core`].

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
        package local:csp-auditor;
        world csp-auditor {
            import oxytalon:extension/storage@0.1.0;
            export oxytalon:extension/passive-check@0.1.0;
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/types@0.1.0": generate,
        "oxytalon:extension/storage@0.1.0": generate,
        "oxytalon:extension/passive-check@0.1.0": generate,
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use csp_auditor_core as audit;
use oxytalon::extension::storage;
use oxytalon::extension::types::{Exchange, Issue, Severity};
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;

struct Ext;

// ---- what is remembered of a host ------------------------------------------

/// The names of the hosts, oldest first; each host has a key of its own, so
/// that one exchange reads only its own host.
const HOSTS: &str = "hosts";
const MAX_HOSTS: usize = 200;
const MAX_NONCES: usize = 8;
const MAX_RAISED: usize = 200;

#[derive(Default)]
struct Host {
    /// The worst page so far: address, grade, score and policy.
    url: String,
    grade: String,
    score: Option<u32>,
    csp: String,
    /// Recent nonces and the address each came from.
    nonces: Vec<(String, String)>,
    /// Problems raised, and the path each was raised on.
    raised: Vec<(String, String)>,
}

fn host_key(host: &str) -> String {
    // Storage keys are at most 256 bytes; a host name is at most 253.
    format!("h:{}", host.get(..250).unwrap_or(host))
}

fn pairs(j: Option<&Json>) -> Vec<(String, String)> {
    j.and_then(Json::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|p| match p.as_array()? {
            [a, b] => Some((a.as_str()?.to_string(), b.as_str()?.to_string())),
            _ => None,
        })
        .collect()
}

fn to_pairs(list: &[(String, String)]) -> Json {
    Json::Arr(
        list.iter()
            .map(|(a, b)| Json::Arr(vec![Json::str(a.as_str()), Json::str(b.as_str())]))
            .collect(),
    )
}

impl Host {
    fn load(host: &str) -> Option<Host> {
        let bytes = storage::get(&host_key(host))?;
        let j = json::parse(&String::from_utf8_lossy(&bytes)).ok()?;
        let text = |n: &str| j.get_str(n).unwrap_or("").to_string();
        Some(Host {
            url: text("url"),
            grade: text("grade"),
            score: j.get("score").and_then(Json::as_f64).map(|n| n as u32),
            csp: text("csp"),
            nonces: pairs(j.get("nonces")),
            raised: pairs(j.get("raised")),
        })
    }

    fn save(&self, host: &str, new: bool) {
        let j = Json::obj(vec![
            ("url", Json::str(self.url.as_str())),
            ("grade", Json::str(self.grade.as_str())),
            (
                "score",
                self.score.map_or(Json::Null, |n| Json::Num(f64::from(n))),
            ),
            ("csp", Json::str(self.csp.as_str())),
            ("nonces", to_pairs(&self.nonces)),
            ("raised", to_pairs(&self.raised)),
        ]);
        if storage::set(&host_key(host), j.to_string().as_bytes()).is_err() || !new {
            return;
        }
        let mut hosts = host_names();
        while hosts.len() >= MAX_HOSTS {
            storage::delete(&host_key(&hosts.remove(0)));
        }
        hosts.push(host.to_string());
        let list = Json::Arr(hosts.into_iter().map(Json::Str).collect());
        let _ = storage::set(HOSTS, list.to_string().as_bytes());
    }

    /// Whether to raise a problem on this path: when it is new, and again on
    /// the path it was raised on, so that a rescan finds the same.
    fn raise(&mut self, id: &str, path: &str) -> bool {
        if let Some((_, first)) = self.raised.iter().find(|(i, _)| i == id) {
            return first == path;
        }
        if self.raised.len() < MAX_RAISED {
            self.raised.push((id.to_string(), path.to_string()));
        }
        true
    }
}

fn host_names() -> Vec<String> {
    storage::get(HOSTS)
        .and_then(|b| json::parse(&String::from_utf8_lossy(&b)).ok())
        .and_then(|j| {
            let list = j.as_array()?;
            Some(
                list.iter()
                    .filter_map(|h| h.as_str().map(ToString::to_string))
                    .collect(),
            )
        })
        .unwrap_or_default()
}

/// Host with port, and path without query, of a URL.
fn split_url(url: &str) -> (&str, &str) {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let (host, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    (host, target.split('?').next().unwrap_or(""))
}

// ---- passive check ---------------------------------------------------------

impl exports::oxytalon::extension::passive_check::Guest for Ext {
    fn check(ex: Exchange) -> Vec<Issue> {
        let request_head = String::from_utf8_lossy(&ex.request_head);
        let response_head = String::from_utf8_lossy(&ex.response_head);
        // Only the page's own head matters.
        let start = &ex.response_body[..ex.response_body.len().min(audit::META_SEARCH)];
        let body = String::from_utf8_lossy(start);
        let report = audit::audit(&audit::Input {
            url: &ex.url,
            request_head: &request_head,
            response_head: &response_head,
            body: &body,
        });
        // Error pages often come from another server with headers of its own.
        let page = report.page && (200..300).contains(&ex.status);
        if !page && report.to_report().next().is_none() {
            return Vec::new();
        }

        let (host, path) = split_url(&ex.url);
        let known = Host::load(host);
        let new = known.is_none();
        let mut seen = known.unwrap_or_default();
        let mut changed = new;

        let mut found: Vec<audit::Finding> = report.to_report().cloned().collect();
        if page {
            if seen.score.is_none_or(|s| report.score < s) {
                seen.url = ex.url.clone();
                seen.grade = report.grade().to_string();
                seen.score = Some(report.score);
                seen.csp = report.csp_verdict().to_string();
                changed = true;
            }
            for n in report.nonces() {
                // A script that asks for a part of the page names the page's
                // nonce in its request, and gets it back on purpose.
                if request_head.contains(n) {
                    continue;
                }
                match seen.nonces.iter().find(|(m, _)| m == n) {
                    Some((_, url)) if *url != ex.url => found.push(audit::reused_nonce(n, url)),
                    Some(_) => {}
                    None => {
                        if seen.nonces.len() >= MAX_NONCES {
                            seen.nonces.remove(0);
                        }
                        seen.nonces.push((n.to_string(), ex.url.clone()));
                        changed = true;
                    }
                }
            }
        }

        let before = seen.raised.len();
        found.retain(|f| seen.raise(&f.id, path));
        if changed || seen.raised.len() != before {
            seen.save(host, new);
        }
        found.into_iter().map(issue).collect()
    }
}

fn issue(f: audit::Finding) -> Issue {
    Issue {
        title: f.title,
        severity: match f.severity {
            audit::Severity::Info => Severity::Info,
            audit::Severity::Low => Severity::Low,
            audit::Severity::Medium => Severity::Medium,
            audit::Severity::High => Severity::High,
        },
        detail: f.detail,
        evidence: f.evidence,
        param: f.param,
    }
}

// ---- commands --------------------------------------------------------------

/// A parameter: from the view's `form` object, else given directly.
fn text<'a>(params: &'a Json, name: &str) -> &'a str {
    params
        .get("form")
        .and_then(|f| f.get_str(name))
        .or_else(|| params.get_str(name))
        .unwrap_or("")
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        match name.as_str() {
            "audit" => {
                let r = audit::audit_text(text(&p, "headers"), text(&p, "url").trim())?;
                Ok(report_json(&r).to_string())
            }
            "column-grade" => {
                let grade = flow_report(&p).filter(|r| r.page).map_or("", |r| r.grade());
                Ok(Json::obj(vec![("text", Json::str(grade))]).to_string())
            }
            "clear" => {
                for h in host_names() {
                    storage::delete(&host_key(&h));
                }
                storage::delete(HOSTS);
                Ok(Json::obj(vec![("ok", Json::Bool(true))]).to_string())
            }
            other => Err(format!("unknown command: {other}")),
        }
    }
}

fn report_json(r: &audit::Report) -> Json {
    let findings = r
        .findings
        .iter()
        .map(|f| {
            Json::obj(vec![
                ("id", Json::str(f.id.as_str())),
                ("area", Json::str(f.area.as_str())),
                ("severity", Json::str(f.severity.as_str())),
                ("title", Json::str(f.title.as_str())),
                ("detail", Json::str(f.detail.as_str())),
            ])
        })
        .collect();
    let suggested = r
        .suggested
        .iter()
        .map(|(n, v)| Json::str(format!("{n}: {v}")))
        .collect();
    Json::obj(vec![
        ("grade", Json::str(r.grade())),
        ("score", Json::Num(f64::from(r.score))),
        ("page", Json::Bool(r.page)),
        ("csp", Json::str(r.csp_verdict())),
        ("findings", Json::Arr(findings)),
        ("suggested", Json::Arr(suggested)),
    ])
}

/// The audit of the flow in a message view's or a column's context.
fn flow_report(ctx: &Json) -> Option<audit::Report> {
    let flow = ctx.get("flow")?;
    let response = flow.get("response")?;
    Some(audit::audit(&audit::Input {
        url: flow.get_str("url").unwrap_or(""),
        request_head: flow
            .get("request")
            .and_then(|r| r.get_str("head"))
            .unwrap_or(""),
        response_head: response.get_str("head")?,
        body: response.get_str("body").unwrap_or(""),
    }))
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

fn render_flow(ctx: &Json) -> Json {
    match flow_report(ctx) {
        Some(r) => ui::column(report_nodes(&r)),
        None => ui::text_styled("There is no response to audit.", "muted"),
    }
}

fn render_workbench(ctx: &Json) -> Json {
    let headers = text(ctx, "headers");
    let url = text(ctx, "url");
    let mut nodes = vec![
        ui::heading("Audit headers"),
        ui::text_styled(
            "Paste a response's headers, or only a Content-Security-Policy. Nothing is sent.",
            "muted",
        ),
        ui::editor("headers", "Headers or policy", headers),
        ui::input("url", "URL (optional; https is assumed)", url),
        ui::button("Audit", "audit", None),
    ];
    // After a run the form is what was audited.
    if ctx.get("result").is_some() && !headers.trim().is_empty() {
        nodes.push(ui::separator());
        match audit::audit_text(headers, url.trim()) {
            Ok(r) => nodes.extend(report_nodes(&r)),
            Err(e) => nodes.push(ui::text_styled(e, "error")),
        }
    }

    nodes.push(ui::separator());
    nodes.push(ui::heading("Hosts seen"));
    let mut hosts: Vec<(String, Host)> = host_names()
        .into_iter()
        .filter_map(|n| {
            let h = Host::load(&n)?;
            h.score.is_some().then_some((n, h))
        })
        .collect();
    if hosts.is_empty() {
        nodes.push(ui::text_styled(
            "None yet. In-scope pages appear here as you browse.",
            "muted",
        ));
        return ui::column(nodes);
    }
    hosts.sort_by_key(|(_, h)| h.score);
    let rows = hosts
        .into_iter()
        .map(|(n, h)| vec![h.grade, n, h.csp, h.url])
        .collect();
    nodes.push(ui::text_styled(
        "Each host with its worst page, worst first.",
        "muted",
    ));
    nodes.push(ui::table(&["Grade", "Host", "Policy", "Worst page"], rows));
    nodes.push(ui::button("Forget the hosts", "clear", None));
    ui::column(nodes)
}

fn report_nodes(r: &audit::Report) -> Vec<Json> {
    let mut nodes = Vec::new();
    if r.page {
        let verdict = match r.csp_verdict() {
            "none" => "There is no policy against injected scripts.",
            "report-only" => "The policy only reports; it blocks nothing.",
            "ineffective" => "The policy does not stop injected scripts.",
            "weak" => "The policy has a way around it.",
            _ => "The policy stands in the way of injected scripts.",
        };
        nodes.push(ui::heading(format!(
            "Grade {} ({} of 100)",
            r.grade(),
            r.score
        )));
        nodes.push(ui::text(verdict));
    } else {
        nodes.push(ui::heading("Not a page"));
        nodes.push(ui::text_styled(
            "Only the headers that matter for other responses are judged, without a grade.",
            "muted",
        ));
    }
    if r.findings.is_empty() {
        nodes.push(ui::text("Nothing to improve."));
    }
    for area in audit::Area::ALL {
        let mut items = Vec::new();
        for f in r.area(area).take(40) {
            let title = format!("{}: {}", f.severity.as_str(), f.title);
            let style = match f.severity {
                audit::Severity::High | audit::Severity::Medium => "error",
                audit::Severity::Low => "strong",
                audit::Severity::Info => "normal",
            };
            items.push(ui::text_styled(title, style));
            items.push(ui::text_styled(f.detail.as_str(), "muted"));
        }
        if !items.is_empty() {
            nodes.push(ui::group(area.as_str(), items));
        }
    }
    for p in r.enforced.iter().take(4) {
        let title = if p.meta {
            "Policy in force (from <meta>)"
        } else {
            "Policy in force"
        };
        nodes.push(ui::group(title, vec![ui::code(lines(&p.text))]));
    }
    if !r.suggested.is_empty() {
        let text: Vec<String> = r
            .suggested
            .iter()
            .map(|(n, v)| format!("{n}: {v}"))
            .collect();
        nodes.push(ui::group(
            "Headers to start from",
            vec![
                ui::code(text.join("\n")),
                ui::text_styled(
                    "The policy is report-only first, so that it breaks nothing. Put a new random \
                     value of 128 bits in place of {RANDOM} in every response, and the same value \
                     as the nonce attribute of the page's own <script> tags.",
                    "muted",
                ),
            ],
        ));
    }
    nodes
}

/// A policy with one directive per line.
fn lines(policy: &str) -> String {
    let parts: Vec<&str> = policy
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    parts.join(";\n")
}

export!(Ext);
